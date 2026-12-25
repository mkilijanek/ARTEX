package traffic

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Legacy request.http files (B3, #656).
//
// Exchanges recorded by the pre-SQLite layout keep their request in
// <host>/.../request.http: the request line and headers, a blank line, then the
// body byte for byte. Before #656 the head could hold the client's
// Proxy-Authorization. Every read path filters it (sanitizeRequestHead), and the
// owner approved also removing it from the files themselves: rewriteLegacyRequest
// rewrites the head of one file under the evidence policy and copies the body
// unchanged.
//
// Nothing hashes or verifies these files: a finding evidence snapshot made from
// a legacy exchange hashes the body only (readEvidence splits the head off), the
// blob reference scan reads body references, and req_len/resp_len are body
// lengths. So a head-only rewrite changes no recorded hash or reference.
//
// Each rewrite is atomic: a temporary file in the same directory, the filtered
// head, the original blank line, the body copied as is, fsync, rename over the
// original (keeping its permission bits), fsync of the directory. A crash leaves
// either the old file or the new one, plus at most a stray temporary file that
// the next pass removes. The pass walks the legacy rows in batches and records
// its position in maintenance_state, so an interrupted pass resumes where it
// stopped; a file already clean is left untouched, so a repeated pass is a no-op.
//
// Trees under _delete_staging are not rewritten: they are deletions in progress,
// finished by RecoverHostDeleteStages at start-up. Freed filesystem blocks of
// the replaced files are not overwritten; see docs/vulnerability-traffic-evidence.md.

const (
	// legacyTempPrefix names the temporary file of a rewrite in progress.
	legacyTempPrefix = ".request.http.remediate-"
	// maxLegacyRewriteHead bounds the head read from one legacy file, like
	// splitLegacyEvidence.
	maxLegacyRewriteHead = 1 << 20
	// stateLegacyCursor is the maintenance_state key holding the rowid of the
	// last legacy row a pass has finished; it is removed when the pass ends.
	stateLegacyCursor = "legacy_files_cursor"
)

var errLegacyHeadTooLarge = errors.New("legacy request head too large")

// rewriteLegacyRequest applies the evidence policy to the head of the legacy
// request.http under rel. It reports whether the file was rewritten. A missing
// file is not an error; anything other than a regular file is refused.
func (t *Traffic) rewriteLegacyRequest(rel string) (bool, error) {
	if !filepath.IsLocal(rel) {
		return false, errors.New("invalid legacy traffic path")
	}
	dir := filepath.Join(t.dir, rel)
	removeStaleLegacyTemps(dir)
	path := filepath.Join(dir, "request.http")
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, errors.New("legacy request.http is not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	// os.Open follows a link: a link swapped in after the Lstat above would be
	// read, and its target's content written here. The open file must be the
	// regular file that was checked.
	if ofi, err := f.Stat(); err != nil {
		return false, err
	} else if !os.SameFile(fi, ofi) {
		return false, errors.New("legacy request.http changed while it was opened")
	}
	br := bufio.NewReader(f)
	head, blank, err := readLegacyHead(br)
	if err != nil {
		return false, err
	}
	clean := sanitizeRequestHead(head)
	if clean == head {
		return false, nil
	}
	tmp, err := os.CreateTemp(dir, legacyTempPrefix+"*")
	if err != nil {
		return false, err
	}
	done := false
	defer func() {
		if !done {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(fi.Mode().Perm()); err != nil {
		return false, err
	}
	if _, err := io.WriteString(tmp, clean+blank); err != nil {
		return false, err
	}
	if _, err := io.Copy(tmp, br); err != nil {
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return false, err
	}
	done = true
	syncDir(dir)
	return true, nil
}

// readLegacyHead reads the request line and header lines of a legacy file, up
// to and excluding the first blank line after the request line (the same rule
// as httphead), and returns them with that blank line ("" at end of file). br is
// left at the first body byte.
func readLegacyHead(br *bufio.Reader) (head, blank string, err error) {
	var b strings.Builder
	for first := true; ; first = false {
		line, err := br.ReadString('\n')
		if !first && line != "" && strings.TrimRight(line, "\r\n") == "" {
			return b.String(), line, nil
		}
		b.WriteString(line)
		if b.Len() > maxLegacyRewriteHead {
			return "", "", errLegacyHeadTooLarge
		}
		if errors.Is(err, io.EOF) {
			return b.String(), "", nil
		}
		if err != nil {
			return "", "", err
		}
	}
}

// removeStaleLegacyTemps removes temporary files a crashed rewrite left in dir.
func removeStaleLegacyTemps(dir string) {
	matches, _ := filepath.Glob(filepath.Join(dir, legacyTempPrefix+"*"))
	for _, m := range matches {
		if fi, err := os.Lstat(m); err == nil && fi.Mode().IsRegular() {
			os.Remove(m)
		}
	}
}

// syncDir makes a rename in dir durable. Best effort: not every platform can
// fsync a directory.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// getState and setState read and write maintenance_state.
func getState(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, key string) (string, bool, error) {
	var v string
	err := q.QueryRowContext(ctx, `SELECT value FROM maintenance_state WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

func setState(ctx context.Context, q interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, key, value string) error {
	_, err := q.ExecContext(ctx, `INSERT INTO maintenance_state(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func deleteState(ctx context.Context, q interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, key string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM maintenance_state WHERE key=?`, key)
	return err
}

// legacyCursor returns where an interrupted legacy pass stopped (0 if none).
func legacyCursor(ctx context.Context, conn *sql.Conn) (int64, error) {
	v, ok, err := getState(ctx, conn, stateLegacyCursor)
	if err != nil || !ok {
		return 0, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("maintenance_state %s: %w", stateLegacyCursor, err)
	}
	return n, nil
}
