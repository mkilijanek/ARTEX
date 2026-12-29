package traffic

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mkilijanek/artex/httphead"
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
	// stateLegacyFailed holds how many legacy files the last complete pass
	// could not rewrite; absent when none. While it is set, logical
	// sanitization is reported pending and the files are retried at each start.
	stateLegacyFailed = "legacy_files_failed"
	// stateLegacyFailedRun counts the failures of the pass in progress.
	stateLegacyFailedRun = "legacy_files_failed_run"
	// statePolicy holds the evidence policy version the last complete logical
	// pass applied; a store whose value differs is scanned again.
	statePolicy = "evidence_policy"
	// stateHighWater holds "<rowid> <id>" of the newest exchange_bodies row
	// when a pass of this build last completed (or this build last closed the
	// store): every row up to it is clean. See catchUpFrom.
	stateHighWater = "remediated_high_water"
)

// EvidencePolicyVersion is httphead.EvidencePolicyVersion, the policy the
// remediation applies.
const EvidencePolicyVersion = httphead.EvidencePolicyVersion

func stateInt(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, key string) (int64, error) {
	v, ok, err := getState(ctx, q, key)
	if err != nil || !ok {
		return 0, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("maintenance_state %s: %w", key, err)
	}
	return n, nil
}

// legacyFailedCount is the persisted failure count of the last complete pass.
func legacyFailedCount(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (int64, error) {
	return stateInt(ctx, q, stateLegacyFailed)
}

func legacyFailedRun(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (int64, error) {
	return stateInt(ctx, q, stateLegacyFailedRun)
}

var errLegacyHeadTooLarge = errors.New("legacy request head too large")

var errLegacyLink = errors.New("legacy traffic path has a link or non-directory component")

// openLegacyDir opens the directory rel of the traffic tree for a legacy file
// operation (#670 review R4). Every component of rel is looked at without
// following links, and anything but a real directory is refused; the result
// is an os.Root, so the files are then opened, created and renamed relative to
// it, and a component swapped for a link after the check still cannot lead out
// of the traffic tree. The caller closes it.
func (t *Traffic) openLegacyDir(rel string) (*os.Root, error) {
	if !filepath.IsLocal(rel) {
		return nil, errors.New("invalid legacy traffic path")
	}
	root, err := os.OpenRoot(t.dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	prefix := ""
	for _, c := range strings.Split(filepath.Clean(rel), string(filepath.Separator)) {
		prefix = filepath.Join(prefix, c)
		fi, err := root.Lstat(prefix)
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			return nil, errLegacyLink
		}
	}
	return root.OpenRoot(rel)
}

// rewriteLegacyRequest applies the evidence policy to the head of the legacy
// request.http under rel. It reports whether the file was rewritten. A missing
// file is not an error; anything other than a regular file, and a path through
// a link, is refused.
func (t *Traffic) rewriteLegacyRequest(rel string) (bool, error) {
	dir, err := t.openLegacyDir(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer dir.Close()
	removeStaleLegacyTemps(dir)
	const name = "request.http"
	fi, err := dir.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, errors.New("legacy request.http is not a regular file")
	}
	f, err := dir.Open(name)
	if err != nil {
		return false, err
	}
	defer f.Close()
	// Open follows a link inside the root: a link swapped in after the Lstat
	// above would be read. The open file must be the regular file that was
	// checked.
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
	tmpName, tmp, err := createLegacyTemp(dir, fi.Mode().Perm())
	if err != nil {
		return false, err
	}
	done := false
	defer func() {
		if !done {
			tmp.Close()
			dir.Remove(tmpName)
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
	if err := dir.Rename(tmpName, name); err != nil {
		return false, err
	}
	done = true
	syncRootDir(dir)
	return true, nil
}

// createLegacyTemp creates a new temporary file in dir, exclusively.
func createLegacyTemp(dir *os.Root, perm fs.FileMode) (string, *os.File, error) {
	for range 100 {
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", nil, err
		}
		name := legacyTempPrefix + hex.EncodeToString(rnd[:])
		f, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm&0o600|0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		return name, f, err
	}
	return "", nil, errors.New("cannot create a temporary legacy file")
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
func removeStaleLegacyTemps(dir *os.Root) {
	d, err := dir.Open(".")
	if err != nil {
		return
	}
	ents, _ := d.ReadDir(-1)
	d.Close()
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), legacyTempPrefix) && e.Type().IsRegular() {
			dir.Remove(e.Name())
		}
	}
}

// syncRootDir makes a rename in dir durable. Best effort: not every platform
// can fsync a directory.
func syncRootDir(dir *os.Root) {
	if d, err := dir.Open("."); err == nil {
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
