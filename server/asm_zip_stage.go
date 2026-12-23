package server

import (
	"archive/zip"
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/mkilijanek/artex/db"
)

// The ASM run-files ZIP is built in a file of the private staging directory (the one the task report export uses) and
// served only when it is complete and closed.
//
// Memory: the archive is written through a 64 KiB buffer and one stored artifact is in memory at a time, so a request
// holds at most the largest stored file (db.ASMJSONArtifactMaxBytes, 32 MiB) plus what the database driver needs to read
// it, never the 176 MiB the six files can add up to. Disk: the staged archive is the deflated size of the files, at most
// slightly over their 176 MiB total. Time: asmZipDeadline bounds the build. Concurrency: at most asmZipMaxActive builds
// run at once; another request is answered 503 with Retry-After.

const (
	// asmZipMaxActive is the number of ZIP builds that may run at once.
	asmZipMaxActive = 2
	// asmZipBufBytes is the write buffer between the ZIP writer and the staging file.
	asmZipBufBytes = 64 << 10
)

// Limits and test seams. The values are the production ones; tests change them and put them back.
var (
	// asmZipSlots holds one token per running build.
	asmZipSlots = make(chan struct{}, asmZipMaxActive)
	// asmZipDeadline bounds the build of one archive, after the checks that precede it.
	asmZipDeadline = 2 * time.Minute
	// asmZipHook, when set, is called with "read" before every artifact is read and with "write" before every write to
	// the staging file; an error fails the build.
	asmZipHook func(point string) error
	// asmZipObserver, when set, receives the staged archive when the build is done, before it is served.
	asmZipObserver func(path string, size int64)
)

func asmZipHookCall(point string) error {
	if h := asmZipHook; h != nil {
		return h(point)
	}
	return nil
}

// asmZipCheckListed refuses a listed artifact whose stored size is over the cap of its name.
func asmZipCheckListed(l *db.ASMArtifact) error {
	max := db.ASMJSONArtifactMaxBytes
	if l.Name == "actions.log" {
		max = db.ASMActionsLogMaxBytes
	}
	if l.Size < 0 || l.Size > int64(max) {
		return fmt.Errorf("artifact %s has a stored size %d outside 0..%d", l.Name, l.Size, max)
	}
	return nil
}

// stagedASMZip is a finished archive on disk.
type stagedASMZip struct {
	file    *os.File
	path    string
	size    int64
	entries []*db.ASMArtifact // the metadata (no content) of every entry, in archive order
}

// close closes and removes the staging file.
func (st *stagedASMZip) close() {
	_ = st.file.Close()
	_ = os.Remove(st.path)
}

// hookWriter fails a write when the "write" hook says so.
type hookWriter struct{ w io.Writer }

func (h hookWriter) Write(p []byte) (int, error) {
	if err := asmZipHookCall("write"); err != nil {
		return 0, err
	}
	return h.w.Write(p)
}

// stageASMZip builds the archive of the named artifacts in the staging directory and returns it reopened for reading.
// On any error, including a finished context, no staging file is left.
func (s *Server) stageASMZip(ctx context.Context, pg *db.DB, runID int64, names []string, modified time.Time) (*stagedASMZip, error) {
	root := filepath.Join(s.m.dir, reportStagingDir)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("staging directory: %w", err)
	}
	f, err := os.CreateTemp(root, "asm-zip-*.zip")
	if err != nil {
		return nil, fmt.Errorf("staging file: %w", err)
	}
	path := f.Name()
	done := false
	defer func() {
		if !done {
			_ = f.Close()
			_ = os.Remove(path)
		}
	}()

	var entries []*db.ASMArtifact
	load := func(name string) (*db.ASMArtifact, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := asmZipHookCall("read"); err != nil {
			return nil, err
		}
		a, err := pg.GetASMRunArtifact(ctx, runID, name)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(a.Content)
		if int64(len(a.Content)) != a.Size || hex.EncodeToString(sum[:]) != a.SHA256 {
			return nil, fmt.Errorf("artifact %s does not match its stored size and digest", name)
		}
		entries = append(entries, &db.ASMArtifact{Name: a.Name, SHA256: a.SHA256, Size: a.Size, Truncated: a.Truncated})
		return a, nil
	}
	bw := bufio.NewWriterSize(hookWriter{f}, asmZipBufBytes)
	if err := writeASMZip(bw, names, load, modified); err != nil {
		return nil, err
	}
	if err := bw.Flush(); err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("staging file: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rf, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fi, err := rf.Stat()
	if err != nil {
		_ = rf.Close()
		return nil, err
	}
	done = true
	if o := asmZipObserver; o != nil {
		o(path, fi.Size())
	}
	return &stagedASMZip{file: rf, path: path, size: fi.Size(), entries: entries}, nil
}

// writeASMZip writes the named artifacts as a ZIP, skipping any name that is not one of the run files; load returns the
// artifact of a name and each content is released before the next is read. The entries get one fixed time (the run's
// start) so the archive of an unchanged run is the same bytes.
func writeASMZip(w io.Writer, names []string, load func(string) (*db.ASMArtifact, error), modified time.Time) error {
	zw := zip.NewWriter(w)
	for _, n := range names {
		name, ok := asmZipEntryName(n)
		if !ok {
			continue
		}
		a, err := load(name)
		if err != nil {
			return err
		}
		f, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: modified})
		if err != nil {
			return err
		}
		if _, err := f.Write(a.Content); err != nil {
			return err
		}
	}
	return zw.Close()
}
