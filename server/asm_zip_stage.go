package server

import (
	"archive/zip"
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sync"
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

// asmZipStagePattern is the os.CreateTemp pattern of a stage file; asmZipStageName matches exactly the names it
// produces (CreateTemp puts decimal digits in place of the star).
const asmZipStagePattern = "asm-zip-*.zip"

var asmZipStageName = regexp.MustCompile(`^asm-zip-[0-9]+\.zip$`)

// asmZipLive holds the paths of the stage files a running build or download holds. Its lock is held across the
// creation and registration of a stage file and across the whole sweep, so the sweep never sees a file that is created
// but not yet registered.
var asmZipLive = struct {
	sync.Mutex
	paths map[string]struct{}
}{paths: map[string]struct{}{}}

func asmZipRelease(path string) {
	asmZipLive.Lock()
	delete(asmZipLive.paths, path)
	asmZipLive.Unlock()
}

// sweepASMZipStage removes, from the staging directory root, the stage files an earlier process left behind (a kill,
// an OOM or a power loss skips the normal removal). It removes only regular files whose name is one asmZipStagePattern
// produces and that no live build or download holds. It never follows a symbolic link: a root that is not a real
// directory is left alone, and an entry that is not a regular file (a link, a directory) is skipped. It does not
// descend into subdirectories, so the task report export's directories are untouched. It returns the number removed.
//
// It assumes one server process per data directory, as the rest of the server does: the live registry is in this
// process's memory, so a second process sharing the data directory could have a stage file it is still writing
// removed by this sweep at its start (that download then fails with a 500; nothing outside staging is touched).
func sweepASMZipStage(root string) (int, error) {
	asmZipLive.Lock()
	defer asmZipLive.Unlock()
	fi, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if !fi.IsDir() {
		return 0, fmt.Errorf("staging path %s is not a directory", root)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0, err
	}
	removed := 0
	var firstErr error
	for _, e := range entries {
		if !e.Type().IsRegular() || !asmZipStageName.MatchString(e.Name()) {
			continue
		}
		p := filepath.Join(root, e.Name())
		if _, live := asmZipLive.paths[p]; live {
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		removed++
	}
	return removed, firstErr
}

// sweepASMZipStageAtStart runs the sweep on the server's staging directory and logs the outcome.
func (s *Server) sweepASMZipStageAtStart() {
	n, err := sweepASMZipStage(filepath.Join(s.m.dir, reportStagingDir))
	if err != nil {
		log.Printf("[asm] zip staging sweep: removed %d, error: %v", n, err)
	} else if n > 0 {
		log.Printf("[asm] zip staging sweep: removed %d leftover stage files", n)
	}
}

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
	asmZipRelease(st.path)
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
	asmZipLive.Lock()
	f, err := os.CreateTemp(root, asmZipStagePattern)
	if err != nil {
		asmZipLive.Unlock()
		return nil, fmt.Errorf("staging file: %w", err)
	}
	path := f.Name()
	asmZipLive.paths[path] = struct{}{}
	asmZipLive.Unlock()
	done := false
	defer func() {
		if !done {
			_ = f.Close()
			_ = os.Remove(path)
			asmZipRelease(path)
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
