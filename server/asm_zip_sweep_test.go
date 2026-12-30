package server

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// Tests of the sweep of leftover run-files ZIP stage files (issue 603).

func writeSweepFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertExists(t *testing.T, path string, want bool) {
	t.Helper()
	_, err := os.Lstat(path)
	if got := err == nil; got != want {
		t.Errorf("%s exists = %v, want %v (err %v)", path, got, want, err)
	}
}

// A stage file a killed process left is removed.
func TestASMZipSweepRemovesLeftover(t *testing.T) {
	root := t.TempDir()
	left := filepath.Join(root, "asm-zip-123456789.zip")
	writeSweepFile(t, left)
	n, err := sweepASMZipStage(root)
	if err != nil || n != 1 {
		t.Fatalf("sweep = %d, %v; want 1, nil", n, err)
	}
	assertExists(t, left, false)
}

// A missing staging directory is not an error.
func TestASMZipSweepMissingRoot(t *testing.T) {
	if n, err := sweepASMZipStage(filepath.Join(t.TempDir(), "absent")); err != nil || n != 0 {
		t.Fatalf("sweep = %d, %v", n, err)
	}
}

// Entries that are not this mechanism's stage files are left alone: the task report export's directories and their
// content, a directory with a stage-file name, and names the pattern does not produce.
func TestASMZipSweepLeavesOthers(t *testing.T) {
	root := t.TempDir()
	exp := filepath.Join(root, "export-42")
	if err := os.Mkdir(exp, 0o700); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(exp, "asm-zip-1.zip")
	writeSweepFile(t, inner)
	dirNamed := filepath.Join(root, "asm-zip-2.zip")
	if err := os.Mkdir(dirNamed, 0o700); err != nil {
		t.Fatal(err)
	}
	var others []string
	for _, n := range []string{"other.txt", "asm-zip-1.zip.part", "asm-zip-.zip", "asm-zip-12a.zip", "xasm-zip-3.zip", "asm-zip-4.zipx", "export-1.zip"} {
		p := filepath.Join(root, n)
		writeSweepFile(t, p)
		others = append(others, p)
	}
	n, err := sweepASMZipStage(root)
	if err != nil || n != 0 {
		t.Fatalf("sweep = %d, %v; want 0, nil", n, err)
	}
	for _, p := range append(others, exp, inner, dirNamed) {
		assertExists(t, p, true)
	}
}

// A symbolic link is never followed: a link with a stage-file name is not removed and its target is untouched, and a
// staging path that is itself a link is not swept at all.
func TestASMZipSweepNoSymlinks(t *testing.T) {
	outside := t.TempDir()
	target := filepath.Join(outside, "asm-zip-7.zip")
	writeSweepFile(t, target)
	root := t.TempDir()
	link := filepath.Join(root, "asm-zip-8.zip")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if n, err := sweepASMZipStage(root); err != nil || n != 0 {
		t.Fatalf("sweep = %d, %v; want 0, nil", n, err)
	}
	assertExists(t, link, true)
	assertExists(t, target, true)

	// The staging path is a link to a directory that holds a stage-file name.
	linkedRoot := filepath.Join(t.TempDir(), "export-staging")
	if err := os.Symlink(outside, linkedRoot); err != nil {
		t.Fatal(err)
	}
	if n, err := sweepASMZipStage(linkedRoot); err == nil || n != 0 {
		t.Fatalf("sweep of a linked root = %d, %v; want 0 and an error", n, err)
	}
	assertExists(t, target, true)
}

// A stage file that a live build holds is kept, and the build still serves the archive and removes its file.
func TestASMZipSweepKeepsLiveExport(t *testing.T) {
	e := newASMZipEnv(t, "sweep-live", asmZipSampleFiles)
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	asmZipHook = func(point string) error {
		if point == "read" {
			once.Do(func() { close(entered); <-release })
		}
		return nil
	}
	t.Cleanup(func() { asmZipHook = nil })
	leftover := filepath.Join(e.staging, "asm-zip-1.zip")
	got := make(chan int, 1)
	go func() { got <- e.get(context.Background(), e.rbase+"/artifacts.zip", e.token).Code }()
	<-entered
	writeSweepFile(t, leftover)
	if e.stagedNow() != 2 {
		t.Fatalf("staging holds %d entries, want the live file and the leftover", e.stagedNow())
	}
	n, err := sweepASMZipStage(e.staging)
	if err != nil || n != 1 {
		t.Fatalf("sweep = %d, %v; want 1, nil", n, err)
	}
	assertExists(t, leftover, false)
	if e.stagedNow() != 1 {
		t.Fatalf("the live stage file is gone: staging holds %d entries", e.stagedNow())
	}
	close(release)
	if c := <-got; c != 200 {
		t.Fatalf("request = %d", c)
	}
	e.assertNoStaging()
	asmZipLive.Lock()
	live := len(asmZipLive.paths)
	asmZipLive.Unlock()
	if live != 0 {
		t.Errorf("%d stage files still registered as live", live)
	}
}

// New runs the sweep before it returns, so a server started on a data directory with a leftover removes it.
func TestASMZipSweepAtStart(t *testing.T) {
	dir := t.TempDir()
	staging := filepath.Join(dir, reportStagingDir)
	if err := os.MkdirAll(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(staging, "asm-zip-99.zip")
	writeSweepFile(t, left)
	keep := filepath.Join(staging, "export-1")
	if err := os.Mkdir(keep, 0o700); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(dir, "", testDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.archiveWG.Wait()
	<-s.side.done
	s.startWG.Wait()
	assertExists(t, left, false)
	assertExists(t, keep, true)
}
