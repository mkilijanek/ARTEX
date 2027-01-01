package server

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pgdb "github.com/mkilijanek/artex/db"
)

func archiveTestSnapshot() *pgdb.TaskArchiveSnapshot {
	return &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
}

// GHSA-378j-3gmc-33xr: the task tree is written by the worker. Packaging it must stay within the
// limits extraction enforces (otherwise the archive is committed, the task's files are removed and
// the package can never be restored), and must not let the tree's depth drive the walk's open
// directories and memory without bound.

func setArchiveLimit[T any](t *testing.T, v *T, to T) {
	t.Helper()
	old := *v
	*v = to
	t.Cleanup(func() { *v = old })
}

// makeWideTree writes `files` regular files spread over `dirs` sibling directories under the payload.
func makeWideTree(t *testing.T, payload string, dirs, files int) {
	t.Helper()
	for d := 0; d < dirs; d++ {
		dir := filepath.Join(payload, "files", "tasks", "42", fmt.Sprintf("d%d", d))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for f := 0; f < files/dirs; f++ {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d", f)), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func makeDeepTree(t *testing.T, payload string, depth int) {
	t.Helper()
	// Made relative to an open root, as a worker would (cd a; mkdir a; ...), so no absolute path
	// limit applies to the fixture either.
	dir := filepath.Join(payload, "files", "tasks", "42")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cur, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < depth; i++ {
		if err := cur.Mkdir("a", 0o700); err != nil {
			cur.Close()
			t.Fatal(err)
		}
		next, err := cur.OpenRoot("a")
		cur.Close()
		if err != nil {
			t.Fatal(err)
		}
		cur = next
	}
	f, err := cur.Create("leaf.txt")
	if err == nil {
		_, _ = f.WriteString("leaf")
		f.Close()
	}
	cur.Close()
	if err != nil {
		t.Fatal(err)
	}
}

// Every archive that packaging accepts must extract: an entry count above the extraction limit is
// refused at packaging time, before anything is committed.
func TestArchivePackagingRefusesMoreEntriesThanExtractionAccepts(t *testing.T) {
	setArchiveLimit(t, &maxArchiveFiles, 40)
	for _, tc := range []struct {
		name        string
		dirs, files int
		wantRefused bool
	}{
		{"well under", 2, 10, false},
		{"just under", 4, 28, false}, // 3 + 4 dirs + 28 files + manifest = 36
		{"just over", 4, 36, true},   // 3 + 4 + 36 + 1 = 44
		{"far over", 10, 400, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &archiveRaceFixture{base: t.TempDir()}
			f.payload = filepath.Join(f.base, "payload")
			makeWideTree(t, f.payload, tc.dirs, tc.files)
			err, content := f.pack(t) // pack extracts what it produced and fails the test if that fails
			if tc.wantRefused {
				if err == nil {
					t.Fatalf("packaging accepted a tree extraction refuses (%d bytes restored)", len(content))
				}
				if !errors.Is(err, errArchiveLimit) {
					t.Fatalf("refused for another reason: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("a tree within the limits was refused: %v", err)
			}
		})
	}
}

func TestArchivePackagingRefusesMoreBytesThanExtractionAccepts(t *testing.T) {
	setArchiveLimit(t, &maxArchiveBytes, 64)
	f := &archiveRaceFixture{base: t.TempDir()}
	f.payload = filepath.Join(f.base, "payload")
	dir := filepath.Join(f.payload, "files", "tasks", "42")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "big.bin"), []byte(strings.Repeat("z", 200)), 0o600); err != nil {
		t.Fatal(err)
	}
	err, _ := f.pack(t)
	if err == nil || !errors.Is(err, errArchiveLimit) {
		t.Fatalf("packaging accepted more bytes than extraction does: %v", err)
	}
}

func TestArchivePackagingRefusesATreeDeeperThanTheLimit(t *testing.T) {
	for _, tc := range []struct {
		depth       int
		wantRefused bool
	}{
		{1, false},
		{maxArchiveDepth - 4, false}, // files/tasks/42 + depth levels, within the limit
		{maxArchiveDepth + 1, true},
		{maxArchiveDepth * 4, true},
	} {
		t.Run(fmt.Sprint(tc.depth), func(t *testing.T) {
			f := &archiveRaceFixture{base: t.TempDir()}
			f.payload = filepath.Join(f.base, "payload")
			makeDeepTree(t, f.payload, tc.depth)
			err, content := f.pack(t)
			if tc.wantRefused {
				if err == nil {
					t.Fatalf("packaging accepted a tree %d levels deep", tc.depth)
				}
				if !errors.Is(err, errArchiveLimit) {
					t.Fatalf("refused for another reason: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("a tree %d levels deep was refused: %v", tc.depth, err)
			}
			if !strings.Contains(string(content), "leaf") {
				t.Fatal("the leaf file was not archived")
			}
		})
	}
}

// A refused package leaves the staged task files where they were, so the rollback can put them
// back: nothing is lost when the limits refuse.
func TestArchiveLimitRefusalKeepsTheStagedFiles(t *testing.T) {
	setArchiveLimit(t, &maxArchiveFiles, 5)
	dataDir := t.TempDir()
	taskFile := filepath.Join(dataDir, "tasks", "42", "keep.txt")
	if err := os.MkdirAll(filepath.Dir(taskFile), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if err := os.WriteFile(filepath.Join(filepath.Dir(taskFile), fmt.Sprintf("f%d", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(taskFile, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	stage, err := stageTaskArchiveFiles(dataDir, 1, "42", 7)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := writeTaskArchivePackage(taskArchivePath(dataDir, 1, "42"), stage.payload, nil); err == nil {
		t.Fatal("nil snapshot accepted")
	}
	_, _, _, err = writeTaskArchivePackage(taskArchivePath(dataDir, 1, "42"), stage.payload, archiveTestSnapshot())
	if !errors.Is(err, errArchiveLimit) {
		t.Fatalf("want the limit refusal, got %v", err)
	}
	if err := stage.rollback(); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(taskFile); err != nil || string(raw) != "keep me" {
		t.Fatalf("task file after the refused archive: %q %v", raw, err)
	}
	if _, err := os.Stat(taskArchivePath(dataDir, 1, "42")); !os.IsNotExist(err) {
		t.Fatalf("a refused package was left behind: %v", err)
	}
}
