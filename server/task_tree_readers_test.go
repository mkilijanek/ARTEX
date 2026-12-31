//go:build unix

package server

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// GHSA-378j-3gmc-33xr reintroduction guard. Every server-side reader of a worker-writable task
// tree is run over one synthetic tree that holds each class of entry a worker can plant: a link
// out of the tree (to a file and to a directory), a link inside it, a second name of a file outside
// it, a FIFO and an oversized file. No reader may return the canary, block, or read past its cap.
// It passes before and after the fix; it exists to fail if one of these readers goes back to
// following names.
func TestTaskTreeReadersNeverFollowWorkerPlantedEntries(t *testing.T) {
	const canary = "CANARY-PANEL-SECRET-378j"
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	tree := filepath.Join(base, "tree")
	for _, d := range []string{outside, filepath.Join(tree, "sub")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(outside, "secret.png")
	writeTreeFile(t, secret, canary)
	writeTreeFile(t, filepath.Join(tree, "sub", "own.png"), "own image")
	writeTreeFile(t, filepath.Join(tree, "big.png"), strings.Repeat("b", askOperatorMaxImage+1))
	planted := map[string]func(string) error{
		"link-out.png": func(p string) error { return os.Symlink(secret, p) },
		"link-dir":     func(p string) error { return os.Symlink(outside, p) },
		"link-in.png":  func(p string) error { return os.Symlink(filepath.Join(tree, "sub", "own.png"), p) },
		"hard.png":     func(p string) error { return os.Link(secret, p) },
		"fifo.png":     func(p string) error { return syscall.Mkfifo(p, 0o600) },
	}
	for name, mk := range planted {
		if err := mk(filepath.Join(tree, name)); err != nil {
			t.Skipf("%s unsupported here: %v", name, err)
		}
	}

	refused := []string{"link-out.png", "link-dir/secret.png", "link-in.png", "hard.png", "fifo.png"}
	readers := []struct {
		name string
		read func(rel string) ([]byte, error)
	}{
		{"workspace file manager (wsOpenFile)", func(rel string) ([]byte, error) {
			root, err := os.OpenRoot(tree)
			if err != nil {
				return nil, err
			}
			defer root.Close()
			f, _, err := wsOpenFile(root, rel)
			if err != nil {
				return nil, err
			}
			defer f.Close()
			return readAllBounded(f)
		}},
		{"ask_operator (openWorkspaceImage)", func(rel string) ([]byte, error) {
			root, err := os.OpenRoot(tree)
			if err != nil {
				return nil, err
			}
			defer root.Close()
			f, _, err := openWorkspaceImage(root, rel)
			if err != nil {
				return nil, err
			}
			defer f.Close()
			return readAllBounded(f)
		}},
	}
	for _, r := range readers {
		for _, rel := range refused {
			done := make(chan struct{})
			var got []byte
			var err error
			go func() { got, err = r.read(rel); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: %s blocked", r.name, rel)
			}
			if bytes.Contains(got, []byte(canary)) {
				t.Fatalf("%s: %s returned the canary", r.name, rel)
			}
			if err == nil {
				t.Errorf("%s: %s was opened, want a refusal", r.name, rel)
			}
		}
		if got, err := r.read("sub/own.png"); err != nil || string(got) != "own image" {
			t.Errorf("%s: a plain file of the tree: %q %v", r.name, got, err)
		}
	}
	if _, _, err := func() (any, int64, error) {
		root, err := os.OpenRoot(tree)
		if err != nil {
			return nil, 0, err
		}
		defer root.Close()
		f, n, err := openWorkspaceImage(root, "big.png")
		if f != nil {
			f.Close()
		}
		return nil, n, err
	}(); err == nil {
		t.Error("ask_operator: an image over its size cap was accepted")
	}

	// The archive packager over the same tree: links and special files are skipped, the hard-linked
	// file is skipped, nothing outside the tree lands in the package, and the walk does not block.
	payload := filepath.Join(base, "payload")
	if err := os.Rename(tree, payload); err != nil {
		t.Fatal(err)
	}
	f := &archiveRaceFixture{base: base, payload: payload}
	// Run in the test goroutine (pack may call t.Fatal); a blocked open would hang until the
	// package test timeout.
	err, content := f.pack(t)
	if err != nil {
		t.Fatalf("archive packaging: %v", err)
	}
	if bytes.Contains(content, []byte(canary)) {
		t.Fatal("archive packaging copied the canary")
	}
	if !bytes.Contains(content, []byte("own image")) {
		t.Fatal("archive packaging dropped the tree's own file")
	}
}

func writeTreeFile(t *testing.T, p, body string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readAllBounded(f *os.File) ([]byte, error) {
	return io.ReadAll(io.LimitReader(f, 64<<20))
}
