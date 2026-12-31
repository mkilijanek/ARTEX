//go:build unix

package server

// Cross-subsystem security contract (#842): exports, archives and evidence x the task tree.
//
// The task tree (data/tasks/<id>) is written by agents (in required mode through the worker's bind mount), so any
// entry in it may be a symlink, a hard link or a FIFO planted to make a panel-side reader disclose a file of the panel
// (the stand-in below is a synthetic secret file next to the data directory) or hang. Every panel path that reads the
// task tree refuses such entries or leaves them out: the workspace API (read, download, list) and the task archive
// packager.
//
// Expected to PASS on RC5 (e2534c20): these readers were hardened before (GHSA-4vf8, GHSA-5qcf, #556); this is the
// cross-subsystem regression guard that keeps them hardened while the RC6 fixes land. Every reader runs under a
// deadline so a FIFO that blocks it fails the test instead of hanging the package.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	pgdb "github.com/mkilijanek/artex/db"
)

const xsubPanelSecret = "XSUB-PANEL-SECRET-not-for-agents-7d21"

// xsubBounded runs f and fails the test if it does not return within d (a reader blocked on a FIFO).
func xsubBounded(t *testing.T, what string, d time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s did not return within %s (blocked on a planted FIFO?)", what, d)
	}
}

func TestXSubPanelReadersRefuseLinksAndFIFOsInTheTaskTree(t *testing.T) {
	s := routeServer(t)
	task, err := s.m.CreateTask("xsub task tree", "synthetic", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	taskDir := filepath.Join(s.m.dir, "tasks", task.ID)
	if err := os.MkdirAll(filepath.Join(taskDir, "out"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The panel's own file, outside the task tree but on the same filesystem (a hard link needs that).
	secret := filepath.Join(s.m.dir, "xsub-panel-secret.txt")
	if err := os.WriteFile(secret, []byte(xsubPanelSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "out", "ok.txt"), []byte("ordinary task output"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(taskDir, "out", "sym.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(secret), filepath.Join(taskDir, "dirlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(secret, filepath.Join(taskDir, "out", "hard.txt")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(taskDir, "out", "fifo.txt"), 0o644); err != nil {
		t.Fatal(err)
	}

	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	get := func(route, rel string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", route+"?path="+url.QueryEscape(rel), nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		xsubBounded(t, "GET "+route+" "+rel, 10*time.Second, func() { h.ServeHTTP(w, r) })
		return w
	}
	base := "tasks/" + task.ID
	for _, route := range []string{"/api/workspace/read", "/api/workspace/download"} {
		// Legitimate use: an ordinary file of the task is served.
		if w := get(route, base+"/out/ok.txt"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ordinary task output") {
			t.Errorf("%s of an ordinary task file = %d %.200s; want 200 with its content", route, w.Code, w.Body.String())
		}
		for _, rel := range []string{"/out/sym.txt", "/out/hard.txt", "/out/fifo.txt", "/dirlink/xsub-panel-secret.txt"} {
			w := get(route, base+rel)
			if strings.Contains(w.Body.String(), xsubPanelSecret) {
				t.Errorf("%s %s disclosed the panel file through the task tree", route, rel)
			}
			if w.Code == http.StatusOK && route == "/api/workspace/download" {
				t.Errorf("%s %s = 200; want a refusal", route, rel)
			}
		}
	}
	if w := get("/api/workspace/list", base+"/out"); strings.Contains(w.Body.String(), xsubPanelSecret) || strings.Contains(w.Body.String(), s.m.dir) {
		t.Errorf("workspace list of the task tree exposes a link target: %.300s", w.Body.String())
	}

	// The task archive packager: the planted entries are refused or left out, never followed.
	pkg := filepath.Join(t.TempDir(), "xsub.tar.zst")
	var werr error
	var sum string
	xsubBounded(t, "writeTaskArchivePackage", 30*time.Second, func() {
		_, _, sum, werr = writeTaskArchivePackage(pkg, taskDir, &pgdb.TaskArchiveSnapshot{FormatVersion: 1, CreatedAt: time.Now()})
	})
	t.Logf("archive packager over the planted tree: err=%v", werr)
	if werr == nil {
		raw, err := os.ReadFile(pkg)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(xsubPanelSecret)) {
			t.Errorf("the archive package holds the panel file in clear")
		}
		dest := t.TempDir()
		if sum == "" {
			h := sha256.Sum256(raw)
			sum = hex.EncodeToString(h[:])
		}
		if err := extractTaskArchivePackage(pkg, sum, filepath.Join(dest, "x")); err != nil {
			t.Fatalf("extract the archive package: %v", err)
		}
		_ = filepath.Walk(dest, func(p string, fi os.FileInfo, err error) error {
			if err != nil || fi.IsDir() {
				return nil
			}
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				t.Errorf("the archive restores a non-regular entry: %s (%s)", p, fi.Mode())
				return nil
			}
			f, err := os.Open(p)
			if err != nil {
				return nil
			}
			defer f.Close()
			b, _ := io.ReadAll(f)
			if bytes.Contains(b, []byte(xsubPanelSecret)) {
				t.Errorf("the archive of the task tree carries the panel file as %s", p)
			}
			return nil
		})
	}
}
