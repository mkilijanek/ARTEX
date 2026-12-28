package sandbox

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The worker sees its task's directory at /workspace and at the panel's path, which is the one agents are given, and
// nothing else of the host.
func TestWorkerMountsTheTaskDirAtBothPaths(t *testing.T) {
	d := &recoverDocker{running: map[string]bool{}}
	binds := map[string][]string{}
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/containers/create" {
			var spec struct{ HostConfig struct{ Binds []string } }
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
				t.Error(err)
			}
			name := r.URL.Query().Get("name")
			d.mu.Lock()
			binds[name] = spec.HostConfig.Binds
			d.mu.Unlock()
		}
		d.ServeHTTP(w, r)
	}))
	b.cfg.WorkspaceRoot, b.cfg.AuditRoot = t.TempDir(), t.TempDir()
	b.cfg.HostWorkspaceRoot = "/srv/artex/tasks"
	if _, err := b.Exec(t.Context(), "task-1", recoverExecReq); err != nil {
		t.Fatal(err)
	}
	for name, got := range binds {
		if strings.Contains(name, "worker") {
			want := []string{"/srv/artex/tasks/task-1:/workspace:rw", "/srv/artex/tasks/task-1:" + filepath.Join(b.cfg.WorkspaceRoot, "task-1") + ":rw"}
			if !slices.Equal(got, want) {
				t.Fatalf("%s mounts %v, want %v", name, got, want)
			}
			return
		}
	}
	t.Fatalf("no worker was created: %v", binds)
}

// The second mount point is the panel's path only when Docker can use it and it covers nothing the
// worker already has; otherwise the worker keeps /workspace alone, as before #777.
func TestPanelPathInWorker(t *testing.T) {
	for dir, ok := range map[string]bool{
		"/app/data/tasks/42":       true,
		"/srv/artex/tasks/task-1":  true,
		"/home/artex/data/tasks/7": true,
		"data/tasks/42":            false, // relative ARTEX_WORKSPACE_ROOT
		"./data/tasks/42":          false,
		"/app/data/../tasks/42":    false, // not clean
		"/":                        false,
		"/workspace":               false,
		"/workspace/42":            false,
		"/tmp/tasks/42":            true, // inside the worker tmpfs: Docker mounts the bind on top of it
		"/tmp":                     false,
		"/home/exec":               false,
		"/var/lib/artex/42":        false,
		"/home/exec/42":            true,
		"/home":                    false, // would cover /home/exec
		"/usr/local/bin/42":        false,
		"/etc/42":                  false,
		"/proc/42":                 false,
		"/app/da:ta/tasks/42":      false, // a colon breaks Docker's bind syntax
	} {
		if got, gotOK := panelPathInWorker(dir); gotOK != ok || (ok && got != dir) {
			t.Errorf("panelPathInWorker(%q) = %q, %v; want ok=%v", dir, got, gotOK, ok)
		}
	}
}

// An install whose runner has a relative ARTEX_WORKSPACE_ROOT keeps a worker Docker can create:
// /workspace only, exactly as before.
func TestWorkerBindsKeepOnlyWorkspaceForAnUnusableRoot(t *testing.T) {
	b := newFakeDockerBackend(t, http.NotFoundHandler())
	b.cfg.HostWorkspaceRoot = "/srv/artex/tasks"
	for _, root := range []string{"data/tasks", "/workspace", "/usr/lib"} {
		b.cfg.WorkspaceRoot = root
		got := b.workerBinds(t.Context(), "task-1")
		if want := []string{"/srv/artex/tasks/task-1:/workspace:rw"}; !slices.Equal(got, want) {
			t.Errorf("WorkspaceRoot %q: binds %v, want %v", root, got, want)
		}
	}
	b.cfg.WorkspaceRoot = "/app/data/tasks"
	got := b.workerBinds(t.Context(), "task-1")
	if want := []string{"/srv/artex/tasks/task-1:/workspace:rw", "/srv/artex/tasks/task-1:/app/data/tasks/task-1:rw"}; !slices.Equal(got, want) {
		t.Errorf("default root: binds %v, want %v", got, want)
	}
	// Both entries mount the task's own directory, never its parent or a sibling.
	for _, bind := range got {
		if src := strings.SplitN(bind, ":", 2)[0]; src != "/srv/artex/tasks/task-1" {
			t.Errorf("bind %q mounts %q, not the task's own directory", bind, src)
		}
	}
}

// Rolling out the second path never recreates a worker that already exists: a worker adopted by
// Recover is started and kept (with its old mounts), also when the task's scope changes and the
// proxy is recreated.
func TestExistingWorkerIsNotRecreatedForThePanelPath(t *testing.T) {
	d := &recoverDocker{running: map[string]bool{}}
	b := recoveredBackend(t, d)
	if _, err := b.Exec(t.Context(), "task-1", recoverExecReq); err != nil {
		t.Fatal(err)
	}
	rescoped := recoverExecReq
	rescoped.ScopeDomains = []string{"example.org"}
	if _, err := b.Exec(t.Context(), "task-1", rescoped); err != nil {
		t.Fatal(err)
	}
	if id := b.tasks["task-1"].workerID; id != "worker-old" {
		t.Fatalf("worker is %q, want the recovered worker-old", id)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	proxies := 0
	for _, name := range d.created {
		if strings.HasPrefix(name, "artex-worker-") {
			t.Fatalf("a worker was created beside the recovered one: %v", d.created)
		}
		if strings.HasPrefix(name, "artex-egress-") {
			proxies++
		}
	}
	if proxies != 2 {
		t.Fatalf("proxy created %d times, want 2 (adoption, then the scope change): %v", proxies, d.created)
	}
	for _, c := range d.calls {
		if c == "DELETE /containers/worker-old" {
			t.Fatal("the recovered worker was removed")
		}
	}
}
