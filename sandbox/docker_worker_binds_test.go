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
