package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// recoverDocker models a host after a reboot: the runner's worker and proxy containers exist
// but are stopped, and Docker refuses an exec in a stopped container (409), as the real engine does.
type recoverDocker struct {
	mu        sync.Mutex
	running   map[string]bool
	startFail map[string]bool // container ids whose start fails
	calls     []string
}

func (d *recoverDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, r.Method+" "+p)
	switch {
	case r.Method == http.MethodGet && p == "/containers/json":
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"Id": "worker-old", "State": "exited", "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "task-1", LabelComponent: ComponentWorker}},
			{"Id": "proxy-old", "State": "exited", "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "task-1", LabelComponent: ComponentProxy}},
		})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": strings.Contains(p, "artex-task-"), "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "task-1"}})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/networks/"):
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodPost && p == "/containers/create":
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": r.URL.Query().Get("name") + "-new"})
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/start") && strings.HasPrefix(p, "/containers/"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/start")
		if d.startFail[id] {
			http.Error(w, `{"message":"cannot start"}`, http.StatusInternalServerError)
			return
		}
		d.running[id] = true
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/exec"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/exec")
		if !d.running[id] {
			http.Error(w, `{"message":"container `+id+` is not running"}`, http.StatusConflict)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/"):
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/exec/"):
		_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 0, "Running": false})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func recoveredBackend(t *testing.T, d *recoverDocker) *DockerBackend {
	t.Helper()
	b := newFakeDockerBackend(t, d)
	b.cfg.WorkspaceRoot = t.TempDir()
	b.cfg.AuditRoot = t.TempDir()
	if n, err := b.Recover(context.Background()); err != nil || n != 1 {
		t.Fatalf("recover: %d %v", n, err)
	}
	return b
}

var recoverExecReq = ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, Workdir: "/workspace", ScopeDomains: []string{"example.com"}}

// Issue 621: the first exec after Recover of a stopped worker starts it instead of failing with 409.
func TestExecAfterRecoverStartsTheStoppedWorker(t *testing.T) {
	d := &recoverDocker{running: map[string]bool{}}
	b := recoveredBackend(t, d)
	if _, err := b.Exec(context.Background(), "task-1", recoverExecReq); err != nil {
		t.Fatalf("first exec after recovering a stopped worker: %v", err)
	}
	if !d.running["worker-old"] {
		t.Fatal("the recovered worker was not started")
	}
}

// A recovered worker that cannot be started is removed and recreated in the same call.
func TestExecAfterRecoverRecreatesAWorkerThatCannotStart(t *testing.T) {
	d := &recoverDocker{running: map[string]bool{}, startFail: map[string]bool{"worker-old": true}}
	b := recoveredBackend(t, d)
	if _, err := b.Exec(context.Background(), "task-1", recoverExecReq); err != nil {
		t.Fatalf("first exec: %v", err)
	}
	tc := b.tasks["task-1"]
	if tc.workerID != "artex-worker-task-1-new" || !d.running[tc.workerID] {
		t.Fatalf("worker not recreated: %q", tc.workerID)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	removed := false
	for _, c := range d.calls {
		removed = removed || c == "DELETE /containers/worker-old"
	}
	if !removed {
		t.Fatal("the worker that could not start was not removed")
	}
}
