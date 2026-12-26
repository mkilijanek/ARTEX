package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// stateDocker is a fake Docker Engine that keeps container state, modelling a rebooted host:
// containers listed by Recover may be exited, start answers 304 for a running container, and
// an exec in a stopped container is rejected with 409, as the real engine does.
type stateDocker struct {
	mu      sync.Mutex
	running map[string]bool              // container ID -> running
	labels  map[string]map[string]string // container ID -> labels
	calls   []string
	nextID  int
}

func (f *stateDocker) add(id, component string, running bool) {
	f.running[id] = running
	f.labels[id] = map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1", LabelComponent: component}
}

func (f *stateDocker) count(call string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == call {
			n++
		}
	}
	return n
}

func (f *stateDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+p)
	switch {
	case r.Method == http.MethodGet && p == "/containers/json":
		type entry struct {
			ID     string            `json:"Id"`
			Labels map[string]string `json:"Labels"`
			State  string            `json:"State"`
		}
		var list []entry
		for id, run := range f.running {
			state := "exited"
			if run {
				state = "running"
			}
			list = append(list, entry{ID: id, Labels: f.labels[id], State: state})
		}
		_ = json.NewEncoder(w).Encode(list)
	case r.Method == http.MethodPost && p == "/containers/create":
		f.nextID++
		id := fmt.Sprintf("created-%d", f.nextID)
		f.running[id] = false
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": id})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/start")
		run, ok := f.running[id]
		switch {
		case !ok:
			w.WriteHeader(http.StatusNotFound)
		case run:
			w.WriteHeader(http.StatusNotModified)
		default:
			f.running[id] = true
			w.WriteHeader(http.StatusNoContent)
		}
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/exec")
		if !f.running[id] {
			w.WriteHeader(http.StatusConflict)
			_, _ = fmt.Fprintf(w, `{"message":"container %s is not running"}`, id)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		delete(f.running, strings.TrimPrefix(p, "/containers/"))
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/start"):
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/exec/"):
		_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 0, "Running": false})
	case r.Method == http.MethodGet && p == "/networks/artex-task-t1":
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1"}})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": false})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/networks/") && strings.HasSuffix(p, "/connect"):
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newRecoveredBackend(t *testing.T, workerRunning, proxyRunning bool) (*DockerBackend, *stateDocker) {
	t.Helper()
	f := &stateDocker{running: map[string]bool{}, labels: map[string]map[string]string{}}
	f.add("worker-old", ComponentWorker, workerRunning)
	f.add("proxy-old", ComponentProxy, proxyRunning)
	b := newFakeDockerBackend(t, f)
	dir := t.TempDir()
	b.cfg.WorkspaceRoot, b.cfg.HostWorkspaceRoot = dir+"/ws", dir+"/host-ws"
	b.cfg.AuditRoot, b.cfg.HostAuditRoot = dir+"/audit", dir+"/host-audit"
	n, err := b.Recover(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("Recover = %d, %v; want 1 task", n, err)
	}
	return b, f
}

// TestWSDFirstExecAfterRecoverOfStoppedWorker is the regression for #621: after a runner or
// host restart, Recover adopts the task's containers without their state or scope hash, so
// ensureTask took the slow path and never started the stopped worker; the first exec got 409.
func TestWSDFirstExecAfterRecoverOfStoppedWorker(t *testing.T) {
	ctx := context.Background()
	req := ExecRequest{Argv: []string{"true"}, TimeoutMS: 60000}

	t.Run("stopped worker is started before the first exec", func(t *testing.T) {
		b, f := newRecoveredBackend(t, false, false)
		if _, err := b.Exec(ctx, "t1", req); err != nil {
			t.Fatalf("first exec after Recover: %v", err)
		}
		if f.count("POST /containers/worker-old/start") != 1 {
			t.Fatalf("recovered worker was not started; calls: %v", f.calls)
		}
		if f.count("POST /containers/worker-old/exec") != 1 {
			t.Fatalf("exec did not run in the recovered worker; calls: %v", f.calls)
		}
	})

	t.Run("running worker is not recreated", func(t *testing.T) {
		b, f := newRecoveredBackend(t, true, true)
		if _, err := b.Exec(ctx, "t1", req); err != nil {
			t.Fatalf("first exec after Recover: %v", err)
		}
		if f.count("DELETE /containers/worker-old") != 0 || f.count("DELETE /containers/artex-worker-t1") != 0 {
			t.Fatalf("running recovered worker was removed; calls: %v", f.calls)
		}
		if got := b.tasks["t1"].workerID; got != "worker-old" {
			t.Fatalf("workerID = %q, want worker-old", got)
		}
	})

	t.Run("worker that cannot be started is recreated in the same call", func(t *testing.T) {
		b, f := newRecoveredBackend(t, false, false)
		f.mu.Lock()
		delete(f.running, "worker-old") // gone from the engine: start answers 404
		f.mu.Unlock()
		if _, err := b.Exec(ctx, "t1", req); err != nil {
			t.Fatalf("first exec after Recover: %v", err)
		}
		if got := b.tasks["t1"].workerID; got == "worker-old" || got == "" {
			t.Fatalf("workerID = %q, want a recreated worker", got)
		}
	})

	t.Run("scope change after recovery recreates the proxy", func(t *testing.T) {
		b, f := newRecoveredBackend(t, true, true)
		if _, err := b.Exec(ctx, "t1", req); err != nil {
			t.Fatalf("first exec: %v", err)
		}
		proxy := b.tasks["t1"].proxyID
		scoped := req
		scoped.ScopeDomains = []string{"example.com"}
		if _, err := b.Exec(ctx, "t1", scoped); err != nil {
			t.Fatalf("exec with new scope: %v", err)
		}
		if got := b.tasks["t1"].proxyID; got == proxy {
			t.Fatalf("proxy %q was not recreated on scope change; calls: %v", got, f.calls)
		}
		if got := b.tasks["t1"].workerID; got != "worker-old" {
			t.Fatalf("workerID = %q, want worker-old kept across the scope change", got)
		}
	})
}
