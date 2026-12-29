package sandbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Startup Recover fails: the runner serves, but Kill and Delete of a task it does not know cannot confirm that no
// container of it runs, so they answer an unconfirmed stop (409, a failed stop for the panel), never "not found".
// A task served meanwhile keeps its own containers when a retry succeeds, and "not found" is back for unknown tasks.
func TestKillAndDeleteOfAnUnknownTaskAreUnconfirmedUntilRecoverSucceeds(t *testing.T) {
	d := &recoverDocker{running: map[string]bool{}}
	var listFails atomic.Bool
	listFails.Store(true)
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if listFails.Load() && r.Method == http.MethodGet && r.URL.Path == "/containers/json" {
			http.Error(w, "engine error", http.StatusInternalServerError)
			return
		}
		d.ServeHTTP(w, r)
	}))
	b.cfg.WorkspaceRoot, b.cfg.AuditRoot = t.TempDir(), t.TempDir()
	if _, err := b.Recover(t.Context()); err == nil || !b.RecoveryIncomplete() {
		t.Fatalf("recover: %v, incomplete %v: want a failed recovery", err, b.RecoveryIncomplete())
	}
	for name, stop := range map[string]func(context.Context, string) error{"Kill": b.Kill, "Delete": b.Delete} {
		err := stop(t.Context(), "task-9")
		if err == nil || errors.Is(err, ErrNotFound) || !errors.Is(err, ErrDockerUnavailable) {
			t.Fatalf("%s of an unknown task during an incomplete recovery: %v", name, err)
		}
		rec := httptest.NewRecorder()
		(&RunnerServer{}).writeBackendErr(rec, err)
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s: the runner answers %d, want 409", name, rec.Code)
		}
	}

	// task-1 is served before the retry: the retry must not replace its worker with the listed one from before.
	if _, err := b.Exec(t.Context(), "task-1", recoverExecReq); err != nil {
		t.Fatalf("exec during an incomplete recovery: %v", err)
	}
	served := b.tasks["task-1"].workerID
	listFails.Store(false)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); b.RetryRecover(ctx, time.Millisecond, 10*time.Millisecond) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the retry did not complete the recovery")
	}
	if b.RecoveryIncomplete() {
		t.Fatal("the recovery is still incomplete after a successful retry")
	}
	b.mu.Lock()
	got := b.tasks["task-1"].workerID
	b.mu.Unlock()
	if got != served || served == "" || served == "worker-old" {
		t.Fatalf("worker of the served task: %q, want %q (not the listed worker-old)", got, served)
	}
	for name, stop := range map[string]func(context.Context, string) error{"Kill": b.Kill, "Delete": b.Delete} {
		if err := stop(t.Context(), "task-9"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s of an unknown task after the recovery: %v, want not found", name, err)
		}
	}
	if err := b.Kill(t.Context(), "task-1"); err != nil {
		t.Fatalf("Kill of the served task: %v", err)
	}
}
