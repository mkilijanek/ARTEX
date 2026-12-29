package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A worker from before a restart still runs, and Recover failed. An exec creates the task's entry but fails before it
// removes that worker by name (here: the task network cannot be inspected), so the entry has no worker ID. Kill must
// not answer "not found" (stopped, for the panel) while the old worker lives: it removes the worker by name, or
// returns an unconfirmed stop if Docker refuses. A successful Recover retry does not change that: it skips the task,
// which is served.
func TestKillRemovesAnUnrecordedWorkerByName(t *testing.T) {
	for _, removalFails := range []bool{false, true} {
		name := "removed"
		if removalFails {
			name = "removal refused"
		}
		t.Run(name, func(t *testing.T) {
			_, d := newRace(t)
			rec := httptest.NewRecorder()
			d.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/containers/create?name=artex-worker-8", nil))
			var created struct{ Id string }
			_ = json.NewDecoder(rec.Body).Decode(&created)
			old := created.Id
			var listOK, netFails, deleteFails atomic.Bool
			netFails.Store(true)
			deleteFails.Store(removalFails)
			b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/containers/json":
					if !listOK.Load() {
						http.Error(w, "engine error", http.StatusInternalServerError)
						return
					}
					_ = json.NewEncoder(w).Encode([]map[string]any{{"Id": old, "State": "running", "Labels": map[string]string{
						LabelManagedBy: ManagedByRunner, LabelTask: "8", LabelComponent: ComponentWorker}}})
				case netFails.Load() && strings.HasPrefix(r.URL.Path, "/networks/"):
					http.Error(w, "engine error", http.StatusInternalServerError)
				case deleteFails.Load() && r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/artex-worker-8"):
					http.Error(w, "engine error", http.StatusInternalServerError)
				default:
					d.ServeHTTP(w, r)
				}
			}))
			b.cfg.WorkspaceRoot, b.cfg.AuditRoot = t.TempDir(), t.TempDir()
			if _, err := b.Recover(t.Context()); err == nil {
				t.Fatal("recover succeeded: want a failed recovery")
			}
			if _, err := raceExec(t.Context(), b, "8", "victim"); err == nil {
				t.Fatal("the exec succeeded without its task network")
			}
			if b.tasks["8"] == nil || b.tasks["8"].workerID != "" || !d.alive(old) {
				t.Fatalf("want a served task with no worker ID and the old worker alive: %+v, alive %v", b.tasks["8"], d.alive(old))
			}
			check := func(when string, wantRemoved bool) {
				t.Helper()
				err := b.Kill(t.Context(), "8")
				if stopped(err) && d.alive(old) {
					t.Fatalf("%s: Kill returned %v while the old worker %s runs", when, err, old)
				}
				if err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrDockerUnavailable) {
					t.Fatalf("%s: Kill returned %v: want an unconfirmed stop of the ErrDockerUnavailable class", when, err)
				}
				if wantRemoved && (err != nil || d.alive(old)) {
					t.Fatalf("%s: Kill returned %v, old worker alive %v: want it removed by name", when, err, d.alive(old))
				}
			}
			check("during the incomplete recovery", !removalFails)
			listOK.Store(true)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan struct{})
			go func() { defer close(done); b.RetryRecover(ctx, time.Millisecond, 10*time.Millisecond) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the retry did not complete the recovery")
			}
			check("after a successful retry", false)
			if removalFails {
				deleteFails.Store(false)
				if err := b.Kill(t.Context(), "8"); err != nil || d.alive(old) {
					t.Fatalf("Kill once Docker removes: %v, old worker alive %v", err, d.alive(old))
				}
			}
			if err := b.Kill(t.Context(), "8"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("Kill with no worker left: %v, want not found", err)
			}
		})
	}
}
