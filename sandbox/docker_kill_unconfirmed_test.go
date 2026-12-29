package sandbox

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// Docker finishes the start of a new worker whose client has gone, so the worker runs. The runner must either remove
// it or keep its ID: Kill must not answer "not found" (which the panel takes as stopped) while the worker exists, and
// Delete must remove it.
func TestKillFindsANewWorkerWhoseStartWasCancelled(t *testing.T) {
	for _, removalFails := range []bool{false, true} {
		name := "removed"
		if removalFails {
			name = "removal fails"
		}
		t.Run(name, func(t *testing.T) {
			_, d := newRace(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			const worker = "artex-worker-7#2"
			var removals atomic.Int32
			b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				uri, _ := url.PathUnescape(r.URL.RequestURI())
				switch {
				case uri == "/containers/"+worker+"/start":
					d.ServeHTTP(httptest.NewRecorder(), r)
					_, _ = io.Copy(io.Discard, r.Body)
					cancel()
					<-r.Context().Done()
				case removalFails && r.Method == http.MethodDelete && strings.HasPrefix(uri, "/containers/"+worker) &&
					removals.Add(1) == 1:
					http.Error(w, "engine error", http.StatusInternalServerError)
				default:
					d.ServeHTTP(w, r)
				}
			}))
			b.cfg.WorkspaceRoot, b.cfg.AuditRoot = t.TempDir(), t.TempDir()
			if _, err := raceExec(ctx, b, "7", "victim"); err == nil {
				t.Fatal("the exec succeeded although its worker's start was cancelled")
			}
			if len(d.workers) != 1 || d.workers[0] != worker {
				t.Fatalf("workers %v: want the one whose start was cancelled", d.workers)
			}
			if err := b.Kill(t.Context(), "7"); errors.Is(err, ErrNotFound) && d.alive(worker) {
				t.Fatalf("Kill returned %v while %s exists", err, worker)
			}
			if err := b.Delete(t.Context(), "7"); err != nil || d.alive(worker) {
				t.Fatalf("delete: %v, worker alive: %v", err, d.alive(worker))
			}
		})
	}
}
