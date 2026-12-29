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
	"time"
)

// failing answers 500 to the matching requests while on() holds, and passes everything else to the engine.
func failing(t *testing.T, d *raceDocker, on func(r *http.Request) bool) *DockerBackend {
	t.Helper()
	b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if on(r) {
			http.Error(w, "engine error", http.StatusInternalServerError)
			return
		}
		d.ServeHTTP(w, r)
	}))
	b.cfg.WorkspaceRoot, b.cfg.AuditRoot = t.TempDir(), t.TempDir()
	return b
}

// stopped reports whether the panel takes the result of a Kill as "the task's commands are stopped".
func stopped(err error) bool { return err == nil || errors.Is(err, ErrNotFound) }

// An exec is cancelled while its start request is at Docker, and removing the worker fails. The exec has returned, but
// Docker can still start its command: a later successful Kill must not leave that open.
func TestKillAfterAnExecWhoseWorkerCouldNotBeRemoved(t *testing.T) {
	_, d := newRace(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var removals atomic.Int32
	b := failing(t, d, func(r *http.Request) bool {
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/artex-worker-7#") {
			return removals.Add(1) == 1
		}
		return false
	})
	release := make(chan struct{})
	d.hook = func(e string) {
		if e == "start hang-victim" {
			cancel()
			<-release // Docker handles the request late; it does so although its client is gone
		}
	}
	if _, err := raceExec(ctx, b, "7", "hang-victim"); err == nil || removals.Load() != 1 {
		t.Fatalf("error %v, %d removals: want a cancelled exec whose worker was not removed", err, removals.Load())
	}
	err := b.Kill(t.Context(), "7")
	close(release)
	for n := 0; n == 0; time.Sleep(time.Millisecond) {
		d.mu.Lock()
		n = d.startReqs["hang-victim"]
		d.mu.Unlock()
	}
	if ran := d.ran["hang-victim"]; stopped(err) && len(ran) > 0 {
		t.Fatalf("Kill returned %v, and then the command started in %v", err, ran)
	}
}

// Docker neither starts nor removes the worker for a moment. A command of another intent runs in it: Kill must not
// report the task as stopped because the runner has forgotten the worker.
func TestKillFindsAWorkerThatCouldNotBeStartedOrRemoved(t *testing.T) {
	_, d := newRace(t)
	var broken atomic.Bool
	b := failing(t, d, func(r *http.Request) bool {
		isStart := r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start") && strings.HasPrefix(r.URL.Path, "/containers/")
		return broken.Load() && strings.Contains(r.URL.Path, "artex-worker-7") && (isStart || r.Method == http.MethodDelete)
	})
	sibling := make(chan struct{})
	go func() { defer close(sibling); _, _ = raceExec(t.Context(), b, "7", "hang") }()
	<-d.hanging
	broken.Store(true)
	if _, err := raceExec(t.Context(), b, "7", "victim"); err == nil {
		t.Fatal("the exec succeeded without a worker")
	}
	broken.Store(false)
	err := b.Kill(t.Context(), "7")
	if stopped(err) && d.alive(d.workers[0]) {
		t.Errorf("Kill returned %v, and the sibling's command still runs in %s", err, d.workers[0])
		d.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodDelete, "/containers/"+url.PathEscape(d.workers[0]), nil))
	}
	<-sibling
}

// Docker finishes a create or start request whose client is gone. The runner then never learns the ID, or drops it, and
// Delete has to find the container by its name.
func TestDeleteRemovesContainersOfACancelledExec(t *testing.T) {
	for _, at := range []string{"/containers/create?name=artex-egress-retest-7", "/containers/create?name=artex-worker-retest-7",
		"/containers/artex-egress-retest-7#1/start", "/containers/artex-worker-retest-7#2/start"} {
		t.Run(at, func(t *testing.T) {
			_, d := newRace(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			b := newFakeDockerBackend(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if uri, _ := url.PathUnescape(r.URL.RequestURI()); uri != at {
					d.ServeHTTP(w, r)
					return
				}
				d.ServeHTTP(httptest.NewRecorder(), r)
				_, _ = io.Copy(io.Discard, r.Body)
				cancel()
				<-r.Context().Done()
			}))
			b.cfg.WorkspaceRoot, b.cfg.AuditRoot = t.TempDir(), t.TempDir()
			if _, err := raceExec(ctx, b, "retest-7", "victim"); err == nil || len(d.containers) == 0 {
				t.Fatalf("error %v, containers %v: want a cancelled exec that left one", err, d.names)
			}
			if err := b.Delete(t.Context(), "retest-7"); err != nil || len(d.containers) != 0 || b.WorkerCount() != 0 {
				t.Fatalf("delete: %v, containers left: %v", err, d.names)
			}
		})
	}
}
