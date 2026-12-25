package sandbox

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Kill may report success only when the in-container kill-uid scan is proven finished with
// exit 0 (issue 620). Every unproven outcome must fall back to force-removing the worker.
func TestKillFallsBackWhenTheKillScanIsNotProvenFinished(t *testing.T) {
	old := killExecTimeout
	killExecTimeout = 100 * time.Millisecond
	t.Cleanup(func() { killExecTimeout = old })

	cases := map[string]*fakeDocker{
		"still running, exit code null": {inspectBody: `{"ExitCode":null,"Running":true}`},
		"exit code null":                {inspectBody: `{"ExitCode":null,"Running":false}`},
		"running field missing":         {inspectBody: `{"ExitCode":0}`},
		"stream cut by the deadline":    {streamReady: make(chan struct{})},
		"stream cut, docker says done":  {streamReady: make(chan struct{}), inspectBody: `{"ExitCode":0,"Running":false}`},
		"inspect HTTP 500":              {inspectCode: http.StatusInternalServerError, inspectBody: `{"ExitCode":0,"Running":false}`},
		"inspect not JSON":              {inspectBody: `not json`},
		"kill-uid exited 1":             {execExitCode: 1},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			b := newFakeDockerBackend(t, f)
			tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
			if err := b.Kill(context.Background(), "t1"); err != nil {
				t.Fatalf("Kill: %v", err)
			}
			if !f.seen("DELETE /containers/worker-1") {
				t.Fatal("Kill reported success without proof and without force-removing the worker")
			}
			if tc.workerID != "" {
				t.Fatalf("workerID kept after a proven removal: %q", tc.workerID)
			}
		})
	}
}

// The proven path keeps the worker (and /workspace) for the next exec.
func TestKillKeepsTheWorkerWhenTheScanIsProvenFinished(t *testing.T) {
	f := &fakeDocker{inspectBody: `{"ExitCode":0,"Running":false}`}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	if err := b.Kill(context.Background(), "t1"); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	if f.seen("DELETE /containers/worker-1") || tc.workerID != "worker-1" {
		t.Fatalf("a proven kill removed the worker (workerID %q)", tc.workerID)
	}
}

// cancelOnInspect cancels the caller's context when the exec inspect arrives, i.e. after the
// kill scan's stream ended: the request is gone while Kill still has to prove the outcome.
type cancelOnInspect struct {
	*fakeDocker
	cancel context.CancelFunc
}

func (c cancelOnInspect) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/exec/") {
		c.cancel()
	}
	c.fakeDocker.ServeHTTP(w, r)
}

// A request cancelled after the scan finished must not turn the proof into a force-remove (or
// a silent success): the inspect runs on a detached, bounded context.
func TestKillProvesTheScanAfterTheRequestIsCancelled(t *testing.T) {
	f := &fakeDocker{inspectBody: `{"ExitCode":0,"Running":false}`}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := newFakeDockerBackend(t, cancelOnInspect{f, cancel})
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	if err := b.Kill(ctx, "t1"); err != nil {
		t.Fatalf("Kill: %v", err)
	}
	if ctx.Err() == nil {
		t.Fatal("the request context was not cancelled during the inspect")
	}
	if f.seen("DELETE /containers/worker-1") || tc.workerID != "worker-1" {
		t.Fatalf("the proof was lost to the cancelled request (workerID %q)", tc.workerID)
	}
}
