package sandbox

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// slowExecStart delays the exec stream, so the exec lasts at least d as the runner sees it.
type slowExecStart struct {
	*fakeDocker
	d time.Duration
}

func (s slowExecStart) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/exec/") && strings.HasSuffix(r.URL.Path, "/start") {
		time.Sleep(s.d)
	}
	s.fakeDocker.ServeHTTP(w, r)
}

func seedRunningTask(b *DockerBackend) {
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "net-1")
	tc.scopeHash = scopeFingerprint(nil, nil)
}

// A command that returns 124 itself (GNU `timeout 2 sleep 5`, `exit 124`) well inside timeout_ms
// is an ordinary exit: it is not reported as the runner's timeout and the task's container, with
// its sibling execs and background processes, stays.
func TestExecOwnExit124IsNotTheRunnerTimeout(t *testing.T) {
	f := &fakeDocker{execExitCode: 124}
	b := newFakeDockerBackend(t, f)
	seedRunningTask(b)
	resp, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"timeout", "2", "sleep", "5"}, TimeoutMS: 600000, Workdir: "/workspace"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.TimedOut || resp.ExitCode != 124 {
		t.Fatalf("TimedOut=%v exit=%d, want an ordinary exit 124", resp.TimedOut, resp.ExitCode)
	}
	if f.seen("DELETE /containers/") {
		t.Fatalf("the worker was removed for the command's own exit code: %v", f.calls)
	}
	if got := b.tasks["t1"].workerID; got != "worker-1" {
		t.Fatalf("worker ID = %q, want worker-1 kept", got)
	}
}

// The wrapper's timeout (124 once timeout_ms has passed) still reports a timeout and destroys the
// container, so setsid or double-forked descendants cannot outlive it.
func TestExecWrapperTimeoutStillRemovesTheWorker(t *testing.T) {
	f := &fakeDocker{execExitCode: 124}
	b := newFakeDockerBackend(t, slowExecStart{fakeDocker: f, d: 30 * time.Millisecond})
	seedRunningTask(b)
	resp, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"sleep", "600"}, TimeoutMS: 10, Workdir: "/workspace"})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.TimedOut || resp.ExitCode != 124 {
		t.Fatalf("TimedOut=%v exit=%d, want the runner timeout", resp.TimedOut, resp.ExitCode)
	}
	if !f.seen("DELETE /containers/worker-1") {
		t.Fatalf("the worker was not removed after a timeout: %v", f.calls)
	}
	if got := b.tasks["t1"].workerID; got != "" {
		t.Fatalf("worker ID = %q, want it cleared", got)
	}
}
