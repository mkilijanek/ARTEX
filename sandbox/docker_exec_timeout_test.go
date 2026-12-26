package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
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

// execCmdCapture records the Cmd of the exec create request, i.e. the wrapper's argv.
type execCmdCapture struct {
	http.Handler
	mu  sync.Mutex
	cmd []string
}

func (c *execCmdCapture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/exec") {
		var body struct{ Cmd []string }
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		r.Body = io.NopCloser(bytes.NewReader(raw))
		c.mu.Lock()
		c.cmd = body.Cmd
		c.mu.Unlock()
	}
	c.Handler.ServeHTTP(w, r)
}

// A command that returns 124 itself (GNU `timeout 1 sleep 5`, `exit 124`) inside timeout_ms is an
// ordinary exit: it is not reported as the runner's timeout and the task's container, with its
// sibling execs and background processes, stays. A timeout_ms of 0 means the wrapper's default
// 600000, not "already expired".
func TestExecOwnExit124IsNotTheRunnerTimeout(t *testing.T) {
	cases := []struct {
		name      string
		argv      []string
		timeoutMS int
		lasts     time.Duration // how long the exec stream runs, as the runner sees it
		wrapperMS string        // the timeout_ms the wrapper must receive
	}{
		{"GNU timeout 1 sleep 5", []string{"timeout", "1", "sleep", "5"}, 600000, time.Second, "600000"},
		{"exit 124", []string{"sh", "-c", "exit 124"}, 600000, 0, "600000"},
		{"exit 124, timeout_ms 0 is the default", []string{"sh", "-c", "exit 124"}, 0, 20 * time.Millisecond, "600000"},
		{"exit 124 just inside a short timeout_ms", []string{"sh", "-c", "exit 124"}, 2000, 0, "2000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeDocker{execExitCode: 124}
			capture := &execCmdCapture{Handler: slowExecStart{fakeDocker: f, d: tc.lasts}}
			b := newFakeDockerBackend(t, capture)
			seedRunningTask(b)
			resp, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: tc.argv, TimeoutMS: tc.timeoutMS, Workdir: "/workspace"})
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
			capture.mu.Lock()
			cmd := capture.cmd
			capture.mu.Unlock()
			if len(cmd) < 3 || cmd[0] != "/usr/local/bin/artex-exec-wrap" || cmd[1] != tc.wrapperMS || cmd[2] != "--" {
				t.Fatalf("wrapper argv = %q, want artex-exec-wrap %s -- ...", cmd, tc.wrapperMS)
			}
		})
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
