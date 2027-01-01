package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mkilijanek/artex/agent"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/sandbox"
)

// #940: what Pause, Stop and delete report about a task's tool processes. Only a scan by the task's group that found
// nothing is "confirmed"; everything that cannot be confirmed says so.

type fakeOffIso struct {
	on, unmapped bool
	err          error
	called       int
	proc         string
}

func (f *fakeOffIso) On() bool                 { return f.on }
func (f *fakeOffIso) TaskGroupsUnmapped() bool { return f.unmapped }
func (f *fakeOffIso) Layout() sandbox.Layout   { return sandbox.Layout{ProcRoot: f.proc} }
func (f *fakeOffIso) KillTask(context.Context, string) error {
	f.called++
	return f.err
}

func TestToolStopStates(t *testing.T) {
	left := fmt.Errorf("task 5: %w (3 processes left)", sandbox.ErrTaskProcessesLeft)
	for name, tc := range map[string]struct {
		iso      *fakeOffIso
		want     StopState
		contains string
		called   int
	}{
		"nothing left":                         {&fakeOffIso{on: true}, StopConfirmed, "", 1},
		"processes left":                       {&fakeOffIso{on: true, err: left}, StopNotConfirmed, "processes left", 1},
		"helper failed":                        {&fakeOffIso{on: true, err: errors.New("start helper: boom")}, StopNotConfirmed, "boom", 1},
		"helper timed out":                     {&fakeOffIso{on: true, err: context.DeadlineExceeded}, StopNotConfirmed, "deadline", 1},
		"groups not mapped":                    {&fakeOffIso{on: true, unmapped: true}, StopNotConfirmed, "C13", 0},
		"isolation off, LAB, /proc unreadable": {&fakeOffIso{proc: "/nonexistent-proc"}, StopNotConfirmed, "list processes", 0},
	} {
		got := offModeKillWith(tc.iso, "5")
		if got.State != tc.want || !strings.Contains(got.Detail, tc.contains) || tc.iso.called != tc.called {
			t.Errorf("%s: %+v (KillTask called %d times), want state %s containing %q, %d calls", name, got, tc.iso.called, tc.want, tc.contains, tc.called)
		}
	}
}

// Isolation off (LAB) never reports a confirmed stop, even when the mark scan finds nothing.
func TestToolStopLabIsBestEffortNeverConfirmed(t *testing.T) {
	if got := offModeKillWith(&fakeOffIso{proc: t.TempDir()}, "31"); got.State != StopBestEffort || got.Detail == "" {
		t.Fatalf("isolation off, no marked process: %+v, want best_effort with a reason, not confirmed", got)
	}
}

// Required mode is untouched: it claims nothing (the runner ends the container).
func TestToolStopRequiredModeClaimsNothing(t *testing.T) {
	sandbox.Set(nil)
	e := NewEngine(nil)
	e.SetSandbox(nil, sandbox.ModeRequired, "")
	if got := e.Pause("32", agent.AbortPausedByUser); got.State != StopNotApplicable || got.Detail != "" {
		t.Fatalf("Pause in required mode: %+v, want not_applicable", got)
	}
}

func TestTaskControlResultCarriesToolStop(t *testing.T) {
	out := taskControlResult{ID: "5", Paused: true, Status: "paused", ToolStop: &ToolStop{State: StopNotConfirmed, Detail: "2 processes left"}}
	b, _ := json.Marshal(out)
	if !strings.Contains(string(b), `"tool_stop":{"state":"not_confirmed","detail":"2 processes left"}`) {
		t.Fatalf("json %s", b)
	}
	b, _ = json.Marshal(taskControlResult{ID: "5", Status: "running"})
	if strings.Contains(string(b), "tool_stop") {
		t.Fatalf("resume must not carry a stop outcome: %s", b)
	}
}
