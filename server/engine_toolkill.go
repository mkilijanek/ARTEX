package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// offModeKillTimeout bounds the per-task kill of Pause and Stop in ARTEX_SANDBOX=off.
const offModeKillTimeout = 20 * time.Second

// StopState is what Pause, Stop and delete can say about the processes a task's tools left running (#940).
type StopState string

const (
	// StopConfirmed: a scan by the task's group found no process of the task left (tool isolation on).
	StopConfirmed StopState = "confirmed"
	// StopBestEffort: tool isolation is off (LAB mode), tools carry no group; only processes whose initial
	// environment holds the task's mark are found. Nothing marked is left, but the stop is not confirmed.
	StopBestEffort StopState = "best_effort"
	// StopNotConfirmed: processes may still run, or the scan could not be done or trusted. Never a success.
	StopNotConfirmed StopState = "not_confirmed"
	// StopNotApplicable: ARTEX_SANDBOX=required; the runner ends the task's worker container, nothing is claimed here.
	StopNotApplicable StopState = "not_applicable"
)

// ToolStop is the outcome of the per-task kill of one Pause, Stop or delete. It is reported in the log, in the task's
// activity and in the API (taskControlResult). Only StopConfirmed and StopNotApplicable claim nothing is left running.
type ToolStop struct {
	State  StopState `json:"state"`
	Detail string    `json:"detail,omitempty"`
}

// killOffModeTask ends the processes the task's tools left running when there is no runner sandbox to kill (#940).
// Cancelling the run ends only the in-flight tool call; a process started with setsid, nohup or a double fork keeps
// running unless it is ended here.
//
//   - Tool isolation on: every tool process of the task carries the task's supplementary group, which it cannot
//     drop; `__killtask` ends exactly those, whatever their process group or environment. The kill signals in
//     rounds until a scan finds none (bounded); processes left after the bound, a scan that fails, or a host that
//     cannot map the groups (C13) make the outcome StopNotConfirmed.
//   - Tool isolation off (LAB mode only, where tools run as the server user): best effort. Processes whose initial
//     environment still holds the task's mark are ended; one started with a cleared environment survives. The
//     outcome is never StopConfirmed.
//
// Every outcome is logged. With record (Pause) it is also recorded on the task's activity, a failure as an error row;
// the delete paths log only, because the task's data is removed or about to be.
func (e *Engine) killOffModeTask(taskID string, record bool) ToolStop {
	out := e.offModeKill(taskID)
	log.Printf("[sandbox] off mode: tool processes of task %s: %s %s", taskID, out.State, out.Detail)
	if record && e.m != nil {
		if t, ok := e.m.Task(taskID); ok && t.Store != nil {
			sum := "tool processes of this task ended; none left (ARTEX_SANDBOX=off)"
			switch out.State {
			case StopBestEffort:
				sum = "tool processes of this task that carry its mark were ended; the stop is NOT confirmed (tool isolation is off, ARTEX_SANDBOX=off)"
			case StopNotConfirmed:
				sum = "tool processes of this task may still be running: the stop is NOT confirmed (ARTEX_SANDBOX=off)"
			}
			e.emitActivity(t, db.Activity{Kind: "system", IsError: out.State == StopNotConfirmed, Summary: sum, Detail: out.Detail})
		}
	}
	return out
}

// offKillIsolation is the part of *sandbox.Isolation the off-mode kill uses (a fake stands in for it in tests).
type offKillIsolation interface {
	On() bool
	TaskGroupsUnmapped() bool
	KillTask(ctx context.Context, key string) error
	Layout() sandbox.Layout
}

func (e *Engine) offModeKill(taskID string) ToolStop {
	if e.offIso != nil {
		return offModeKillWith(e.offIso, taskID)
	}
	return offModeKillWith(sandbox.Current(), taskID)
}

func offModeKillWith(iso offKillIsolation, taskID string) ToolStop {
	ctx, cancel := context.WithTimeout(context.Background(), offModeKillTimeout)
	defer cancel()
	if iso.On() {
		if iso.TaskGroupsUnmapped() {
			return ToolStop{StopNotConfirmed, "check C13: the per-task groups are not mapped in this user namespace (rootless or userns-remap), so a stop by group cannot be confirmed; task tool shells are refused there"}
		}
		if err := iso.KillTask(ctx, taskID); err != nil { // processes left, or the helper failed or timed out
			return ToolStop{StopNotConfirmed, err.Error()}
		}
		return ToolStop{State: StopConfirmed}
	}
	left, err := sandbox.KillUnisolatedTask(iso.Layout().ProcRootOr("/proc"), taskID, uint32(os.Geteuid()), os.Getpid(), sandbox.KillTaskOptions{})
	switch {
	case err != nil:
		return ToolStop{StopNotConfirmed, err.Error() + "; tool isolation is off: the kill is best effort, a process started with a cleared environment is not found"}
	case left > 0:
		return ToolStop{StopNotConfirmed, fmt.Sprintf("%d marked processes left; tool isolation is off: the kill is best effort", left)}
	}
	return ToolStop{StopBestEffort, "tool isolation is off: only processes whose initial environment holds the task's mark are found; one started with a cleared environment is not"}
}
