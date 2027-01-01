package server

import (
	"context"
	"encoding/json"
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
	// StopNoneFound: the last two scans found no process of the task. This is best effort and NOT a confirmation: a
	// walk of /proc is not atomic, so a chain that forks and lets the parent exit can be missed. Without tool
	// isolation (LAB mode) only processes whose initial environment holds the task's mark are seen at all.
	StopNoneFound StopState = "none_found"
	// StopNotConfirmed: processes may still run, or the scan could not be done or trusted. Never a success.
	StopNotConfirmed StopState = "not_confirmed"
	// StopNotApplicable: ARTEX_SANDBOX=required; the runner ends the task's worker container, nothing is claimed here.
	StopNotApplicable StopState = "not_applicable"
)

// ToolStop is the outcome of the per-task kill of one Pause, Stop, delete or archive. It is reported in the log, the
// API, and the task's activity (pause) or the audit log (delete, archive). There is deliberately no "confirmed" state:
// ARTEX_SANDBOX=off has no atomic way to end and count a task's processes, so no outcome claims that none is running.
type ToolStop struct {
	State  StopState `json:"state"`
	Detail string    `json:"detail,omitempty"`
}

const (
	noneFoundIsolated = "best-effort, non-atomic /proc scan: no process with the task's group was found; one that forks while the scan runs can be missed, so this is not a confirmation"
	noneFoundLAB      = "tool isolation is off: only processes whose initial environment holds the task's mark are found (one started with a cleared environment is not), and the /proc scan is not atomic; this is not a confirmation"
)

// summary is the fixed sentence for people (activity, archive warning, chat); it never carries the detail. Empty in
// required mode, which claims nothing here.
func (s ToolStop) summary() string {
	switch s.State {
	case StopNoneFound:
		return "Tool processes of this task: none found by a best-effort scan, which is not a confirmation (ARTEX_SANDBOX=off)."
	case StopNotConfirmed:
		return "Tool processes of this task may still be running: the stop is NOT confirmed (ARTEX_SANDBOX=off)."
	}
	return ""
}

// The delete and archive paths remove the task's activity with the task, so their outcome is kept in a bounded list
// in the settings table (no schema change) and in the server log.
const (
	toolStopAuditSetting = "task_tool_stop_audit"
	toolStopAuditMax     = 200
)

func (s *Server) auditToolStop(operator, action, taskID string, stop ToolStop) {
	if stop.State == StopNotApplicable {
		return
	}
	ev := map[string]any{"action": action, "task": taskID, "state": stop.State, "detail": stop.Detail,
		"by": operator, "at": time.Now().UTC().Format(time.RFC3339)}
	raw, _ := json.Marshal(ev)
	log.Printf("[sandbox] [audit] task tool stop %s", raw)
	if s.m == nil || s.m.pg == nil {
		return
	}
	err := s.m.pg.UpdateSettingLocked(toolStopAuditSetting, func(old string, ok bool) (string, error) {
		var list []map[string]any
		if ok {
			_ = json.Unmarshal([]byte(old), &list) // an unreadable list starts over; the log keeps every entry
		}
		list = append(list, ev)
		if len(list) > toolStopAuditMax {
			list = list[len(list)-toolStopAuditMax:]
		}
		b, err := json.Marshal(list)
		return string(b), err
	})
	if err != nil {
		log.Printf("[sandbox] [audit] ERROR: the tool stop of %s task %s was not stored: %v", action, taskID, err)
	}
}

// killOffModeTask ends the processes the task's tools left running when there is no runner sandbox to kill (#940).
// Cancelling the run ends only the in-flight tool call; a process started with setsid, nohup or a double fork keeps
// running unless it is ended here.
//
//   - Tool isolation on: every tool process of the task carries the task's supplementary group, which it cannot
//     drop; `__killtask` ends those it sees, whatever their process group or environment. It runs all its rounds
//     and a double scan. Finding none is StopNoneFound; processes left, a scan that fails, or a host that cannot
//     map the groups (C13: rootless, userns-remap) make the outcome StopNotConfirmed.
//   - Tool isolation off (LAB mode only, where tools run as the server user): processes whose initial environment
//     still holds the task's mark are ended; one started with a cleared environment survives.
//
// Coverage of the other process kinds (MCP stdio, script and command tools, interactive shells, SDK background
// tools) is by refusal, not by this kill: #794 withholds them from task-bound runs outside required mode. The same
// refusal includes Bash, so no production tool process carries the group today; the group and the kill are defence
// in depth. There is no spawn barrier: a relaxation of that refusal would need one, and an atomic mechanism.
//
// Every outcome is logged. With record (Pause) it is also recorded on the task's activity, a failure as an error row.
// The delete and archive callers record it in the audit log (auditToolStop), because the activity goes with the task.
func (e *Engine) killOffModeTask(taskID string, record bool) ToolStop {
	out := e.offModeKill(taskID)
	log.Printf("[sandbox] off mode: tool processes of task %s: %s %s", taskID, out.State, out.Detail)
	if record && e.m != nil {
		if t, ok := e.m.Task(taskID); ok && t.Store != nil {
			e.emitActivity(t, db.Activity{Kind: "system", IsError: out.State == StopNotConfirmed, Summary: out.summary(), Detail: out.Detail})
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
		return ToolStop{StopNoneFound, noneFoundIsolated}
	}
	left, err := sandbox.KillUnisolatedTask(iso.Layout().ProcRootOr("/proc"), taskID, uint32(os.Geteuid()), os.Getpid(), sandbox.KillTaskOptions{})
	switch {
	case err != nil:
		return ToolStop{StopNotConfirmed, err.Error() + "; tool isolation is off: the kill is best effort, a process started with a cleared environment is not found"}
	case left > 0:
		return ToolStop{StopNotConfirmed, fmt.Sprintf("%d marked processes left; tool isolation is off: the kill is best effort", left)}
	}
	return ToolStop{StopNoneFound, noneFoundLAB}
}
