package server

import (
	"context"
	"errors"
	"log"
	"os"
	"time"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// offModeKillTimeout bounds the per-task kill of Pause and Stop in ARTEX_SANDBOX=off.
const offModeKillTimeout = 20 * time.Second

// killOffModeTask ends the processes the task's tools left running when there is no runner sandbox to kill (#940).
// Cancelling the run ends only the in-flight tool call; a process started with setsid, nohup or a double fork keeps
// running unless it is ended here.
//
//   - Tool isolation on: every tool process of the task carries the task's supplementary group, which it cannot
//     drop; `__killtask` ends exactly those, whatever their process group or environment.
//   - Tool isolation off (LAB mode only, where tools run as the server user): best effort. Processes whose initial
//     environment still holds the task's mark are ended; one started with a cleared environment survives.
//
// A failure or leftovers are logged and recorded on the task's activity, never ignored.
func (e *Engine) killOffModeTask(taskID string) {
	ctx, cancel := context.WithTimeout(context.Background(), offModeKillTimeout)
	defer cancel()
	iso := sandbox.Current()
	var err error
	if iso.On() {
		err = iso.KillTask(ctx, taskID)
	} else {
		var left int
		left, err = sandbox.KillUnisolatedTask(iso.Layout().ProcRootOr("/proc"), taskID, uint32(os.Geteuid()), os.Getpid(), sandbox.KillTaskOptions{})
		if err == nil && left > 0 {
			err = sandbox.ErrTaskProcessesLeft
		}
		if err == nil {
			return
		}
		err = errors.Join(err, errors.New("tool isolation is off: the kill is best effort, a process started with a cleared environment is not found"))
	}
	if err == nil {
		return
	}
	log.Printf("[sandbox] off mode: end the tool processes of task %s: %v", taskID, err)
	if e.m == nil {
		return
	}
	if t, ok := e.m.Task(taskID); ok && t.Store != nil {
		e.emitActivity(t, db.Activity{Kind: "system", IsError: true,
			Summary: "tool processes of this task may still be running after it was stopped (ARTEX_SANDBOX=off)", Detail: err.Error()})
	}
}
