package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mkilijanek/artex/agent"
)

// engineCloseTimeout bounds how long Manager.Close waits for the task routines of its engines. Every routine watches
// its context, so this is reached only by a run that ignores cancellation.
const engineCloseTimeout = 15 * time.Second

func (e *Engine) closing() bool { return e.closed.Load() }

// Close stops the task routines (planner, worker and deadline loops, and the detached chat runs of an intent) and
// waits for them, so that the caller can close the database and the data directory behind them. It is the process
// shutting down, not a task operation: nothing is paused, deleted or marked finished, and an interrupted intent goes
// back to the frontier, so the next start resumes the tasks. Run, the deadline coordinator and detached runs are
// refused from here on. An error names the tasks whose routines were still running after timeout.
func (e *Engine) Close(timeout time.Duration) error {
	// Under deleteMu: every registration holds it for reading, so none can add to a WaitGroup after this.
	e.deleteMu.Lock()
	e.closed.Store(true)
	e.deleteMu.Unlock()

	e.execMu.Lock()
	for _, cancel := range e.execCancel {
		cancel(agent.AbortShutdown)
	}
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	runtimes := make(map[string]*taskRuntime, len(e.runtimes))
	for id, rt := range e.runtimes {
		rt.cancel()
		runtimes[id] = rt
	}
	e.runtimeMu.Unlock()

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	var running []string
	expired := false
	wait := func(name string, wg func()) {
		done := make(chan struct{})
		go func() { wg(); close(done) }()
		if !expired {
			select {
			case <-done:
				return
			case <-deadline.C:
				expired = true
			}
		}
		select {
		case <-done:
		default:
			running = append(running, name)
		}
	}
	for id, rt := range runtimes {
		wait("task "+id, rt.wg.Wait)
	}
	wait("detached intent runs", e.detached.Wait)
	if len(running) > 0 {
		slices.Sort(running)
		return fmt.Errorf("engine close: still running after %s: %s", timeout, strings.Join(running, ", "))
	}
	return nil
}

// shutdownAbort reports that a run was cancelled because the process is stopping: by Close, or by the server context,
// which cmd/artex cancels with agent.AbortShutdown.
func (e *Engine) shutdownAbort(ectx context.Context) bool {
	return ectx.Err() != nil && (e.closing() || errors.Is(context.Cause(ectx), agent.AbortShutdown))
}
