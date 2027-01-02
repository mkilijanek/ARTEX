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

var errShuttingDown = errors.New("the server is shutting down")

// enter registers a run outside the task loops (a detached intent run, goal decomposition, a conversation or
// main-agent turn), so that Close cancels it and waits for it. The returned context ends with parent, or with
// agent.AbortShutdown when Close is called; done must be called after the run's last write. ok is false once Close has
// been called: the run must not start. A nil Engine (a Server built without one) tracks nothing.
func (e *Engine) enter(parent context.Context) (ctx context.Context, done func(), ok bool) {
	if e == nil {
		return parent, func() {}, true
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.closing() {
		return parent, func() {}, false
	}
	e.detached.Add(1)
	ctx, cancel := context.WithCancelCause(parent)
	unhook := func() bool { return true }
	if e.stopped != nil { // nil only in an Engine built without NewEngine
		unhook = context.AfterFunc(e.stopped, func() { cancel(agent.AbortShutdown) })
	}
	return ctx, func() {
		unhook()
		cancel(context.Canceled)
		e.detached.Done()
	}, true
}

// Close stops the task routines (planner, worker and deadline loops, and the runs registered with enter) and
// waits for them, so that the caller can close the database and the data directory behind them. It is the process
// shutting down, not a task operation: nothing is paused, deleted or marked finished, and an interrupted intent goes
// back to the frontier, so the next start resumes the tasks. Run, the deadline coordinator and detached runs are
// refused from here on. An error names the tasks whose routines were still running after timeout.
func (e *Engine) Close(timeout time.Duration) error {
	// Under deleteMu: every registration holds it for reading, so none can add to a WaitGroup after this.
	e.deleteMu.Lock()
	e.closed.Store(true)
	e.deleteMu.Unlock()
	if e.stop != nil { // nil only in an Engine built without NewEngine
		e.stop()
	}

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
	wait("detached runs (intent, goal decomposition, chat turns)", e.detached.Wait)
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
