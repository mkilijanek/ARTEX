package server

import (
	"log"
	"runtime/debug"
	"sync"
	"sync/atomic"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// Ordering of the off-mode tool-process kills (#940). A kill takes seconds, so the startup reload and the pause API set
// the pause barrier first and run the kill after, outside the server's start and outside concMu. Every kill of one task
// is serialized here, and an admission (resume) settles the task before it admits new work: it waits for a running kill,
// runs one that is still owed, and takes the owed ones over, so none of them runs against the resumed task later.
//
// Required mode does not use any of this: the runner's kill stays where it was.

// stopKillParallelism bounds how many tasks a startup reload or a bulk pause kills at once.
const stopKillParallelism = 8

type taskKillState struct {
	asked atomic.Uint64 // kills requested so far; a request is its number

	mu         sync.Mutex // held while a kill of the task runs; guards the fields below
	ran        uint64     // requests made before the last kill started
	handedOver uint64     // requests an admission settled
	last       ToolStop
}

func (e *Engine) killState(taskID string) *taskKillState {
	v, _ := e.killStates.LoadOrStore(taskID, &taskKillState{})
	return v.(*taskKillState)
}

// pauseBarrier marks the task paused and cancels its in-flight run, without the kill: no new planner or worker work
// starts from here on.
func (e *Engine) pauseBarrier(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
}

// pauseKillLater is the first half of an off-mode Pause: the barrier, and the request for the kill that the caller then
// runs with runKill (or reloadKill).
func (e *Engine) pauseKillLater(taskID string, cause error) uint64 {
	n := e.killState(taskID).asked.Add(1)
	e.pauseBarrier(taskID, cause)
	return n
}

func (e *Engine) killLocked(st *taskKillState, taskID string, record bool) ToolStop {
	covers := st.asked.Load()
	st.last = e.killOffModeTask(taskID, record)
	st.ran = covers
	return st.last
}

// runKill runs the kill of request n and returns its outcome. A request that a kill started after it already covers, or
// that an admission settled, returns that kill's outcome: repeated pauses queued behind a running kill share the next
// one, so a resume never waits for one kill per pause. A request made after a kill started gets a new kill (a retry).
func (e *Engine) runKill(taskID string, n uint64, record bool) ToolStop {
	st := e.killState(taskID)
	st.mu.Lock()
	defer st.mu.Unlock()
	if n <= st.ran || n <= st.handedOver {
		return st.last
	}
	return e.killLocked(st, taskID, record)
}

// reloadKill runs the kill a startup reload owes, unless a later kill of the task (pause, resume, delete) already did.
func (e *Engine) reloadKill(taskID string, n uint64) {
	st := e.killState(taskID)
	st.mu.Lock()
	defer st.mu.Unlock()
	if n > st.ran {
		e.killLocked(st, taskID, true)
	}
}

// holdForAdmission is the execution barrier of an off-mode admission of an already paused task. The pause that
// persisted it ran its kill, so none is run again unless one is still owed; in that case it runs here, before the
// admission. Nothing is admitted while the outcome of a kill is unknown.
func (e *Engine) holdForAdmission(taskID string, cause error) {
	e.pauseBarrier(taskID, cause)
	if e.sandboxMode != sandbox.ModeOff {
		return
	}
	st := e.killState(taskID)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.asked.Load() > st.ran {
		e.killLocked(st, taskID, true)
	}
	st.handedOver = st.asked.Load()
}

// forEachBounded runs fn(0..n-1) with at most limit calls at a time and returns when all are done. These goroutines
// are not covered by net/http's recover: a panic of fn(i) is logged and handed to onPanic, which records the failure of
// that item, and the process stays up.
func forEachBounded(n, limit int, fn, onPanic func(int)) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, limit)
	for i := range n {
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			defer func() {
				if v := recover(); v != nil {
					log.Printf("[task] internal error (panic) in a task control worker: %v\n%s", v, debug.Stack())
					onPanic(i)
				}
			}()
			fn(i)
		}()
	}
	wg.Wait()
}

const panicStopDetail = "the kill failed with an internal error; see the server log"

// reportKillPanic records on the task that the outcome of its off-mode kill is not known.
func (e *Engine) reportKillPanic(taskID string) ToolStop {
	stop := ToolStop{StopNotConfirmed, panicStopDetail}
	log.Printf("[sandbox] off mode: tool processes of task %s: %s %s", taskID, stop.State, stop.Detail)
	if e.m != nil {
		if t, ok := e.m.Task(taskID); ok && t.Store != nil {
			e.emitActivity(t, db.Activity{Kind: "system", IsError: true, Summary: stop.summary(), Detail: stop.Detail})
		}
	}
	return stop
}
