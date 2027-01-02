package server

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
)

// A run that ignores cancellation does not hang the shutdown: the wait is bounded and the task is named.
func TestEngineCloseWaitIsBounded(t *testing.T) {
	f := newShutdownFixture(t)
	f.start(t, context.Background())
	err := f.e.Close(100 * time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "task "+f.task.ID) {
		t.Fatalf("Close with held runs = %v, want an error naming task %s", err, f.task.ID)
	}
	f.prov.open()
	if err := f.m.Close(); err != nil {
		t.Fatalf("Close after the runs ended: %v", err)
	}
}

// After Close nothing starts: no loops, no deadline coordinator, no detached run, no task operation.
func TestEngineStartsNothingAfterClose(t *testing.T) {
	f := newShutdownFixture(t)
	f.prov.open()
	if err := f.e.Close(time.Second); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	f.task.TimeoutSeconds = 3600
	f.e.Run(ctx, f.task)
	f.e.startDeadlineCoordinator(ctx, f.task)
	if f.e.beginTaskOperation(f.task.ID) {
		t.Error("a task operation was admitted after Close")
	}
	if err := f.e.runDetachedIntent(ctx, f.task, f.intent, "r", "hi", "hi"); err == nil {
		t.Error("a detached intent run was admitted after Close")
	}
	f.e.runtimeMu.Lock()
	n := len(f.e.runtimes)
	f.e.runtimeMu.Unlock()
	if n != 0 {
		t.Errorf("%d task runtimes registered after Close", n)
	}
	if c := f.prov.calls.Load(); c != 0 {
		t.Errorf("%d model calls after Close", c)
	}
	if err := f.m.Close(); err != nil {
		t.Fatal(err)
	}
}

// Run and the deadline coordinator racing Close: every routine is either waited for or never started (run with -race).
func TestEngineCloseRacesRun(t *testing.T) {
	for i := range 20 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			f := newShutdownFixture(t)
			f.prov.open()
			f.task.TimeoutSeconds = 3600
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var wg sync.WaitGroup
			for range 4 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					f.e.Run(ctx, f.task)
					f.e.startDeadlineCoordinator(ctx, f.task)
				}()
			}
			err := f.m.Close()
			wg.Wait()
			if err != nil {
				t.Fatalf("Close: %v", err)
			}
		})
	}
}

// A timeout settlement interrupted by the shutdown judged nothing: the task stays resumable, not "timeout".
func TestEngineShutdownDuringSettlementKeepsTheTaskRunning(t *testing.T) {
	f := newShutdownFixture(t)
	before := f.m.TaskStatus(f.task.ID)
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(agent.AbortShutdown)
	done := make(chan struct{})
	go func() { defer close(done); f.e.settleTask(ctx, f.task) }()
	awaitSignal(t, f.prov.entered, "the final planner round")
	cancel(agent.AbortShutdown)
	f.prov.open()
	awaitSignal(t, done, "the settlement to return")
	var status string
	if err := f.check.QueryRow(`SELECT status FROM tasks WHERE id = $1`, f.task.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != before {
		t.Errorf("task status after an interrupted settlement = %q, want %q", status, before)
	}
}

// The detached run of one intent (a message to a paused worker) lives outside the task runtime: Close waits for it too.
func TestManagerCloseWaitsForDetachedIntentRun(t *testing.T) {
	f := newShutdownFixture(t)
	if err := f.task.Store.SetIntentState(f.intent, "paused"); err != nil {
		t.Fatal(err)
	}
	if err := f.e.runDetachedIntent(context.Background(), f.task, f.intent, "r", "hi", "hi"); err != nil {
		t.Fatal(err)
	}
	awaitSignal(t, f.prov.entered, "the detached model call")
	closed := make(chan error, 1)
	go func() { closed <- f.m.Close() }()
	awaitSignal(t, f.prov.cancelled, "Close to cancel the detached run")
	select {
	case err := <-closed:
		t.Fatalf("Close returned (%v) while the detached run was still in its model call", err)
	case <-time.After(500 * time.Millisecond):
	}
	f.prov.open()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(engineCloseTestWait):
		t.Fatal("Close did not return after the run ended")
	}
	if s := f.intentState(t); s != "open" {
		t.Errorf("intent state after shutdown = %q, want open", s)
	}
}
