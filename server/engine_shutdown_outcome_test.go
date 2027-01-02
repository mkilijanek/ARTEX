package server

import (
	"context"
	"errors"
	"iter"
	"path/filepath"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/Norma/transcript"
	"github.com/mkilijanek/artex/agent"
)

// What a shutdown records for an intent whose run was already decided when it arrived: only a run the shutdown cut
// short goes back to the frontier (engine_shutdown_test.go).

// answerProvider holds the call like heldProvider and then returns a final answer: a response that had already arrived
// when the stop came.
type answerProvider struct{ *heldProvider }

func (p answerProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		_ = p.hold(ctx)
		for _, ev := range []llm.StreamEvent{{Type: llm.SEMessageStart}, {Type: llm.SETextDelta, Text: "finished"},
			{Type: llm.SEMessageDelta, StopReason: "end_turn"}, {Type: llm.SEMessageStop}} {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

// flakyProvider fails every call with an error the engine retries.
type flakyProvider struct{ *heldProvider }

func (p flakyProvider) fail() error {
	p.calls.Add(1)
	p.entered <- struct{}{}
	return errors.New("status 503: unavailable")
}

func (p flakyProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, p.fail()) }
}

func (p flakyProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, p.fail()
}

// startWorker runs the task with its worker on prov (no planner round: the seeded intent is active) and returns once the
// worker is in its model call. The returned cancel is the server context's.
func (f *shutdownFixture) startWorker(t *testing.T, prov llm.Provider) context.CancelCauseFunc {
	t.Helper()
	tx := transcript.NewStore(filepath.Join(f.m.dir, "transcripts"))
	worker := agent.NewWorker(prov, "held", f.m.dir, tx, 0, 1)
	planner := agent.NewPlanner(f.prov, "held", f.m.dir, tx, 0, 1)
	f.e.SetAuthoritativeAgentResolver(func(other *Task) (*agent.Planner, *agent.Worker) {
		if other.ID != f.task.ID {
			return nil, nil
		}
		return planner, worker
	})
	ctx, cancel := context.WithCancelCause(context.Background())
	t.Cleanup(func() { cancel(agent.AbortShutdown) })
	f.e.Run(ctx, f.task)
	awaitSignal(t, f.prov.entered, "the worker's model call")
	return cancel
}

// stopAndState stops as cmd/artex does (server context, then Manager.Close), lets the held call return once the engine
// is closing, and returns the intent's state.
func (f *shutdownFixture) stopAndState(t *testing.T, cancel context.CancelCauseFunc) string {
	t.Helper()
	cancel(agent.AbortShutdown)
	closed := make(chan error, 1)
	go func() { closed <- f.m.Close() }()
	for deadline := time.Now().Add(engineCloseTestWait); !f.e.closing(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("Close did not start")
		}
	}
	f.prov.open()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(engineCloseTestWait):
		t.Fatal("Close did not return")
	}
	return f.intentState(t)
}

func TestShutdownKeepsTheStateOfAFinishedRun(t *testing.T) {
	f := newShutdownFixture(t)
	cancel := f.startWorker(t, answerProvider{f.prov})
	if s := f.stopAndState(t, cancel); s != "done" {
		t.Errorf("intent of a run that returned normally = %q, want done", s)
	}
}

// Planner kill_work, then the stop before the killed run has unwound: not claimed again.
func TestShutdownKeepsTheStateOfAKilledRun(t *testing.T) {
	f := newShutdownFixture(t)
	cancel := f.startWorker(t, f.prov)
	if err := f.e.KillWork(f.intent); err != nil {
		t.Fatal(err)
	}
	awaitSignal(t, f.prov.cancelled, "the kill")
	if s := f.stopAndState(t, cancel); s != "blocked" {
		t.Errorf("intent of a killed run = %q, want blocked", s)
	}
}

func TestShutdownKeepsTheStateOfARunTheSettlementCancelled(t *testing.T) {
	f := newShutdownFixture(t)
	cancel := f.startWorker(t, f.prov)
	f.e.markSettling(f.task.ID)
	f.e.cancelExec(f.task.ID, agent.AbortSettleDrainTimeout)
	awaitSignal(t, f.prov.cancelled, "the settlement's hard cancel")
	if s := f.stopAndState(t, cancel); s != "exhausted" {
		t.Errorf("intent of a run the timeout settlement cancelled = %q, want exhausted", s)
	}
}

// The stop lands in the backoff before a model_error retry: the run is not over, so the intent goes back to the frontier.
func TestShutdownDuringModelErrorBackoffReopensTheIntent(t *testing.T) {
	f := newShutdownFixture(t)
	cancel := f.startWorker(t, flakyProvider{f.prov})
	time.Sleep(200 * time.Millisecond) // into the backoff (3 s); a stop before it must give the same result
	if s := f.stopAndState(t, cancel); s != "open" {
		t.Errorf("intent of a run stopped before its retry = %q, want open", s)
	}
	if c := f.prov.calls.Load(); c != 1 {
		t.Errorf("%d model calls, want the one before the backoff", c)
	}
}
