package server

import (
	"context"
	"iter"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/Norma/transcript"
	"github.com/mkilijanek/artex/agent"
)

// twoRunProvider answers its first call (the detached run) when first is closed; later calls stay in the model call
// until their context ends.
type twoRunProvider struct {
	n         atomic.Int64
	entered   chan int64
	first     chan struct{}
	cancelled chan error
}

func (p *twoRunProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		n := p.n.Add(1)
		p.entered <- n
		if n == 1 {
			<-p.first
			for _, ev := range []llm.StreamEvent{{Type: llm.SEMessageStart}, {Type: llm.SETextDelta, Text: "ok"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"}, {Type: llm.SEMessageStop}} {
				if !yield(ev, nil) {
					return
				}
			}
			return
		}
		<-ctx.Done()
		p.cancelled <- context.Cause(ctx)
		yield(llm.StreamEvent{}, ctx.Err())
	}
}
func (p *twoRunProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	<-ctx.Done()
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}

// A message to a paused worker, then the pool claims another intent, then the detached run finishes. The detached run
// is tracked for Close, but its tracking context must not become the task's shared exec context: ending it would cancel
// the task's other runs and record their intents blocked.
func TestDetachedRunEndDoesNotCancelTheTask(t *testing.T) {
	f := newShutdownFixture(t)
	p := &twoRunProvider{entered: make(chan int64, 8), first: make(chan struct{}), cancelled: make(chan error, 8)}
	tx := transcript.NewStore(filepath.Join(f.m.dir, "transcripts"))
	w := agent.NewWorker(p, "held", f.m.dir, tx, 0, 1)
	pl := agent.NewPlanner(f.prov, "held", f.m.dir, tx, 0, 1)
	f.e.SetAuthoritativeAgentResolver(func(o *Task) (*agent.Planner, *agent.Worker) {
		if o.ID != f.task.ID {
			return nil, nil
		}
		return pl, w
	})
	if err := f.task.Store.SetIntentState(f.intent, "paused"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := f.e.runDetachedIntent(ctx, f.task, f.intent, "r", "hi", "hi"); err != nil {
		t.Fatal(err)
	}
	<-p.entered
	other, err := f.task.Store.AddIntent(map[string]any{"summary": "pool"}, 0, nil, "seed")
	if err != nil {
		t.Fatal(err)
	}
	f.e.Run(ctx, f.task)
	select {
	case <-p.entered:
	case <-time.After(20 * time.Second):
		t.Fatal("pool worker did not start")
	}
	close(p.first) // the detached run ends
	state := func() string {
		var s string
		if err := f.check.QueryRow(`SELECT state FROM exploration_nodes WHERE id = $1`, other).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	select {
	case cause := <-p.cancelled:
		time.Sleep(time.Second)
		t.Errorf("the pool run was cancelled when the detached run ended: cause=%v intent=%s", cause, state())
	case <-time.After(3 * time.Second):
		if s := state(); s != "running" {
			t.Errorf("the pool run's intent = %q, want running", s)
		}
	}
	f.prov.open() // a planner round, woken by the finished run, returns as soon as Close cancels it
	if err := f.m.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}
