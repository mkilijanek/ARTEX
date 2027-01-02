package server

import (
	"context"
	"fmt"
	"io/fs"
	"iter"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/Norma/transcript"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
)

// heldProvider is a model call that returns only once the test releases it, also after its context was cancelled: a run
// that is still winding down while the process stops.
type heldProvider struct {
	entered, cancelled chan struct{} // one value per call
	release            chan struct{}
	calls, returned    atomic.Int64
	causes             sync.Map // error -> true
	once               sync.Once
}

func newHeldProvider() *heldProvider {
	return &heldProvider{entered: make(chan struct{}, 64), cancelled: make(chan struct{}, 64), release: make(chan struct{})}
}

func (p *heldProvider) open() { p.once.Do(func() { close(p.release) }) }

func (p *heldProvider) hold(ctx context.Context) error {
	p.calls.Add(1)
	p.entered <- struct{}{}
	<-ctx.Done()
	p.causes.Store(context.Cause(ctx), true)
	p.cancelled <- struct{}{}
	<-p.release
	p.returned.Add(1)
	return ctx.Err()
}

func (p *heldProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, p.hold(ctx)) }
}

func (p *heldProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, p.hold(ctx)
}

type shutdownFixture struct {
	m      *Manager
	e      *Engine
	task   *Task
	intent int64
	prov   *heldProvider
	check  *db.DB // a second pool, which outlives the Manager's
}

// newShutdownFixture is a Manager and Engine with one task whose planner and one worker run on a heldProvider.
func newShutdownFixture(t *testing.T) *shutdownFixture {
	t.Helper()
	data := t.TempDir()
	m, err := NewManager(data, "", testDSN())
	if err != nil {
		t.Fatal(err)
	}
	check, err := db.Open(testDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = check.Close() })
	task, err := m.CreateTask("engine shutdown", "engine shutdown goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = check.DeleteTask(id) })
	if _, err := task.Store.AddGoal(map[string]any{"summary": "open"}, "seed"); err != nil {
		t.Fatal(err)
	}
	intent, err := task.Store.AddIntent(map[string]any{"summary": "held"}, 0, nil, "seed")
	if err != nil {
		t.Fatal(err)
	}
	prov := newHeldProvider()
	tx := transcript.NewStore(filepath.Join(m.dir, "transcripts"))
	planner := agent.NewPlanner(prov, "held", m.dir, tx, 0, 1)
	worker := agent.NewWorker(prov, "held", m.dir, tx, 0, 1)
	e := NewEngine(m)
	e.debounce = time.Millisecond
	e.SetAuthoritativeAgentResolver(func(other *Task) (*agent.Planner, *agent.Worker) {
		if other.ID != task.ID {
			return nil, nil
		}
		return planner, worker
	})
	t.Cleanup(prov.open) // runs first: a failed test must not leave the runs held
	return &shutdownFixture{m: m, e: e, task: task, intent: intent, prov: prov, check: check}
}

func awaitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(20 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// start runs the task and returns once a worker run and a planner round are both in their model call.
func (f *shutdownFixture) start(t *testing.T, ctx context.Context) {
	t.Helper()
	f.e.Run(ctx, f.task)
	f.task.Notify() // the seeded intent is active, so Run alone does not kick the planner
	awaitSignal(t, f.prov.entered, "the first model call")
	awaitSignal(t, f.prov.entered, "the second model call")
}

// written is everything the runs can leave behind: the files of the data directory with their sizes, and the row and
// activity state of the task.
func (f *shutdownFixture) written(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(f.m.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		out = append(out, fmt.Sprintf("%s %d %d", path, info.Size(), info.ModTime().UnixNano()))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var rows, last int64
	if err := f.check.QueryRow(`SELECT count(*), COALESCE(max(id), 0) FROM activity WHERE exploration_id = $1`, f.task.ExpID).Scan(&rows, &last); err != nil {
		t.Fatal(err)
	}
	return append(out, fmt.Sprintf("activity rows=%d last=%d", rows, last))
}

func (f *shutdownFixture) intentState(t *testing.T) string {
	t.Helper()
	var s string
	if err := f.check.QueryRow(`SELECT state FROM exploration_nodes WHERE id = $1`, f.intent).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// closeWhileHeld closes the Manager while the runs are held, checks that Close waits for them, and that nothing is
// written once it has returned.
func (f *shutdownFixture) closeWhileHeld(t *testing.T, cancelledBefore bool) {
	t.Helper()
	closed := make(chan error, 1)
	if cancelledBefore {
		awaitSignal(t, f.prov.cancelled, "the first cancellation")
		awaitSignal(t, f.prov.cancelled, "the second cancellation")
	}
	go func() { closed <- f.m.Close() }()
	if !cancelledBefore {
		awaitSignal(t, f.prov.cancelled, "Close to cancel the first run")
		awaitSignal(t, f.prov.cancelled, "Close to cancel the second run")
	}
	select {
	case err := <-closed:
		t.Fatalf("Close returned (%v) while %d of %d model calls were still running",
			err, f.prov.calls.Load()-f.prov.returned.Load(), f.prov.calls.Load())
	case <-time.After(500 * time.Millisecond):
	}
	f.prov.open()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(engineCloseTestWait):
		t.Fatal("Close did not return after the runs ended")
	}
	if c, r := f.prov.calls.Load(), f.prov.returned.Load(); c != r {
		t.Fatalf("Close returned with %d of %d model calls still running", c-r, c)
	}
	before := f.written(t)
	time.Sleep(500 * time.Millisecond) // long enough for a loop left behind to write
	if after := f.written(t); !slices.Equal(before, after) {
		t.Fatalf("written after Close returned:\nbefore %v\nafter  %v", before, after)
	}
	f.prov.causes.Range(func(cause, _ any) bool {
		if cause != error(agent.AbortShutdown) {
			t.Errorf("a run was cancelled with %v, want %v", cause, agent.AbortShutdown)
		}
		return true
	})
	// The interrupted intent goes back to the frontier: not blocked, stopped or exhausted.
	if s := f.intentState(t); s != "open" {
		t.Errorf("intent state after shutdown = %q, want open", s)
	}
}

const engineCloseTestWait = 10 * time.Second

// The process's own stop: the server context is cancelled with AbortShutdown, then the Manager is closed. Close has to
// wait for the planner round and the worker run that are still winding down (test-gate leak of #1015).
func TestManagerCloseWaitsForTaskRoutinesAfterServerShutdown(t *testing.T) {
	f := newShutdownFixture(t)
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(agent.AbortShutdown)
	f.start(t, ctx)
	cancel(agent.AbortShutdown)
	f.closeWhileHeld(t, true)
}

// Close alone stops the routines too: the caller does not have to cancel anything first.
func TestManagerCloseStopsTaskRoutines(t *testing.T) {
	f := newShutdownFixture(t)
	f.start(t, context.Background())
	f.closeWhileHeld(t, false)
}
