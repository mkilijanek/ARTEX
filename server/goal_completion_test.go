package server

import (
	"context"
	"os"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// Issue #249: the engine persists "done" only while the server-owned completion
// predicate still holds and the task was not paused or deleted meanwhile.
func TestCompletionHoldsRechecksTheServerPredicate(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		if os.Getenv("ARTEX_PG_DSN") != "" {
			t.Fatalf("ARTEX_PG_DSN is set but unusable: %v", err)
		}
		t.Skipf("no database config (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		if os.Getenv("ARTEX_PG_DSN") != "" {
			t.Fatalf("ARTEX_PG_DSN is set but postgres is unreachable: %v", err)
		}
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { pg.Close() })
	exp, err := pg.CreateExploration("completion recheck", "goal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM explorations WHERE id=$1`, exp) })
	store := pg.Exploration(exp)
	task := &Task{ID: "249", ExpID: exp, Store: store}
	e := &Engine{}
	ctx := context.Background()

	if e.completionHolds(ctx, task) {
		t.Fatal("a task with no goals completed")
	}
	g, err := store.AddGoal(map[string]any{"text": "g"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if e.completionHolds(ctx, task) {
		t.Fatal("a task with an open goal completed")
	}
	ev, err := store.AddNode(db.KindFact, map[string]any{"summary": "s", "source": "tool_output", "confidence": "observed"}, 5, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ProveGoal(ctx, g, ev); err != nil {
		t.Fatal(err)
	}
	if !e.completionHolds(ctx, task) {
		t.Fatal("a fully proven task did not complete")
	}
	// the tool's earlier verdict goes stale when a goal is added before persistence
	if _, err := store.AddGoal(map[string]any{"text": "late"}, "human"); err != nil {
		t.Fatal(err)
	}
	if e.completionHolds(ctx, task) {
		t.Fatal("a goal added after the tool's verdict was ignored")
	}
	// cancellation / pause / delete never persist done, even with every goal met
	store2exp, _ := pg.CreateExploration("completion recheck 2", "goal")
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM explorations WHERE id=$1`, store2exp) })
	s2 := pg.Exploration(store2exp)
	g2, _ := s2.AddGoal(map[string]any{"text": "g"}, "human")
	ev2, _ := s2.AddNode(db.KindFact, map[string]any{"summary": "s", "source": "tool_output", "confidence": "observed"}, 5, "confirmed", "worker-1", nil)
	if _, err := s2.ProveGoal(ctx, g2, ev2); err != nil {
		t.Fatal(err)
	}
	t2 := &Task{ID: "250", ExpID: store2exp, Store: s2}
	e.paused.Store(t2.ID, true)
	if e.completionHolds(ctx, t2) {
		t.Fatal("a paused task was persisted as done")
	}
	e.paused.Store(t2.ID, false)
	e.deleting.Store(t2.ID, true)
	if e.completionHolds(ctx, t2) {
		t.Fatal("a task being deleted was persisted as done")
	}
	e.deleting.Delete(t2.ID)
	cctx, cancel := context.WithCancel(ctx)
	cancel() // a cancelled planner context must not stop the check from reading the store
	if !e.completionHolds(cctx, t2) {
		t.Fatal("a cancelled context made the predicate unreadable")
	}
}

// A goal added between completionHolds and the write of "done" must not leave a done task
// with an open goal: persistDone re-reads the predicate, restores the status and wakes
// the planner. The late goal is inserted from inside the status write, which is exactly
// the window the add handler cannot see (the task is not terminal yet when it looks).
func TestPersistDoneWithdrawsWhenAGoalAppearsDuringTheWrite(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		if os.Getenv("ARTEX_PG_DSN") != "" {
			t.Fatalf("ARTEX_PG_DSN is set but unusable: %v", err)
		}
		t.Skipf("no database config (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		if os.Getenv("ARTEX_PG_DSN") != "" {
			t.Fatalf("ARTEX_PG_DSN is set but postgres is unreachable: %v", err)
		}
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { pg.Close() })
	run := func(t *testing.T, addLate bool) (done bool, statuses []string) {
		exp, err := pg.CreateExploration("persist done", "goal")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM explorations WHERE id=$1`, exp) })
		store := pg.Exploration(exp)
		g, _ := store.AddGoal(map[string]any{"text": "g"}, "human")
		ev, _ := store.AddNode(db.KindFact, map[string]any{"summary": "s", "source": "tool_output", "confidence": "observed"}, 5, "confirmed", "work#1", nil)
		if _, err := store.ProveGoal(context.Background(), g, ev); err != nil {
			t.Fatal(err)
		}
		task := &Task{ID: "251", ExpID: exp, Store: store, Status: "running"}
		set := func(id, status string) error {
			statuses = append(statuses, status)
			if status == "done" && addLate {
				_, err := store.AddGoal(map[string]any{"text": "late"}, "human")
				return err
			}
			return nil
		}
		return (&Engine{}).persistDone(context.Background(), task, set), statuses
	}
	if done, st := run(t, false); !done || len(st) != 1 || st[0] != "done" {
		t.Fatalf("no race: done=%v statuses=%v", done, st)
	}
	if done, st := run(t, true); done || len(st) != 2 || st[0] != "done" || st[1] != "running" {
		t.Fatalf("goal added during the write: done=%v statuses=%v", done, st)
	}
}
