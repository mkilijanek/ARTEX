package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	ev := boundTestFact(t, store)
	if _, err := approvedProve(ctx, pg, store, g, ev); err != nil {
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
	ev2 := boundTestFact(t, s2)
	if _, err := approvedProve(ctx, pg, s2, g2, ev2); err != nil {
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

// approvedProve proves goal the only way it can be done: the store's review, a person's
// decision on the approval row from the web, and the proof again.
func approvedProve(ctx context.Context, pg *db.DB, store *db.ExplorationStore, goal, ev int64) (db.GoalProofResult, error) {
	res, err := store.ProveGoal(ctx, goal, ev)
	var pe *db.GoalProofError
	if !errors.As(err, &pe) || pe.Review == nil {
		return res, fmt.Errorf("a proof without a decision must ask for one, got %w", err)
	}
	input, err := json.Marshal(map[string]any{"digest": pe.Review.Digest})
	if err != nil {
		return res, err
	}
	id, err := pg.CreateInterceptPending(0, 0, "", "planner", db.ApprovalToolName, input, db.GoalApprovalMessage)
	if err != nil {
		return res, err
	}
	if _, err := pg.ResolveInterceptBy(id, "allowed", "allow", "test", db.InterceptActor{Via: "web"}); err != nil {
		return res, err
	}
	return store.ProveGoal(ctx, goal, ev)
}

// boundTestFact writes a worker fact the way record_fact produces it at runtime: an
// intent, the bash tool_use and tool_result recorded on it, the fact quoting a line of
// that output, and intent -yields-> fact. ProveGoal binds such a fact to its evidence.
func boundTestFact(t *testing.T, store *db.ExplorationStore) int64 {
	t.Helper()
	intent, err := store.AddIntent(map[string]any{"summary": "fingerprint"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	line := "Server: nginx/1.25.3 (fixture)"
	for _, a := range []db.Activity{
		{NodeID: &intent, Worker: "worker-1", Kind: "tool_use", Tool: "bash", ToolUseID: "tu-1", Detail: `{"command":"curl -sI http://target.test/"}`},
		{NodeID: &intent, Worker: "worker-1", Kind: "tool_result", Tool: "bash", ToolUseID: "tu-1", Detail: "HTTP/1.1 200 OK\n" + line + "\n"},
	} {
		if _, err := store.AppendActivity(a); err != nil {
			t.Fatal(err)
		}
	}
	ev, err := store.AddNode(db.KindFact, map[string]any{"summary": "s", "source": "tool_output", "confidence": "observed", "evidence": line}, 5, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(intent, db.RelYields, ev); err != nil {
		t.Fatal(err)
	}
	return ev
}
