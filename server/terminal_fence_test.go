package server

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

// Issue #249 (PR 2): the goal set and the terminal "done" transition share one fence,
// the task row. CompleteTaskIfGoalsMet locks it FOR UPDATE and reads the goal
// predicate and writes "done" in one transaction; goal writes lock it FOR SHARE;
// pause/delete/timeout update or lock it. There is no compensating restore. These
// tests order the two sides with deterministic barriers: transaction hooks and the
// PostgreSQL lock wait of the other side, never a timing guess.

type fenceFixture struct {
	m    *Manager
	s    *Server
	task *Task
	id   int64
}

// newFenceFixture creates a running task with one proven goal, so the server-owned
// completion predicate holds.
func newFenceFixture(t *testing.T) *fenceFixture {
	t.Helper()
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("terminal fence", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	g, err := task.Store.AddGoal(map[string]any{"text": "g"}, db.OriginOperator)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "s", "source": "tool_output", "confidence": "observed"}, 5, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.ProveGoal(ctx, g, ev); err != nil {
		t.Fatal(err)
	}
	return &fenceFixture{m: m, s: newAdmissionTestServer(m, nil), task: task, id: mustTaskID(t, task.ID)}
}

// stored reads the durable task row (status, completed_at, paused); missing reports a
// deleted row.
func (f *fenceFixture) stored(t *testing.T) (status string, completed, paused, missing bool) {
	t.Helper()
	row, err := f.m.pg.GetTask(f.id)
	if err != nil {
		t.Fatal(err)
	}
	if row == nil {
		return "", false, false, true
	}
	return row.Status, row.CompletedAt != nil, row.Paused, false
}

// complete runs the production completion path of a planner round (finishGoalMet
// with the fenced writer) and reports whether it was done and whether the task's
// workers were cancelled.
func (f *fenceFixture) complete(ctx context.Context) (done, cancelled bool) {
	e := f.s.engine
	execCtx := e.execContextFor(context.Background(), f.task.ID)
	done = e.finishGoalMet(ctx, f.task, e.fencedDone(ctx))
	return done, execCtx.Err() != nil
}

// waitForLockWait blocks until some backend of this database waits on a lock while
// running a statement containing marker. It is a condition wait on PostgreSQL's own
// lock manager, bounded so a broken fence fails instead of hanging.
func waitForLockWait(t *testing.T, pg *db.DB, marker string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		var n int
		if err := pg.QueryRow(`SELECT count(*) FROM pg_stat_activity
WHERE datname=current_database() AND wait_event_type='Lock' AND position($1 in query) > 0`, marker).Scan(&n); err != nil {
			t.Error(err)
			return
		}
		if n > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("no backend blocked on the task-row fence (%q)", marker)
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
}

const (
	goalFenceMarker       = "FROM tasks WHERE exploration_id=$1 FOR SHARE"
	completionFenceMarker = "FROM tasks WHERE id=$1 FOR UPDATE"
)

// Replaces TestPersistDoneWithdrawsWhenAGoalAppearsDuringTheWrite: a goal committed
// after the completion judgement but before the "done" write makes the write refuse.
// Nothing is written and then undone, no worker is cancelled.
func TestTerminalFenceGoalAddedAfterJudgementRefusesDone(t *testing.T) {
	f := newFenceFixture(t)
	ctx := context.Background()
	if !f.s.engine.completionHolds(ctx, f.task) {
		t.Fatal("fixture: completion predicate does not hold")
	}
	if _, err := f.task.Store.AddGoal(map[string]any{"text": "late"}, db.OriginOperator); err != nil {
		t.Fatal(err)
	}
	done, cancelled := f.complete(ctx)
	if done || cancelled {
		t.Fatalf("done=%v cancelled=%v after a goal was added post-judgement", done, cancelled)
	}
	if st, completed, _, _ := f.stored(t); st != "running" || completed {
		t.Fatalf("stored status=%q completed=%v, want running and no completion stamp", st, completed)
	}
	if st := f.task.lifecycleSnapshot(); st.Status != "running" || st.CompletedAt != 0 {
		t.Fatalf("in-memory status=%q completed_at=%d", st.Status, st.CompletedAt)
	}
}

// The goal write holds the fence first (uncommitted); the completion blocks on the
// task row, and once the goal commits it reads a predicate that includes the goal.
func TestTerminalFenceCompletionWaitsForUncommittedGoalWrite(t *testing.T) {
	f := newFenceFixture(t)
	ctx := context.Background()
	tx, err := f.m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// Exactly the statements of ExplorationStore.AddNode(KindGoal, ...).
	if _, err := tx.Exec(`SELECT 1 FROM tasks WHERE exploration_id=$1 FOR SHARE`, f.task.ExpID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'goal', '{"text":"concurrent"}', 0, 'open', 'operator')`, f.task.ExpID); err != nil {
		t.Fatal(err)
	}
	type result struct{ done, cancelled bool }
	out := make(chan result, 1)
	go func() {
		d, c := f.complete(ctx)
		out <- result{d, c}
	}()
	waitForLockWait(t, f.m.pg, completionFenceMarker)
	select {
	case r := <-out:
		t.Fatalf("completion did not wait for the goal write: %+v", r)
	default:
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if r := <-out; r.done || r.cancelled {
		t.Fatalf("completion ignored a goal committed while it waited: %+v", r)
	}
	if st, completed, _, _ := f.stored(t); st != "running" || completed {
		t.Fatalf("stored status=%q completed=%v", st, completed)
	}
}

// The completion holds the fence first; the operator's goal add (HTTP handler) blocks
// on the task row, lands after "done" committed, and revives the task. The task never
// ends done with an open goal.
func TestTerminalFenceGoalAddBehindCommittedDoneRevivesTask(t *testing.T) {
	f := newFenceFixture(t)
	addDone := make(chan int, 1)
	hooks := db.TaskCompletionHooks{AfterLock: func() error {
		go func() {
			req := httptest.NewRequest("POST", "/api/tasks/"+f.task.ID+"/goals", bytes.NewBufferString(`{"text":"late"}`))
			req.SetPathValue("id", f.task.ID)
			rec := httptest.NewRecorder()
			f.s.addGoal(rec, req)
			addDone <- rec.Code
		}()
		waitForLockWait(t, f.m.pg, goalFenceMarker)
		return nil
	}}
	done, cancelled := f.complete(db.WithTaskCompletionHooks(context.Background(), hooks))
	if !done || !cancelled {
		t.Fatalf("completion holding the fence first: done=%v cancelled=%v", done, cancelled)
	}
	if code := <-addDone; code != 200 {
		t.Fatalf("addGoal = %d", code)
	}
	v, err := f.task.Store.GoalCompletion(context.Background())
	if err != nil || v.Open != 1 {
		t.Fatalf("goal set after add: %+v err=%v", v, err)
	}
	st, completed, _, _ := f.stored(t)
	if st == "done" || completed {
		t.Fatalf("task left done with an open goal: status=%q completed=%v", st, completed)
	}
	if mem := f.task.lifecycleSnapshot(); mem.Status == "done" || mem.CompletedAt != 0 {
		t.Fatalf("in-memory task left done: %+v", mem)
	}
}

// The main agent's set_goals path: AddNode(KindGoal) blocks behind the completion,
// commits after "done", and the wired revive callback (server.go: resume :=
// s.reviveTask) brings the task back. The task never ends done with an open goal.
func TestTerminalFenceAgentGoalBehindCommittedDoneRevivesTask(t *testing.T) {
	f := newFenceFixture(t)
	addErr := make(chan error, 1)
	hooks := db.TaskCompletionHooks{AfterLock: func() error {
		go func() {
			// agent/tools.go addOneGoal, then setGoals' resumeTask callback.
			_, err := f.task.Store.AddNode(db.KindGoal, map[string]any{"text": "agent late"}, 0, "open", db.OriginMainAgent, nil)
			if err == nil {
				f.s.reviveTask(f.task)
			}
			addErr <- err
		}()
		waitForLockWait(t, f.m.pg, goalFenceMarker)
		return nil
	}}
	done, cancelled := f.complete(db.WithTaskCompletionHooks(context.Background(), hooks))
	if !done || !cancelled {
		t.Fatalf("completion holding the fence first: done=%v cancelled=%v", done, cancelled)
	}
	if err := <-addErr; err != nil {
		t.Fatal(err)
	}
	st, completed, _, _ := f.stored(t)
	if st == "done" || completed {
		t.Fatalf("task left done with an open agent goal: status=%q completed=%v", st, completed)
	}
	if mem := f.task.lifecycleSnapshot(); mem.Status == "done" || mem.CompletedAt != 0 {
		t.Fatalf("in-memory task left done: %+v", mem)
	}
}

// An operator pause, delete or a timeout settlement that lands after the judgement
// wins: the completion refuses, writes nothing and cancels nothing.
func TestTerminalFenceOperatorStateWins(t *testing.T) {
	cases := []struct {
		name  string
		apply func(t *testing.T, f *fenceFixture)
		check func(t *testing.T, f *fenceFixture)
	}{
		{"pause", func(t *testing.T, f *fenceFixture) {
			// DB pause only: the engine pause flag is what completionHolds checks; the
			// fence must hold on its own.
			if err := f.m.ApplyTaskPause(f.task.ID); err != nil {
				t.Fatal(err)
			}
		}, func(t *testing.T, f *fenceFixture) {
			if st, completed, paused, _ := f.stored(t); st != "running" || completed || !paused {
				t.Fatalf("pause undone: status=%q completed=%v paused=%v", st, completed, paused)
			}
		}},
		{"archived", func(t *testing.T, f *fenceFixture) {
			if _, err := f.m.pg.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, f.id); err != nil {
				t.Fatal(err)
			}
		}, func(t *testing.T, f *fenceFixture) {
			// GetTask hides soft-deleted rows; read the row itself.
			var st string
			var completed bool
			if err := f.m.pg.QueryRow(`SELECT status, completed_at IS NOT NULL FROM tasks WHERE id=$1`, f.id).Scan(&st, &completed); err != nil {
				t.Fatal(err)
			}
			if st != "running" || completed {
				t.Fatalf("deleted task completed: status=%q completed=%v", st, completed)
			}
		}},
		{"delete", func(t *testing.T, f *fenceFixture) {
			if _, err := f.m.DeleteTask(f.task.ID, DeleteTaskOptions{}); err != nil {
				t.Fatal(err)
			}
		}, func(t *testing.T, f *fenceFixture) {
			if _, _, _, missing := f.stored(t); !missing {
				t.Fatal("deleted task row came back")
			}
		}},
		{"timeout", func(t *testing.T, f *fenceFixture) {
			if won, err := f.m.SetTaskStatusGuarded(f.task.ID, "timeout"); err != nil || !won {
				t.Fatalf("timeout won=%v err=%v", won, err)
			}
		}, func(t *testing.T, f *fenceFixture) {
			if st, _, _, _ := f.stored(t); st != "timeout" {
				t.Fatalf("timeout overwritten: status=%q", st)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFenceFixture(t)
			ctx := context.Background()
			if !f.s.engine.completionHolds(ctx, f.task) {
				t.Fatal("fixture: completion predicate does not hold")
			}
			tc.apply(t, f)
			if done, cancelled := f.complete(ctx); done || cancelled {
				t.Fatalf("completion beat the operator: done=%v cancelled=%v", done, cancelled)
			}
			tc.check(t, f)
		})
	}
}

// The operator's pause arrives while the completion holds the fence. The pause is
// serialized behind the commit: it is refused because the task is already terminal,
// and the completion is not undone either. Exactly one side wins, durably.
func TestTerminalFencePauseBehindCommittedDoneIsRefusedNotMixed(t *testing.T) {
	f := newFenceFixture(t)
	pauseErr := make(chan error, 1)
	hooks := db.TaskCompletionHooks{AfterLock: func() error {
		go func() {
			// A pause from another server process: the raw row update, without the
			// in-process taskStateMu that the completion holds.
			res, err := f.m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1 AND deleted_at IS NULL AND paused=false
  AND status NOT IN ('done','failed','timeout')`, f.id)
			if err == nil {
				if n, _ := res.RowsAffected(); n == 0 {
					err = errors.New("pause refused: task terminal")
				}
			}
			pauseErr <- err
		}()
		waitForLockWait(t, f.m.pg, "UPDATE tasks SET paused=true")
		return nil
	}}
	done, _ := f.complete(db.WithTaskCompletionHooks(context.Background(), hooks))
	err := <-pauseErr
	st, completed, paused, _ := f.stored(t)
	if !done || err == nil || st != "done" || !completed || paused {
		t.Fatalf("mixed outcome: done=%v pauseErr=%v status=%q completed=%v paused=%v", done, err, st, completed, paused)
	}
}

// A crash between the "done" UPDATE and COMMIT leaves nothing behind: after a restart
// (a fresh Manager reloading from PostgreSQL) the task is running with no completion
// stamp, no worker was cancelled, and the next completion succeeds exactly once.
func TestTerminalFenceRestartAfterUncommittedDone(t *testing.T) {
	f := newFenceFixture(t)
	crash := errors.New("injected: process died before COMMIT")
	hooks := db.TaskCompletionHooks{BeforeCommit: func() error { return crash }}
	done, cancelled := f.complete(db.WithTaskCompletionHooks(context.Background(), hooks))
	if done || cancelled {
		t.Fatalf("uncommitted done: done=%v cancelled=%v", done, cancelled)
	}

	m2, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m2.Close() })
	m2.LoadExisting() // the server's restart path rebuilds handles from PostgreSQL
	reloaded, ok := m2.Task(f.task.ID)
	if !ok {
		t.Fatal("task not reloaded after restart")
	}
	if st := reloaded.lifecycleSnapshot(); st.Status != "running" || st.CompletedAt != 0 {
		t.Fatalf("reloaded task status=%q completed_at=%d, want running and unstamped", st.Status, st.CompletedAt)
	}
	if st, completed, _, _ := f.stored(t); st != "running" || completed {
		t.Fatalf("stored status=%q completed=%v", st, completed)
	}

	f2 := &fenceFixture{m: m2, s: newAdmissionTestServer(m2, nil), task: reloaded, id: f.id}
	if done, cancelled := f2.complete(context.Background()); !done || !cancelled {
		t.Fatalf("completion after restart: done=%v cancelled=%v", done, cancelled)
	}
	if st, completed, _, _ := f2.stored(t); st != "done" || !completed {
		t.Fatalf("stored after completion: status=%q completed=%v", st, completed)
	}
	if done, cancelled := f2.complete(context.Background()); done || cancelled {
		t.Fatalf("duplicate completion: done=%v cancelled=%v", done, cancelled)
	}
	res, err := m2.CompleteTaskIfGoalsMet(context.Background(), f.task.ID, false)
	if err != nil || res.Won || res.Reason != db.TaskCompletionTerminal {
		t.Fatalf("duplicate fenced completion: %+v err=%v", res, err)
	}
}

// The goalless settlement uses the same fence: a paused goalless task is not settled,
// and a goal added to it means it is no longer goalless.
func TestTerminalFenceGoallessSettlement(t *testing.T) {
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("goalless fence", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if res, err := m.CompleteTaskIfGoalsMet(ctx, task.ID, false); err != nil || res.Won || res.Reason != db.GoalReasonNoGoals {
		t.Fatalf("goal completion without goals: %+v err=%v", res, err)
	}
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	if res, err := m.CompleteTaskIfGoalsMet(ctx, task.ID, true); err != nil || res.Won || res.Reason != db.TaskCompletionPaused {
		t.Fatalf("paused goalless task settled: %+v err=%v", res, err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=false WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddGoal(map[string]any{"text": "now has a goal"}, db.OriginOperator); err != nil {
		t.Fatal(err)
	}
	if res, err := m.CompleteTaskIfGoalsMet(ctx, task.ID, true); err != nil || res.Won || res.Reason != db.GoalReasonGoalsOpen {
		t.Fatalf("goalless settlement ignored a new open goal: %+v err=%v", res, err)
	}
	if mem := task.lifecycleSnapshot(); mem.Status != "running" {
		t.Fatalf("in-memory status=%q", mem.Status)
	}
}
