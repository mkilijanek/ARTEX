package db

import (
	"context"
	"database/sql"
	"errors"
)

// Terminal "done" transition fenced on the task row (issue #249, PR 2).
//
// The tasks row is the common fence between the goal set and the task's lifecycle:
//
//   - CompleteTaskIfGoalsMet locks the row FOR UPDATE, then evaluates the goal
//     predicate and writes "done" in the same transaction. Under READ COMMITTED the
//     predicate statement runs after the lock is granted, so it sees every goal
//     write committed before that point.
//   - Every goal create/edit/delete takes the same row FOR SHARE in the transaction
//     that writes the goal (lockTaskForGoalWrite). A goal write therefore lands
//     either entirely before the predicate is read (the task is not completed) or
//     after "done" committed (the add/edit handler sees a terminal task and revives
//     it).
//   - Pause (ApplyTaskPause), delete (DeleteTaskCascade) and the timeout settlement
//     (SetTerminalStatusGuarded) update or lock the same row; the completion refuses
//     a paused, deleted or already terminal task. Nothing is ever restored after the
//     fact, so an operator's state can't be undone by a completion.
//
// ProveGoal is deliberately not part of the fence: it only moves a goal from open to
// met, which can never make a refused completion wrong; the next round re-judges.

// Reasons CompleteTaskIfGoalsMet reports when it does not complete the task. The goal
// reasons (GoalReasonNoGoals, GoalReasonGoalsOpen) are reported as they are.
const (
	TaskCompletionMissing  = "task_missing"
	TaskCompletionDeleted  = "task_deleted"
	TaskCompletionPaused   = "task_paused"
	TaskCompletionTerminal = "task_terminal"
)

// TaskCompletion is the outcome of CompleteTaskIfGoalsMet.
type TaskCompletion struct {
	// Won is true when this call committed "done".
	Won bool
	// Reason is "" when Won, else a TaskCompletion* constant or a goal reason.
	Reason  string
	Verdict GoalCompletionVerdict
}

// TaskCompletionHooks are test barriers inside the completion transaction. They are
// read from the context only; production code never sets them.
type TaskCompletionHooks struct {
	// AfterLock runs once the task row is locked, before the goal predicate is read.
	AfterLock func() error
	// BeforeCommit runs after the "done" UPDATE, before COMMIT. An error rolls back.
	BeforeCommit func() error
}

type taskCompletionHooksKey struct{}

// WithTaskCompletionHooks returns a context carrying test barriers for
// CompleteTaskIfGoalsMet.
func WithTaskCompletionHooks(ctx context.Context, h TaskCompletionHooks) context.Context {
	return context.WithValue(ctx, taskCompletionHooksKey{}, h)
}

// CompleteTaskIfGoalsMet writes the terminal "done" status only if, in one
// transaction holding the task row lock, the task exists, is not deleted, not paused,
// not terminal, and its goal set is complete. allowNoGoals admits a task with no
// goals (the goalless direct-inject branch); otherwise no goals means not complete.
// A refusal is not an error: Won=false with a Reason.
func (d *DB) CompleteTaskIfGoalsMet(ctx context.Context, taskID int64, allowNoGoals bool) (TaskCompletion, error) {
	var out TaskCompletion
	hooks, _ := ctx.Value(taskCompletionHooksKey{}).(TaskCompletionHooks)
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	var expID int64
	var status string
	var paused, deleted bool
	err = tx.QueryRowContext(ctx, `
SELECT exploration_id, status, paused, deleted_at IS NOT NULL
  FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&expID, &status, &paused, &deleted)
	if errors.Is(err, sql.ErrNoRows) {
		out.Reason = TaskCompletionMissing
		return out, nil
	}
	if err != nil {
		return out, err
	}
	switch {
	case deleted:
		out.Reason = TaskCompletionDeleted
		return out, nil
	case paused || status == "paused":
		out.Reason = TaskCompletionPaused
		return out, nil
	case IsTerminal(status):
		out.Reason = TaskCompletionTerminal
		return out, nil
	}
	if hooks.AfterLock != nil {
		if err := hooks.AfterLock(); err != nil {
			return out, err
		}
	}
	v, err := goalCompletion(ctx, tx, expID)
	if err != nil {
		return out, err
	}
	out.Verdict = v
	if !v.Complete && !(allowNoGoals && v.Total == 0) {
		out.Reason = v.Reason
		return out, nil
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE tasks SET status='done', completed_at=COALESCE(completed_at, now()) WHERE id=$1`, taskID); err != nil {
		return out, err
	}
	if hooks.BeforeCommit != nil {
		if err := hooks.BeforeCommit(); err != nil {
			return out, err
		}
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	out.Won = true
	return out, nil
}

// lockTaskForGoalWrite takes the owning task row FOR SHARE inside a goal write's
// transaction (see the fence above). An exploration without a task row has no
// terminal transition to fence, so zero rows is not an error.
func lockTaskForGoalWrite(tx *sql.Tx, expID int64) error {
	_, err := tx.Exec(`SELECT 1 FROM tasks WHERE exploration_id=$1 FOR SHARE`, expID)
	return err
}
