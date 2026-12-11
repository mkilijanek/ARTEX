package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Finding assignee (issue #78, docs/design-analyst-accounts.md section 5, migration 5009). The assignee is operator
// metadata: DBFinding keeps it out of JSON, and nothing here is read by an agent tool.

// ErrAssigneeInactive reports that the account to assign does not exist, is disabled or is deleted. The caller cannot
// tell which: the reply must not reveal whether an account exists.
var ErrAssigneeInactive = errors.New("assignee: unknown or inactive account")

// Reasons recorded in finding_assignment_events.reason.
const (
	AssignReasonAssign  = "assign"  // an operator set the assignee
	AssignReasonClear   = "clear"   // an operator removed the assignee
	AssignReasonDisable = "disable" // the account was disabled: the system cleared the assignment
	AssignReasonDelete  = "delete"  // the account was deleted: the system cleared the assignment
)

// FindingAssignmentEvent is one row of the audit trail. ActorID is the operator (or, for disable and delete, the
// administrator who took the account out of service); FromID and ToID are nil for "nobody".
type FindingAssignmentEvent struct {
	ID        int64
	FindingID int64
	ActorID   *int64
	FromID    *int64
	ToID      *int64
	Reason    string
	At        time.Time
}

// AssignFinding sets (to != nil) or clears (to == nil) the assignee of one finding and records the change, in one
// transaction. The target account is read with FOR SHARE and must be active, so a concurrent disable or delete (which
// takes the row lock first and clears assignments before it commits) can never leave a finding assigned to an account
// that is out of service. The finding row is locked FOR UPDATE and its previous assignee read under that lock, so two
// parallel assignments produce a consistent from/to chain. changed is false (and no event is written) when the finding
// already had that assignee. A missing finding is ErrFindingNotFound; nothing else on the row is touched.
func (d *DB) AssignFinding(ctx context.Context, findingID, actorID int64, to *int64) (changed bool, err error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck
	if to != nil {
		var one int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM users WHERE id=$1 AND disabled_at IS NULL AND deleted_at IS NULL FOR SHARE`, *to).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrAssigneeInactive
		}
		if err != nil {
			return false, err
		}
	}
	var prev sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT assignee_id FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&prev)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrFindingNotFound
	}
	if err != nil {
		return false, err
	}
	if prev.Valid == (to != nil) && (to == nil || prev.Int64 == *to) {
		return false, nil // nothing changes
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET assignee_id=$2 WHERE id=$1`, findingID, nullInt(to)); err != nil {
		return false, err
	}
	reason := AssignReasonAssign
	if to == nil {
		reason = AssignReasonClear
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO finding_assignment_events (finding_id, actor_id, from_id, to_id, reason) VALUES ($1,$2,$3,$4,$5)`,
		findingID, actorID, nullInt(nullInt64Ptr(prev)), nullInt(to), reason); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func nullInt(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

// clearAssignmentsTx unassigns every finding of an account that is being taken out of service, inside the caller's
// transaction (the one that disables or deletes the account, which already holds the account's row lock). One event per
// finding is written with the given reason. It returns the number of findings unassigned.
func clearAssignmentsTx(ctx context.Context, tx *sql.Tx, accountID, actorID int64, reason string) (int64, error) {
	res, err := tx.ExecContext(ctx, `
WITH cleared AS (
  UPDATE findings SET assignee_id = NULL WHERE assignee_id = $1 RETURNING id
)
INSERT INTO finding_assignment_events (finding_id, actor_id, from_id, to_id, reason)
SELECT id, $2, $1, NULL, $3 FROM cleared`, accountID, actorID, reason)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// AssigneeOption is one entry of the assignee picker.
type AssigneeOption struct {
	ID   int64
	Name string
}

// ListAssigneeOptions returns the active accounts (not disabled, not deleted) with their display names, by name. It
// carries no user name, role or state: the picker needs nothing else.
func (d *DB) ListAssigneeOptions(ctx context.Context) ([]AssigneeOption, error) {
	rows, err := d.QueryContext(ctx, `
SELECT id, COALESCE(NULLIF(display_name, ''), username) AS name FROM users
WHERE disabled_at IS NULL AND deleted_at IS NULL ORDER BY lower(COALESCE(NULLIF(display_name, ''), username)), id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AssigneeOption
	for rows.Next() {
		var o AssigneeOption
		if err := rows.Scan(&o.ID, &o.Name); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// ListFindingAssignmentEvents returns the audit trail of one finding, oldest first.
func (d *DB) ListFindingAssignmentEvents(ctx context.Context, findingID int64) ([]FindingAssignmentEvent, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, finding_id, actor_id, from_id, to_id, reason, at FROM finding_assignment_events WHERE finding_id=$1 ORDER BY id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingAssignmentEvent
	for rows.Next() {
		var e FindingAssignmentEvent
		var a, f, t sql.NullInt64
		if err := rows.Scan(&e.ID, &e.FindingID, &a, &f, &t, &e.Reason, &e.At); err != nil {
			return nil, err
		}
		e.ActorID, e.FromID, e.ToID = nullInt64Ptr(a), nullInt64Ptr(f), nullInt64Ptr(t)
		out = append(out, e)
	}
	return out, rows.Err()
}
