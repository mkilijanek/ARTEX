package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"

	"github.com/mkilijanek/artex/asm"
)

// Durable discovery work items of a run (issue #388, ADR 0022 section 2.5 and C5): the rows of asm_discovery_work
// (migration 5017) are the asm.DurableWorkItem of the run, so a restart resumes the pending items without repeating the
// done ones. No executor here (#389): these functions only record what a caller planned, claimed and settled.
//
//   - Transitions. Every change is an asm transition (Claim, Settle, Interrupt, Skip, Truncate) applied to the stored
//     item, and the UPDATE repeats the state and attempt it read in its WHERE clause, so the database and the asm model
//     cannot disagree and a lost race changes nothing.
//   - Only a running run is planned, claimed, recovered or retired (#386, owner decision 5 of 2026-12-24): the status
//     is read under the run row lock of the write's transaction (FOR SHARE, which conflicts with finalize's FOR UPDATE
//     and with the UPDATE of FailASMRun), so such a write racing the run's end is either part of the run or refused
//     with ErrASMRunNotRunning. SettleASMWork and SkipASMWork are the exception: a worker may close its own claim after
//     the run stopped, the fence decides.
//   - Concurrency. Lock order: the run row (FOR SHARE), then the per-run advisory lock (asmWorkLockClass, run id),
//     then the item rows. The advisory lock serializes the writers of one run: two claimers get disjoint items in the
//     deterministic claim order, and the cap is exact.
//   - Claim fence. A claim returns the item with its attempt number (its generation); SettleASMWork must name it. After
//     a restart RecoverASMWork interrupts the running items and the next claim starts a newer attempt, so a worker of
//     the old process can never settle it (asm.ErrWorkFenced, or asm.ErrWorkTransition while it is planned).
//   - Cap. A run accepts at most its cap of items (asm.MaxToolCalls at most, as asm.DiscoveryQueue). A new item over
//     the cap is recorded as skipped, budget_exhausted, TRUNCATED (at most the same number again); offers beyond those
//     are counted in truncated_unrecorded. asm_discovery_work_totals keeps the counts, read and advanced under the lock.
//   - Revision. An item is planned under the scope and policy revision of the caller (asm.WorkRevision) and only
//     claimed under the same one; an item of another revision is stale (ADR 0021 mode C invalidation).

// asmWorkLockClass is the first key of the advisory lock that serializes the work item writes of one run ("AWRK").
const asmWorkLockClass = 0x4157524b

// ASMWorkEnqueue is what EnqueueASMWork did with the items of one call.
type ASMWorkEnqueue struct {
	Inserted   int // new planned items
	Duplicates int // items the run already had (a replay writes nothing)
	Truncated  int // new items over the cap: recorded as skipped (budget_exhausted, TRUNCATED) or only counted
}

// ASMWorkTotals are the per-run counts of asm_discovery_work_totals.
type ASMWorkTotals struct {
	Items               int   // accepted (planned at enqueue) items
	Truncated           int   // items recorded as truncated
	TruncatedUnrecorded int64 // truncated offers beyond the recorded ones (an upper bound: a re-offer counts again)
}

// asmWorkCap is the cap of a run's items for a requested cap c: as asm.DiscoveryOptions.Limits (<= 0: the default,
// never above asm.MaxToolCalls).
func asmWorkCap(c int) int {
	if c <= 0 {
		c = asm.DefaultLimits("").RunMaxToolCalls
	}
	if c > asm.MaxToolCalls {
		c = asm.MaxToolCalls
	}
	return c
}

// lockASMWorkRun locks the run row FOR SHARE and then the per-run advisory lock, and returns the run's schedule and
// status. ErrASMNotFound when the run does not exist.
func lockASMWorkRun(ctx context.Context, tx *sql.Tx, runID int64) (int64, string, error) {
	var sid int64
	var status string
	err := tx.QueryRowContext(ctx, `SELECT schedule_id, status FROM asm_runs WHERE id=$1 FOR SHARE`, runID).Scan(&sid, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", ErrASMNotFound
	}
	if err != nil {
		return 0, "", err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, int32(asmWorkLockClass), int32(runID)); err != nil {
		return 0, "", err
	}
	return sid, status, nil
}

const asmWorkCols = `run_id, item_id, schedule_id, kind, target, origin, depth, endpoint_key, asset_key, transport, scheme, vhost,
scope_revision, policy_revision, state, attempts, max_attempts, outcome, detail, evidence`

// asmWorkOrder is the order of asm.SortWork in SQL (byte order, as Go compares strings).
const asmWorkOrder = `depth, kind COLLATE "C", target COLLATE "C", transport COLLATE "C", scheme COLLATE "C", vhost COLLATE "C",
asset_key COLLATE "C", item_id COLLATE "C"`

// scanASMWork reads one row and checks it with the asm model: the endpoint identity is rebuilt from its parts and its
// key compared with endpoint_key, and the item must validate (its ID re-derived).
func scanASMWork(sc interface{ Scan(...any) error }) (asm.DurableWorkItem, error) {
	var w asm.DurableWorkItem
	var kind, endpointKey, state, outcome string
	var e asm.EndpointIdentity
	if err := sc.Scan(&w.RunID, &w.ID, &w.ScheduleID, &kind, &w.Item.Target, &w.Item.Origin, &w.Item.Depth, &endpointKey,
		&e.AssetKey, &e.Transport, &e.Scheme, &e.VHost, &w.Revision.Scope, &w.Revision.Policy, &state, &w.Attempts,
		&w.MaxAttempts, &outcome, &w.Detail, &w.Evidence); err != nil {
		return w, err
	}
	w.Item.Kind, w.State, w.Outcome = asm.WorkKind(kind), asm.WorkState(state), asm.CoverageOutcome(outcome)
	if w.Item.Kind == asm.WorkEndpointProbe {
		host, port, err := net.SplitHostPort(w.Item.Target)
		if err != nil {
			return w, fmt.Errorf("asm: stored work item %s: target", w.ID)
		}
		if e.IP, err = netip.ParseAddr(host); err != nil {
			return w, fmt.Errorf("asm: stored work item %s: target address", w.ID)
		}
		if e.Port, err = strconv.Atoi(port); err != nil {
			return w, fmt.Errorf("asm: stored work item %s: target port", w.ID)
		}
		e.ScheduleID = w.ScheduleID
		if k, err := asm.EndpointKey(e); err != nil || k != endpointKey {
			return w, fmt.Errorf("asm: stored work item %s: endpoint key does not match its endpoint", w.ID)
		}
		w.Item.Endpoint = e
	} else if endpointKey != "" || e != (asm.EndpointIdentity{}) {
		return w, fmt.Errorf("asm: stored work item %s: endpoint fields on a %s item", w.ID, kind)
	}
	if err := w.Validate(); err != nil {
		return w, fmt.Errorf("asm: stored work item %s: %w", w.ID, err)
	}
	return w, nil
}

// insertASMWork inserts w; false when the run already has the item.
func insertASMWork(ctx context.Context, tx *sql.Tx, w asm.DurableWorkItem) (bool, error) {
	e := w.Item.Endpoint
	endpointKey := ""
	if w.Item.Kind == asm.WorkEndpointProbe {
		k, err := asm.EndpointKey(e)
		if err != nil {
			return false, err
		}
		endpointKey = k
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO asm_discovery_work (`+asmWorkCols+`)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
ON CONFLICT (run_id, item_id) DO NOTHING`,
		w.RunID, w.ID, w.ScheduleID, string(w.Item.Kind), w.Item.Target, w.Item.Origin, w.Item.Depth, endpointKey,
		e.AssetKey, e.Transport, e.Scheme, e.VHost, w.Revision.Scope, w.Revision.Policy, string(w.State), w.Attempts,
		w.MaxAttempts, string(w.Outcome), w.Detail, w.Evidence)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// updateASMWork stores the transition from -> to of one item; the WHERE clause repeats the state and attempt read
// under the lock, so the row is never changed from another state than the one the transition was computed from.
func updateASMWork(ctx context.Context, tx *sql.Tx, from, to asm.DurableWorkItem) error {
	res, err := tx.ExecContext(ctx, `UPDATE asm_discovery_work SET state=$3, attempts=$4, outcome=$5, detail=$6, evidence=$7,
  updated_at=now() WHERE run_id=$1 AND item_id=$2 AND state=$8 AND attempts=$9`,
		from.RunID, from.ID, string(to.State), to.Attempts, string(to.Outcome), to.Detail, to.Evidence, string(from.State), from.Attempts)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("asm: work item %s changed under the lock", from.ID)
	}
	return nil
}

// EnqueueASMWork records the items a running run planned under rev (normally the items its asm.DiscoveryQueue
// accepted, in the queue's order), with at most maxAttempts attempts each (asm.NewDurableWork) and at most capItems
// items for the run (asmWorkCap). In one transaction: an item the run already has is a duplicate and changes nothing (a
// replay of a call is a no-op); a new item is planned while the run is under its cap, and recorded as truncated
// (skipped, budget_exhausted, TRUNCATED) once it is at the cap. Items are taken in asm.SortWork order, so which ones the
// cap refuses does not depend on the order of the slice. ErrASMNotFound for an unknown run, ErrASMRunNotRunning when
// it is not running; an invalid item (or an endpoint of another schedule, asm.ErrWorkCrossSchedule) is an error and
// nothing is written.
func (d *DB) EnqueueASMWork(ctx context.Context, runID int64, rev asm.WorkRevision, capItems, maxAttempts int, items []asm.WorkItem) (ASMWorkEnqueue, error) {
	out, _, err := d.EnqueueASMWorkCut(ctx, runID, rev, capItems, maxAttempts, items)
	return out, err
}

// EnqueueASMWorkCut is EnqueueASMWork that also returns the items of the call the cap refused (out.Truncated of them,
// the recorded and the only counted ones), in asm.SortWork order, so the caller can record their coverage (#503). A
// replay of a recorded one is a duplicate and is not returned again.
func (d *DB) EnqueueASMWorkCut(ctx context.Context, runID int64, rev asm.WorkRevision, capItems, maxAttempts int, items []asm.WorkItem) (ASMWorkEnqueue, []asm.WorkItem, error) {
	var out ASMWorkEnqueue
	var cut []asm.WorkItem
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return out, nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	sid, status, err := lockASMWorkRun(ctx, tx, runID)
	if err != nil {
		return out, nil, err
	}
	if status != ASMRunRunning {
		return out, nil, ErrASMRunNotRunning
	}
	ws := make([]asm.DurableWorkItem, 0, len(items))
	for _, it := range items {
		w, err := asm.NewDurableWork(sid, runID, rev, it, maxAttempts)
		if err != nil {
			return ASMWorkEnqueue{}, nil, err
		}
		ws = append(ws, w)
	}
	asm.SortWork(ws)
	var t ASMWorkTotals
	err = tx.QueryRowContext(ctx, `SELECT items, truncated, truncated_unrecorded FROM asm_discovery_work_totals WHERE run_id=$1`, runID).
		Scan(&t.Items, &t.Truncated, &t.TruncatedUnrecorded)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ASMWorkEnqueue{}, nil, err
	}
	before := t
	capItems = asmWorkCap(capItems)
	for _, w := range ws {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM asm_discovery_work WHERE run_id=$1 AND item_id=$2)`, runID, w.ID).Scan(&exists); err != nil {
			return ASMWorkEnqueue{}, nil, err
		}
		switch {
		case exists:
			out.Duplicates++
			continue
		case t.Items < capItems:
			t.Items++
			out.Inserted++
		case t.Truncated < capItems:
			if w, err = w.Truncate(); err != nil {
				return ASMWorkEnqueue{}, nil, err
			}
			t.Truncated++
			out.Truncated++
			cut = append(cut, w.Item)
		default:
			t.TruncatedUnrecorded++
			out.Truncated++
			cut = append(cut, w.Item)
			continue
		}
		if ok, err := insertASMWork(ctx, tx, w); err != nil {
			return ASMWorkEnqueue{}, nil, err
		} else if !ok {
			return ASMWorkEnqueue{}, nil, fmt.Errorf("asm: work item %s appeared under the lock", w.ID)
		}
	}
	if t != before {
		if _, err := tx.ExecContext(ctx, `INSERT INTO asm_discovery_work_totals (run_id, items, truncated, truncated_unrecorded)
VALUES ($1, $2, $3, $4) ON CONFLICT (run_id) DO UPDATE SET items = EXCLUDED.items, truncated = EXCLUDED.truncated,
  truncated_unrecorded = EXCLUDED.truncated_unrecorded`, runID, t.Items, t.Truncated, t.TruncatedUnrecorded); err != nil {
			return ASMWorkEnqueue{}, nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return ASMWorkEnqueue{}, nil, err
	}
	return out, cut, nil
}

// ClaimASMWork claims up to n (at least 1) resumable items of a running run under rev, in the claim order (depth, kind,
// target, then the endpoint fields and the ID: asm.SortWork): each becomes running with one more attempt, which the
// caller passes to SettleASMWork. Items of another revision are never claimed. Two concurrent claimers of one run get
// disjoint items. An empty result means nothing is resumable. ErrASMNotFound, ErrASMRunNotRunning as EnqueueASMWork.
func (d *DB) ClaimASMWork(ctx context.Context, runID int64, rev asm.WorkRevision, n int) ([]asm.DurableWorkItem, error) {
	return d.claimASMWork(ctx, runID, rev, "", n)
}

// ClaimASMWorkKind is ClaimASMWork restricted to the items of one kind (the host scans of a run, #474, which its
// executor starts together); the claim order, the exclusivity and the errors are ClaimASMWork's.
func (d *DB) ClaimASMWorkKind(ctx context.Context, runID int64, rev asm.WorkRevision, kind asm.WorkKind, n int) ([]asm.DurableWorkItem, error) {
	if kind == "" {
		return nil, asm.ErrWorkInvalid
	}
	return d.claimASMWork(ctx, runID, rev, kind, n)
}

func (d *DB) claimASMWork(ctx context.Context, runID int64, rev asm.WorkRevision, kind asm.WorkKind, n int) ([]asm.DurableWorkItem, error) {
	if n < 1 {
		n = 1
	}
	if !rev.Valid() {
		return nil, asm.ErrWorkInvalid
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	sid, status, err := lockASMWorkRun(ctx, tx, runID)
	if err != nil {
		return nil, err
	}
	if status != ASMRunRunning {
		return nil, ErrASMRunNotRunning
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+asmWorkCols+` FROM asm_discovery_work
WHERE run_id=$1 AND state=$2 AND scope_revision=$3 AND policy_revision=$4 AND ($6 = '' OR kind = $6)
ORDER BY `+asmWorkOrder+` LIMIT $5`,
		runID, string(asm.WorkPlanned), rev.Scope, rev.Policy, n, string(kind))
	if err != nil {
		return nil, err
	}
	var planned []asm.DurableWorkItem
	for rows.Next() {
		w, err := scanASMWork(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		planned = append(planned, w)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]asm.DurableWorkItem, 0, len(planned))
	for _, w := range planned {
		c, err := w.Claim(sid, runID, rev)
		if err != nil {
			return nil, err
		}
		if err := updateASMWork(ctx, tx, w, c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, tx.Commit()
}

// SettleASMWork ends the claim attempt of an item of the run with a coverage outcome (asm.DurableWorkItem.Settle):
// done, skipped, planned again for a retry, or failed when its attempts are spent. asm.ErrWorkFenced when attempt is
// not the current claim's (the item was claimed again since), asm.ErrWorkTransition when the item is not running (a
// terminal item never changes); nothing is written then. ErrASMNotFound for an unknown run or item. The run need not be
// running: a worker may settle a claim after the run stopped, the fence decides.
func (d *DB) SettleASMWork(ctx context.Context, runID int64, itemID string, attempt int, outcome asm.CoverageOutcome, detail, evidence string) (asm.DurableWorkItem, error) {
	return d.changeASMWork(ctx, runID, itemID, func(w asm.DurableWorkItem) (asm.DurableWorkItem, error) {
		return w.Settle(attempt, outcome, detail, evidence)
	})
}

// SkipASMWork closes one planned item of the run without a further attempt (asm.DurableWorkItem.Skip): outcome
// out_of_scope, or not_run with a fixed detail token (for example the run window closed before the item was due).
// asm.ErrWorkTransition when the item is not planned (a running or terminal item never changes here); ErrASMNotFound
// for an unknown run or item. The run need not be running: the executor closes its remaining items at the window's end.
func (d *DB) SkipASMWork(ctx context.Context, runID int64, itemID string, outcome asm.CoverageOutcome, detail string) (asm.DurableWorkItem, error) {
	return d.changeASMWork(ctx, runID, itemID, func(w asm.DurableWorkItem) (asm.DurableWorkItem, error) {
		return w.Skip(outcome, detail)
	})
}

// changeASMWork applies f to one stored item of the run under the lock and stores the result.
func (d *DB) changeASMWork(ctx context.Context, runID int64, itemID string, f func(asm.DurableWorkItem) (asm.DurableWorkItem, error)) (asm.DurableWorkItem, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return asm.DurableWorkItem{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, _, err := lockASMWorkRun(ctx, tx, runID); err != nil {
		return asm.DurableWorkItem{}, err
	}
	w, err := scanASMWork(tx.QueryRowContext(ctx, `SELECT `+asmWorkCols+` FROM asm_discovery_work WHERE run_id=$1 AND item_id=$2`, runID, itemID))
	if errors.Is(err, sql.ErrNoRows) {
		return asm.DurableWorkItem{}, ErrASMNotFound
	}
	if err != nil {
		return asm.DurableWorkItem{}, err
	}
	next, err := f(w)
	if err != nil {
		return asm.DurableWorkItem{}, err
	}
	if err := updateASMWork(ctx, tx, w, next); err != nil {
		return asm.DurableWorkItem{}, err
	}
	return next, tx.Commit()
}

// RecoverASMWork interrupts every running item of the run (asm.DurableWorkItem.Interrupt: planned again while attempts
// remain, failed otherwise) and returns how many it changed. Call it when the run is resumed after a restart, before
// claiming: no worker of the old process holds a claim any more, and one that still tries to settle is fenced.
// ErrASMRunNotRunning when the run is not running.
func (d *DB) RecoverASMWork(ctx context.Context, runID int64) (int, error) {
	return d.closeASMWork(ctx, runID, string(asm.WorkRunning), nil, func(w asm.DurableWorkItem) (asm.DurableWorkItem, error) {
		return w.Interrupt()
	})
}

// RetireStaleASMWork closes the planned items of the run that were planned under another revision than rev as
// skipped, not_run, STALE_REVISION (they were never claimable under rev) and returns how many it changed. Items of rev
// and items in any other state are not touched; done items of the old revision stay as history.
// ErrASMRunNotRunning when the run is not running.
func (d *DB) RetireStaleASMWork(ctx context.Context, runID int64, rev asm.WorkRevision) (int, error) {
	if !rev.Valid() {
		return 0, asm.ErrWorkInvalid
	}
	return d.closeASMWork(ctx, runID, string(asm.WorkPlanned), &rev, func(w asm.DurableWorkItem) (asm.DurableWorkItem, error) {
		return w.Skip(asm.CoverageNotRun, asm.WorkDetailStaleRevision)
	})
}

// closeASMWork applies f to every item of the run in state (and, with notRev, of another revision than *notRev).
func (d *DB) closeASMWork(ctx context.Context, runID int64, state string, notRev *asm.WorkRevision, f func(asm.DurableWorkItem) (asm.DurableWorkItem, error)) (int, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	_, status, err := lockASMWorkRun(ctx, tx, runID)
	if err != nil {
		return 0, err
	}
	if status != ASMRunRunning {
		return 0, fmt.Errorf("%w (run %d is %s)", ErrASMRunNotRunning, runID, status)
	}
	q := `SELECT ` + asmWorkCols + ` FROM asm_discovery_work WHERE run_id=$1 AND state=$2`
	args := []any{runID, state}
	if notRev != nil {
		q += ` AND (scope_revision<>$3 OR policy_revision<>$4)`
		args = append(args, notRev.Scope, notRev.Policy)
	}
	rows, err := tx.QueryContext(ctx, q+` ORDER BY `+asmWorkOrder, args...)
	if err != nil {
		return 0, err
	}
	var ws []asm.DurableWorkItem
	for rows.Next() {
		w, err := scanASMWork(rows)
		if err != nil {
			rows.Close()
			return 0, err
		}
		ws = append(ws, w)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, w := range ws {
		next, err := f(w)
		if err != nil {
			return 0, err
		}
		if err := updateASMWork(ctx, tx, w, next); err != nil {
			return 0, err
		}
	}
	return len(ws), tx.Commit()
}

// ASMRunWork returns every work item of the run in the claim order and the run's totals. ErrASMNotFound when the run
// does not exist; a run without items has none. A stored row the asm model refuses is an error.
func (d *DB) ASMRunWork(ctx context.Context, runID int64) ([]asm.DurableWorkItem, ASMWorkTotals, error) {
	var t ASMWorkTotals
	var one int
	err := d.QueryRowContext(ctx, `SELECT 1 FROM asm_runs WHERE id=$1`, runID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, t, ErrASMNotFound
	}
	if err != nil {
		return nil, t, err
	}
	err = d.QueryRowContext(ctx, `SELECT items, truncated, truncated_unrecorded FROM asm_discovery_work_totals WHERE run_id=$1`, runID).
		Scan(&t.Items, &t.Truncated, &t.TruncatedUnrecorded)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, t, err
	}
	rows, err := d.QueryContext(ctx, `SELECT `+asmWorkCols+` FROM asm_discovery_work WHERE run_id=$1 ORDER BY `+asmWorkOrder+` LIMIT $2`,
		runID, 2*asm.MaxToolCalls+1)
	if err != nil {
		return nil, t, err
	}
	defer rows.Close()
	var out []asm.DurableWorkItem
	for rows.Next() {
		w, err := scanASMWork(rows)
		if err != nil {
			return nil, t, err
		}
		out = append(out, w)
	}
	return out, t, rows.Err()
}
