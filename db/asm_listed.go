package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"
)

// Listed owned IP literals (migration 5026, issue #386, ADR 0022 section 2.4 "C7 listed record for an owned IP
// literal", owner decisions of 2026-12-23).
//
// A listed row is scope membership only: an owned address a run listed, with the listing time. It is not an observation
// and the verified inventory of 5015 never reads it. A run writes its rows once, at finalize, in its transaction
// (ASMRunTx.RecordListed), and the same transaction prunes the schedule's listing to the retained runs (owner decision R1
// on #386, 2026-12-23). The layer stores what the caller listed; it makes no scope or ownership decision.

// ASMListedMaxPerRun is the most addresses one run lists: the per-run asset cap of the server (asmMaxRunAssets), since a
// listed address is one recorded asset of the run.
const ASMListedMaxPerRun = 5000

// ASMListedInput is one address a run listed and when it listed it.
type ASMListedInput struct {
	Address  string
	ListedAt time.Time
}

// ASMRunListed is one stored listed address of a run.
type ASMRunListed struct {
	Address  string
	Source   string
	ListedAt time.Time
}

type asmListedRow struct {
	Addr string `json:"a"`
	At   string `json:"t"`
}

// prepareASMListed validates the run's listing completely before any database access and returns its rows: an address
// that parses (no zone), at most ASMListedMaxPerRun, no duplicate, a listing time.
func prepareASMListed(source string, in []ASMListedInput) ([]asmListedRow, error) {
	bad := func(what string) error { return fmt.Errorf("%w: listed %s", ErrASMObservationInvalid, what) }
	switch {
	case len(in) > ASMListedMaxPerRun:
		return nil, bad(fmt.Sprintf("record: %d addresses over the per-run cap of %d", len(in), ASMListedMaxPerRun))
	case !asmSourceRE.MatchString(source):
		return nil, bad("source")
	}
	rows := make([]asmListedRow, 0, len(in))
	seen := map[string]bool{}
	for _, l := range in {
		a, err := netip.ParseAddr(l.Address)
		if err != nil || a.Zone() != "" {
			return nil, bad("address")
		}
		s := a.Unmap().String()
		if seen[s] {
			return nil, bad("address: listed twice")
		}
		seen[s] = true
		if l.ListedAt.IsZero() {
			return nil, bad("listed_at")
		}
		rows = append(rows, asmListedRow{Addr: s, At: l.ListedAt.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)})
	}
	return rows, nil
}

// asmListedLockClass is the first key of the transaction-level advisory lock that serialises the listing writes and
// prunes of one schedule (the second key is the schedule id).
const asmListedLockClass = 0x41534c53

// ASMListedMaxPerSchedule is the most listed rows a schedule keeps after a finalize whose schedule has retentionRuns:
// (retention_runs + 1) × ASMListedMaxPerRun, the retained runs plus a baseline outside them (owner decision R1 on #386).
// retentionRuns is clamped to the range ASMScheduleInput.Validate accepts, [1, 1000], as the prune clamps it; at the
// largest it is 1001 × 5000 = 5,005,000 rows.
func ASMListedMaxPerSchedule(retentionRuns int) int {
	return (min(max(retentionRuns, 1), asmMaxRetentionRuns) + 1) * ASMListedMaxPerRun
}

// RecordListed stores the addresses the run listed, in the run's transaction, then prunes the schedule's listing to the
// retained runs (pruneASMListed). It touches no verified row, no coverage row and no candidate row. A run's listing is
// written once; on any error nothing of it is written and nothing is pruned (the caller rolls the transaction back).
// ErrASMRunNotRunning when the locked run is not running: only the run's finalize writes its listing, before it ends
// the run in the same transaction (#386, owner decision 5), so nothing is listed or pruned for an ended run.
func (t *ASMRunTx) RecordListed(source string, in []ASMListedInput) (int, error) {
	if t.Run.Status != ASMRunRunning {
		return 0, fmt.Errorf("%w (run %d is %s)", ErrASMRunNotRunning, t.Run.ID, t.Run.Status)
	}
	rows, err := prepareASMListed(source, in)
	if err != nil {
		return 0, err
	}
	sid, ctx, tx := t.Run.ScheduleID, t.ctx, t.tx
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, int32(asmListedLockClass), int32(sid)); err != nil {
		return 0, err
	}
	if len(rows) > 0 {
		doc, err := json.Marshal(rows)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO asm_listed_addresses (schedule_id, run_id, address, source, listed_at)
SELECT $1, $2, x.a, $3, x.t FROM jsonb_to_recordset($4::jsonb) AS x(a text, t timestamptz)`,
			sid, t.Run.ID, source, string(doc)); err != nil {
			return 0, mapASMInventoryError(err)
		}
	}
	if _, err := pruneASMListed(ctx, tx, sid, t.Run.ID); err != nil {
		return 0, err
	}
	return len(rows), nil
}

// pruneASMListed keeps the listing of schedule sid to the runs the artifact retention keeps (PruneASMArtifacts) and the
// baseline, in the finalize transaction of run runID (owner decision R1 on #386, 2026-12-23). Kept are the rows of:
//   - the run being finalized (runID), always: it is ranked first, ahead of any run with a higher id, though it is still
//     running here (it becomes the newest retained run);
//   - the other newest retention_runs - 1 runs that are not skipped, queued or running, newest first (the ranking of
//     PruneASMArtifacts), so the window is the schedule's retention_runs runs with this one;
//   - the schedule's newest complete run other than runID (the baseline a diff of this run reads), even outside the window.
//
// So at most retention_runs + 1 runs keep rows, at most ASMListedMaxPerSchedule(retention_runs) rows; the count is checked
// after the delete and the transaction fails when it is over. retention_runs is read in the transaction and clamped to
// [1, 1000] (the range of ASMScheduleInput.Validate; the column's CHECK has no upper bound). Pruning is idempotent: a
// second prune with the same runs deletes nothing.
func pruneASMListed(ctx context.Context, tx *sql.Tx, sid, runID int64) (int64, error) {
	var keepRuns int
	if err := tx.QueryRowContext(ctx, `SELECT retention_runs FROM asm_schedules WHERE id = $1`, sid).Scan(&keepRuns); err != nil {
		return 0, err
	}
	keepRuns = min(max(keepRuns, 1), asmMaxRetentionRuns)
	res, err := tx.ExecContext(ctx, `WITH ranked AS (
  SELECT id, ROW_NUMBER() OVER (ORDER BY (id = $2) DESC, id DESC) AS rn FROM asm_runs
  WHERE schedule_id = $1 AND (id = $2 OR status NOT IN ($4, $5, $6, $7))
), keep AS (
  SELECT id FROM ranked WHERE rn <= $3 -- runID is rn 1 (retention_runs is at least 1): never pruned
  UNION
  (SELECT id FROM asm_runs WHERE schedule_id = $1 AND id <> $2 AND status = $8 AND complete ORDER BY id DESC LIMIT 1)
)
DELETE FROM asm_listed_addresses WHERE schedule_id = $1 AND run_id NOT IN (SELECT id FROM keep)`,
		sid, runID, keepRuns, ASMRunSkippedOverlap, ASMRunSkippedWindow, ASMRunQueued, ASMRunRunning, ASMRunComplete)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	var left int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM asm_listed_addresses WHERE schedule_id = $1`, sid).Scan(&left); err != nil {
		return 0, err
	}
	if bound := ASMListedMaxPerSchedule(keepRuns); left > bound {
		return 0, fmt.Errorf("asm listed: %d rows after pruning, over the bound of %d (retention_runs %d)", left, bound, keepRuns)
	}
	return n, nil
}

// ListASMRunListed returns the addresses run runID of schedule scheduleID listed, by address. A run of another schedule
// has none.
func (d *DB) ListASMRunListed(ctx context.Context, scheduleID, runID int64) ([]ASMRunListed, error) {
	return listASMRunListed(ctx, d, scheduleID, runID)
}

// RunListed is ListASMRunListed of the locked run, read in its transaction, so it includes the listing this transaction
// stored (RecordListed) before it commits (server asmFinalize, #386).
func (t *ASMRunTx) RunListed() ([]ASMRunListed, error) {
	return listASMRunListed(t.ctx, t.tx, t.Run.ScheduleID, t.Run.ID)
}

func listASMRunListed(ctx context.Context, q asmQuerier, scheduleID, runID int64) ([]ASMRunListed, error) {
	rows, err := q.QueryContext(ctx, `SELECT address, source, listed_at FROM asm_listed_addresses
WHERE schedule_id = $1 AND run_id = $2 ORDER BY address COLLATE "C"`, scheduleID, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ASMRunListed
	for rows.Next() {
		var l ASMRunListed
		if err := rows.Scan(&l.Address, &l.Source, &l.ListedAt); err != nil {
			return nil, err
		}
		l.ListedAt = l.ListedAt.UTC()
		out = append(out, l)
	}
	return out, rows.Err()
}
