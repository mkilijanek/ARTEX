package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ASMAgentKey is the agent key of an ASM run's conversation (ADR 0018 section 4.1, phase 3). The agent row is seeded by
// the server; its tool list is a code-owned restricted profile, so the row, its bindings and its prompt cannot widen it.
const ASMAgentKey = "asm"

// ErrASMRunNotRunning is returned by a write on a run that is not in status running.
var ErrASMRunNotRunning = errors.New("asm: the run is not running")

// ASMRunForConversation returns the run whose conversation is convID (the newest one if a test or a later phase links
// several). ErrASMNotFound when the conversation belongs to no run. asm_runs.conversation_id has no index (migration
// 5007 is shipped), so this is a scan of a small table.
func (d *DB) ASMRunForConversation(ctx context.Context, convID int64) (*ASMRun, error) {
	if convID <= 0 {
		return nil, ErrASMNotFound
	}
	r, err := scanASMRun(d.QueryRowContext(ctx, `SELECT `+asmRunCols+` FROM asm_runs WHERE conversation_id=$1 ORDER BY id DESC LIMIT 1`, convID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrASMNotFound
	}
	return r, err
}

// LatestCompleteASMRun returns the baseline run of a schedule (ADR 5): the newest run with status complete whose
// complete flag is set, other than excludeRunID. nil, nil when there is none (the first run).
func (d *DB) LatestCompleteASMRun(ctx context.Context, scheduleID, excludeRunID int64) (*ASMRun, error) {
	r, err := scanASMRun(d.QueryRowContext(ctx, `SELECT `+asmRunCols+` FROM asm_runs
		WHERE schedule_id=$1 AND id<>$2 AND status=$3 AND complete ORDER BY id DESC LIMIT 1`, scheduleID, excludeRunID, ASMRunComplete))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// ASMRunTx is one read-modify-write of a run: the run row is locked (SELECT ... FOR UPDATE) for the life of the
// transaction, so two tool calls of one run never lose each other's update of an artifact or of the counters.
type ASMRunTx struct {
	ctx context.Context
	tx  *sql.Tx
	// Run is the locked row as read at the start of the transaction.
	Run *ASMRun
}

// WithASMRun runs fn in a transaction that holds the run row locked and commits when fn returns nil.
func (d *DB) WithASMRun(ctx context.Context, runID int64, fn func(*ASMRunTx) error) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	run, err := scanASMRun(tx.QueryRowContext(ctx, `SELECT `+asmRunCols+` FROM asm_runs WHERE id=$1 FOR UPDATE`, runID))
	if errors.Is(err, sql.ErrNoRows) {
		return ErrASMNotFound
	}
	if err != nil {
		return err
	}
	if err := fn(&ASMRunTx{ctx: ctx, tx: tx, Run: run}); err != nil {
		return err
	}
	return tx.Commit()
}

// Artifact returns the content of an artifact of the locked run; found is false when it was never written.
func (t *ASMRunTx) Artifact(name string) (content []byte, truncated, found bool, err error) {
	err = t.tx.QueryRowContext(t.ctx, `SELECT content, truncated FROM asm_run_artifacts WHERE run_id=$1 AND name=$2`, t.Run.ID, name).Scan(&content, &truncated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, false, nil
	}
	return content, truncated, err == nil, err
}

// PutArtifact stores an artifact of the locked run, with the caps of PutASMRunArtifact.
func (t *ASMRunTx) PutArtifact(name string, content []byte) (*ASMArtifact, error) {
	return putASMRunArtifact(t.ctx, t.tx, t.Run.ID, name, content)
}

// SetCounters replaces the run's counters document (a JSON object).
func (t *ASMRunTx) SetCounters(counters []byte) error {
	_, err := t.tx.ExecContext(t.ctx, `UPDATE asm_runs SET counters=$2::jsonb WHERE id=$1`, t.Run.ID, string(counters))
	return err
}

// SetOwnedPrefixes replaces the run's frozen owned prefixes (a JSON array of CIDR strings).
func (t *ASMRunTx) SetOwnedPrefixes(prefixes []byte) error {
	_, err := t.tx.ExecContext(t.ctx, `UPDATE asm_runs SET owned_prefixes=$2::jsonb WHERE id=$1`, t.Run.ID, string(prefixes))
	return err
}

// Finish ends the run: status complete or partial, the complete flag (the baseline gate) and the stop reason.
func (t *ASMRunTx) Finish(status string, complete bool, stopReason string) error {
	if status != ASMRunComplete && status != ASMRunPartial {
		return fmt.Errorf("asm: a run finishes as complete or partial, not %q", status)
	}
	if status != ASMRunComplete {
		complete = false
	}
	_, err := t.tx.ExecContext(t.ctx, `UPDATE asm_runs SET status=$2, complete=$3, stop_reason=$4, finished_at=NOW() WHERE id=$1`,
		t.Run.ID, status, complete, stopReason)
	return err
}

// ---- run orchestration (ADR 0018 phase 5) ----------------------------------------------------------------------------

// ErrASMRunActive is returned by StartASMRun when the schedule already has a queued or running run (ADR 3.3: one run
// of a schedule at a time). The active run is returned with it.
var ErrASMRunActive = errors.New("asm: the schedule already has an active run")

// ASMRunStart is what the runner supplies to open a run.
type ASMRunStart struct {
	ScheduleID    int64
	WindowEnd     time.Time
	OwnedPrefixes []byte // JSON array of CIDR strings frozen at start
	Counters      []byte // JSON object
	OutOfWindow   bool
	OutOfWindowBy string
	StartedAt     time.Time
}

// StartASMRun inserts a queued run unless the schedule has an active one. The check and the insert are one transaction
// that holds the schedule row locked, so two starts of one schedule (two API calls, or the API and a scheduler) can
// never both succeed.
func (d *DB) StartASMRun(ctx context.Context, in ASMRunStart) (*ASMRun, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var locked int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM asm_schedules WHERE id=$1 FOR UPDATE`, in.ScheduleID).Scan(&locked); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrASMNotFound
	} else if err != nil {
		return nil, err
	}
	active, err := scanASMRun(tx.QueryRowContext(ctx, `SELECT `+asmRunCols+` FROM asm_runs WHERE schedule_id=$1 AND status IN ($2,$3) ORDER BY id DESC LIMIT 1`,
		in.ScheduleID, ASMRunQueued, ASMRunRunning))
	if err == nil {
		return active, ErrASMRunActive
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	prefixes, counters := string(in.OwnedPrefixes), string(in.Counters)
	if prefixes == "" {
		prefixes = "[]"
	}
	if counters == "" {
		counters = "{}"
	}
	started := in.StartedAt
	if started.IsZero() {
		started = time.Now()
	}
	var win *time.Time
	if !in.WindowEnd.IsZero() {
		win = &in.WindowEnd
	}
	run, err := scanASMRun(tx.QueryRowContext(ctx, `INSERT INTO asm_runs (schedule_id, status, started_at, window_end, owned_prefixes, counters, out_of_window, out_of_window_by)
		VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8) RETURNING `+asmRunCols,
		in.ScheduleID, ASMRunQueued, started, win, prefixes, counters, in.OutOfWindow, in.OutOfWindowBy))
	if err != nil {
		return nil, err
	}
	// The coverage marker (ADR 0022 C4, #381): a run started here is created with coverage support. The marker is the
	// run's coverage totals row, written in the same transaction as the run, so a run never exists without it.
	if _, err := tx.ExecContext(ctx, `INSERT INTO asm_run_coverage_totals (run_id, attempts) VALUES ($1, 0)`, run.ID); err != nil {
		return nil, err
	}
	return run, tx.Commit()
}

// RecordASMSkippedRun stores a skipped_overlap or skipped_window row (ADR 3.3). It has no task and no artifacts.
func (d *DB) RecordASMSkippedRun(ctx context.Context, scheduleID int64, status, reason string, now time.Time) (*ASMRun, error) {
	if status != ASMRunSkippedOverlap && status != ASMRunSkippedWindow {
		return nil, fmt.Errorf("asm: %q is not a skipped status", status)
	}
	return d.CreateASMRun(ctx, ASMRun{ScheduleID: scheduleID, Status: status, StartedAt: now, FinishedAt: &now, StopReason: reason})
}

// LinkASMRun attaches the task and the conversation to a queued run and sets it running. It reports false when the run
// is no longer queued (it was failed in the meantime).
func (d *DB) LinkASMRun(ctx context.Context, runID, taskID, convID int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE asm_runs SET task_id=$2, conversation_id=$3, status=$4 WHERE id=$1 AND status=$5`,
		runID, taskID, convID, ASMRunRunning, ASMRunQueued)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// SetASMRunTask links the task to a queued run before the rest of the start, so that the task is known as an ASM run's
// from the moment it exists.
func (d *DB) SetASMRunTask(ctx context.Context, runID, taskID int64) error {
	res, err := d.ExecContext(ctx, `UPDATE asm_runs SET task_id=$2 WHERE id=$1 AND status=$3`, runID, taskID, ASMRunQueued)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrASMRunNotRunning
	}
	return nil
}

// FailASMRun ends a queued or running run as failed with a stop reason. It reports false when the run had already ended.
func (d *DB) FailASMRun(ctx context.Context, runID int64, stopReason string) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE asm_runs SET status=$2, complete=false, stop_reason=$3, finished_at=NOW() WHERE id=$1 AND status IN ($4,$5)`,
		runID, ASMRunFailed, stopReason, ASMRunQueued, ASMRunRunning)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// Fail ends the locked run as failed (never the baseline). Finish refuses failed, so a failure has its own method.
func (t *ASMRunTx) Fail(stopReason string) error {
	_, err := t.tx.ExecContext(t.ctx, `UPDATE asm_runs SET status=$2, complete=false, stop_reason=$3, finished_at=NOW() WHERE id=$1`,
		t.Run.ID, ASMRunFailed, stopReason)
	return err
}

// TaskIsASMRun reports whether the task is the task of an ASM run. Such a task is a record that findings, assets and
// the export hang off, never work for the task engine (ADR 3.2).
func (d *DB) TaskIsASMRun(ctx context.Context, taskID int64) (bool, error) {
	var one int
	err := d.QueryRowContext(ctx, `SELECT 1 FROM asm_runs WHERE task_id=$1 LIMIT 1`, taskID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// ASMArtifactPrune is the outcome of PruneASMArtifacts.
type ASMArtifactPrune struct {
	Deleted int64 // artifact rows deleted
	// LegacyKept and LegacyKeptBytes: the assets.json artifacts past the retention that were kept because the
	// schedule's legacy import is pending and reads them (#386 decision A), and their size.
	LegacyKept      int64
	LegacyKeptBytes int64
	// TruncatedOriginalsKept and TruncatedOriginalsKeptBytes: the assets.json artifacts past the retention that were
	// kept because the schedule was imported by v0.8.9m with runs_truncated > 0 and its protection is not released
	// (decision Q-R of 2026-12-26 on #675). TruncatedOriginalsProtected is the whole protected set of the schedule;
	// TruncatedOriginalsExhausted says it is larger than ASMLegacyTruncatedProtectionLimit (all of it is still kept).
	TruncatedOriginalsKept      int64
	TruncatedOriginalsKeptBytes int64
	TruncatedOriginalsProtected int64
	TruncatedOriginalsExhausted bool
}

// PruneASMArtifacts applies the retention of ADR 13 (question 5): of the runs that have artifacts, the artifacts of all
// but the newest keepRuns are deleted, and actions.log of all but the newest keepLogRuns. The artifacts of the baseline
// run (the newest complete run) are never deleted, however old: after a string of partial or failed runs the baseline
// would otherwise go and every later run would find it unreadable. Run rows are kept.
//
// While the schedule's legacy import is pending (no marker in asm_legacy_imports), the assets.json of the runs the
// import will read (asmLegacySelectionSQL: at most DefaultASMLegacyImportLimits.MaxRuns legacy runs, a set new runs
// never join) is not deleted either (owner decision A of 2026-12-25 on #386): pruning must not turn a refused import
// into one that succeeds without the pruned history. Their other artifacts, actions.log and every other schedule follow
// the normal retention. The marker is read in the same statement as the delete, and the import writes it in the
// transaction that imports, so no interleaving with an import deletes an artifact it still needs. The kept artifacts
// past the retention are counted in the result.
//
// After the import, a schedule imported by v0.8.9m with runs_truncated > 0 keeps the assets.json of all its legacy
// runs (asmLegacyTruncatedOriginalsSQL, decision Q-R of 2026-12-26 on #675) until an admin releases the protection
// (ReleaseASMLegacyTruncatedProtection). The release key is read in the same statement as the delete. More protected
// originals than ASMLegacyTruncatedProtectionLimit are all kept and reported as exhausted, never cut to the limit.
func (d *DB) PruneASMArtifacts(ctx context.Context, scheduleID int64, keepRuns, keepLogRuns int) (ASMArtifactPrune, error) {
	var out ASMArtifactPrune
	if keepRuns < 1 {
		keepRuns = 1
	}
	if keepLogRuns < 0 {
		keepLogRuns = 0
	}
	if err := d.QueryRowContext(ctx, `
WITH ranked AS (
  SELECT id, ROW_NUMBER() OVER (ORDER BY id DESC) AS rn FROM asm_runs
  WHERE schedule_id=$1 AND status NOT IN ($3,$4,$5,$6)
), base AS (
  SELECT id FROM asm_runs WHERE schedule_id=$1 AND status=$7 AND complete ORDER BY id DESC LIMIT 1
), legacy AS (`+asmLegacySelectionSQL("$1")+`
), originals AS (`+asmLegacyTruncatedOriginalsSQL("$1")+`
), due AS (
  SELECT a.run_id, a.name, a.size,
    (a.name = 'assets.json' AND a.run_id IN (SELECT id FROM legacy)) AS kept,
    (a.name = 'assets.json' AND a.run_id IN (SELECT id FROM originals)) AS kept_original
  FROM asm_run_artifacts a JOIN ranked r ON r.id = a.run_id
  WHERE r.rn>$2 AND a.run_id NOT IN (SELECT id FROM base)
), gone AS (
  DELETE FROM asm_run_artifacts a USING due
  WHERE a.run_id=due.run_id AND a.name=due.name AND NOT due.kept AND NOT due.kept_original
  RETURNING 1
)
SELECT (SELECT count(*) FROM gone), count(*) FILTER (WHERE kept), COALESCE(sum(size) FILTER (WHERE kept), 0),
  count(*) FILTER (WHERE kept_original), COALESCE(sum(size) FILTER (WHERE kept_original), 0), (SELECT count(*) FROM originals)
FROM due`,
		scheduleID, keepRuns, ASMRunSkippedOverlap, ASMRunSkippedWindow, ASMRunQueued, ASMRunRunning, ASMRunComplete).
		Scan(&out.Deleted, &out.LegacyKept, &out.LegacyKeptBytes,
			&out.TruncatedOriginalsKept, &out.TruncatedOriginalsKeptBytes, &out.TruncatedOriginalsProtected); err != nil {
		return out, err
	}
	out.TruncatedOriginalsExhausted = out.TruncatedOriginalsProtected > ASMLegacyTruncatedProtectionLimit
	res, err := d.ExecContext(ctx, `
WITH ranked AS (
  SELECT id, ROW_NUMBER() OVER (ORDER BY id DESC) AS rn FROM asm_runs
  WHERE schedule_id=$1 AND status NOT IN ($3,$4,$5,$6)
)
DELETE FROM asm_run_artifacts a USING ranked r
WHERE a.run_id=r.id AND a.name='actions.log' AND r.rn>$2`,
		scheduleID, keepLogRuns, ASMRunSkippedOverlap, ASMRunSkippedWindow, ASMRunQueued, ASMRunRunning)
	if err != nil {
		return out, err
	}
	n, _ := res.RowsAffected()
	out.Deleted += n
	return out, nil
}

// ASMBaselineOf returns the baseline of a run: the newest complete run of the same schedule that came before it (ADR 5).
// nil, nil when there is none (the run was the first).
func (d *DB) ASMBaselineOf(ctx context.Context, run *ASMRun) (*ASMRun, error) {
	r, err := scanASMRun(d.QueryRowContext(ctx, `SELECT `+asmRunCols+` FROM asm_runs
		WHERE schedule_id=$1 AND id<$2 AND status=$3 AND complete ORDER BY id DESC LIMIT 1`, run.ScheduleID, run.ID, ASMRunComplete))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}
