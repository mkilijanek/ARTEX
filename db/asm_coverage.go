package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mkilijanek/artex/asm"
)

// Durable coverage manifest of a run (issue #377, ADR 0022 with its clarification 3): the rows of asm_run_coverage
// (migration 5016) are the asm.CoverageManifest of the run, written attempt by attempt as checks finish so that a crash
// keeps what was checked.
//
//   - Merge rule. Every write applies asm.MergeCoverageAttempt to the stored entry of the pair: the attempt is retained
//     in recording order (at most asm.MaxCoverageAttempts, then counted in attempts_truncated), the effective outcome is
//     the precedence over all attempts (a worse outcome replaces a better one, never the reverse) and observed records
//     any ok attempt. An attempt identical to a retained one is a replay and writes nothing. The rule is the asm one,
//     not a copy in SQL, so the database and an in-memory manifest cannot disagree.
//   - Bound. The retained attempts of a run are at most asm.MaxCoverageEntries (which bounds the pairs as well). A new
//     pair over it is ErrASMCoverageFull and writes nothing; an attempt of an existing pair over it is merged and counted
//     in attempts_truncated (as asm.CoverageManifest.Add does). The run's retained total is one row of
//     asm_run_coverage_totals, read and advanced in the same transaction under the per-run lock, so a write costs O(1)
//     and never scans the coverage rows of the run.
//   - Only a running run is written (#386, owner decision 5 of 2026-12-24): the status is checked under the run row lock
//     of the write's transaction, so an attempt racing finalize is either part of the run or refused with
//     ErrASMRunNotRunning, never stored after the run ended.
//   - Concurrency. Lock order: the run row (FOR SHARE here, FOR UPDATE inside WithASMRun), then the per-run advisory
//     lock (asmCoverageLockClass, run id), then the coverage rows. The advisory lock serializes the read-merge-write of
//     one run, so concurrent writers of one pair end as some sequential order and the bound is exact. Inside WithASMRun
//     use ASMRunTx.RecordCoverage: RecordASMCoverage on another connection would wait for the run row that the
//     caller's own transaction holds.
//   - Validation. Entries are validated by the asm model; the CHECK constraints of the table repeat the closed outcome
//     set, the token shapes and the bound of the attempt array.

// asmCoverageLockClass is the first key of the advisory lock that serializes the coverage writes of one run ("ACOV").
const asmCoverageLockClass = 0x41434f56

// asmAPIDocPassLockClass is the first key of the session advisory lock that serializes the declared-metadata passes of
// one run ("AAPD").
const asmAPIDocPassLockClass = 0x41415044

// LockASMAPIDocPass takes the run's declared-metadata pass lock, a session advisory lock held on its own connection, so
// that two passes of one run never overlap, in this process or another. waiting, when not nil, is called once before
// it blocks because another holder has the lock. The returned release unlocks and returns the connection; a
// connection whose unlock failed is discarded, which ends its session and the lock with it.
func (d *DB) LockASMAPIDocPass(ctx context.Context, runID int64, waiting func()) (release func(), err error) {
	conn, err := d.Conn(ctx)
	if err != nil {
		return nil, err
	}
	var got bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1, $2)`, int32(asmAPIDocPassLockClass), int32(runID)).Scan(&got); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if !got {
		if waiting != nil {
			waiting()
		}
		if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1, $2)`, int32(asmAPIDocPassLockClass), int32(runID)); err != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn }) // the wait may have been cut mid-call
			_ = conn.Close()
			return nil, err
		}
	}
	return func() {
		if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1, $2)`, int32(asmAPIDocPassLockClass), int32(runID)); err != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		_ = conn.Close()
	}, nil
}

// ErrASMCoverageFull is returned when a new (check, target) pair would exceed asm.MaxCoverageEntries retained attempts
// for the run. It wraps asm.ErrCoverageFull as well.
var ErrASMCoverageFull = errors.New("asm: the coverage manifest of the run is full")

// asmCoverageKey validates the attempt e and returns its normalized check and target.
func asmCoverageKey(e asm.CoverageEntry) (string, string, error) {
	n, _, err := asm.MergeCoverageAttempt(asm.CoverageEntry{}, false, e, true)
	if err != nil {
		return "", "", err
	}
	return n.Check, n.Target, nil
}

// RecordASMCoverage records one coverage attempt of the run in its own transaction (see the merge rule above).
// ErrASMNotFound when the run does not exist, ErrASMRunNotRunning when it is not running, ErrASMCoverageFull when the
// attempt is a new pair and the run is full; an invalid attempt is an error. Nothing is written on an error.
func (d *DB) RecordASMCoverage(ctx context.Context, runID int64, e asm.CoverageEntry) error {
	_, err := d.RecordASMCoverageNew(ctx, runID, e)
	return err
}

// RecordASMCoverageNew is RecordASMCoverage that also reports whether the write changed the stored entry: false for a
// replay (an attempt identical to a retained one), which writes nothing. Callers that count an attempt once, whichever
// path writes it first, count only a new one (#503).
func (d *DB) RecordASMCoverageNew(ctx context.Context, runID int64, e asm.CoverageEntry) (bool, error) {
	if _, _, err := asmCoverageKey(e); err != nil {
		return false, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockASMCoverageRun(ctx, tx, runID); err != nil {
		return false, err
	}
	changed, err := recordASMCoverage(ctx, tx, runID, e)
	if err != nil {
		return false, err
	}
	return changed, tx.Commit()
}

// lockASMCoverageRun locks the run row FOR SHARE in tx and refuses a run that is not running (#386, owner decision 5;
// see lockASMRunRunning): ErrASMNotFound when the run does not exist, ErrASMRunNotRunning when it is not running. The
// lock is held until tx ends, so an ended run's manifest never changes.
func lockASMCoverageRun(ctx context.Context, tx *sql.Tx, runID int64) error {
	var status string
	err := tx.QueryRowContext(ctx, `SELECT status FROM asm_runs WHERE id=$1 FOR SHARE`, runID).Scan(&status)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrASMNotFound
	case err != nil:
		return err
	case status != ASMRunRunning:
		return fmt.Errorf("%w (run %d is %s)", ErrASMRunNotRunning, runID, status)
	}
	return nil
}

// RecordCoverage records one coverage attempt of the locked run, like RecordASMCoverage, in the transaction of
// WithASMRun. ErrASMRunNotRunning when the locked run is not running.
func (t *ASMRunTx) RecordCoverage(e asm.CoverageEntry) error {
	if t.Run.Status != ASMRunRunning {
		return fmt.Errorf("%w (run %d is %s)", ErrASMRunNotRunning, t.Run.ID, t.Run.Status)
	}
	_, err := recordASMCoverage(t.ctx, t.tx, t.Run.ID, e)
	return err
}

const asmCoverageCols = `check_name, target, outcome, detail, evidence, observed, attempts, attempts_truncated`

func scanASMCoverage(sc interface{ Scan(...any) error }) (asm.CoverageEntry, error) {
	var e asm.CoverageEntry
	var outcome string
	var attempts []byte
	if err := sc.Scan(&e.Check, &e.Target, &outcome, &e.Detail, &e.Evidence, &e.Observed, &attempts, &e.AttemptsTruncated); err != nil {
		return e, err
	}
	e.Outcome = asm.CoverageOutcome(outcome)
	if err := json.Unmarshal(attempts, &e.Attempts); err != nil {
		return e, fmt.Errorf("asm: stored coverage attempts of (%s, %s): %w", e.Check, e.Target, err)
	}
	return e, nil
}

// recordASMCoverage merges the attempt e inside tx, which already holds a lock on the run row; changed is false for a
// replay, which writes nothing.
func recordASMCoverage(ctx context.Context, tx *sql.Tx, runID int64, e asm.CoverageEntry) (changed bool, err error) {
	check, target, err := asmCoverageKey(e)
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, int32(asmCoverageLockClass), int32(runID)); err != nil {
		return false, err
	}
	cur, err := scanASMCoverage(tx.QueryRowContext(ctx, `SELECT `+asmCoverageCols+` FROM asm_run_coverage WHERE run_id=$1 AND check_name=$2 AND target=$3`,
		runID, check, target))
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if exists {
		if err := (asm.CoverageManifest{Entries: []asm.CoverageEntry{cur}}).Validate(); err != nil {
			return false, fmt.Errorf("asm: stored coverage of run %d: %w", runID, err)
		}
	} else {
		cur = asm.CoverageEntry{}
	}
	next, changed, err := asm.MergeCoverageAttempt(cur, exists, e, true)
	if err != nil || !changed {
		return false, err
	}
	if len(next.Attempts) > len(cur.Attempts) {
		// The attempt would be retained: is there room in the run? The per-run counter answers without a scan. A run
		// without the counter row has no coverage marker (a historical run, ADR 0022 C4): the writer never creates
		// the row, which would mark the run (ASMRunCoverageVersion), so its retained attempts are counted from its
		// rows, at most asm.MaxCoverageEntries.
		var total int
		err := tx.QueryRowContext(ctx, `SELECT attempts FROM asm_run_coverage_totals WHERE run_id=$1`, runID).Scan(&total)
		if errors.Is(err, sql.ErrNoRows) {
			err = tx.QueryRowContext(ctx, `SELECT COALESCE(sum(jsonb_array_length(attempts)), 0) FROM asm_run_coverage WHERE run_id=$1`, runID).Scan(&total)
		}
		if err != nil {
			return false, err
		}
		if total >= asm.MaxCoverageEntries {
			if next, _, err = asm.MergeCoverageAttempt(cur, exists, e, false); err != nil {
				if errors.Is(err, asm.ErrCoverageFull) {
					return false, fmt.Errorf("%w: %w", ErrASMCoverageFull, err)
				}
				return false, err
			}
		}
	}
	attempts, err := json.Marshal(next.Attempts)
	if err != nil {
		return false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO asm_run_coverage (run_id, `+asmCoverageCols+`, recorded_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, now())
ON CONFLICT (run_id, check_name, target) DO UPDATE SET outcome = EXCLUDED.outcome, detail = EXCLUDED.detail,
  evidence = EXCLUDED.evidence, observed = EXCLUDED.observed, attempts = EXCLUDED.attempts,
  attempts_truncated = EXCLUDED.attempts_truncated, recorded_at = EXCLUDED.recorded_at`,
		runID, next.Check, next.Target, string(next.Outcome), next.Detail, next.Evidence, next.Observed, string(attempts), next.AttemptsTruncated)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23503" {
		return false, ErrASMNotFound
	}
	if err != nil {
		return false, err
	}
	// Advance the run's retained total by what this write retained (nothing for a truncated attempt). Only an existing
	// counter row moves: the row is the run's coverage marker, written by StartASMRun alone (#381).
	if added := len(next.Attempts) - len(cur.Attempts); added > 0 {
		if _, err = tx.ExecContext(ctx, `UPDATE asm_run_coverage_totals SET attempts = attempts + $2 WHERE run_id=$1`, runID, added); err != nil {
			return false, err
		}
	}
	return true, nil
}

// ASMRunCoverageVersion returns the coverage version of the run (ADR 0022 C4): asm.DiffCoverageVersion when the run has
// its coverage totals row, which StartASMRun writes in the transaction that creates the run, and 0 when it has none, a
// historical run created by a release without coverage support (or a skipped run, which is never diffed).
// ErrASMNotFound when the run does not exist.
func (d *DB) ASMRunCoverageVersion(ctx context.Context, runID int64) (int, error) {
	var marked sql.NullBool
	err := d.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM asm_run_coverage_totals WHERE run_id=r.id) FROM asm_runs r WHERE r.id=$1`,
		runID).Scan(&marked)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrASMNotFound
	}
	if err != nil {
		return 0, err
	}
	if marked.Bool {
		return asm.DiffCoverageVersion, nil
	}
	return 0, nil
}

// ASMRunCoverage returns the stored coverage manifest of the run, attempts included (entries ordered by check, then
// target). ErrASMNotFound when the run does not exist; a run without entries has an empty manifest. Stored rows that
// the asm model refuses, or more than asm.MaxCoverageEntries rows, are an error.
func (d *DB) ASMRunCoverage(ctx context.Context, runID int64) (asm.CoverageManifest, error) {
	var m asm.CoverageManifest
	var one int
	err := d.QueryRowContext(ctx, `SELECT 1 FROM asm_runs WHERE id=$1`, runID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return m, ErrASMNotFound
	}
	if err != nil {
		return m, err
	}
	rows, err := d.QueryContext(ctx, `SELECT `+asmCoverageCols+` FROM asm_run_coverage WHERE run_id=$1
ORDER BY check_name COLLATE "C", target COLLATE "C" LIMIT $2`, runID, asm.MaxCoverageEntries+1)
	if err != nil {
		return m, err
	}
	defer rows.Close()
	for rows.Next() {
		e, err := scanASMCoverage(rows)
		if err != nil {
			return asm.CoverageManifest{}, err
		}
		if len(m.Entries) == asm.MaxCoverageEntries {
			return asm.CoverageManifest{}, fmt.Errorf("%w: run %d has more than %d entries", ErrASMCoverageFull, runID, asm.MaxCoverageEntries)
		}
		m.Entries = append(m.Entries, e)
	}
	if err := rows.Err(); err != nil {
		return asm.CoverageManifest{}, err
	}
	if err := m.Validate(); err != nil {
		return asm.CoverageManifest{}, fmt.Errorf("asm: stored coverage of run %d: %w", runID, err)
	}
	return m, nil
}
