package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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
