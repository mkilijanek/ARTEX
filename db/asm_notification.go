package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/mkilijanek/artex/notify"
)

// asmNotifyLock is the first key of the advisory lock that serialises the notification of one run.
const asmNotifyLock = 0x41534d4e // "ASMN"

// AddASMRunNotification records the asm_run_completed event of a finished run, at most once per run: a second call for
// the same run (a repeated finalisation, a restart that reconciles the run again) finds the event and adds nothing. It
// reports whether it added one. The event is not about a finding, so finding_id is 0 (as for the channel test
// message); the run is identified by snapshot.asm_run.run_id.
//
// The check and the insert run under a transaction-scoped advisory lock keyed by the run, so two callers cannot both
// pass the check. There is no unique index: the notification tables are not part of the ASM migration, and a run
// ends once, so the lookup is a scan of one kind of a small table, once per run.
func (d *DB) AddASMRunNotification(ctx context.Context, snap notify.Snapshot) (bool, error) {
	if snap.ASMRun == nil || snap.ASMRun.RunID <= 0 {
		return false, errors.New("asm run notification without a run")
	}
	snap.Kind = notify.EventASMRunCompleted
	raw, err := json.Marshal(snap)
	if err != nil {
		return false, fmt.Errorf("serialise asm run notification: %w", err)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after a commit
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, int32(asmNotifyLock), int32(snap.ASMRun.RunID)); err != nil {
		return false, err
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM notification_events
		WHERE kind=$1 AND (snapshot->'asm_run'->>'run_id')::bigint = $2)`, notify.EventASMRunCompleted, snap.ASMRun.RunID).Scan(&exists); err != nil {
		return false, err
	}
	if exists {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,0,$2)`,
		notify.EventASMRunCompleted, string(raw)); err != nil {
		return false, err
	}
	return true, tx.Commit()
}
