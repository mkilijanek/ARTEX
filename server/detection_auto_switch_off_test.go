package server

import (
	"context"
	"testing"
	"time"
)

// Issue 92 residual window: a worker reads the automatic setting, the setting is switched off, and only then does the
// worker pick a run. The pick must see the switch, so no automatic run starts and the model is never called. The
// window is held open with the claim's own advisory lock (detectionAutoClaimLockKey), never with a sleep: every
// worker has entered its claim with the trigger on, and is waiting at the lock, when the setting goes off.
func TestAutoDetectionSwitchedOffAfterTheWorkerReadTheSettingNeverCallsTheModel(t *testing.T) {
	h, _ := autoHarness(t)
	pg := h.a.s.m.pg
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	h.setAuto(settingDetectionAuto, true)
	f := h.extraFinding("pending when the trigger is switched off")

	tx, err := pg.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, detectionAutoClaimLockKey); err != nil {
		t.Fatal(err)
	}
	if !h.a.s.startAutoDetection(f, settingDetectionAuto, false) {
		t.Fatal("the automatic run was not enqueued")
	}
	runs := h.autoRuns(f)
	if len(runs) != 1 || runs[0].TriggerKind != "auto" || runs[0].Status != "pending" {
		t.Fatalf("expected one pending automatic run: %+v", runs)
	}
	h.startWorkers()
	// Wait until every worker waits at the claim lock: each has read the setting while it was on, so none of them
	// stopped the waiting run, and none can read the setting again before the lock is released.
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		var n int
		if err := pg.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted
			AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n >= h.e.concurrency {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("only %d of %d workers waited at the claim lock", n, h.e.concurrency)
		case <-tick.C:
		}
	}
	h.setAuto(settingDetectionAuto, false)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	run := h.wait(runs[0].ID, "stopped", "completed", "failed")
	if run.Status != "stopped" || run.EndCode != "operator_stop" {
		t.Fatalf("the automatic run pending at the switch-off: status=%s end_code=%s", run.Status, run.EndCode)
	}
	h.stop()
	if n := h.model.count(); n != 0 {
		t.Fatalf("the model was called %d times after the automatic trigger was switched off", n)
	}
}
