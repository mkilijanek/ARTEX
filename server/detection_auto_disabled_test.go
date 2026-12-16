package server

import (
	"context"
	"testing"
	"time"
)

// detectionAutoClaimLockKey is db.detectionAutoClaimLock, the advisory lock the capped claim takes after its cleanup
// statements. The test below fails ("never waited") if the claim stops taking it, so a change cannot pass silently.
const detectionAutoClaimLockKey = 7337741092

// Issue 92 regression lane: with both automatic settings off, an automatic run enqueued while a worker's claim is
// between its cleanup and its pick never reaches the model. The window is held open with the claim's own lock, not
// with a sleep; the model is the harness's counting fake.
func TestAutoDetectionDisabledNeverCallsTheModelForARunEnqueuedDuringTheClaim(t *testing.T) {
	h, _ := autoHarness(t) // both automatic settings off, as a fresh install has them
	pg := h.a.s.m.pg
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f := h.extraFinding("enqueued during a disabled claim")

	tx, err := pg.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, detectionAutoClaimLockKey); err != nil {
		t.Fatal(err)
	}
	h.startWorkers()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		var n int
		if err := pg.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted
			AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("no worker's claim waited at the claim lock")
		case <-tick.C:
		}
	}
	// The workers are past the cleanup that stops waiting automatic runs: enqueue one the way the scheduler does.
	if !h.a.s.startAutoDetection(f, settingDetectionAuto, false) {
		t.Fatal("the automatic run was not enqueued")
	}
	runs := h.autoRuns(f)
	if len(runs) != 1 || runs[0].TriggerKind != "auto" {
		t.Fatalf("expected one automatic run: %+v", runs)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	run := h.wait(runs[0].ID, "stopped", "completed", "failed")
	if run.Status != "stopped" || run.EndCode != "operator_stop" {
		t.Fatalf("the automatic run enqueued during the claim: status=%s end_code=%s", run.Status, run.EndCode)
	}
	h.stop()
	if n := h.model.count(); n != 0 {
		t.Fatalf("the model was called %d times with both automatic settings off", n)
	}
}
