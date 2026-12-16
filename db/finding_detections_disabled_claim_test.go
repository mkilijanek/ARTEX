package db

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// Issue 92 regression lane: with both automatic settings off, the claim itself must refuse an automatic run, not only
// the cleanup that stops the automatic runs already waiting. These tests put an enqueue between the two statements
// with a barrier (the claim's own advisory lock, held by the test), never with a sleep.

// claimAcross runs ClaimFindingDetectionAuto while the test holds the claim lock, waits until the claim is waiting
// at that lock (its cleanup statements have run by then), calls between, and only then lets the claim go on.
func (x *detLayer) claimAcross(autoCap int, autoAllowed bool, between func()) *ClaimedDetection {
	x.t.Helper()
	if autoCap <= 0 {
		x.t.Fatal("claimAcross needs a cap: only the capped claim takes the lock")
	}
	return x.claimAcrossBy(func(ctx context.Context) (*ClaimedDetection, error) {
		return x.d.ClaimFindingDetectionAuto(ctx, autoCap, autoAllowed)
	}, between)
}

// claimAcrossBy is claimAcross for any claim that takes the claim lock.
func (x *detLayer) claimAcrossBy(claim func(context.Context) (*ClaimedDetection, error), between func()) *ClaimedDetection {
	x.t.Helper()
	ctx, cancel := context.WithTimeout(x.ctx, 30*time.Second)
	defer cancel()
	tx, err := x.d.BeginTx(ctx, nil)
	if err != nil {
		x.t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, detectionAutoClaimLock); err != nil {
		x.t.Fatal(err)
	}
	type result struct {
		c   *ClaimedDetection
		err error
	}
	done := make(chan result, 1)
	go func() {
		c, err := claim(ctx)
		done <- result{c, err}
	}()
	waitForAdvisoryWaiter(x.t, ctx, x.d, done)
	between()
	if err := tx.Commit(); err != nil {
		x.t.Fatal(err)
	}
	r := <-done
	if r.err != nil {
		x.t.Fatal(r.err)
	}
	return r.c
}

// waitForAdvisoryWaiter returns once a session of this database waits for an advisory lock. It fails the test when
// the claim ends first (it did not reach the lock, so there is no window to test).
func waitForAdvisoryWaiter[T any](t *testing.T, ctx context.Context, d *DB, done <-chan T) {
	t.Helper()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		var n int
		if err := d.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted
			AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		select {
		case <-done:
			t.Fatal("the claim ended without waiting at the claim lock")
		case <-ctx.Done():
			t.Fatal("the claim never waited at the claim lock")
		case <-tick.C:
		}
	}
}

func (x *detLayer) attemptsOf(id int64) int {
	return x.count(`SELECT attempts FROM finding_detections WHERE id=$1`, id)
}

// An automatic run enqueued after the disabled claim stopped the waiting ones, but before it picks a run, is not
// started: it stays pending (no attempt counted), and the next disabled claim stops it as an operator stop.
func TestAutoDetectionDisabledClaimRefusesAnAutoRunEnqueuedBeforeThePick(t *testing.T) {
	x := newDetLayer(t, "auto_off_interleave")
	f := x.finding()
	var auto *FindingDetection
	c := x.claimAcross(2, false, func() {
		var err error
		if auto, _, err = x.auto(f, false); err != nil {
			t.Fatal(err)
		}
	})
	if c != nil {
		t.Fatalf("a disabled claim started run %d (automatic run %d was enqueued inside the window)", c.ID, auto.ID)
	}
	if st, n := x.status(auto.ID), x.attemptsOf(auto.ID); st != "pending" || n != 0 {
		t.Fatalf("the automatic run enqueued inside the window: status=%s attempts=%d", st, n)
	}
	if c, err := x.d.ClaimFindingDetectionAuto(x.ctx, 2, false); err != nil || c != nil {
		t.Fatalf("the next disabled claim: %v %v", c, err)
	}
	if st, code := x.status(auto.ID), x.text(`SELECT COALESCE(end_code,'') FROM finding_detections WHERE id=$1`, auto.ID); st != "stopped" || code != "operator_stop" {
		t.Fatalf("after the next disabled claim: status=%s end_code=%s", st, code)
	}
	if n := x.count(`SELECT count(*) FROM finding_detections WHERE status='running'`); n != 0 {
		t.Fatalf("%d running runs with the trigger off", n)
	}
}

// A manual run queued behind an automatic one (higher id, so the claim order reaches the automatic run first) is
// claimed while the trigger is off, and the automatic run is not.
func TestAutoDetectionDisabledClaimTakesTheManualRunBehindAnAutoRun(t *testing.T) {
	x := newDetLayer(t, "auto_off_manual_behind")
	var auto, manual *FindingDetection
	c := x.claimAcross(2, false, func() {
		var err error
		if auto, _, err = x.auto(x.finding(), false); err != nil {
			t.Fatal(err)
		}
		manual = x.create(x.finding(), "engine")
	})
	if manual.ID <= auto.ID {
		t.Fatalf("setup: the manual run %d must queue behind the automatic run %d", manual.ID, auto.ID)
	}
	if c == nil || c.ID != manual.ID {
		t.Fatalf("with the trigger off the claim must take the manual run %d behind automatic run %d, got %+v", manual.ID, auto.ID, c)
	}
	if st, n := x.status(auto.ID), x.attemptsOf(auto.ID); st == "running" || n != 0 {
		t.Fatalf("the automatic run: status=%s attempts=%d", st, n)
	}
}

// The retry cap holds across a switch-off: the last allowed attempt, enqueued inside the window, is not started, is
// stopped as an operator stop, is never a retry candidate, and no attempt beyond the cap can be made. The cap itself
// is covered by TestAutoRetryIsCappedAtTheMaximumNumberOfAttempts and, on the scheduler side, by
// TestAutoDetectionRetryStartsTheNextAttemptAfterTheDelayAndStopsAtTheCap and TestAutoDetectionRetryNeedsAnAutomaticModeOn.
func TestAutoDetectionDisabledClaimKeepsTheRetryCap(t *testing.T) {
	x := newDetLayer(t, "auto_off_retry_cap")
	const max = 3
	f := x.finding()
	for attempt := 1; attempt < max; attempt++ {
		run, created, err := x.autoMax(f, true, max)
		if err != nil || !created || run.AutoAttempt != attempt {
			t.Fatalf("attempt %d: %+v created=%t err=%v", attempt, run, created, err)
		}
		x.exec(`UPDATE finding_detections SET status='failed', end_code='load_error', finished_at=now() - interval '2 hours' WHERE id=$1`, run.ID)
	}
	var last *FindingDetection
	c := x.claimAcross(2, false, func() {
		var created bool
		var err error
		if last, created, err = x.autoMax(f, true, max); err != nil || !created || last.AutoAttempt != max {
			t.Fatalf("last attempt: %+v created=%t err=%v", last, created, err)
		}
	})
	if c != nil {
		t.Fatalf("a disabled claim started run %d", c.ID)
	}
	if n := x.attemptsOf(last.ID); n != 0 {
		t.Fatalf("the last attempt was claimed %d times with the trigger off", n)
	}
	if c, err := x.d.ClaimFindingDetectionAuto(x.ctx, 2, false); err != nil || c != nil {
		t.Fatalf("the next disabled claim: %v %v", c, err)
	}
	if st := x.status(last.ID); st != "stopped" {
		t.Fatalf("the last attempt: status=%s", st)
	}
	if slices.Contains(x.candidates(0, max), f) {
		t.Fatal("a finding whose last attempt was stopped by the switch is a retry candidate")
	}
	if _, _, err := x.autoMax(f, true, max); !errors.Is(err, ErrDetectionAutoRunExists) {
		t.Fatalf("an attempt beyond the cap: err=%v", err)
	}
	if n := x.count(`SELECT count(*) FROM finding_detections WHERE finding_id=$1 AND trigger_kind='auto'`, f); n != max {
		t.Fatalf("automatic runs = %d, want %d", n, max)
	}
}

// The existing policy for a run that is already running when the trigger goes off: it is left running (the switch
// stops waiting runs only) and it still counts against the cap once the trigger is on again.
func TestAutoDetectionDisabledClaimLeavesARunningAutoRunAlone(t *testing.T) {
	x := newDetLayer(t, "auto_off_running")
	running, _, err := x.auto(x.finding(), false)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := x.d.ClaimFindingDetectionAuto(x.ctx, 1, true); err != nil || c == nil || c.ID != running.ID {
		t.Fatalf("claim with the trigger on: %v %v", c, err)
	}
	manual := x.create(x.finding(), "engine")
	if c, err := x.d.ClaimFindingDetectionAuto(x.ctx, 1, false); err != nil || c == nil || c.ID != manual.ID {
		t.Fatalf("claim with the trigger off: %v %v", c, err)
	}
	if st, code := x.status(running.ID), x.text(`SELECT COALESCE(end_code,'') FROM finding_detections WHERE id=$1`, running.ID); st != "running" || code != "" {
		t.Fatalf("the running automatic run after the switch-off: status=%s end_code=%s", st, code)
	}
	waiting, _, err := x.auto(x.finding(), false)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := x.d.ClaimFindingDetectionAuto(x.ctx, 1, true); err != nil || c != nil {
		t.Fatalf("the running run no longer counts against the cap: %v %v", c, err)
	}
	if st := x.status(waiting.ID); st != "pending" {
		t.Fatalf("the waiting automatic run: status=%s", st)
	}
}
