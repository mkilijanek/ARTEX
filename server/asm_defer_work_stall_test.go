package server

// #721: asmDeferWork recorded every deferred item under one asmWorkWrite bound for the whole batch, so a database that
// was slow on each write, though well within the bound per write, lost the records after the bound ran out and the run
// its coverage. Each write now has its own bound. The stall is deterministic: the coverage writer seam (recordCov)
// delays every write by a fixed time, honouring the write's context as the database does, and then stores it.
// Synthetic data only (asm-t.example).

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
)

// asmDeferStallItems is n deferred dns_resolve items of distinct hosts under the fixture's seed domain.
func asmDeferStallItems(n int) []asm.WorkItem {
	out := make([]asm.WorkItem, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, asm.WorkItem{Kind: asm.WorkDNSResolve, Target: fmt.Sprintf("d%04d.asm-t.example", i), Origin: asmBaselineOrigin, Depth: 1})
	}
	return out
}

// asmDeferPlanBudget counts the run's dns_resolve entries whose outcome is budget_exhausted PLAN_BUDGET.
func asmDeferPlanBudget(t *testing.T, f *asmFixture, runID int64) int {
	t.Helper()
	n := 0
	for k, v := range f.covMap(runID) {
		if len(k) > len(asm.CheckDNS) && k[:len(asm.CheckDNS)] == asm.CheckDNS && v == string(asm.CoverageBudgetExhausted)+"/"+asmFPDetailPlanBudget {
			n++
		}
	}
	return n
}

// Every write of a batch slower in total than asmWorkWrite, but each well within it, is recorded: no coverage is lost,
// every item is counted in plan_budget_deferred once. Before #721 the writes after the first asmWorkWrite failed with
// "coverage … not stored: … context deadline exceeded" and the run's coverage was marked lost.
func TestASMDeferWorkSlowBatchRecordsEveryItem(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	const n = 60
	per := asmWorkWrite * 13 / 10 / n // the batch takes about 1.3 times asmWorkWrite
	pg := f.s.m.pg
	var calls atomic.Int64
	f.s.asmRT().recordCov = func(ctx context.Context, runID int64, e asm.CoverageEntry) error {
		calls.Add(1)
		select {
		case <-time.After(per):
		case <-ctx.Done():
			return ctx.Err()
		}
		_, err := pg.RecordASMCoverageNew(ctx, runID, e)
		return err
	}
	t.Cleanup(func() { f.s.asmRT().recordCov = nil })

	began := time.Now()
	if err := f.s.asmDeferWork(context.Background(), ses, asmDeferStallItems(n)); err != nil {
		t.Fatalf("asmDeferWork: %v", err)
	}
	f.s.asmRT().recordCov = nil
	if d := time.Since(began); d <= asmWorkWrite {
		t.Fatalf("the batch took %v, not longer than asmWorkWrite %v: the stall proves nothing", d, asmWorkWrite)
	}
	if calls.Load() != n {
		t.Fatalf("%d coverage writes, want %d", calls.Load(), n)
	}
	c := f.counters(run)
	if c[asmCoverageWriteFailures] != 0 || f.s.asmRT().coverageLost(run.ID) {
		t.Fatalf("counters %v, coverage lost %v: a slow batch lost coverage", c, f.s.asmRT().coverageLost(run.ID))
	}
	if c[asmCtrPlanDeferred] != n {
		t.Errorf("plan_budget_deferred %d, want %d", c[asmCtrPlanDeferred], n)
	}
	if got := asmDeferPlanBudget(t, f, run.ID); got != n {
		t.Errorf("%d deferrals recorded in coverage, want %d", got, n)
	}
}

// A write that uses up its own bound (the database does not answer) does not hold the batch for one bound per write:
// the writes after it fail at once, each logged and counted as a failed coverage write, and the run's coverage is marked
// lost (fail closed, as before #721).
func TestASMDeferWorkStuckWriteFailsTheRestAtOnce(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	const n = 30
	var calls, blocked atomic.Int64
	f.s.asmRT().recordCov = func(ctx context.Context, runID int64, e asm.CoverageEntry) error {
		calls.Add(1)
		if ctx.Err() == nil {
			blocked.Add(1)
		}
		<-ctx.Done() // never answers
		return ctx.Err()
	}
	t.Cleanup(func() { f.s.asmRT().recordCov = nil })

	began := time.Now()
	if err := f.s.asmDeferWork(context.Background(), ses, asmDeferStallItems(n)); err != nil {
		t.Fatalf("asmDeferWork: %v", err)
	}
	f.s.asmRT().recordCov = nil
	if d := time.Since(began); d > asmWorkWrite+5*time.Second {
		t.Fatalf("the batch took %v with a database that does not answer, want about one asmWorkWrite (%v)", d, asmWorkWrite)
	}
	if calls.Load() != n || blocked.Load() != 1 {
		t.Fatalf("%d writes, %d of them waited for the database; want %d and 1", calls.Load(), blocked.Load(), n)
	}
	c := f.counters(run)
	if c[asmCoverageWriteFailures] != n || !f.s.asmRT().coverageLost(run.ID) {
		t.Fatalf("counters %v, coverage lost %v: every write failed and the coverage must be marked lost", c, f.s.asmRT().coverageLost(run.ID))
	}
	if c[asmCtrPlanDeferred] != 0 {
		t.Errorf("plan_budget_deferred %d: no deferral was recorded", c[asmCtrPlanDeferred])
	}
}

// asmSlowCoverage makes every coverage write of f wait per before it is stored (a database that is slow but answers),
// honouring the write's context as the database does. It counts the writes that reached the database in stored.
func asmSlowCoverage(t *testing.T, f *asmFixture, per time.Duration, stored *atomic.Int64) {
	t.Helper()
	pg := f.s.m.pg
	f.s.asmRT().recordCov = func(ctx context.Context, runID int64, e asm.CoverageEntry) error {
		select {
		case <-time.After(per):
		case <-ctx.Done():
			return ctx.Err()
		}
		if _, err := pg.RecordASMCoverageNew(ctx, runID, e); err != nil {
			return err
		}
		stored.Add(1)
		return nil
	}
	t.Cleanup(func() { f.s.asmRT().recordCov = nil })
}

// asmLedgerProbe takes the run's ledger lock over and over, as asmSettleCalls (the run's end) and asmLog do, until stop
// is closed, and returns the longest it had to wait for it.
func asmLedgerProbe(led *asmLedger, stop <-chan struct{}) <-chan time.Duration {
	out := make(chan time.Duration, 1)
	go func() {
		var longest time.Duration
		for {
			select {
			case <-stop:
				out <- longest
				return
			default:
			}
			began := time.Now()
			led.mu.Lock()
			longest = max(longest, time.Since(began))
			led.mu.Unlock()
			time.Sleep(20 * time.Millisecond)
		}
	}()
	return out
}

// With the run's ledger open (a run this process drives), a batch of deferrals on a database that is slow but answers
// holds the ledger lock one item at a time: the run's end (asmSettleCalls) and asmLog wait at most about one write for
// it, not the whole batch, and every item is still recorded. Before the review of #723 the whole batch was one
// asmUnlessSettled call, and the lock was held for the whole batch (here about 16 s).
func TestASMDeferWorkHoldsTheLedgerOneItemAtATime(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	led := f.s.asmRT().openLedger(run.ID)
	const n, per = 40, 400 * time.Millisecond // the batch takes about 16 s, longer than asmWorkWrite
	var stored atomic.Int64
	asmSlowCoverage(t, f, per, &stored)

	stop := make(chan struct{})
	longest := asmLedgerProbe(led, stop)
	err := f.s.asmDeferWork(context.Background(), ses, asmDeferStallItems(n))
	close(stop)
	wait := <-longest
	f.s.asmRT().recordCov = nil
	t.Logf("longest wait for the ledger lock during a %d-item batch at %v per write: %v (asmWorkWrite %v)", n, per, wait, asmWorkWrite)
	if err != nil {
		t.Fatalf("asmDeferWork: %v", err)
	}
	if wait > asmWorkWrite/2 {
		t.Errorf("the ledger lock was held %v at once, want about one write (%v), far less than the batch", wait, per)
	}
	c := f.counters(run)
	if stored.Load() != n || c[asmCtrPlanDeferred] != n || c[asmCoverageWriteFailures] != 0 || f.s.asmRT().coverageLost(run.ID) {
		t.Fatalf("stored %d, counters %v, coverage lost %v: want all %d recorded", stored.Load(), c, f.s.asmRT().coverageLost(run.ID), n)
	}
}

// A batch the run's end overtakes (its ledger is closed part way, as asmSettleCalls does) writes nothing more, and every
// item it did not write is counted as a failed coverage write with the run's coverage marked lost: an item is either
// stored or accounted for, never dropped silently.
func TestASMDeferWorkLateItemsAreCountedNotDropped(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	led := f.s.asmRT().openLedger(run.ID)
	const n, closeAfter = 30, 10
	var stored atomic.Int64
	asmSlowCoverage(t, f, 100*time.Millisecond, &stored)
	go func() {
		for stored.Load() < closeAfter {
			time.Sleep(10 * time.Millisecond)
		}
		led.mu.Lock()
		led.closed = true // the calls are settled: every later write is late
		led.mu.Unlock()
	}()
	if err := f.s.asmDeferWork(context.Background(), ses, asmDeferStallItems(n)); err != nil {
		t.Fatalf("asmDeferWork: %v", err)
	}
	f.s.asmRT().recordCov = nil
	c := f.counters(run)
	got := stored.Load()
	if got < closeAfter || got >= n {
		t.Fatalf("stored %d, want the run's end to overtake the batch part way (at least %d, fewer than %d)", got, closeAfter, n)
	}
	if got+c[asmCoverageWriteFailures] != n || !f.s.asmRT().coverageLost(run.ID) {
		t.Fatalf("stored %d + failed %d != %d (counters %v), coverage lost %v: a late item was dropped silently",
			got, c[asmCoverageWriteFailures], n, c, f.s.asmRT().coverageLost(run.ID))
	}
	if int64(asmDeferPlanBudget(t, f, run.ID)) != got || c[asmCtrPlanDeferred] != got {
		t.Errorf("coverage holds %d deferrals and plan_budget_deferred %d, want the %d stored", asmDeferPlanBudget(t, f, run.ID), c[asmCtrPlanDeferred], got)
	}
}

// asmCloseWork on a database that is slow but answers closes every planned item with its not_run attempt, however long
// the whole batch takes: before #723's review its writes shared one asmWorkWrite bound and the tail failed with
// "close work: … context deadline exceeded".
func TestASMCloseWorkSlowDatabaseClosesEveryItem(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	rev, err := asmDiscoveryRevision(ses)
	if err != nil {
		t.Fatal(err)
	}
	const n = 40
	if _, _, err := f.s.m.pg.EnqueueASMWorkCut(context.Background(), run.ID, rev, 10*n, asm.DefaultWorkAttempts, asmDeferStallItems(n)); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	var stored atomic.Int64
	asmSlowCoverage(t, f, asmWorkWrite*13/10/n, &stored) // the batch takes about 1.3 times asmWorkWrite
	if err := f.s.asmCloseWork(context.Background(), ses, rev, asm.ReasonWindowClosed); err != nil {
		t.Fatalf("asmCloseWork: %v", err)
	}
	f.s.asmRT().recordCov = nil
	closed := 0
	for k, v := range f.covMap(run.ID) {
		if len(k) > len(asm.CheckDNS) && k[:len(asm.CheckDNS)] == asm.CheckDNS && v == string(asm.CoverageNotRun)+"/"+asm.ReasonWindowClosed {
			closed++
		}
	}
	planned := 0
	for _, w := range discWork(t, f, run.ID) {
		if w.State == asm.WorkPlanned {
			planned++
		}
	}
	c := f.counters(run)
	if closed != n || planned != 0 || c[asmCoverageWriteFailures] != 0 || f.s.asmRT().coverageLost(run.ID) {
		t.Fatalf("%d not_run attempts, %d items left planned, counters %v, coverage lost %v: want all %d closed", closed, planned, c, f.s.asmRT().coverageLost(run.ID), n)
	}
}

// asmRecordSteps on a database that is slow but answers records every attempt, however long the whole batch takes.
func TestASMRecordStepsSlowDatabaseRecordsEveryAttempt(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	const n = 40
	var pairs [][2]string
	for _, it := range asmDeferStallItems(n) {
		pairs = append(pairs, [2]string{asm.CheckPortScan, it.Target})
	}
	var stored atomic.Int64
	asmSlowCoverage(t, f, asmWorkWrite*13/10/n, &stored)
	f.s.asmRecordSteps(context.Background(), ses, pairs, asm.CoverageBudgetExhausted, asmReasonBudget)
	f.s.asmRT().recordCov = nil
	c := f.counters(run)
	if stored.Load() != n || c[asmCoverageWriteFailures] != 0 || f.s.asmRT().coverageLost(run.ID) {
		t.Fatalf("stored %d, counters %v, coverage lost %v: want all %d attempts recorded", stored.Load(), c, f.s.asmRT().coverageLost(run.ID), n)
	}
}

// A write that succeeds just before its bound runs out does not make the rest of the sequence fail (the sequence
// decides on the write's error, not on its timer).
func TestASMWriteSeqSuccessNearTheBoundIsNotStuck(t *testing.T) {
	f := discFixture(t, "")
	run, _ := discSession(t, f)
	seq := f.s.newASMWriteSeq(context.Background(), run.ID)
	if !seq.step(func(c context.Context) error {
		<-c.Done() // the write "finished" as its bound ran out, and reported success
		return nil
	}) {
		t.Fatal("first step refused")
	}
	var second error
	if !seq.step(func(c context.Context) error { second = c.Err(); return nil }) {
		t.Fatal("second step refused")
	}
	if seq.stuck || second != nil {
		t.Fatalf("stuck %v, second step's context %v: a successful write must not poison the sequence", seq.stuck, second)
	}
	if !seq.step(func(c context.Context) error { <-c.Done(); return c.Err() }) {
		t.Fatal("third step refused")
	}
	if !seq.stuck {
		t.Fatal("a write that failed with its deadline must make the sequence stuck")
	}
}

// asmCloseAfter closes the run's ledger (as asmSettleCalls does at the run's end) once at least k coverage writes were
// stored, between two steps of a sequence.
func asmCloseAfter(led *asmLedger, stored *atomic.Int64, k int64) {
	go func() {
		for stored.Load() < k {
			time.Sleep(10 * time.Millisecond)
		}
		led.mu.Lock()
		led.closed = true
		led.mu.Unlock()
	}()
}

// asmEnqueueStallItems plans the n items of asmDeferStallItems as durable work of the session's run and returns its
// revision.
func asmEnqueueStallItems(t *testing.T, f *asmFixture, ses *asmSession, n int) asm.WorkRevision {
	t.Helper()
	rev, err := asmDiscoveryRevision(ses)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.m.pg.EnqueueASMWorkCut(context.Background(), ses.run.ID, rev, 10*n, asm.DefaultWorkAttempts, asmDeferStallItems(n)); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	return rev
}

// asmClosedNotRun counts the run's dns_resolve entries whose outcome is not_run WINDOW_CLOSED.
func asmClosedNotRun(f *asmFixture, runID int64) map[string]bool {
	out := map[string]bool{}
	for k, v := range f.covMap(runID) {
		if len(k) > len(asm.CheckDNS) && k[:len(asm.CheckDNS)] == asm.CheckDNS && v == string(asm.CoverageNotRun)+"/"+asm.ReasonWindowClosed {
			out[k[len(asm.CheckDNS)+1:]] = true
		}
	}
	return out
}

// With the run's ledger open, asmCloseWork on a database that is slow but answers holds the ledger lock one item at a
// time (the run's end waits about one item for it, not the batch) and closes every item.
func TestASMCloseWorkHoldsTheLedgerOneItemAtATime(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	led := f.s.asmRT().openLedger(run.ID)
	const n, per = 30, 400 * time.Millisecond // the batch takes about 12 s, longer than asmWorkWrite
	rev := asmEnqueueStallItems(t, f, ses, n)
	var stored atomic.Int64
	asmSlowCoverage(t, f, per, &stored)

	stop := make(chan struct{})
	longest := asmLedgerProbe(led, stop)
	err := f.s.asmCloseWork(context.Background(), ses, rev, asm.ReasonWindowClosed)
	close(stop)
	wait := <-longest
	f.s.asmRT().recordCov = nil
	t.Logf("longest wait for the ledger lock during asmCloseWork of %d items at %v per write: %v", n, per, wait)
	if err != nil {
		t.Fatalf("asmCloseWork: %v", err)
	}
	if wait > asmWorkWrite/2 {
		t.Errorf("the ledger lock was held %v at once, want about one item (%v), far less than the batch", wait, per)
	}
	if got := len(asmClosedNotRun(f, run.ID)); got != n || stored.Load() != n {
		t.Fatalf("%d not_run attempts (%d stored), want %d", got, stored.Load(), n)
	}
}

// asmCloseWork overtaken by the run's end part way: every item it closed is skipped with its not_run attempt, every
// item after it stays planned (as it was), and each attempt not written is counted as a failed coverage write with
// the run's coverage marked lost, never dropped silently.
func TestASMCloseWorkLateItemsStayPlannedAndAreCounted(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	led := f.s.asmRT().openLedger(run.ID)
	const n, closeAfter = 30, 10
	rev := asmEnqueueStallItems(t, f, ses, n)
	var stored atomic.Int64
	asmSlowCoverage(t, f, 100*time.Millisecond, &stored)
	asmCloseAfter(led, &stored, closeAfter)
	if err := f.s.asmCloseWork(context.Background(), ses, rev, asm.ReasonWindowClosed); err != nil {
		t.Fatalf("asmCloseWork: %v", err)
	}
	f.s.asmRT().recordCov = nil
	got := stored.Load()
	if got < closeAfter || got >= n {
		t.Fatalf("stored %d, want the run's end to overtake the batch part way (at least %d, fewer than %d)", got, closeAfter, n)
	}
	c := f.counters(run)
	if got+c[asmCoverageWriteFailures] != n || !f.s.asmRT().coverageLost(run.ID) {
		t.Fatalf("stored %d + failed %d != %d (counters %v), coverage lost %v: a late attempt was dropped silently",
			got, c[asmCoverageWriteFailures], n, c, f.s.asmRT().coverageLost(run.ID))
	}
	notRun := asmClosedNotRun(f, run.ID)
	planned, skipped := 0, 0
	for _, w := range discWork(t, f, run.ID) {
		switch w.State {
		case asm.WorkPlanned:
			planned++
			if notRun[w.Item.Target] {
				t.Errorf("late item %s stayed planned but has a not_run attempt", w.Item.Target)
			}
		case asm.WorkSkipped:
			skipped++
			if !notRun[w.Item.Target] {
				t.Errorf("item %s was skipped without its not_run attempt", w.Item.Target)
			}
		default:
			t.Errorf("item %s is %s", w.Item.Target, w.State)
		}
	}
	if int64(skipped) != got || planned != n-skipped {
		t.Errorf("%d skipped, %d planned; want %d skipped (the attempts stored) and the other %d planned", skipped, planned, got, n-int(got))
	}
}

// asmRecordSteps overtaken by the run's end part way: each attempt is either stored or counted as a failed coverage
// write with the run's coverage marked lost.
func TestASMRecordStepsLateAttemptsAreCounted(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	led := f.s.asmRT().openLedger(run.ID)
	const n, closeAfter = 30, 10
	var pairs [][2]string
	for _, it := range asmDeferStallItems(n) {
		pairs = append(pairs, [2]string{asm.CheckPortScan, it.Target})
	}
	var stored atomic.Int64
	asmSlowCoverage(t, f, 100*time.Millisecond, &stored)
	asmCloseAfter(led, &stored, closeAfter)
	f.s.asmRecordSteps(context.Background(), ses, pairs, asm.CoverageBudgetExhausted, asmReasonBudget)
	f.s.asmRT().recordCov = nil
	got := stored.Load()
	if got < closeAfter || got >= n {
		t.Fatalf("stored %d, want the run's end to overtake the batch part way (at least %d, fewer than %d)", got, closeAfter, n)
	}
	c := f.counters(run)
	if got+c[asmCoverageWriteFailures] != n || !f.s.asmRT().coverageLost(run.ID) {
		t.Fatalf("stored %d + failed %d != %d (counters %v), coverage lost %v: a late attempt was dropped silently",
			got, c[asmCoverageWriteFailures], n, c, f.s.asmRT().coverageLost(run.ID))
	}
}

// An error that ends asmCloseWork early (here the database stopped answering: one write used up its bound, and the
// next item's close fails at once) keeps the failed writes counted so far: they are added to the run's counters before
// the error is returned.
func TestASMCloseWorkErrorKeepsTheFailedCounters(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	rev := asmEnqueueStallItems(t, f, ses, 3)
	f.s.asmRT().recordCov = func(ctx context.Context, _ int64, _ asm.CoverageEntry) error {
		<-ctx.Done() // never answers
		return ctx.Err()
	}
	t.Cleanup(func() { f.s.asmRT().recordCov = nil })
	err := f.s.asmCloseWork(context.Background(), ses, rev, asm.ReasonWindowClosed)
	f.s.asmRT().recordCov = nil
	if err == nil {
		t.Fatal("asmCloseWork returned nil, want the close error after the database stopped answering")
	}
	if c := f.counters(run); c[asmCoverageWriteFailures] < 1 || !f.s.asmRT().coverageLost(run.ID) {
		t.Fatalf("counters %v after %v: the failed write counted before the error was dropped", c, err)
	}
}
