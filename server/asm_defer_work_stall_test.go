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
