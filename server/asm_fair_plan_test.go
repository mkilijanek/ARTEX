package server

// Fair deterministic planning between the baseline re-check and new discovery (#484). Synthetic data only: the
// baseline hosts b<i>.asm-t.example and the new CT names n<i>.asm-t.example resolve to addresses outside the owned
// CIDR (198.51.100.0/24), so each costs exactly one dns_resolve call and nothing is dialled.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// fairStats is what one run checked: the baseline hosts and the new CT names with a finished dns_resolve, those
// recorded budget_exhausted PLAN_BUDGET, the work items truncated by the cap, and the run's end.
type fairStats struct {
	base, newNames, baseDeferred, newDeferred, truncated int
	status, stop, wwwScan                                string
	elapsed                                              time.Duration
}

func (s fairStats) String() string {
	return fmt.Sprintf("base_checked=%d base_plan_budget=%d new_checked=%d new_plan_budget=%d truncated=%d www_port_scan=%s status=%s/%s run=%v",
		s.base, s.baseDeferred, s.newNames, s.newDeferred, s.truncated, s.wwwScan, s.status, s.stop, s.elapsed.Round(time.Millisecond))
}

func fairName(prefix string, i int) string { return fmt.Sprintf("%s%04d.asm-t.example", prefix, i) }

// fairIP is the address of the i-th synthetic name: every ownedEvery-th one (0: none) in the owned CIDR without a
// listener (one dns_resolve and one port scan), the others outside it (one dns_resolve).
func fairIP(i, ownedEvery int) string {
	if ownedEvery > 0 && i%ownedEvery == 0 {
		return fmt.Sprintf("203.0.113.%d", 100+i%90)
	}
	return fmt.Sprintf("198.51.100.%d", 1+i%250)
}

// fairFixture is the pipeline fixture with the given cap (run_max_tool_calls), a complete baseline of nBase hosts and
// nNew new names in CT (besides www), LLM disabled; see fairIP for ownedEvery.
func fairFixture(t *testing.T, capCalls, nBase, nNew, ownedEvery int, mut ...func(*asm.Asset)) *asmFixture {
	t.Helper()
	f, _ := newPipelineFixture(t, fmt.Sprintf(`{"user_agent":%q,"top_ports":5,"run_max_tool_calls":%d}`, asmActiveUA, capCalls))
	f.noLLM()
	ct := []string{"www.asm-t.example"}
	f.res.mu.Lock()
	for i := 0; i < nNew; i++ {
		f.res.names[fairName("n", i)] = []string{fairIP(i, ownedEvery)}
		ct = append(ct, fairName("n", i))
	}
	var assets []asm.Asset
	at := f.clock.Now().Add(-24 * time.Hour).UTC()
	for i := 0; i < nBase; i++ {
		f.res.names[fairName("b", i)] = []string{fairIP(i, ownedEvery)}
		assets = append(assets, asm.Asset{Host: fairName("b", i), IPs: []string{fairIP(i, ownedEvery)},
			Ownership: asm.OwnershipUnverified, FirstSeen: at, LastSeen: at.Add(time.Duration(i) * time.Second)})
		for _, m := range mut {
			m(&assets[len(assets)-1])
		}
	}
	f.res.mu.Unlock()
	f.look.mu.Lock()
	f.look.ct = ct
	f.look.mu.Unlock()
	if nBase > 0 {
		pg, bg := f.s.m.pg, context.Background()
		prev, err := pg.CreateASMRun(bg, db.ASMRun{ScheduleID: f.sched.ID, Status: db.ASMRunComplete, Complete: true})
		if err != nil {
			t.Fatal(err)
		}
		b, err := asm.MarshalAssets(assets)
		if err != nil {
			t.Fatal(err)
		}
		for name, c := range map[string][]byte{"assets.json": b, "findings.json": []byte("[]")} {
			if _, err := pg.PutASMRunArtifact(bg, prev.ID, name, c); err != nil {
				t.Fatal(err)
			}
		}
	}
	return f
}

func fairMeasure(t *testing.T, f *asmFixture) (*db.ASMRun, fairStats) {
	t.Helper()
	t0 := time.Now()
	run := f.mustRun(ASMRunRequest{})
	st := fairStats{elapsed: time.Since(t0), status: string(run.Status), stop: run.StopReason}
	st.wwwScan = "absent"
	for _, e := range f.coverage(run.ID).Entries {
		if e.Check == asm.CheckPortScan && e.Target == "www.asm-t.example" {
			st.wwwScan = string(e.Outcome) + "/" + e.Detail
		}
		if e.Check != asm.CheckDNS {
			continue
		}
		isBase, isNew := strings.HasPrefix(e.Target, "b0"), strings.HasPrefix(e.Target, "n0")
		switch {
		case e.Outcome == asm.CoverageBudgetExhausted && e.Detail == asmFPDetailPlanBudget && isBase:
			st.baseDeferred++
		case e.Outcome == asm.CoverageBudgetExhausted && e.Detail == asmFPDetailPlanBudget && isNew:
			st.newDeferred++
		case e.Outcome == asm.CoverageOK && isBase:
			st.base++
		case e.Outcome == asm.CoverageOK && isNew:
			st.newNames++
		}
	}
	for _, st2 := range f.workStates(run.ID) {
		if strings.Contains(st2, "/"+asm.WorkDetailTruncated+" ") {
			st.truncated++
		}
	}
	return run, st
}

// The measurement behind the share (#484): caps of 40 and 200 tool calls, baselines of 0.5x, 1x, 2x and 4x the cap and
// 20 new CT names. Run with ARTEX_ASM_MEASURE=1; the table is in the PR.
func TestASMFairPlanMeasure(t *testing.T) {
	if os.Getenv("ARTEX_ASM_MEASURE") == "" {
		t.Skip("measurement only: set ARTEX_ASM_MEASURE=1")
	}
	const nNew = 20
	for _, c := range [][3]float64{{40, 0.5, 0}, {40, 1, 0}, {40, 2, 0}, {40, 4, 0}, {200, 0.5, 0}, {200, 1, 0}, {200, 2, 0},
		{200, 4, 0}, {200, 0.5, 4}, {200, 1, 4}, {200, 2, 4}, {200, 4, 4}} {
		capCalls, mult, owned := int(c[0]), c[1], int(c[2])
		nBase := int(mult * c[0])
		f := fairFixture(t, capCalls, nBase, nNew, owned)
		run, st := fairMeasure(t, f)
		hist := map[string]int{}
		for k, w := range f.workStates(run.ID) {
			hist[strings.SplitN(k, ":", 2)[0]+" "+strings.SplitN(w, " attempts", 2)[0]]++
		}
		t.Logf("cap=%d baseline=%d (%.1fx) new=%d owned_every=%d: %s deferred=%d work=%v", capCalls, nBase, mult, nNew, owned, st,
			parseASMCounters(f.reload(run).Counters)[asmCtrPlanDeferred], hist)
	}
}

// fairRun is one run of the fixture with the per-target dns_resolve outcomes of the synthetic names.
func fairRun(t *testing.T, f *asmFixture) (*db.ASMRun, fairStats, map[string]string) {
	t.Helper()
	run, st := fairMeasure(t, f)
	dns := map[string]string{}
	for _, e := range f.coverage(run.ID).Entries {
		if e.Check == asm.CheckDNS && (strings.HasPrefix(e.Target, "b0") || strings.HasPrefix(e.Target, "n0")) {
			dns[e.Target] = string(e.Outcome) + "/" + e.Detail
		}
	}
	return run, st, dns
}

const (
	fairCap    = 200 // run_max_tool_calls of the tests
	fairSeeds  = 4   // the fixture's seed items: seed_domain, its CT and DNS items, the owned ASN
	fairShare  = (fairCap - fairSeeds) / 2
	fairNew    = 20
	fairLarger = 2 * fairCap
)

func TestASMFairPlanShare(t *testing.T) {
	for _, c := range []struct{ cap, seeds, want int }{{200, 4, 98}, {40, 4, 18}, {3000, 4, 1498}, {4, 4, 0}, {3, 4, 0}, {1, 0, 0}} {
		if got := asmBaselineShare(c.cap, c.seeds); got != c.want {
			t.Errorf("asmBaselineShare(%d, %d) = %d, want %d", c.cap, c.seeds, got, c.want)
		}
	}
}

// A baseline of twice the cap no longer starves new discovery: every new CT name is resolved and www is port-scanned,
// and the baseline gets at least its share (then what new discovery left).
func TestASMFairPlanBothKindsWithinShare(t *testing.T) {
	f := fairFixture(t, fairCap, fairLarger, fairNew, 4)
	run, st, dns := fairRun(t, f)
	if st.newNames != fairNew || st.newDeferred != 0 {
		t.Fatalf("new discovery starved: %s", st)
	}
	if st.wwwScan != string(asm.CoverageOK)+"/" {
		t.Fatalf("www not port-scanned: %s", st)
	}
	if st.base < fairShare || st.base >= fairLarger {
		t.Fatalf("baseline re-checked %d, want at least the share %d and fewer than %d: %s", st.base, fairShare, fairLarger, st)
	}
	for i := 0; i < fairShare; i++ { // the share is the head of the baseline, before any new name
		if got := dns[fairName("b", i)]; got != string(asm.CoverageOK)+"/" {
			t.Fatalf("baseline host %s of the share: %q", fairName("b", i), got)
		}
	}
	if c := parseASMCounters(f.reload(run).Counters); c["tool_calls"] > fairCap {
		t.Fatalf("tool calls %d over the cap %d", c["tool_calls"], fairCap)
	}
}

// The baseline left over is explicit: every baseline host has a dns_resolve outcome, the ones never planned are
// budget_exhausted PLAN_BUDGET (counted in plan_budget_deferred), no work item is left planned or running, and the run is
// partial tool_budget, so it is never a baseline. C1/C2: a deferred host that would now answer NXDOMAIN is kept with its
// miss counter unchanged.
func TestASMFairPlanLeftoverExplicit(t *testing.T) {
	gone := fairName("b", fairLarger-1)
	f := fairFixture(t, fairCap, fairLarger, fairNew, 4, func(a *asm.Asset) {
		if a.Host == gone {
			a.MissedRuns = 1
		}
	})
	answers := asmInstallDNSAnswers(f)
	answers.set(gone, asmNXDOMAIN)
	run, st, dns := fairRun(t, f)
	if run.Status != db.ASMRunPartial || run.Complete || run.StopReason != asmStopToolBudget {
		t.Fatalf("run %+v, want partial %s", run, asmStopToolBudget)
	}
	if st.base+st.baseDeferred != fairLarger || st.baseDeferred == 0 {
		t.Fatalf("baseline hosts without an explicit outcome: %s", st)
	}
	for i := 0; i < fairLarger; i++ {
		got := dns[fairName("b", i)]
		if got != string(asm.CoverageOK)+"/" && got != string(asm.CoverageBudgetExhausted)+"/"+asmFPDetailPlanBudget {
			t.Fatalf("baseline host %s: %q", fairName("b", i), got)
		}
	}
	if got := dns[gone]; got != string(asm.CoverageBudgetExhausted)+"/"+asmFPDetailPlanBudget {
		t.Fatalf("%s: %q, want deferred", gone, got)
	}
	if c := parseASMCounters(f.reload(run).Counters); c[asmCtrPlanDeferred] < int64(st.baseDeferred) {
		t.Fatalf("plan_budget_deferred %d < %d deferred baseline hosts", c[asmCtrPlanDeferred], st.baseDeferred)
	}
	for k, w := range f.workStates(run.ID) {
		if strings.HasPrefix(w, string(asm.WorkPlanned)+" ") || strings.HasPrefix(w, string(asm.WorkRunning)+" ") {
			t.Fatalf("work item left %s: %s", k, w)
		}
	}
	if got := recheckMissed(t, f, run, gone); got != 1 {
		t.Fatalf("deferred host %s: missed_runs %d, want 1 (kept, unchanged)", gone, got)
	}
}

// Equal inputs, equal plan: two schedules with the same baseline and CT names check and defer the same hosts, in
// their first run (cursor 0) and in their second (the same cursor, carried from the first).
func TestASMFairPlanDeterministic(t *testing.T) {
	var prev [2]map[string]string
	var prevCur [2]int64
	for i := 0; i < 2; i++ {
		f := fairFixture(t, fairCap, fairLarger, fairNew, 4)
		start := f.clock.Now()
		for j := 0; j < 2; j++ {
			f.clock.set(start.Add(time.Duration(j) * time.Minute))
			run, st, dns := fairRun(t, f)
			cur := parseASMCounters(f.reload(run).Counters)[asmCtrBaseCursor]
			if i == 1 && (!reflect.DeepEqual(prev[j], dns) || prevCur[j] != cur) {
				for k, v := range dns {
					if prev[j][k] != v {
						t.Errorf("%s: %q then %q", k, prev[j][k], v)
					}
				}
				t.Fatalf("run %d of schedule 2 planned differently (cursor %d, %d): %s", j, prevCur[j], cur, st)
			}
			prev[j], prevCur[j] = dns, cur
		}
	}
	if prevCur[1] == 0 {
		t.Fatal("the second run did not rotate")
	}
}

// A baseline within the share is re-checked in full, together with all of new discovery, and the run is complete.
func TestASMFairPlanSmallBaselineInFull(t *testing.T) {
	const n = fairShare / 2
	f := fairFixture(t, fairCap, n, fairNew, 4)
	run, st, _ := fairRun(t, f)
	if run.Status != db.ASMRunComplete || !run.Complete {
		t.Fatalf("run %+v: %s", run, st)
	}
	if st.base != n || st.baseDeferred != 0 || st.newNames != fairNew || st.newDeferred != 0 || st.wwwScan != string(asm.CoverageOK)+"/" {
		t.Fatalf("small baseline not checked in full: %s", st)
	}
	if c := parseASMCounters(f.reload(run).Counters); c[asmCtrPlanDeferred] != 0 {
		t.Fatalf("plan_budget_deferred %d", c[asmCtrPlanDeferred])
	}
}

// fairChecked is the baseline hosts with an attempted dns_resolve (ok) in run.
func fairChecked(dns map[string]string) map[string]bool {
	out := map[string]bool{}
	for k, v := range dns {
		if strings.HasPrefix(k, "b0") && v == string(asm.CoverageOK)+"/" {
			out[k] = true
		}
	}
	return out
}

// fairFirstUnchecked is the position of the first host, in the rotation of n from cur, without an ok dns_resolve in
// dns (where the next run must start).
func fairFirstUnchecked(dns map[string]string, n, cur int) int64 {
	for i := 0; i < n; i++ {
		if dns[fairName("b", (cur+i)%n)] != string(asm.CoverageOK)+"/" {
			return int64((cur + i) % n)
		}
	}
	return int64(cur)
}

// fairCycle runs f until every one of n baseline hosts was re-checked (at most maxRuns runs), checking that each run
// starts at the first host the previous one did not reach and that no host is checked twice before the cycle wraps.
// before runs ahead of each run (after the clock is set). It returns the number of runs and how many hosts each run
// re-checked for the first time in the cycle.
func fairCycle(t *testing.T, f *asmFixture, n, maxRuns int, before func()) (int, []int) {
	t.Helper()
	start := f.clock.Now()
	seen := map[string]int{}
	var first map[string]bool
	want := int64(0)
	runs := 0
	var fresh []int
	for runs < maxRuns && len(seen) < n {
		f.clock.set(start.Add(time.Duration(runs) * time.Minute))
		if before != nil {
			before()
		}
		run, st, dns := fairRun(t, f)
		runs++
		cur, ok := parseASMCounters(f.reload(run).Counters)[asmCtrBaseCursor]
		if !ok || cur != want {
			t.Fatalf("run %d starts at %d (recorded %v), want %d, the first host the previous run did not reach", runs, cur, ok, want)
		}
		want = fairFirstUnchecked(dns, n, int(cur))
		checked := fairChecked(dns)
		if runs == 1 {
			first = checked
		}
		before := len(seen)
		for h := range checked {
			if seen[h] > 0 && !(len(seen)+len(checked) > n && first[h]) {
				t.Fatalf("run %d checked %s again within the cycle (%s)", runs, h, st)
			}
			seen[h]++
		}
		if len(seen) == before {
			t.Fatalf("run %d checked no new baseline host: %s", runs, st)
		}
		fresh = append(fresh, len(seen)-before)
	}
	if len(seen) != n {
		t.Fatalf("%d of %d baseline hosts re-checked in %d runs", len(seen), n, runs)
	}
	return runs, fresh
}

// A baseline of 4x the cap is re-checked in full by consecutive runs: each run starts where the previous stopped, no
// host is skipped, and none is checked twice before the cycle wraps. The cycle's length follows from the plan, not a
// constant: every run but the last re-checks at least the share of new hosts (the rest of the baseline only gets the tool
// budget the other stages, such as fingerprinting and API document retrieval, left), so the cycle takes at most
// ceil(n / share) runs and at least ceil(n / (cap - seeds)); and as equal runs re-check equally many, exactly
// ceil(n / c) runs, c being what one run re-checks.
func TestASMFairPlanRotationCoversBaseline(t *testing.T) {
	const n = 4 * fairCap
	const most, least = (n + fairShare - 1) / fairShare, (n + fairCap - fairSeeds - 1) / (fairCap - fairSeeds)
	f := fairFixture(t, fairCap, n, fairNew, 0)
	runs, fresh := fairCycle(t, f, n, most, nil)
	for i, c := range fresh[:len(fresh)-1] {
		if c < fairShare || c != fresh[0] {
			t.Fatalf("run %d re-checked %d new hosts, want the share %d at least and as many as run 1 (%v)", i+1, c, fairShare, fresh)
		}
	}
	if want := (n + fresh[0] - 1) / fresh[0]; runs != want || runs < least || runs > most {
		t.Fatalf("cycle of %d runs (%v), want ceil(%d / %d) = %d, within [%d, %d]", runs, fresh, n, fresh[0], want, least, most)
	}
}

// fairWindowResolver closes the run's window right after the k-th baseline host it resolves in a run.
type fairWindowResolver struct {
	*asmFakeResolver
	f *asmFixture
	k int64
	n atomic.Int64
}

func (r *fairWindowResolver) Resolve(ctx context.Context, name string) (asm.Resolution, error) {
	res, err := r.asmFakeResolver.Resolve(ctx, name)
	if strings.HasPrefix(name, "b0") {
		if r.n.Add(1) == r.k {
			r.f.clock.set(r.f.window.Add(time.Second))
		}
	}
	return res, err
}

// Every run is cut by its window in the middle of the baseline (after k re-checks, before the rest stage): the cursor
// still advances by what each run re-checked, so a baseline of 4x the cap is re-checked in full within about 4x cap / k
// runs, each starting at the first host the previous did not reach.
func TestASMFairPlanRotationAdvancesUnderWindowCuts(t *testing.T) {
	const n, k = 4 * fairCap, 60
	wr := &fairWindowResolver{k: k}
	f := fairFixture(t, fairCap, n, fairNew, 0)
	wr.asmFakeResolver, wr.f = f.res, f
	f.s.asmRT().resolver = wr
	runs, _ := fairCycle(t, f, n, (n+k-1)/k+2, func() { wr.n.Store(0) })
	if runs > (n+k-1)/k+1 {
		t.Fatalf("cycle of %d runs, want at most %d", runs, (n+k-1)/k+1)
	}
}

// fairCutResolver ends the pipeline's context while it resolves name, as a process that dies there.
type fairCutResolver struct {
	*asmFakeResolver
	name string
	cut  func()
}

func (r *fairCutResolver) Resolve(ctx context.Context, name string) (asm.Resolution, error) {
	if name == r.name && r.cut != nil {
		r.cut()
		<-ctx.Done()
		return asm.Resolution{}, ctx.Err()
	}
	return r.asmFakeResolver.Resolve(ctx, name)
}

// fairRawRun is a running run of f (not driven), with its session.
func fairRawRun(t *testing.T, f *asmFixture) (*db.ASMRun, *asmSession) {
	t.Helper()
	var cov asmCovRuns
	cov.install(f)
	_, run := f.run()
	cov.mark(run)
	ses, err := f.s.asmSessionForRun(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	return run, ses
}

// The cursor is durable: a process that dies inside the baseline's rest stage leaves its run's baseline_cursor (a pass of
// the same run after a restart rotates from it again), and the run after the crashed one, ended interrupted, starts at
// the first host the crash kept it from reaching: the one being resolved.
func TestASMFairPlanCursorSurvivesRestart(t *testing.T) {
	const n = 4 * fairCap
	f := fairFixture(t, fairCap, n, fairNew, 0)
	start := f.clock.Now()
	_, _, dns1 := fairRun(t, f)
	next := fairFirstUnchecked(dns1, n, 0)
	if next == 0 {
		t.Fatal("run 1 re-checked nothing")
	}
	f.clock.set(start.Add(time.Minute))
	run2, ses := fairRawRun(t, f)
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	cutAt := (int(next) + fairShare + 3) % n // in the rest stage: after the share of run 2's rotation
	rt := f.s.asmRT()
	rt.resolver = &fairCutResolver{asmFakeResolver: f.res, name: fairName("b", cutAt), cut: func() { cancel(errors.New("process killed")) }}
	if stop := f.s.asmRunPipeline(ctx, ses); stop != "stopped" {
		t.Fatalf("cut pipeline: %q", stop)
	}
	if c := parseASMCounters(f.reload(run2).Counters)[asmCtrBaseCursor]; c != next {
		t.Fatalf("run 2 cursor %d, want %d (the first host run 1 did not reach)", c, next)
	}
	if _, cur, err := f.s.asmBaselineRotation(context.Background(), ses); err != nil || int64(cur) != next {
		t.Fatalf("a pass of run 2 after the restart rotates from %d (%v), want %d", cur, err, next)
	}
	rt.resolver = f.res
	f.s.asmDropBuf(run2.ID)
	if ended, err := f.s.asmEndStaleRun(context.Background(), f.reload(run2)); err != nil || !ended {
		t.Fatalf("recovery: ended=%v err=%v", ended, err)
	}
	f.clock.set(start.Add(2 * time.Minute))
	run3, _, _ := fairRun(t, f)
	if got := parseASMCounters(f.reload(run3).Counters)[asmCtrBaseCursor]; got != int64(cutAt) {
		t.Fatalf("run 3 after the crashed run starts at %d, want %d (the host the crash interrupted)", got, cutAt)
	}
}

// A pass of the pipeline after a restart that follows the deferral records no second PLAN_BUDGET attempt and does not
// count the deferred hosts again.
func TestASMFairPlanDeferredOnceAcrossRestart(t *testing.T) {
	f := fairFixture(t, fairCap, fairLarger, fairNew, 0)
	run, ses := fairRawRun(t, f)
	if stop := f.s.asmRunPipeline(context.Background(), ses); stop != asmStopToolBudget {
		t.Fatalf("first pass: %q", stop)
	}
	deferred := parseASMCounters(f.reload(run).Counters)[asmCtrPlanDeferred]
	if deferred == 0 {
		t.Fatal("nothing deferred")
	}
	if stop := f.s.asmRunPipeline(context.Background(), ses); stop != asmStopToolBudget {
		t.Fatalf("pass after the restart: %q", stop)
	}
	if got := parseASMCounters(f.reload(run).Counters)[asmCtrPlanDeferred]; got != deferred {
		t.Fatalf("plan_budget_deferred %d after the restart, was %d", got, deferred)
	}
	var hosts int64
	for _, e := range f.coverage(run.ID).Entries {
		k := 0
		for _, a := range e.Attempts {
			if a.Outcome == asm.CoverageBudgetExhausted && a.Detail == asmFPDetailPlanBudget {
				k++
			}
		}
		if k > 1 {
			t.Fatalf("%s %s: %d PLAN_BUDGET attempts", e.Check, e.Target, k)
		}
		if k == 1 && strings.HasPrefix(e.Target, "b0") {
			hosts++
		}
	}
	if hosts == 0 || hosts > deferred {
		t.Fatalf("%d deferred baseline hosts, counter %d", hosts, deferred)
	}
}
