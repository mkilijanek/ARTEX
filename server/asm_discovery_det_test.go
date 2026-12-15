package server

// Tests of the deterministic discovery executor (asm_discovery.go, #389 [ASM-CORE-D3]). They drive asmRunDiscovery on
// a running run of the ASM fixture (asm_agent_test.go) with no LLM at all: the fake CT, DNS and RDAP providers, the
// fake resolver of the guard and a recording dialer. Synthetic data only.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// discFixture is an ASM fixture whose CT provider returns names in and out of the scope and whose seed domain resolves.
func discFixture(t *testing.T, limits string) *asmFixture {
	t.Helper()
	f := newASMFixture(t, limits)
	f.look.ct = []string{"www.asm-t.example", "cdn.asm-t.example", "secret.asm-t.example", "other.example", "*.asm-t.example"}
	f.res.names["asm-t.example"] = []string{"203.0.113.5"}
	return f
}

// discSession is a running run of f and its session.
func discSession(t *testing.T, f *asmFixture) (*db.ASMRun, *asmSession) {
	t.Helper()
	ctx, run := f.run()
	ses, err := f.s.asmSessionForRun(ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	return run, ses
}

// discWork is the run's items keyed by kind and target.
func discWork(t *testing.T, f *asmFixture, runID int64) map[string]asm.DurableWorkItem {
	t.Helper()
	items, _, err := f.s.m.pg.ASMRunWork(context.Background(), runID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]asm.DurableWorkItem{}
	for _, w := range items {
		out[string(w.Item.Kind)+" "+w.Item.Target] = w
	}
	return out
}

// discSummary is a deterministic text form of the run's items (no IDs, which include the run's schedule).
func discSummary(t *testing.T, f *asmFixture, runID int64) []string {
	t.Helper()
	var out []string
	for k, w := range discWork(t, f, runID) {
		out = append(out, fmt.Sprintf("%s %s %s/%s attempts=%d", k, w.State, w.Outcome, w.Detail, w.Attempts))
	}
	slices.Sort(out)
	return out
}

func discMustState(t *testing.T, items map[string]asm.DurableWorkItem, key string, state asm.WorkState, outcome asm.CoverageOutcome, detail string) asm.DurableWorkItem {
	t.Helper()
	w, ok := items[key]
	if !ok {
		t.Fatalf("no work item %q in %v", key, slices.Sorted(func(yield func(string) bool) {
			for k := range items {
				if !yield(k) {
					return
				}
			}
		}))
	}
	if w.State != state || w.Outcome != outcome || (detail != "*" && w.Detail != detail) {
		t.Fatalf("%s: got %s %s/%s, want %s %s/%s", key, w.State, w.Outcome, w.Detail, state, outcome, detail)
	}
	return w
}

func (f *asmFixture) resolverCalls() []string {
	f.res.mu.Lock()
	defer f.res.mu.Unlock()
	return slices.Clone(f.res.calls)
}

func (f *asmFixture) lookupCalls() []string {
	f.look.mu.Lock()
	defer f.look.mu.Unlock()
	return slices.Clone(f.look.calls)
}

func discCount(calls []string, s string) int {
	n := 0
	for _, c := range calls {
		if c == s {
			n++
		}
	}
	return n
}

// The LLM disabled (no driver, no model call) and an exhausted token budget: the deterministic plan still runs to its
// end through the tools' gated path, and the accounting and the coverage match the items one for one.
func TestASMDiscoveryRunsWithoutTheLLMAndPastTheTokenBudget(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  func() context.Context
	}{
		{"llm_disabled", context.Background},
		{"token_budget_spent", func() context.Context {
			ctx, cancel := context.WithCancelCause(context.Background())
			cancel(errASMTokenBudget) // the model's budget is spent before discovery starts
			return ctx
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := discFixture(t, "")
			run, ses := discSession(t, f)
			if err := f.s.asmRunDiscovery(tc.ctx(), ses); err != nil {
				t.Fatal(err)
			}
			items := discWork(t, f, run.ID)
			discMustState(t, items, "seed_domain asm-t.example", asm.WorkDone, asm.CoverageOK, asmWorkDetailSeed)
			discMustState(t, items, "rdap_asn AS64500", asm.WorkDone, asm.CoverageOK, "")
			discMustState(t, items, "ct_names asm-t.example", asm.WorkDone, asm.CoverageOK, "")
			discMustState(t, items, "dns_resolve asm-t.example", asm.WorkDone, asm.CoverageOK, "")
			discMustState(t, items, "dns_resolve www.asm-t.example", asm.WorkDone, asm.CoverageOK, "")
			discMustState(t, items, "dns_resolve cdn.asm-t.example", asm.WorkDone, asm.CoverageOK, "")
			if len(items) != 6 {
				t.Fatalf("items: %v", discSummary(t, f, run.ID))
			}
			// The excluded and the out-of-seed names the CT provider returned are never planned and never resolved.
			for _, n := range []string{"secret.asm-t.example", "other.example"} {
				if slices.Contains(f.resolverCalls(), n) || slices.Contains(f.lookupCalls(), "dns A "+n) {
					t.Fatalf("%s was looked up: %v %v", n, f.resolverCalls(), f.lookupCalls())
				}
				for k := range items {
					if strings.HasSuffix(k, " "+n) {
						t.Fatalf("%s was planned", n)
					}
				}
			}
			// Accounting: one counted tool call per executed item (the seed item makes none).
			c := parseASMCounters(f.reload(run).Counters)
			if c["tool_calls"] != 5 || c["refusals"] != 0 || c["ct_ok:asm-t.example"] != 1 || c["assets"] != 3 {
				t.Fatalf("counters: %v", c)
			}
			// Coverage: one entry per executed item with a host target, carrying the evidence of the item's attempt.
			want := []string{asm.CheckDNS + " asm-t.example", asm.CheckDNS + " cdn.asm-t.example", asm.CheckDNS + " www.asm-t.example", asmCheckCT + " asm-t.example"}
			slices.Sort(want)
			if got := f.covPairs(run.ID); !slices.Equal(got, want) {
				t.Fatalf("coverage %v, want %v", got, want)
			}
			for _, k := range []string{"dns_resolve www.asm-t.example", "ct_names asm-t.example"} {
				w := items[k]
				check, target, _ := asmWorkCoverage(w)
				e := f.covEntry(run.ID, check, target)
				if e.Outcome != w.Outcome || e.Evidence != asmWorkEvidence(w) || w.Evidence != e.Evidence {
					t.Fatalf("%s: coverage %+v, item %+v", k, e, w)
				}
			}
		})
	}
}

// The same fixtures twice give the same items, outcomes and coverage.
func TestASMDiscoveryIsDeterministic(t *testing.T) {
	f := discFixture(t, "")
	var sums, covs, invs [][]string
	for i := 0; i < 2; i++ {
		run, ses := discSession(t, f)
		if err := f.s.asmRunDiscovery(context.Background(), ses); err != nil {
			t.Fatal(err)
		}
		sums = append(sums, discSummary(t, f, run.ID))
		var cov []string
		for _, e := range f.coverage(run.ID).Entries {
			cov = append(cov, e.Check+" "+e.Target+" "+asmCovStr(e))
		}
		slices.Sort(cov)
		covs = append(covs, cov)
		snap, err := asm.ParseSnapshot([]byte(f.artifact(run, "assets.json")), []byte(f.artifact(run, "findings.json")))
		if err != nil {
			t.Fatal(err)
		}
		var inv []string
		for _, as := range snap.Assets {
			inv = append(inv, fmt.Sprintf("%s %s %v third_party=%v", as.Host, as.Ownership, as.IPs, as.ThirdParty))
		}
		slices.Sort(inv)
		if len(inv) != 3 {
			t.Fatalf("inventory %v", inv)
		}
		invs = append(invs, inv)
		if _, err := f.s.m.pg.FailASMRun(context.Background(), run.ID, "test"); err != nil { // one active run per schedule
			t.Fatal(err)
		}
	}
	if !slices.Equal(sums[0], sums[1]) || !slices.Equal(covs[0], covs[1]) || !slices.Equal(invs[0], invs[1]) {
		t.Fatalf("runs differ:\n%v\n%v\n%v\n%v\n%v\n%v", sums[0], sums[1], covs[0], covs[1], invs[0], invs[1])
	}
}

// A window that closed before the executor started: nothing is called, every item ends skipped not_run WINDOW_CLOSED,
// and every item with a host target has a not_run coverage entry.
func TestASMDiscoveryWindowClosedBeforeStart(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	f.clock.set(f.window)
	if err := f.s.asmRunDiscovery(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	if n := len(f.lookupCalls()) + len(f.resolverCalls()); n != 0 {
		t.Fatalf("calls after the window: %v %v", f.lookupCalls(), f.resolverCalls())
	}
	items := discWork(t, f, run.ID)
	for k := range items {
		discMustState(t, items, k, asm.WorkSkipped, asm.CoverageNotRun, asm.ReasonWindowClosed)
	}
	for _, k := range []string{"ct_names asm-t.example", "dns_resolve asm-t.example"} {
		check, target, _ := asmWorkCoverage(items[k])
		if e := f.covEntry(run.ID, check, target); e.Outcome != asm.CoverageNotRun || e.Detail != asm.ReasonWindowClosed {
			t.Fatalf("%s: %+v", k, e)
		}
	}
}

// discCutLookups runs cut while the CT lookup runs (it cuts the run's window, or changes the schedule).
type discCutLookups struct {
	*asmFakeLookups
	cut    func()
	noWait bool // cut changes the schedule, not the context
}

func (l *discCutLookups) CT(ctx context.Context, d string) ([]string, error) {
	l.cut()
	if !l.noWait {
		<-ctx.Done() // the executor's context follows the run's; a real lookup fails with it
		return nil, ctx.Err()
	}
	return l.asmFakeLookups.CT(ctx, d)
}

// The window ends while an item runs: that item is interrupted (and its coverage too), the items never attempted are
// closed not_run WINDOW_CLOSED, and nothing is called after the window.
func TestASMDiscoveryWindowCloseInterruptsTheRunningItem(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	f.s.asmRuntime.lookups = &discCutLookups{asmFakeLookups: f.look, cut: func() {
		f.clock.set(f.window)
		cancel(context.DeadlineExceeded)
	}}
	if err := f.s.asmRunDiscovery(ctx, ses); err != nil {
		t.Fatal(err)
	}
	items := discWork(t, f, run.ID)
	discMustState(t, items, "rdap_asn AS64500", asm.WorkDone, asm.CoverageOK, "")
	ct := discMustState(t, items, "ct_names asm-t.example", asm.WorkPlanned, asm.CoverageInterrupted, asm.ReasonWindowClosed)
	if ct.Attempts != 1 {
		t.Fatalf("ct attempts %d", ct.Attempts)
	}
	discMustState(t, items, "dns_resolve asm-t.example", asm.WorkSkipped, asm.CoverageNotRun, asm.ReasonWindowClosed)
	if e := f.covEntry(run.ID, asmCheckCT, "asm-t.example"); e.Outcome != asm.CoverageInterrupted {
		t.Fatalf("ct coverage %+v", e)
	}
	if e := f.covEntry(run.ID, asm.CheckDNS, "asm-t.example"); e.Outcome != asm.CoverageNotRun || e.Detail != asm.ReasonWindowClosed {
		t.Fatalf("dns coverage %+v", e)
	}
	if len(f.resolverCalls()) != 0 {
		t.Fatalf("resolved after the window: %v", f.resolverCalls())
	}
	// The run cannot end complete: its seed domain has no successful CT lookup.
	if r := f.s.asmDiscoveryGate(context.Background(), ses, parseASMCounters(f.reload(run).Counters)); r != "discovery_incomplete" {
		t.Fatalf("discovery gate %q, want discovery_incomplete (the run ends partial)", r)
	}
}

// discStopResolver stops the executor at its first resolution.
type discStopResolver struct {
	*asmFakeResolver
	once sync.Once
	stop func()
}

func (r *discStopResolver) Resolve(ctx context.Context, name string) (asm.Resolution, error) {
	r.once.Do(r.stop)
	<-ctx.Done()
	return r.asmFakeResolver.Resolve(ctx, name)
}

// A stop leaves the remaining items planned; a restart (another process: a running item is left over) resumes them
// and never repeats a done item.
func TestASMDiscoveryRestartResumesWithoutRepeatingDoneItems(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	ctx, cancel := context.WithCancelCause(context.Background())
	f.s.asmRuntime.resolver = &discStopResolver{asmFakeResolver: f.res, stop: func() { cancel(errors.New("operator stop")) }}
	if err := f.s.asmRunDiscovery(ctx, ses); !errors.Is(err, context.Canceled) {
		t.Fatalf("stopped executor: %v", err)
	}
	items := discWork(t, f, run.ID)
	discMustState(t, items, "ct_names asm-t.example", asm.WorkDone, asm.CoverageOK, "")
	discMustState(t, items, "dns_resolve asm-t.example", asm.WorkPlanned, asm.CoverageInterrupted, asmReasonStopped)
	// The previous process died holding a claim.
	rev, err := asmDiscoveryRevision(ses)
	if err != nil {
		t.Fatal(err)
	}
	held, err := f.s.m.pg.ClaimASMWork(context.Background(), run.ID, rev, 1)
	if err != nil || len(held) != 1 {
		t.Fatalf("claim %v %v", held, err)
	}
	f.s.asmRuntime.resolver = f.res
	if err := f.s.asmRunDiscovery(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	items = discWork(t, f, run.ID)
	for k, w := range items {
		if w.State != asm.WorkDone {
			t.Fatalf("%s: %s %s/%s", k, w.State, w.Outcome, w.Detail)
		}
	}
	if n := discCount(f.lookupCalls(), "ct asm-t.example"); n != 1 {
		t.Fatalf("ct ran %d times: %v", n, f.lookupCalls())
	}
	if n := discCount(f.lookupCalls(), "rdap autnum 64500"); n != 1 {
		t.Fatalf("rdap ran %d times: %v", n, f.lookupCalls())
	}
	if w := items["dns_resolve asm-t.example"]; w.Attempts < 2 || w.Attempts > asm.DefaultWorkAttempts {
		t.Fatalf("resumed item attempts %d", w.Attempts)
	}
}

// A name that never resolves is attempted exactly MaxAttempts times, then failed.
func TestASMDiscoveryRetryBound(t *testing.T) {
	f := discFixture(t, "")
	delete(f.res.names, "asm-t.example")
	run, ses := discSession(t, f)
	if err := f.s.asmRunDiscovery(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	w := discMustState(t, discWork(t, f, run.ID), "dns_resolve asm-t.example", asm.WorkFailed, asm.CoverageFailed, asm.ReasonResolveFailed)
	if w.Attempts != w.MaxAttempts || w.MaxAttempts != asm.DefaultWorkAttempts {
		t.Fatalf("attempts %d of %d", w.Attempts, w.MaxAttempts)
	}
	if n := discCount(f.resolverCalls(), "asm-t.example"); n != w.MaxAttempts {
		t.Fatalf("resolved %d times, want %d", n, w.MaxAttempts)
	}
}

// An item planned under another scope or policy revision is never executed: it is closed STALE_REVISION.
func TestASMDiscoveryNeverRunsAStaleRevision(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	old := asm.WorkRevision{Scope: "scope-old", Policy: "policy-old"}
	if _, err := f.s.m.pg.EnqueueASMWork(context.Background(), run.ID, old, 0, asm.DefaultWorkAttempts,
		[]asm.WorkItem{{Kind: asm.WorkDNSResolve, Target: "stale.asm-t.example", Depth: 1}}); err != nil {
		t.Fatal(err)
	}
	f.res.names["stale.asm-t.example"] = []string{"203.0.113.20"}
	if err := f.s.asmRunDiscovery(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	w := discMustState(t, discWork(t, f, run.ID), "dns_resolve stale.asm-t.example", asm.WorkSkipped, asm.CoverageNotRun, asm.WorkDetailStaleRevision)
	if w.Attempts != 0 || slices.Contains(f.resolverCalls(), "stale.asm-t.example") {
		t.Fatalf("the stale item ran: %+v %v", w, f.resolverCalls())
	}
}

// endpoint_probe items: an out-of-scope endpoint is refused by the gate before any dial and recorded out_of_scope under
// its endpoint key; an in-scope one (its port open in the run) is dialled through asm_service_probe and its coverage is
// under its own endpoint key (the virtual host is part of it), with the item's evidence.
func TestASMDiscoveryEndpointProbeGateAndCoverageKey(t *testing.T) {
	a := newASMActive(t, "")
	a.look.ct = []string{"www.asm-t.example"}
	a.res.names["asm-t.example"] = []string{"203.0.113.5"}
	a.record("www.asm-t.example")
	a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`) // 22, 80 and 443 open
	run := a.reload(&db.ASMRun{ID: a.run})
	ses, err := a.s.asmSessionForRun(a.ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := asmDiscoveryRevision(ses)
	if err != nil {
		t.Fatal(err)
	}
	ep := func(host, ip string, port int) asm.WorkItem {
		ak, err := asm.AssetKey(a.sched.ID, host)
		if err != nil {
			t.Fatal(err)
		}
		ad := netip.MustParseAddr(ip)
		return asm.WorkItem{Kind: asm.WorkEndpointProbe, Target: netip.AddrPortFrom(ad, uint16(port)).String(), Depth: 2,
			Endpoint: asm.EndpointIdentity{ScheduleID: a.sched.ID, AssetKey: ak, IP: ad, Port: port, Transport: "tcp", VHost: host}}
	}
	out, in := ep("cdn.asm-t.example", "198.51.100.7", 80), ep("www.asm-t.example", "203.0.113.10", 22)
	if _, err := a.s.m.pg.EnqueueASMWork(context.Background(), run.ID, rev, 0, asm.DefaultWorkAttempts, []asm.WorkItem{out, in}); err != nil {
		t.Fatal(err)
	}
	before := a.nf.count()
	if err := a.s.asmRunDiscovery(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	items := discWork(t, a.asmFixture, run.ID)
	wOut := discMustState(t, items, "endpoint_probe 198.51.100.7:80", asm.WorkSkipped, asm.CoverageOutOfScope, asm.ReasonOutOfScope)
	wIn := discMustState(t, items, "endpoint_probe 203.0.113.10:22", asm.WorkDone, asm.CoverageOK, "")
	dials := a.nf.addrs()[before:]
	if !slices.Contains(dials, "203.0.113.10:22") {
		t.Fatalf("the in-scope endpoint was not dialled: %v", dials)
	}
	for _, d := range a.nf.addrs() {
		if !strings.HasPrefix(d, "203.0.113.10:") {
			t.Fatalf("dialled out of scope: %v", a.nf.addrs())
		}
	}
	if a.cdn.hits.Load() != 0 {
		t.Fatal("the out-of-scope server was reached")
	}
	for _, w := range []asm.DurableWorkItem{wOut, wIn} {
		k, err := asm.EndpointKey(w.Item.Endpoint)
		if err != nil {
			t.Fatal(err)
		}
		e := a.covEntry(run.ID, asm.CheckService, k)
		if e.Outcome != w.Outcome || e.Evidence != "work-"+w.ID[:32]+"-1" || (w.State == asm.WorkDone && w.Evidence != e.Evidence) {
			t.Fatalf("%s: coverage %+v item %+v", w.Item.Target, e, w)
		}
	}
	// The bare ip:port endpoint key of the service probe (no virtual host) is not used for the item.
	bare := asmEndpointTarget(a.sched.ID, "www.asm-t.example", netip.MustParseAddr("203.0.113.10"), 22, "")
	for _, e := range a.coverage(run.ID).Entries {
		if e.Check == asm.CheckService && e.Target == bare && e.Evidence == "work-"+wIn.ID[:32]+"-1" {
			t.Fatalf("the item was recorded under the bare endpoint: %+v", e)
		}
	}
}

// Two executors of one run: every item is claimed and executed once (run with -race).
func TestASMDiscoveryConcurrentExecutorsClaimEachItemOnce(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	ses2, err := f.s.asmSessionForRun(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, s := range []*asmSession{ses, ses2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = f.s.asmRunDiscovery(context.Background(), s)
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	items := discWork(t, f, run.ID)
	for k, w := range items {
		if w.State != asm.WorkDone || w.Attempts != 1 {
			t.Fatalf("%s: %s attempts=%d", k, w.State, w.Attempts)
		}
	}
	calls := f.lookupCalls()
	if discCount(calls, "ct asm-t.example") != 1 || discCount(calls, "rdap autnum 64500") != 1 {
		t.Fatalf("calls: %v", calls)
	}
	if c := parseASMCounters(f.reload(run).Counters); c["tool_calls"] != 5 {
		t.Fatalf("counters: %v", c)
	}
}

// The schedule's limits (the policy) change during the run: the items planned under the old revision are closed
// STALE_REVISION, none of them runs after the change, and the executor stops with errASMDiscoveryRevision.
func TestASMDiscoveryStopsWhenThePolicyChangesDuringTheRun(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	f.s.asmRuntime.lookups = &discCutLookups{asmFakeLookups: f.look, cut: func() {
		if _, err := f.s.m.pg.Exec(`UPDATE asm_schedules SET limits=$1::jsonb WHERE id=$2`,
			`{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)","rps_global":2}`, f.sched.ID); err != nil {
			t.Error(err)
		}
	}, noWait: true}
	if err := f.s.asmRunDiscovery(context.Background(), ses); !errors.Is(err, errASMDiscoveryRevision) {
		t.Fatalf("executor: %v", err)
	}
	items := discWork(t, f, run.ID)
	discMustState(t, items, "ct_names asm-t.example", asm.WorkDone, asm.CoverageOK, "")
	discMustState(t, items, "dns_resolve asm-t.example", asm.WorkSkipped, asm.CoverageNotRun, asm.WorkDetailStaleRevision)
	if len(f.resolverCalls()) != 0 {
		t.Fatalf("a stale item ran: %v", f.resolverCalls())
	}
}
