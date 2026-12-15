package server

// Fingerprinting with no or little tool budget left (#493): every check the stage would make ends with an explicit
// budget_exhausted coverage entry, nothing is dialled without budget, the run is never complete, and no removal or
// resolution follows (C1).

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// fpBudgetCap is run_max_tool_calls of these tests; fpOpenPorts are the open ports of www in the active fixture.
const fpBudgetCap = 20

var fpOpenPorts = []int{22, 80, 443}

// fpBudgetFixture is the fingerprint fixture (www recorded and owned) with left tool calls of its budget left, and a
// count of the dials made from then on.
func fpBudgetFixture(t *testing.T, left int64) (*asmActive, *asmSession, *atomic.Int64) {
	t.Helper()
	a := newASMActiveScope(t, `{"user_agent":"`+asmActiveUA+`","top_ports":5,"run_max_tool_calls":20}`, fpOnePathScope)
	a.record("www.asm-t.example")
	ses := fpSession(t, a)
	if err := a.s.asmAddCounters(context.Background(), a.run, asmCounters{"tool_calls": fpBudgetCap - left - a.counters()["tool_calls"]}); err != nil {
		t.Fatal(err)
	}
	var dials atomic.Int64
	a.s.asmRT().dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dials.Add(1)
		return a.nf.dial(ctx, network, addr)
	}
	return a, ses, &dials
}

// fpServiceTarget is the service coverage target of www's endpoint on port.
func fpServiceTarget(t *testing.T, a *asmActive, port int) string {
	t.Helper()
	ak, err := asm.AssetKey(a.sched.ID, "www.asm-t.example")
	if err != nil {
		t.Fatal(err)
	}
	return asmItemServiceTarget(asm.EndpointIdentity{ScheduleID: a.sched.ID, AssetKey: ak, IP: netip.MustParseAddr("203.0.113.10"),
		Port: port, Transport: "tcp", VHost: "www.asm-t.example"})
}

// fpBudgetChecks is the coverage of the fingerprint checks of the run: "outcome/detail" by "check target".
func fpBudgetChecks(a *asmActive) map[string]string {
	out := map[string]string{}
	for _, e := range a.coverage(a.run).Entries {
		switch e.Check {
		case asm.CheckPortScan, asm.CheckService, asm.CheckTLS, asm.CheckHTTP, asm.CheckPath:
			out[e.Check+" "+e.Target] = string(e.Outcome) + "/" + e.Detail
		}
	}
	return out
}

// fpBudgetSettled checks that the stage left no work item planned or running, that every fingerprint check ended
// finished or budget_exhausted (never missing, never only not_run), and that the run's deterministic work is cut by
// the tool budget, so it can never be complete. It returns the number of budget_exhausted checks.
func fpBudgetSettled(t *testing.T, a *asmActive, ses *asmSession, checks map[string]string) int {
	t.Helper()
	for k, st := range a.workStates(a.run) {
		if strings.HasPrefix(st, string(asm.WorkPlanned)) || strings.HasPrefix(st, string(asm.WorkRunning)) {
			t.Fatalf("work item %s left %s", k, st)
		}
	}
	n := 0
	for k, v := range checks {
		switch {
		case strings.HasPrefix(v, string(asm.CoverageBudgetExhausted)+"/"):
			n++
		case !asmStepFinished(asm.CoverageOutcome(strings.SplitN(v, "/", 2)[0])):
			t.Fatalf("%s: %s, want a finished check or budget_exhausted", k, v)
		}
	}
	if cut := a.s.asmWorkCut(context.Background(), ses); cut != asmStopToolBudget {
		t.Fatalf("work cut %q, want %s", cut, asmStopToolBudget)
	}
	return n
}

// No tool call left when the stage starts: the port scan of www is budget_exhausted TOOL_BUDGET, nothing is dialled.
func TestASMFingerprintZeroBudgetAtStart(t *testing.T) {
	a, ses, dials := fpBudgetFixture(t, 0)
	if err := a.s.asmRunFingerprint(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("%d dials without budget", n)
	}
	checks := fpBudgetChecks(a)
	if got := checks[asm.CheckPortScan+" www.asm-t.example"]; got != string(asm.CoverageBudgetExhausted)+"/"+asmReasonBudget {
		t.Fatalf("port scan of www: %q (%v)", got, checks)
	}
	if n := fpBudgetSettled(t, a, ses, checks); n != len(checks) {
		t.Fatalf("%d of %d checks budget_exhausted: %v", n, len(checks), checks)
	}
}

// The budget is spent by the port scan: the stage plans an endpoint item for each open port, none can run, and each
// has a budget_exhausted TOOL_BUDGET service entry; nothing is dialled after the scan.
func TestASMFingerprintZeroBudgetAfterTheScan(t *testing.T) {
	a, ses, dials := fpBudgetFixture(t, 1)
	if err := a.s.asmRunFingerprint(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	checks := fpBudgetChecks(a)
	if got := checks[asm.CheckPortScan+" www.asm-t.example"]; got != string(asm.CoverageOK)+"/" {
		t.Fatalf("port scan of www: %q", got)
	}
	if n := dials.Load(); n != 6 { // the scan's dials (top_ports 5 and the custom port 2222), and none after it
		t.Fatalf("%d dials, want the scan's 6", n)
	}
	for _, p := range fpOpenPorts {
		k := asm.CheckService + " " + fpServiceTarget(t, a, p)
		if got := checks[k]; got != string(asm.CoverageBudgetExhausted)+"/"+asmReasonBudget {
			t.Fatalf("service of port %d: %q, want budget_exhausted/%s (%v)", p, got, asmReasonBudget, checks)
		}
	}
	fpBudgetSettled(t, a, ses, checks)
}

// A partial budget: the steps that ran are recorded as they ended, and every one the budget kept from running, inside
// an item or of an item never claimed, is budget_exhausted; no open port is left without its service entry.
func TestASMFingerprintPartialBudgetRemainderExplicit(t *testing.T) {
	a, ses, _ := fpBudgetFixture(t, 4)
	if err := a.s.asmRunFingerprint(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	checks := fpBudgetChecks(a)
	for _, p := range fpOpenPorts {
		if _, ok := checks[asm.CheckService+" "+fpServiceTarget(t, a, p)]; !ok {
			t.Fatalf("no service entry for port %d: %v", p, checks)
		}
	}
	if n := fpBudgetSettled(t, a, ses, checks); n == 0 || n == len(checks) {
		t.Fatalf("%d of %d checks budget_exhausted, want some and not all: %v", n, len(checks), checks)
	}
	if c := a.counters()["tool_calls"]; c > fpBudgetCap {
		t.Fatalf("tool calls %d over the budget %d", c, fpBudgetCap)
	}
}

// C1: a run whose fingerprint stage had no budget, after a complete baseline with www's ports and a finding, is
// partial tool_budget, keeps every baseline asset, port and finding (nothing removed, closed or resolved), dials
// nothing in the stage and is not a baseline. The production stages run in order; only the budget is spent between
// discovery and fingerprinting (the pipeline seam composes them as asmRunPipeline does).
func TestASMFingerprintZeroBudgetNoRemovalOrResolution(t *testing.T) {
	f, nf := newPipelineFixture(t, "")
	f.drive(func(ctx context.Context, _ *db.Conversation) error {
		return f.callAll(ctx, [2]string{"asm_record_finding", e2eAdminFinding}, [2]string{"asm_finish_run", `{"summary":"baseline"}`})
	})
	base := f.mustRun(ASMRunRequest{})
	if base.Status != db.ASMRunComplete {
		t.Fatalf("baseline: %+v", base)
	}
	baseHosts, baseFindings := e2eHosts(f, base), e2eFindings(f, base)
	www, ok := f.assetOf(base, "www.asm-t.example")
	if !ok || len(www.Ports) == 0 || len(baseFindings) == 0 {
		t.Fatalf("baseline without www's ports or a finding: %+v %v", www, baseFindings)
	}

	f.noLLM()
	f.clock.set(f.clock.Now().Add(time.Minute))
	var stageDials int64 = -1
	f.s.asmRT().pipeline = func(ctx context.Context, ses *asmSession) string {
		if err := f.s.asmRunDiscovery(ctx, ses); err != nil {
			return asmStageStop("discovery", ctx, err)
		}
		cur, err := f.s.m.pg.GetASMRun(ctx, ses.run.ID)
		if err != nil {
			t.Error(err)
			return "test_error"
		}
		left := int64(ses.limits.RunMaxToolCalls) - parseASMCounters(cur.Counters)["tool_calls"]
		if err := f.s.asmAddCounters(ctx, ses.run.ID, asmCounters{"tool_calls": left}); err != nil {
			t.Error(err)
			return "test_error"
		}
		before := nf.count()
		if err := f.s.asmRunFingerprint(ctx, ses); err != nil {
			return asmStageStop("fingerprint", ctx, err)
		}
		if err := f.s.asmRunBaselineRest(ctx, ses); err != nil {
			return asmStageStop("baseline", ctx, err)
		}
		stageDials = int64(nf.count() - before)
		return f.s.asmWorkCut(ctx, ses)
	}
	run := f.mustRun(ASMRunRequest{})
	f.s.asmRT().pipeline = nil
	if stageDials != 0 {
		t.Fatalf("%d dials in the fingerprint stage without budget", stageDials)
	}
	if run.Status != db.ASMRunPartial || run.Complete || run.StopReason != asmStopToolBudget {
		t.Fatalf("run: %+v", run)
	}
	if e := f.covEntry(run.ID, asm.CheckPortScan, "www.asm-t.example"); e.Outcome != asm.CoverageBudgetExhausted || e.Detail != asmReasonBudget {
		t.Fatalf("port scan of www: %s/%s", e.Outcome, e.Detail)
	}
	ch, _ := f.changesOf(run)
	if ch.Complete || len(ch.RemovedAssets) != 0 || len(ch.PendingRemoval) != 0 || len(ch.ResolvedFindings) != 0 || len(ch.ClosedPorts) != 0 {
		t.Fatalf("a run without fingerprint budget changed the inventory: %+v", ch)
	}
	for _, h := range baseHosts {
		if !slices.Contains(e2eHosts(f, run), h) {
			t.Fatalf("baseline asset %s missing: %v", h, e2eHosts(f, run))
		}
	}
	if got, ok := f.assetOf(run, "www.asm-t.example"); !ok || len(got.Ports) != len(www.Ports) {
		t.Fatalf("www's ports not kept: %+v, baseline %+v", got.Ports, www.Ports)
	}
	for _, fd := range baseFindings {
		if !slices.ContainsFunc(e2eFindings(f, run), func(x asm.Finding) bool { return x.ID == fd.ID && x.Status != asm.StatusResolved }) {
			t.Fatalf("baseline finding %s dropped or resolved: %+v", fd.ID, e2eFindings(f, run))
		}
	}
	if b, _ := f.s.m.pg.LatestCompleteASMRun(context.Background(), f.sched.ID, 0); b == nil || b.ID != base.ID {
		t.Fatalf("the run became the baseline: %+v", b)
	}
}
