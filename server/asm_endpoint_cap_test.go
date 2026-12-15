package server

// Endpoint work items cut by the run's durable item cap (#503). The fingerprint stage plans its endpoint items through
// a queue of its own, while the run's cap (asm_discovery_work_totals) counts the items of every stage, so the cap can
// refuse items the stage's queue accepted. Each refused item records exactly one budget_exhausted PLAN_BUDGET attempt
// under its target (a replay or a restart adds none), plan_budget_deferred counts it once, and the diff reads the cut
// endpoint as unverified, never as gone. Synthetic data only: the fingerprint fixture (asm_fingerprint_test.go).

import (
	"context"
	"net/netip"
	"testing"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// capFixture runs the fingerprint stage of the fixture's run, then sets the session's cap to the run's item count plus
// room, so that planning more than room further items is cut by the durable cap, not by the stage's queue.
func capFixture(t *testing.T, room int) (*asmActive, *asmSession, asm.WorkRevision) {
	t.Helper()
	a, ses := fpFixture(t, fpOnePathScope)
	if err := a.s.asmRunFingerprint(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	_, totals, err := a.s.m.pg.ASMRunWork(context.Background(), a.run)
	if err != nil {
		t.Fatal(err)
	}
	if totals.Items == 0 || totals.Truncated != 0 {
		t.Fatalf("totals after the fingerprint stage: %+v", totals)
	}
	ses.limits.RunMaxToolCalls = totals.Items + room
	if ses.limits.RunMaxToolCalls > asm.MaxToolCalls {
		t.Fatalf("cap %d over asm.MaxToolCalls", ses.limits.RunMaxToolCalls)
	}
	rev, err := asmDiscoveryRevision(ses)
	if err != nil {
		t.Fatal(err)
	}
	return a, ses, rev
}

// capItems is n unschemed endpoint items of www on ports 7000.. (none of them listened on), as asmEndpointItems plans.
func capItems(t *testing.T, a *asmActive, n int) []asm.WorkItem {
	t.Helper()
	ak, err := asm.AssetKey(a.sched.ID, "www.asm-t.example")
	if err != nil {
		t.Fatal(err)
	}
	var out []asm.WorkItem
	for i := 0; i < n; i++ {
		out = append(out, asm.WorkItem{Kind: asm.WorkEndpointProbe, Depth: asmFPDepth,
			Origin: (asm.WorkItem{Kind: asm.WorkDNSResolve, Target: "www.asm-t.example"}).Key(),
			Endpoint: asm.EndpointIdentity{ScheduleID: a.sched.ID, AssetKey: ak, IP: netip.MustParseAddr("203.0.113.10"),
				Port: 7000 + i, Transport: "tcp", VHost: "www.asm-t.example"}})
	}
	return out
}

// capPlan plans items as the fingerprint stage does: through a fresh queue of the stage, then the durable work.
func capPlan(t *testing.T, a *asmActive, ses *asmSession, rev asm.WorkRevision, items []asm.WorkItem) {
	t.Helper()
	q, err := asm.NewDiscoveryQueue(asm.DiscoveryOptions{Limits: ses.limits, MaxDepth: asmFPMaxDepth,
		InScope: asmDiscoveryInScope(ses.base), ScheduleID: ses.run.ScheduleID})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.s.asmPlanWork(context.Background(), ses, rev, q, items); err != nil {
		t.Fatal(err)
	}
}

// capDeferrals is, per endpoint item of items, the number of its service entry's budget_exhausted PLAN_BUDGET attempts
// (-1: no entry), with the run's plan_budget_deferred counter.
func capDeferrals(t *testing.T, a *asmActive, items []asm.WorkItem) ([]int, int64) {
	t.Helper()
	m := a.coverage(a.run)
	out := make([]int, len(items))
	for i, it := range items {
		e, ok := asmCovLookup(m, asm.CheckService, asmItemServiceTarget(it.Endpoint))
		if !ok {
			out[i] = -1
			continue
		}
		for _, at := range e.Attempts {
			if at.Outcome == asm.CoverageBudgetExhausted && at.Detail == asmFPDetailPlanBudget {
				out[i]++
			}
		}
	}
	return out, parseASMCounters(a.reload(&db.ASMRun{ID: a.run}).Counters)[asmCtrPlanDeferred]
}

// Boundary: as many items as the cap has room for are all planned and none is deferred; one more is cut and recorded
// exactly once, and so is every item of a plan that exceeds the cap by several. A replay of the plan records nothing
// again.
func TestASMEndpointItemsCutByTheDurableCapAreRecorded(t *testing.T) {
	const room = 2
	for _, tc := range []struct {
		name string
		over int
	}{{"count_equals_cap", 0}, {"cap_plus_one", 1}, {"cap_plus_four", 4}} {
		t.Run(tc.name, func(t *testing.T) {
			a, ses, rev := capFixture(t, room)
			items := capItems(t, a, room+tc.over)
			capPlan(t, a, ses, rev, items)
			check := func(when string) {
				got, ctr := capDeferrals(t, a, items)
				for i, n := range got {
					want := -1 // planned: no coverage until it runs
					if i >= room {
						want = 1 // cut: SortWork orders by port, so the last ones are cut
					}
					if n != want {
						t.Fatalf("%s: item %d (port %d): %d PLAN_BUDGET attempts, want %d (all %v)", when, i, items[i].Endpoint.Port, n, want, got)
					}
				}
				if ctr != int64(tc.over) {
					t.Fatalf("%s: plan_budget_deferred %d, want %d", when, ctr, tc.over)
				}
				_, totals, err := a.s.m.pg.ASMRunWork(context.Background(), a.run)
				if err != nil {
					t.Fatal(err)
				}
				if totals.Truncated != tc.over {
					t.Fatalf("%s: truncated %d, want %d", when, totals.Truncated, tc.over)
				}
			}
			check("first plan")
			capPlan(t, a, ses, rev, items)
			check("replay")
		})
	}
}

// A process that stopped after the cap stored the cut item but before its coverage was written: the next executor of
// the run records the deferral once (asmWorkBegin), and again executors add nothing.
func TestASMEndpointItemCutBeforeACrashIsRecordedOnRestart(t *testing.T) {
	a, ses, rev := capFixture(t, 1)
	items := capItems(t, a, 2)
	if _, err := a.s.m.pg.EnqueueASMWork(context.Background(), a.run, rev, ses.limits.RunMaxToolCalls, asm.DefaultWorkAttempts, items); err != nil {
		t.Fatal(err)
	}
	if got, ctr := capDeferrals(t, a, items); got[1] != -1 || ctr != 0 {
		t.Fatalf("before the restart: %v, counter %d", got, ctr)
	}
	for i := 0; i < 2; i++ {
		_, stop, _, err := a.s.asmWorkBegin(context.Background(), ses)
		if err != nil {
			t.Fatal(err)
		}
		stop()
		if got, ctr := capDeferrals(t, a, items); got[0] != -1 || got[1] != 1 || ctr != 1 {
			t.Fatalf("executor %d: %v, counter %d", i+1, got, ctr)
		}
	}
}

// The diff never reads a cut endpoint as negative evidence: the cut item maps its (asset, port) to the service target
// that holds the PLAN_BUDGET attempt, so a baseline service the run did not see again is unverified (incomplete, as any
// budget_exhausted attempt), not gone; the port is not closed and the asset's missed-run count does not move.
func TestASMEndpointCutByTheCapIsUnverifiedInTheDiff(t *testing.T) {
	a, ses, rev := capFixture(t, 0)
	items := capItems(t, a, 1)
	capPlan(t, a, ses, rev, items)
	if got, _ := capDeferrals(t, a, items); got[0] != 1 {
		t.Fatalf("cut item: %v", got)
	}
	targets, err := a.s.asmEndpointTargets(context.Background(), a.run)
	if err != nil {
		t.Fatal(err)
	}
	ref := asm.PortRef{Asset: "www.asm-t.example", Port: 7000, Proto: "tcp"}
	if targets[ref] != asmItemServiceTarget(items[0].Endpoint) {
		t.Fatalf("targets %v", targets)
	}
	m := a.coverage(a.run)
	// The port is still open in the current snapshot (the scan saw it); its service was never probed (the item was cut).
	base := asm.Snapshot{Assets: []asm.Asset{{Host: "www.asm-t.example", Ownership: asm.OwnershipOwned,
		Ports: []asm.Port{{Port: 7000, Proto: "tcp", Service: "x"}}}}}
	cur := asm.Snapshot{Assets: []asm.Asset{{Host: "www.asm-t.example", Ownership: asm.OwnershipOwned,
		Ports: []asm.Port{{Port: 7000, Proto: "tcp"}}}}}
	res := asm.Diff(base, cur, asm.DiffOptions{Complete: true, CoverageVersion: asm.DiffCoverageVersion, Coverage: &m, EndpointTargets: targets})
	reason := ""
	for _, u := range res.Unverified {
		if u.Kind == asm.FactService && u.Port == 7000 {
			reason = u.Reason
		}
	}
	if reason != asm.AbsenceReasonIncomplete {
		t.Fatalf("port 7000: reason %q, want %q (all: %+v)", reason, asm.AbsenceReasonIncomplete, res.Unverified)
	}
	for _, p := range res.Changes.ClosedPorts {
		if p.Port == 7000 {
			t.Fatalf("port 7000 closed: %+v", res.Changes.ClosedPorts)
		}
	}
	if len(res.Changes.RemovedAssets) != 0 || len(res.Assets) != 1 || res.Assets[0].MissedRuns != 0 {
		t.Fatalf("removed %v, assets %+v", res.Changes.RemovedAssets, res.Assets)
	}
}

// A host_scan item cut by the cap is seen by two paths: asmPlanWork's deferral of the cap's cut and asmScansTruncated.
// Whichever records it first, it has one budget_exhausted PLAN_BUDGET port_scan attempt and plan_budget_deferred counts
// it exactly once (the count follows a new coverage write, not the path).
func TestASMHostScanCutByTheCapIsCountedOnceByEitherPath(t *testing.T) {
	const host = "cut.asm-t.example"
	for _, tc := range []struct {
		name  string
		paths func(a *asmActive, ses *asmSession, rev asm.WorkRevision, items []asm.WorkItem) error
	}{
		{"plan_then_scans", func(a *asmActive, ses *asmSession, rev asm.WorkRevision, items []asm.WorkItem) error {
			capPlan(t, a, ses, rev, items)
			return a.s.asmScansTruncated(context.Background(), ses, rev, items)
		}},
		{"scans_then_restart_then_plan", func(a *asmActive, ses *asmSession, rev asm.WorkRevision, items []asm.WorkItem) error {
			// The cap stored the cut item and the process stopped before its deferral was written.
			if _, err := a.s.m.pg.EnqueueASMWork(context.Background(), a.run, rev, ses.limits.RunMaxToolCalls, asm.DefaultWorkAttempts, items); err != nil {
				return err
			}
			if err := a.s.asmScansTruncated(context.Background(), ses, rev, items); err != nil {
				return err
			}
			_, stop, _, err := a.s.asmWorkBegin(context.Background(), ses)
			if err != nil {
				return err
			}
			stop()
			capPlan(t, a, ses, rev, items)
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, ses, rev := capFixture(t, 0)
			before := parseASMCounters(a.reload(&db.ASMRun{ID: a.run}).Counters)[asmCtrPlanDeferred]
			items := []asm.WorkItem{{Kind: asm.WorkHostScan, Target: host, Depth: asmFPScanDepth}}
			if err := tc.paths(a, ses, rev, items); err != nil {
				t.Fatal(err)
			}
			_, totals, err := a.s.m.pg.ASMRunWork(context.Background(), a.run)
			if err != nil {
				t.Fatal(err)
			}
			if totals.Truncated != 1 {
				t.Fatalf("truncated %d, want 1 (the item must be cut by the durable cap)", totals.Truncated)
			}
			e, ok := asmCovLookup(a.coverage(a.run), asm.CheckPortScan, host)
			n := 0
			for _, at := range e.Attempts {
				if at.Outcome == asm.CoverageBudgetExhausted && at.Detail == asmFPDetailPlanBudget {
					n++
				}
			}
			if !ok || n != 1 {
				t.Fatalf("port_scan %s: %d PLAN_BUDGET attempts (entry %v)", host, n, ok)
			}
			if got := parseASMCounters(a.reload(&db.ASMRun{ID: a.run}).Counters)[asmCtrPlanDeferred] - before; got != 1 {
				t.Fatalf("plan_budget_deferred counted %d times, want 1", got)
			}
		})
	}
}
