package server

// Durable per-host port-scan claim (#474): the fingerprint executor's host scans are host_scan work items. Synthetic
// data only (the active fixture of asm_active_test.go, www.asm-t.example at 203.0.113.10).

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/artex/asm"
)

// fpScanItem is the run's host_scan item of www.
func fpScanItem(t *testing.T, a *asmActive) asm.DurableWorkItem {
	t.Helper()
	items, _, err := a.s.m.pg.ASMRunWork(context.Background(), a.run)
	if err != nil {
		t.Fatal(err)
	}
	var out []asm.DurableWorkItem
	for _, w := range items {
		if w.Item.Kind == asm.WorkHostScan {
			out = append(out, w)
		}
	}
	if len(out) != 1 || out[0].Item.Target != "www.asm-t.example" {
		t.Fatalf("host_scan items %+v, want the one of www", out)
	}
	return out[0]
}

// A scan cut by a stop is planned again; a process that dies holding the scan's claim leaves it running, and the next
// executor interrupts and resumes it (the dead claim is fenced); once the scan finished, no executor scans the host
// again.
func TestASMHostScanResumesAfterARestartAndNeverRepeatsAFinishedScan(t *testing.T) {
	a, ses := fpFixture(t, fpOnePathScope)
	ctx, cancel := context.WithCancelCause(context.Background())
	var cut atomic.Bool
	fpDialHook(a, func(dctx context.Context, addr string, n int) error {
		if strings.HasPrefix(addr, "203.0.113.10:") && cut.CompareAndSwap(false, true) { // the scan's first dial
			cancel(errors.New("operator stop"))
			<-dctx.Done()
			return dctx.Err()
		}
		return nil
	})
	if err := a.s.asmRunFingerprint(ctx, ses); err == nil {
		t.Fatal("the stopped executor returned no error")
	}
	w := fpScanItem(t, a)
	if w.State != asm.WorkPlanned || w.Attempts != 1 || w.Outcome != asm.CoverageInterrupted {
		t.Fatalf("the cut scan %+v, want planned again after an interrupted attempt", w)
	}
	if e := fpCovEntry(t, a, asm.CheckPortScan, "www.asm-t.example"); asmScanFinished(asm.CoverageManifest{Entries: []asm.CoverageEntry{e}}, "www.asm-t.example") {
		t.Fatalf("the cut scan finished: %+v", e)
	}

	// A process claims the scan and dies before it settles.
	rev, err := asmDiscoveryRevision(fpSession(t, a))
	if err != nil {
		t.Fatal(err)
	}
	dead, err := a.s.m.pg.ClaimASMWorkKind(context.Background(), a.run, rev, asm.WorkHostScan, 10)
	if err != nil || len(dead) != 1 || dead[0].Attempts != 2 {
		t.Fatalf("the dead process's claim %+v %v", dead, err)
	}

	// The next executor (after the restart) resumes it and finishes it.
	if err := a.s.asmRunFingerprint(context.Background(), fpSession(t, a)); err != nil {
		t.Fatal(err)
	}
	w = fpScanItem(t, a)
	if w.State != asm.WorkDone || w.Attempts != 3 || w.Outcome != asm.CoverageOK {
		t.Fatalf("the resumed scan %+v, want done ok on its third attempt", w)
	}
	if _, err := a.s.m.pg.SettleASMWork(context.Background(), a.run, dead[0].ID, dead[0].Attempts, asm.CoverageOK, "", ""); err == nil {
		t.Fatal("the dead process's claim settled the resumed scan")
	}
	e := fpCovEntry(t, a, asm.CheckPortScan, "www.asm-t.example")
	if e.Outcome != asm.CoverageOK && !asmScanFinished(asm.CoverageManifest{Entries: []asm.CoverageEntry{e}}, "www.asm-t.example") {
		t.Fatalf("port_scan coverage %+v", e)
	}
	scans, attempts := strings.Count(a.log(), "tool=asm_port_scan"), len(e.Attempts)

	// Another executor of the run (a later restart) never scans the finished host again.
	if err := a.s.asmRunFingerprint(context.Background(), fpSession(t, a)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(a.log(), "tool=asm_port_scan"); got != scans {
		t.Fatalf("the finished scan was repeated: %d -> %d port scans in actions.log", scans, got)
	}
	if e := fpCovEntry(t, a, asm.CheckPortScan, "www.asm-t.example"); len(e.Attempts) != attempts {
		t.Fatalf("the finished scan got another attempt: %d -> %d", attempts, len(e.Attempts))
	}
	if got := fpScanItem(t, a); got != w {
		t.Fatalf("the done scan changed: %+v -> %+v", w, got)
	}
}

// A host the model scanned before the executor is not planned and not scanned again; a host the model scanned after
// the item was planned ends the item done SCANNED without a call.
func TestASMHostScanSkipsAHostTheModelScanned(t *testing.T) {
	a, ses := fpFixture(t, fpOnePathScope)
	a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if err := a.s.asmRunFingerprint(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(a.log(), "tool=asm_port_scan"); got != 1 {
		t.Fatalf("%d port scans in actions.log, want the model's one", got)
	}
	items, _, err := a.s.m.pg.ASMRunWork(context.Background(), a.run)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range items {
		if w.Item.Kind == asm.WorkHostScan {
			t.Fatalf("a scan item was planned for the scanned host: %+v", w)
		}
	}

	// Planned before the model's scan: the claim finds the finished attempt and makes no call.
	b, bses := fpFixture(t, fpOnePathScope)
	rev, err := asmDiscoveryRevision(bses)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.s.m.pg.EnqueueASMWork(context.Background(), b.run, rev, 10, 0,
		[]asm.WorkItem{{Kind: asm.WorkHostScan, Target: "www.asm-t.example", Depth: asmFPScanDepth}}); err != nil {
		t.Fatal(err)
	}
	b.mustOK(b.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if err := b.s.asmRunFingerprint(context.Background(), bses); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(b.log(), "tool=asm_port_scan"); got != 1 {
		t.Fatalf("%d port scans in actions.log, want the model's one", got)
	}
	if w := fpScanItem(t, b); w.State != asm.WorkDone || w.Detail != asmFPDetailScanned || w.Attempts != 1 {
		t.Fatalf("the scan item %+v, want done %s", w, asmFPDetailScanned)
	}
}

// A scan item the run's cap of work items refuses is never claimed: its host gets a budget_exhausted PLAN_BUDGET
// port_scan attempt, no call is made, and the pipeline reports the tool budget.
func TestASMHostScanCutByTheWorkCapIsRecorded(t *testing.T) {
	a, ses := fpFixture(t, fpOnePathScope)
	// The run's earlier items filled its cap.
	if _, err := a.s.m.pg.ExecContext(context.Background(), `INSERT INTO asm_discovery_work_totals(run_id, items) VALUES ($1, $2)
ON CONFLICT (run_id) DO UPDATE SET items = EXCLUDED.items`, a.run, ses.limits.RunMaxToolCalls); err != nil {
		t.Fatal(err)
	}
	if err := a.s.asmRunFingerprint(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(a.log(), "tool=asm_port_scan"); got != 0 {
		t.Fatalf("%d port scans in actions.log, want none", got)
	}
	e := fpCovEntry(t, a, asm.CheckPortScan, "www.asm-t.example")
	if e.Outcome != asm.CoverageBudgetExhausted || e.Detail != asmFPDetailPlanBudget {
		t.Fatalf("port_scan coverage %+v, want budget_exhausted %s", e, asmFPDetailPlanBudget)
	}
	if got := a.s.asmWorkCut(context.Background(), fpSession(t, a)); got != asmStopToolBudget {
		t.Fatalf("the pipeline's cut %q, want %q", got, asmStopToolBudget)
	}
	// A second pass of the stage in the same run (a restart, or the baseline re-check's pass) records the cut once.
	if err := a.s.asmRunFingerprint(context.Background(), fpSession(t, a)); err != nil {
		t.Fatal(err)
	}
	if e := fpCovEntry(t, a, asm.CheckPortScan, "www.asm-t.example"); len(e.Attempts) != 1 {
		t.Fatalf("port_scan attempts after a second pass: %+v, want the one PLAN_BUDGET attempt", e.Attempts)
	}
}
