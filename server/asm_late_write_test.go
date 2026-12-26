package server

// Late executor writes after a run is finalized (Q05 of #393). An executor of the run's deterministic stages may still
// hold a call when the runner settles and finalizes the run (asmAwait is bounded), and the process may later forget the
// run's closed call ledger (openLedger's sweep). The writes that executor makes once it resumes are late: they must not
// change the finalized run, whether its ledger is still kept as a closed marker or was swept. Synthetic data only.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// asmLateSnapshot is everything a late executor write could change in a finalized run: its row (status, counters,
// end), its coverage with every attempt, its work items, its observations and its artifacts.
func asmLateSnapshot(t *testing.T, x *asmDocFix, runID int64) string {
	t.Helper()
	ctx := context.Background()
	pg := x.s.m.pg
	run, err := pg.GetASMRun(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "run status=%s complete=%v stop=%q finished=%v\ncounters=%s\n", run.Status, run.Complete, run.StopReason, run.FinishedAt, run.Counters)
	cov, err := json.Marshal(x.coverage(runID))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&b, "coverage=%s\n", cov)
	items, totals, err := pg.ASMRunWork(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&b, "work totals=%+v\n", totals)
	for _, w := range items {
		fmt.Fprintf(&b, "work %s %s %s/%s attempts=%d evidence=%q\n", w.Item.Key(), w.State, w.Outcome, w.Detail, w.Attempts, w.Evidence)
	}
	obs, err := pg.ListASMRunObservations(ctx, run.ScheduleID, runID)
	if err != nil {
		t.Fatal(err)
	}
	ob, err := json.Marshal(obs)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&b, "observations=%s\n", ob)
	for _, n := range db.ASMArtifactNames {
		// Read directly: asmFlush would rebuild the run's dropped buffer itself.
		a, err := pg.GetASMRunArtifact(ctx, runID, n)
		if err != nil {
			t.Fatalf("artifact %s: %v", n, err)
		}
		fmt.Fprintf(&b, "artifact %s sha=%s size=%d truncated=%v\n", n, a.SHA256, a.Size, a.Truncated)
	}
	return b.String()
}

// An executor that resumes after its run was finalized changes nothing in the run: not its artifacts, coverage, work
// items, observations or counters, with the run's closed ledger kept or swept. Each write path an executor uses is
// taken: closing the planned items and the declared-metadata pairs (asmCloseAll), settling its claimed item
// (asmSettleWork), recording plan-deferred items and step attempts, observations, and a gated call's line and attempt.
func TestASMLateExecutorWritesAfterFinalize(t *testing.T) {
	for _, swept := range []bool{false, true} {
		t.Run(fmt.Sprintf("ledger_swept=%v", swept), func(t *testing.T) {
			x := newASMDocFix(t)
			x.doc.set("/openapi.json", asmDocJSON(asmDocSpec))
			rt := x.s.asmRT()
			ctx := x.ctx
			// The run is driven by this process and has its coverage marker, as StartASMRun makes them, so its
			// finalize writes every artifact (coverage.json included).
			if _, err := x.s.m.pg.Exec(`INSERT INTO asm_run_coverage_totals (run_id, attempts) VALUES ($1, 0)`, x.run); err != nil {
				t.Fatal(err)
			}
			led := rt.openLedger(x.run)
			x.record("www.asm-t.example")
			x.observe(ctx) // an observed HTTP origin: declared-metadata pairs the late close would record not_run

			ses := x.session(x.run)
			rev, err := asmDiscoveryRevision(ses)
			if err != nil {
				t.Fatal(err)
			}
			ak, err := asm.AssetKey(x.sched.ID, "www.asm-t.example")
			if err != nil {
				t.Fatal(err)
			}
			probe := func(port int) asm.WorkItem {
				ip := netip.MustParseAddr("203.0.113.10")
				return asm.WorkItem{Kind: asm.WorkEndpointProbe, Target: netip.AddrPortFrom(ip, uint16(port)).String(), Depth: asmFPDepth,
					Endpoint: asm.EndpointIdentity{ScheduleID: x.sched.ID, AssetKey: ak, IP: ip, Port: port, Transport: "tcp", VHost: "www.asm-t.example"}}
			}
			pg := x.s.m.pg
			if _, err := pg.EnqueueASMWork(context.Background(), x.run, rev, 0, asm.DefaultWorkAttempts, []asm.WorkItem{probe(8443), probe(8444)}); err != nil {
				t.Fatal(err)
			}
			// One item is claimed by the executor that will be held (running), the other stays planned.
			claimed, err := pg.ClaimASMWork(context.Background(), x.run, rev, 1)
			if err != nil || len(claimed) != 1 {
				t.Fatalf("claim: %v %v", claimed, err)
			}

			// The held executor: it took its session while the run was running and is stopped at the barrier until the
			// run is finalized (and, in the swept case, its ledger forgotten).
			ready, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var lateErrs []error
			go func() {
				defer close(done)
				held := x.session(x.run)
				close(ready)
				<-release
				lateErrs = append(lateErrs, x.s.asmCloseAll(ctx, held, rev, asm.ReasonWindowClosed))
				lateErrs = append(lateErrs, x.s.asmSettleWork(ctx, x.run, claimed[0], asmWorkExec{outcome: asm.CoverageOK, evidence: asmWorkEvidence(claimed[0])}))
				lateErrs = append(lateErrs, x.s.asmDeferWork(ctx, held, []asm.WorkItem{probe(8445)}))
				x.s.asmRecordSteps(ctx, held, [][2]string{{asm.CheckPortScan, "late.asm-t.example"}}, asm.CoverageNotRun, asm.ReasonWindowClosed)
				obs, _ := asmResolutionObservations(db.ASMAssetInput{Host: "late.asm-t.example", Ownership: asm.OwnershipOwned},
					[]netip.Addr{netip.MustParseAddr("203.0.113.40")}, [2]int{}, nil)
				if d := x.s.asmRecordObservations(ctx, held, "asm_record_asset", x.clock.Now(), obs); d != nil {
					lateErrs = append(lateErrs, fmt.Errorf("late observations counted %v", d))
				}
				held.cov = &asmCallCov{entry: &asm.CoverageEntry{Check: asm.CheckDNS, Target: "late.asm-t.example", Outcome: asm.CoverageOK}}
				x.s.asmLog(ctx, held, "asm_dns_query", "ok late", asmCounters{"active_probes": 1})
			}()
			<-ready

			// The run ends: the model's asm_finish_run finalizes it, the runner settles its calls and drops its buffer.
			x.mustOK(ctx, "asm_finish_run", `{"summary":"done"}`)
			dctx, cancel := context.WithCancelCause(context.Background())
			cancel(context.DeadlineExceeded)
			x.s.asmSettleCalls(context.Background(), x.reload(&db.ASMRun{ID: x.run}), dctx)
			if err := x.s.asmFlush(context.Background(), x.run); err != nil {
				t.Fatal(err)
			}
			x.s.asmDropBuf(x.run)
			if r := x.reload(&db.ASMRun{ID: x.run}); r.Status == db.ASMRunRunning {
				t.Fatalf("the run was not finalized: %+v", r)
			}
			if swept {
				// Enough later runs for openLedger's sweep to forget this run's closed, dropped ledger.
				for i := int64(1); i <= 64; i++ {
					rt.openLedger(-i)
					rt.dropLedger(-i)
				}
				rt.openLedger(-65)
				if rt.ledgerOf(x.run) != nil {
					t.Fatal("the sweep kept the run's ledger: the precondition of the swept case does not hold")
				}
			} else if rt.ledgerOf(x.run) != led || !led.dropped.Load() {
				t.Fatal("the run's ledger is not kept as a closed marker")
			}
			before := asmLateSnapshot(t, x, x.run)

			close(release)
			<-done
			for _, err := range lateErrs {
				if err != nil {
					t.Fatalf("a late write failed instead of being dropped: %v", err)
				}
			}
			if after := asmLateSnapshot(t, x, x.run); after != before {
				t.Fatalf("a late executor write changed the finalized run\nbefore:\n%s\nafter:\n%s", before, after)
			}
			rt.mu.Lock()
			_, rebuilt := rt.bufs[x.run]
			rt.mu.Unlock()
			if rebuilt {
				t.Fatal("a late write rebuilt the dropped buffer of the finalized run")
			}
		})
	}
}

// The guard against late writes does not stop the writes of a run this process does not drive (no ledger) while it is
// running: the runs of a process that died, recovered by the next one, and runs built directly.
func TestASMExecutorWritesWithoutLedgerWhileRunning(t *testing.T) {
	x := newASMDocFix(t)
	if x.s.asmRT().ledgerOf(x.run) != nil {
		t.Fatal("the fixture's run has a ledger")
	}
	ses := x.session(x.run)
	x.s.asmRecordSteps(x.ctx, ses, [][2]string{{asm.CheckPortScan, "www.asm-t.example"}}, asm.CoverageNotRun, asm.ReasonWindowClosed)
	if e := x.covEntry(x.run, asm.CheckPortScan, "www.asm-t.example"); asmCovStr(e) != "not_run/"+asm.ReasonWindowClosed || len(e.Attempts) != 1 {
		t.Fatalf("entry %+v", e)
	}
}
