package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Presence epoch across a run whose observations failed (owner decisions on #386 of 2026-12-25, ADR 0022 "Presence
// epoch and first_seen"): an observation that could not be stored or a check that failed or timed out never resets the
// epoch. The next complete run that observes the asset again keeps the first_seen of its last complete baseline in
// assets.json, reports no new or removed asset, and the durable row keeps the first sighting. Synthetic data only.

// asmEpochAssert checks one finalized complete run against the epoch that started at t1: host is in assets.json with
// first_seen t1 and no miss, in none of new_assets, removed_assets or pending_removal, and its durable first sighting
// (the AssetFirstSeen the run's observations read back) is t1.
func asmEpochAssert(t *testing.T, f *asmFixture, run *db.ASMRun, host string, t1 time.Time) {
	t.Helper()
	if r := f.reload(run); r.Status != db.ASMRunComplete || !r.Complete {
		t.Fatalf("run %d %s complete=%v stop=%q, want complete", run.ID, r.Status, r.Complete, r.StopReason)
	}
	ch, _ := f.changesOf(run)
	if ch.Initial || !ch.Complete {
		t.Fatalf("run %d changes initial=%v complete=%v, want a complete run against a baseline", run.ID, ch.Initial, ch.Complete)
	}
	for name, l := range map[string][]string{"new_assets": ch.NewAssets, "removed_assets": ch.RemovedAssets} {
		if slices.Contains(l, host) {
			t.Errorf("run %d: %s is in %s %v", run.ID, host, name, l)
		}
	}
	if slices.ContainsFunc(ch.PendingRemoval, func(p asm.PendingRemoval) bool { return p.Asset == host }) {
		t.Errorf("run %d: %s is pending removal %+v", run.ID, host, ch.PendingRemoval)
	}
	a, ok := f.assetOf(run, host)
	if !ok || !a.FirstSeen.Equal(t1) || a.MissedRuns != 0 {
		t.Errorf("run %d assets.json %s %+v (found %v), want first_seen %v (the epoch, not reset) and no miss", run.ID, host, a, ok, t1)
	}
	obs, err := f.s.m.pg.ListASMRunObservations(context.Background(), f.sched.ID, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, o := range obs {
		if o.Host == host {
			seen = true
			if !o.AssetFirstSeen.Equal(t1) {
				t.Errorf("run %d: the durable first sighting of %s is %v, want %v", run.ID, host, o.AssetFirstSeen, t1)
			}
		}
	}
	if !seen {
		t.Errorf("run %d stored no observation of %s", run.ID, host)
	}
}

// asmEpochNextRun moves the fixture clock to at and opens the next run of the schedule there.
func asmEpochNextRun(f *asmFixture, at time.Time) (context.Context, *db.ASMRun) {
	f.t.Helper()
	f.clock.set(at)
	f.window = at.Add(3 * time.Hour)
	return f.run()
}

// Run 1 is complete and observes www at t1. Run 2 ends observation_missing: every observation of www fails to be
// stored (so its durable rows lack www entirely), the run is partial and never a baseline. Run 3 is complete and
// observes www at t3: assets.json keeps first_seen t1, www is neither new nor removed, and the durable row keeps t1.
func TestASMFirstSeenSurvivesAnObservationMissingRun(t *testing.T) {
	a := newASMSwitchFixture(t)
	t1 := a.clock.Now().UTC()
	a.asmSwitchScan(a.ctx)
	if fin := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"run 1"}`); fin["status"] != "complete" {
		t.Fatalf("finish run 1: %v, want complete", fin)
	}
	run1 := &db.ASMRun{ID: a.run}
	if w, ok := a.assetOf(run1, "www.example.test"); !ok || !w.FirstSeen.Equal(t1) {
		t.Fatalf("precondition: run 1 www %+v (found %v), want first_seen %v", w, ok, t1)
	}

	// Run 2: every write of an observation of www fails.
	ctx2, run2 := asmEpochNextRun(a.asmFixture, t1.Add(7*24*time.Hour))
	failed := 0
	a.s.asmRT().recordObs = func(ctx context.Context, in db.ASMObservationInput) (db.ASMObservationResult, error) {
		if in.Asset.Host == "www.example.test" {
			failed++
			return db.ASMObservationResult{}, errors.New("injected write failure")
		}
		return a.s.m.pg.RecordASMObservation(ctx, in)
	}
	a.asmSwitchScan(ctx2)
	a.mustOK(ctx2, "asm_finish_run", `{"summary":"run 2"}`)
	a.s.asmRT().recordObs = nil
	if failed == 0 {
		t.Fatal("the injected failure was not reached")
	}
	r2 := a.reload(run2)
	if r2.Status != db.ASMRunPartial || r2.Complete || r2.StopReason != asmObservationMissing {
		t.Fatalf("run 2 %s complete=%v stop=%q, want partial %s", r2.Status, r2.Complete, r2.StopReason, asmObservationMissing)
	}
	if c := parseASMCounters(r2.Counters); c[asmObservationWriteFailures] != int64(failed) {
		t.Errorf("run 2 counters %v, want %d write failures", c, failed)
	}
	if ch := asmChangesOf(t, a, run2.ID); len(ch.RemovedAssets)+len(ch.PendingRemoval)+len(ch.ClosedPorts) != 0 {
		t.Errorf("run 2 changes %+v, want a partial run that removes and closes nothing", ch)
	}
	if base, err := a.s.m.pg.LatestCompleteASMRun(context.Background(), a.sched.ID, 0); err != nil || base == nil || base.ID != run1.ID {
		t.Fatalf("the baseline after run 2 is %+v (%v), want run 1 (%d): an observation_missing run is never a baseline", base, err, run1.ID)
	}

	// Run 3: www observed again.
	ctx3, run3 := asmEpochNextRun(a.asmFixture, t1.Add(14*24*time.Hour))
	a.asmSwitchScan(ctx3)
	if fin := a.mustOK(ctx3, "asm_finish_run", `{"summary":"run 3"}`); fin["status"] != "complete" {
		t.Fatalf("finish run 3: %v, want complete", fin)
	}
	asmEpochAssert(t, a.asmFixture, run3, "www.example.test", t1)
}

// The same with a check that failed or timed out instead of a lost write (coverage version 1, ADR 0022 C2): run 2 is
// complete, but the dns_resolve of the asset failed or timed out, so the asset is not observed and the run carries it
// unverified with no miss. Run 2 is the baseline of run 3, which observes the asset again: the epoch of run 1 holds.
func TestASMFirstSeenSurvivesAFailedObservation(t *testing.T) {
	for _, outcome := range []asm.CoverageOutcome{asm.CoverageFailed, asm.CoverageTimeout} {
		t.Run(string(outcome), func(t *testing.T) {
			f := newASMFixture(t, "")
			var cov asmCovRuns
			cov.install(f)
			t1 := f.clock.Now().UTC()
			run1, _ := asmCovBaseline(f)
			if o, ok := f.assetOf(run1, asmCovOld); !ok || !o.FirstSeen.Equal(t1) {
				t.Fatalf("precondition: run 1 %s %+v (found %v), want first_seen %v", asmCovOld, o, ok, t1)
			}

			f.clock.set(t1.Add(7 * 24 * time.Hour))
			f.window = f.clock.Now().Add(3 * time.Hour)
			run2, out := asmCovPass(f, &cov, outcome)
			if out["status"] != "complete" {
				t.Fatalf("run 2: %v, want complete", out)
			}
			ch2, _ := f.changesOf(run2)
			if us := unverifiedOf(ch2, asm.FactAsset, asmCovOld); len(us) != 1 || us[0].Reason != asm.AbsenceReasonFailed {
				t.Fatalf("run 2 unverified %+v, want %s carried as failed", us, asmCovOld)
			}
			if o, ok := f.assetOf(run2, asmCovOld); !ok || !o.FirstSeen.Equal(t1) || o.MissedRuns != 0 {
				t.Fatalf("run 2 carries %s as %+v (found %v), want first_seen %v and no miss", asmCovOld, o, ok, t1)
			}

			ctx3, run3 := asmEpochNextRun(f, t1.Add(14*24*time.Hour))
			cov.mark(run3)
			f.mustOK(ctx3, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
			f.mustOK(ctx3, "asm_dns_query", `{"name":"www.asm-t.example"}`)
			for _, h := range []string{"www.asm-t.example", asmCovOld} {
				f.mustOK(ctx3, "asm_record_asset", fmt.Sprintf(`{"host":%q}`, h))
				f.asmCover(run3, asm.CheckDNS, h, asm.CoverageOK, "")
			}
			if out := f.mustOK(ctx3, "asm_finish_run", `{"summary":"run 3"}`); out["status"] != "complete" {
				t.Fatalf("run 3: %v, want complete", out)
			}
			asmEpochAssert(t, f, run3, asmCovOld, t1)
		})
	}
}
