package server

// #717: the writes that begin a discovery executor (asmWorkBegin: retire stale work, recover work) were bounded by a
// fixed asmWorkWrite on a context detached from the run's, so a database that answered them more slowly than that at the
// start of a run turned the whole run partial with discovery_error. They are now bounded by the run's own context. The
// stall is made deterministic: the run row is held FOR UPDATE from another connection, which the FOR SHARE of
// lockASMWorkRun waits for, until the test releases it. Synthetic data only (asm-t.example, 203.0.113.0/24).

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// asmStallBegin makes the next run's deterministic stages start while the run row is locked by another connection: the
// lock is released hold after a backend is seen waiting for it (the FOR SHARE that begins the discovery executor), so
// the executor's first database write is stalled for at least hold. It reports, after the run, whether the wait was
// observed.
func asmStallBegin(t *testing.T, f *asmFixture, hold time.Duration) (observed func() bool) {
	t.Helper()
	pg := f.s.m.pg
	seen := make(chan bool, 1)
	f.s.asmRT().pipeline = func(ctx context.Context, ses *asmSession) string {
		tx, err := pg.BeginTx(context.Background(), nil)
		if err != nil {
			t.Errorf("stall: begin: %v", err)
			seen <- false
			return f.s.asmRunPipeline(ctx, ses)
		}
		if _, err := tx.Exec(`SELECT 1 FROM asm_runs WHERE id=$1 FOR UPDATE`, ses.run.ID); err != nil {
			_ = tx.Rollback()
			t.Errorf("stall: lock run %d: %v", ses.run.ID, err)
			seen <- false
			return f.s.asmRunPipeline(ctx, ses)
		}
		released := make(chan struct{})
		go func() {
			defer close(released)
			defer tx.Rollback() //nolint:errcheck
			ok := false
			for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
				var n int
				if err := pg.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
AND wait_event_type = 'Lock' AND query LIKE '%FROM asm_runs WHERE id=$1 FOR SHARE%'`).Scan(&n); err != nil {
					t.Errorf("stall: pg_stat_activity: %v", err)
					break
				}
				if n > 0 {
					ok = true
					break
				}
			}
			seen <- ok
			if ok {
				time.Sleep(hold)
			}
		}()
		out := f.s.asmRunPipeline(ctx, ses)
		<-released
		return out
	}
	t.Cleanup(func() { f.s.asmRT().pipeline = nil })
	return func() bool {
		select {
		case ok := <-seen:
			return ok
		default:
			return false
		}
	}
}

// A database that is slower at the start of the first run after an upgrade than the fixed bound the executor's
// bookkeeping writes have (asmWorkBegin's writes stalled for longer than asmWorkWrite) no longer fails discovery: the
// run waits for it within its window and completes exactly as without the stall, diffing against the legacy baseline.
// Before #717 this run ended partial with deterministic_stop:discovery_error and "recover work: timeout" (or "retire
// stale work: timeout") in the log.
func TestASMDiscoveryBeginOutlastsASlowDatabase(t *testing.T) {
	b := newUpgBaseline(t)
	f := b.f
	start := f.clock.Now()
	b.dns.set(upgGone, asmSERVFAIL)
	observed := asmStallBegin(t, f, asmWorkWrite+time.Second)
	began := time.Now()
	run, ch := recheckRun(t, f, 0, start)
	if !observed() {
		t.Fatal("the executor's first write was never seen waiting for the held run row: the stall proves nothing")
	}
	if d := time.Since(began); d < asmWorkWrite+time.Second {
		t.Fatalf("the run took %v, less than the stall %v", d, asmWorkWrite+time.Second)
	}
	if c := f.counters(run); c[asmCtrDetIncomplete] != 0 || c[asmCtrDetStop+"discovery_error"] != 0 {
		t.Fatalf("counters %v: a slow database at the start must not stop discovery", c)
	}
	if got := b.baselineOf(run); got != b.base.ID {
		t.Errorf("the run diffed against run %d, want the legacy baseline %d", got, b.base.ID)
	}
	if !ch.Complete || len(ch.RemovedAssets) != 0 || len(ch.PendingRemoval) != 0 || len(ch.ResolvedFindings) != 0 {
		t.Errorf("changes after the stalled start: %+v", ch)
	}
	if !slices.Equal(ch.NewAssets, []string{upgRetired}) {
		t.Errorf("new assets %v, want only the returning %s (the run must discover as without the stall)", ch.NewAssets, upgRetired)
	}
}

// A stall that outlasts the run's window ends the run partial window_closed, not discovery_error, and the run is
// non-destructive (ADR 0022): no asset is removed or pending removal, no finding is resolved, the imported legacy
// observations and every durable identity are unchanged, and the legacy run stays the baseline. The next run, with the
// database answering again, completes against the legacy baseline.
func TestASMDiscoveryBeginStallPastTheWindowIsNonDestructive(t *testing.T) {
	b := newUpgBaseline(t)
	f, ctx, pg := b.f, context.Background(), b.f.s.m.pg
	b.dns.set(upgGone, asmSERVFAIL)
	importedBefore, identitiesBefore := b.legacyRows(), e2eIdentities(f)

	// Half a second before the window's end: the run's context has the minimum second left, the stall is three.
	f.clock.set(f.window.Add(-500 * time.Millisecond))
	observed := asmStallBegin(t, f, 3*time.Second)
	run := f.mustRun(ASMRunRequest{})
	if !observed() {
		t.Fatal("the executor's first write was never seen waiting for the held run row: the stall proves nothing")
	}
	f.s.asmRT().pipeline = nil
	if run.Status != db.ASMRunPartial || run.Complete {
		t.Fatalf("the stalled run past its window: %+v counters %s, want partial", run, run.Counters)
	}
	c := f.counters(run)
	if c[asmCtrDetStop+"discovery_error"] != 0 || c[asmCtrDetStop+"window_closed"] != 1 {
		t.Errorf("counters %v: the stage must stop window_closed, not discovery_error", c)
	}
	if a, err := pg.GetASMRunArtifact(ctx, run.ID, "changes.json"); err == nil {
		var ch asm.Changes
		if err := json.Unmarshal(a.Content, &ch); err != nil {
			t.Fatalf("changes.json: %v", err)
		}
		if ch.Complete || len(ch.RemovedAssets) != 0 || len(ch.PendingRemoval) != 0 || len(ch.ResolvedFindings) != 0 || len(ch.ClosedPorts) != 0 {
			t.Errorf("the partial run changed the inventory: %+v", ch)
		}
	} else if !errors.Is(err, db.ErrASMNotFound) {
		t.Fatalf("changes.json: %v", err)
	}
	if base, err := pg.LatestCompleteASMRun(ctx, f.sched.ID, 0); err != nil || base == nil || base.ID != b.base.ID {
		t.Errorf("the baseline after the partial run: %+v (%v), want the legacy run %d", base, err, b.base.ID)
	}
	if got := b.legacyRows(); got != importedBefore {
		t.Errorf("the partial run changed the imported observations:\n%s\n---\n%s", importedBefore, got)
	}
	idsAfter := e2eIdentities(f)
	for _, id := range identitiesBefore {
		if !slices.Contains(idsAfter, id) {
			t.Errorf("durable identity %q is gone after the partial run", id)
		}
	}

	// The next day's window: the database answers again and the run completes against the legacy baseline.
	next, ch := recheckRun(t, f, 0, f.window.Add(21*time.Hour))
	if got := b.baselineOf(next); got != b.base.ID {
		t.Errorf("the next run diffed against run %d, want the legacy baseline %d", got, b.base.ID)
	}
	if len(ch.RemovedAssets) != 0 || len(ch.PendingRemoval) != 0 || len(ch.ResolvedFindings) != 0 {
		t.Errorf("the next run changed the inventory: %+v", ch)
	}
	if gone, ok := f.assetOf(next, upgGone); !ok || gone.MissedRuns != 1 || !gone.FirstSeen.Equal(upgEpoch) {
		t.Errorf("gone after the next run: %+v (found %v), want it carried with one missed run", gone, ok)
	}
}
