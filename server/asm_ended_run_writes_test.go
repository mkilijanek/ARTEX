package server

// Durable writes racing the model's asm_finish_run (#386, owner decision 5 of 2026-12-24). The in-process guard
// (asmUnlessSettled) is a check before the write, not in its transaction: a run without a call ledger here is read as
// running and then written. The database refuses the write when finalize ended the run in between, so no observation or
// coverage attempt is stored for an ended run. Synthetic data only.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Writers that already passed the in-process guard race asm_finish_run: each write is either stored while the run is
// running or refused with db.ErrASMRunNotRunning, and the finalized run does not change afterwards.
func TestASMFinishRunRefusesRacingDurableWrites(t *testing.T) {
	x := newASMDocFix(t)
	ctx := x.ctx
	pg := x.s.m.pg
	if _, err := pg.Exec(`INSERT INTO asm_run_coverage_totals (run_id, attempts) VALUES ($1, 0)`, x.run); err != nil {
		t.Fatal(err)
	}
	x.record("www.asm-t.example")
	x.observe(ctx) // writes to the running run are unchanged
	if n := x.count(`SELECT count(*) FROM asm_observations WHERE schedule_id = $1`); n == 0 {
		t.Fatal("no observation stored while the run was running")
	}
	ses := x.session(x.run)

	const writers = 8
	var (
		mu       sync.Mutex
		stored   = map[string]bool{}
		refused  int
		otherErr []error
		wg       sync.WaitGroup
	)
	start := make(chan struct{})
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; ; i++ {
				if i == 2000 { // bounded: a write that is never refused fails the test instead of hanging it
					mu.Lock()
					otherErr = append(otherErr, fmt.Errorf("writer %d was never refused in %d writes", w, i))
					mu.Unlock()
					return
				}
				host := fmt.Sprintf("race%d-%d.asm-t.example", w, i)
				var err error
				if i%2 == 0 {
					obs, _ := asmResolutionObservations(db.ASMAssetInput{Host: host, Ownership: asm.OwnershipOwned},
						[]netip.Addr{netip.MustParseAddr("203.0.113.50")}, [2]int{}, nil)
					in := obs[0]
					in.ScheduleID, in.RunID, in.Source, in.ObservedAt = ses.run.ScheduleID, ses.run.ID, "asm_record_asset", x.clock.Now().UTC()
					_, err = x.s.asmObsWrite(context.Background(), in)
				} else {
					_, err = x.s.asmCovWriteNew(context.Background(), x.run, asm.CoverageEntry{Check: asm.CheckDNS, Target: host, Outcome: asm.CoverageOK})
				}
				mu.Lock()
				switch {
				case err == nil:
					stored[host] = true
				case errors.Is(err, db.ErrASMRunNotRunning):
					refused++
				default:
					otherErr = append(otherErr, err)
				}
				mu.Unlock()
				if err != nil {
					return
				}
			}
		}()
	}
	close(start)
	x.mustOK(ctx, "asm_finish_run", `{"summary":"done"}`)
	wg.Wait()
	if len(otherErr) > 0 {
		t.Fatalf("writes failed other than refused: %v", otherErr)
	}
	if refused != writers {
		t.Errorf("%d writes refused, want one per writer (%d)", refused, writers)
	}
	if r := x.reload(&db.ASMRun{ID: x.run}); r.Status == db.ASMRunRunning {
		t.Fatalf("the run was not finalized: %+v", r)
	}
	// Every racing row that is stored was a successful write, i.e. made while the run was running.
	n := x.count(`SELECT count(*) FROM asm_observations o JOIN asm_assets a USING (schedule_id, asset_key) WHERE o.schedule_id = $1 AND a.host LIKE 'race%'`)
	m := x.count(`SELECT count(*) FROM asm_run_coverage c JOIN asm_runs r ON r.id = c.run_id WHERE r.schedule_id = $1 AND c.target LIKE 'race%'`)
	if n+m != len(stored) {
		t.Errorf("%d racing rows stored, %d writes succeeded", n+m, len(stored))
	}

	// After the end: the finalized run is immutable to the same writes.
	before := asmLateSnapshot(t, x, x.run)
	obs, _ := asmResolutionObservations(db.ASMAssetInput{Host: "late.asm-t.example", Ownership: asm.OwnershipOwned},
		[]netip.Addr{netip.MustParseAddr("203.0.113.40")}, [2]int{}, nil)
	in := obs[0]
	in.ScheduleID, in.RunID, in.Source, in.ObservedAt = ses.run.ScheduleID, ses.run.ID, "asm_record_asset", x.clock.Now().UTC()
	if _, err := x.s.asmObsWrite(context.Background(), in); !errors.Is(err, db.ErrASMRunNotRunning) {
		t.Errorf("observation after asm_finish_run: %v, want db.ErrASMRunNotRunning", err)
	}
	if _, err := x.s.asmCovWriteNew(context.Background(), x.run, asm.CoverageEntry{Check: asm.CheckDNS, Target: "late.asm-t.example", Outcome: asm.CoverageOK}); !errors.Is(err, db.ErrASMRunNotRunning) {
		t.Errorf("coverage after asm_finish_run: %v, want db.ErrASMRunNotRunning", err)
	}
	if after := asmLateSnapshot(t, x, x.run); after != before {
		t.Fatalf("a refused write changed the finalized run\nbefore:\n%s\nafter:\n%s", before, after)
	}
}
