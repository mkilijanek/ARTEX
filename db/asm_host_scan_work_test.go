package db

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/asm"
)

// Durable per-host port-scan items (issue #474). Synthetic data only: example.test.

func workTestScans(n int) []asm.WorkItem {
	var out []asm.WorkItem
	for i := 0; i < n; i++ {
		out = append(out, asm.WorkItem{Kind: asm.WorkHostScan, Target: fmt.Sprintf("h%02d.example.test", i), Depth: 2})
	}
	return out
}

// host_scan items are stored, replayed and read back like every kind; ClaimASMWorkKind claims only the scans, in the
// claim order, and leaves the other kinds planned; a restart resumes the interrupted scan and never the finished one.
func TestASMWorkHostScanClaimedByKindAndResumed(t *testing.T) {
	d, _ := workTestDB(t, "workscan")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "scan")
	run := workTestRun(t, d, sid)
	if r := mustEnqueue(t, d, run, workTestRev, 0, 3, append(workTestScans(3), workTestDNS(2)...)); r.Inserted != 5 {
		t.Fatalf("enqueue %+v, want 5 inserted", r)
	}
	if r := mustEnqueue(t, d, run, workTestRev, 0, 3, []asm.WorkItem{{Kind: asm.WorkHostScan, Target: "H00.Example.Test.", Depth: 2}}); r.Inserted != 0 {
		t.Errorf("a replay of a scan in another spelling inserted %+v", r)
	}
	if _, err := d.ClaimASMWorkKind(ctx, run, workTestRev, "", 1); err == nil {
		t.Error("a claim of an empty kind was accepted")
	}
	got, err := d.ClaimASMWorkKind(ctx, run, workTestRev, asm.WorkHostScan, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("claimed %d scans, want 3", len(got))
	}
	for i, w := range got {
		if w.Item.Kind != asm.WorkHostScan || w.Item.Target != fmt.Sprintf("h%02d.example.test", i) || w.State != asm.WorkRunning || w.Attempts != 1 {
			t.Errorf("claim %d: %+v", i, w)
		}
	}
	if again, err := d.ClaimASMWorkKind(ctx, run, workTestRev, asm.WorkHostScan, 10); err != nil || len(again) != 0 {
		t.Errorf("a second claim of the running scans: %v %v", again, err)
	}
	for _, w := range workByID(t, d, run) {
		if w.Item.Kind == asm.WorkDNSResolve && w.State != asm.WorkPlanned {
			t.Errorf("the scan claim took %+v", w)
		}
	}
	mustSettle(t, d, run, got[0], asm.CoverageOK)
	// A restart: the running scans are interrupted and planned again; the finished one stays done.
	if n, err := d.RecoverASMWork(ctx, run); err != nil || n != 2 {
		t.Fatalf("recover: %d %v, want 2", n, err)
	}
	resumed, err := d.ClaimASMWorkKind(ctx, run, workTestRev, asm.WorkHostScan, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(resumed) != 2 || resumed[0].ID != got[1].ID || resumed[1].ID != got[2].ID || resumed[0].Attempts != 2 {
		t.Fatalf("resumed %+v, want the two unfinished scans on their second attempt", resumed)
	}
	if w := workByID(t, d, run)[got[0].ID]; w.State != asm.WorkDone || w.Attempts != 1 {
		t.Errorf("the finished scan after the restart: %+v", w)
	}
	// The fence: the claim of the first process can no longer settle.
	if _, err := d.SettleASMWork(ctx, run, got[1].ID, got[1].Attempts, asm.CoverageOK, "", ""); err == nil {
		t.Error("a settle of the interrupted claim was accepted")
	}
}

// Concurrent claimers of one run's scans (-race) get disjoint scans: every host is claimed exactly once.
func TestASMWorkHostScanConcurrentClaimersAreDisjoint(t *testing.T) {
	d, _ := workTestDB(t, "workscanconc")
	ctx := context.Background()
	run := workTestRun(t, d, apiTestSchedule(t, d, "scanconc"))
	const n = 16
	mustEnqueue(t, d, run, workTestRev, 0, 0, append(workTestScans(n), workTestDNS(4)...))
	var mu sync.Mutex
	seen := map[string]int{}
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for c := 0; c < 4; c++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := d.ClaimASMWorkKind(ctx, run, workTestRev, asm.WorkHostScan, n)
			if err != nil {
				errs <- err
				return
			}
			mu.Lock()
			for _, w := range got {
				seen[w.Item.Target]++
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if len(seen) != n {
		t.Fatalf("%d distinct scans claimed, want %d", len(seen), n)
	}
	for h, c := range seen {
		if c != 1 {
			t.Errorf("%s claimed %d times", h, c)
		}
	}
}
