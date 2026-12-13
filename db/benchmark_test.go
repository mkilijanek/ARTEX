package db

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/mkilijanek/artex/db/dbtest"
)

func benchInput(key, hash string) BenchmarkRunInput {
	return BenchmarkRunInput{ID: uuid.NewString(), IdempotencyKey: key, PlanVersion: 1, PlanHash: hash, Plan: json.RawMessage(`{"preset":"quick"}`)}
}

func benchDB(t *testing.T, name string) *DB {
	t.Helper()
	return startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), name).DSN)
}

const (
	hashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hashB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestBenchmarkIdempotencyAndSingleActive(t *testing.T) {
	d := benchDB(t, "benchidem")
	ctx := context.Background()
	r1, created, err := d.CreateBenchmarkRun(ctx, benchInput("key-00000001", hashA))
	if err != nil || !created || r1.State != BenchmarkQueued {
		t.Fatalf("first start: %+v %v %v", r1, created, err)
	}
	// the same key and plan: the same run, nothing new
	again, created, err := d.CreateBenchmarkRun(ctx, benchInput("key-00000001", hashA))
	if err != nil || created || again.ID != r1.ID {
		t.Fatalf("duplicate POST: %+v created=%v err=%v", again, created, err)
	}
	// the same key and another plan: conflict
	if _, _, err := d.CreateBenchmarkRun(ctx, benchInput("key-00000001", hashB)); !errors.Is(err, ErrBenchmarkIdempotencyConflict) {
		t.Fatalf("different plan: %v", err)
	}
	// another key while one run is active: busy
	if _, _, err := d.CreateBenchmarkRun(ctx, benchInput("key-00000002", hashA)); !errors.Is(err, ErrBenchmarkBusy) {
		t.Fatalf("second active run: %v", err)
	}
	// after the first run ends, a new one may start
	if st, err := d.RequestBenchmarkCancel(ctx, r1.ID); err != nil || st != BenchmarkCanceled {
		t.Fatalf("cancel of a queued run: %q %v", st, err)
	}
	if _, created, err := d.CreateBenchmarkRun(ctx, benchInput("key-00000002", hashA)); err != nil || !created {
		t.Fatalf("start after cancel: %v %v", created, err)
	}
	// the idempotent replay of the first key still answers with the canceled run
	if rr, created, err := d.CreateBenchmarkRun(ctx, benchInput("key-00000001", hashA)); err != nil || created || rr.State != BenchmarkCanceled {
		t.Fatalf("replay after cancel: %+v %v %v", rr, created, err)
	}
}

func TestBenchmarkConcurrentStartsYieldOneActiveRun(t *testing.T) {
	d := benchDB(t, "benchconc")
	ctx := context.Background()
	var wg sync.WaitGroup
	var mu sync.Mutex
	created, busy := 0, 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, c, err := d.CreateBenchmarkRun(ctx, benchInput("concurrent-"+string(rune('a'+i))+"-key", hashA))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil && c:
				created++
			case errors.Is(err, ErrBenchmarkBusy):
				busy++
			default:
				t.Errorf("start %d: created=%v err=%v", i, c, err)
			}
		}(i)
	}
	wg.Wait()
	if created != 1 || busy != 7 {
		t.Errorf("%d created and %d busy, want 1 and 7", created, busy)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM benchmark_runs WHERE state IN ('queued','preflight','running','canceling')`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d active runs (%v)", n, err)
	}
}

func TestBenchmarkLifecycleSamplesAndFence(t *testing.T) {
	d := benchDB(t, "benchlife")
	ctx := context.Background()
	r, _, err := d.CreateBenchmarkRun(ctx, benchInput("life-00000001", hashA))
	if err != nil {
		t.Fatal(err)
	}
	v := 1.5
	sample := BenchmarkSample{CaseID: "A01", Repetition: 1, Metric: "wall_ms", Phase: "measured", Status: "success", Value: &v, Unit: "ms", Source: "measured_time"}
	// no lease yet: refused
	if _, err := d.RecordBenchmarkSamples(ctx, r.ID, 0, []BenchmarkSample{sample}); !errors.Is(err, ErrBenchmarkFenced) {
		t.Fatalf("sample without a lease: %v", err)
	}
	fence, err := d.ClaimBenchmarkRun(ctx, r.ID, "exec-1", time.Minute)
	if err != nil || fence != 1 {
		t.Fatalf("claim: %d %v", fence, err)
	}
	if _, err := d.ClaimBenchmarkRun(ctx, r.ID, "exec-2", time.Minute); !errors.Is(err, ErrBenchmarkBadState) {
		t.Fatalf("second claim: %v", err)
	}
	if err := d.AdvanceBenchmarkRun(ctx, r.ID, fence, BenchmarkRunning, nil, ""); err != nil {
		t.Fatal(err)
	}
	// a stale fence cannot write
	if _, err := d.RecordBenchmarkSamples(ctx, r.ID, fence+1, []BenchmarkSample{sample}); !errors.Is(err, ErrBenchmarkFenced) {
		t.Fatalf("stale fence: %v", err)
	}
	if n, err := d.RecordBenchmarkSamples(ctx, r.ID, fence, []BenchmarkSample{sample}); err != nil || n != 1 {
		t.Fatalf("record: %d %v", n, err)
	}
	// written once: a second value for the same key does not overwrite
	other := 99.0
	dup := sample
	dup.Value = &other
	if n, err := d.RecordBenchmarkSamples(ctx, r.ID, fence, []BenchmarkSample{dup}); err != nil || n != 0 {
		t.Fatalf("duplicate sample: %d %v", n, err)
	}
	// a missing number stays NULL, not zero
	miss := BenchmarkSample{CaseID: "A01", Repetition: 2, Metric: "wall_ms", Phase: "measured", Status: "success", Unit: "ms", Source: "absent"}
	if _, err := d.RecordBenchmarkSamples(ctx, r.ID, fence, []BenchmarkSample{miss}); err != nil {
		t.Fatal(err)
	}
	// a CHECK keeps junk out
	bad := sample
	bad.Repetition, bad.Source = 3, "made_up"
	if _, err := d.RecordBenchmarkSamples(ctx, r.ID, fence, []BenchmarkSample{bad}); err == nil {
		t.Error("an unknown source was stored")
	}
	got, err := d.ListBenchmarkSamples(ctx, r.ID, 0, 10)
	if err != nil || len(got) != 2 || *got[0].Value != 1.5 || got[1].Value != nil || got[0].Attempt != 1 {
		t.Fatalf("samples: %+v %v", got, err)
	}
	if page, _ := d.ListBenchmarkSamples(ctx, r.ID, got[0].ID, 10); len(page) != 1 || page[0].Repetition != 2 {
		t.Errorf("paging: %+v", page)
	}
	if err := d.UpsertBenchmarkCaseResult(ctx, fence, BenchmarkCaseResult{RunID: r.ID, CaseID: "A01", Status: "completed"}); err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertBenchmarkCaseResult(ctx, fence+1, BenchmarkCaseResult{RunID: r.ID, CaseID: "A02", Status: "running"}); !errors.Is(err, ErrBenchmarkFenced) {
		t.Errorf("stale case write: %v", err)
	}
	cases, err := d.ListBenchmarkCaseResults(ctx, r.ID)
	if err != nil || len(cases) != 1 || cases[0].CleanupStatus != "none" {
		t.Fatalf("cases: %+v %v", cases, err)
	}
	// delete is refused while the run is active, and the baseline blocks it afterwards
	if err := d.DeleteBenchmarkRun(ctx, r.ID); !errors.Is(err, ErrBenchmarkBadState) {
		t.Errorf("delete of an active run: %v", err)
	}
	if err := d.SetBenchmarkBaseline(ctx, "main", r.ID, nil); !errors.Is(err, ErrBenchmarkBadState) {
		t.Errorf("baseline of an active run: %v", err)
	}
	if err := d.AdvanceBenchmarkRun(ctx, r.ID, fence, BenchmarkCompleted, json.RawMessage(`{"ok":true}`), ""); err != nil {
		t.Fatal(err)
	}
	fin, _ := d.GetBenchmarkRun(ctx, r.ID)
	if fin.State != BenchmarkCompleted || fin.FinishedAt == nil || fin.LeaseOwner != nil || string(fin.Outcome) != `{"ok": true}` {
		t.Errorf("terminal run: %+v outcome=%s", fin, fin.Outcome)
	}
	if _, err := d.RecordBenchmarkSamples(ctx, r.ID, fence, []BenchmarkSample{dup}); !errors.Is(err, ErrBenchmarkFenced) {
		t.Errorf("sample after the end: %v", err)
	}
	if err := d.AdvanceBenchmarkRun(ctx, r.ID, fence, BenchmarkRunning, nil, ""); !errors.Is(err, ErrBenchmarkBadState) {
		t.Errorf("a terminal run moved: %v", err)
	}
	if err := d.SetBenchmarkBaseline(ctx, "main", r.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteBenchmarkRun(ctx, r.ID); !errors.Is(err, ErrBenchmarkBadState) {
		t.Errorf("delete of a baseline run: %v", err)
	}
	if _, err := d.GetBenchmarkRun(ctx, uuid.NewString()); !errors.Is(err, ErrBenchmarkNotFound) {
		t.Errorf("unknown id: %v", err)
	}
}

func TestBenchmarkCancelAndRestartKeepPartialSamples(t *testing.T) {
	d := benchDB(t, "benchrestart")
	ctx := context.Background()
	r, _, _ := d.CreateBenchmarkRun(ctx, benchInput("rest-00000001", hashA))
	fence, _ := d.ClaimBenchmarkRun(ctx, r.ID, "exec-1", time.Minute)
	if err := d.AdvanceBenchmarkRun(ctx, r.ID, fence, BenchmarkRunning, nil, ""); err != nil {
		t.Fatal(err)
	}
	v := 2.0
	if _, err := d.RecordBenchmarkSamples(ctx, r.ID, fence, []BenchmarkSample{{CaseID: "A01", Repetition: 1, Metric: "m", Phase: "measured", Status: "success", Value: &v, Source: "counted"}}); err != nil {
		t.Fatal(err)
	}
	// a live lease is not interrupted
	if n, err := d.InterruptStaleBenchmarkRuns(ctx); err != nil || n != 0 {
		t.Fatalf("live lease: %d %v", n, err)
	}
	// cancel: canceling, repeated cancel is idempotent, the executor ends it canceled
	if st, err := d.RequestBenchmarkCancel(ctx, r.ID); err != nil || st != BenchmarkCanceling {
		t.Fatalf("cancel: %q %v", st, err)
	}
	if st, err := d.RequestBenchmarkCancel(ctx, r.ID); err != nil || st != BenchmarkCanceling {
		t.Fatalf("second cancel: %q %v", st, err)
	}
	// the server restarts before the executor finished: the lease runs out and the run is interrupted, not resumed
	if _, err := d.Exec(`UPDATE benchmark_runs SET lease_expires_at = now() - interval '1 second' WHERE id = $1`, r.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := d.InterruptStaleBenchmarkRuns(ctx); err != nil || n != 1 {
		t.Fatalf("stale: %d %v", n, err)
	}
	got, _ := d.GetBenchmarkRun(ctx, r.ID)
	if got.State != BenchmarkInterrupted || got.ErrorClass == nil || *got.ErrorClass != "lease_lost" {
		t.Errorf("%+v", got)
	}
	if _, err := d.ClaimBenchmarkRun(ctx, r.ID, "exec-2", time.Minute); !errors.Is(err, ErrBenchmarkBadState) {
		t.Errorf("an interrupted run was claimed again: %v", err)
	}
	if _, err := d.RequestBenchmarkCancel(ctx, r.ID); !errors.Is(err, ErrBenchmarkBadState) {
		t.Errorf("cancel of a terminal run: %v", err)
	}
	if s, err := d.ListBenchmarkSamples(ctx, r.ID, 0, 10); err != nil || len(s) != 1 {
		t.Errorf("the partial sample was lost: %v %v", s, err)
	}
	// the slot is free again
	if _, created, err := d.CreateBenchmarkRun(ctx, benchInput("rest-00000002", hashA)); err != nil || !created {
		t.Errorf("start after the interruption: %v %v", created, err)
	}
	// an expired lease also blocks the old executor's writes
}

func TestBenchmarkLeaseExpiryBlocksWrites(t *testing.T) {
	d := benchDB(t, "benchlease")
	ctx := context.Background()
	r, _, _ := d.CreateBenchmarkRun(ctx, benchInput("lease-0000001", hashA))
	fence, _ := d.ClaimBenchmarkRun(ctx, r.ID, "exec-1", time.Minute)
	if err := d.RenewBenchmarkLease(ctx, r.ID, fence, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE benchmark_runs SET lease_expires_at = now() - interval '1 second' WHERE id = $1`, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RenewBenchmarkLease(ctx, r.ID, fence, time.Minute); !errors.Is(err, ErrBenchmarkFenced) {
		t.Errorf("renew after expiry: %v", err)
	}
	if err := d.AdvanceBenchmarkRun(ctx, r.ID, fence, BenchmarkRunning, nil, ""); !errors.Is(err, ErrBenchmarkFenced) {
		t.Errorf("advance after expiry: %v", err)
	}
	if err := d.SetBenchmarkManifest(ctx, r.ID, fence, json.RawMessage(`{}`)); !errors.Is(err, ErrBenchmarkFenced) {
		t.Errorf("manifest after expiry: %v", err)
	}
}

func TestBenchmarkListBounds(t *testing.T) {
	d := benchDB(t, "benchlist")
	ctx := context.Background()
	for i, k := range []string{"list-00000001", "list-00000002", "list-00000003"} {
		r, _, err := d.CreateBenchmarkRun(ctx, benchInput(k, hashA))
		if err != nil {
			t.Fatal(i, err)
		}
		if _, err := d.RequestBenchmarkCancel(ctx, r.ID); err != nil {
			t.Fatal(err)
		}
	}
	all, err := d.ListBenchmarkRuns(ctx, "", 1000, -5)
	if err != nil || len(all) != 3 {
		t.Fatalf("%d %v", len(all), err)
	}
	if page, _ := d.ListBenchmarkRuns(ctx, BenchmarkCanceled, 2, 2); len(page) != 1 {
		t.Errorf("page: %d", len(page))
	}
	if none, _ := d.ListBenchmarkRuns(ctx, BenchmarkRunning, 10, 0); len(none) != 0 {
		t.Errorf("filter: %d", len(none))
	}
	if err := d.DeleteBenchmarkRun(ctx, all[0].ID); err != nil {
		t.Errorf("delete: %v", err)
	}
}
