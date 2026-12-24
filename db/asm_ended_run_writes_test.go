package db

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
)

// Writes to ended ASM runs are refused (#386, owner decision 5 of 2026-12-24): an observation, a coverage attempt, a
// candidate record or a listing of a run that is not running stores nothing, the status check and the write are one transaction, and
// a write racing finalize is either part of the run or refused. Synthetic data only: example.test and 192.0.2.0/24.

// asmEndedTables are the durable rows a run's writes produce, hashed by asmEndedDigest. Artifacts and the run's counters
// are not among them: actions.log, the token counters and the LLM stage are written after the end by design.
var asmEndedTables = []struct{ name, query string }{
	{"asm_observations", `SELECT run_id, subject_kind, subject_key, kind, source, basis, fields::text, evidence_ref, observed_at, recorded_at FROM asm_observations WHERE schedule_id = $1 ORDER BY 1, 2, 3, 4, 5`},
	{"asm_assets", `SELECT asset_key, host, ownership, third_party, external_hosting, first_seen, last_seen FROM asm_assets WHERE schedule_id = $1 ORDER BY 1`},
	{"asm_endpoints", `SELECT endpoint_key, asset_key, host(ip), port, first_seen, last_seen FROM asm_endpoints WHERE schedule_id = $1 ORDER BY 1`},
	{"asm_run_coverage", `SELECT c.run_id, c.check_name, c.target, c.outcome, c.attempts::text, c.attempts_truncated, c.recorded_at FROM asm_run_coverage c JOIN asm_runs r ON r.id = c.run_id WHERE r.schedule_id = $1 ORDER BY 1, 2, 3`},
	{"asm_run_coverage_totals", `SELECT t.run_id, t.attempts FROM asm_run_coverage_totals t JOIN asm_runs r ON r.id = t.run_id WHERE r.schedule_id = $1 ORDER BY 1`},
	{"asm_candidate_assets", `SELECT asset_key, host, first_seen, last_seen FROM asm_candidate_assets WHERE schedule_id = $1 ORDER BY 1`},
	{"asm_candidate_observations", `SELECT run_id, asset_key, source, addrs::text, observed_at FROM asm_candidate_observations WHERE schedule_id = $1 ORDER BY 1, 2`},
	{"asm_candidate_runs", `SELECT run_id, offered, recorded, truncated, unstorable, refused FROM asm_candidate_runs WHERE schedule_id = $1 ORDER BY 1`},
	{"asm_discovery_work", `SELECT run_id, item_id, state, attempts, outcome, detail, evidence, updated_at FROM asm_discovery_work WHERE schedule_id = $1 ORDER BY 1, 2`},
	{"asm_listed_addresses", `SELECT run_id, address, source, listed_at FROM asm_listed_addresses WHERE schedule_id = $1 ORDER BY 1, 2`},
	{"asm_discovery_work_totals", `SELECT t.run_id, t.items, t.truncated, t.truncated_unrecorded FROM asm_discovery_work_totals t JOIN asm_runs r ON r.id = t.run_id WHERE r.schedule_id = $1 ORDER BY 1`},
}

// asmEndedDigest is the row count and a digest of every table of asmEndedTables for the schedule.
func asmEndedDigest(t *testing.T, d *DB, sid int64) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, tbl := range asmEndedTables {
		rows, err := d.Query(tbl.query, sid)
		if err != nil {
			t.Fatalf("%s: %v", tbl.name, err)
		}
		cols, _ := rows.Columns()
		h := sha256.New()
		n := 0
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				rows.Close()
				t.Fatalf("%s: %v", tbl.name, err)
			}
			fmt.Fprintf(h, "%v\x00", vals)
			n++
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			t.Fatalf("%s: %v", tbl.name, err)
		}
		out[tbl.name] = fmt.Sprintf("%d:%s", n, hex.EncodeToString(h.Sum(nil))[:16])
	}
	return out
}

// asmWhileRunning runs write with the run set running and then restores its stored status: the fixture of rows a run
// wrote while it was running and kept after it ended or before it was linked (an ended or queued run is never written
// since #386). The complete flag and the other columns are left as they are.
func asmWhileRunning(t *testing.T, d *DB, runID int64, write func()) {
	t.Helper()
	var status string
	if err := d.QueryRow(`SELECT status FROM asm_runs WHERE id = $1`, runID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != ASMRunRunning {
		if _, err := d.Exec(`UPDATE asm_runs SET status = $2 WHERE id = $1`, runID, ASMRunRunning); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := d.Exec(`UPDATE asm_runs SET status = $2 WHERE id = $1`, runID, status); err != nil {
				t.Fatal(err)
			}
		}()
	}
	write()
}

func asmEndedRun(t *testing.T, d *DB, sid int64, status string) int64 {
	t.Helper()
	r, err := d.CreateASMRun(context.Background(), ASMRun{ScheduleID: sid, Status: status})
	if err != nil {
		t.Fatal(err)
	}
	return r.ID
}

// asmEndRun ends a running run the way the server does: complete or partial through finalize's Finish, failed through
// FailASMRun. A stopped run (there is no cancelled status) ends partial with the stop reason stopped.
func asmEndRun(t *testing.T, d *DB, runID int64, status string) {
	t.Helper()
	ctx := context.Background()
	switch status {
	case ASMRunComplete:
		if err := d.WithASMRun(ctx, runID, func(tx *ASMRunTx) error { return tx.Finish(ASMRunComplete, true, "") }); err != nil {
			t.Fatal(err)
		}
	case ASMRunPartial:
		if err := d.WithASMRun(ctx, runID, func(tx *ASMRunTx) error { return tx.Finish(ASMRunPartial, false, "stopped") }); err != nil {
			t.Fatal(err)
		}
	case ASMRunFailed:
		if ok, err := d.FailASMRun(ctx, runID, "agent_error"); err != nil || !ok {
			t.Fatalf("fail run: %v %v", ok, err)
		}
	default:
		t.Fatalf("no end %q", status)
	}
}

func asmEndedCoverage(target string) asm.CoverageEntry {
	return asm.CoverageEntry{Check: "asm_dns", Target: target, Outcome: asm.CoverageOK}
}

func asmEndedCandidates(n int) ASMCandidateRecord {
	return ASMCandidateRecord{Source: "asm_record_asset", Candidates: asmCandTestInputs("late", n, asmT0), Offered: n}
}

// Every write path of a run refuses a run that is not running, with ErrASMRunNotRunning, and stores nothing: not the
// observation, not the asset or endpoint upsert (last_seen does not move), not the coverage attempt, not the
// candidate record and not the listing (nor its prune), not a work item planned, claimed, recovered or retired. A run that ended after it wrote keeps its
// rows byte for byte.
func TestASMEndedRunRefusesDurableWrites(t *testing.T) {
	d, sid, _ := asmInvTestDB(t, "asmendedw")
	ctx := context.Background()
	for _, status := range []string{ASMRunComplete, ASMRunPartial, ASMRunFailed} {
		t.Run(status, func(t *testing.T) {
			run := asmEndedRun(t, d, sid, ASMRunRunning)
			// While running, the writes are taken (unchanged behaviour).
			if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, run, status+".example.test", asmT0)); err != nil {
				t.Fatalf("running run, observation: %v", err)
			}
			if _, err := d.RecordASMObservation(ctx, asmTestEndpointObservation(sid, run, "www."+status+".example.test", "192.0.2.20", "http",
				map[string]any{"status": float64(200), "redirect_count": float64(0)}, asmT0)); err != nil {
				t.Fatalf("running run, endpoint observation: %v", err)
			}
			if err := d.RecordASMCoverage(ctx, run, asmEndedCoverage(status+".example.test")); err != nil {
				t.Fatalf("running run, coverage: %v", err)
			}
			// Planned items of two revisions and one claimed (running) item, so every work write below would change a row.
			mustEnqueue(t, d, run, workTestRev, 0, 0, workTestDNS(3))
			mustEnqueue(t, d, run, workTestRev2, 0, 0, []asm.WorkItem{{Kind: asm.WorkDNSResolve, Target: "r2.example.test", Depth: 1, Origin: "ct_names:example.test"}})
			mustClaim(t, d, run, workTestRev, 1)
			// The run's listing, written while it runs (as its finalize does), so the digest has listed rows.
			if err := d.WithASMRun(ctx, run, func(tx *ASMRunTx) error {
				_, err := tx.RecordListed("asm_record_asset", []ASMListedInput{{Address: "192.0.2.30", ListedAt: asmT0}})
				return err
			}); err != nil {
				t.Fatalf("running run, listing: %v", err)
			}
			asmEndRun(t, d, run, status)
			before := asmEndedDigest(t, d, sid)

			late := time.Now().UTC() // after every stored time: an accepted upsert would move last_seen
			writes := map[string]func() error{
				"new observation": func() error {
					_, err := d.RecordASMObservation(ctx, asmTestObservation(sid, run, "new-"+status+".example.test", late))
					return err
				},
				"observation of a stored asset": func() error {
					in := asmTestObservation(sid, run, status+".example.test", late)
					in.Source = "late_source" // not the stored key: a new row, not a replay
					_, err := d.RecordASMObservation(ctx, in)
					return err
				},
				"endpoint observation": func() error {
					_, err := d.RecordASMObservation(ctx, asmTestEndpointObservation(sid, run, "www."+status+".example.test", "192.0.2.20", "tls",
						map[string]any{"fingerprint": fmt.Sprintf("%064x", 9)}, late))
					return err
				},
				"replay of a stored observation": func() error {
					_, err := d.RecordASMObservation(ctx, asmTestObservation(sid, run, status+".example.test", asmT0))
					return err
				},
				"coverage attempt": func() error { return d.RecordASMCoverage(ctx, run, asmEndedCoverage("new-"+status+".example.test")) },
				"coverage of a stored pair": func() error {
					e := asmEndedCoverage(status + ".example.test")
					e.Outcome = asm.CoverageFailed
					return d.RecordASMCoverage(ctx, run, e)
				},
				"coverage in the run's transaction": func() error {
					return d.WithASMRun(ctx, run, func(tx *ASMRunTx) error { return tx.RecordCoverage(asmEndedCoverage("tx-" + status + ".example.test")) })
				},
				"work enqueue": func() error {
					_, err := d.EnqueueASMWork(ctx, run, workTestRev, 0, 0, []asm.WorkItem{{Kind: asm.WorkDNSResolve, Target: "late.example.test", Depth: 1, Origin: "ct_names:example.test"}})
					return err
				},
				"work claim": func() error {
					_, err := d.ClaimASMWork(ctx, run, workTestRev, 1)
					return err
				},
				"work recover": func() error {
					_, err := d.RecoverASMWork(ctx, run)
					return err
				},
				"work retire": func() error {
					_, err := d.RetireStaleASMWork(ctx, run, workTestRev)
					return err
				},
				"listing": func() error {
					return d.WithASMRun(ctx, run, func(tx *ASMRunTx) error {
						_, err := tx.RecordListed("asm_record_asset", []ASMListedInput{{Address: "192.0.2.31", ListedAt: late}})
						return err
					})
				},
				"candidate record": func() error {
					return d.WithASMRun(ctx, run, func(tx *ASMRunTx) error {
						_, err := tx.RecordCandidates(asmEndedCandidates(2), DefaultASMCandidateLimits)
						return err
					})
				},
			}
			for name, w := range writes {
				if err := w(); !errors.Is(err, ErrASMRunNotRunning) {
					t.Errorf("%s on a %s run: %v, want ErrASMRunNotRunning", name, status, err)
				}
			}
			if after := asmEndedDigest(t, d, sid); fmt.Sprint(after) != fmt.Sprint(before) {
				t.Errorf("the durable rows changed after refused writes to a %s run:\nbefore %v\nafter  %v", status, before, after)
			}
		})
	}
}

// A run that has not started (queued) or was skipped is not running either: nothing is written to it.
func TestASMNotStartedRunRefusesDurableWrites(t *testing.T) {
	d, sid, _ := asmInvTestDB(t, "asmnotstarted")
	ctx := context.Background()
	queued := asmEndedRun(t, d, sid, ASMRunQueued)
	skipped, err := d.RecordASMSkippedRun(ctx, sid, ASMRunSkippedOverlap, "overlap", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	before := asmEndedDigest(t, d, sid)
	for _, run := range []int64{queued, skipped.ID} {
		if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, run, "q.example.test", asmT0)); !errors.Is(err, ErrASMRunNotRunning) {
			t.Errorf("run %d: observation %v, want ErrASMRunNotRunning", run, err)
		}
		if err := d.RecordASMCoverage(ctx, run, asmEndedCoverage("q.example.test")); !errors.Is(err, ErrASMRunNotRunning) {
			t.Errorf("run %d: coverage %v, want ErrASMRunNotRunning", run, err)
		}
	}
	if after := asmEndedDigest(t, d, sid); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("rows changed: before %v after %v", before, after)
	}
	// A run that does not exist, or one of another schedule, is still not found (not "not running").
	if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, queued+1000, "q.example.test", asmT0)); !errors.Is(err, ErrASMInventoryNotFound) {
		t.Errorf("unknown run: %v, want ErrASMInventoryNotFound", err)
	}
	if err := d.RecordASMCoverage(ctx, queued+1000, asmEndedCoverage("q.example.test")); !errors.Is(err, ErrASMNotFound) {
		t.Errorf("unknown run, coverage: %v, want ErrASMNotFound", err)
	}
}

// asmHeldFinalize is a finalize transaction of a run that holds the run row (FOR UPDATE) until release is closed, then
// runs end in the same transaction and commits.
type asmHeldFinalize struct {
	locked  chan struct{}
	release chan struct{}
	done    chan error
}

func asmHoldFinalize(d *DB, runID int64, end func(*ASMRunTx) error) *asmHeldFinalize {
	h := &asmHeldFinalize{locked: make(chan struct{}), release: make(chan struct{}), done: make(chan error, 1)}
	go func() {
		h.done <- d.WithASMRun(context.Background(), runID, func(tx *ASMRunTx) error {
			close(h.locked)
			<-h.release
			return end(tx)
		})
	}()
	return h
}

// asmBlocked reports whether nothing arrived on ch within d.
func asmBlocked[T any](ch <-chan T, d time.Duration) bool {
	select {
	case <-ch:
		return false
	case <-time.After(d):
		return true
	}
}

// The race with finalize, one side: an observation write that comes while finalize holds the run row waits for it and is
// then refused, so nothing is stored for the ended run. Without the status check under the lock, the write would land
// after finalize committed (the run row's foreign key only waits, it does not refuse).
func TestASMObservationWaitingOnFinalizeIsRefused(t *testing.T) {
	d, sid, run := asmInvTestDB(t, "asmobswait")
	ctx := context.Background()
	if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, run, "before.example.test", asmT0)); err != nil {
		t.Fatal(err)
	}
	h := asmHoldFinalize(d, run, func(tx *ASMRunTx) error { return tx.Finish(ASMRunComplete, true, "") })
	<-h.locked
	obsDone := make(chan error, 1)
	go func() {
		_, err := d.RecordASMObservation(ctx, asmTestObservation(sid, run, "racing.example.test", asmT0.Add(time.Minute)))
		obsDone <- err
	}()
	covDone := make(chan error, 1)
	go func() { covDone <- d.RecordASMCoverage(ctx, run, asmEndedCoverage("racing.example.test")) }()
	if !asmBlocked(obsDone, 300*time.Millisecond) || !asmBlocked(covDone, 50*time.Millisecond) {
		t.Fatal("a write did not wait for the finalize transaction that holds the run row")
	}
	close(h.release)
	if err := <-h.done; err != nil {
		t.Fatal(err)
	}
	if err := <-obsDone; !errors.Is(err, ErrASMRunNotRunning) {
		t.Errorf("observation after the run ended: %v, want ErrASMRunNotRunning", err)
	}
	if err := <-covDone; !errors.Is(err, ErrASMRunNotRunning) {
		t.Errorf("coverage after the run ended: %v, want ErrASMRunNotRunning", err)
	}
	if c := asmTestCounts(t, d); c != [3]int{1, 0, 1} {
		t.Errorf("row counts %v, want only the observation made while the run was running", c)
	}
	if n := coverageRows(t, d, run); n != 0 {
		t.Errorf("%d coverage rows stored for the ended run", n)
	}
}

// The same for FailASMRun, a plain UPDATE: the write's lock (FOR SHARE) conflicts with it, so a run cannot fail between
// the write's check and its commit. A key-share lock would not: the run could end under the write.
func TestASMObservationHoldsTheRunAgainstFailASMRun(t *testing.T) {
	d, sid, run := asmInvTestDB(t, "asmobsfail")
	ctx := context.Background()
	p, err := prepareASMObservation(asmTestObservation(sid, run, "held.example.test", asmT0))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockASMInventory(ctx, tx, sid); err != nil {
		t.Fatal(err)
	}
	if err := lockASMRunRunning(ctx, tx, sid, run); err != nil {
		t.Fatal(err)
	}
	failed := make(chan error, 1)
	go func() {
		_, err := d.FailASMRun(ctx, run, "agent_error")
		failed <- err
	}()
	if !asmBlocked(failed, 300*time.Millisecond) {
		t.Fatal("FailASMRun ended the run while a write held it after its status check")
	}
	if _, err := recordASMObservationTx(ctx, tx, p); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-failed; err != nil {
		t.Fatal(err)
	}
	r, err := d.GetASMRun(ctx, run)
	if err != nil || r.Status != ASMRunFailed {
		t.Fatalf("run after FailASMRun: %+v %v", r, err)
	}
	// The write committed while the run was running; the next one is refused.
	if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, run, "after.example.test", asmT0)); !errors.Is(err, ErrASMRunNotRunning) {
		t.Errorf("after the run failed: %v, want ErrASMRunNotRunning", err)
	}
	if c := asmTestCounts(t, d); c != [3]int{1, 0, 1} {
		t.Errorf("row counts %v, want the one write that held the run", c)
	}
}

// The coverage twin of TestASMObservationHoldsTheRunAgainstFailASMRun: a coverage write's run lock (FOR SHARE) holds
// FailASMRun off between its status check and its commit. A key-share lock would let the run fail under the write.
func TestASMCoverageHoldsTheRunAgainstFailASMRun(t *testing.T) {
	d, run := coverageTestRun(t, "asmcovfail")
	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockASMCoverageRun(ctx, tx, run); err != nil {
		t.Fatal(err)
	}
	failed := make(chan error, 1)
	go func() {
		_, err := d.FailASMRun(ctx, run, "agent_error")
		failed <- err
	}()
	if !asmBlocked(failed, 300*time.Millisecond) {
		t.Fatal("FailASMRun ended the run while a coverage write held it after its status check")
	}
	if _, err := recordASMCoverage(ctx, tx, run, asmEndedCoverage("held.example.test")); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-failed; err != nil {
		t.Fatal(err)
	}
	if err := d.RecordASMCoverage(ctx, run, asmEndedCoverage("after.example.test")); !errors.Is(err, ErrASMRunNotRunning) {
		t.Errorf("after the run failed: %v, want ErrASMRunNotRunning", err)
	}
	if n := coverageRows(t, d, run); n != 1 {
		t.Errorf("%d coverage rows, want the one write that held the run", n)
	}
}

// The work item twin: a plan or claim holds the run (lockASMWorkRun, FOR SHARE) against FailASMRun, so a late discovery
// executor never plans or claims into a run that failed under it, and a write after the end is refused.
func TestASMWorkHoldsTheRunAgainstFailASMRun(t *testing.T) {
	d, sid, run := asmInvTestDB(t, "asmworkfail")
	ctx := context.Background()
	mustEnqueue(t, d, run, workTestRev, 0, 0, workTestDNS(2))
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, status, err := lockASMWorkRun(ctx, tx, run); err != nil || status != ASMRunRunning {
		t.Fatalf("lock: %s %v", status, err)
	}
	failed := make(chan error, 1)
	go func() {
		_, err := d.FailASMRun(ctx, run, "finalize_failed")
		failed <- err
	}()
	if !asmBlocked(failed, 300*time.Millisecond) {
		t.Fatal("FailASMRun ended the run while a work write held it after its status check")
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-failed; err != nil {
		t.Fatal(err)
	}
	before := asmEndedDigest(t, d, sid)
	if _, err := d.EnqueueASMWork(ctx, run, workTestRev, 0, 0, workTestDNS(4)); !errors.Is(err, ErrASMRunNotRunning) {
		t.Errorf("enqueue after the run failed: %v, want ErrASMRunNotRunning", err)
	}
	if _, err := d.ClaimASMWork(ctx, run, workTestRev, 1); !errors.Is(err, ErrASMRunNotRunning) {
		t.Errorf("claim after the run failed: %v, want ErrASMRunNotRunning", err)
	}
	if after := asmEndedDigest(t, d, sid); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("work rows changed after the run failed: %v -> %v", before, after)
	}
}

// The race with finalize, the other side: a write that holds the run row first commits before finalize can lock it, and
// finalize (which reads the run's rows in its transaction, as the projection of #609 does) sees it.
func TestASMObservationBeforeFinalizeIsIncluded(t *testing.T) {
	d, sid, run := asmInvTestDB(t, "asmobsfirst")
	ctx := context.Background()
	p, err := prepareASMObservation(asmTestObservation(sid, run, "first.example.test", asmT0))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockASMInventory(ctx, tx, sid); err != nil {
		t.Fatal(err)
	}
	if err := lockASMRunRunning(ctx, tx, sid, run); err != nil {
		t.Fatal(err)
	}
	seen := -1
	fin := make(chan error, 1)
	go func() {
		fin <- d.WithASMRun(ctx, run, func(t *ASMRunTx) error {
			if err := t.tx.QueryRowContext(t.ctx, `SELECT count(*) FROM asm_observations WHERE run_id = $1`, run).Scan(&seen); err != nil {
				return err
			}
			return t.Finish(ASMRunComplete, true, "")
		})
	}()
	if !asmBlocked(fin, 300*time.Millisecond) {
		t.Fatal("finalize locked the run while a write held it")
	}
	if _, err := recordASMObservationTx(ctx, tx, p); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-fin; err != nil {
		t.Fatal(err)
	}
	if seen != 1 {
		t.Errorf("finalize read %d observations of the run, want the 1 that committed before it", seen)
	}
}

// Many writers race finalize. Finalize reads the run's rows in its transaction and records them in its artifact
// (summary.md) and counters. Every write either succeeded and is in what finalize read, or was refused with
// ErrASMRunNotRunning; the stored rows are exactly finalize's, before and after.
// asmRaceMaxWrites bounds each racing writer, so a write that is never refused fails the test instead of hanging it.
const asmRaceMaxWrites = 2000

func TestASMDurableWritesRacingFinalize(t *testing.T) {
	d, sid, run := asmInvTestDB(t, "asmrace")
	ctx := context.Background()
	const writers = 12
	var (
		mu       sync.Mutex
		obsOK    = map[string]bool{}
		covOK    = map[string]bool{}
		badErrs  []error
		refusals int
	)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; ; i++ {
				if i == asmRaceMaxWrites {
					mu.Lock()
					badErrs = append(badErrs, fmt.Errorf("writer %d was never refused in %d writes", w, i))
					mu.Unlock()
					return
				}
				host := fmt.Sprintf("w%d-%d.example.test", w, i)
				var err error
				cov := i%2 == 1
				if cov {
					err = d.RecordASMCoverage(ctx, run, asmEndedCoverage(host))
				} else {
					_, err = d.RecordASMObservation(ctx, asmTestObservation(sid, run, host, asmT0.Add(time.Duration(i)*time.Second)))
				}
				mu.Lock()
				switch {
				case err == nil && cov:
					covOK[host] = true
				case err == nil:
					obsOK[host] = true
				case errors.Is(err, ErrASMRunNotRunning):
					refusals++
				default:
					badErrs = append(badErrs, err)
				}
				mu.Unlock()
				if err != nil {
					return // the run ended (or the write failed): this writer stops
				}
			}
		}()
	}
	close(start)
	time.Sleep(150 * time.Millisecond)
	var finObs, finCov []string
	err := d.WithASMRun(ctx, run, func(t *ASMRunTx) error {
		for _, q := range []struct {
			sql string
			out *[]string
		}{
			{`SELECT a.host FROM asm_observations o JOIN asm_assets a USING (schedule_id, asset_key) WHERE o.run_id = $1 ORDER BY 1`, &finObs},
			{`SELECT target FROM asm_run_coverage WHERE run_id = $1 ORDER BY 1`, &finCov},
		} {
			rows, err := t.tx.QueryContext(t.ctx, q.sql, run)
			if err != nil {
				return err
			}
			for rows.Next() {
				var s string
				if err := rows.Scan(&s); err != nil {
					rows.Close()
					return err
				}
				*q.out = append(*q.out, s)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		if _, err := t.PutArtifact("summary.md", []byte(strings.Join(finObs, "\n")+"\n--\n"+strings.Join(finCov, "\n"))); err != nil {
			return err
		}
		if err := t.SetCounters([]byte(fmt.Sprintf(`{"observations": %d, "coverage": %d}`, len(finObs), len(finCov)))); err != nil {
			return err
		}
		return t.Finish(ASMRunComplete, true, "")
	})
	if err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if len(badErrs) > 0 {
		t.Fatalf("writes failed other than refused: %v", badErrs)
	}
	if refusals != writers {
		t.Errorf("%d refusals, want one per writer (%d)", refusals, writers)
	}
	if len(finObs) == 0 || len(finCov) == 0 {
		t.Logf("finalize read %d observations and %d coverage rows", len(finObs), len(finCov))
	}
	keys := func(m map[string]bool) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	if got, want := fmt.Sprint(finObs), fmt.Sprint(keys(obsOK)); got != want {
		t.Errorf("finalize read observations %s, the successful writes were %s", got, want)
	}
	if got, want := fmt.Sprint(finCov), fmt.Sprint(keys(covOK)); got != want {
		t.Errorf("finalize read coverage %s, the successful writes were %s", got, want)
	}
	// After the end: what is stored is what finalize recorded, and later writes change nothing.
	before := asmEndedDigest(t, d, sid)
	if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, run, "after.example.test", asmT0)); !errors.Is(err, ErrASMRunNotRunning) {
		t.Errorf("after finalize: %v", err)
	}
	if after := asmEndedDigest(t, d, sid); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Errorf("rows changed after the end: %v -> %v", before, after)
	}
	var stored, storedCov int
	if err := d.QueryRow(`SELECT (SELECT count(*) FROM asm_observations WHERE run_id = $1), (SELECT count(*) FROM asm_run_coverage WHERE run_id = $1)`, run).
		Scan(&stored, &storedCov); err != nil {
		t.Fatal(err)
	}
	if stored != len(finObs) || storedCov != len(finCov) {
		t.Errorf("stored %d observations and %d coverage rows, finalize recorded %d and %d", stored, storedCov, len(finObs), len(finCov))
	}
	art, err := d.GetASMRunArtifact(ctx, run, "summary.md")
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Join(finObs, "\n") + "\n--\n" + strings.Join(finCov, "\n"); string(art.Content) != want {
		t.Errorf("finalize's artifact does not list the stored rows")
	}
	r, err := d.GetASMRun(ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf(`{"coverage": %d, "observations": %d}`, len(finCov), len(finObs)); string(r.Counters) != want {
		t.Errorf("counters %s, want %s", r.Counters, want)
	}
}
