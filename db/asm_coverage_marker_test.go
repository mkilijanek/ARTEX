package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
)

// The coverage marker of a run (ADR 0022 C4, #381): the run's asm_run_coverage_totals row, written by StartASMRun in the
// transaction that creates the run.

func TestStartASMRunWritesCoverageMarker(t *testing.T) {
	d := apiTestDB(t, "covmark")
	sid := apiTestSchedule(t, d, "covmark")
	ctx := context.Background()
	run, err := d.StartASMRun(ctx, ASMRunStart{ScheduleID: sid, WindowEnd: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if v, err := d.ASMRunCoverageVersion(ctx, run.ID); err != nil || v != asm.DiffCoverageVersion {
		t.Fatalf("started run: version %d, %v; want %d", v, err, asm.DiffCoverageVersion)
	}
	// A run row without the marker (a release without coverage support) is historical: version 0.
	legacy, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: ASMRunPartial})
	if err != nil {
		t.Fatal(err)
	}
	if v, err := d.ASMRunCoverageVersion(ctx, legacy.ID); err != nil || v != 0 {
		t.Fatalf("legacy run: version %d, %v; want 0", v, err)
	}
	if _, err := d.ASMRunCoverageVersion(ctx, legacy.ID+1000); !errors.Is(err, ErrASMNotFound) {
		t.Fatalf("missing run: %v, want ErrASMNotFound", err)
	}

	// The marker does not get in the way of recording: the coverage written for the run is its manifest. The started run
	// is queued until it is linked (LinkASMRun), and only a running run is written (#386).
	if _, err := d.Exec(`UPDATE asm_runs SET status = $2 WHERE id = $1`, run.ID, ASMRunRunning); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordASMCoverage(ctx, run.ID, asm.CoverageEntry{Check: asm.CheckDNS, Target: "www.example.test", Outcome: asm.CoverageOK}); err != nil {
		t.Fatal(err)
	}
	m, err := d.ASMRunCoverage(ctx, run.ID)
	if err != nil || len(m.Entries) != 1 {
		t.Fatalf("manifest %+v, %v; want one entry", m, err)
	}
	if n, _ := coverageCounter(t, d, run.ID); n != 1 {
		t.Fatalf("retained attempts %d, want 1", n)
	}
}

// If the marker cannot be written the run is not created at all: a run can never lack its marker by accident.
func TestStartASMRunMarkerFailureRollsBack(t *testing.T) {
	d := apiTestDB(t, "covmarkfail")
	sid := apiTestSchedule(t, d, "covmarkfail")
	ctx := context.Background()
	for _, q := range []string{
		`CREATE FUNCTION covmark_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'marker refused'; END $$`,
		`CREATE TRIGGER covmark_refuse BEFORE INSERT ON asm_run_coverage_totals FOR EACH ROW EXECUTE FUNCTION covmark_refuse()`,
	} {
		if _, err := d.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.StartASMRun(ctx, ASMRunStart{ScheduleID: sid, WindowEnd: time.Now().Add(time.Hour)}); err == nil {
		t.Fatal("the run started without its coverage marker")
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM asm_runs WHERE schedule_id=$1`, sid).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d runs after a failed marker (%v), want 0", n, err)
	}
	if _, err := d.Exec(`DROP TRIGGER covmark_refuse ON asm_run_coverage_totals`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.StartASMRun(ctx, ASMRunStart{ScheduleID: sid, WindowEnd: time.Now().Add(time.Hour)}); err != nil {
		t.Fatalf("start after the failure: %v", err)
	}
}

// Recording coverage never marks a run: a historical run (no marker) stays version 0 however much coverage is written
// for it, and its bound is still enforced, counted from its rows.
func TestRecordASMCoverageNeverWritesTheMarker(t *testing.T) {
	d := apiTestDB(t, "covmarkwrite")
	sid := apiTestSchedule(t, d, "covmarkwrite")
	ctx := context.Background()
	legacy, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: ASMRunRunning})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"a.example.test", "b.example.test"} {
		if err := d.RecordASMCoverage(ctx, legacy.ID, asm.CoverageEntry{Check: asm.CheckDNS, Target: target, Outcome: asm.CoverageOK}); err != nil {
			t.Fatal(err)
		}
	}
	if v, err := d.ASMRunCoverageVersion(ctx, legacy.ID); err != nil || v != 0 {
		t.Fatalf("a historical run with coverage written: version %d, %v; want 0", v, err)
	}
	if m, err := d.ASMRunCoverage(ctx, legacy.ID); err != nil || len(m.Entries) != 2 {
		t.Fatalf("manifest %+v, %v; want two entries", m, err)
	}
	coverageBulkRows(t, d, legacy.ID, asm.MaxCoverageEntries-2)
	err = d.RecordASMCoverage(ctx, legacy.ID, asm.CoverageEntry{Check: asm.CheckDNS, Target: "c.example.test", Outcome: asm.CoverageOK})
	if !errors.Is(err, ErrASMCoverageFull) {
		t.Fatalf("a new pair of a full historical run: %v, want ErrASMCoverageFull", err)
	}
	if v, _ := d.ASMRunCoverageVersion(ctx, legacy.ID); v != 0 {
		t.Fatalf("the full historical run was marked: version %d", v)
	}
}

// coverageBulkRows inserts n pairs of one ok attempt each and leaves the run's counter row alone (none for a
// historical run).
func coverageBulkRows(t *testing.T, d *DB, runID int64, n int) {
	t.Helper()
	if _, err := d.Exec(`INSERT INTO asm_run_coverage(run_id, check_name, target, outcome, observed, attempts)
SELECT $1, 'bulk', 'h' || g || '.example.test', 'ok', true, '[{"seq":1,"outcome":"ok"}]'::jsonb FROM generate_series(1, $2) g`, runID, n); err != nil {
		t.Fatal(err)
	}
}
