package db

import (
	"context"
	"errors"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5016 (the ASM run coverage manifest, issue #377) and its guarded drop recipe
// testdata/upgrade/rollback-drop-5016.sql (renumbered from 5014 at its final sync, ADR 0022 C10). 5017 (the discovery
// work items) and 5019 (the operation claims) are newer and their recipes run first; the recipes of every earlier migration refuse until 5016 is dropped.

const (
	runCoverageMigration        = "5016_asm_run_coverage.sql"
	rollbackDropRunCoverageFile = "rollback-drop-5016.sql"
	runCoverageTable            = "asm_run_coverage"
	runCoverageTotalsTable      = "asm_run_coverage_totals"
	noRunCoverage               = "the releases of every shape predate migration 5016; the first start creates the tables, which hold no row"
)

// dropRunCoverageMigrationIfRecorded runs the recipe of 5016 when the ledger has it, after the recipes of 5019 and 5017 (which are
// newer and run first).
func dropRunCoverageMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropDiscoveryWorkMigrationIfRecorded(t, d)
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5016`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropRunCoverageFile); err != nil {
		t.Fatalf("the 5016 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// A binary that does not ship 5016 (nor 5020) refuses a database that applied it, and starts with
// ARTEX_SCHEMA_ALLOW_NEWER=5020, leaving the table and the ledger as they are.
func TestMigrationASMRunCoverageOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "runcovolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5016", runCoverageMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026")
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	for _, tbl := range append([]string{runCoverageTable}, apiInventoryTables...) {
		if !migrationTableExists(t, conn, tbl) {
			t.Errorf("the older binary start removed %s", tbl)
		}
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop removes the table and the ledger row, only when 5016 is the newest fork migration under its shipped
// name; schedules, runs and the API inventory stay; the next start applies it again.
func TestMigrationASMRunCoverageDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "runcovdrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	sid := apiTestSchedule(t, d, "drop")
	run, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: ASMRunRunning})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.RecordASMCoverage(ctx, run.ID, asm.CoverageEntry{Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageOK}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(sid, "src", "r1", "complete", "specification", 1)); err != nil {
		t.Fatal(err)
	}

	// 5017 is newer than 5016: its recipe runs first and the 5016 recipe refuses while 5017 is on record.
	requireGuardRefusal(t, "5016 with 5017 on record", rollbackRunScript(t, d.DB, rollbackDropRunCoverageFile), "5016 is not the newest fork migration")
	dropDiscoveryWorkMigrationIfRecorded(t, d)

	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5016 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropRunCoverageFile), "5016 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5016_renamed.sql' WHERE version = 5016`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5016 under another name", rollbackRunScript(t, d.DB, rollbackDropRunCoverageFile), "5016 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5016`, runCoverageMigration); err != nil {
		t.Fatal(err)
	}

	requireGuardRefusal(t, "the 5015 recipe before 5016", rollbackRunScript(t, d.DB, rollbackDropAssetInventoryFile), "5015 is not the newest fork migration")
	requireGuardRefusal(t, "the 5014 recipe before 5016", rollbackRunScript(t, d.DB, rollbackDropPartialReasonFile), "5014 is not the newest fork migration")
	requireGuardRefusal(t, "the 5013 recipe before 5016", rollbackRunScript(t, d.DB, rollbackDropSchemaClaimsFile), "5013 is not the newest fork migration")
	requireGuardRefusal(t, "the 5012 recipe before 5016", rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile), "5012 is not the newest fork migration")
	requireGuardRefusal(t, "the 5011 recipe before 5016", rollbackRunScript(t, d.DB, rollbackDropBenchmarkFile), "5011 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropRunCoverageFile); err != nil {
		t.Fatalf("the 5016 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	for _, tbl := range []string{runCoverageTable, runCoverageTotalsTable} {
		if migrationTableExists(t, d.DB, tbl) {
			t.Errorf("the recipe left %s", tbl)
		}
	}
	for _, tbl := range apiInventoryTables {
		if !migrationTableExists(t, d.DB, tbl) {
			t.Errorf("the recipe removed %s of 5012", tbl)
		}
	}
	if got, err := d.GetASMRun(ctx, run.ID); err != nil || got.ScheduleID != sid {
		t.Errorf("the run is gone or changed after the recipe: %v", err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM asm_api_source_revisions WHERE schedule_id = $1`, sid).Scan(&n); err != nil || n != 1 {
		t.Errorf("the API ledger has %d revisions after the recipe (%v), want the 1 it had", n, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5016`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5016 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropRunCoverageFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5016")
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	for _, tbl := range []string{runCoverageTable, runCoverageTotalsTable} {
		if !migrationTableExists(t, d2.DB, tbl) {
			t.Errorf("the start after the recipe did not re-create %s", tbl)
		}
	}
	if err := d2.RecordASMCoverage(ctx, run.ID, asm.CoverageEntry{Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageFailed}); err != nil {
		t.Errorf("recording after the re-creation: %v", err)
	}
}

// Upgrade from the release before 5016: runs stored by that release stay, the new table is empty, their coverage can be
// recorded, and a second start changes nothing.
func TestMigrationASMRunCoverageUpgradeKeepsRuns(t *testing.T) {
	tmp := migrationTemp(t, "runcovupg")
	startMigrated(t, tmp, migrationSet(t, fstest.MapFS{runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}))
	conn := tmp.Conn(t)
	if migrationTableExists(t, conn, runCoverageTable) {
		t.Fatalf("%s exists before the upgrade", runCoverageTable)
	}
	var sid, runID int64
	if err := conn.QueryRow(`INSERT INTO asm_schedules(name, cron, window_start, window_end, scope, limits) VALUES ('prior', '0 3 * * *', '01:00', '05:00', '{}', '{}') RETURNING id`).Scan(&sid); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(`INSERT INTO asm_runs(schedule_id, status) VALUES ($1, 'complete') RETURNING id`, sid).Scan(&runID); err != nil {
		t.Fatal(err)
	}

	startMigrated(t, tmp, embeddedMigrations())
	var n int
	if err := conn.QueryRow(`SELECT count(*) FROM ` + runCoverageTable).Scan(&n); err != nil || n != 0 {
		t.Errorf("%s has %d rows after the upgrade (%v), want none", runCoverageTable, n, err)
	}
	d := startup(t, tmp.DSN)
	ctx := context.Background()
	if m, err := d.ASMRunCoverage(ctx, runID); err != nil || len(m.Entries) != 0 {
		t.Errorf("the coverage of a run of the release before 5016: %+v, %v; want an empty manifest", m.Entries, err)
	}
	// The prior run is complete: it is not written (#386). A prior run still in flight across the upgrade is.
	e := asm.CoverageEntry{Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageEmpty}
	if err := d.RecordASMCoverage(ctx, runID, e); !errors.Is(err, ErrASMRunNotRunning) {
		t.Errorf("recording on a complete run of the release before 5016: %v, want ErrASMRunNotRunning", err)
	}
	if _, err := d.Exec(`UPDATE asm_runs SET status = 'running' WHERE id = $1`, runID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordASMCoverage(ctx, runID, e); err != nil {
		t.Errorf("recording on a running run of the release before 5016: %v", err)
	}
	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The constraints of the table on their own: the closed outcome set, the token shapes and the cascade from the run and
// from the schedule.
func TestMigrationASMRunCoverageConstraints(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "runcovcons").DSN)
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "cons")
	run, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: ASMRunRunning})
	if err != nil {
		t.Fatal(err)
	}
	ins := `INSERT INTO asm_run_coverage(run_id, check_name, target, outcome, detail, attempts) VALUES ($1, $2, $3, $4, $5, jsonb_build_array(jsonb_build_object('seq', 1, 'outcome', $4::text)))`
	for _, o := range coverageOutcomes {
		if _, err := d.Exec(ins, run.ID, "c", "t-"+string(o)+".example.test", string(o), ""); err != nil {
			t.Errorf("outcome %s refused: %v", o, err)
		}
	}
	for name, args := range map[string][]any{
		"unknown outcome": {run.ID, "c", "x.example.test", "unknown", ""},
		"null outcome":    {run.ID, "c", "x.example.test", nil, ""},
		"unknown run":     {run.ID + 1000, "c", "x.example.test", "ok", ""},
		"duplicate pair":  {run.ID, "c", "t-ok.example.test", "failed", ""},
	} {
		if _, err := d.Exec(ins, args...); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := d.Exec(`DELETE FROM asm_schedules WHERE id = $1`, sid); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM asm_run_coverage`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d coverage rows after the schedule was deleted (%v), want 0", n, err)
	}
}
