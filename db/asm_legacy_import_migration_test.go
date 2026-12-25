package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5020 (the provenance and the once-per-schedule marker of the legacy ASM history import, issue #386) and its
// guarded drop recipe testdata/upgrade/rollback-drop-5020.sql. A database this release started has 5021 (the host-scan
// work kind) on record as well, whose recipe runs first; the recipes of every earlier migration (5019 first) refuse until
// 5020 is dropped. 5020 is the
// next number after 5019 (ADR 0022 C10).

const (
	legacyImportMigration        = "5020_asm_legacy_import.sql"
	rollbackDropLegacyImportFile = "rollback-drop-5020.sql"
	noLegacyImport               = "the releases of every shape predate migration 5020; the first start creates the tables, which hold no row"
)

var legacyImportTables = []string{"asm_legacy_imports", "asm_legacy_import_runs"}

// dropLegacyImportMigrationIfRecorded runs the recipe of 5020 when the ledger has it, after the recipe of 5021 (which is
// newer).
func dropLegacyImportMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropHostScanMigrationIfRecorded(t, d)
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5020`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropLegacyImportFile); err != nil {
		t.Fatalf("the 5020 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// A binary that does not ship 5020 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5020,
// leaving the tables and the ledger as they are.
func TestMigrationASMLegacyImportOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "legacyolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5020", legacyImportMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026")
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	for _, tbl := range append(append([]string{}, legacyImportTables...), assetInventoryTables...) {
		if !migrationTableExists(t, conn, tbl) {
			t.Errorf("the older binary start removed %s", tbl)
		}
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop removes the two tables and the ledger row, only when 5020 is the newest fork migration under its
// shipped name; schedules, runs, artifacts and the imported observations stay. The next start applies 5020 again, and the
// re-import of the same history is a replay: the observations are unchanged and the marker is written again.
func TestMigrationASMLegacyImportDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacydrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	h := seedLegacyHistory(t, d, "drop")
	first, err := d.ImportASMLegacyHistory(ctx, h.sid, DefaultASMLegacyImportLimits)
	if err != nil {
		t.Fatal(err)
	}
	observations := func(d *DB) string {
		t.Helper()
		var s string
		if err := d.QueryRow(`SELECT COALESCE(string_agg(concat_ws(',', run_id, subject_key, kind, fields::text, observed_at, recorded_at), ';' ORDER BY run_id, subject_key, kind), '')
FROM asm_observations WHERE schedule_id = $1`, h.sid).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	imported := observations(d)

	// 5021 is newer than 5020: its recipe runs first and the 5020 recipe refuses while 5021 is on record.
	requireGuardRefusal(t, "5020 with 5021 on record", rollbackRunScript(t, d.DB, rollbackDropLegacyImportFile), "5020 is not the newest fork migration")
	dropHostScanMigrationIfRecorded(t, d)

	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5020 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropLegacyImportFile), "5020 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5020_renamed.sql' WHERE version = 5020`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5020 under another name", rollbackRunScript(t, d.DB, rollbackDropLegacyImportFile), "5020 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5020`, legacyImportMigration); err != nil {
		t.Fatal(err)
	}

	requireGuardRefusal(t, "the 5019 recipe before 5020", rollbackRunScript(t, d.DB, rollbackDropOperationClaimsFile), "5019 is not the newest fork migration")
	requireGuardRefusal(t, "the 5018 recipe before 5020", rollbackRunScript(t, d.DB, rollbackDropPruneIndexFile), "5018 is not the newest fork migration")
	requireGuardRefusal(t, "the 5017 recipe before 5020", rollbackRunScript(t, d.DB, rollbackDropDiscoveryWorkFile), "5017 is not the newest fork migration")
	requireGuardRefusal(t, "the 5016 recipe before 5020", rollbackRunScript(t, d.DB, rollbackDropRunCoverageFile), "5016 is not the newest fork migration")
	requireGuardRefusal(t, "the 5015 recipe before 5020", rollbackRunScript(t, d.DB, rollbackDropAssetInventoryFile), "5015 is not the newest fork migration")
	requireGuardRefusal(t, "the 5014 recipe before 5020", rollbackRunScript(t, d.DB, rollbackDropPartialReasonFile), "5014 is not the newest fork migration")
	requireGuardRefusal(t, "the 5012 recipe before 5020", rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile), "5012 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropLegacyImportFile); err != nil {
		t.Fatalf("the 5020 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	for _, tbl := range legacyImportTables {
		if migrationTableExists(t, d.DB, tbl) {
			t.Errorf("the recipe left %s", tbl)
		}
	}
	for _, tbl := range append(append([]string{}, assetInventoryTables...), runCoverageTable, runCoverageTotalsTable) {
		if !migrationTableExists(t, d.DB, tbl) {
			t.Errorf("the recipe removed %s of an earlier migration", tbl)
		}
	}
	if got := observations(d); got != imported {
		t.Errorf("the recipe changed the imported observations:\n%s\n---\n%s", imported, got)
	}
	if got, err := d.GetASMRun(ctx, h.run1); err != nil || got.ScheduleID != h.sid {
		t.Errorf("the run is gone or changed after the recipe: %v", err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5020`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5020 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropLegacyImportFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5020")
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	for _, tbl := range legacyImportTables {
		if !migrationTableExists(t, d2.DB, tbl) {
			t.Errorf("the start after the recipe did not re-create %s", tbl)
		}
	}
	again, err := d2.ImportASMLegacyHistory(ctx, h.sid, DefaultASMLegacyImportLimits)
	if err != nil {
		t.Fatalf("the re-import after the recipe: %v", err)
	}
	if again.AlreadyImported || again.Counts != first.Counts {
		t.Errorf("the re-import: %+v, want the counts of the first import %+v", again, first.Counts)
	}
	if got := observations(d2); got != imported {
		t.Errorf("the re-import is not a replay:\n%s\n---\n%s", imported, got)
	}
}

// Upgrade from the release before 5020 (a schedule with a legacy run and its assets.json, stored by that release): the
// tables are created empty, the history is untouched, the import of it then works, and a second start changes nothing.
func TestMigrationASMLegacyImportUpgradeImportsPriorHistory(t *testing.T) {
	tmp := migrationTemp(t, "legacyupg")
	startMigrated(t, tmp, migrationSet(t, fstest.MapFS{legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}))
	conn := tmp.Conn(t)
	for _, tbl := range legacyImportTables {
		if migrationTableExists(t, conn, tbl) {
			t.Fatalf("%s exists before the upgrade", tbl)
		}
	}
	var sid, runID int64
	if err := conn.QueryRow(`INSERT INTO asm_schedules(name, cron, window_start, window_end, scope, limits) VALUES ('prior', '0 3 * * *', '01:00', '05:00', '{}', '{}') RETURNING id`).Scan(&sid); err != nil {
		t.Fatal(err)
	}
	started := time.Date(2026, 2, 2, 2, 0, 0, 0, time.UTC)
	if err := conn.QueryRow(`INSERT INTO asm_runs(schedule_id, status, started_at, finished_at, complete) VALUES ($1, 'complete', $2, $3, true) RETURNING id`,
		sid, started, started.Add(time.Hour)).Scan(&runID); err != nil {
		t.Fatal(err)
	}
	doc := `[{"host":"www.example.test","ips":["192.0.2.1"],"ownership":"owned","ports":[],"first_seen":"2026-02-02T02:10:00Z","last_seen":"2026-02-02T02:10:00Z"}]`
	if _, err := conn.Exec(`INSERT INTO asm_run_artifacts(run_id, name, content, sha256, size) VALUES ($1, 'assets.json', $2, encode(sha256($2), 'hex'), length($2))`, runID, []byte(doc)); err != nil {
		t.Fatal(err)
	}

	startMigrated(t, tmp, embeddedMigrations())
	for _, tbl := range legacyImportTables {
		var n int
		if err := conn.QueryRow(`SELECT count(*) FROM ` + tbl).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s has %d rows after the upgrade (%v), want none", tbl, n, err)
		}
	}
	d := startup(t, tmp.DSN)
	ctx := context.Background()
	rep, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
	if err != nil || rep.Counts.RunsImported != 1 || rep.Counts.Observations != 1 {
		t.Fatalf("the import after the upgrade: %+v (%v)", rep, err)
	}
	var at time.Time
	if err := d.QueryRow(`SELECT observed_at FROM asm_observations WHERE run_id = $1 AND source = 'legacy_import'`, runID).Scan(&at); err != nil ||
		!at.Equal(time.Date(2026, 2, 2, 2, 10, 0, 0, time.UTC)) {
		t.Errorf("observed_at %v (%v), want the artifact's last_seen", at, err)
	}
	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The constraints of the tables on their own: the constant source and coverage, the digest shape and the counts object,
// the composite run reference (no run of another schedule), the marker a provenance row needs, and the cascades.
func TestMigrationASMLegacyImportConstraints(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacycons").DSN)
	ctx := context.Background()
	a, b := apiTestSchedule(t, d, "consa"), apiTestSchedule(t, d, "consb")
	runA, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: a, Status: ASMRunComplete})
	if err != nil {
		t.Fatal(err)
	}
	runB, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: b, Status: ASMRunComplete})
	if err != nil {
		t.Fatal(err)
	}
	sum := strings.Repeat("a", 64)
	mustFail := func(what, q string, args ...any) {
		t.Helper()
		if _, err := d.Exec(q, args...); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	mustFail("a provenance row without its marker", `INSERT INTO asm_legacy_import_runs(schedule_id, run_id, artifact_sha256, observations) VALUES ($1, $2, $3, 0)`, a, runA.ID, sum)
	mustFail("another source", `INSERT INTO asm_legacy_imports(schedule_id, source) VALUES ($1, 'active_scan')`, a)
	mustFail("another coverage", `INSERT INTO asm_legacy_imports(schedule_id, coverage) VALUES ($1, 'ok')`, a)
	mustFail("counts that are not an object", `INSERT INTO asm_legacy_imports(schedule_id, counts) VALUES ($1, '[]')`, a)
	mustFail("an unknown schedule", `INSERT INTO asm_legacy_imports(schedule_id) VALUES ($1)`, b+1000)
	for _, s := range []int64{a, b} {
		if _, err := d.Exec(`INSERT INTO asm_legacy_imports(schedule_id) VALUES ($1)`, s); err != nil {
			t.Fatal(err)
		}
	}
	ins := `INSERT INTO asm_legacy_import_runs(schedule_id, run_id, artifact_sha256, observations, source, coverage) VALUES ($1, $2, $3, $4, $5, $6)`
	mustFail("a run of another schedule", ins, a, runB.ID, sum, 0, "legacy_import", "unverified")
	mustFail("a bad digest", ins, a, runA.ID, "XYZ", 0, "legacy_import", "unverified")
	mustFail("a negative count", ins, a, runA.ID, sum, -1, "legacy_import", "unverified")
	mustFail("another run source", ins, a, runA.ID, sum, 0, "dns", "unverified")
	mustFail("another run coverage", ins, a, runA.ID, sum, 0, "legacy_import", string(asm.CoverageOK))
	for _, r := range []struct{ s, run int64 }{{a, runA.ID}, {b, runB.ID}} {
		if _, err := d.Exec(ins, r.s, r.run, sum, 1, "legacy_import", "unverified"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`DELETE FROM asm_runs WHERE id = $1`, runA.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM asm_legacy_import_runs WHERE schedule_id = $1`, a).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d provenance rows after the run was deleted (%v), want 0", n, err)
	}
	if _, err := d.Exec(`DELETE FROM asm_schedules WHERE id = $1`, b); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT (SELECT count(*) FROM asm_legacy_imports WHERE schedule_id = $1) + (SELECT count(*) FROM asm_legacy_import_runs WHERE schedule_id = $1)`, b).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d import rows after the schedule was deleted (%v), want 0", n, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM asm_legacy_imports WHERE schedule_id = $1`, a).Scan(&n); err != nil || n != 1 {
		t.Errorf("the marker of schedule a: %d (%v), want 1", n, err)
	}
}
