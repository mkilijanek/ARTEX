package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5015 (the ASM asset, endpoint and observation tables, issue #383) and its guarded drop recipe
// testdata/upgrade/rollback-drop-5015.sql. 5016 (the run coverage), 5017 (the discovery work items) and 5019 (the operation claims) are newer and their recipes run first; the recipes of every
// earlier migration refuse until 5015 is dropped.

const (
	assetInventoryMigration        = "5015_asm_inventory.sql"
	rollbackDropAssetInventoryFile = "rollback-drop-5015.sql"
	noAssetInventory               = "the releases of every shape predate migration 5015; the first start creates the tables, which hold no row"
)

var assetInventoryTables = []string{"asm_assets", "asm_endpoints", "asm_observations"}

// isAssetInventoryLine reports whether a reference catalog line belongs to an object of migration 5015: every table,
// constraint and index of it carries the name of its table.
func isAssetInventoryLine(l string) bool {
	for _, tbl := range assetInventoryTables {
		if strings.Contains(l, tbl) {
			return true
		}
	}
	return false
}

// dropAssetInventoryMigrationIfRecorded runs the recipe of 5015 when the ledger has it, after the recipes of 5019, 5017 and 5016
// (which are newer and run first).
func dropAssetInventoryMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropRunCoverageMigrationIfRecorded(t, d)
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5015`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropAssetInventoryFile); err != nil {
		t.Fatalf("the 5015 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// The predicate claims the lines of 5015 and no line of 5012 (asm_api_*) or 5007 that is not of 5015.
func TestMigrationASMInventoryCatalogLinesAreOwned(t *testing.T) {
	var mine int
	for _, l := range loadReference(t) {
		if isAssetInventoryLine(l) {
			mine++
			if isAPIInventoryLine(l) {
				t.Errorf("a line is claimed by both 5012 and 5015: %s", l)
			}
		}
	}
	if mine == 0 {
		t.Error("the reference has no line of migration 5015")
	}
}

// A binary that does not ship 5015 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5015,
// leaving the tables and the ledger as they are.
func TestMigrationASMInventoryOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "asminvolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{assetInventoryMigration: nil, runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5015", assetInventoryMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026")
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	for _, tbl := range assetInventoryTables {
		if !migrationTableExists(t, conn, tbl) {
			t.Errorf("the older binary start removed %s", tbl)
		}
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop removes the three tables and the ledger row, only when 5015 is the newest fork migration under its
// shipped name; schedules, runs, the API inventory and its index on asm_runs stay; the next start applies it again.
func TestMigrationASMInventoryDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "asminvdrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	sid := apiTestSchedule(t, d, "drop")
	run, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: "queued"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(sid, "src", "r1", "complete", "specification", 1)); err != nil {
		t.Fatal(err)
	}
	asmWhileRunning(t, d, run.ID, func() {
		if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, run.ID, "www.example.test", asmT0)); err != nil {
			t.Fatal(err)
		}
	})

	// 5016, 5017 and 5019 are newer than 5015: their recipes run first and the 5015 recipe refuses while any is on record.
	requireGuardRefusal(t, "5015 with 5016, 5017 and 5019 on record", rollbackRunScript(t, d.DB, rollbackDropAssetInventoryFile), "5015 is not the newest fork migration")
	dropRunCoverageMigrationIfRecorded(t, d)

	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5015 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropAssetInventoryFile), "5015 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5015_renamed.sql' WHERE version = 5015`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5015 under another name", rollbackRunScript(t, d.DB, rollbackDropAssetInventoryFile), "5015 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5015`, assetInventoryMigration); err != nil {
		t.Fatal(err)
	}

	requireGuardRefusal(t, "the 5014 recipe before 5015", rollbackRunScript(t, d.DB, rollbackDropPartialReasonFile), "5014 is not the newest fork migration")
	requireGuardRefusal(t, "the 5013 recipe before 5015", rollbackRunScript(t, d.DB, rollbackDropSchemaClaimsFile), "5013 is not the newest fork migration")
	requireGuardRefusal(t, "the 5012 recipe before 5015", rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile), "5012 is not the newest fork migration")
	requireGuardRefusal(t, "the 5011 recipe before 5015", rollbackRunScript(t, d.DB, rollbackDropBenchmarkFile), "5011 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropAssetInventoryFile); err != nil {
		t.Fatalf("the 5015 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	for _, tbl := range assetInventoryTables {
		if migrationTableExists(t, d.DB, tbl) {
			t.Errorf("the recipe left %s", tbl)
		}
	}
	for _, tbl := range apiInventoryTables {
		if !migrationTableExists(t, d.DB, tbl) {
			t.Errorf("the recipe removed %s of migration 5012", tbl)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM pg_indexes WHERE indexname = 'asm_api_runs_scope_uq'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("the recipe removed the index of 5012 on asm_runs (%d, %v)", n, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM asm_api_source_revisions WHERE schedule_id = $1`, sid).Scan(&n); err != nil || n != 1 {
		t.Errorf("the API inventory has %d revisions after the recipe (%v), want the 1 it had", n, err)
	}
	if got, err := d.GetASMRun(ctx, run.ID); err != nil || got.ScheduleID != sid {
		t.Errorf("the run is gone or changed after the recipe: %v", err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5015`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5015 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropAssetInventoryFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5015")
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	for _, tbl := range assetInventoryTables {
		if !migrationTableExists(t, d2.DB, tbl) {
			t.Errorf("the start after the recipe did not re-create %s", tbl)
		}
	}
}

// Upgrade from the release before 5015 (a prior snapshot with a schedule, a run and an artifact): the tables are created
// empty, the old data is untouched and usable (a new observation can name the old run), and a second start changes nothing.
func TestMigrationASMInventoryUpgradeKeepsPriorSnapshotUsable(t *testing.T) {
	tmp := migrationTemp(t, "asminvupg")
	startMigrated(t, tmp, migrationSet(t, fstest.MapFS{assetInventoryMigration: nil, runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}))
	conn := tmp.Conn(t)
	var sid, runID int64
	if err := conn.QueryRow(`INSERT INTO asm_schedules(name, cron, window_start, window_end, scope, limits) VALUES ('prior', '0 3 * * *', '01:00', '05:00', '{}', '{}') RETURNING id`).Scan(&sid); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(`INSERT INTO asm_runs(schedule_id, status) VALUES ($1, 'complete') RETURNING id`, sid).Scan(&runID); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`INSERT INTO asm_run_artifacts(run_id, name, content, sha256, size) VALUES ($1, 'assets.json', '\x7b7d', repeat('a', 64), 2)`, runID); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range assetInventoryTables {
		if migrationTableExists(t, conn, tbl) {
			t.Fatalf("%s exists before the upgrade", tbl)
		}
	}

	startMigrated(t, tmp, embeddedMigrations())
	for _, tbl := range assetInventoryTables {
		var n int
		if err := conn.QueryRow(`SELECT count(*) FROM ` + tbl).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s has %d rows after the upgrade (%v), want none", tbl, n, err)
		}
	}
	var runs, arts int
	if err := conn.QueryRow(`SELECT (SELECT count(*) FROM asm_runs WHERE id = $1), (SELECT count(*) FROM asm_run_artifacts WHERE run_id = $1)`, runID).Scan(&runs, &arts); err != nil || runs != 1 || arts != 1 {
		t.Errorf("prior run/artifact after the upgrade: %d, %d (%v), want 1 and 1", runs, arts, err)
	}
	d := startup(t, tmp.DSN)
	// The prior run is complete: it is not written (#386). A prior run still in flight across the upgrade is.
	if _, err := d.RecordASMObservation(context.Background(), asmTestObservation(sid, runID, "www.example.test", asmT0)); !errors.Is(err, ErrASMRunNotRunning) {
		t.Errorf("an observation on a complete prior run: %v, want ErrASMRunNotRunning", err)
	}
	if _, err := d.Exec(`UPDATE asm_runs SET status = 'running' WHERE id = $1`, runID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordASMObservation(context.Background(), asmTestObservation(sid, runID, "www.example.test", asmT0)); err != nil {
		t.Fatalf("an observation on a prior snapshot: %v", err)
	}
	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The constraints the store relies on: composite scope, closed sets, host addresses, the subject/kind/basis mapping, the
// byte cap of fields, and the schedule cascade.
func TestMigrationASMInventoryConstraints(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "asminvcons").DSN)
	ctx := context.Background()
	a, b := apiTestSchedule(t, d, "consa"), apiTestSchedule(t, d, "consb")
	runA, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: a, Status: "running"})
	if err != nil {
		t.Fatal(err)
	}
	runB, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: b, Status: "running"})
	if err != nil {
		t.Fatal(err)
	}
	h := func(c string) string { return strings.Repeat(c, 64) }
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := d.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, dbtest.AtomicErrorSummary(err))
		}
	}
	mustFail := func(what, q string, args ...any) {
		t.Helper()
		if _, err := d.Exec(q, args...); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	asset := `INSERT INTO asm_assets(schedule_id, asset_key, host, ownership, third_party, external_hosting, first_seen, last_seen) VALUES ($1, $2, $3, $4, $5, false, now(), now())`
	mustExec(asset, a, h("a"), "a.example.test", "owned", false)
	mustFail("a duplicate asset", asset, a, h("a"), "x.example.test", "owned", false)
	mustExec(asset, b, h("b"), "b.example.test", "unverified", true)
	mustFail("an upper-case key", asset, a, h("A"), "c.example.test", "owned", false)
	mustFail("an unknown ownership", asset, a, h("c"), "c.example.test", "mine", false)
	mustFail("an owned third-party asset", asset, a, h("c"), "c.example.test", "owned", true)
	mustFail("an asset of an unknown schedule", asset, 999999, h("c"), "c.example.test", "owned", false)
	mustFail("last seen before first seen", `INSERT INTO asm_assets(schedule_id, asset_key, host, ownership, first_seen, last_seen) VALUES ($1, $2, 'd.example.test', 'owned', now(), now() - interval '1 day')`, a, h("d"))

	ep := `INSERT INTO asm_endpoints(schedule_id, endpoint_key, asset_key, ip, port, transport, scheme, first_seen, last_seen) VALUES ($1, $2, $3, $4::inet, $5, $6, $7, now(), now())`
	mustExec(ep, a, h("1"), h("a"), "192.0.2.10", 443, "tcp", "https")
	mustExec(ep, a, h("2"), h("a"), "2001:db8::10", 443, "tcp", "https")
	mustFail("an endpoint whose asset is in another schedule", ep, a, h("3"), h("b"), "192.0.2.11", 443, "tcp", "")
	mustFail("a network prefix", ep, a, h("4"), h("a"), "192.0.2.0/24", 443, "tcp", "")
	mustFail("an IPv4-mapped IPv6 address", ep, a, h("5"), h("a"), "::ffff:192.0.2.10", 443, "tcp", "")
	mustFail("port 0", ep, a, h("6"), h("a"), "192.0.2.10", 0, "tcp", "")
	mustFail("an unknown transport", ep, a, h("7"), h("a"), "192.0.2.10", 443, "sctp", "")
	mustFail("an unknown scheme", ep, a, h("8"), h("a"), "192.0.2.10", 443, "tcp", "ftp")
	mustFail("a second key for the same endpoint identity", ep, a, h("9"), h("a"), "192.0.2.10", 443, "tcp", "https")

	obs := `INSERT INTO asm_observations(schedule_id, run_id, subject_kind, subject_key, kind, asset_key, endpoint_key, basis, source, fields, observed_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'test', $9::jsonb, now())`
	mustExec(obs, a, runA.ID, "asset", h("a"), "dns_a", h("a"), nil, "observed", `{"addrs": ["192.0.2.10"]}`)
	mustExec(obs, a, runA.ID, "endpoint", h("1"), "service_hint", h("a"), h("1"), "inferred", `{"name": "https"}`)
	mustFail("a duplicate observation", obs, a, runA.ID, "asset", h("a"), "dns_a", h("a"), nil, "observed", `{}`)
	mustFail("an unknown kind", obs, a, runA.ID, "asset", h("a"), "whois", h("a"), nil, "observed", `{}`)
	mustFail("an endpoint kind on an asset", obs, a, runA.ID, "asset", h("a"), "port_open", h("a"), nil, "observed", `{}`)
	mustFail("an asset kind on an endpoint", obs, a, runA.ID, "endpoint", h("1"), "dns_aaaa", h("a"), h("1"), "observed", `{}`)
	mustFail("an inferred port_open", obs, a, runA.ID, "endpoint", h("1"), "port_open", h("a"), h("1"), "inferred", `{}`)
	mustFail("an observed service_hint", obs, a, runA.ID, "endpoint", h("2"), "service_hint", h("a"), h("2"), "observed", `{}`)
	mustFail("a subject key that is not the endpoint", obs, a, runA.ID, "endpoint", h("2"), "port_open", h("a"), h("1"), "observed", `{}`)
	mustFail("an asset observation with an endpoint", obs, a, runA.ID, "asset", h("a"), "ct_name", h("a"), h("1"), "observed", `{}`)
	mustFail("fields that are not an object", obs, a, runA.ID, "asset", h("a"), "ct_name", h("a"), nil, "observed", `[]`)
	mustFail("fields over the byte cap", obs, a, runA.ID, "asset", h("a"), "ct_name", h("a"), nil, "observed", `{"x": "`+strings.Repeat("y", 2100)+`"}`)
	mustFail("an observation with a run of another schedule", obs, a, runB.ID, "asset", h("a"), "ct_name", h("a"), nil, "observed", `{}`)
	mustFail("an observation of an asset of another schedule", obs, a, runA.ID, "asset", h("b"), "ct_name", h("b"), nil, "observed", `{}`)
	mustFail("an observation of an endpoint under another asset", obs, b, runB.ID, "endpoint", h("1"), "port_open", h("b"), h("1"), "observed", `{}`)
	mustFail("an observation with an unknown run", obs, a, 999999, "asset", h("a"), "ct_name", h("a"), nil, "observed", `{}`)
	mustFail("a raw evidence value", `INSERT INTO asm_observations(schedule_id, run_id, subject_kind, subject_key, kind, asset_key, basis, source, evidence_ref, observed_at) VALUES ($1, $2, 'asset', $3, 'ct_name', $3, 'observed', 'test', 'Server: x/1.0', now())`, a, runA.ID, h("a"))
	mustFail("an unknown source form", `INSERT INTO asm_observations(schedule_id, run_id, subject_kind, subject_key, kind, asset_key, basis, source, observed_at) VALUES ($1, $2, 'asset', $3, 'ct_name', $3, 'observed', 'Some Source', now())`, a, runA.ID, h("a"))

	// An asset or endpoint that observations reference cannot be deleted by accident.
	mustFail("a delete of an observed asset", `DELETE FROM asm_assets WHERE schedule_id = $1 AND asset_key = $2`, a, h("a"))
	mustFail("a delete of an observed endpoint", `DELETE FROM asm_endpoints WHERE schedule_id = $1 AND endpoint_key = $2`, a, h("1"))

	// Deleting the schedule A removes everything of A and nothing of B.
	mustExec(`DELETE FROM asm_schedules WHERE id = $1`, a)
	var n int
	for _, tbl := range assetInventoryTables {
		if err := d.QueryRow(`SELECT count(*) FROM `+tbl+` WHERE schedule_id = $1`, a).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s keeps %d rows of a deleted schedule (%v)", tbl, n, err)
		}
	}
	if err := d.QueryRow(`SELECT count(*) FROM asm_assets WHERE schedule_id = $1`, b).Scan(&n); err != nil || n != 1 {
		t.Errorf("schedule B has %d assets after A was deleted (%v), want 1", n, err)
	}
}
