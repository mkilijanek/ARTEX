package db

import (
	"context"
	"fmt"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5017 (the ASM durable discovery work items, issue #388) and its guarded drop recipe
// testdata/upgrade/rollback-drop-5017.sql. 5017 is the next free number after 5016 (ADR 0022 C10; it was 5019
// until its final sync). A database this release started has 5017 as its newest
// fork migration, so the recipes of every earlier migration refuse it until 5017 is dropped.

const (
	discoveryWorkMigration        = "5017_asm_discovery_work.sql"
	rollbackDropDiscoveryWorkFile = "rollback-drop-5017.sql"
	noDiscoveryWork               = "the releases of every shape predate migration 5017; the first start creates the tables, which hold no row"
)

var discoveryWorkTables = []string{"asm_discovery_work", "asm_discovery_work_totals"}

// dropDiscoveryWorkMigrationIfRecorded runs the recipe of 5017 when the ledger has it, after the recipe of 5018 (which
// is newer).
func dropDiscoveryWorkMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropPruneIndexMigrationIfRecorded(t, d)
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5017`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropDiscoveryWorkFile); err != nil {
		t.Fatalf("the 5017 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// A binary that does not ship 5017 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5017,
// leaving the tables and the ledger as they are.
func TestMigrationASMDiscoveryWorkOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "discworkolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5017", discoveryWorkMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026")
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	for _, tbl := range append(append([]string{runCoverageTable}, discoveryWorkTables...), apiInventoryTables...) {
		if !migrationTableExists(t, conn, tbl) {
			t.Errorf("the older binary start removed %s", tbl)
		}
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop removes the two tables and the ledger row, only when 5017 is the newest fork migration under its
// shipped name; schedules, runs, the coverage manifest and the API inventory stay; the next start applies it again.
func TestMigrationASMDiscoveryWorkDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "discworkdrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	sid := apiTestSchedule(t, d, "drop")
	run, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: ASMRunRunning})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.EnqueueASMWork(ctx, run.ID, workTestRev, 10, 0, []asm.WorkItem{{Kind: asm.WorkSeedDomain, Target: "example.test"}}); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordASMCoverage(ctx, run.ID, asm.CoverageEntry{Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageOK}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(sid, "src", "r1", "complete", "specification", 1)); err != nil {
		t.Fatal(err)
	}

	// 5018 is newer than 5017: its recipe runs first and the 5017 recipe refuses while 5018 is on record.
	requireGuardRefusal(t, "5017 with 5018 on record", rollbackRunScript(t, d.DB, rollbackDropDiscoveryWorkFile), "5017 is not the newest fork migration")
	dropPruneIndexMigrationIfRecorded(t, d)

	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5017 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropDiscoveryWorkFile), "5017 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5017_renamed.sql' WHERE version = 5017`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5017 under another name", rollbackRunScript(t, d.DB, rollbackDropDiscoveryWorkFile), "5017 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5017`, discoveryWorkMigration); err != nil {
		t.Fatal(err)
	}

	requireGuardRefusal(t, "the 5016 recipe before 5017", rollbackRunScript(t, d.DB, rollbackDropRunCoverageFile), "5016 is not the newest fork migration")
	requireGuardRefusal(t, "the 5015 recipe before 5017", rollbackRunScript(t, d.DB, rollbackDropAssetInventoryFile), "5015 is not the newest fork migration")
	requireGuardRefusal(t, "the 5014 recipe before 5017", rollbackRunScript(t, d.DB, rollbackDropPartialReasonFile), "5014 is not the newest fork migration")
	requireGuardRefusal(t, "the 5013 recipe before 5017", rollbackRunScript(t, d.DB, rollbackDropSchemaClaimsFile), "5013 is not the newest fork migration")
	requireGuardRefusal(t, "the 5012 recipe before 5017", rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile), "5012 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropDiscoveryWorkFile); err != nil {
		t.Fatalf("the 5017 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	for _, tbl := range discoveryWorkTables {
		if migrationTableExists(t, d.DB, tbl) {
			t.Errorf("the recipe left %s", tbl)
		}
	}
	for _, tbl := range append([]string{runCoverageTable, runCoverageTotalsTable}, apiInventoryTables...) {
		if !migrationTableExists(t, d.DB, tbl) {
			t.Errorf("the recipe removed %s", tbl)
		}
	}
	if got, err := d.GetASMRun(ctx, run.ID); err != nil || got.ScheduleID != sid {
		t.Errorf("the run is gone or changed after the recipe: %v", err)
	}
	if m, err := d.ASMRunCoverage(ctx, run.ID); err != nil || len(m.Entries) != 1 {
		t.Errorf("the coverage of the run after the recipe: %d entries, %v; want the 1 it had", len(m.Entries), err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5017`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5017 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropDiscoveryWorkFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5017")
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	for _, tbl := range discoveryWorkTables {
		if !migrationTableExists(t, d2.DB, tbl) {
			t.Errorf("the start after the recipe did not re-create %s", tbl)
		}
	}
	if r, err := d2.EnqueueASMWork(ctx, run.ID, workTestRev, 10, 0, []asm.WorkItem{{Kind: asm.WorkSeedDomain, Target: "example.test"}}); err != nil || r.Inserted != 1 {
		t.Errorf("enqueueing after the re-creation: %+v %v", r, err)
	}
}

// Upgrade from the release before 5017: runs stored by that release stay, the new tables are empty, work can be
// enqueued for their runs, and a second start changes nothing.
func TestMigrationASMDiscoveryWorkUpgradeKeepsRuns(t *testing.T) {
	tmp := migrationTemp(t, "discworkupg")
	startMigrated(t, tmp, migrationSet(t, fstest.MapFS{discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}))
	conn := tmp.Conn(t)
	for _, tbl := range discoveryWorkTables {
		if migrationTableExists(t, conn, tbl) {
			t.Fatalf("%s exists before the upgrade", tbl)
		}
	}
	var sid, runID, done int64
	if err := conn.QueryRow(`INSERT INTO asm_schedules(name, cron, window_start, window_end, scope, limits) VALUES ('prior', '0 3 * * *', '01:00', '05:00', '{}', '{}') RETURNING id`).Scan(&sid); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(`INSERT INTO asm_runs(schedule_id, status) VALUES ($1, 'complete') RETURNING id`, sid).Scan(&done); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(`INSERT INTO asm_runs(schedule_id, status) VALUES ($1, 'running') RETURNING id`, sid).Scan(&runID); err != nil {
		t.Fatal(err)
	}

	startMigrated(t, tmp, embeddedMigrations())
	for _, tbl := range discoveryWorkTables {
		var n int
		if err := conn.QueryRow(`SELECT count(*) FROM ` + tbl).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s has %d rows after the upgrade (%v), want none", tbl, n, err)
		}
	}
	d := startup(t, tmp.DSN)
	ctx := context.Background()
	for _, id := range []int64{done, runID} {
		if items, totals, err := d.ASMRunWork(ctx, id); err != nil || len(items) != 0 || totals != (ASMWorkTotals{}) {
			t.Errorf("the work of run %d of the release before 5017: %v %+v %v; want none", id, items, totals, err)
		}
	}
	if r, err := d.EnqueueASMWork(ctx, runID, workTestRev, 10, 0, []asm.WorkItem{{Kind: asm.WorkSeedDomain, Target: "example.test"}}); err != nil || r.Inserted != 1 {
		t.Errorf("enqueueing on a run of the release before 5017: %+v %v", r, err)
	}
	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The constraints of the tables on their own: the closed kind, state and outcome sets, the token shapes, the endpoint
// fields only on endpoint_probe, state and outcome consistency, the attempt bound, the run's unique item, and the
// cascade from the run and from the schedule.
func TestMigrationASMDiscoveryWorkConstraints(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "discworkcons").DSN)
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "cons")
	run, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: ASMRunRunning})
	if err != nil {
		t.Fatal(err)
	}
	hex := func(c byte) string {
		b := make([]byte, 64)
		for i := range b {
			b[i] = c
		}
		return string(b)
	}
	type row struct {
		run                                     int64
		id, kind, target, endpointKey, assetKey string
		transport, scheme, vhost, scope, policy string
		state                                   string
		attempts, maxAttempts                   int
		outcome, detail, evidence               string
		depth                                   int
	}
	ins := func(r row) error {
		_, err := d.Exec(`INSERT INTO asm_discovery_work(run_id, item_id, schedule_id, kind, target, depth, endpoint_key, asset_key,
  transport, scheme, vhost, scope_revision, policy_revision, state, attempts, max_attempts, outcome, detail, evidence)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)`,
			r.run, r.id, sid, r.kind, r.target, r.depth, r.endpointKey, r.assetKey, r.transport, r.scheme, r.vhost, r.scope,
			r.policy, r.state, r.attempts, r.maxAttempts, r.outcome, r.detail, r.evidence)
		return err
	}
	base := row{run: run.ID, id: hex('a'), kind: "dns_resolve", target: "www.example.test", scope: "scope1", policy: "policy1",
		state: "planned", maxAttempts: 3, outcome: "not_run", depth: 1}
	next := 1
	accept := func(name string, f func(*row)) {
		r := base
		r.id = fmt.Sprintf("%064x", next)
		next++
		f(&r)
		if err := ins(r); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	accept("a planned item", func(*row) {})
	accept("a done item", func(r *row) { r.state, r.attempts, r.outcome, r.evidence = "done", 1, "ok", "ev-1" })
	accept("a failed item", func(r *row) { r.state, r.attempts, r.outcome = "failed", 3, "timeout" })
	accept("a truncated item", func(r *row) { r.state, r.outcome, r.detail = "skipped", "budget_exhausted", "TRUNCATED" })
	accept("a retry", func(r *row) { r.attempts, r.outcome = 1, "interrupted" })
	accept("an endpoint item", func(r *row) {
		r.kind, r.target, r.endpointKey, r.assetKey, r.transport, r.scheme, r.vhost = "endpoint_probe", "192.0.2.1:443", hex('1'), hex('2'), "tcp", "https", "a.example.test"
	})
	for name, f := range map[string]func(*row){
		"unknown kind":               func(r *row) { r.kind = "port_scan" },
		"unknown state":              func(r *row) { r.state = "paused" },
		"unknown outcome":            func(r *row) { r.state, r.attempts, r.outcome = "done", 1, "unknown" },
		"bad item id":                func(r *row) { r.id = "x" },
		"bad scope revision":         func(r *row) { r.scope = "a b" },
		"bad detail":                 func(r *row) { r.detail = "free text" },
		"bad evidence":               func(r *row) { r.evidence = "a/b" },
		"depth over the ceiling":     func(r *row) { r.depth = 9 },
		"attempts over the bound":    func(r *row) { r.state, r.attempts, r.outcome = "running", 4, "not_run" },
		"bound over 16":              func(r *row) { r.maxAttempts = 17 },
		"done without an attempt":    func(r *row) { r.state, r.outcome = "done", "ok" },
		"done as failed":             func(r *row) { r.state, r.attempts, r.outcome = "done", 1, "failed" },
		"failed before the bound":    func(r *row) { r.state, r.attempts, r.outcome = "failed", 1, "failed" },
		"planned at the bound":       func(r *row) { r.attempts, r.outcome = 3, "failed" },
		"planned attempt as not_run": func(r *row) { r.attempts = 1 },
		"skipped as ok":              func(r *row) { r.state, r.outcome = "skipped", "ok" },
		"endpoint fields on dns":     func(r *row) { r.endpointKey, r.assetKey, r.transport = hex('1'), hex('2'), "tcp" },
		"vhost on dns":               func(r *row) { r.vhost = "a.example.test" },
		"endpoint without its key": func(r *row) {
			r.kind, r.target, r.assetKey, r.transport = "endpoint_probe", "192.0.2.1:443", hex('2'), "tcp"
		},
		"endpoint without a transport": func(r *row) {
			r.kind, r.target, r.endpointKey, r.assetKey = "endpoint_probe", "192.0.2.1:443", hex('1'), hex('2')
		},
		"unknown run":               func(r *row) { r.run = run.ID + 1000 },
		"duplicate item of the run": func(r *row) { r.id = fmt.Sprintf("%064x", 1) },
	} {
		r := base
		r.id = fmt.Sprintf("%064x", next)
		f(&r)
		if err := ins(r); err == nil {
			t.Errorf("%s was accepted", name)
			next++
		}
	}
	if _, err := d.Exec(`INSERT INTO asm_discovery_work_totals(run_id, items) VALUES ($1, 20001)`, run.ID); err == nil {
		t.Error("totals over 20000 items were accepted")
	}
	if _, err := d.Exec(`INSERT INTO asm_discovery_work_totals(run_id, items, truncated) VALUES ($1, 3, 1)`, run.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM asm_schedules WHERE id = $1`, sid); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range discoveryWorkTables {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM ` + tbl).Scan(&n); err != nil || n != 0 {
			t.Errorf("%d rows in %s after the schedule was deleted (%v), want 0", n, tbl, err)
		}
	}
}
