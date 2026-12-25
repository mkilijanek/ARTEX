package db

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5021 (the host_scan kind of the durable work items, issue #474) and its guarded drop recipe
// testdata/upgrade/rollback-drop-5021.sql. 5021 is the next number after 5020 (ADR 0022 C10). A database this release
// started has 5022 (the index order of the parameter observations) and 5023 (the observation source key) on record as
// well, whose recipes run first; the
// recipes of every earlier migration (5020 first) refuse until
// 5021 is dropped.

const (
	hostScanMigration        = "5021_asm_discovery_work_host_scan.sql"
	rollbackDropHostScanFile = "rollback-drop-5021.sql"
	hostScanKindCheck        = "asm_discovery_work_kind_check"
)

// dropHostScanMigrationIfRecorded runs the recipe of 5021 when the ledger has it, after the recipes of 5023 and 5022
// (which are newer and run first).
func dropHostScanMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropIndexOrderMigrationIfRecorded(t, d)
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5021`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropHostScanFile); err != nil {
		t.Fatalf("the 5021 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// kindCheckDef is the definition of the kind CHECK of asm_discovery_work.
func kindCheckDef(t *testing.T, q *sql.DB) string {
	t.Helper()
	var def string
	if err := q.QueryRow(`SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = $1 AND conrelid = 'asm_discovery_work'::regclass`,
		hostScanKindCheck).Scan(&def); err != nil {
		t.Fatalf("the kind CHECK: %v", err)
	}
	return def
}

// insertHostScanRow writes a planned host_scan row of the run directly (no model), as a binary with 5021 would.
func insertHostScanRow(q *sql.DB, run, sid int64, id, host string) error {
	_, err := q.Exec(`INSERT INTO asm_discovery_work(run_id, item_id, schedule_id, kind, target, depth, scope_revision,
  policy_revision, state, max_attempts) VALUES ($1, $2, $3, 'host_scan', $4, 2, 'scope1', 'policy1', 'planned', 3)`, run, id, sid, host)
	return err
}

// A binary that does not ship 5021 (nor 5022, 5023) refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5023,
// leaving the constraint, the work items and the ledger as they are.
func TestMigrationASMHostScanWorkOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "hostscanolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})
	conn := tmp.Conn(t)
	want := kindCheckDef(t, conn)

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5021", hostScanMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026")
	startMigrated(t, tmp, older)
	if got := kindCheckDef(t, conn); got != want {
		t.Errorf("the older binary start changed the kind CHECK: %s -> %s", want, got)
	}
	for _, tbl := range discoveryWorkTables {
		if !migrationTableExists(t, conn, tbl) {
			t.Errorf("the older binary start removed %s", tbl)
		}
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop deletes the host_scan items, restores the kind CHECK of 5017 and removes the ledger row, only when
// 5021 is the newest fork migration under its shipped name; the other work items, the totals, the runs and the coverage
// stay; every earlier recipe refuses until it ran; the next start applies it again.
func TestMigrationASMHostScanWorkDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "hostscandrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	sid := apiTestSchedule(t, d, "drop")
	run, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: ASMRunRunning})
	if err != nil {
		t.Fatal(err)
	}
	if r, err := d.EnqueueASMWork(ctx, run.ID, workTestRev, 10, 0, append(workTestScans(2), workTestDNS(1)...)); err != nil || r.Inserted != 3 {
		t.Fatalf("enqueue %+v %v", r, err)
	}
	if err := d.RecordASMCoverage(ctx, run.ID, asm.CoverageEntry{Check: asm.CheckPortScan, Target: "h00.example.test", Outcome: asm.CoverageOK}); err != nil {
		t.Fatal(err)
	}

	// 5022 and 5023 are newer than 5021: their recipes run first and the 5021 recipe refuses while either is on record.
	requireGuardRefusal(t, "5021 with 5022 and 5023 on record", rollbackRunScript(t, d.DB, rollbackDropHostScanFile), "5021 is not the newest fork migration")
	dropIndexOrderMigrationIfRecorded(t, d)

	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5021 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropHostScanFile), "5021 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5021_renamed.sql' WHERE version = 5021`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5021 under another name", rollbackRunScript(t, d.DB, rollbackDropHostScanFile), "5021 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5021`, hostScanMigration); err != nil {
		t.Fatal(err)
	}

	requireGuardRefusal(t, "the 5020 recipe before 5021", rollbackRunScript(t, d.DB, rollbackDropLegacyImportFile), "5020 is not the newest fork migration")
	requireGuardRefusal(t, "the 5019 recipe before 5021", rollbackRunScript(t, d.DB, rollbackDropOperationClaimsFile), "5019 is not the newest fork migration")
	requireGuardRefusal(t, "the 5018 recipe before 5021", rollbackRunScript(t, d.DB, rollbackDropPruneIndexFile), "5018 is not the newest fork migration")
	requireGuardRefusal(t, "the 5017 recipe before 5021", rollbackRunScript(t, d.DB, rollbackDropDiscoveryWorkFile), "5017 is not the newest fork migration")
	requireGuardRefusal(t, "the 5016 recipe before 5021", rollbackRunScript(t, d.DB, rollbackDropRunCoverageFile), "5016 is not the newest fork migration")
	requireGuardRefusal(t, "the 5012 recipe before 5021", rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile), "5012 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropHostScanFile); err != nil {
		t.Fatalf("the 5021 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	items, totals, err := d.ASMRunWork(ctx, run.ID)
	if err != nil || len(items) != 1 || items[0].Item.Kind != asm.WorkDNSResolve {
		t.Errorf("the work of the run after the recipe: %+v %v; want the one DNS item", items, err)
	}
	if totals.Items != 3 {
		t.Errorf("the totals after the recipe: %+v, want the 3 items accepted (the cap stays conservative)", totals)
	}
	if m, err := d.ASMRunCoverage(ctx, run.ID); err != nil || len(m.Entries) != 1 {
		t.Errorf("the coverage of the run after the recipe: %d entries, %v; want the 1 it had", len(m.Entries), err)
	}
	if err := insertHostScanRow(d.DB, run.ID, sid, fmt.Sprintf("%064x", 1), "h09.example.test"); err == nil {
		t.Error("a host_scan row was accepted after the recipe restored the kind CHECK of 5017")
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5021`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5021 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropHostScanFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5021")
	}
	// The recipe leaves the schema of the release before 5021: its catalog is the catalog that release starts with.
	pre := migrationTemp(t, "hostscandroppre")
	startMigrated(t, pre, migrationSet(t, fstest.MapFS{hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}))
	if got, want := kindCheckDef(t, d.DB), kindCheckDef(t, pre.Conn(t)); got != want {
		t.Errorf("the kind CHECK after the recipe is %s, the release before 5021 has %s", got, want)
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	if r, err := d2.EnqueueASMWork(ctx, run.ID, workTestRev, 10, 0, workTestScans(1)); err != nil || r.Inserted != 1 {
		t.Errorf("enqueueing a scan after the re-application: %+v %v", r, err)
	}
}

// Upgrade from the release before 5021: the work items of that release stay row for row and claimable, host_scan items
// can be enqueued for its running run, and a second start changes nothing.
func TestMigrationASMHostScanWorkUpgradeKeepsItems(t *testing.T) {
	tmp := migrationTemp(t, "hostscanupg")
	startMigrated(t, tmp, migrationSet(t, fstest.MapFS{hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}))
	conn := tmp.Conn(t)
	d := openWithoutMigrating(t, tmp)
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "upg")
	run := workTestRun(t, d, sid)
	if r, err := d.EnqueueASMWork(ctx, run, workTestRev, 10, 0, workTestDNS(3)); err != nil || r.Inserted != 3 {
		t.Fatalf("the release before 5021 enqueued %+v %v", r, err)
	}
	if err := insertHostScanRow(conn, run, sid, fmt.Sprintf("%064x", 1), "h00.example.test"); err == nil {
		t.Fatal("the release before 5021 accepted a host_scan row")
	}
	old, _, err := d.ASMRunWork(ctx, run)
	if err != nil {
		t.Fatal(err)
	}

	startMigrated(t, tmp, embeddedMigrations())
	d = startup(t, tmp.DSN)
	got, _, err := d.ASMRunWork(ctx, run)
	if err != nil || len(got) != len(old) {
		t.Fatalf("the work after the upgrade: %d items %v, want %d", len(got), err, len(old))
	}
	for i := range old {
		if got[i] != old[i] {
			t.Errorf("item %d changed by the upgrade: %+v -> %+v", i, old[i], got[i])
		}
	}
	if r, err := d.EnqueueASMWork(ctx, run, workTestRev, 10, 0, workTestScans(2)); err != nil || r.Inserted != 2 {
		t.Errorf("enqueueing scans after the upgrade: %+v %v", r, err)
	}
	if c, err := d.ClaimASMWorkKind(ctx, run, workTestRev, asm.WorkHostScan, 10); err != nil || len(c) != 2 {
		t.Errorf("claiming the scans after the upgrade: %d %v", len(c), err)
	}
	if c, err := d.ClaimASMWork(ctx, run, workTestRev, 10); err != nil || len(c) != 3 {
		t.Errorf("claiming the items of the release before 5021 after the upgrade: %d %v", len(c), err)
	}
	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The kind CHECK on its own: host_scan is accepted without endpoint fields and refused with them, every kind of 5017
// is still accepted, and an unknown kind is still refused.
func TestMigrationASMHostScanWorkConstraints(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "hostscancons").DSN)
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "cons")
	run, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: ASMRunRunning})
	if err != nil {
		t.Fatal(err)
	}
	if err := insertHostScanRow(d.DB, run.ID, sid, fmt.Sprintf("%064x", 1), "www.example.test"); err != nil {
		t.Errorf("a host_scan row was refused: %v", err)
	}
	ins := func(id int, kind, target, endpointKey, transport string) error {
		_, err := d.Exec(`INSERT INTO asm_discovery_work(run_id, item_id, schedule_id, kind, target, depth, endpoint_key, asset_key,
  transport, scope_revision, policy_revision, state, max_attempts) VALUES ($1, $2, $3, $4, $5, 2, $6, $6, $7, 'scope1', 'policy1', 'planned', 3)`,
			run.ID, fmt.Sprintf("%064x", id), sid, kind, target, endpointKey, transport)
		return err
	}
	hex := fmt.Sprintf("%064x", 7)
	for i, k := range []string{"seed_domain", "ct_names", "dns_resolve", "rdap_asn"} {
		if err := ins(10+i, k, "example.test", "", ""); err != nil {
			t.Errorf("a %s row was refused: %v", k, err)
		}
	}
	if err := ins(20, "endpoint_probe", "192.0.2.1:443", hex, "tcp"); err != nil {
		t.Errorf("an endpoint_probe row was refused: %v", err)
	}
	if err := ins(21, "host_scan", "192.0.2.1", hex, "tcp"); err == nil {
		t.Error("a host_scan row with endpoint fields was accepted")
	}
	if err := ins(22, "port_scan", "www.example.test", "", ""); err == nil {
		t.Error("an unknown kind was accepted")
	}
}
