package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5011 (the Benchmark Center tables, issue #251, ADR 0019) and its guarded drop recipe
// testdata/upgrade/rollback-drop-5011.sql. A database this release started has 5011 as its newest fork migration, so
// the recipes of every earlier migration refuse it until 5011 is dropped.

const (
	benchmarkMigration        = "5011_benchmark_center.sql"
	rollbackDropBenchmarkFile = "rollback-drop-5011.sql"
	noBenchmark               = "the releases of every shape predate migration 5011; the first start creates the table, which holds no row"
)

var benchmarkTables = []string{"benchmark_runs", "benchmark_case_results", "benchmark_samples", "benchmark_baselines"}

// isBenchmarkLine reports whether a reference catalog line belongs to an object of migration 5011: every table,
// constraint, index and sequence of it carries "benchmark".
func isBenchmarkLine(l string) bool { return strings.Contains(l, "benchmark") }

// referenceWithoutBenchmark removes the lines of the objects that migration 5011 creates.
func referenceWithoutBenchmark(lines []string) []string {
	var out []string
	for _, l := range lines {
		if !isBenchmarkLine(l) {
			out = append(out, l)
		}
	}
	return out
}

// dropBenchmarkMigrationIfRecorded runs the recipe of 5011 when the ledger has it. The recipes of the older migrations
// refuse a ledger whose newest fork migration is 5011, so a test of one of them starts here.
func dropBenchmarkMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropAPIInventoryMigrationIfRecorded(t, d) // 5012 is newer still and its recipe runs first
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5011`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropBenchmarkFile); err != nil {
		t.Fatalf("the 5011 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// A binary that does not ship 5011 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5011,
// leaving the tables and the ledger as they are.
func TestMigrationBenchmarkOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "bencholder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{benchmarkMigration: nil, apiInventoryMigration: nil, schemaClaimsMigration: nil, partialReasonMigration: nil, assetInventoryMigration: nil, runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5011", benchmarkMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026")
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	for _, tbl := range benchmarkTables {
		if !migrationTableExists(t, conn, tbl) {
			t.Errorf("the older binary start removed %s", tbl)
		}
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop removes the tables and the ledger row, only when 5011 is the newest fork migration under its shipped
// name; other data stays; the next start applies it again.
func TestMigrationBenchmarkDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "benchdrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	if _, err := d.Exec(`INSERT INTO findings (vulnclass, severity, summary, evidence, worker) VALUES ('xss', 'low', 's', 'e', 'w')`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO benchmark_runs(id, idempotency_key, plan_version, plan_hash, plan)
		VALUES ('00000000-0000-4000-8000-000000000001', 'drop-key-0001', 1, repeat('a', 64), '{}')`); err != nil {
		t.Fatal(err)
	}

	// 5012 is newer than 5011: its recipe runs first and the 5011 recipe refuses while 5012 is on record.
	requireGuardRefusal(t, "5011 with 5012 on record", rollbackRunScript(t, d.DB, rollbackDropBenchmarkFile), "5011 is not the newest fork migration")
	dropAPIInventoryMigrationIfRecorded(t, d)
	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5011 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropBenchmarkFile), "5011 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5011_renamed.sql' WHERE version = 5011`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5011 under another name", rollbackRunScript(t, d.DB, rollbackDropBenchmarkFile), "5011 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5011`, benchmarkMigration); err != nil {
		t.Fatal(err)
	}

	requireGuardRefusal(t, "the 5010 recipe before 5011", rollbackRunScript(t, d.DB, rollbackDropAssigneeFile), "5010 is not the newest fork migration")
	requireGuardRefusal(t, "the 5009 recipe before 5011", rollbackRunScript(t, d.DB, rollbackDropChatBridgeApprovalsFile), "5009 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropBenchmarkFile); err != nil {
		t.Fatalf("the 5011 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	for _, tbl := range benchmarkTables {
		if migrationTableExists(t, d.DB, tbl) {
			t.Errorf("the recipe left %s", tbl)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM findings`).Scan(&n); err != nil || n != 1 {
		t.Errorf("findings has %d rows after the recipe (%v), want the 1 it had", n, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5011`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5011 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropBenchmarkFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5011")
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	for _, tbl := range benchmarkTables {
		if !migrationTableExists(t, d2.DB, tbl) {
			t.Errorf("the start after the recipe did not re-create %s", tbl)
		}
	}
}

// Upgrade from the release before 5011: the tables are created empty and a second start changes nothing.
func TestMigrationBenchmarkUpgradeCreatesEmptyTables(t *testing.T) {
	tmp := migrationTemp(t, "benchupg")
	startMigrated(t, tmp, migrationSet(t, fstest.MapFS{benchmarkMigration: nil, apiInventoryMigration: nil, schemaClaimsMigration: nil, partialReasonMigration: nil, assetInventoryMigration: nil, runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}))
	startMigrated(t, tmp, embeddedMigrations())
	conn := tmp.Conn(t)
	for _, tbl := range benchmarkTables {
		var n int
		if err := conn.QueryRow(`SELECT count(*) FROM ` + tbl).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s has %d rows after the upgrade (%v), want none", tbl, n, err)
		}
	}
	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The constraints that the store relies on exist: one active run, write-once samples, closed sets.
func TestMigrationBenchmarkConstraints(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "benchcons").DSN)
	ins := func(id, key, state string) error {
		_, err := d.Exec(`INSERT INTO benchmark_runs(id, idempotency_key, plan_version, plan_hash, plan, state) VALUES ($1, $2, 1, repeat('a', 64), '{}', $3)`, id, key, state)
		return err
	}
	if err := ins("00000000-0000-4000-8000-000000000001", "cons-key-0001", "running"); err != nil {
		t.Fatal(err)
	}
	if err := ins("00000000-0000-4000-8000-000000000002", "cons-key-0002", "queued"); err == nil {
		t.Error("a second active run was accepted")
	}
	if err := ins("00000000-0000-4000-8000-000000000003", "cons-key-0003", "completed"); err != nil {
		t.Errorf("a terminal run was refused: %v", err)
	}
	if err := ins("00000000-0000-4000-8000-000000000004", "cons-key-0004", "paused"); err == nil {
		t.Error("an unknown state was accepted")
	}
	if err := ins("00000000-0000-4000-8000-000000000005", "short", "completed"); err == nil {
		t.Error("a short idempotency key was accepted")
	}
	sample := `INSERT INTO benchmark_samples(run_id, case_id, repetition, metric, phase, status, source)
		VALUES ('00000000-0000-4000-8000-000000000003', 'A01', 1, 'm', 'measured', 'success', 'counted')`
	if _, err := d.Exec(sample); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(sample); err == nil {
		t.Error("a duplicate sample was accepted")
	}
	if _, err := d.Exec(`INSERT INTO benchmark_baselines(label, run_id) VALUES ('main', '00000000-0000-4000-8000-000000000003')`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM benchmark_runs WHERE id = '00000000-0000-4000-8000-000000000003'`); err == nil {
		t.Error("a run with a baseline label was deleted")
	}
}
