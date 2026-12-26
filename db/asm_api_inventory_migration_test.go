package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5012 (the ASM API inventory tables, issue #320) and its guarded drop recipe
// testdata/upgrade/rollback-drop-5012.sql. 5013 (the schema claims) to 5017 and 5019 are newer and their recipes run first
// (newest first); the recipes of every earlier migration refuse until 5012 is dropped.

const (
	apiInventoryMigration         = "5012_asm_api_inventory.sql"
	rollbackDropAPIInventoryFile  = "rollback-drop-5012.sql"
	noAPIInventory                = "the releases of every shape predate migration 5012; the first start creates the tables, which hold no row"
	apiInventoryObjectTokenPrefix = "asm_api_"
)

var apiInventoryTables = []string{
	"asm_api_origins", "asm_api_operations", "asm_api_parameters", "asm_api_sources", "asm_api_source_revisions",
	"asm_api_operation_observations", "asm_api_parameter_observations", "asm_api_revision_changes",
}

// isAPIInventoryLine reports whether a reference catalog line belongs to an object of migration 5012: every table,
// constraint, index of it carries "asm_api_".
func isAPIInventoryLine(l string) bool { return strings.Contains(l, apiInventoryObjectTokenPrefix) }

// dropAPIInventoryMigrationIfRecorded runs the recipe of 5012 when the ledger has it, after the recipes of 5019, 5017 and 5016 down
// to 5013 (newer; they run first, newest first).
func dropAPIInventoryMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropSchemaClaimsMigrationIfRecorded(t, d)
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5012`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile); err != nil {
		t.Fatalf("the 5012 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// A binary that does not ship 5012 (nor 5013 to 5015) refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5015,
// leaving the tables and the ledger as they are.
func TestMigrationAPIInventoryOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "apiinvolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{apiInventoryMigration: nil, schemaClaimsMigration: nil, partialReasonMigration: nil, assetInventoryMigration: nil, runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5012", apiInventoryMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026") // 5013 to 5024 are on record too
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	for _, tbl := range apiInventoryTables {
		if !migrationTableExists(t, conn, tbl) {
			t.Errorf("the older binary start removed %s", tbl)
		}
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop removes the tables, the index on asm_runs and the ledger row, only when 5012 is the newest fork
// migration under its shipped name; schedules, runs and other data stay; the next start applies it again.
func TestMigrationAPIInventoryDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "apiinvdrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	if _, err := d.Exec(`INSERT INTO findings (vulnclass, severity, summary, evidence, worker) VALUES ('xss', 'low', 's', 'e', 'w')`); err != nil {
		t.Fatal(err)
	}
	sid := apiTestSchedule(t, d, "drop")
	run, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: "queued"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(sid, "src", "r1", "complete", "specification", 1)); err != nil {
		t.Fatal(err)
	}

	// 5013 is newer than 5012: its recipe runs first and the 5012 recipe refuses while 5013 is on record.
	requireGuardRefusal(t, "5012 with 5013 on record", rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile), "5012 is not the newest fork migration")
	dropSchemaClaimsMigrationIfRecorded(t, d)
	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5012 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile), "5012 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5012_renamed.sql' WHERE version = 5012`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5012 under another name", rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile), "5012 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5012`, apiInventoryMigration); err != nil {
		t.Fatal(err)
	}

	requireGuardRefusal(t, "the 5011 recipe before 5012", rollbackRunScript(t, d.DB, rollbackDropBenchmarkFile), "5011 is not the newest fork migration")
	requireGuardRefusal(t, "the 5010 recipe before 5012", rollbackRunScript(t, d.DB, rollbackDropAssigneeFile), "5010 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile); err != nil {
		t.Fatalf("the 5012 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	for _, tbl := range apiInventoryTables {
		if migrationTableExists(t, d.DB, tbl) {
			t.Errorf("the recipe left %s", tbl)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM pg_indexes WHERE indexname = 'asm_api_runs_scope_uq'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the recipe left the index on asm_runs (%d, %v)", n, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM findings`).Scan(&n); err != nil || n != 1 {
		t.Errorf("findings has %d rows after the recipe (%v), want the 1 it had", n, err)
	}
	if got, err := d.GetASMRun(ctx, run.ID); err != nil || got.ScheduleID != sid {
		t.Errorf("the run is gone or changed after the recipe: %v", err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5012`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5012 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5012")
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	for _, tbl := range apiInventoryTables {
		if !migrationTableExists(t, d2.DB, tbl) {
			t.Errorf("the start after the recipe did not re-create %s", tbl)
		}
	}
}
