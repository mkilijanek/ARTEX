package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5007 (the ASM tables, issue #220, ADR 0018 phase 2) and its guarded drop recipe
// testdata/upgrade/rollback-drop-5007.sql. A database this release started has 5007 as its newest fork migration, so the
// recipes of every earlier migration refuse it until 5007 is dropped.

const (
	asmMigration         = "5007_asm_schedules.sql"
	rollbackDropAsmFile  = "rollback-drop-5007.sql"
	asmObjectTokenPrefix = "asm_"
)

var asmTables = []string{"asm_schedules", "asm_runs", "asm_run_artifacts"}

const noAsm = "the releases of every shape predate migration 5007; the first start creates the three ASM tables, which hold no row"

// isAsmLine reports whether a reference catalog line belongs to an object of migration 5007: every one names an asm_
// table, index or constraint.
func isAsmLine(l string) bool { return strings.Contains(l, asmObjectTokenPrefix) }

// referenceWithoutAsm removes the lines of the objects that migration 5007 creates.
func referenceWithoutAsm(lines []string) []string {
	var out []string
	for _, l := range lines {
		if !isAsmLine(l) {
			out = append(out, l)
		}
	}
	return out
}

// dropAsmMigrationIfRecorded runs the recipe of 5007 when the ledger has it. The recipes of the older migrations refuse a
// ledger whose newest fork migration is 5007, so a test of one of them starts here.
func dropAsmMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropUsersMigrationIfRecorded(t, d) // 5008 is newer still and its recipe runs first
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5007`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropAsmFile); err != nil {
		t.Fatalf("the 5007 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// A binary that does not ship 5007 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5007,
// leaving the tables and the ledger as they are.
func TestMigrationAsmOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "asmolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{asmMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5007", asmMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5007")
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	for _, name := range asmTables {
		if !migrationTableExists(t, conn, name) {
			t.Errorf("the older binary start removed %s", name)
		}
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop removes the tables and the ledger row, only when 5007 is the newest fork migration under its shipped
// name; the next start applies it again.
func TestMigrationAsmDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "asmdrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	dropUsersMigrationIfRecorded(t, d) // 5008 is newer: its recipe runs first (see users_migration_test.go)

	// A newer fork migration on record: the recipe raises and changes nothing.
	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5007 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropAsmFile), "5007 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	// Recorded under another name: refused.
	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5007_renamed.sql' WHERE version = 5007`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5007 under another name", rollbackRunScript(t, d.DB, rollbackDropAsmFile), "5007 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5007`, asmMigration); err != nil {
		t.Fatal(err)
	}

	// The older recipes refuse while 5007 is on record.
	requireGuardRefusal(t, "the 5006 recipe before 5007", rollbackRunScript(t, d.DB, rollbackDropInterceptActorFile), "5006 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropAsmFile); err != nil {
		t.Fatalf("the 5007 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	for _, name := range asmTables {
		if migrationTableExists(t, d.DB, name) {
			t.Errorf("the recipe left %s", name)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5007`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5007 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropAsmFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5007")
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	for _, name := range asmTables {
		if !migrationTableExists(t, d2.DB, name) {
			t.Errorf("the start after the recipe did not re-create %s", name)
		}
	}
}
