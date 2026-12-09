package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5006 (who decided an approval, issue #9, ADR 0017 phase A0) and its guarded drop recipe
// testdata/upgrade/rollback-drop-5006.sql. A database this release started has 5006 as its newest fork migration, so the
// recipes of every earlier migration refuse it until 5006 is dropped.

const (
	interceptActorMigration        = "5006_intercept_decision_actor.sql"
	rollbackDropInterceptActorFile = "rollback-drop-5006.sql"
)

var interceptActorColumns = []string{"decided_via", "approver_ref"}

func interceptActorColumnExists(t *testing.T, d *DB, column string) bool {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema()
		AND table_name = 'intercept_pending' AND column_name = $1`, column).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// dropInterceptActorMigrationIfRecorded runs the recipe of 5006 when the ledger has it. The recipes of the older
// migrations refuse a ledger whose newest fork migration is 5006, so a test of one of them starts here.
func dropInterceptActorMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropUsersMigrationIfRecorded(t, d) // 5008 and 5007 are newer and their recipes have to run first
	dropAsmMigrationIfRecorded(t, d)
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5006`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropInterceptActorFile); err != nil {
		t.Fatalf("the 5006 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// isInterceptActorLine reports whether a reference catalog line is one of the two columns that migration 5006 adds.
func isInterceptActorLine(l string) bool {
	if !strings.Contains(l, "intercept_pending") {
		return false
	}
	for _, c := range interceptActorColumns {
		if strings.Contains(l, c) {
			return true
		}
	}
	return false
}

// referenceWithoutInterceptActor removes the catalog lines of the two columns that migration 5006 adds.
func referenceWithoutInterceptActor(lines []string) []string {
	var out []string
	for _, l := range lines {
		if !isInterceptActorLine(l) {
			out = append(out, l)
		}
	}
	return out
}

// A binary that does not ship 5006 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5006,
// leaving the columns and the ledger as they are.
func TestMigrationInterceptActorOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "iaolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{interceptActorMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5006", interceptActorMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5006")
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	for _, c := range interceptActorColumns {
		var n int
		if err := conn.QueryRow(`SELECT count(*) FROM information_schema.columns WHERE table_name = 'intercept_pending' AND column_name = $1`, c).Scan(&n); err != nil || n != 1 {
			t.Errorf("the older binary start removed intercept_pending.%s (%d, %v)", c, n, err)
		}
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop removes the columns and the ledger row, only when 5006 is the newest fork migration under its shipped
// name; the next start applies it again. A decision made before the drop keeps its status.
func TestMigrationInterceptActorDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "iadrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)

	var pendingID int64
	if err := d.QueryRow(`INSERT INTO intercept_pending(tool_name, status, decided_via, approver_ref)
		VALUES ('Write', 'allowed', 'chat:signal', '0123456789abcdef0123456789abcdef') RETURNING id`).Scan(&pendingID); err != nil {
		t.Fatal(err)
	}

	// The newer 5007 on record: the recipe refuses until 5007 is dropped.
	requireGuardRefusal(t, "5006 before 5007", rollbackRunScript(t, d.DB, rollbackDropInterceptActorFile), "5006 is not the newest fork migration")
	dropUsersMigrationIfRecorded(t, d)
	dropAsmMigrationIfRecorded(t, d)

	// A newer fork migration on record: the recipe raises and changes nothing.
	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5006 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropInterceptActorFile), "5006 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	// Recorded under another name: refused.
	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5006_renamed.sql' WHERE version = 5006`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5006 under another name", rollbackRunScript(t, d.DB, rollbackDropInterceptActorFile), "5006 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5006`, interceptActorMigration); err != nil {
		t.Fatal(err)
	}

	// The older recipes refuse while 5006 is on record.
	requireGuardRefusal(t, "the 5005 recipe before 5006", rollbackRunScript(t, d.DB, rollbackDropChatBridgesFile), "5005 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropInterceptActorFile); err != nil {
		t.Fatalf("the 5006 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	for _, c := range interceptActorColumns {
		if interceptActorColumnExists(t, d, c) {
			t.Errorf("the recipe left intercept_pending.%s", c)
		}
	}
	var status string
	if err := d.QueryRow(`SELECT status FROM intercept_pending WHERE id = $1`, pendingID).Scan(&status); err != nil || status != "allowed" {
		t.Errorf("the decision row after the recipe: status %q, err %v", status, err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5006`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5006 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropInterceptActorFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5006")
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	for _, c := range interceptActorColumns {
		if !interceptActorColumnExists(t, d2, c) {
			t.Errorf("the start after the recipe did not re-create intercept_pending.%s", c)
		}
	}
}
