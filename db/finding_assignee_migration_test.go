package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5010 (the finding assignee column, its partial index and the assignment audit table, issue #78,
// docs/design-analyst-accounts.md section 5) and its guarded drop recipe testdata/upgrade/rollback-drop-5010.sql. A
// database this release started has 5010 as its newest fork migration, so the recipes of every earlier migration refuse it
// until 5010 is dropped.

const (
	assigneeMigration         = "5010_finding_assignee.sql"
	rollbackDropAssigneeFile  = "rollback-drop-5010.sql"
	noAssignee                = "the releases of every shape predate migration 5010; the first start creates the table and adds the column to findings"
	assigneeEventsTableName   = "finding_assignment_events"
	assigneeEventsTableTokens = "finding_assignment_events"
)

// isAssigneeLine reports whether a reference catalog line belongs to an object of migration 5010: the findings column and
// its foreign key and partial index (every one carries "assignee"), and the audit table with its columns, constraints,
// index and sequence (every one carries the table name).
func isAssigneeLine(l string) bool {
	return strings.Contains(l, "assignee") || strings.Contains(l, assigneeEventsTableTokens)
}

// referenceWithoutAssignee removes the lines of the objects that migration 5010 creates.
func referenceWithoutAssignee(lines []string) []string {
	var out []string
	for _, l := range lines {
		if !isAssigneeLine(l) {
			out = append(out, l)
		}
	}
	return out
}

// dropAssigneeMigrationIfRecorded runs the recipe of 5010 when the ledger has it. The recipes of the older migrations refuse
// a ledger whose newest fork migration is 5010, so a test of one of them starts here.
func dropAssigneeMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropBenchmarkMigrationIfRecorded(t, d) // 5011 is newer still and its recipe runs first
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5010`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropAssigneeFile); err != nil {
		t.Fatalf("the 5010 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

func columnExists(t *testing.T, d *DB, table, column string) bool {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2`, table, column).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// A binary that does not ship 5010 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5011 (5011 is on record too),
// leaving the column, the table and the ledger as they are.
func TestMigrationFindingAssigneeOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "assigneeolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{assigneeMigration: nil, benchmarkMigration: nil, apiInventoryMigration: nil, schemaClaimsMigration: nil, partialReasonMigration: nil, assetInventoryMigration: nil, runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5010", assigneeMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026")
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	if !migrationTableExists(t, conn, assigneeEventsTableName) {
		t.Error("the older binary start removed the audit table")
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop removes the column, the index, the table and the ledger row, only when 5010 is the newest fork migration
// under its shipped name; findings stay; the next start applies it again.
func TestMigrationFindingAssigneeDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "assigneedrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	// 5011 is newer than 5010: its recipe runs first and the 5010 recipe refuses while 5011 is on record.
	requireGuardRefusal(t, "5010 with 5011 on record", rollbackRunScript(t, d.DB, rollbackDropAssigneeFile), "5010 is not the newest fork migration")
	dropBenchmarkMigrationIfRecorded(t, d)
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	if _, err := d.Exec(`INSERT INTO findings (vulnclass, severity, summary, evidence, worker) VALUES ('xss', 'low', 's', 'e', 'w')`); err != nil {
		t.Fatal(err)
	}

	// A newer fork migration on record: the recipe raises and changes nothing.
	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5010 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropAssigneeFile), "5010 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	// Recorded under another name: refused.
	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5010_renamed.sql' WHERE version = 5010`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5010 under another name", rollbackRunScript(t, d.DB, rollbackDropAssigneeFile), "5010 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5010`, assigneeMigration); err != nil {
		t.Fatal(err)
	}

	// The older recipes refuse while 5010 is on record.
	requireGuardRefusal(t, "the 5009 recipe before 5010", rollbackRunScript(t, d.DB, rollbackDropChatBridgeApprovalsFile), "5009 is not the newest fork migration")
	requireGuardRefusal(t, "the 5008 recipe before 5010", rollbackRunScript(t, d.DB, rollbackDropUsersFile), "5008 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropAssigneeFile); err != nil {
		t.Fatalf("the 5010 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	if migrationTableExists(t, d.DB, assigneeEventsTableName) || columnExists(t, d, "findings", "assignee_id") {
		t.Error("the recipe left the audit table or the column")
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM findings`).Scan(&n); err != nil || n != 1 {
		t.Errorf("findings has %d rows after the recipe (%v), want the 1 it had", n, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5010`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5010 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropAssigneeFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5010")
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	if !migrationTableExists(t, d2.DB, assigneeEventsTableName) || !columnExists(t, d2, "findings", "assignee_id") {
		t.Error("the start after the recipe did not re-create the column and the table")
	}
}

// Upgrade from the release before 5010: findings that exist stay unassigned and unchanged, a second start changes nothing.
func TestMigrationFindingAssigneeExistingFindingsStayUnassigned(t *testing.T) {
	tmp := migrationTemp(t, "assigneeupg")
	startMigrated(t, tmp, migrationSet(t, fstest.MapFS{assigneeMigration: nil, benchmarkMigration: nil, apiInventoryMigration: nil, schemaClaimsMigration: nil, partialReasonMigration: nil, assetInventoryMigration: nil, runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}))
	conn := tmp.Conn(t)
	if _, err := conn.Exec(`INSERT INTO findings (vulnclass, severity, summary, evidence, worker) VALUES ('xss', 'high', 's', 'e', 'w'), ('sqli', 'low', 's2', 'e2', 'w')`); err != nil {
		t.Fatal(err)
	}
	startMigrated(t, tmp, embeddedMigrations())
	var total, unassigned int
	if err := conn.QueryRow(`SELECT count(*), count(*) FILTER (WHERE assignee_id IS NULL) FROM findings`).Scan(&total, &unassigned); err != nil || total != 2 || unassigned != 2 {
		t.Fatalf("after the upgrade: %d findings, %d unassigned (%v), want 2 and 2", total, unassigned, err)
	}
	var events int
	if err := conn.QueryRow(`SELECT count(*) FROM finding_assignment_events`).Scan(&events); err != nil || events != 0 {
		t.Errorf("the migration wrote %d audit rows (%v), want none", events, err)
	}
	startMigrated(t, tmp, embeddedMigrations())
	if err := conn.QueryRow(`SELECT count(*), count(*) FILTER (WHERE assignee_id IS NULL) FROM findings`).Scan(&total, &unassigned); err != nil || total != 2 || unassigned != 2 {
		t.Errorf("a second start changed findings: %d, %d (%v)", total, unassigned, err)
	}
}

// The objects' own constraints: the foreign key to users, the closed set of reasons, and the partial index.
func TestMigrationFindingAssigneeConstraints(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "assigneecons")
	d := startup(t, tmp.DSN)
	var fid, uid int64
	if err := d.QueryRow(`INSERT INTO findings (vulnclass, severity, summary, evidence, worker) VALUES ('x', 'low', 's', 'e', 'w') RETURNING id`).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO users (username, display_name, password_hash, role) VALUES ('analyst1', 'A', 'h', 'analyst') RETURNING id`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET assignee_id = 999999 WHERE id = $1`, fid); err == nil {
		t.Error("an assignee that is no account was accepted")
	}
	if _, err := d.Exec(`UPDATE findings SET assignee_id = $2 WHERE id = $1`, fid, uid); err != nil {
		t.Fatalf("an existing account was refused: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO finding_assignment_events (finding_id, actor_id, from_id, to_id, reason) VALUES ($1, $2, NULL, $2, 'transfer')`, fid, uid); err == nil {
		t.Error("a reason outside the set was accepted")
	}
	if _, err := d.Exec(`INSERT INTO finding_assignment_events (finding_id, actor_id, from_id, to_id, reason) VALUES ($1, $2, NULL, $2, 'assign')`, fid, uid); err != nil {
		t.Errorf("a valid audit row was refused: %v", err)
	}
	var def string
	if err := d.QueryRow(`SELECT indexdef FROM pg_indexes WHERE indexname = 'idx_findings_assignee'`).Scan(&def); err != nil || !strings.Contains(def, "assignee_id IS NOT NULL") {
		t.Errorf("idx_findings_assignee is not the partial index: %q (%v)", def, err)
	}
}
