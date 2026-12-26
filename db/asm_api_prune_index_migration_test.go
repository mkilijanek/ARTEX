package db

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5018 (the index of the operation-observation foreign key of asm_api_parameter_observations, issue #425) and
// its guarded drop recipe testdata/upgrade/rollback-drop-5018.sql. 5019 (the operation claims), 5020 (the legacy import),
// 5021 (the host-scan work kind), 5022 (the index order) and 5023 (the observation source key) are newer and their recipes run first; the recipes of every earlier migration refuse until
// 5018 is dropped. 5022 replaces the index of 5018 (issue #501), so the tests that check the index itself run on the
// migration set of the release before 5022 (release5018Migrations).

const (
	pruneIndexMigration        = "5018_asm_api_parameter_observation_fk_index.sql"
	rollbackDropPruneIndexFile = "rollback-drop-5018.sql"
	pruneIndexName             = "asm_api_parameter_observations_opobs_idx"
)

// pruneIndexColumns are the columns of the ON DELETE CASCADE foreign key of asm_api_parameter_observations to
// asm_api_operation_observations, in its order.
var pruneIndexColumns = []string{"schedule_id", "source_id", "revision_id", "operation_id"}

// release5018Migrations is the embedded set without 5022 (and 5023, which is newer): the schema in which the index of
// 5018 exists.
func release5018Migrations(t *testing.T) fstest.MapFS {
	t.Helper()
	return migrationSet(t, fstest.MapFS{indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})
}

// dropPruneIndexMigrationIfRecorded runs the recipe of 5018 when the ledger has it, after the recipes of 5023, 5022, 5021,
// 5020 and 5019 (which are newer and run first, newest first).
func dropPruneIndexMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropOperationClaimsMigrationIfRecorded(t, d) // runs the 5023, 5022, 5021 and 5020 recipes first
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5018`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropPruneIndexFile); err != nil {
		t.Fatalf("the 5018 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// requirePruneIndex fails unless the index is present, valid and ready on exactly the foreign-key columns in order
// (present true), or unless it is absent (present false).
func requirePruneIndex(t *testing.T, label string, q *sql.DB, present bool) {
	t.Helper()
	var valid, ready, unique bool
	var cols, table string
	err := q.QueryRow(`SELECT i.indisvalid, i.indisready, i.indisunique, c.relname,
  (SELECT string_agg(a.attname, ',' ORDER BY k.ord) FROM unnest(i.indkey) WITH ORDINALITY k(attnum, ord)
     JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum)
FROM pg_index i JOIN pg_class x ON x.oid = i.indexrelid JOIN pg_class c ON c.oid = i.indrelid
WHERE x.relname = $1 AND x.relnamespace = 'public'::regnamespace`, pruneIndexName).Scan(&valid, &ready, &unique, &table, &cols)
	switch {
	case !present && err == sql.ErrNoRows:
		return
	case !present && err == nil:
		t.Fatalf("%s: %s still exists", label, pruneIndexName)
	case err != nil:
		t.Fatalf("%s: %s: %v", label, pruneIndexName, err)
	}
	if !valid || !ready || unique || table != "asm_api_parameter_observations" || cols != strings.Join(pruneIndexColumns, ",") {
		t.Fatalf("%s: %s valid=%v ready=%v unique=%v on %s (%s), want a valid, ready, non-unique index on asm_api_parameter_observations (%s)",
			label, pruneIndexName, valid, ready, unique, table, cols, strings.Join(pruneIndexColumns, ","))
	}
}

// The index covers the foreign key it is for: the key's columns in the catalog are the index columns, in order. If 5012
// ever changes that key, this fails instead of leaving an index that no cascade uses.
func TestMigrationAPIPruneIndexMatchesTheForeignKey(t *testing.T) {
	tmp := migrationTemp(t, "pruneidxfk")
	startMigrated(t, tmp, release5018Migrations(t))
	conn := tmp.Conn(t)
	requirePruneIndex(t, "after a start", conn, true)
	var cols string
	if err := conn.QueryRow(`SELECT string_agg(a.attname, ',' ORDER BY k.ord)
FROM pg_constraint c, unnest(c.conkey) WITH ORDINALITY k(attnum, ord), pg_attribute a
WHERE c.conrelid = 'asm_api_parameter_observations'::regclass AND c.confrelid = 'asm_api_operation_observations'::regclass
  AND c.contype = 'f' AND a.attrelid = c.conrelid AND a.attnum = k.attnum
GROUP BY c.oid`).Scan(&cols); err != nil {
		t.Fatal(err)
	}
	if cols != strings.Join(pruneIndexColumns, ",") {
		t.Fatalf("the cascade key is (%s), the index (%s)", cols, strings.Join(pruneIndexColumns, ","))
	}
}

// A binary that does not ship 5018 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5021,
// leaving the index and the ledger as they are (on the schema of the release before 5022, which still has the index).
func TestMigrationAPIPruneIndexOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "pruneidxolder")
	release := release5018Migrations(t)
	startMigrated(t, tmp, release)
	older := migrationSet(t, fstest.MapFS{pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5018", pruneIndexMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5021")
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	requirePruneIndex(t, "after the older binary start", conn, true)
	if got := ledgerVersions(readLedger(t, conn)); got[len(got)-1] != 5021 {
		t.Errorf("the ledger after the older binary start ends with %d, want 5021 (%v)", got[len(got)-1], got)
	}
}

// The guarded drop removes the index and the ledger row, only when 5018 is the newest fork migration under its shipped
// name; every row of the API inventory stays; every earlier recipe refuses until it ran; the next start applies it again.
func TestMigrationAPIPruneIndexDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "pruneidxdrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	sid := apiTestSchedule(t, d, "drop")
	for _, rev := range []string{"r1", "r2"} {
		if _, err := d.IngestAPIRevision(ctx, apiTestRevision(sid, "src", rev, "complete", "specification", 3)); err != nil {
			t.Fatal(err)
		}
	}
	counts := func() []int {
		var out []int
		for _, tbl := range apiInventoryTables {
			out = append(out, apiCount(t, d, tbl, sid))
		}
		return out
	}
	rows := counts()
	if rows[slices.Index(apiInventoryTables, "asm_api_parameter_observations")] == 0 {
		t.Fatal("the fixture stored no parameter observation")
	}

	// 5019, 5020, 5021, 5022 and 5023 are newer than 5018: their recipes run first and the 5018 recipe refuses while any is on record.
	requireGuardRefusal(t, "5018 with 5019, 5020, 5021, 5022 and 5023 on record", rollbackRunScript(t, d.DB, rollbackDropPruneIndexFile), "5018 is not the newest fork migration")
	dropOperationClaimsMigrationIfRecorded(t, d)

	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5018 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropPruneIndexFile), "5018 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5018_renamed.sql' WHERE version = 5018`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5018 under another name", rollbackRunScript(t, d.DB, rollbackDropPruneIndexFile), "5018 is recorded under another name")
	requirePruneIndex(t, "after the refusal under another name", d.DB, true)
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5018`, pruneIndexMigration); err != nil {
		t.Fatal(err)
	}

	requireGuardRefusal(t, "the 5017 recipe before 5018", rollbackRunScript(t, d.DB, rollbackDropDiscoveryWorkFile), "5017 is not the newest fork migration")
	requireGuardRefusal(t, "the 5016 recipe before 5018", rollbackRunScript(t, d.DB, rollbackDropRunCoverageFile), "5016 is not the newest fork migration")
	requireGuardRefusal(t, "the 5015 recipe before 5018", rollbackRunScript(t, d.DB, rollbackDropAssetInventoryFile), "5015 is not the newest fork migration")
	requireGuardRefusal(t, "the 5014 recipe before 5018", rollbackRunScript(t, d.DB, rollbackDropPartialReasonFile), "5014 is not the newest fork migration")
	requireGuardRefusal(t, "the 5013 recipe before 5018", rollbackRunScript(t, d.DB, rollbackDropSchemaClaimsFile), "5013 is not the newest fork migration")
	requireGuardRefusal(t, "the 5012 recipe before 5018", rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile), "5012 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropPruneIndexFile); err != nil {
		t.Fatalf("the 5018 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	requirePruneIndex(t, "after the recipe", d.DB, false)
	if got := counts(); !slices.Equal(got, rows) {
		t.Errorf("the recipe changed the API inventory rows: %v -> %v (%v)", rows, got, apiInventoryTables)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5018`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5018 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropPruneIndexFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5018")
	}
	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	// The start applies 5018 again and then 5022, which replaces its index (and 5023).
	requirePruneIndex(t, "after the start that follows the recipe", d2.DB, false)
	requireIndexOrderIndex(t, "after the start that follows the recipe", d2.DB, true)

	// Without either index the prune still works (it is only slower): the data path does not depend on them. The check
	// runs on the full schema with only the index dropped, because the prune of this binary also uses the tables of 5019,
	// which the recipe of 5018 needs dropped first. The index is rebuilt afterwards.
	if _, err := d2.ExecContext(ctx, `DROP INDEX `+indexOrderIndexName); err != nil {
		t.Fatal(err)
	}
	requireIndexOrderIndex(t, "after dropping the index alone", d2.DB, false)
	if _, err := d2.PruneAPISourceRevisions(ctx, sid, "src", 1); err != nil {
		t.Errorf("prune without the index: %v", err)
	}
	if _, err := d2.ExecContext(ctx, `CREATE INDEX `+indexOrderIndexName+` ON asm_api_parameter_observations (`+strings.Join(indexOrderColumns, ", ")+`)`); err != nil {
		t.Fatal(err)
	}
	requireIndexOrderIndex(t, "after the rebuild", d2.DB, true)
}

// Upgrade from the release before 5018: the stored API inventory stays row for row, the index is built over it, a prune
// afterwards removes exactly the details of the revisions past the retention, and a second start changes nothing.
func TestMigrationAPIPruneIndexUpgradeKeepsRowsAndPrunes(t *testing.T) {
	tmp := migrationTemp(t, "pruneidxupg")
	startMigrated(t, tmp, migrationSet(t, fstest.MapFS{pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}))
	conn := tmp.Conn(t)
	requirePruneIndex(t, "before the upgrade", conn, false)
	d := openWithoutMigrating(t, tmp)
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "upg")
	other := apiTestSchedule(t, d, "upg-other")
	for _, rev := range []string{"r1", "r2", "r3"} {
		if _, err := d.IngestAPIRevision(ctx, apiTestRevision(sid, "src", rev, "complete", "specification", 4)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(other, "src", "r1", "complete", "specification", 4)); err != nil {
		t.Fatal(err)
	}
	before := map[string][2]int{}
	for _, tbl := range apiInventoryTables {
		before[tbl] = [2]int{apiCount(t, d, tbl, sid), apiCount(t, d, tbl, other)}
	}

	release := release5018Migrations(t)
	startMigrated(t, tmp, release)
	requirePruneIndex(t, "after the upgrade", conn, true)
	for _, tbl := range apiInventoryTables {
		if got := [2]int{apiCount(t, d, tbl, sid), apiCount(t, d, tbl, other)}; got != before[tbl] {
			t.Errorf("%s: %v rows after the upgrade, want %v", tbl, got, before[tbl])
		}
	}

	// Keep the newest revision only: the parameter observations of r1 and r2 go with their operation observations,
	// those of r3 and of the other schedule stay.
	if n, err := d.PruneAPISourceRevisions(ctx, sid, "src", 1); err != nil || n != 2 {
		t.Fatalf("prune = %d, %v; want the details of 2 revisions removed", n, err)
	}
	perRevision := func(s int64, rev string) int {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM asm_api_parameter_observations WHERE schedule_id = $1 AND source_id = 'src' AND revision_id = $2`, s, rev).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if perRevision(sid, "r1") != 0 || perRevision(sid, "r2") != 0 || perRevision(sid, "r3") == 0 || perRevision(other, "r1") == 0 {
		t.Errorf("parameter observations after the prune: r1 %d, r2 %d, r3 %d, other schedule %d",
			perRevision(sid, "r1"), perRevision(sid, "r2"), perRevision(sid, "r3"), perRevision(other, "r1"))
	}
	if got := apiCount(t, d, "asm_api_source_revisions", sid); got != before["asm_api_source_revisions"][0] {
		t.Errorf("the revision ledger has %d rows after the prune, want the %d it had", got, before["asm_api_source_revisions"][0])
	}

	startMigrated(t, tmp, release)
	requirePruneIndex(t, "after the second start", conn, true)
}

// openWithoutMigrating wraps a connection to the temporary database without running any migration, so the fixture is
// written on the schema the release before 5018 left (the ingest code it shares with this release does not use 5018).
func openWithoutMigrating(t *testing.T, tmp *dbtest.Temp) *DB {
	t.Helper()
	return &DB{DB: tmp.Conn(t)}
}
