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

// Migration 5022 (the index of asm_api_parameter_observations reordered so that the claims foreign key check cannot pick
// it, issue #501) and its guarded drop recipe testdata/upgrade/rollback-drop-5022.sql. 5023 (the observation source
// key) is newer and its recipe runs first; the recipes of every earlier migration (5021 first) refuse until 5022 is
// dropped. 5022 is the next number after 5021 (ADR 0022 C10).

const (
	indexOrderMigration        = "5022_asm_api_parameter_observation_index_order.sql"
	rollbackDropIndexOrderFile = "rollback-drop-5022.sql"
	indexOrderIndexName        = "asm_api_parameter_observations_op_rev_idx"
)

// indexOrderColumns are the columns of the 5022 index: the four columns of the ON DELETE CASCADE foreign key to
// asm_api_operation_observations with operation_id second, so that only schedule_id is a leading column of the primary
// key lookup of the claims foreign key check.
var indexOrderColumns = []string{"schedule_id", "operation_id", "source_id", "revision_id"}

// dropIndexOrderMigrationIfRecorded runs the recipe of 5022 when the ledger has it, after the recipe of 5023 (which is
// newer and runs first).
func dropIndexOrderMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropSourceKeyMigrationIfRecorded(t, d)
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5022`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropIndexOrderFile); err != nil {
		t.Fatalf("the 5022 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// requireIndexOrderIndex fails unless the 5022 index is present, valid and ready on exactly indexOrderColumns in order
// (present true), or unless it is absent (present false).
func requireIndexOrderIndex(t *testing.T, label string, q *sql.DB, present bool) {
	t.Helper()
	var valid, ready, unique bool
	var cols, table string
	err := q.QueryRow(`SELECT i.indisvalid, i.indisready, i.indisunique, c.relname,
  (SELECT string_agg(a.attname, ',' ORDER BY k.ord) FROM unnest(i.indkey) WITH ORDINALITY k(attnum, ord)
     JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum)
FROM pg_index i JOIN pg_class x ON x.oid = i.indexrelid JOIN pg_class c ON c.oid = i.indrelid
WHERE x.relname = $1 AND x.relnamespace = 'public'::regnamespace`, indexOrderIndexName).Scan(&valid, &ready, &unique, &table, &cols)
	switch {
	case !present && err == sql.ErrNoRows:
		return
	case !present && err == nil:
		t.Fatalf("%s: %s still exists", label, indexOrderIndexName)
	case err != nil:
		t.Fatalf("%s: %s: %v", label, indexOrderIndexName, err)
	}
	if !valid || !ready || unique || table != "asm_api_parameter_observations" || cols != strings.Join(indexOrderColumns, ",") {
		t.Fatalf("%s: %s valid=%v ready=%v unique=%v on %s (%s), want a valid, ready, non-unique index on asm_api_parameter_observations (%s)",
			label, indexOrderIndexName, valid, ready, unique, table, cols, strings.Join(indexOrderColumns, ","))
	}
}

// The 5022 index replaces the 5018 index and still covers the cascade key: its columns are the key's columns (as a set,
// all bound by equality in the cascade lookup), and the 5018 index is gone. If 5012 ever changes that key, this fails
// instead of leaving an index that no cascade uses.
func TestMigrationAPIIndexOrderReplacesThePruneIndex(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "idxorderfk").DSN)
	requireIndexOrderIndex(t, "after a start", d.DB, true)
	requirePruneIndex(t, "after a start", d.DB, false)
	var cols string
	if err := d.QueryRow(`SELECT string_agg(a.attname, ',' ORDER BY a.attname)
FROM pg_constraint c, unnest(c.conkey) k(attnum), pg_attribute a
WHERE c.conrelid = 'asm_api_parameter_observations'::regclass AND c.confrelid = 'asm_api_operation_observations'::regclass
  AND c.contype = 'f' AND a.attrelid = c.conrelid AND a.attnum = k.attnum
GROUP BY c.oid`).Scan(&cols); err != nil {
		t.Fatal(err)
	}
	want := slices.Clone(indexOrderColumns)
	slices.Sort(want)
	if cols != strings.Join(want, ",") {
		t.Fatalf("the cascade key is (%s), the index (%s)", cols, strings.Join(indexOrderColumns, ","))
	}
	// The claims foreign key check must not share a prefix longer than schedule_id with it: that is the property #501
	// needs. Its key is the primary key of the table.
	var pk string
	if err := d.QueryRow(`SELECT string_agg(a.attname, ',' ORDER BY k.ord)
FROM pg_index i, unnest(i.indkey) WITH ORDINALITY k(attnum, ord), pg_attribute a
WHERE i.indrelid = 'asm_api_parameter_observations'::regclass AND i.indisprimary AND a.attrelid = i.indrelid AND a.attnum = k.attnum`).Scan(&pk); err != nil {
		t.Fatal(err)
	}
	if p := strings.Split(pk, ","); len(p) < 2 || p[0] != indexOrderColumns[0] || p[1] == indexOrderColumns[1] {
		t.Fatalf("the primary key (%s) and the index (%s) share more than schedule_id as a prefix", pk, strings.Join(indexOrderColumns, ","))
	}
}

// A binary that does not ship 5022 (nor 5023) refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5023,
// leaving the index and the ledger as they are.
func TestMigrationAPIIndexOrderOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "idxorderolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5022", indexOrderMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026")
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	requireIndexOrderIndex(t, "after the older binary start", conn, true)
	requirePruneIndex(t, "after the older binary start", conn, false)
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop restores the schema of 5021 (the 5018 index back, the 5022 index gone) and removes the ledger row,
// only when 5022 is the newest fork migration under its shipped name; every row of the API inventory stays; every
// earlier recipe refuses until it ran; the next start applies it again.
func TestMigrationAPIIndexOrderDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "idxorderdrop")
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

	// 5023 is newer than 5022: its recipe runs first and the 5022 recipe refuses while 5023 is on record.
	requireGuardRefusal(t, "5022 with 5023 on record", rollbackRunScript(t, d.DB, rollbackDropIndexOrderFile), "5022 is not the newest fork migration")
	dropSourceKeyMigrationIfRecorded(t, d)

	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5022 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropIndexOrderFile), "5022 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5022_renamed.sql' WHERE version = 5022`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5022 under another name", rollbackRunScript(t, d.DB, rollbackDropIndexOrderFile), "5022 is recorded under another name")
	requireIndexOrderIndex(t, "after the refusal under another name", d.DB, true)
	requirePruneIndex(t, "after the refusal under another name", d.DB, false)
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5022`, indexOrderMigration); err != nil {
		t.Fatal(err)
	}

	requireGuardRefusal(t, "the 5021 recipe before 5022", rollbackRunScript(t, d.DB, rollbackDropHostScanFile), "5021 is not the newest fork migration")
	requireGuardRefusal(t, "the 5020 recipe before 5022", rollbackRunScript(t, d.DB, rollbackDropLegacyImportFile), "5020 is not the newest fork migration")
	requireGuardRefusal(t, "the 5019 recipe before 5022", rollbackRunScript(t, d.DB, rollbackDropOperationClaimsFile), "5019 is not the newest fork migration")
	requireGuardRefusal(t, "the 5018 recipe before 5022", rollbackRunScript(t, d.DB, rollbackDropPruneIndexFile), "5018 is not the newest fork migration")
	requireGuardRefusal(t, "the 5012 recipe before 5022", rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile), "5012 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropIndexOrderFile); err != nil {
		t.Fatalf("the 5022 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	requireIndexOrderIndex(t, "after the recipe", d.DB, false)
	requirePruneIndex(t, "after the recipe", d.DB, true)
	if got := counts(); !slices.Equal(got, rows) {
		t.Errorf("the recipe changed the API inventory rows: %v -> %v (%v)", rows, got, apiInventoryTables)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5022`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5022 is still there (%d, %v)", n, err)
	}
	if got := ledgerVersions(readLedger(t, d.DB)); got[len(got)-1] != 5021 {
		t.Errorf("the ledger after the recipe ends with %d, want 5021", got[len(got)-1])
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropIndexOrderFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5022")
	}
	// With 5022 dropped the recipe of 5021 is the next one and runs.
	if err := rollbackRunScript(t, d.DB, rollbackDropHostScanFile); err != nil {
		t.Fatalf("the 5021 drop after the 5022 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	requireIndexOrderIndex(t, "after the start that follows the recipe", d2.DB, true)
	requirePruneIndex(t, "after the start that follows the recipe", d2.DB, false)
	if got := counts(); !slices.Equal(got, rows) {
		t.Errorf("the re-upgrade changed the API inventory rows: %v -> %v (%v)", rows, got, apiInventoryTables)
	}
}

// Upgrade from the release before 5022 (the 5018 index in place): the stored API inventory stays row for row, the index
// is replaced, a prune afterwards removes exactly the details of the revisions past the retention, and a second start
// changes nothing.
func TestMigrationAPIIndexOrderUpgradeKeepsRowsAndPrunes(t *testing.T) {
	tmp := migrationTemp(t, "idxorderupg")
	startMigrated(t, tmp, migrationSet(t, fstest.MapFS{indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}))
	conn := tmp.Conn(t)
	requirePruneIndex(t, "before the upgrade", conn, true)
	requireIndexOrderIndex(t, "before the upgrade", conn, false)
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

	startMigrated(t, tmp, embeddedMigrations())
	requireIndexOrderIndex(t, "after the upgrade", conn, true)
	requirePruneIndex(t, "after the upgrade", conn, false)
	requireEmbeddedLedger(t, readLedger(t, conn))
	for _, tbl := range apiInventoryTables {
		if got := [2]int{apiCount(t, d, tbl, sid), apiCount(t, d, tbl, other)}; got != before[tbl] {
			t.Errorf("%s: %v rows after the upgrade, want %v", tbl, got, before[tbl])
		}
	}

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

	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, conn))
	requireIndexOrderIndex(t, "after the second start", conn, true)
}

// The property #501 needs, on a table that has never been analyzed: the generic plan of the claims foreign key check
// looks the parameter up by an index condition on parameter_id instead of filtering it out of a whole revision, and the
// cascade lookup of the prune uses an index on all four of its columns. On the schema before 5022 the check used the 5018
// index and filtered parameter_id (TestAPIInventoryFirstImportFKPlan measures the cost at the maximum size).
func TestMigrationAPIIndexOrderClaimsCheckPlanWithoutStatistics(t *testing.T) {
	d := apiTestDB(t, "idxorderplan")
	if _, err := d.Exec(`ALTER TABLE asm_api_parameter_observations SET (autovacuum_enabled = false)`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "plan")
	in := apiFKPlanImportRevision(sid, "import", "r1", 0, 200, 10)
	if _, err := d.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	if st := apiFKTableStats(t, d); st["pg_stats_columns"] != 0 {
		t.Fatalf("the table has statistics (%v); the test needs a table that was never analyzed", st)
	}
	check := apiFKPlan(t, d, apiFKCheckSQL, sid, "import", "r1", "parameter_id")
	if err := apiFKCheckPlanOK(check); err != nil {
		t.Errorf("claims foreign key check: %v\n%s", err, strings.Join(check, "\n"))
	}
	cascade := apiFKPlan(t, d, apiFKCascadeSQL, sid, "import", "r1", "operation_id")
	if got := apiFKPlanIndex(cascade); got != indexOrderIndexName {
		t.Errorf("the cascade lookup uses %q, want %s\n%s", got, indexOrderIndexName, strings.Join(cascade, "\n"))
	}
}
