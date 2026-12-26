package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5019 (the ASM API operation claims, issue #442) and its guarded drop recipe
// testdata/upgrade/rollback-drop-5019.sql. 5019 is the next free number after 5018 (ADR 0022 C10) and the newest fork migration, so
// its recipe runs first and the recipes of every earlier migration refuse until 5019 is dropped.

const (
	operationClaimsMigration        = "5019_asm_api_operation_claims.sql"
	rollbackDropOperationClaimsFile = "rollback-drop-5019.sql"
	noOperationClaims               = "the releases of every shape predate migration 5019; the first start creates the tables, which hold no row"
)

var operationClaimsTables = []string{"asm_api_operation_claims", "asm_api_operation_claim_changes"}

// isOperationClaimsLine reports whether a reference catalog line belongs to an object of migration 5019: every table,
// constraint and index of it carries the name of its table.
func isOperationClaimsLine(l string) bool { return strings.Contains(l, "asm_api_operation_claim") }

// dropOperationClaimsMigrationIfRecorded runs the recipe of 5019 when the ledger has it, after the recipe of 5020 (which
// is newer and runs first).
func dropOperationClaimsMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropLegacyImportMigrationIfRecorded(t, d)
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5019`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropOperationClaimsFile); err != nil {
		t.Fatalf("the 5019 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// The predicate claims the lines of 5019, and those lines are exactly the objects of its two tables.
func TestMigrationAPIOperationClaimsCatalogLinesAreOwned(t *testing.T) {
	var mine int
	for _, l := range loadReference(t) {
		if !isOperationClaimsLine(l) {
			continue
		}
		mine++
		if !strings.Contains(l, operationClaimsTables[0]) && !strings.Contains(l, operationClaimsTables[1]) {
			t.Errorf("a line of 5019 names neither table: %s", l)
		}
	}
	if mine == 0 {
		t.Error("the reference has no line of migration 5019")
	}
}

// A binary that does not ship 5019 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5019,
// leaving the tables and the ledger as they are.
func TestMigrationAPIOperationClaimsOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "apiopclaimolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5019", operationClaimsMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026") // 5020, 5021, 5022, 5023 and 5024 are on record too
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	for _, tbl := range append(append(append([]string{}, operationClaimsTables...), schemaClaimsTables...), apiInventoryTables...) {
		if !migrationTableExists(t, conn, tbl) {
			t.Errorf("the older binary start removed %s", tbl)
		}
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop removes the two tables and the ledger row, only when 5019 is the newest fork migration under its
// shipped name; the API inventory and the schema claims (and the ledger row of a revision with operation claims) stay, so
// a replay of that revision is still a no-op; the next start applies 5019 again.
func TestMigrationAPIOperationClaimsDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "apiopclaimdrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	sid := apiTestSchedule(t, d, "drop")
	in := apiOpClaimRevision(sid, "src", "r1", "partial", 2, func(int) []string { return []string{asm.APIAuthHTTPBearer} },
		APIIngestClaim{Kind: "type", Value: "string", Confidence: "high"})
	if _, err := d.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}

	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5019 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropOperationClaimsFile), "5019 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	// 5020 is newer than 5019: the 5019 recipe refuses while it is on record, and runs after the 5020 recipe.
	requireGuardRefusal(t, "5019 with 5020 on record", rollbackRunScript(t, d.DB, rollbackDropOperationClaimsFile), "5019 is not the newest fork migration")
	dropLegacyImportMigrationIfRecorded(t, d)

	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5019_renamed.sql' WHERE version = 5019`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5019 under another name", rollbackRunScript(t, d.DB, rollbackDropOperationClaimsFile), "5019 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5019`, operationClaimsMigration); err != nil {
		t.Fatal(err)
	}

	requireGuardRefusal(t, "the 5018 recipe before 5019", rollbackRunScript(t, d.DB, rollbackDropPruneIndexFile), "5018 is not the newest fork migration")
	requireGuardRefusal(t, "the 5017 recipe before 5019", rollbackRunScript(t, d.DB, rollbackDropDiscoveryWorkFile), "5017 is not the newest fork migration")
	requireGuardRefusal(t, "the 5016 recipe before 5019", rollbackRunScript(t, d.DB, rollbackDropRunCoverageFile), "5016 is not the newest fork migration")
	requireGuardRefusal(t, "the 5015 recipe before 5019", rollbackRunScript(t, d.DB, rollbackDropAssetInventoryFile), "5015 is not the newest fork migration")
	requireGuardRefusal(t, "the 5013 recipe before 5019", rollbackRunScript(t, d.DB, rollbackDropSchemaClaimsFile), "5013 is not the newest fork migration")
	requireGuardRefusal(t, "the 5012 recipe before 5019", rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile), "5012 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropOperationClaimsFile); err != nil {
		t.Fatalf("the 5019 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	for _, tbl := range operationClaimsTables {
		if migrationTableExists(t, d.DB, tbl) {
			t.Errorf("the recipe left %s", tbl)
		}
	}
	for _, tbl := range append(append([]string{}, schemaClaimsTables...), apiInventoryTables...) {
		if !migrationTableExists(t, d.DB, tbl) {
			t.Errorf("the recipe removed %s", tbl)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM asm_api_schema_claims WHERE schedule_id = $1`, sid).Scan(&n); err != nil || n != 2 {
		t.Errorf("the schema claims after the recipe: %d (%v), want the 2 stored", n, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5019`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5019 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropOperationClaimsFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5019")
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	for _, tbl := range operationClaimsTables {
		if !migrationTableExists(t, d2.DB, tbl) {
			t.Errorf("the start after the recipe did not re-create %s", tbl)
		}
	}
	// The ledger row and its digest survived: the same revision with the same operation claims is an exact replay.
	if res, err := d2.IngestAPIRevision(ctx, in); err != nil || !res.Replay {
		t.Errorf("replay after the recipe: %+v, %v; want a no-op replay", res, err)
	}
}

// Upgrade from the release before 5019: revisions stored by that release (one without claims, one with schema claims)
// replay as no-ops after the upgrade (their v2 and v3 digests are unchanged), the new tables are empty, a new revision may
// carry operation claims, and a second start changes nothing.
func TestMigrationAPIOperationClaimsUpgradeKeepsStoredRevisionsReplayable(t *testing.T) {
	tmp := migrationTemp(t, "apiopclaimupg")
	prior := migrationSet(t, fstest.MapFS{operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})
	startMigrated(t, tmp, prior)
	conn := tmp.Conn(t)
	for _, tbl := range operationClaimsTables {
		if migrationTableExists(t, conn, tbl) {
			t.Fatalf("%s exists before the upgrade", tbl)
		}
	}
	if _, err := conn.Exec(`INSERT INTO asm_schedules(id, name, cron, window_start, window_end, scope, limits) VALUES ($1, 'prior', '0 3 * * *', '01:00', '05:00', '{}', '{}')`, apiGoldenSchedule); err != nil {
		t.Fatal(err)
	}
	plain := apiTestRevision(apiGoldenSchedule, "spec", "r1", "complete", "specification", 2)
	withClaims := apiClaimRevision(apiGoldenSchedule, "spec2", "c1", "partial", "specification", 2, APIIngestClaim{Kind: "type", Value: "string", Confidence: "high"})
	pre, err := openWithMigrations(tmp.DSN, prior)
	if err != nil {
		t.Fatalf("start of the release before 5019 failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	for _, in := range []APIRevisionInput{plain, withClaims} {
		if _, err := pre.IngestAPIRevision(context.Background(), in); err != nil {
			t.Fatalf("ingest on the release before 5019: %v", err)
		}
	}
	if err := pre.Close(); err != nil {
		t.Fatal(err)
	}
	requireAPIGoldenDigest(t, conn)
	var v3 string
	if err := conn.QueryRow(`SELECT digest FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = 'spec2'`, apiGoldenSchedule).Scan(&v3); err != nil {
		t.Fatal(err)
	}

	startMigrated(t, tmp, embeddedMigrations())
	for _, tbl := range operationClaimsTables {
		var n int
		if err := conn.QueryRow(`SELECT count(*) FROM ` + tbl).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s has %d rows after the upgrade (%v), want none", tbl, n, err)
		}
	}
	d := startup(t, tmp.DSN)
	for _, in := range []APIRevisionInput{plain, withClaims} {
		if res, err := d.IngestAPIRevision(context.Background(), in); err != nil || !res.Replay {
			t.Errorf("replay of %s after the upgrade: %+v, %v; want a no-op replay", in.RevisionID, res, err)
		}
	}
	requireAPIGoldenDigest(t, conn)
	var after string
	if err := conn.QueryRow(`SELECT digest FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = 'spec2'`, apiGoldenSchedule).Scan(&after); err != nil || after != v3 {
		t.Errorf("the v3 digest changed: %s -> %s (%v)", v3, after, err)
	}
	// A new revision of the same source may now carry operation claims. Its baseline has none, so no change is recorded.
	next := apiOpClaimRevision(apiGoldenSchedule, "spec2", "c2", "partial", 2, func(int) []string { return []string{asm.APIAuthNone} },
		APIIngestClaim{Kind: "type", Value: "string", Confidence: "high"})
	if res, err := d.IngestAPIRevision(context.Background(), next); err != nil || res.Replay || len(res.OperationClaimChanges) != 0 {
		t.Errorf("a revision with operation claims after the upgrade: %+v, %v", res, err)
	}
	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The constraints the operation claim store relies on: the closed token set, the documented fact, membership in the
// revision, composite scope and additions-only changes.
func TestMigrationAPIOperationClaimsConstraints(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "apiopclaimcons").DSN)
	ctx := context.Background()
	a, b := apiTestSchedule(t, d, "consa"), apiTestSchedule(t, d, "consb")
	specA := apiTestRevision(a, "spec", "r1", "complete", "specification", 2)
	specB := apiTestRevision(b, "spec", "r1", "complete", "specification", 3)
	scanA := apiTestRevision(a, "scan", "o1", "complete", "observation", 1)
	for _, in := range []APIRevisionInput{specA, scanA, specB} {
		if _, err := d.IngestAPIRevision(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	oa, ob, oo := apiOpIDs(t, specA), apiOpIDs(t, specB), apiOpIDs(t, scanA)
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
	claim := `INSERT INTO asm_api_operation_claims(schedule_id, source_id, revision_id, operation_id, fact_kind, claim_kind, claim_value, confidence, observed_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())`
	// Every token of the closed set fits the CHECK, and nothing else does.
	for _, tok := range asm.APIAuthTokens {
		mustExec(claim, a, "spec", "r1", oa[0], "documented", "auth", tok, "high")
	}
	for _, v := range []string{"http_bearer", "apikey-header", "APIKEY-HEADER", "bearer", "http-basic+apiKey-query", "X-Api-Key", "https://idp.example.test", "", "none "} {
		mustFail("the claim value "+v, claim, a, "spec", "r1", oa[1], "documented", "auth", v, "high")
	}
	mustFail("another claim kind", claim, a, "spec", "r1", oa[1], "documented", "type", "none", "high")
	mustFail("an unknown confidence", claim, a, "spec", "r1", oa[1], "documented", "auth", "none", "certain")
	mustFail("an observed claim on an observed revision", claim, a, "scan", "o1", oo[0], "observed", "auth", "none", "low")
	mustFail("a documented claim on an observed revision", claim, a, "scan", "o1", oo[0], "documented", "auth", "none", "low")
	mustFail("a claim for an operation of the schedule that is not in the revision", claim, a, "spec", "r1", oo[0], "documented", "auth", "none", "high")
	mustFail("a claim for an operation of another schedule", claim, a, "spec", "r1", ob[2], "documented", "auth", "none", "high")
	mustFail("a claim of an unknown revision", claim, a, "spec", "r9", oa[1], "documented", "auth", "none", "high")
	mustFail("a duplicate claim", claim, a, "spec", "r1", oa[0], "documented", "auth", "none", "low")

	change := `INSERT INTO asm_api_operation_claim_changes(schedule_id, source_id, revision_id, fact_kind, operation_id, claim_kind, kind, added) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`
	mustExec(change, a, "spec", "r1", "documented", oa[0], "auth", "documented_changed", `["oauth2"]`)
	mustFail("an empty addition", change, a, "spec", "r1", "documented", oa[1], "auth", "documented_changed", `[]`)
	mustFail("added that is not an array", change, a, "spec", "r1", "documented", oa[1], "auth", "documented_changed", `{}`)
	mustFail("another change kind", change, a, "spec", "r1", "documented", oa[1], "auth", "conflict_opened", `["none"]`)
	mustFail("a change of an observed revision", change, a, "scan", "o1", "observed", oo[0], "auth", "documented_changed", `["none"]`)
	mustFail("a change of a revision of another schedule", change, b, "scan", "o1", "documented", oa[0], "auth", "documented_changed", `["none"]`)
	var cols int
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.columns WHERE table_name = 'asm_api_operation_claim_changes' AND column_name = 'removed'`).Scan(&cols); err != nil || cols != 0 {
		t.Errorf("the change table has a removed column (%d, %v): changes are additions only", cols, err)
	}

	// Deleting the schedule A removes its claims and changes and nothing of B.
	mustExec(claim, b, "spec", "r1", ob[0], "documented", "auth", "none", "high")
	mustExec(`DELETE FROM asm_schedules WHERE id = $1`, a)
	var n int
	for _, tbl := range operationClaimsTables {
		if err := d.QueryRow(`SELECT count(*) FROM `+tbl+` WHERE schedule_id = $1`, a).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s keeps %d rows of a deleted schedule (%v)", tbl, n, err)
		}
	}
	if err := d.QueryRow(`SELECT count(*) FROM asm_api_operation_claims WHERE schedule_id = $1`, b).Scan(&n); err != nil || n != 1 {
		t.Errorf("schedule B has %d operation claims after A was deleted (%v), want 1", n, err)
	}
}
