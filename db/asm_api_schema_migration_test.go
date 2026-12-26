package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5013 (the ASM API schema claims, issue #323) and its guarded drop recipe
// testdata/upgrade/rollback-drop-5013.sql. 5015 and 5014 (the partial reason) are newer and their recipes run first; the recipes of
// every earlier migration refuse until 5013 is dropped.

const (
	schemaClaimsMigration        = "5013_asm_api_schema_claims.sql"
	rollbackDropSchemaClaimsFile = "rollback-drop-5013.sql"
	noSchemaClaims               = "the releases of every shape predate migration 5013; the first start creates the tables, which hold no row"
)

var schemaClaimsTables = []string{"asm_api_schema_claims", "asm_api_claim_changes"}

// dropSchemaClaimsMigrationIfRecorded runs the recipe of 5013 when the ledger has it, after the recipe of 5014 (which is
// newer and runs first).
func dropSchemaClaimsMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropPartialReasonMigrationIfRecorded(t, d)
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5013`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropSchemaClaimsFile); err != nil {
		t.Fatalf("the 5013 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// A binary that does not ship 5013 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5013,
// leaving the tables and the ledger as they are.
func TestMigrationAPISchemaClaimsOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "apiclaimolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{schemaClaimsMigration: nil, partialReasonMigration: nil, assetInventoryMigration: nil, runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5013", schemaClaimsMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026") // 5014 to 5024 are on record too
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	for _, tbl := range append(append([]string{}, schemaClaimsTables...), apiInventoryTables...) {
		if !migrationTableExists(t, conn, tbl) {
			t.Errorf("the older binary start removed %s", tbl)
		}
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop removes the two tables and the ledger row, only when 5013 is the newest fork migration under its
// shipped name; the API inventory of 5012 (and the ledger row of a revision with claims) stays, so a replay of that
// revision is still a no-op; the next start applies 5013 again.
func TestMigrationAPISchemaClaimsDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "apiclaimdrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	sid := apiTestSchedule(t, d, "drop")
	in := apiClaimRevision(sid, "src", "r1", "complete", "specification", 2, APIIngestClaim{Kind: "type", Value: "string", Confidence: "high"})
	if _, err := d.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}

	// 5015 and 5014 are newer than 5013: their recipes run first and the 5013 recipe refuses while they are on record.
	requireGuardRefusal(t, "5013 with 5014 and 5015 on record", rollbackRunScript(t, d.DB, rollbackDropSchemaClaimsFile), "5013 is not the newest fork migration")
	dropPartialReasonMigrationIfRecorded(t, d)
	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5013 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropSchemaClaimsFile), "5013 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5013_renamed.sql' WHERE version = 5013`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5013 under another name", rollbackRunScript(t, d.DB, rollbackDropSchemaClaimsFile), "5013 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5013`, schemaClaimsMigration); err != nil {
		t.Fatal(err)
	}

	requireGuardRefusal(t, "the 5012 recipe before 5013", rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile), "5012 is not the newest fork migration")
	requireGuardRefusal(t, "the 5011 recipe before 5013", rollbackRunScript(t, d.DB, rollbackDropBenchmarkFile), "5011 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropSchemaClaimsFile); err != nil {
		t.Fatalf("the 5013 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	for _, tbl := range schemaClaimsTables {
		if migrationTableExists(t, d.DB, tbl) {
			t.Errorf("the recipe left %s", tbl)
		}
	}
	for _, tbl := range apiInventoryTables {
		if !migrationTableExists(t, d.DB, tbl) {
			t.Errorf("the recipe removed %s of 5012", tbl)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM asm_api_source_revisions WHERE schedule_id = $1`, sid).Scan(&n); err != nil || n != 1 {
		t.Errorf("the ledger has %d revisions after the recipe (%v), want the 1 it had", n, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5013`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5013 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropSchemaClaimsFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5013")
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	for _, tbl := range schemaClaimsTables {
		if !migrationTableExists(t, d2.DB, tbl) {
			t.Errorf("the start after the recipe did not re-create %s", tbl)
		}
	}
	// The ledger row and its digest survived: the same revision with the same claims is an exact replay.
	if res, err := d2.IngestAPIRevision(ctx, in); err != nil || !res.Replay {
		t.Errorf("replay after the recipe: %+v, %v; want a no-op replay", res, err)
	}
}

// Upgrade from the release before 5013: a revision stored by that release replays as a no-op after the upgrade (its
// digest has no claims and is unchanged, D1 of #323), the new tables are empty, and a second start changes nothing.
func TestMigrationAPISchemaClaimsUpgradeKeepsStoredRevisionsReplayable(t *testing.T) {
	tmp := migrationTemp(t, "apiclaimupg")
	startMigrated(t, tmp, migrationSet(t, fstest.MapFS{schemaClaimsMigration: nil, partialReasonMigration: nil, assetInventoryMigration: nil, runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}))
	conn := tmp.Conn(t)
	for _, tbl := range schemaClaimsTables {
		if migrationTableExists(t, conn, tbl) {
			t.Fatalf("%s exists before the upgrade", tbl)
		}
	}
	if _, err := conn.Exec(`INSERT INTO asm_schedules(id, name, cron, window_start, window_end, scope, limits) VALUES ($1, 'prior', '0 3 * * *', '01:00', '05:00', '{}', '{}')`, apiGoldenSchedule); err != nil {
		t.Fatal(err)
	}
	// The revision as the release before 5013 stores it: the first revision of a source touches no table of 5013, so the
	// ingest runs on the old schema; its digest is the golden value computed by that release.
	in := apiTestRevision(apiGoldenSchedule, "spec", "r1", "complete", "specification", 2)
	pre, err := openWithMigrations(tmp.DSN, migrationSet(t, fstest.MapFS{schemaClaimsMigration: nil, partialReasonMigration: nil, assetInventoryMigration: nil, runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}))
	if err != nil {
		t.Fatalf("start of the release before 5013 failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	withPre5014Shim(t, conn, func() {
		if _, err := pre.IngestAPIRevision(context.Background(), in); err != nil {
			t.Fatalf("ingest on the release before 5013: %v", err)
		}
	})
	if err := pre.Close(); err != nil {
		t.Fatal(err)
	}
	requireAPIGoldenDigest(t, conn)

	startMigrated(t, tmp, embeddedMigrations())
	for _, tbl := range schemaClaimsTables {
		var n int
		if err := conn.QueryRow(`SELECT count(*) FROM ` + tbl).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s has %d rows after the upgrade (%v), want none", tbl, n, err)
		}
	}
	d := startup(t, tmp.DSN)
	if res, err := d.IngestAPIRevision(context.Background(), in); err != nil || !res.Replay {
		t.Errorf("replay of the stored revision after the upgrade: %+v, %v; want a no-op replay", res, err)
	}
	requireAPIGoldenDigest(t, conn)
	// A new revision of the same source may now carry claims.
	next := apiClaimRevision(apiGoldenSchedule, "spec", "r2", "complete", "specification", 2, APIIngestClaim{Kind: "type", Value: "string", Confidence: "high"})
	if res, err := d.IngestAPIRevision(context.Background(), next); err != nil || res.Replay || res.SchemaDiff.Comparison != "compared" {
		t.Errorf("a revision with claims after the upgrade: %+v, %v", res, err)
	}
	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The constraints that the claim store relies on: closed sets, safe tokens, membership in the revision, composite scope.
func TestMigrationAPISchemaClaimsConstraints(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "apiclaimcons").DSN)
	ctx := context.Background()
	a, b := apiTestSchedule(t, d, "consa"), apiTestSchedule(t, d, "consb")
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(a, "spec", "r1", "complete", "specification", 2)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(a, "scan", "o1", "complete", "observation", 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.IngestAPIRevision(ctx, apiTestRevision(b, "spec", "r1", "complete", "specification", 3)); err != nil {
		t.Fatal(err)
	}
	pa := apiParamIDs(t, apiTestRevision(a, "spec", "r1", "complete", "specification", 2))
	pb := apiParamIDs(t, apiTestRevision(b, "spec", "r1", "complete", "specification", 3))
	po := apiParamIDs(t, apiTestRevision(a, "scan", "o1", "complete", "observation", 1)) // another operation kind, other ids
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
	claim := `INSERT INTO asm_api_schema_claims(schedule_id, source_id, revision_id, parameter_id, fact_kind, claim_kind, claim_value, confidence, observed_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())`
	// Every value the asm model admits fits the token CHECK.
	for _, v := range [][2]string{{"type", "string"}, {"format", "date-time"}, {"media_type", "application/vnd.api+json"}, {"constraint", "min_length=5"},
		{"constraint", "minimum=-5"}, {"constraint", "has_pattern"}, {"auth", "api_key_header"}, {"requiredness", "required"}, {"ref", pa[1]}} {
		mustExec(claim, a, "spec", "r1", pa[0], "documented", v[0], v[1], "high")
	}
	for _, v := range []string{"String", "a b", "<script>", "", strings.Repeat("a", 129), "-x", "a;b", "a\nb"} {
		mustFail("the claim value "+v, claim, a, "spec", "r1", pa[0], "documented", "format", v, "high")
	}
	mustFail("an unknown claim kind", claim, a, "spec", "r1", pa[0], "documented", "example", "x", "high")
	mustFail("an unknown confidence", claim, a, "spec", "r1", pa[0], "documented", "type", "number", "certain")
	mustFail("a ref that is not a parameter id", claim, a, "spec", "r1", pa[0], "documented", "ref", "abc", "high")
	mustFail("an observed format", claim, a, "scan", "o1", po[0], "observed", "format", "uuid", "low")
	mustFail("an observed ref", claim, a, "scan", "o1", po[0], "observed", "ref", pa[0], "low")
	mustExec(claim, a, "scan", "o1", po[0], "observed", "type", "string", "low")
	mustFail("an observed claim on a documented revision", claim, a, "spec", "r1", pa[0], "observed", "type", "number", "low")
	mustFail("a documented claim on an observed revision", claim, a, "scan", "o1", po[0], "documented", "type", "number", "low")
	mustFail("a claim for a parameter of the schedule that is not in the revision", claim, a, "scan", "o1", pa[0], "observed", "type", "string", "low")
	mustFail("a claim for a parameter of another schedule", claim, a, "spec", "r1", pb[2], "documented", "type", "string", "high")
	mustFail("a claim of an unknown revision", claim, a, "spec", "r9", pa[0], "documented", "type", "string", "high")

	change := `INSERT INTO asm_api_claim_changes(schedule_id, source_id, revision_id, fact_kind, parameter_id, claim_kind, slot, kind, added, removed) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`
	mustExec(change, a, "scan", "o1", "observed", po[0], "type", "", "type_added", `["string"]`, `[]`)
	mustExec(change, a, "spec", "r1", "documented", pa[0], "constraint", "min_length", "documented_changed", `["min_length=5"]`, `["min_length=3"]`)
	mustFail("a type change of a documented revision", change, a, "spec", "r1", "documented", pa[0], "type", "", "type_added", `["string"]`, `[]`)
	mustFail("a documented change of an observed revision", change, a, "scan", "o1", "observed", pa[0], "format", "", "documented_changed", `["uuid"]`, `[]`)
	mustFail("a removal on an observed revision", change, a, "scan", "o1", "observed", pa[0], "type", "", "type_union_changed", `["number"]`, `["string"]`)
	mustFail("an unknown change kind", change, a, "spec", "r1", "documented", pa[0], "format", "", "type_removed", `[]`, `[]`)
	mustFail("added that is not an array", change, a, "spec", "r1", "documented", pa[0], "format", "", "conflict_opened", `{}`, `[]`)
	mustFail("a slot that is not a constraint name", change, a, "spec", "r1", "documented", pa[0], "constraint", "Min Length", "conflict_opened", `[]`, `[]`)
	mustFail("a change of a revision of another schedule", change, b, "scan", "o1", "observed", pa[0], "type", "", "type_added", `["string"]`, `[]`)

	// Deleting the schedule A removes its claims and changes and nothing of B.
	mustExec(claim, b, "spec", "r1", pb[0], "documented", "type", "string", "high")
	mustExec(`DELETE FROM asm_schedules WHERE id = $1`, a)
	var n int
	for _, tbl := range schemaClaimsTables {
		if err := d.QueryRow(`SELECT count(*) FROM `+tbl+` WHERE schedule_id = $1`, a).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s keeps %d rows of a deleted schedule (%v)", tbl, n, err)
		}
	}
	if err := d.QueryRow(`SELECT count(*) FROM asm_api_schema_claims WHERE schedule_id = $1`, b).Scan(&n); err != nil || n != 1 {
		t.Errorf("schedule B has %d claims after A was deleted (%v), want 1", n, err)
	}
}
