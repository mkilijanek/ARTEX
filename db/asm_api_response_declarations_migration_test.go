package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5024 (ASM API response declarations, issue #324, owner decision of 2026-12-19, option 3) and its guarded
// drop recipe testdata/upgrade/rollback-drop-5024.sql. A database this release started has 5024 as its newest fork
// migration, so the recipes of every earlier migration (5023 first) refuse it until 5024 is dropped. 5024 is the next
// number after 5023 (ADR 0022 C10), provisional until merged.

const (
	responseDeclarationsMigration        = "5024_asm_api_response_declarations.sql"
	rollbackDropResponseDeclarationsFile = "rollback-drop-5024.sql"
	noResponseDeclarations               = "the releases of every shape predate migration 5024; the first start creates the tables, which hold no row"
)

// responseDeclarationsTables are the two tables of migration 5024.
var responseDeclarationsTables = []string{"asm_api_response_sets", "asm_api_response_declarations"}

// dropResponseDeclarationsMigrationIfRecorded runs the recipe of 5024 when the ledger has it, after the recipe of 5025
// (which is newer, so it runs first).
func dropResponseDeclarationsMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropCandidatesMigrationIfRecorded(t, d) // 5025 is newer: its recipe runs first
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5024`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropResponseDeclarationsFile); err != nil {
		t.Fatalf("the 5024 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// responseTableCount is the number of the two tables of 5024 that exist.
func responseTableCount(t *testing.T, d *DB) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM pg_tables WHERE tablename IN ('asm_api_response_sets', 'asm_api_response_declarations')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// responseRows is every stored set and declaration as text, in key order.
func responseRows(t *testing.T, d *DB) []string {
	t.Helper()
	var out []string
	for _, q := range []string{
		`SELECT row(s.*)::text FROM asm_api_response_sets s ORDER BY schedule_id, source_id, revision_id, operation_id`,
		`SELECT row(r.*)::text FROM asm_api_response_declarations r ORDER BY schedule_id, source_id, revision_id, operation_id, selector COLLATE "C"`,
	} {
		rows, err := d.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		rows.Close()
	}
	return out
}

// responseTestRevision is a specification revision of two operations: /v1/o1 declares a 200 with content, a bodyless
// 204 and a description-only 404; /v1/o2 declares no responses object.
func responseTestRevision(sid int64, source, revision string) APIRevisionInput {
	in := apiTestRevision(sid, source, revision, "partial", "specification", 2)
	in.Operations[0].Responses = &APIIngestResponseSet{Status: APIResponsesDeclared, Declarations: []APIIngestResponseDeclaration{
		{Selector: "200", DeclaresContent: true, DescriptionStatus: asm.OfflineOpenAPIDescriptionRetained, Description: "The order."},
		{Selector: "204", DescriptionStatus: asm.OfflineOpenAPIDescriptionRetained, Description: "Deleted."},
		{Selector: "404", DescriptionStatus: asm.OfflineOpenAPIDescriptionRedacted},
	}}
	in.Operations[1].Responses = &APIIngestResponseSet{Status: APIResponsesNone}
	return in
}

// After a start both tables exist and their CHECKs refuse what the repository never writes: an observed fact, a
// selector, status or description outside the closed forms, and a retained status without a description.
func TestMigrationAPIResponseDeclarationsTablesAndChecks(t *testing.T) {
	d := apiTestDB(t, "respdecl")
	if n := responseTableCount(t, d); n != 2 {
		t.Fatalf("%d of the two tables of 5024 exist", n)
	}
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "respdecl")
	in := responseTestRevision(sid, "spec1", "r1")
	if _, err := d.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	for name, q := range map[string]string{
		"an observed set":               `UPDATE asm_api_response_sets SET fact_kind = 'observed' WHERE schedule_id = $1`,
		"an unknown set status":         `UPDATE asm_api_response_sets SET status = 'maybe' WHERE schedule_id = $1`,
		"a lower-case range":            `UPDATE asm_api_response_declarations SET selector = '2xx' WHERE schedule_id = $1 AND selector = '200'`,
		"an unknown description status": `UPDATE asm_api_response_declarations SET description_status = 'edited' WHERE schedule_id = $1 AND selector = '404'`,
		"retained without text":         `UPDATE asm_api_response_declarations SET description = NULL WHERE schedule_id = $1 AND selector = '200'`,
		"text that is withheld":         `UPDATE asm_api_response_declarations SET description = 'x' WHERE schedule_id = $1 AND selector = '404'`,
		"markup":                        `UPDATE asm_api_response_declarations SET description = '<b>x</b>' WHERE schedule_id = $1 AND selector = '200'`,
		"a control character":           `UPDATE asm_api_response_declarations SET description = E'a\nb' WHERE schedule_id = $1 AND selector = '200'`,
		"over 1024 bytes":               `UPDATE asm_api_response_declarations SET description = repeat('é', 513) WHERE schedule_id = $1 AND selector = '200'`,
	} {
		if _, err := d.ExecContext(ctx, q, sid); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := d.ExecContext(ctx, `UPDATE asm_api_response_declarations SET description = repeat('é', 512) WHERE schedule_id = $1 AND selector = '200'`, sid); err != nil {
		t.Errorf("a 1024-byte description was refused: %v", err)
	}
	// A set exists only for a member operation of its revision.
	if _, err := d.ExecContext(ctx, `INSERT INTO asm_api_response_sets(schedule_id, source_id, revision_id, operation_id, fact_kind, status)
VALUES ($1, 'spec1', 'r1', $2, 'documented', 'none')`, sid, strings.Repeat("a", 64)); err == nil {
		t.Error("a set for an operation that is not a member was accepted")
	}
}

// A binary that does not ship 5024 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5024,
// leaving the tables, their rows and the ledger as they are.
func TestMigrationAPIResponseDeclarationsOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "respdeclolder")
	startMigrated(t, tmp, embeddedMigrations())
	d := openWithoutMigrating(t, tmp)
	sid := apiTestSchedule(t, d, "older")
	if _, err := d.IngestAPIRevision(context.Background(), responseTestRevision(sid, "spec1", "r1")); err != nil {
		t.Fatal(err)
	}
	rows := responseRows(t, d)
	older := migrationSet(t, fstest.MapFS{responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5024", responseDeclarationsMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026")
	startMigrated(t, tmp, older)
	requireEmbeddedLedger(t, readLedger(t, tmp.Conn(t)))
	if got := responseRows(t, d); strings.Join(got, "\n") != strings.Join(rows, "\n") {
		t.Errorf("the older binary start changed the declarations:\n%s\n%s", strings.Join(rows, "\n"), strings.Join(got, "\n"))
	}
}

// Up, down and up again on populated tables. The guarded drop removes both tables and the ledger row, only when 5024 is
// the newest fork migration under its shipped name; every other row stays; every earlier recipe refuses until it ran;
// the next start creates the tables again (empty), a replay of the revision restores nothing (its operations read as
// unknown), and a new revision stores its declarations again.
func TestMigrationAPIResponseDeclarationsDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "respdecldrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	sid := apiTestSchedule(t, d, "drop")
	in := responseTestRevision(sid, "spec1", "r1")
	if _, err := d.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	if n := len(responseRows(t, d)); n != 5 {
		t.Fatalf("the fixture stored %d set and declaration rows, want 5 (2 sets, 3 declarations)", n)
	}
	dropCandidatesMigrationIfRecorded(t, d) // 5025 is newer: its recipe runs first
	embedded = readLedger(t, d.DB)
	inventory := func() string {
		var s string
		if err := d.QueryRow(`SELECT concat_ws('|', (SELECT count(*) FROM asm_api_operations WHERE schedule_id = $1),
  (SELECT count(*) FROM asm_api_parameters WHERE schedule_id = $1), (SELECT count(*) FROM asm_api_source_revisions WHERE schedule_id = $1),
  (SELECT count(*) FROM asm_api_operation_observations WHERE schedule_id = $1))`, sid).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	invBefore := inventory()

	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5024 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropResponseDeclarationsFile), "5024 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5024_renamed.sql' WHERE version = 5024`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5024 under another name", rollbackRunScript(t, d.DB, rollbackDropResponseDeclarationsFile), "5024 is recorded under another name")
	if n := responseTableCount(t, d); n != 2 {
		t.Fatalf("the refused recipe dropped a table (%d left)", n)
	}
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5024`, responseDeclarationsMigration); err != nil {
		t.Fatal(err)
	}

	requireGuardRefusal(t, "the 5023 recipe before 5024", rollbackRunScript(t, d.DB, rollbackDropSourceKeyFile), "5023 is not the newest fork migration")
	requireGuardRefusal(t, "the 5022 recipe before 5024", rollbackRunScript(t, d.DB, rollbackDropIndexOrderFile), "5022 is not the newest fork migration")
	requireGuardRefusal(t, "the 5019 recipe before 5024", rollbackRunScript(t, d.DB, rollbackDropOperationClaimsFile), "5019 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropResponseDeclarationsFile); err != nil {
		t.Fatalf("the 5024 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	if n := responseTableCount(t, d); n != 0 {
		t.Errorf("%d tables of 5024 left after the recipe", n)
	}
	if got := inventory(); got != invBefore {
		t.Errorf("the recipe changed the inventory: %s -> %s", invBefore, got)
	}
	if got := ledgerVersions(readLedger(t, d.DB)); got[len(got)-1] != 5023 {
		t.Errorf("the ledger after the recipe ends with %d, want 5023", got[len(got)-1])
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropResponseDeclarationsFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5024")
	}
	// With 5024 dropped the recipe of 5023 is the next one and runs; the next start applies 5023 and 5024 again.
	if err := rollbackRunScript(t, d.DB, rollbackDropSourceKeyFile); err != nil {
		t.Fatalf("the 5023 drop after the 5024 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	if n := responseTableCount(t, d2); n != 2 {
		t.Fatalf("%d of the two tables after the re-upgrade", n)
	}
	// The revision's ledger row and digest stayed: its replay is a no-op that restores nothing.
	if res, err := d2.IngestAPIRevision(ctx, in); err != nil || !res.Replay {
		t.Fatalf("the replay after the re-upgrade: %+v %v", res, err)
	}
	if n := len(responseRows(t, d2)); n != 0 {
		t.Errorf("the replay stored %d declaration rows, want none", n)
	}
	sets, _, err := d2.LoadAPIExportResponseDeclarations(ctx, sid, []string{apiTestOpKey(t, sid, "specification", 1)}, 100)
	if err != nil || len(sets) != 0 {
		t.Errorf("the operation after the drop has sets %+v (%v), want none (unknown)", sets, err)
	}
	// Up again: a new revision of the source stores its declarations.
	if res, err := d2.IngestAPIRevision(ctx, responseTestRevision(sid, "spec1", "r2")); err != nil || res.Replay {
		t.Fatalf("a new revision after the re-upgrade: %+v %v", res, err)
	}
	if n := len(responseRows(t, d2)); n != 5 {
		t.Errorf("%d declaration rows after the new revision, want 5", n)
	}
}

// Upgrade from the release before 5024: every stored revision stays as it was and replays (its digest keeps its
// version), and none of its operations gets a set: their responses are unknown, never reconstructed.
func TestMigrationAPIResponseDeclarationsUpgradeKeepsRevisions(t *testing.T) {
	tmp := migrationTemp(t, "respdeclupg")
	startMigrated(t, tmp, migrationSet(t, fstest.MapFS{responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}))
	d := openWithoutMigrating(t, tmp)
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "upg")
	old := apiTestRevision(sid, "spec1", "r1", "partial", "specification", 2)
	if _, err := d.IngestAPIRevision(ctx, old); err != nil {
		t.Fatal(err)
	}
	var digest string
	if err := d.QueryRow(`SELECT digest FROM asm_api_source_revisions WHERE schedule_id = $1`, sid).Scan(&digest); err != nil {
		t.Fatal(err)
	}

	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, tmp.Conn(t)))
	var after string
	if err := d.QueryRow(`SELECT digest FROM asm_api_source_revisions WHERE schedule_id = $1`, sid).Scan(&after); err != nil || after != digest {
		t.Fatalf("the upgrade changed the digest: %s -> %s (%v)", digest, after, err)
	}
	if res, err := d.IngestAPIRevision(ctx, old); err != nil || !res.Replay {
		t.Errorf("the stored revision does not replay after the upgrade: %+v %v", res, err)
	}
	if n := len(responseRows(t, d)); n != 0 {
		t.Errorf("the upgrade or the replay stored %d declaration rows", n)
	}
	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, tmp.Conn(t)))
}
