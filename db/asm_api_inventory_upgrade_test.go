package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Upgrade from the release before 5012 (and 5013 to 5015, which need its tables or its index on asm_runs) (a prior snapshot with a schedule, a run and an artifact): the tables are created
// empty, the old data is untouched and usable (a new revision can name the old run), and a second start changes nothing.
func TestMigrationAPIInventoryUpgradeKeepsPriorSnapshotUsable(t *testing.T) {
	tmp := migrationTemp(t, "apiinvupg")
	startMigrated(t, tmp, migrationSet(t, fstest.MapFS{apiInventoryMigration: nil, schemaClaimsMigration: nil, partialReasonMigration: nil, assetInventoryMigration: nil, runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}))
	conn := tmp.Conn(t)
	var sid, runID int64
	if err := conn.QueryRow(`INSERT INTO asm_schedules(name, cron, window_start, window_end, scope, limits) VALUES ('prior', '0 3 * * *', '01:00', '05:00', '{}', '{}') RETURNING id`).Scan(&sid); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(`INSERT INTO asm_runs(schedule_id, status) VALUES ($1, 'complete') RETURNING id`, sid).Scan(&runID); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`INSERT INTO asm_run_artifacts(run_id, name, content, sha256, size) VALUES ($1, 'assets.json', '\x7b7d', repeat('a', 64), 2)`, runID); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range apiInventoryTables {
		if migrationTableExists(t, conn, tbl) {
			t.Fatalf("%s exists before the upgrade", tbl)
		}
	}

	startMigrated(t, tmp, embeddedMigrations())
	for _, tbl := range apiInventoryTables {
		var n int
		if err := conn.QueryRow(`SELECT count(*) FROM ` + tbl).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s has %d rows after the upgrade (%v), want none", tbl, n, err)
		}
	}
	var runs, arts int
	if err := conn.QueryRow(`SELECT (SELECT count(*) FROM asm_runs WHERE id = $1), (SELECT count(*) FROM asm_run_artifacts WHERE run_id = $1)`, runID).Scan(&runs, &arts); err != nil || runs != 1 || arts != 1 {
		t.Errorf("prior run/artifact after the upgrade: %d, %d (%v), want 1 and 1", runs, arts, err)
	}
	// The prior run is usable as provenance of a new revision.
	d := startup(t, tmp.DSN)
	in := apiTestRevision(sid, "src", "r1", "complete", "specification", 1)
	in.RunID = &runID
	if _, err := d.IngestAPIRevision(context.Background(), in); err != nil {
		t.Fatalf("ingest on a prior snapshot: %v", err)
	}
	// A schedule without inventory (an old run without API metadata) reads as empty, not as an error.
	if ops, next, err := d.ListAPIOperations(context.Background(), sid+1000, "", 10); err != nil || len(ops) != 0 || next != "" {
		t.Errorf("a schedule without inventory lists %d operations (%v)", len(ops), err)
	}
	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The constraints that the store relies on: composite scope, closed sets, documented/observed separation.
func TestMigrationAPIInventoryConstraints(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "apiinvcons").DSN)
	a, b := apiTestSchedule(t, d, "consa"), apiTestSchedule(t, d, "consb")
	h := func(c string) string { return strings.Repeat(c, 64) }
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
	op := `INSERT INTO asm_api_operations(schedule_id, operation_id, service_id, method, kind, safe_path, observed_first_at, observed_last_at) VALUES ($1, $2, 'svc', 'GET', 'observed_safe_path', '/x', now(), now())`
	mustExec(op, a, h("a"))
	mustFail("a duplicate operation", op, a, h("a"))
	mustExec(op, b, h("a")) // the same id in another schedule is another row
	mustFail("an upper-case id", op, a, h("A"))
	mustFail("an operation without any facts", `INSERT INTO asm_api_operations(schedule_id, operation_id, service_id, method, kind, safe_path) VALUES ($1, $2, 's', 'GET', 'observed_safe_path', '/x')`, a, h("b"))
	mustFail("last seen before first seen", `INSERT INTO asm_api_operations(schedule_id, operation_id, service_id, method, kind, safe_path, observed_first_at, observed_last_at) VALUES ($1, $2, 's', 'GET', 'observed_safe_path', '/x', now(), now() - interval '1 day')`, a, h("c"))
	mustFail("an unknown schedule", op, 999999, h("d"))
	opOrigin := `INSERT INTO asm_api_operations(schedule_id, operation_id, origin_id, service_id, method, kind, safe_path, observed_first_at, observed_last_at) VALUES ($1, $2, $3, 's', 'GET', 'observed_safe_path', '/x', now(), now())`
	mustFail("an operation under an unknown origin", opOrigin, a, h("e"), h("9"))
	mustExec(`INSERT INTO asm_api_origins(schedule_id, origin_id, scheme, host, port, base_path, first_seen_at, last_seen_at) VALUES ($1, $2, 'https', 'example.com', 443, '/', now(), now())`, b, h("9"))
	mustFail("an operation under an origin of another schedule", opOrigin, a, h("e"), h("9"))
	mustExec(opOrigin, b, h("e"), h("9"))

	par := `INSERT INTO asm_api_parameters(schedule_id, parameter_id, operation_id, direction, location, name, observed_first_at, observed_last_at) VALUES ($1, $2, $3, 'request', 'query', 'q', now(), now())`
	mustExec(par, a, h("1"), h("a"))
	mustFail("a parameter whose operation is in another schedule", par, a, h("2"), h("e"))
	mustFail("a request parameter with a response selector", `INSERT INTO asm_api_parameters(schedule_id, parameter_id, operation_id, direction, response_selector, location, name, observed_first_at, observed_last_at) VALUES ($1, $2, $3, 'request', '200', 'query', 'q', now(), now())`, a, h("3"), h("a"))
	mustFail("a response parameter without a selector", `INSERT INTO asm_api_parameters(schedule_id, parameter_id, operation_id, direction, location, name, observed_first_at, observed_last_at) VALUES ($1, $2, $3, 'response', 'header', 'q', now(), now())`, a, h("4"), h("a"))
	mustFail("a body path that is not an array", `INSERT INTO asm_api_parameters(schedule_id, parameter_id, operation_id, direction, location, body_path, observed_first_at, observed_last_at) VALUES ($1, $2, $3, 'request', 'body', '{}', now(), now())`, a, h("5"), h("a"))

	mustExec(`INSERT INTO asm_api_sources(schedule_id, source_id, source_kind) VALUES ($1, 'spec', 'specification'), ($2, 'spec', 'specification')`, a, b)
	revCols := `INSERT INTO asm_api_source_revisions(schedule_id, source_id, revision_id, seq, source_kind, fact_kind, scope_revision, parser_revision, policy_revision, coverage, digest, operation_count, parameter_count, comparison, run_id, observed_at) `
	rev := revCols + `VALUES ($1, 'spec', $2, $3, $4, $5, 's', 'p', 'o', $6, $7, 0, 0, 'initial', NULL, now())`
	mustExec(rev, a, "r1", 1, "specification", "documented", "complete", h("1"))
	mustFail("a duplicate revision sequence", rev, a, "r2", 1, "specification", "documented", "complete", h("2"))
	mustFail("an observed fact on a specification revision", rev, a, "r3", 2, "specification", "observed", "complete", h("3"))
	mustFail("a revision of another source kind", rev, a, "r4", 3, "observation", "observed", "complete", h("4"))
	mustFail("an unknown coverage", rev, a, "r5", 4, "specification", "documented", "mostly", h("5"))
	mustFail("a revision of an unknown source", revCols+`VALUES ($1, 'nosuch', 'r6', 5, 'specification', 'documented', 's', 'p', 'o', 'complete', $2, 0, 0, 'initial', NULL, now())`, a, h("6"))
	mustFail("a failed revision that has operations", revCols+`VALUES ($1, 'spec', 'r7', 6, 'specification', 'documented', 's', 'p', 'o', 'failed', $2, 1, 0, 'initial', NULL, now())`, a, h("7"))
	mustFail("a revision with an unknown run", revCols+`VALUES ($1, 'spec', 'r8', 7, 'specification', 'documented', 's', 'p', 'o', 'complete', $2, 0, 0, 'initial', 999999, now())`, a, h("8"))
	// A run of schedule B cannot be the provenance of a revision of schedule A (composite foreign key).
	runB, err := d.CreateASMRun(context.Background(), ASMRun{ScheduleID: b, Status: "queued"})
	if err != nil {
		t.Fatal(err)
	}
	runRev := revCols + `VALUES ($1, 'spec', 'r9', 8, 'specification', 'documented', 's', 'p', 'o', 'complete', $2, 0, 0, 'initial', $3, now())`
	mustFail("a revision with a run of another schedule", runRev, a, h("9"), runB.ID)
	mustExec(runRev, b, h("9"), runB.ID)

	obs := `INSERT INTO asm_api_operation_observations(schedule_id, source_id, revision_id, operation_id, fact_kind, observed_at) VALUES ($1, 'spec', 'r1', $2, $3, now())`
	mustFail("an observation whose fact kind differs from the revision", obs, a, h("a"), "observed")
	mustFail("an observation of an operation that is not in the schedule", obs, a, h("e"), "documented")
	mustExec(obs, a, h("a"), "documented")
	mustFail("a parameter observation under another operation", `INSERT INTO asm_api_parameter_observations(schedule_id, source_id, revision_id, parameter_id, operation_id, fact_kind, observed_at) VALUES ($1, 'spec', 'r1', $2, $3, 'documented', now())`, a, h("1"), h("e"))
	mustFail("a change with a fact kind that differs from the revision", `INSERT INTO asm_api_revision_changes(schedule_id, source_id, revision_id, fact_kind, kind, entity, entity_id) VALUES ($1, 'spec', 'r1', 'observed', 'added_to_source', 'operation', $2)`, a, h("a"))
	mustExec(`INSERT INTO asm_api_revision_changes(schedule_id, source_id, revision_id, fact_kind, kind, entity, entity_id) VALUES ($1, 'spec', 'r1', 'documented', 'documented_removed', 'operation', $2)`, a, h("a"))

	// An operation that observations reference cannot be deleted by accident.
	mustFail("a delete of an operation that has observations", `DELETE FROM asm_api_operations WHERE schedule_id = $1 AND operation_id = $2`, a, h("a"))

	// Deleting the schedule A removes everything of A and nothing of B.
	mustExec(`DELETE FROM asm_schedules WHERE id = $1`, a)
	var n int
	for _, tbl := range apiInventoryTables {
		if err := d.QueryRow(`SELECT count(*) FROM `+tbl+` WHERE schedule_id = $1`, a).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s keeps %d rows of a deleted schedule (%v)", tbl, n, err)
		}
	}
	if err := d.QueryRow(`SELECT count(*) FROM asm_api_operations WHERE schedule_id = $1`, b).Scan(&n); err != nil || n != 2 {
		t.Errorf("schedule B has %d operations after A was deleted (%v), want 2", n, err)
	}
}
