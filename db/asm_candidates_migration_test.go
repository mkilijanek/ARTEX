package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5025 (durable unverified candidates, issue #386, ADR 0022 section 2.4 "C7 bounds and non-retained values")
// and its guarded drop recipe testdata/upgrade/rollback-drop-5025.sql. A database this release started has 5025 as its
// newest fork migration, so the recipes of every earlier migration (5024 first) refuse it until 5025 is dropped. 5025 is
// the next number after 5024 (ADR 0022 C10), provisional until merged.

const (
	candidatesMigration        = "5025_asm_candidates.sql"
	rollbackDropCandidatesFile = "rollback-drop-5025.sql"
	noCandidates               = "the releases of every shape predate migration 5025; the first start creates the tables, which hold no row"
)

// candidatesTables are the three tables of migration 5025.
var candidatesTables = []string{"asm_candidate_assets", "asm_candidate_observations", "asm_candidate_runs"}

// dropCandidatesMigrationIfRecorded runs the recipe of 5025 when the ledger has it, after the recipe of 5026 (which is
// newer, so it runs first).
func dropCandidatesMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropListedMigrationIfRecorded(t, d) // 5026 is newer: its recipe runs first
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5025`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropCandidatesFile); err != nil {
		t.Fatalf("the 5025 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

func candidatesTableCount(t *testing.T, d *DB) int {
	t.Helper()
	return asmCandCount(t, d, `SELECT count(*) FROM pg_tables WHERE tablename IN ('asm_candidate_assets', 'asm_candidate_observations', 'asm_candidate_runs')`)
}

// candidatesRows is every stored candidate row as text, in key order.
func candidatesRows(t *testing.T, d *DB) []string {
	t.Helper()
	var out []string
	for _, q := range []string{
		`SELECT row(a.*)::text FROM asm_candidate_assets a ORDER BY schedule_id, asset_key`,
		`SELECT row(o.*)::text FROM asm_candidate_observations o ORDER BY schedule_id, run_id, asset_key`,
		`SELECT row(r.*)::text FROM asm_candidate_runs r ORDER BY run_id`,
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

func candidatesSeed(t *testing.T, d *DB, label string) int64 {
	t.Helper()
	sid := apiTestSchedule(t, d, label)
	run := asmCandTestRun(t, d, sid, ASMRunComplete)
	if _, err := asmCandRecord(t, d, run, ASMCandidateRecord{Source: "asm_record_asset", Candidates: asmCandTestInputs("c", 2, asmT0), Offered: 2}, DefaultASMCandidateLimits); err != nil {
		t.Fatal(err)
	}
	return sid
}

// After a start the three tables exist and refuse a row of another schedule or a run of another schedule.
func TestMigrationASMCandidatesTablesAndChecks(t *testing.T) {
	d, sid := asmCandTestDB(t, "candmig")
	if n := candidatesTableCount(t, d); n != 3 {
		t.Fatalf("%d of the three tables of 5025 exist", n)
	}
	run := asmCandTestRun(t, d, sid, ASMRunComplete)
	if _, err := asmCandRecord(t, d, run, ASMCandidateRecord{Source: "asm_record_asset", Candidates: asmCandTestInputs("c", 1, asmT0), Offered: 1}, DefaultASMCandidateLimits); err != nil {
		t.Fatal(err)
	}
	other := apiTestSchedule(t, d, "candmig-other")
	for name, q := range map[string]string{
		"an observation in another schedule's run": `INSERT INTO asm_candidate_observations(schedule_id, run_id, asset_key, source, addrs, observed_at)
SELECT $2, run_id, asset_key, source, addrs, observed_at FROM asm_candidate_observations WHERE schedule_id = $1`,
		"an unlinked key":         `UPDATE asm_candidate_observations SET asset_key = repeat('f', 64) WHERE schedule_id = $1`,
		"a bad key":               `UPDATE asm_candidate_assets SET asset_key = 'x' WHERE schedule_id = $1`,
		"a banner as an address":  `UPDATE asm_candidate_observations SET addrs = '["SSH-2.0-OpenSSH_9.6"]'::jsonb WHERE schedule_id = $1`,
		"an issuer as an address": `UPDATE asm_candidate_observations SET addrs = '["CN=Synthetic CA"]'::jsonb WHERE schedule_id = $1`,
		"a number as an address":  `UPDATE asm_candidate_observations SET addrs = '[1]'::jsonb WHERE schedule_id = $1`,
		"an object as an address": `UPDATE asm_candidate_observations SET addrs = '[{"a":"192.0.2.1"}]'::jsonb WHERE schedule_id = $1`,
		"an over-long address":    `UPDATE asm_candidate_observations SET addrs = jsonb_build_array(repeat('a', 46)) WHERE schedule_id = $1`,
		"seen inverted":           `UPDATE asm_candidate_assets SET first_seen = last_seen + interval '1 hour' WHERE schedule_id = $1`,
	} {
		args := []any{sid}
		if strings.Contains(q, "$2") {
			args = append(args, other)
		}
		if _, err := d.Exec(q, args...); err == nil {
			t.Errorf("%s was accepted", name)
		} else if strings.Contains(err.Error(), "argument") {
			t.Errorf("%s: the statement itself is wrong: %v", name, err)
		}
	}
	if _, err := d.Exec(`UPDATE asm_candidate_observations SET addrs = '["192.0.2.1", "2001:db8::1", "::ffff:c000:201"]'::jsonb WHERE schedule_id = $1`, sid); err != nil {
		t.Errorf("addresses were refused: %v", err)
	}
	if n := asmCandCount(t, d, `SELECT count(*) FROM pg_indexes WHERE indexname = 'asm_candidate_runs_run_idx'`); n != 0 {
		t.Error("the redundant index asm_candidate_runs_run_idx exists: the primary key on run_id covers it")
	}
	if _, err := d.Exec(`INSERT INTO asm_candidate_runs(run_id, schedule_id, offered, recorded) VALUES ($1, $2, 0, 0)`, asmCandTestRun(t, d, sid, ASMRunRunning), other); err == nil {
		t.Error("a notice for a run of another schedule was accepted")
	}
}

// A binary that does not ship 5025 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5025,
// leaving the tables, their rows and the ledger as they are.
func TestMigrationASMCandidatesOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "candolder")
	startMigrated(t, tmp, embeddedMigrations())
	d := openWithoutMigrating(t, tmp)
	candidatesSeed(t, d, "older")
	rows := candidatesRows(t, d)
	older := migrationSet(t, fstest.MapFS{candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5025", candidatesMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026")
	startMigrated(t, tmp, older)
	requireEmbeddedLedger(t, readLedger(t, tmp.Conn(t)))
	if got := candidatesRows(t, d); strings.Join(got, "\n") != strings.Join(rows, "\n") {
		t.Errorf("the older binary start changed the candidates:\n%s\n%s", strings.Join(rows, "\n"), strings.Join(got, "\n"))
	}
}

// Up, down and up again on populated tables. The guarded drop removes the three tables and the ledger row, only when
// 5025 is the newest fork migration under its shipped name; every verified row stays; every earlier recipe refuses until
// it ran; the next start creates the tables again (empty).
func TestMigrationASMCandidatesDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "canddrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	dropListedMigrationIfRecorded(t, d) // 5026 is newer: its recipe runs first
	embedded := readLedger(t, d.DB)
	sid := candidatesSeed(t, d, "drop")
	if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, asmCandTestRun(t, d, sid, ASMRunRunning), "www.example.test", asmT0)); err != nil {
		t.Fatal(err)
	}
	if n := len(candidatesRows(t, d)); n != 5 {
		t.Fatalf("the fixture stored %d candidate rows, want 5 (2 assets, 2 observations, 1 notice)", n)
	}
	verified := asmCandVerified(t, d)

	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5025 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropCandidatesFile), "5025 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5025_renamed.sql' WHERE version = 5025`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5025 under another name", rollbackRunScript(t, d.DB, rollbackDropCandidatesFile), "5025 is recorded under another name")
	if n := candidatesTableCount(t, d); n != 3 {
		t.Fatalf("the refused recipe dropped a table (%d left)", n)
	}
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5025`, candidatesMigration); err != nil {
		t.Fatal(err)
	}

	requireGuardRefusal(t, "the 5024 recipe before 5025", rollbackRunScript(t, d.DB, rollbackDropResponseDeclarationsFile), "5024 is not the newest fork migration")
	requireGuardRefusal(t, "the 5023 recipe before 5025", rollbackRunScript(t, d.DB, rollbackDropSourceKeyFile), "5023 is not the newest fork migration")
	requireGuardRefusal(t, "the 5020 recipe before 5025", rollbackRunScript(t, d.DB, rollbackDropLegacyImportFile), "5020 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropCandidatesFile); err != nil {
		t.Fatalf("the 5025 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	if n := candidatesTableCount(t, d); n != 0 {
		t.Errorf("%d tables of 5025 left after the recipe", n)
	}
	if got := asmCandVerified(t, d); got != verified {
		t.Errorf("the recipe changed verified rows: %s -> %s", verified, got)
	}
	if got := ledgerVersions(readLedger(t, d.DB)); got[len(got)-1] != 5024 {
		t.Errorf("the ledger after the recipe ends with %d, want 5024", got[len(got)-1])
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropCandidatesFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5025")
	}
	// With 5025 dropped the recipe of 5024 is the next one and runs; the next start applies 5024 and 5025 again.
	if err := rollbackRunScript(t, d.DB, rollbackDropResponseDeclarationsFile); err != nil {
		t.Fatalf("the 5024 drop after the 5025 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	if n := candidatesTableCount(t, d2); n != 3 {
		t.Fatalf("%d of the three tables after the re-upgrade", n)
	}
	if n := len(candidatesRows(t, d2)); n != 0 {
		t.Errorf("%d candidate rows after the re-upgrade, want none", n)
	}
	candidatesSeed(t, d2, "drop-again")
	if n := len(candidatesRows(t, d2)); n != 5 {
		t.Errorf("%d candidate rows after a new write, want 5", n)
	}
}

// Upgrade from the release before 5025: every verified row stays as it was, and no candidate row is made up for the
// runs before the upgrade (their candidates are unknown: no notice).
func TestMigrationASMCandidatesUpgradeKeepsInventory(t *testing.T) {
	tmp := migrationTemp(t, "candupg")
	startMigrated(t, tmp, migrationSet(t, fstest.MapFS{candidatesMigration: nil, listedMigration: nil}))
	d := openWithoutMigrating(t, tmp)
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "upg")
	run := asmCandTestRun(t, d, sid, ASMRunComplete)
	asmWhileRunning(t, d, run, func() {
		if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, run, "www.example.test", asmT0)); err != nil {
			t.Fatal(err)
		}
	})
	verified := asmCandVerified(t, d)

	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, tmp.Conn(t)))
	if got := asmCandVerified(t, d); got != verified {
		t.Errorf("the upgrade changed verified rows: %s -> %s", verified, got)
	}
	if got, n, err := d.ListASMRunCandidates(ctx, sid, run); err != nil || n != nil || len(got) != 0 {
		t.Errorf("a run before the upgrade: %+v %+v %v, want no candidates and no notice", got, n, err)
	}
	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, tmp.Conn(t)))
}
