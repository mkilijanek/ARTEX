package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5026 (listed owned IP literals, issue #386, ADR 0022 section 2.4 "C7 listed record for an owned IP literal")
// and its guarded drop recipe testdata/upgrade/rollback-drop-5026.sql. A database this release started has 5026 as its
// newest fork migration, so the recipes of every earlier migration (5025 first) refuse it until 5026 is dropped. 5026 is
// the next number after 5025 (ADR 0022 C10), provisional until merged.

const (
	listedMigration        = "5026_asm_listed.sql"
	rollbackDropListedFile = "rollback-drop-5026.sql"
	noListed               = "the releases of every shape predate migration 5026; the first start creates the table, which holds no row"
)

// listedTables is the table of migration 5026.
var listedTables = []string{"asm_listed_addresses"}

// dropListedMigrationIfRecorded runs the recipe of 5026 when the ledger has it (it is the newest, so it runs first).
func dropListedMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5026`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropListedFile); err != nil {
		t.Fatalf("the 5026 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

func listedTableCount(t *testing.T, d *DB) int {
	t.Helper()
	return asmCandCount(t, d, `SELECT count(*) FROM pg_tables WHERE tablename = 'asm_listed_addresses'`)
}

// listedRows is every stored listed row as text, in key order.
func listedRows(t *testing.T, d *DB) []string {
	t.Helper()
	rows, err := d.Query(`SELECT row(l.*)::text FROM asm_listed_addresses l ORDER BY schedule_id, run_id, address`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func listedSeed(t *testing.T, d *DB, label string) int64 {
	t.Helper()
	sid := apiTestSchedule(t, d, label)
	run := asmCandTestRun(t, d, sid, ASMRunComplete)
	if _, err := asmListedRecord(t, d, run, asmListedTestInputs(2)); err != nil {
		t.Fatal(err)
	}
	return sid
}

// After a start the table exists and refuses a row of a run of another schedule, a name, a banner, a digest and an
// over-long or upper-case value as the address, and a bad source.
func TestMigrationASMListedTableAndChecks(t *testing.T) {
	d, sid := asmCandTestDB(t, "listmig")
	if n := listedTableCount(t, d); n != 1 {
		t.Fatalf("the table of 5026 does not exist (%d)", n)
	}
	run := asmCandTestRun(t, d, sid, ASMRunComplete)
	if _, err := asmListedRecord(t, d, run, asmListedTestInputs(1)); err != nil {
		t.Fatal(err)
	}
	other := apiTestSchedule(t, d, "listmig-other")
	for name, q := range map[string]string{
		"a row in another schedule's run": `INSERT INTO asm_listed_addresses(schedule_id, run_id, address, source, listed_at)
SELECT $2, run_id, address, source, listed_at FROM asm_listed_addresses WHERE schedule_id = $1`,
		"a host name as the address": `UPDATE asm_listed_addresses SET address = 'www.example.test' WHERE schedule_id = $1`,
		"a banner as the address":    `UPDATE asm_listed_addresses SET address = 'SSH-2.0-OpenSSH_9.6' WHERE schedule_id = $1`,
		"an issuer as the address":   `UPDATE asm_listed_addresses SET address = 'CN=Synthetic CA' WHERE schedule_id = $1`,
		"a digest as the address":    `UPDATE asm_listed_addresses SET address = repeat('ab', 32) WHERE schedule_id = $1`,
		"an upper-case address":      `UPDATE asm_listed_addresses SET address = '2001:DB8::1' WHERE schedule_id = $1`,
		"an over-long address":       `UPDATE asm_listed_addresses SET address = repeat('a', 46) WHERE schedule_id = $1`,
		"a bad source":               `UPDATE asm_listed_addresses SET source = 'Record Asset' WHERE schedule_id = $1`,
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
	if _, err := d.Exec(`UPDATE asm_listed_addresses SET address = '2001:db8:1::21' WHERE schedule_id = $1`, sid); err != nil {
		t.Errorf("an IPv6 address was refused: %v", err)
	}
}

// A binary that does not ship 5026 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5026,
// leaving the table, its rows and the ledger as they are.
func TestMigrationASMListedOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "listolder")
	startMigrated(t, tmp, embeddedMigrations())
	d := openWithoutMigrating(t, tmp)
	listedSeed(t, d, "older")
	rows := listedRows(t, d)
	older := migrationSet(t, fstest.MapFS{listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5026", listedMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026")
	startMigrated(t, tmp, older)
	requireEmbeddedLedger(t, readLedger(t, tmp.Conn(t)))
	if got := listedRows(t, d); strings.Join(got, "\n") != strings.Join(rows, "\n") {
		t.Errorf("the older binary start changed the listed rows:\n%s\n%s", strings.Join(rows, "\n"), strings.Join(got, "\n"))
	}
}

// Up, down and up again on a populated table. The guarded drop removes the table and the ledger row, only when 5026 is
// the newest fork migration under its shipped name; every verified and candidate row stays; every earlier recipe
// refuses until it ran; the next start creates the table again (empty).
func TestMigrationASMListedDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "listdrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	sid := listedSeed(t, d, "drop")
	run := asmCandTestRun(t, d, sid, ASMRunRunning)
	if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, run, "www.example.test", asmT0)); err != nil {
		t.Fatal(err)
	}
	if _, err := asmCandRecord(t, d, run, ASMCandidateRecord{Source: "asm_record_asset", Candidates: asmCandTestInputs("c", 1, asmT0), Offered: 1}, DefaultASMCandidateLimits); err != nil {
		t.Fatal(err)
	}
	if n := len(listedRows(t, d)); n != 2 {
		t.Fatalf("the fixture stored %d listed rows, want 2", n)
	}
	verified, candidates := asmCandVerified(t, d), strings.Join(candidatesRows(t, d), "\n")

	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5026 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropListedFile), "5026 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5026_renamed.sql' WHERE version = 5026`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5026 under another name", rollbackRunScript(t, d.DB, rollbackDropListedFile), "5026 is recorded under another name")
	if n := listedTableCount(t, d); n != 1 {
		t.Fatalf("the refused recipe dropped the table (%d left)", n)
	}
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5026`, listedMigration); err != nil {
		t.Fatal(err)
	}

	requireGuardRefusal(t, "the 5025 recipe before 5026", rollbackRunScript(t, d.DB, rollbackDropCandidatesFile), "5025 is not the newest fork migration")
	requireGuardRefusal(t, "the 5024 recipe before 5026", rollbackRunScript(t, d.DB, rollbackDropResponseDeclarationsFile), "5024 is not the newest fork migration")
	requireGuardRefusal(t, "the 5020 recipe before 5026", rollbackRunScript(t, d.DB, rollbackDropLegacyImportFile), "5020 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropListedFile); err != nil {
		t.Fatalf("the 5026 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	if n := listedTableCount(t, d); n != 0 {
		t.Errorf("the table of 5026 is left after the recipe")
	}
	if got := asmCandVerified(t, d); got != verified {
		t.Errorf("the recipe changed verified rows: %s -> %s", verified, got)
	}
	if got := strings.Join(candidatesRows(t, d), "\n"); got != candidates {
		t.Errorf("the recipe changed candidate rows:\n%s\n%s", candidates, got)
	}
	if got := ledgerVersions(readLedger(t, d.DB)); got[len(got)-1] != 5025 {
		t.Errorf("the ledger after the recipe ends with %d, want 5025", got[len(got)-1])
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropListedFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5026")
	}
	// With 5026 dropped the recipe of 5025 is the next one and runs; the next start applies 5025 and 5026 again.
	if err := rollbackRunScript(t, d.DB, rollbackDropCandidatesFile); err != nil {
		t.Fatalf("the 5025 drop after the 5026 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	if n := listedTableCount(t, d2); n != 1 {
		t.Fatalf("the table is missing after the re-upgrade")
	}
	if n := len(listedRows(t, d2)); n != 0 {
		t.Errorf("%d listed rows after the re-upgrade, want none", n)
	}
	listedSeed(t, d2, "drop-again")
	if n := len(listedRows(t, d2)); n != 2 {
		t.Errorf("%d listed rows after a new write, want 2", n)
	}
}

// Upgrade from the release before 5026: every verified and candidate row stays as it was, and no listed row is made up
// for the runs before the upgrade.
func TestMigrationASMListedUpgradeKeepsInventory(t *testing.T) {
	tmp := migrationTemp(t, "listupg")
	startMigrated(t, tmp, migrationSet(t, fstest.MapFS{listedMigration: nil}))
	d := openWithoutMigrating(t, tmp)
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "upg")
	run := asmCandTestRun(t, d, sid, ASMRunComplete)
	asmWhileRunning(t, d, run, func() { // written while the run was running (an ended run refuses it, #386)
		if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, run, "www.example.test", asmT0)); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := asmCandRecord(t, d, run, ASMCandidateRecord{Source: "asm_record_asset", Candidates: asmCandTestInputs("c", 1, asmT0), Offered: 1}, DefaultASMCandidateLimits); err != nil {
		t.Fatal(err)
	}
	verified, candidates := asmCandVerified(t, d), strings.Join(candidatesRows(t, d), "\n")

	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, tmp.Conn(t)))
	if got := asmCandVerified(t, d); got != verified {
		t.Errorf("the upgrade changed verified rows: %s -> %s", verified, got)
	}
	if got := strings.Join(candidatesRows(t, d), "\n"); got != candidates {
		t.Errorf("the upgrade changed candidate rows")
	}
	if got, err := d.ListASMRunListed(ctx, sid, run); err != nil || len(got) != 0 {
		t.Errorf("a run before the upgrade: %+v %v, want no listed address", got, err)
	}
	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, tmp.Conn(t)))
}
