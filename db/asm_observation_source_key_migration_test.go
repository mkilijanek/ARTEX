package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5023 (source in the primary key of asm_observations, issue #542, ADR 0022 C7) and its guarded drop recipe
// testdata/upgrade/rollback-drop-5023.sql. A database this release started has 5023 as its newest fork migration, so the
// recipes of every earlier migration (5022 first) refuse it until 5023 is dropped. 5023 is the next number after 5022
// (ADR 0022 C10).

const (
	sourceKeyMigration        = "5023_asm_observation_source_key.sql"
	rollbackDropSourceKeyFile = "rollback-drop-5023.sql"
)

// The primary key of asm_observations: of 5015, and of 5023 (the same columns plus source).
var (
	sourceKeyColumns5015 = []string{"schedule_id", "run_id", "subject_kind", "subject_key", "kind"}
	sourceKeyColumns     = append(append([]string{}, sourceKeyColumns5015...), "source")
)

// dropSourceKeyMigrationIfRecorded runs the recipe of 5023 when the ledger has it, after the recipe of 5024 (which is
// newer, so it runs first).
func dropSourceKeyMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropResponseDeclarationsMigrationIfRecorded(t, d) // 5024 is newer: its recipe runs first
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5023`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropSourceKeyFile); err != nil {
		t.Fatalf("the 5023 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// requireObservationKey fails unless the primary key of asm_observations is named asm_observations_pkey and has exactly
// cols, in order.
func requireObservationKey(t *testing.T, label string, q *sql.DB, cols []string) {
	t.Helper()
	var name, got string
	if err := q.QueryRow(`SELECT c.conname, string_agg(a.attname, ',' ORDER BY k.ord)
FROM pg_constraint c, unnest(c.conkey) WITH ORDINALITY k(attnum, ord), pg_attribute a
WHERE c.conrelid = 'asm_observations'::regclass AND c.contype = 'p' AND a.attrelid = c.conrelid AND a.attnum = k.attnum
GROUP BY c.oid, c.conname`).Scan(&name, &got); err != nil {
		t.Fatalf("%s: the primary key of asm_observations: %v", label, err)
	}
	if name != "asm_observations_pkey" || got != strings.Join(cols, ",") {
		t.Fatalf("%s: the primary key of asm_observations is %s (%s), want asm_observations_pkey (%s)", label, name, got, strings.Join(cols, ","))
	}
}

// sourceKeyRows is every observation row as text, in key order, source included: the content the migration and the
// recipe must keep (or, for the recipe, reduce to the kept rows).
func sourceKeyRows(t *testing.T, q *sql.DB) []string {
	t.Helper()
	rows, err := q.Query(`SELECT row(o.*)::text FROM asm_observations o
ORDER BY schedule_id, run_id, subject_kind, subject_key, kind, source COLLATE "C"`)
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
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// sourceKeyFixture records, in a run of a new schedule, single-source observations (an asset and two endpoint kinds)
// and, unless singleOnly, two facts that two sources observed: dns_a of a.example.test by "dns" and "ct_passive" at the
// same instant, and tls of b.example.test by "active_scan" and, an hour later, "zz_rescan". It returns the schedule.
func sourceKeyFixture(t *testing.T, d *DB, label string, singleOnly bool) int64 {
	t.Helper()
	ctx := context.Background()
	sid := apiTestSchedule(t, d, label)
	run, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: "running"})
	if err != nil {
		t.Fatal(err)
	}
	tls := func(n int) map[string]any { return map[string]any{"fingerprint": fmt.Sprintf("%064x", n)} }
	in := []ASMObservationInput{
		asmTestObservation(sid, run.ID, "a.example.test", asmT0),
		asmTestEndpointObservation(sid, run.ID, "b.example.test", "192.0.2.20", "tls", tls(1), asmT0),
		asmTestEndpointObservation(sid, run.ID, "b.example.test", "192.0.2.20", "http", map[string]any{"status": 200}, asmT0),
	}
	if !singleOnly {
		ct := asmTestObservation(sid, run.ID, "a.example.test", asmT0)
		ct.Source, ct.Fields = "ct_passive", map[string]any{"addrs": []string{"192.0.2.11"}}
		late := asmTestEndpointObservation(sid, run.ID, "b.example.test", "192.0.2.20", "tls", tls(2), asmT0.Add(time.Hour))
		late.Source = "zz_rescan"
		in = append(in, ct, late)
	}
	for _, o := range in {
		if res, err := d.RecordASMObservation(ctx, o); err != nil || res.Replay {
			t.Fatalf("record %s/%s: %+v %v", o.Source, o.Kind, res, err)
		}
	}
	return sid
}

// After a start the key ends with source, and starts with the key of 5015.
func TestMigrationASMObservationSourceKeyIsTheKey(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "obssrckey").DSN)
	requireObservationKey(t, "after a start", d.DB, sourceKeyColumns)
}

// A binary that does not ship 5023 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5023,
// leaving the key, the rows and the ledger as they are.
func TestMigrationASMObservationSourceKeyOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "obssrcolder")
	startMigrated(t, tmp, embeddedMigrations())
	d := openWithoutMigrating(t, tmp)
	sourceKeyFixture(t, d, "older", false)
	conn := tmp.Conn(t)
	rows := sourceKeyRows(t, conn)
	older := migrationSet(t, fstest.MapFS{sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5023", sourceKeyMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026")
	startMigrated(t, tmp, older)
	requireObservationKey(t, "after the older binary start", conn, sourceKeyColumns)
	requireEmbeddedLedger(t, readLedger(t, conn))
	if got := sourceKeyRows(t, conn); strings.Join(got, "\n") != strings.Join(rows, "\n") {
		t.Errorf("the older binary start changed the observations:\n%s\n%s", strings.Join(rows, "\n"), strings.Join(got, "\n"))
	}
}

// Up, down and up again on a populated table. The guarded drop restores the key of 5015 and removes the ledger row, only
// when 5023 is the newest fork migration under its shipped name. Where a run holds two sources for one subject and kind
// it refuses and changes nothing, not the ledger, the key or a row: it never deletes a source's observation (#561), and
// the operator restores the pre-upgrade dump. Once no run holds two sources, it runs and every row stays as it was;
// every earlier recipe refuses until it ran; the next start applies it again, keeping every row, and a second source is
// stored beside the first again.
func TestMigrationASMObservationSourceKeyDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "obssrcdrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	sid := sourceKeyFixture(t, d, "drop", false)
	dropResponseDeclarationsMigrationIfRecorded(t, d) // 5024 is newer: its recipe runs first
	embedded = readLedger(t, d.DB)
	all := sourceKeyRows(t, d.DB)
	if len(all) != 5 {
		t.Fatalf("the fixture stored %d observations, want 5 (3 single-source, 2 facts of two sources)", len(all))
	}

	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5023 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropSourceKeyFile), "5023 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5023_renamed.sql' WHERE version = 5023`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5023 under another name", rollbackRunScript(t, d.DB, rollbackDropSourceKeyFile), "5023 is recorded under another name")
	requireObservationKey(t, "after the refusal under another name", d.DB, sourceKeyColumns)
	if got := sourceKeyRows(t, d.DB); len(got) != len(all) {
		t.Fatalf("the refused recipe changed the observations: %d rows, want %d", len(got), len(all))
	}
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5023`, sourceKeyMigration); err != nil {
		t.Fatal(err)
	}

	requireGuardRefusal(t, "the 5022 recipe before 5023", rollbackRunScript(t, d.DB, rollbackDropIndexOrderFile), "5022 is not the newest fork migration")
	requireGuardRefusal(t, "the 5021 recipe before 5023", rollbackRunScript(t, d.DB, rollbackDropHostScanFile), "5021 is not the newest fork migration")
	requireGuardRefusal(t, "the 5020 recipe before 5023", rollbackRunScript(t, d.DB, rollbackDropLegacyImportFile), "5020 is not the newest fork migration")
	requireGuardRefusal(t, "the 5015 recipe before 5023", rollbackRunScript(t, d.DB, rollbackDropAssetInventoryFile), "5015 is not the newest fork migration")

	// Two sources for one subject and kind: refused, nothing changes (the ledger, the key, every row and sequence).
	before = captureMigrationState(t, tmp)
	requireGuardRefusal(t, "a run with two sources for one fact", rollbackRunScript(t, d.DB, rollbackDropSourceKeyFile),
		"more than one source for one subject and kind")
	requireMigrationStateUnchanged(t, "after the refused two-source drop", before, captureMigrationState(t, tmp))
	requireObservationKey(t, "after the two-source refusal", d.DB, sourceKeyColumns)
	if got := sourceKeyRows(t, d.DB); strings.Join(got, "\n") != strings.Join(all, "\n") {
		t.Fatalf("the refused recipe changed the observations:\n%s\n%s", strings.Join(all, "\n"), strings.Join(got, "\n"))
	}
	if got := ledgerVersions(readLedger(t, d.DB)); got[len(got)-1] != 5023 {
		t.Fatalf("the ledger after the refusal ends with %d, want 5023", got[len(got)-1])
	}

	// The operator's database without a second source (here: the two-source schedule gone, a single-source one stored).
	if _, err := d.ExecContext(ctx, `DELETE FROM asm_schedules WHERE id = $1`, sid); err != nil {
		t.Fatal(err)
	}
	sid = sourceKeyFixture(t, d, "drop-single", true)
	single := sourceKeyRows(t, d.DB)
	if len(single) != 3 {
		t.Fatalf("the single-source fixture stored %d observations, want 3", len(single))
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropSourceKeyFile); err != nil {
		t.Fatalf("the 5023 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	requireObservationKey(t, "after the recipe", d.DB, sourceKeyColumns5015)
	afterDown := sourceKeyRows(t, d.DB)
	if strings.Join(afterDown, "\n") != strings.Join(single, "\n") {
		t.Errorf("the recipe changed a single-source row:\n%s\n%s", strings.Join(single, "\n"), strings.Join(afterDown, "\n"))
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5023`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5023 is still there (%d, %v)", n, err)
	}
	if got := ledgerVersions(readLedger(t, d.DB)); got[len(got)-1] != 5022 {
		t.Errorf("the ledger after the recipe ends with %d, want 5022", got[len(got)-1])
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropSourceKeyFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5023")
	}
	// With 5023 dropped the recipe of 5022 is the next one and runs; the next start applies 5022 again.
	if err := rollbackRunScript(t, d.DB, rollbackDropIndexOrderFile); err != nil {
		t.Fatalf("the 5022 drop after the 5023 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	requireObservationKey(t, "after the start that follows the recipe", d2.DB, sourceKeyColumns)
	if got := sourceKeyRows(t, d2.DB); strings.Join(got, "\n") != strings.Join(afterDown, "\n") {
		t.Errorf("the re-upgrade changed the observations:\n%s\n%s", strings.Join(afterDown, "\n"), strings.Join(got, "\n"))
	}
	// Up again: a second source of the dns_a fact is stored beside the first one again.
	again := asmTestObservation(sid, 0, "a.example.test", asmT0)
	again.Source, again.Fields = "ct_passive", map[string]any{"addrs": []string{"192.0.2.11"}}
	if err := d2.QueryRow(`SELECT run_id FROM asm_observations WHERE schedule_id = $1 LIMIT 1`, sid).Scan(&again.RunID); err != nil {
		t.Fatal(err)
	}
	if res, err := d2.RecordASMObservation(ctx, again); err != nil || res.Replay {
		t.Errorf("the second source after the re-upgrade: %+v %v, want a new row", res, err)
	}
	if got := len(sourceKeyRows(t, d2.DB)); got != len(afterDown)+1 {
		t.Errorf("%d observations after the second source, want %d", got, len(afterDown)+1)
	}
}

// Upgrade from the release before 5023: every stored observation stays as it was, byte for byte, the key gains source,
// and a second start changes nothing.
func TestMigrationASMObservationSourceKeyUpgradeKeepsRows(t *testing.T) {
	tmp := migrationTemp(t, "obssrcupg")
	startMigrated(t, tmp, migrationSet(t, fstest.MapFS{sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}))
	conn := tmp.Conn(t)
	requireObservationKey(t, "before the upgrade", conn, sourceKeyColumns5015)
	d := openWithoutMigrating(t, tmp)
	sourceKeyFixture(t, d, "upg", true)
	rows := sourceKeyRows(t, conn)
	if len(rows) != 3 {
		t.Fatalf("the fixture stored %d observations, want 3", len(rows))
	}

	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, conn))
	requireObservationKey(t, "after the upgrade", conn, sourceKeyColumns)
	if got := sourceKeyRows(t, conn); strings.Join(got, "\n") != strings.Join(rows, "\n") {
		t.Errorf("the upgrade changed the observations:\n%s\n%s", strings.Join(rows, "\n"), strings.Join(got, "\n"))
	}

	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, conn))
	requireObservationKey(t, "after the second start", conn, sourceKeyColumns)
	if got := sourceKeyRows(t, conn); strings.Join(got, "\n") != strings.Join(rows, "\n") {
		t.Error("the second start changed the observations")
	}
}
