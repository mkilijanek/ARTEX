package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5014 (the partial reason of the ASM API revision ledger, issue #323 S4) and its guarded drop recipe
// testdata/upgrade/rollback-drop-5014.sql. 5015 is newer and its recipe runs first; the recipes of every earlier migration
// refuse until 5014 is dropped.

const (
	partialReasonMigration        = "5014_asm_api_partial_reason.sql"
	rollbackDropPartialReasonFile = "rollback-drop-5014.sql"
)

// dropPartialReasonMigrationIfRecorded runs the recipe of 5014 when the ledger has it, after the recipe of 5015 (which is
// newer and runs first).
func dropPartialReasonMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropAssetInventoryMigrationIfRecorded(t, d)
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5014`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropPartialReasonFile); err != nil {
		t.Fatalf("the 5014 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// withPre5014Shim runs fn, an ingest of the current code standing in for a release before 5014, on a schema without the
// column: the current code reads and writes partial_reason, the older release does not. The shim adds the bare column
// (no CHECK) for fn and drops it afterwards, so the row is stored exactly as the older release stores it (the column did
// not exist; its value is gone) and the upgrade applies 5014 to the pre-5014 schema.
func withPre5014Shim(t *testing.T, conn *sql.DB, fn func()) {
	t.Helper()
	if _, err := conn.Exec(`ALTER TABLE asm_api_source_revisions ADD COLUMN partial_reason TEXT NOT NULL DEFAULT ''`); err != nil {
		t.Fatal(err)
	}
	fn()
	if _, err := conn.Exec(`ALTER TABLE asm_api_source_revisions DROP COLUMN partial_reason`); err != nil {
		t.Fatal(err)
	}
}

func partialReasonColumnExists(t *testing.T, q *sql.DB) bool {
	t.Helper()
	var n int
	if err := q.QueryRow(`SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'asm_api_source_revisions' AND column_name = 'partial_reason'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// A binary that does not ship 5014 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5014,
// leaving the column and the ledger as they are.
func TestMigrationAPIPartialReasonOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "apireasonolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{partialReasonMigration: nil, assetInventoryMigration: nil, runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5014", partialReasonMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026") // 5015 to 5024 are on record too
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	if !partialReasonColumnExists(t, conn) {
		t.Error("the older binary start removed the column")
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop removes the column, its CHECKs and the ledger row, only when 5014 is the newest fork migration under its
// shipped name; the revisions (with their digests) stay, so a replay is still a no-op; the next start applies 5014 again.
func TestMigrationAPIPartialReasonDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "apireasondrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	ctx := context.Background()
	embedded := readLedger(t, d.DB)
	sid := apiTestSchedule(t, d, "reasondrop")
	in := apiTestRevision(sid, "scan", "o1", "partial", "observation", 2)
	in.PartialReason = APIPartialBodyTruncated
	if _, err := d.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}

	// 5015 is newer than 5014: its recipe runs first and the 5014 recipe refuses while 5015 is on record.
	requireGuardRefusal(t, "5014 with 5015 on record", rollbackRunScript(t, d.DB, rollbackDropPartialReasonFile), "5014 is not the newest fork migration")
	dropAssetInventoryMigrationIfRecorded(t, d)

	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5014 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropPartialReasonFile), "5014 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5014_renamed.sql' WHERE version = 5014`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5014 under another name", rollbackRunScript(t, d.DB, rollbackDropPartialReasonFile), "5014 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5014`, partialReasonMigration); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "the 5013 recipe before 5014", rollbackRunScript(t, d.DB, rollbackDropSchemaClaimsFile), "5013 is not the newest fork migration")
	requireGuardRefusal(t, "the 5012 recipe before 5014", rollbackRunScript(t, d.DB, rollbackDropAPIInventoryFile), "5012 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropPartialReasonFile); err != nil {
		t.Fatalf("the 5014 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	if partialReasonColumnExists(t, d.DB) {
		t.Error("the recipe left the column")
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM pg_constraint WHERE conname LIKE 'asm_api_source_revisions_partial_reason%'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the recipe left %d constraints (%v)", n, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM asm_api_source_revisions WHERE schedule_id = $1`, sid).Scan(&n); err != nil || n != 1 {
		t.Errorf("the ledger has %d revisions after the recipe (%v), want the 1 it had", n, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5014`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5014 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropPartialReasonFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5014")
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	if !partialReasonColumnExists(t, d2.DB) {
		t.Error("the start after the recipe did not re-create the column")
	}
	// The reason was dropped (""); the digest survived: the same revision with its reason is a no-op replay.
	if res, err := d2.IngestAPIRevision(ctx, in); err != nil || !res.Replay {
		t.Errorf("replay after the recipe: %+v, %v; want a no-op replay", res, err)
	}
}

// Upgrade from the release before 5014: a revision stored by that release (no reason) replays as a no-op after the
// upgrade, also when the replay now carries a reason (the reason is not in the digest and is not backfilled); a second
// start changes nothing.
func TestMigrationAPIPartialReasonUpgradeKeepsStoredRevisionsReplayable(t *testing.T) {
	tmp := migrationTemp(t, "apireasonupg")
	pre := migrationSet(t, fstest.MapFS{partialReasonMigration: nil, assetInventoryMigration: nil, runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})
	startMigrated(t, tmp, pre)
	conn := tmp.Conn(t)
	if partialReasonColumnExists(t, conn) {
		t.Fatal("the column exists before the upgrade")
	}
	var sid int64
	if err := conn.QueryRow(`INSERT INTO asm_schedules(name, cron, window_start, window_end, scope, limits) VALUES ('prior', '0 3 * * *', '01:00', '05:00', '{}', '{}') RETURNING id`).Scan(&sid); err != nil {
		t.Fatal(err)
	}
	old := apiTestRevision(sid, "scan", "o1", "partial", "observation", 2)
	spec := apiTestRevision(sid, "spec", "r1", "complete", "specification", 1)
	d0, err := openWithMigrations(tmp.DSN, pre)
	if err != nil {
		t.Fatalf("start of the release before 5014 failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	withPre5014Shim(t, conn, func() {
		for _, in := range []APIRevisionInput{old, spec} {
			if _, err := d0.IngestAPIRevision(context.Background(), in); err != nil {
				t.Fatalf("ingest on the release before 5014: %v", err)
			}
		}
	})
	if err := d0.Close(); err != nil {
		t.Fatal(err)
	}
	var digests []string
	rows, err := conn.Query(`SELECT digest FROM asm_api_source_revisions WHERE schedule_id = $1 ORDER BY source_id`, sid)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		digests = append(digests, s)
	}
	rows.Close()

	startMigrated(t, tmp, embeddedMigrations())
	d := startup(t, tmp.DSN)
	ctx := context.Background()
	revs, _, err := d.ListAPISourceRevisions(ctx, sid, "scan", 0, 10)
	if err != nil || len(revs) != 1 || revs[0].PartialReason != "" {
		t.Fatalf("the stored revision after the upgrade: %+v, %v; want no reason", revs, err)
	}
	withReason := old
	withReason.PartialReason = APIPartialBodyTruncated
	for name, in := range map[string]APIRevisionInput{"without a reason": old, "with a reason": withReason, "the specification": spec} {
		if res, err := d.IngestAPIRevision(ctx, in); err != nil || !res.Replay {
			t.Errorf("replay %s after the upgrade: %+v, %v; want a no-op replay", name, res, err)
		}
	}
	var after []string
	rows, err = conn.Query(`SELECT digest FROM asm_api_source_revisions WHERE schedule_id = $1 ORDER BY source_id`, sid)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		after = append(after, s)
	}
	rows.Close()
	if strings.Join(after, ",") != strings.Join(digests, ",") || len(after) != 2 {
		t.Errorf("digests %v -> %v", digests, after)
	}
	if revs, _, _ := d.ListAPISourceRevisions(ctx, sid, "scan", 0, 10); len(revs) != 1 || revs[0].PartialReason != "" {
		t.Errorf("a replay backfilled the reason: %+v", revs)
	}
	startMigrated(t, tmp, embeddedMigrations())
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The constraints and the Go allowlist: only fixed tokens, never on a complete revision; the reason is stored and read
// back; a second reason for the same revision is a conflict.
func TestMigrationAPIPartialReasonConstraints(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "apireasoncons").DSN)
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "reasoncons")
	partial := apiTestRevision(sid, "scan", "o1", "partial", "observation", 1)
	partial.PartialReason = APIPartialBodyTruncated
	if _, err := d.IngestAPIRevision(ctx, partial); err != nil {
		t.Fatal(err)
	}
	complete := apiTestRevision(sid, "spec", "r1", "complete", "specification", 1)
	if _, err := d.IngestAPIRevision(ctx, complete); err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, src := range []string{"scan", "spec"} {
		revs, _, err := d.ListAPISourceRevisions(ctx, sid, src, 0, 10)
		if err != nil || len(revs) != 1 {
			t.Fatalf("%s: %+v %v", src, revs, err)
		}
		reasons[src] = revs[0].PartialReason
	}
	if reasons["scan"] != "body_truncated" || reasons["spec"] != "" {
		t.Errorf("stored reasons %v", reasons)
	}
	// A second, different reason for the same revision id is a conflict; the same one is a replay.
	other := partial
	other.PartialReason = APIPartialBodyRedacted
	if _, err := d.IngestAPIRevision(ctx, other); !errors.Is(err, ErrAPIRevisionConflict) {
		t.Errorf("another reason for the same revision: %v, want ErrAPIRevisionConflict", err)
	}
	if res, err := d.IngestAPIRevision(ctx, partial); err != nil || !res.Replay {
		t.Errorf("same reason: %+v, %v", res, err)
	}
	// The Go allowlist: an unknown token, target text, or a reason on a non-partial revision is refused before the database.
	for name, in := range map[string]APIRevisionInput{
		"an unknown token": func() APIRevisionInput {
			v := apiTestRevision(sid, "scan", "o2", "partial", "observation", 1)
			v.PartialReason = "budget"
			return v
		}(),
		"target text": func() APIRevisionInput {
			v := apiTestRevision(sid, "scan", "o3", "partial", "observation", 1)
			v.PartialReason = "Bearer abc"
			return v
		}(),
		"a complete reason": func() APIRevisionInput {
			v := apiTestRevision(sid, "spec", "r2", "complete", "specification", 1)
			v.PartialReason = "body_truncated"
			return v
		}(),
		"a failed with one": func() APIRevisionInput {
			v := apiTestRevision(sid, "scan", "o4", "failed", "observation", 0)
			v.PartialReason = "body_truncated"
			return v
		}(),
	} {
		if _, err := d.IngestAPIRevision(ctx, in); !errors.Is(err, ErrAPIRevisionInvalid) {
			t.Errorf("%s: %v, want ErrAPIRevisionInvalid", name, err)
		}
	}
	// The database refuses what the Go code would never write.
	for name, q := range map[string]string{
		"an invalid token":           `UPDATE asm_api_source_revisions SET partial_reason = 'Body Truncated' WHERE schedule_id = $1 AND source_id = 'scan'`,
		"target text":                `UPDATE asm_api_source_revisions SET partial_reason = 'x-api-token: abc' WHERE schedule_id = $1 AND source_id = 'scan'`,
		"an overlong token":          `UPDATE asm_api_source_revisions SET partial_reason = '` + strings.Repeat("a", 33) + `' WHERE schedule_id = $1 AND source_id = 'scan'`,
		"a reason on a complete one": `UPDATE asm_api_source_revisions SET partial_reason = 'body_truncated' WHERE schedule_id = $1 AND source_id = 'spec'`,
		"a complete with its reason": `UPDATE asm_api_source_revisions SET coverage = 'complete' WHERE schedule_id = $1 AND source_id = 'scan'`,
	} {
		if _, err := d.Exec(q, sid); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := d.Exec(`UPDATE asm_api_source_revisions SET partial_reason = 'budget_exhausted' WHERE schedule_id = $1 AND source_id = 'scan'`, sid); err != nil {
		t.Errorf("a well-formed token was refused by the database: %v", err)
	}
}
