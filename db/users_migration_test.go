package db

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5008 (the users table, issue #77, docs/design-analyst-accounts.md section 2.2) and its guarded drop recipe
// testdata/upgrade/rollback-drop-5008.sql. A database this release started has 5008 as its newest fork migration, so the
// recipes of every earlier migration refuse it until 5008 is dropped.

const (
	usersMigration        = "5008_users.sql"
	rollbackDropUsersFile = "rollback-drop-5008.sql"
)

const noUsers = "the releases of every shape predate migration 5008; the first start creates the users table, and seeds one row when the settings hold a password hash"

// isUsersLine reports whether a reference catalog line belongs to an object of migration 5008: the table, its columns,
// constraints, indexes and sequence all carry the table name. The match is on the whole word "users", so that no line of
// another table is taken for it.
func isUsersLine(l string) bool {
	for _, f := range strings.FieldsFunc(l, func(r rune) bool {
		return r == ' ' || r == '.' || r == '(' || r == ')' || r == ',' || r == '"' || r == ':' || r == '\t'
	}) {
		if f == "users" || strings.HasPrefix(f, "users_") {
			return true
		}
	}
	return false
}

// referenceWithoutUsers removes the lines of the objects that migration 5008 creates.
func referenceWithoutUsers(lines []string) []string {
	var out []string
	for _, l := range lines {
		if !isUsersLine(l) {
			out = append(out, l)
		}
	}
	return out
}

// dropUsersMigrationIfRecorded runs the recipe of 5008 when the ledger has it. The recipes of the older migrations refuse a
// ledger whose newest fork migration is 5008, so a test of one of them starts here.
func dropUsersMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	dropAssigneeMigrationIfRecorded(t, d)            // 5010 is newer still and its recipe runs first
	dropChatBridgeApprovalsMigrationIfRecorded(t, d) // 5009 is newer and its recipe runs next
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5008`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropUsersFile); err != nil {
		t.Fatalf("the 5008 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

// A binary that does not ship 5008 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5011 (5009, 5010 and 5011 are on record too),
// leaving the table and the ledger as they are.
func TestMigrationUsersOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "usersolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{usersMigration: nil, chatBridgeApprovalsMigration: nil, assigneeMigration: nil, benchmarkMigration: nil, apiInventoryMigration: nil, schemaClaimsMigration: nil, partialReasonMigration: nil, assetInventoryMigration: nil, runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5008", usersMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5026") // 5009, 5010, 5011, 5012, 5013, 5014, 5015, 5016, 5017, 5019, 5020, 5021, 5022, 5023, 5024, 5025 and 5026 are on record too
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	if !migrationTableExists(t, conn, "users") {
		t.Error("the older binary start removed users")
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop removes the table and the ledger row, only when 5008 is the newest fork migration under its shipped
// name; the next start applies it again.
func TestMigrationUsersDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "usersdrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	// 5009 and 5010 are newer than 5008: their recipes run first, 5010 before 5009.
	requireGuardRefusal(t, "5008 with 5010 on record", rollbackRunScript(t, d.DB, rollbackDropUsersFile), "5008 is not the newest fork migration")
	dropAssigneeMigrationIfRecorded(t, d)
	dropChatBridgeApprovalsMigrationIfRecorded(t, d)
	ctx := context.Background()
	embedded := readLedger(t, d.DB)

	// A newer fork migration on record: the recipe raises and changes nothing.
	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5008 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropUsersFile), "5008 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	// Recorded under another name: refused.
	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5008_renamed.sql' WHERE version = 5008`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5008 under another name", rollbackRunScript(t, d.DB, rollbackDropUsersFile), "5008 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5008`, usersMigration); err != nil {
		t.Fatal(err)
	}

	// The older recipes refuse while 5008 is on record.
	requireGuardRefusal(t, "the 5007 recipe before 5008", rollbackRunScript(t, d.DB, rollbackDropAsmFile), "5007 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropUsersFile); err != nil {
		t.Fatalf("the 5008 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	if migrationTableExists(t, d.DB, "users") {
		t.Error("the recipe left users")
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5008`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5008 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropUsersFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5008")
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	if !migrationTableExists(t, d2.DB, "users") {
		t.Error("the start after the recipe did not re-create users")
	}
}

// From a database that holds the old operator's password hash the migration creates the administrator ARTEX with the
// same hash and leaves the setting where it is (so a downgrade finds its password); from a fresh database it creates no
// row; a second start changes nothing.
func TestMigrationUsersSeedsTheAdministratorFromTheLegacyPassword(t *testing.T) {
	const legacyHash = "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   // not a real hash; only copied
	before5008 := migrationSet(t, fstest.MapFS{usersMigration: nil, chatBridgeApprovalsMigration: nil, assigneeMigration: nil, benchmarkMigration: nil, apiInventoryMigration: nil, schemaClaimsMigration: nil, partialReasonMigration: nil, assetInventoryMigration: nil, runCoverageMigration: nil, discoveryWorkMigration: nil, pruneIndexMigration: nil, operationClaimsMigration: nil, legacyImportMigration: nil, hostScanMigration: nil, indexOrderMigration: nil, sourceKeyMigration: nil, responseDeclarationsMigration: nil, candidatesMigration: nil, listedMigration: nil}) // 5009 and 5010 need the users table

	t.Run("upgrade with a password", func(t *testing.T) {
		tmp := migrationTemp(t, "usersseed")
		startMigrated(t, tmp, before5008)
		conn := tmp.Conn(t)
		if _, err := conn.Exec(`INSERT INTO settings(key, value) VALUES ('auth.password_hash', $1)`, legacyHash); err != nil {
			t.Fatal(err)
		}
		startMigrated(t, tmp, embeddedMigrations())
		var name, role, hash string
		var tv int
		var must bool
		var n int
		if err := conn.QueryRow(`SELECT count(*) FROM users`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("users has %d rows (%v), want 1", n, err)
		}
		if err := conn.QueryRow(`SELECT username, role, password_hash, token_version, must_change_password FROM users`).Scan(&name, &role, &hash, &tv, &must); err != nil {
			t.Fatal(err)
		}
		if name != "ARTEX" || role != "admin" || hash != legacyHash || tv != 0 || must {
			t.Errorf("seeded row = %q %q hash-copied=%v tv=%d must=%v", name, role, hash == legacyHash, tv, must)
		}
		var setting string
		if err := conn.QueryRow(`SELECT value FROM settings WHERE key='auth.password_hash'`).Scan(&setting); err != nil || setting != legacyHash {
			t.Errorf("the legacy setting changed: %v", err)
		}
		startMigrated(t, tmp, embeddedMigrations())
		var n2 int
		var hash2 string
		if err := conn.QueryRow(`SELECT count(*), max(password_hash) FROM users`).Scan(&n2, &hash2); err != nil || n2 != 1 || hash2 != legacyHash {
			t.Errorf("a second start changed users: %d rows, hash kept %v, err %v", n2, hash2 == legacyHash, err)
		}
	})

	t.Run("fresh database", func(t *testing.T) {
		tmp := migrationTemp(t, "usersfresh")
		startMigrated(t, tmp, embeddedMigrations())
		var n int
		if err := tmp.Conn(t).QueryRow(`SELECT count(*) FROM users`).Scan(&n); err != nil || n != 0 {
			t.Errorf("a fresh database has %d users (%v), want none: POST /api/auth/init creates the administrator", n, err)
		}
	})

	t.Run("an empty legacy value seeds nothing", func(t *testing.T) {
		tmp := migrationTemp(t, "usersempty")
		startMigrated(t, tmp, before5008)
		conn := tmp.Conn(t)
		if _, err := conn.Exec(`INSERT INTO settings(key, value) VALUES ('auth.password_hash', '')`); err != nil {
			t.Fatal(err)
		}
		startMigrated(t, tmp, embeddedMigrations())
		var n int
		if err := conn.QueryRow(`SELECT count(*) FROM users`).Scan(&n); err != nil || n != 0 {
			t.Errorf("an empty hash seeded %d users (%v)", n, err)
		}
	})
}

// The table's own constraints: one administrator, case-insensitive unique names, the closed role and name sets.
func TestMigrationUsersConstraints(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "userscons")
	d := startup(t, tmp.DSN)
	ins := func(name, role string) error {
		_, err := d.Exec(`INSERT INTO users (username, display_name, password_hash, role) VALUES ($1, $1, 'h', $2)`, name, role)
		return err
	}
	if err := ins("ARTEX", "admin"); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func() error{
		"a second administrator":      func() error { return ins("other", "admin") },
		"a name that differs by case": func() error { return ins("artex", "analyst") },
		"a role outside the set":      func() error { return ins("x1", "root") },
		"a name with a space":         func() error { return ins("a b", "analyst") },
		"an empty name":               func() error { return ins("", "analyst") },
		"a 65 character name":         func() error { return ins(strings.Repeat("a", 65), "analyst") },
	} {
		if err := f(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := ins("analyst.one-1_x", "analyst"); err != nil {
		t.Errorf("a valid analyst name was refused: %v", err)
	}
}
