package db

import (
	"context"
	"testing"
	"testing/fstest"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Migration 5009 (remote approvals from a chat, issue #9, ADR 0017 phase S6) and its guarded drop recipe
// testdata/upgrade/rollback-drop-5009.sql. A database this release started has 5009 as its newest fork migration, so the
// recipes of every earlier migration refuse it until 5009 is dropped.

const (
	chatBridgeApprovalsMigration        = "5009_chat_bridge_approvals.sql"
	rollbackDropChatBridgeApprovalsFile = "rollback-drop-5009.sql"
)

const noChatBridgeApprovals = "the releases of every shape predate migration 5009; the first start creates the table, which holds no row"

var chatBridgeApprovalColumns = []string{"approval_chats", "approval_excerpt", "approval_key"}

// dropChatBridgeApprovalsMigrationIfRecorded runs the recipe of 5009 when the ledger has it. The recipes of the older
// migrations refuse a ledger whose newest fork migration is 5009, so a test of one of them starts here.
func dropChatBridgeApprovalsMigrationIfRecorded(t *testing.T, d *DB) {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5009`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		return
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropChatBridgeApprovalsFile); err != nil {
		t.Fatalf("the 5009 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
}

func chatBridgeColumnExists(t *testing.T, d *DB, column string) bool {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema()
		AND table_name = 'chat_bridges' AND column_name = $1`, column).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// A binary that does not ship 5009 refuses a database that applied it, and starts with ARTEX_SCHEMA_ALLOW_NEWER=5009,
// leaving the table, the columns and the ledger as they are.
func TestMigrationChatBridgeApprovalsOlderBinaryRefusesUnlessAllowed(t *testing.T) {
	tmp := migrationTemp(t, "cbaolder")
	startMigrated(t, tmp, embeddedMigrations())
	older := migrationSet(t, fstest.MapFS{chatBridgeApprovalsMigration: nil})

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "")
	requireRefusal(t, tmp, older, "unknown", "5009", chatBridgeApprovalsMigration, "ARTEX_SCHEMA_ALLOW_NEWER")

	t.Setenv("ARTEX_SCHEMA_ALLOW_NEWER", "5009")
	startMigrated(t, tmp, older)
	conn := tmp.Conn(t)
	var n int
	if err := conn.QueryRow(`SELECT count(*) FROM information_schema.tables WHERE table_name = 'chat_bridge_approvals'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("the older binary start removed chat_bridge_approvals (%d, %v)", n, err)
	}
	for _, c := range chatBridgeApprovalColumns {
		if err := conn.QueryRow(`SELECT count(*) FROM information_schema.columns WHERE table_name = 'chat_bridges' AND column_name = $1`, c).Scan(&n); err != nil || n != 1 {
			t.Errorf("the older binary start removed chat_bridges.%s (%d, %v)", c, n, err)
		}
	}
	requireEmbeddedLedger(t, readLedger(t, conn))
}

// The guarded drop removes the table, the columns and the ledger row, only when 5009 is the newest fork migration under
// its shipped name; the next start applies it again. The bridge row and a decision already recorded stay.
func TestMigrationChatBridgeApprovalsDropRecipeIsGuardedAndReversible(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "cbadrop")
	d := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	// 5010 is newer than 5009: its recipe runs first and the 5009 recipe refuses while 5010 is on record.
	requireGuardRefusal(t, "5009 with 5010 on record", rollbackRunScript(t, d.DB, rollbackDropChatBridgeApprovalsFile), "5009 is not the newest fork migration")
	dropAssigneeMigrationIfRecorded(t, d)
	ctx := context.Background()
	embedded := readLedger(t, d.DB)

	var pendingID int64
	if err := d.QueryRow(`INSERT INTO intercept_pending(tool_name, status, decided_via, approver_ref)
		VALUES ('Write', 'allowed', 'chat:signal', '0123456789abcdef0123456789abcdef') RETURNING id`).Scan(&pendingID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO chat_bridges(kind, allowed_chats, approval_chats) VALUES ('signal', '["a"]', '["a"]')`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO chat_bridge_approvals(kind, pending_id, chat_id, code_hmac, expires_at) VALUES ('signal', $1, 'a', '\x00', NOW() + INTERVAL '1 minute')`, pendingID); err != nil {
		t.Fatal(err)
	}

	// A newer fork migration on record: the recipe raises and changes nothing.
	if _, err := d.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, checksum, applied_at) VALUES (5999, '5999_future.sql', 'synthetic', $1)`, embedded[0].appliedAt); err != nil {
		t.Fatal(err)
	}
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "5009 with 5999 on record", rollbackRunScript(t, d.DB, rollbackDropChatBridgeApprovalsFile), "5009 is not the newest fork migration")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	if _, err := d.ExecContext(ctx, `DELETE FROM schema_migrations WHERE version = 5999`); err != nil {
		t.Fatal(err)
	}

	// Recorded under another name: refused.
	if _, err := d.Exec(`UPDATE schema_migrations SET name = '5009_renamed.sql' WHERE version = 5009`); err != nil {
		t.Fatal(err)
	}
	requireGuardRefusal(t, "5009 under another name", rollbackRunScript(t, d.DB, rollbackDropChatBridgeApprovalsFile), "5009 is recorded under another name")
	if _, err := d.Exec(`UPDATE schema_migrations SET name = $1 WHERE version = 5009`, chatBridgeApprovalsMigration); err != nil {
		t.Fatal(err)
	}

	// The older recipes refuse while 5009 is on record.
	requireGuardRefusal(t, "the 5008 recipe before 5009", rollbackRunScript(t, d.DB, rollbackDropUsersFile), "5008 is not the newest fork migration")

	if err := rollbackRunScript(t, d.DB, rollbackDropChatBridgeApprovalsFile); err != nil {
		t.Fatalf("the 5009 drop failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'chat_bridge_approvals'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the recipe left chat_bridge_approvals (%d, %v)", n, err)
	}
	for _, c := range chatBridgeApprovalColumns {
		if chatBridgeColumnExists(t, d, c) {
			t.Errorf("the recipe left chat_bridges.%s", c)
		}
	}
	var status string
	if err := d.QueryRow(`SELECT status FROM intercept_pending WHERE id = $1`, pendingID).Scan(&status); err != nil || status != "allowed" {
		t.Errorf("the decision row after the recipe: status %q, err %v", status, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM chat_bridges WHERE kind = 'signal'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("the bridge row after the recipe: %d, %v", n, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version = 5009`).Scan(&n); err != nil || n != 0 {
		t.Errorf("the ledger row of 5009 is still there (%d, %v)", n, err)
	}
	if granted, waiting, err := dbtest.AtomicAdvisoryLocks(ctx, d.DB, schemaMigrationLockKey); err != nil || granted != 0 || waiting != 0 {
		t.Errorf("after the recipe: %d granted and %d waiting locks (err %v), want 0 and 0", granted, waiting, err)
	}
	if err := rollbackRunScript(t, d.DB, rollbackDropChatBridgeApprovalsFile); err == nil {
		t.Error("a second run of the recipe succeeded on a ledger without 5009")
	}

	d2 := startup(t, tmp.DSN)
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
	for _, c := range chatBridgeApprovalColumns {
		if !chatBridgeColumnExists(t, d2, c) {
			t.Errorf("the start after the recipe did not re-create chat_bridges.%s", c)
		}
	}
}
