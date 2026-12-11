-- Guarded drop of migration 5009 (chat_bridge_approvals and the approval columns of chat_bridges) after a rollback to a
-- binary that does not ship it (issue #9, ADR 0017 phase S6). Optional: older binaries ignore the table and the three
-- defaulted columns and start with ARTEX_SCHEMA_ALLOW_NEWER=5009. Run it with no ARTEX instance running, on the
-- database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5009.sql
-- It acts only when 5009 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. Loss is limited to the open approval codes,
-- the list of chats that may decide approvals, the excerpt setting and the per-bridge approval key; the bridges, their
-- allowlists and the decisions already recorded on intercept_pending (decided_via, approver_ref) stay. After this, no chat
-- can decide a request: the web page and the request timeouts are unaffected.
-- Order of the recipes on a database this release started: rollback-drop-5010.sql first (this file refuses while 5010 is recorded), then this file, then rollback-drop-5008.sql, then
-- rollback-drop-5007.sql, then rollback-drop-5006.sql, then rollback-drop-5005.sql, then rollback-drop-5004.sql, then
-- rollback-drop-5003.sql, then rollback-drop-5002.sql, then rollback-0004-index.sql, then rollback-cleanup-ledger.sql
-- (each of those refuses while 5009 is recorded).
-- This file is run by db/chat_bridge_approvals_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5009 THEN
    RAISE EXCEPTION '5009 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5009 AND name = '5009_chat_bridge_approvals.sql') THEN
    RAISE EXCEPTION '5009 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5009 AND name = '5009_chat_bridge_approvals.sql';
DROP TABLE IF EXISTS chat_bridge_approvals;
ALTER TABLE chat_bridges DROP COLUMN IF EXISTS approval_key;
ALTER TABLE chat_bridges DROP COLUMN IF EXISTS approval_excerpt;
ALTER TABLE chat_bridges DROP COLUMN IF EXISTS approval_chats;
COMMIT;
