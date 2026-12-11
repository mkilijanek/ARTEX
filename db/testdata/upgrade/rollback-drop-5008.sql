-- Guarded drop of migration 5008 (the users table) after a rollback to a binary that does not ship it (issue #77,
-- docs/design-analyst-accounts.md). Optional: the table is ignored by older binaries, which start with
-- ARTEX_SCHEMA_ALLOW_NEWER=5008, and they keep authenticating against settings.auth.password_hash, which 5008 never
-- removes. Run it with no ARTEX instance running, on the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5008.sql
-- It acts only when 5008 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. Loss is limited to the accounts: the analysts
-- the administrator created, their display names and the record of which names were used. The administrator's password
-- is kept in settings.auth.password_hash by the releases that ship 5008 (dual write), so the older binary accepts the
-- current one. Comments written by an analyst keep their author name; the older binary shows it as plain text.
-- Order of the recipes on a database this release started: rollback-drop-5010.sql first, then rollback-drop-5009.sql (this file refuses while either is recorded), then this file, then rollback-drop-5007.sql, then
-- rollback-drop-5006.sql, then rollback-drop-5005.sql, then rollback-drop-5004.sql, then rollback-drop-5003.sql, then
-- rollback-drop-5002.sql, then rollback-0004-index.sql, then rollback-cleanup-ledger.sql (each of those refuses while 5008
-- is recorded).
-- This file is run by db/users_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5008 THEN
    RAISE EXCEPTION '5008 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5008 AND name = '5008_users.sql') THEN
    RAISE EXCEPTION '5008 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5008 AND name = '5008_users.sql';
DROP TABLE IF EXISTS users;
COMMIT;
