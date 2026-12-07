-- Guarded drop of migration 5006 (intercept_pending.decided_via and approver_ref) after a rollback to a binary that does not
-- ship it (issue #9, ADR 0017 phase A0). Optional: older binaries ignore both nullable columns and start with
-- ARTEX_SCHEMA_ALLOW_NEWER=5006. Run it with no ARTEX instance running, on the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5006.sql
-- It acts only when 5006 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. Loss is limited to the record of who decided an
-- approval request (the channel and the approver reference); the decisions, their status and their audit JSON stay.
-- Order of the recipes on a database this release started: rollback-drop-5007.sql first (this file refuses while 5007 is
-- recorded), then this file, then rollback-drop-5005.sql, then rollback-drop-5004.sql, then rollback-drop-5003.sql, then
-- rollback-drop-5002.sql, then rollback-0004-index.sql, then rollback-cleanup-ledger.sql (each of those refuses while
-- 5006 is recorded).
-- This file is run by db/intercept_actor_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5006 THEN
    RAISE EXCEPTION '5006 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5006 AND name = '5006_intercept_decision_actor.sql') THEN
    RAISE EXCEPTION '5006 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5006 AND name = '5006_intercept_decision_actor.sql';
ALTER TABLE intercept_pending DROP COLUMN IF EXISTS approver_ref;
ALTER TABLE intercept_pending DROP COLUMN IF EXISTS decided_via;
COMMIT;
