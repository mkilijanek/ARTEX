-- Guarded drop of migration 5010 (the finding assignee column and its audit table, issue #78,
-- docs/design-analyst-accounts.md section 5) after a rollback to a binary that does not ship it. Optional: older binaries
-- ignore the column and the table and start with ARTEX_SCHEMA_ALLOW_NEWER=5010. Run it with no ARTEX instance running, on
-- the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5010.sql
-- It acts only when 5010 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. Loss is limited to the assignments and their
-- history; no finding, status or comment changes.
-- Order of the recipes on a database this release started: this file first, then rollback-drop-5009.sql, then rollback-drop-5008.sql, then
-- rollback-drop-5007.sql, then rollback-drop-5006.sql, then rollback-drop-5005.sql, then rollback-drop-5004.sql, then
-- rollback-drop-5003.sql, then rollback-drop-5002.sql, then rollback-0004-index.sql, then rollback-cleanup-ledger.sql (each of
-- those refuses while 5010 is recorded).
-- This file is run by db/finding_assignee_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5010 THEN
    RAISE EXCEPTION '5010 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5010 AND name = '5010_finding_assignee.sql') THEN
    RAISE EXCEPTION '5010 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5010 AND name = '5010_finding_assignee.sql';
DROP TABLE IF EXISTS finding_assignment_events;
DROP INDEX IF EXISTS idx_findings_assignee;
ALTER TABLE findings DROP COLUMN IF EXISTS assignee_id;
COMMIT;
