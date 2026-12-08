-- Guarded drop of migration 5007 (asm_run_artifacts, asm_runs, asm_schedules) after a rollback to a binary that does not
-- ship it (issue #220, ADR 0018 phase 2). Optional: the tables are ignored by older binaries, which start with
-- ARTEX_SCHEMA_ALLOW_NEWER=5007. Run it with no ARTEX instance running, on the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5007.sql
-- It acts only when 5007 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. Loss is limited to the ASM schedules (scope,
-- limits, authorization record, uploaded inventory), the run records and the stored run artifacts: nothing else
-- references them, and the tasks, findings and assets a later phase writes for a run are ordinary rows that stay.
-- Order of the recipes on a database this release started: this file first, then rollback-drop-5006.sql, then
-- rollback-drop-5005.sql, then rollback-drop-5004.sql, then rollback-drop-5003.sql, then rollback-drop-5002.sql, then
-- rollback-0004-index.sql, then rollback-cleanup-ledger.sql (each of those refuses while 5007 is recorded).
-- This file is run by db/asm_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5007 THEN
    RAISE EXCEPTION '5007 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5007 AND name = '5007_asm_schedules.sql') THEN
    RAISE EXCEPTION '5007 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5007 AND name = '5007_asm_schedules.sql';
DROP TABLE IF EXISTS asm_run_artifacts;
DROP TABLE IF EXISTS asm_runs;
DROP TABLE IF EXISTS asm_schedules;
COMMIT;
