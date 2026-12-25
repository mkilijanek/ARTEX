-- Guarded drop of migration 5016 (the ASM run coverage manifest, issue #377, part of #246) after a rollback to a binary
-- that does not ship it. Optional: older binaries ignore the tables and start with ARTEX_SCHEMA_ALLOW_NEWER=5016. Run it
-- with no ARTEX instance running, on the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5016.sql
-- It acts only when 5016 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. Loss is limited to the per-run coverage
-- manifests and their per-run totals. No schedule, run, artifact, API inventory row, task or finding changes.
-- Order of the recipes on a database this release started: rollback-drop-5026.sql first, then rollback-drop-5025.sql, then rollback-drop-5024.sql, then rollback-drop-5023.sql, then rollback-drop-5022.sql, then rollback-drop-5021.sql, then rollback-drop-5020.sql, then rollback-drop-5019.sql, then rollback-drop-5018.sql, then rollback-drop-5017.sql (this file refuses while any
-- of them is recorded), then this file, then rollback-drop-5015.sql, then
-- rollback-drop-5014.sql, then rollback-drop-5013.sql, then rollback-drop-5012.sql, then
-- rollback-drop-5011.sql, then rollback-drop-5010.sql, then rollback-drop-5009.sql, then rollback-drop-5008.sql, then
-- rollback-drop-5007.sql, then rollback-drop-5006.sql, then rollback-drop-5005.sql, then rollback-drop-5004.sql, then
-- rollback-drop-5003.sql, then rollback-drop-5002.sql, then rollback-0004-index.sql, then rollback-cleanup-ledger.sql
-- (each of those refuses while 5016 is recorded).
-- This file is run by db/asm_coverage_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5016 THEN
    RAISE EXCEPTION '5016 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5016 AND name = '5016_asm_run_coverage.sql') THEN
    RAISE EXCEPTION '5016 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5016 AND name = '5016_asm_run_coverage.sql';
DROP TABLE IF EXISTS asm_run_coverage_totals;
DROP TABLE IF EXISTS asm_run_coverage;
COMMIT;
