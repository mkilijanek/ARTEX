-- Guarded drop of migration 5020 (the provenance and the once-per-schedule marker of the legacy ASM history import,
-- issue #386, parent #246) after a rollback to a binary that does not ship it. Optional: older binaries ignore the tables
-- and start with ARTEX_SCHEMA_ALLOW_NEWER=5020. Run it with no ARTEX instance running, on the database that was rolled
-- back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5020.sql
-- It acts only when 5020 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. Loss is limited to the import markers and the
-- per-run provenance rows. The imported observations (source legacy_import) stay in the tables of migration 5015, which
-- this recipe does not touch; the next start of a release that ships 5020 imports the history again, and an identical
-- observation is a replay that writes nothing. No schedule, run, artifact, coverage row, task or finding changes.
-- Order of the recipes on a database this release started: rollback-drop-5026.sql first, then rollback-drop-5025.sql, then rollback-drop-5024.sql, then rollback-drop-5023.sql, then rollback-drop-5022.sql, then rollback-drop-5021.sql
-- (this file refuses while either is recorded), then this file, then rollback-drop-5019.sql, then
-- rollback-drop-5018.sql, then rollback-drop-5017.sql, then rollback-drop-5016.sql, then
-- rollback-drop-5015.sql, then rollback-drop-5014.sql, then rollback-drop-5013.sql, then rollback-drop-5012.sql, then
-- rollback-drop-5011.sql, then rollback-drop-5010.sql, then rollback-drop-5009.sql, then rollback-drop-5008.sql, then
-- rollback-drop-5007.sql, then rollback-drop-5006.sql, then rollback-drop-5005.sql, then rollback-drop-5004.sql, then
-- rollback-drop-5003.sql, then rollback-drop-5002.sql, then rollback-0004-index.sql, then rollback-cleanup-ledger.sql
-- (each of those refuses while 5020 is recorded).
-- This file is run by db/asm_legacy_import_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5020 THEN
    RAISE EXCEPTION '5020 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5020 AND name = '5020_asm_legacy_import.sql') THEN
    RAISE EXCEPTION '5020 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5020 AND name = '5020_asm_legacy_import.sql';
DROP TABLE IF EXISTS asm_legacy_import_runs;
DROP TABLE IF EXISTS asm_legacy_imports;
COMMIT;
