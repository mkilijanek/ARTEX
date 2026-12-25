-- Guarded drop of migration 5024 (ASM API response declarations, issue #324) after a rollback to a binary that does not
-- ship it. Optional: older binaries neither read nor write the two tables and start with ARTEX_SCHEMA_ALLOW_NEWER=5024.
-- Run it with no ARTEX instance running, on the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5024.sql
-- It acts only when 5024 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. It drops asm_api_response_declarations and
-- asm_api_response_sets. Loss is limited to the stored response declarations (statuses, content flags and the retained
-- descriptions of declared responses): every source revision, operation, parameter, claim and change stays, and the
-- revisions that carried declarations keep their ledger rows and digests, so importing the same document again is a
-- replay that restores nothing; after the next start their operations read as unknown responses, never reconstructed,
-- until a new revision of the source is stored. No schedule, run, asset, endpoint, task or finding changes.
-- Order of the recipes on a database this release started: rollback-drop-5026.sql first, then rollback-drop-5025.sql (this file
-- refuses while 5026 or 5025 is recorded), then this file, then rollback-drop-5023.sql, then
-- rollback-drop-5022.sql, then rollback-drop-5021.sql, then rollback-drop-5020.sql, then
-- rollback-drop-5019.sql, then rollback-drop-5018.sql, then rollback-drop-5017.sql, then rollback-drop-5016.sql, then
-- rollback-drop-5015.sql, then rollback-drop-5014.sql, then rollback-drop-5013.sql, then rollback-drop-5012.sql, then
-- rollback-drop-5011.sql, then rollback-drop-5010.sql, then rollback-drop-5009.sql, then rollback-drop-5008.sql, then
-- rollback-drop-5007.sql, then rollback-drop-5006.sql, then rollback-drop-5005.sql, then rollback-drop-5004.sql, then
-- rollback-drop-5003.sql, then rollback-drop-5002.sql, then rollback-0004-index.sql, then rollback-cleanup-ledger.sql
-- (each of those refuses while 5024 is recorded).
-- This file is run by db/asm_api_response_declarations_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5024 THEN
    RAISE EXCEPTION '5024 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5024 AND name = '5024_asm_api_response_declarations.sql') THEN
    RAISE EXCEPTION '5024 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5024 AND name = '5024_asm_api_response_declarations.sql';
DROP TABLE IF EXISTS asm_api_response_declarations;
DROP TABLE IF EXISTS asm_api_response_sets;
COMMIT;
