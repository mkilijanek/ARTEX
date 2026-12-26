-- Guarded drop of migration 5019 (the ASM API operation claims, issue #442, parent #314) after a rollback to a binary
-- that does not ship it. Optional: older binaries ignore the tables and start with ARTEX_SCHEMA_ALLOW_NEWER=5019. Run it
-- with no ARTEX instance running, on the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5019.sql
-- It acts only when 5019 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. Loss is limited to the documented operation
-- claims and their changes. The API inventory of 5012 and the schema claims of 5013 stay; a revision whose operation
-- claims are dropped keeps its ledger row and its digest, so a replay of it with the same claims is still a no-op.
-- Order of the recipes on a database this release started: rollback-drop-5026.sql first, then rollback-drop-5025.sql, then rollback-drop-5024.sql, then rollback-drop-5023.sql, then rollback-drop-5022.sql, then rollback-drop-5021.sql, then rollback-drop-5020.sql (this file refuses while
-- either is recorded), then this file, then rollback-drop-5018.sql, then rollback-drop-5017.sql, then rollback-drop-5016.sql, then
-- rollback-drop-5015.sql, then rollback-drop-5014.sql, then rollback-drop-5013.sql, then rollback-drop-5012.sql, then
-- rollback-drop-5011.sql, then rollback-drop-5010.sql, then rollback-drop-5009.sql, then rollback-drop-5008.sql, then
-- rollback-drop-5007.sql, then rollback-drop-5006.sql, then rollback-drop-5005.sql, then rollback-drop-5004.sql, then
-- rollback-drop-5003.sql, then rollback-drop-5002.sql, then rollback-0004-index.sql, then rollback-cleanup-ledger.sql
-- (each of those refuses while 5019 is recorded).
-- This file is run by db/asm_api_operation_claims_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5019 THEN
    RAISE EXCEPTION '5019 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5019 AND name = '5019_asm_api_operation_claims.sql') THEN
    RAISE EXCEPTION '5019 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5019 AND name = '5019_asm_api_operation_claims.sql';
DROP TABLE IF EXISTS asm_api_operation_claim_changes;
DROP TABLE IF EXISTS asm_api_operation_claims;
COMMIT;
