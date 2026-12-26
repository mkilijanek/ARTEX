-- Guarded drop of migration 5013 (the ASM API schema claims, issue #323, parent #314) after a rollback to a binary that
-- does not ship it. Optional: older binaries ignore the tables and start with ARTEX_SCHEMA_ALLOW_NEWER=5013. Run it with
-- no ARTEX instance running, on the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5013.sql
-- It acts only when 5013 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. Loss is limited to the schema claims and the
-- claim changes. The API inventory of 5012 (origins, operations, parameters, the revision ledger, observations and
-- changes) stays; a revision whose claims are dropped keeps its ledger row and its digest, so a replay of it with the same
-- claims is still a no-op.
-- Order of the recipes on a database this release started: rollback-drop-5026.sql first, then rollback-drop-5025.sql, then rollback-drop-5024.sql, then rollback-drop-5023.sql, then rollback-drop-5022.sql, then rollback-drop-5021.sql, then rollback-drop-5020.sql, then rollback-drop-5019.sql, then rollback-drop-5018.sql, then rollback-drop-5017.sql, then rollback-drop-5016.sql,
-- then rollback-drop-5015.sql,
-- then rollback-drop-5014.sql (this file refuses while any of them is recorded), then this file, then rollback-drop-5012.sql, then
-- rollback-drop-5011.sql, then rollback-drop-5010.sql, then rollback-drop-5009.sql, then rollback-drop-5008.sql, then
-- rollback-drop-5007.sql, then rollback-drop-5006.sql, then rollback-drop-5005.sql, then rollback-drop-5004.sql, then
-- rollback-drop-5003.sql, then rollback-drop-5002.sql, then rollback-0004-index.sql, then rollback-cleanup-ledger.sql
-- (each of those refuses while 5013 is recorded).
-- This file is run by db/asm_api_schema_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5013 THEN
    RAISE EXCEPTION '5013 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5013 AND name = '5013_asm_api_schema_claims.sql') THEN
    RAISE EXCEPTION '5013 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5013 AND name = '5013_asm_api_schema_claims.sql';
DROP TABLE IF EXISTS asm_api_claim_changes;
DROP TABLE IF EXISTS asm_api_schema_claims;
COMMIT;
