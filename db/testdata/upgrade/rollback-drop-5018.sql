-- Guarded drop of migration 5018 (the index of the operation-observation foreign key of asm_api_parameter_observations,
-- issue #425) after a rollback to a binary that does not ship it. Optional: older binaries do not depend on the index and
-- start with ARTEX_SCHEMA_ALLOW_NEWER=5018. Run it with no ARTEX instance running, on the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5018.sql
-- It acts only when 5018 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. Nothing is lost but the index: no table, row or
-- constraint changes, and pruning API revision details is slower again without it.
-- Order of the recipes on a database this release started: rollback-drop-5026.sql first, then rollback-drop-5025.sql, then rollback-drop-5024.sql, then rollback-drop-5023.sql, then rollback-drop-5022.sql, then rollback-drop-5021.sql, then rollback-drop-5020.sql, then rollback-drop-5019.sql (this
-- file refuses while any of them is recorded), then this file, then rollback-drop-5017.sql, then rollback-drop-5016.sql, then
-- rollback-drop-5015.sql, then rollback-drop-5014.sql, then rollback-drop-5013.sql, then rollback-drop-5012.sql, then
-- rollback-drop-5011.sql, then rollback-drop-5010.sql, then rollback-drop-5009.sql, then rollback-drop-5008.sql, then
-- rollback-drop-5007.sql, then rollback-drop-5006.sql, then rollback-drop-5005.sql, then rollback-drop-5004.sql, then
-- rollback-drop-5003.sql, then rollback-drop-5002.sql, then rollback-0004-index.sql, then rollback-cleanup-ledger.sql
-- (each of those refuses while 5018 is recorded).
-- This file is run by db/asm_api_prune_index_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5018 THEN
    RAISE EXCEPTION '5018 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5018 AND name = '5018_asm_api_parameter_observation_fk_index.sql') THEN
    RAISE EXCEPTION '5018 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5018 AND name = '5018_asm_api_parameter_observation_fk_index.sql';
DROP INDEX IF EXISTS asm_api_parameter_observations_opobs_idx;
COMMIT;
