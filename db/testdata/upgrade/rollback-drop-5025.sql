-- Guarded drop of migration 5025 (durable unverified candidates, issue #386) after a rollback to a binary that does not
-- ship it. Optional: older binaries neither read nor write the three tables and start with ARTEX_SCHEMA_ALLOW_NEWER=5025.
-- Run it with no ARTEX instance running, on the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5025.sql
-- It acts only when 5025 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. It drops asm_candidate_runs,
-- asm_candidate_observations and asm_candidate_assets. Loss is limited to the stored unverified candidates and the
-- per-run notices of their record; after the next start of a release that ships 5025 the runs before it have unknown
-- candidates, never reconstructed. The assets.json artifacts, which list the candidates as before, are not touched. No
-- schedule, run, artifact, verified asset, endpoint, observation, coverage row, task or finding changes.
-- Order of the recipes on a database this release started: rollback-drop-5026.sql first (this file refuses while 5026
-- is recorded), then this file, then rollback-drop-5024.sql, then
-- rollback-drop-5023.sql, then rollback-drop-5022.sql, then rollback-drop-5021.sql, then rollback-drop-5020.sql, then
-- rollback-drop-5019.sql, then rollback-drop-5018.sql, then rollback-drop-5017.sql, then rollback-drop-5016.sql, then
-- rollback-drop-5015.sql, then rollback-drop-5014.sql, then rollback-drop-5013.sql, then rollback-drop-5012.sql, then
-- rollback-drop-5011.sql, then rollback-drop-5010.sql, then rollback-drop-5009.sql, then rollback-drop-5008.sql, then
-- rollback-drop-5007.sql, then rollback-drop-5006.sql, then rollback-drop-5005.sql, then rollback-drop-5004.sql, then
-- rollback-drop-5003.sql, then rollback-drop-5002.sql, then rollback-0004-index.sql, then rollback-cleanup-ledger.sql
-- (each of those refuses while 5025 is recorded).
-- This file is run by db/asm_candidates_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5025 THEN
    RAISE EXCEPTION '5025 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5025 AND name = '5025_asm_candidates.sql') THEN
    RAISE EXCEPTION '5025 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5025 AND name = '5025_asm_candidates.sql';
DROP TABLE IF EXISTS asm_candidate_runs;
DROP TABLE IF EXISTS asm_candidate_observations;
DROP TABLE IF EXISTS asm_candidate_assets;
COMMIT;
