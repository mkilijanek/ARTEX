-- Guarded drop of migration 5023 (source in the primary key of asm_observations, issue #542, ADR 0022 C7) after a
-- rollback to a binary that does not ship it. Optional while no run holds two sources for one subject and kind: older
-- binaries read and write the same rows and start with ARTEX_SCHEMA_ALLOW_NEWER=5023. Run it with no ARTEX instance
-- running, on the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5023.sql
-- It acts only when 5023 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. It restores the schema of 5022: the primary key
-- of 5015 (schedule_id, run_id, subject_kind, subject_key, kind). That key holds one row per subject and kind of a run,
-- so it cannot hold the rows of a run where more than one source observed one subject and kind. The recipe never
-- deletes such evidence (#561: every source-specific observation is kept): where any (schedule_id, run_id,
-- subject_kind, subject_key, kind) has more than one source, it raises, changing nothing (not the ledger, not the key,
-- not a row), and the operator restores the pre-upgrade dump instead. On a database where no run has two sources for
-- one subject and kind (every database of this release's producers) it deletes no row. No schedule, run, asset,
-- endpoint, observation, coverage manifest, work item, task or finding changes.
-- Order of the recipes on a database this release started: rollback-drop-5026.sql first, then rollback-drop-5025.sql, then rollback-drop-5024.sql (this file refuses while 5024
-- is recorded), then this file, then rollback-drop-5022.sql, then
-- rollback-drop-5021.sql, then rollback-drop-5020.sql, then
-- rollback-drop-5019.sql, then rollback-drop-5018.sql, then rollback-drop-5017.sql, then rollback-drop-5016.sql, then
-- rollback-drop-5015.sql, then rollback-drop-5014.sql, then rollback-drop-5013.sql, then rollback-drop-5012.sql, then
-- rollback-drop-5011.sql, then rollback-drop-5010.sql, then rollback-drop-5009.sql, then rollback-drop-5008.sql, then
-- rollback-drop-5007.sql, then rollback-drop-5006.sql, then rollback-drop-5005.sql, then rollback-drop-5004.sql, then
-- rollback-drop-5003.sql, then rollback-drop-5002.sql, then rollback-0004-index.sql, then rollback-cleanup-ledger.sql
-- (each of those refuses while 5023 or 5024 is recorded).
-- This file is run by db/asm_observation_source_key_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5023 THEN
    RAISE EXCEPTION '5023 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5023 AND name = '5023_asm_observation_source_key.sql') THEN
    RAISE EXCEPTION '5023 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
  IF EXISTS (SELECT 1 FROM asm_observations
             GROUP BY schedule_id, run_id, subject_kind, subject_key, kind HAVING count(*) > 1) THEN
    RAISE EXCEPTION 'a run holds more than one source for one subject and kind: the key of 5015 cannot keep them and this recipe deletes no observation; restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5023 AND name = '5023_asm_observation_source_key.sql';
ALTER TABLE asm_observations
    DROP CONSTRAINT IF EXISTS asm_observations_pkey,
    ADD CONSTRAINT asm_observations_pkey PRIMARY KEY (schedule_id, run_id, subject_kind, subject_key, kind);
COMMIT;
