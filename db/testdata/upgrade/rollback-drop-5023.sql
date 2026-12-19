-- Guarded drop of migration 5023 (source in the primary key of asm_observations, issue #542, ADR 0022 C7) after a
-- rollback to a binary that does not ship it. Optional while no run holds two sources for one subject and kind: older
-- binaries read and write the same rows and start with ARTEX_SCHEMA_ALLOW_NEWER=5023. Run it with no ARTEX instance
-- running, on the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5023.sql
-- It acts only when 5023 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. It restores the schema of 5022: the primary key
-- of 5015 (schedule_id, run_id, subject_kind, subject_key, kind). That key holds one row per subject and kind of a run,
-- so where a run holds more than one source for a subject and kind, the recipe first keeps one row and deletes the
-- others, deterministically: the newest observed_at, then the smallest source in byte order (COLLATE "C"), the rule
-- by which the assets.json projection picks a single value. Loss is limited to those other sources' rows: their
-- fields (for dns_a and dns_aaaa, the addresses only they reported) and evidence references. On a database where no
-- run has two sources for one subject and kind (every database of this release's producers) nothing is deleted. No
-- schedule, run, asset, endpoint, coverage manifest, work item, task or finding changes.
-- Order of the recipes on a database this release started: rollback-drop-5024.sql first (this file refuses while 5024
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
END $$;
DELETE FROM schema_migrations WHERE version = 5023 AND name = '5023_asm_observation_source_key.sql';
DELETE FROM asm_observations o
USING (SELECT schedule_id, run_id, subject_kind, subject_key, kind, source,
              row_number() OVER (PARTITION BY schedule_id, run_id, subject_kind, subject_key, kind
                                 ORDER BY observed_at DESC, source COLLATE "C") AS keep_rank
       FROM asm_observations) r
WHERE r.keep_rank > 1
  AND o.schedule_id = r.schedule_id AND o.run_id = r.run_id AND o.subject_kind = r.subject_kind
  AND o.subject_key = r.subject_key AND o.kind = r.kind AND o.source = r.source;
ALTER TABLE asm_observations
    DROP CONSTRAINT IF EXISTS asm_observations_pkey,
    ADD CONSTRAINT asm_observations_pkey PRIMARY KEY (schedule_id, run_id, subject_kind, subject_key, kind);
COMMIT;
