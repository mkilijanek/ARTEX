-- Guarded drop of migration 5011 (the Benchmark Center tables, issue #251, ADR 0019) after a rollback to a binary that
-- does not ship it. Optional: older binaries ignore the tables and start with ARTEX_SCHEMA_ALLOW_NEWER=5011. Run it with
-- no ARTEX instance running, on the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5011.sql
-- It acts only when 5011 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. Loss is limited to the benchmark runs, their
-- samples and the baseline labels; no task, finding or setting changes.
-- Order of the recipes on a database this release started: this file first, then rollback-drop-5010.sql, then
-- rollback-drop-5009.sql, then rollback-drop-5008.sql, then rollback-drop-5007.sql, then rollback-drop-5006.sql, then
-- rollback-drop-5005.sql, then rollback-drop-5004.sql, then rollback-drop-5003.sql, then rollback-drop-5002.sql, then
-- rollback-0004-index.sql, then rollback-cleanup-ledger.sql (each of those refuses while 5011 is recorded).
-- This file is run by db/benchmark_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5011 THEN
    RAISE EXCEPTION '5011 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5011 AND name = '5011_benchmark_center.sql') THEN
    RAISE EXCEPTION '5011 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5011 AND name = '5011_benchmark_center.sql';
DROP TABLE IF EXISTS benchmark_baselines;
DROP TABLE IF EXISTS benchmark_samples;
DROP TABLE IF EXISTS benchmark_case_results;
DROP TABLE IF EXISTS benchmark_runs;
COMMIT;
