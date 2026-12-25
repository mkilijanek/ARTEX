-- Guarded drop of migration 5026 (listed owned IP literals, issue #386) after a rollback to a binary that does not ship
-- it. Optional: older binaries neither read nor write the table and start with ARTEX_SCHEMA_ALLOW_NEWER=5026.
-- Run it with no ARTEX instance running, on the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5026.sql
-- It acts only when 5026 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. It drops asm_listed_addresses. Loss is limited
-- to the stored listings of owned addresses (scope membership only); after the next start of a release that ships 5026
-- the runs before it have no listing, never reconstructed. No schedule, run, artifact, verified asset, endpoint,
-- observation, coverage row, candidate, task or finding changes, and no assets.json changes: a listing was never part of
-- it.
-- Order of the recipes on a database this release started: this file first, then rollback-drop-5025.sql, then
-- rollback-drop-5024.sql, then rollback-drop-5023.sql, then rollback-drop-5022.sql, then rollback-drop-5021.sql, then
-- rollback-drop-5020.sql, then rollback-drop-5019.sql, then rollback-drop-5018.sql, then rollback-drop-5017.sql, then
-- rollback-drop-5016.sql, then rollback-drop-5015.sql, then rollback-drop-5014.sql, then rollback-drop-5013.sql, then
-- rollback-drop-5012.sql, then rollback-drop-5011.sql, then rollback-drop-5010.sql, then rollback-drop-5009.sql, then
-- rollback-drop-5008.sql, then rollback-drop-5007.sql, then rollback-drop-5006.sql, then rollback-drop-5005.sql, then
-- rollback-drop-5004.sql, then rollback-drop-5003.sql, then rollback-drop-5002.sql, then rollback-0004-index.sql, then
-- rollback-cleanup-ledger.sql (each of those refuses while 5026 is recorded).
-- This file is run by db/asm_listed_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5026 THEN
    RAISE EXCEPTION '5026 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5026 AND name = '5026_asm_listed.sql') THEN
    RAISE EXCEPTION '5026 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5026 AND name = '5026_asm_listed.sql';
DROP TABLE IF EXISTS asm_listed_addresses;
COMMIT;
