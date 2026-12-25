-- Guarded drop of migration 5021 (the host_scan kind of the ASM durable work items, issue #474, part of #392) after a
-- rollback to a binary that does not ship it. Optional: older binaries never write host_scan items and start with
-- ARTEX_SCHEMA_ALLOW_NEWER=5021, and they read work items only of a running run; run it when a run was still running
-- across the rollback, whose host_scan items they refuse to read. Run it with no ARTEX instance running, on the database that was rolled back:
--   psql -v ON_ERROR_STOP=1 -f rollback-drop-5021.sql
-- It acts only when 5021 is the newest fork migration in the ledger and its row has the name of the shipped file, and
-- raises, changing nothing, otherwise: restore the pre-upgrade dump then. Loss is limited to the host_scan work items
-- (their port_scan coverage attempts, the scanned ports and the actions.log lines stay); the per-run totals keep
-- counting them, so a run's cap stays conservative. The kind CHECK of asm_discovery_work is restored to its 5017
-- definition. No schedule, run, artifact, other work item, coverage manifest, inventory row, task or finding changes.
-- Order of the recipes on a database this release started: rollback-drop-5026.sql first, then rollback-drop-5025.sql, then rollback-drop-5024.sql, then rollback-drop-5023.sql, then rollback-drop-5022.sql (this file refuses while 5023 or 5022
-- is recorded), then this file, then rollback-drop-5020.sql, then
-- rollback-drop-5019.sql, then rollback-drop-5018.sql, then
-- rollback-drop-5017.sql, then rollback-drop-5016.sql, then
-- rollback-drop-5015.sql, then rollback-drop-5014.sql, then rollback-drop-5013.sql, then rollback-drop-5012.sql, then
-- rollback-drop-5011.sql, then rollback-drop-5010.sql, then rollback-drop-5009.sql, then rollback-drop-5008.sql, then
-- rollback-drop-5007.sql, then rollback-drop-5006.sql, then rollback-drop-5005.sql, then rollback-drop-5004.sql, then
-- rollback-drop-5003.sql, then rollback-drop-5002.sql, then rollback-0004-index.sql, then rollback-cleanup-ledger.sql
-- (each of those refuses while 5021 is recorded).
-- This file is run by db/asm_host_scan_work_migration_test.go.
BEGIN;
SELECT pg_advisory_xact_lock(7337741001);
DO $$
BEGIN
  IF (SELECT max(version) FROM schema_migrations WHERE version >= 5000) IS DISTINCT FROM 5021 THEN
    RAISE EXCEPTION '5021 is not the newest fork migration: restore the pre-upgrade dump instead';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 5021 AND name = '5021_asm_discovery_work_host_scan.sql') THEN
    RAISE EXCEPTION '5021 is recorded under another name: restore the pre-upgrade dump instead';
  END IF;
END $$;
DELETE FROM schema_migrations WHERE version = 5021 AND name = '5021_asm_discovery_work_host_scan.sql';
DELETE FROM asm_discovery_work WHERE kind = 'host_scan';
ALTER TABLE asm_discovery_work DROP CONSTRAINT IF EXISTS asm_discovery_work_kind_check;
ALTER TABLE asm_discovery_work ADD CONSTRAINT asm_discovery_work_kind_check
    CHECK (kind IN ('seed_domain', 'ct_names', 'dns_resolve', 'rdap_asn', 'endpoint_probe'));
COMMIT;
