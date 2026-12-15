-- downgrade-safe: yes: widens one CHECK of asm_discovery_work by one kind; earlier releases never write it and read work items only while their run is running, so only a run still running across the rollback can meet a host_scan item they refuse
-- ASM durable per-host port-scan claim (issue #474, part of #392): the kind CHECK of asm_discovery_work (migration 5017)
-- also accepts host_scan, the one port scan of an owned asset of a run. Its target is the asset's host (a name, or an
-- address for an asset recorded by its address); like every kind but endpoint_probe it has no endpoint fields. The item
-- is claimed, fenced, settled and retried like the other kinds (db.ClaimASMWork and the functions beside it), so a host
-- is scanned once per run across executors and restarts, and a restart resumes without rescanning finished hosts.
-- No row, column or other constraint changes. The constraint keeps its name (PostgreSQL's name for the inline CHECK of
-- 5017), so the drop recipe can restore the 5017 definition.
ALTER TABLE asm_discovery_work DROP CONSTRAINT IF EXISTS asm_discovery_work_kind_check;
ALTER TABLE asm_discovery_work ADD CONSTRAINT asm_discovery_work_kind_check
    CHECK (kind IN ('seed_domain', 'ct_names', 'dns_resolve', 'rdap_asn', 'endpoint_probe', 'host_scan'));
