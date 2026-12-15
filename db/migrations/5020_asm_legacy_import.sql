-- downgrade-safe: yes: two new tables, no change to an existing table, column or constraint; earlier releases neither read nor write them
-- One-time import of the legacy ASM history (issue #386 [ASM-CORE-M3], parent #246 step 4, ADR 0022 C7): the per-run
-- assets.json artifacts written before the durable model (#383, #384) are imported once, on upgrade, into asm_assets,
-- asm_endpoints and asm_observations with source 'legacy_import'. These two tables record the provenance of that import
-- and make it run exactly once per schedule.
--
-- asm_legacy_imports: one row per schedule whose history was imported. The row is the marker: it is written in the same
-- transaction as the imported rows, so either the whole history of the schedule is imported and marked or nothing is,
-- and a schedule with a row is never imported again. source and coverage are constants: every imported fact is a legacy
-- import whose coverage is unverified (the legacy artifact records no coverage outcome, ADR 0022 C4 and C7). counts is
-- the report of the import, a JSON object of non-negative counters (runs imported and skipped by reason, assets and facts
-- not imported by reason, observations written; db/asm_legacy_import.go names them), at most 2048 bytes. over_cap says a
-- per-schedule bound stopped the import of some of the history; the counters say how much.
--
-- asm_legacy_import_runs: one row per imported run, the source run of its imported observations, with the sha256 of the
-- assets.json artifact that was read and the number of observations it gave. Deleting the run deletes the row (and, by
-- the 5015 cascade, its observations); deleting the schedule deletes both tables' rows. The composite foreign key
-- (run_id, schedule_id) uses the unique index asm_api_runs_scope_uq of migration 5012.
--
-- No coverage row and no coverage marker (asm_run_coverage_totals, migration 5016) is ever written for an imported run:
-- a legacy run keeps coverage version 0, so an imported fact never qualifies an absence in the coverage diff.
CREATE TABLE IF NOT EXISTS asm_legacy_imports (
    schedule_id  BIGINT      PRIMARY KEY REFERENCES asm_schedules(id) ON DELETE CASCADE,
    source       TEXT        NOT NULL DEFAULT 'legacy_import' CHECK (source = 'legacy_import'),
    coverage     TEXT        NOT NULL DEFAULT 'unverified' CHECK (coverage = 'unverified'),
    counts       JSONB       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(counts) = 'object' AND octet_length(counts::text) <= 2048),
    over_cap     BOOLEAN     NOT NULL DEFAULT false,
    completed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS asm_legacy_import_runs (
    schedule_id     BIGINT  NOT NULL REFERENCES asm_legacy_imports(schedule_id) ON DELETE CASCADE,
    run_id          BIGINT  NOT NULL,
    source          TEXT    NOT NULL DEFAULT 'legacy_import' CHECK (source = 'legacy_import'),
    coverage        TEXT    NOT NULL DEFAULT 'unverified' CHECK (coverage = 'unverified'),
    artifact_sha256 TEXT    NOT NULL CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),
    observations    INTEGER NOT NULL CHECK (observations >= 0),
    PRIMARY KEY (schedule_id, run_id),
    CONSTRAINT asm_legacy_import_runs_run_fk FOREIGN KEY (run_id, schedule_id) REFERENCES asm_runs(id, schedule_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS asm_legacy_import_runs_run_idx ON asm_legacy_import_runs (run_id, schedule_id);
