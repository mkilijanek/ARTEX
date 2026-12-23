-- downgrade-safe: yes: three new tables, no change to an existing table, column or constraint; earlier releases neither read nor write them
-- Durable unverified candidates (issue #386, ADR 0022 section 2.4 "C7 bounds and non-retained values", owner decision of
-- 2026-12-22). Provisional number: the next free one after 5024 when this was written; renumber before merge if another
-- migration lands first.
--
-- A candidate is a host the guard did not prove owned (assets.json ownership "unverified"). It is unverified metadata
-- only, kept apart from the verified inventory of 5015 (asm_assets, asm_endpoints, asm_observations), which no row here
-- ever changes. ownership 'unverified' and basis 'inferred' are constants, by CHECK: a candidate row is no observation of
-- presence, no coverage outcome and no evidence for a removal, a resolution or the scope. A row holds the host, its
-- resolved addresses, its third-party and external-hosting classification, the source, the run and the time; there is no
-- column for a banner, an issuer, certificate text, a secret or a digest of one.
--
-- asm_candidate_assets: one row per candidate host of a schedule (the asm.AssetKey digest over the schedule id).
-- first_seen and last_seen only move outwards. asm_candidate_observations: what one run stored about one candidate, at
-- most one row per (run, asset). addrs is a JSON array of at most 64 addresses. The CHECK limits each element to a short
-- string (2 to 45 characters) of lower-case hex digits, colons and dots; it does not prove the element is an address
-- (hex-only text passes it). Address validity, and with it the exclusion of banners and digests, is enforced by the
-- netip validation of the write path (db.prepareASMCandidates). asm_candidate_runs: the notice of each
-- run that stored its candidates: how many it offered, recorded, left out by the per-run cap (truncated) or could not
-- store (unstorable), and whether the record was refused (the candidates its baseline references did not fit under the
-- cap); recorded is at most 2000, the per-run cap. A run without a notice has unknown candidates.
--
-- The run writes all three in its finalize transaction (db.ASMRunTx.RecordCandidates), so they commit with the run or not
-- at all. The per-schedule bounds (20,000 observations, 20,000 assets) are kept by the pruning of that write: the oldest
-- observations first, never those of the run being written or of the newest complete run, then the assets no observation
-- links. Deleting a run deletes its observations and its notice; deleting the schedule deletes everything. The composite
-- foreign keys (run_id, schedule_id) use the unique index asm_api_runs_scope_uq of migration 5012.
CREATE TABLE IF NOT EXISTS asm_candidate_assets (
    schedule_id BIGINT      NOT NULL REFERENCES asm_schedules(id) ON DELETE CASCADE,
    asset_key   TEXT        NOT NULL CHECK (asset_key ~ '^[0-9a-f]{64}$'),
    host        TEXT        NOT NULL CHECK (length(host) BETWEEN 1 AND 255),
    ownership   TEXT        NOT NULL DEFAULT 'unverified' CHECK (ownership = 'unverified'),
    basis       TEXT        NOT NULL DEFAULT 'inferred' CHECK (basis = 'inferred'),
    first_seen  TIMESTAMPTZ NOT NULL,
    last_seen   TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (schedule_id, asset_key),
    CONSTRAINT asm_candidate_assets_host_uq UNIQUE (schedule_id, host),
    CONSTRAINT asm_candidate_assets_seen_check CHECK (first_seen <= last_seen)
);
CREATE INDEX IF NOT EXISTS asm_candidate_assets_seen_idx ON asm_candidate_assets (schedule_id, last_seen, asset_key);

CREATE TABLE IF NOT EXISTS asm_candidate_observations (
    schedule_id      BIGINT      NOT NULL REFERENCES asm_schedules(id) ON DELETE CASCADE,
    run_id           BIGINT      NOT NULL,
    asset_key        TEXT        NOT NULL,
    ownership        TEXT        NOT NULL DEFAULT 'unverified' CHECK (ownership = 'unverified'),
    basis            TEXT        NOT NULL DEFAULT 'inferred' CHECK (basis = 'inferred'),
    source           TEXT        NOT NULL CHECK (source ~ '^[a-z0-9_]{1,64}$'),
    addrs            JSONB       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(addrs) = 'array' AND jsonb_array_length(addrs) <= 64
                                     AND NOT jsonb_path_exists(addrs, '$[*] ? (@.type() != "string" || !(@ like_regex "^[0-9a-f:.]{2,45}$"))')),
    third_party      BOOLEAN     NOT NULL DEFAULT false,
    external_hosting BOOLEAN     NOT NULL DEFAULT false,
    observed_at      TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (schedule_id, run_id, asset_key),
    CONSTRAINT asm_candidate_observations_run_fk FOREIGN KEY (run_id, schedule_id) REFERENCES asm_runs(id, schedule_id) ON DELETE CASCADE,
    CONSTRAINT asm_candidate_observations_asset_fk FOREIGN KEY (schedule_id, asset_key) REFERENCES asm_candidate_assets(schedule_id, asset_key) DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX IF NOT EXISTS asm_candidate_observations_asset_idx ON asm_candidate_observations (schedule_id, asset_key);
CREATE INDEX IF NOT EXISTS asm_candidate_observations_age_idx ON asm_candidate_observations (schedule_id, observed_at, run_id, asset_key);
CREATE INDEX IF NOT EXISTS asm_candidate_observations_run_idx ON asm_candidate_observations (run_id, schedule_id);

CREATE TABLE IF NOT EXISTS asm_candidate_runs (
    run_id      BIGINT      PRIMARY KEY,
    schedule_id BIGINT      NOT NULL,
    offered     INTEGER     NOT NULL CHECK (offered >= 0),
    recorded    INTEGER     NOT NULL CHECK (recorded BETWEEN 0 AND 2000),
    truncated   INTEGER     NOT NULL DEFAULT 0 CHECK (truncated >= 0),
    unstorable  INTEGER     NOT NULL DEFAULT 0 CHECK (unstorable >= 0),
    refused     BOOLEAN     NOT NULL DEFAULT false,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT asm_candidate_runs_counts_check CHECK (recorded + truncated + unstorable = offered AND (NOT refused OR recorded = 0)),
    CONSTRAINT asm_candidate_runs_run_fk FOREIGN KEY (run_id, schedule_id) REFERENCES asm_runs(id, schedule_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS asm_candidate_runs_schedule_idx ON asm_candidate_runs (schedule_id);
