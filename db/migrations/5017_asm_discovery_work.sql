-- downgrade-safe: yes: two new tables, no change to an existing table, column or constraint; earlier releases neither read nor write them
-- ASM durable discovery work items (issue #388, part of #246 step 5, ADR 0022 section 2.5 with its clarification C5):
-- the restart-safe form of asm.DurableWorkItem, one row per (run, item). Only fixed tokens are stored. item_id is the
-- asm.WorkItemID digest (schedule, scope and policy revision, kind and the item key; for endpoint_probe the
-- asm.EndpointKey of #382, so two virtual hosts on one ip:port are two rows). kind is the check type, target the canonical
-- target the classifier and gate check (a host name, "AS<number>" or "ip:port"), origin the key of the producing item.
-- An endpoint_probe row keeps the parts of its endpoint identity (asset_key, transport, scheme, vhost; IP and port are
-- the target) and endpoint_key, which db re-derives and compares on every read; every other kind has them empty.
-- scope_revision and policy_revision are the effective revisions the item was planned under: an item of another
-- revision is stale and never claimed. state is the lifecycle of ADR 0022 C5 (planned, running, done, failed, skipped);
-- attempts counts the claims (it is also the claim generation that fences a settle) and is bounded by max_attempts
-- (1 to 16, asm.MaxWorkAttempts); outcome is the coverage outcome of the last settled attempt (not_run before any),
-- detail an optional fixed token, evidence an optional opaque evidence reference (never evidence content).
-- db.EnqueueASMWork, ClaimASMWork, SettleASMWork, RecoverASMWork and RetireStaleASMWork apply the asm transitions under
-- a per-run advisory lock; asm_discovery_work_totals keeps, per run, the accepted items (bounded by the cap, at most
-- 20000 = asm.MaxToolCalls), the truncated items recorded as skipped rows (bounded the same way) and the truncated offers
-- beyond those (counted only), so the cap is checked without scanning the run. Deleting a run (or its schedule) deletes
-- its work items and its totals.
CREATE TABLE IF NOT EXISTS asm_discovery_work (
    run_id          BIGINT      NOT NULL REFERENCES asm_runs(id) ON DELETE CASCADE,
    item_id         TEXT        NOT NULL CHECK (item_id ~ '^[0-9a-f]{64}$'),
    schedule_id     BIGINT      NOT NULL REFERENCES asm_schedules(id) ON DELETE CASCADE,
    kind            TEXT        NOT NULL CHECK (kind IN ('seed_domain', 'ct_names', 'dns_resolve', 'rdap_asn', 'endpoint_probe')),
    target          TEXT        NOT NULL CHECK (length(target) BETWEEN 1 AND 300),
    origin          TEXT        NOT NULL DEFAULT '' CHECK (length(origin) <= 320),
    depth           INTEGER     NOT NULL CHECK (depth BETWEEN 0 AND 8),
    endpoint_key    TEXT        NOT NULL DEFAULT '' CHECK (endpoint_key ~ '^([0-9a-f]{64})?$'),
    asset_key       TEXT        NOT NULL DEFAULT '' CHECK (asset_key ~ '^([0-9a-f]{64})?$'),
    transport       TEXT        NOT NULL DEFAULT '' CHECK (transport IN ('', 'tcp', 'udp')),
    scheme          TEXT        NOT NULL DEFAULT '' CHECK (scheme IN ('', 'http', 'https')),
    vhost           TEXT        NOT NULL DEFAULT '' CHECK (length(vhost) <= 255),
    scope_revision  TEXT        NOT NULL CHECK (scope_revision ~ '^[A-Za-z0-9_-]{1,128}$'),
    policy_revision TEXT        NOT NULL CHECK (policy_revision ~ '^[A-Za-z0-9_-]{1,128}$'),
    state           TEXT        NOT NULL CHECK (state IN ('planned', 'running', 'done', 'failed', 'skipped')),
    attempts        INTEGER     NOT NULL DEFAULT 0,
    max_attempts    INTEGER     NOT NULL CHECK (max_attempts BETWEEN 1 AND 16),
    outcome         TEXT        NOT NULL DEFAULT 'not_run' CHECK (outcome IN ('ok', 'empty', 'partial', 'failed', 'timeout',
                                                       'out_of_scope', 'budget_exhausted', 'interrupted', 'not_run')),
    detail          TEXT        NOT NULL DEFAULT '' CHECK (length(detail) <= 64 AND detail ~ '^[A-Za-z0-9_.:-]*$'),
    evidence        TEXT        NOT NULL DEFAULT '' CHECK (evidence ~ '^[A-Za-z0-9_-]{0,128}$'),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, item_id),
    CONSTRAINT asm_discovery_work_attempt_bound_check CHECK (attempts BETWEEN 0 AND max_attempts),
    CONSTRAINT asm_discovery_work_endpoint_parts_check CHECK ((kind = 'endpoint_probe') = (endpoint_key <> '')
        AND (kind = 'endpoint_probe') = (asset_key <> '') AND (kind = 'endpoint_probe') = (transport <> '')
        AND (kind = 'endpoint_probe' OR (scheme = '' AND vhost = ''))),
    CONSTRAINT asm_discovery_work_lifecycle_check CHECK (
        (state = 'planned' AND attempts < max_attempts AND (attempts = 0) = (outcome = 'not_run'))
        OR (state = 'running' AND attempts >= 1)
        OR (state = 'done' AND attempts >= 1 AND outcome IN ('ok', 'empty', 'partial'))
        OR (state = 'failed' AND attempts = max_attempts AND outcome IN ('failed', 'timeout', 'interrupted', 'budget_exhausted'))
        OR (state = 'skipped' AND outcome IN ('out_of_scope', 'not_run', 'budget_exhausted')))
);

-- The claim order of a run: planned items by depth, kind and target in byte order (asm.SortWork; the rest of the order
-- is resolved on the few rows of one ip:port).
CREATE INDEX IF NOT EXISTS asm_discovery_work_claim_idx
    ON asm_discovery_work (run_id, state, depth, kind COLLATE "C", target COLLATE "C");

CREATE TABLE IF NOT EXISTS asm_discovery_work_totals (
    run_id               BIGINT  PRIMARY KEY REFERENCES asm_runs(id) ON DELETE CASCADE,
    items                INTEGER NOT NULL DEFAULT 0 CHECK (items BETWEEN 0 AND 20000),
    truncated            INTEGER NOT NULL DEFAULT 0 CHECK (truncated BETWEEN 0 AND 20000),
    truncated_unrecorded BIGINT  NOT NULL DEFAULT 0 CHECK (truncated_unrecorded >= 0)
);
