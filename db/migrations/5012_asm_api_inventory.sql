-- downgrade-safe: yes: eight new tables, one unique index on asm_runs, no change to an existing column; earlier releases neither read nor write them
-- ASM API inventory storage (issue #320, parent #314, ADR 0018 and #246): durable, schedule-scoped origins, operations,
-- parameters, source revisions, observations and changes. Only sanitized identity metadata is stored: no raw URL query,
-- header, cookie or body value, no example, default or enum value, no specification text. Every key is the sha256 digest
-- that asm.APIOperationKey, asm.APIParameterKey and asm.NewAPIOrigin compute over the schedule id, so a row of one
-- schedule can never be addressed from another.
--
-- Scope: every table starts its primary key with schedule_id and every foreign key between the tables is composite and
-- carries schedule_id, so the database itself refuses a row that points into another schedule (no cross-scope join, no
-- orphan). Deleting a schedule cascades through all of them, like its runs. The foreign keys that point at origins,
-- operations and parameters are DEFERRABLE INITIALLY DEFERRED so that the cascade may remove the tables in any order; a
-- delete of a referenced row on its own still fails when its statement commits.
--
-- asm_api_origins: logical origins (scheme, host, port, base path, optional virtual host). IP addresses and evidence are not
-- part of an origin. first_seen_at and last_seen_at only move outwards (LEAST/GREATEST in the ingest), so an out-of-order or
-- repeated delivery cannot shrink them.
-- asm_api_operations: declared or observed operations. The documented_* and observed_* pairs are separate facts: a
-- specification writes only the first pair, a scan only the second. A row is never deleted or hidden because a later scan or
-- import did not mention it: absence is not removal.
-- asm_api_parameters: parameters of an operation (direction, response selector, location, safe name or media type and typed
-- body path). The composite foreign key (schedule_id, operation_id) keeps a parameter inside its operation's schedule.
-- asm_api_sources: one row per source (a specification or an observation stream) of a schedule. last_seq is the revision
-- counter; the ingest takes this row FOR UPDATE, which serializes concurrent revisions of one source.
-- asm_api_source_revisions: the immutable, compact revision ledger. A revision is identified by (schedule, source, revision
-- id); its digest covers its metadata, origins and membership, so an exact replay is a no-op and a different content under
-- the same id is a conflict. The ledger row SURVIVES the retention of the details: retention deletes only the observations
-- and changes of an old revision and stamps details_pruned_at; the row (id, digest, coverage, scope/parser/policy revision,
-- counts, seq) stays, so a replay of a revision whose details were pruned is still a no-op and never a new revision. The
-- ledger has its own limit (the ingest refuses the 10001st revision of a source with ErrAPILedgerFull; a row costs a few
-- hundred bytes) and is removed only with its source or schedule (ON DELETE CASCADE).
-- coverage is complete, partial, failed or not_tested; comparison and baseline_revision_id record what the diff of
-- asm.DiffAPIRevision said (initial, compared or incomparable). run_id is optional provenance (composite foreign key to
-- asm_runs, cleared when the run is deleted). fact_kind (documented for a specification, observed for an observation) is
-- copied into the child rows by composite foreign key, so a documented revision can never hold an observed fact.
-- asm_api_operation_observations and asm_api_parameter_observations: the membership of each revision with the opaque
-- reference of the restricted evidence (evidence_ref, never evidence content). Bounded by the ingest (2000 operations and
-- 20000 parameters per revision, 50000 operations and 500000 parameters per schedule) and by the retention of the details
-- of the newest revisions per source.
-- asm_api_revision_changes: the added_to_source and documented_removed events of a revision. documented_removed exists only
-- for a documented (specification) revision, by CHECK.
CREATE UNIQUE INDEX IF NOT EXISTS asm_api_runs_scope_uq ON asm_runs (id, schedule_id);

CREATE TABLE IF NOT EXISTS asm_api_origins (
    schedule_id   BIGINT      NOT NULL REFERENCES asm_schedules(id) ON DELETE CASCADE,
    origin_id     TEXT        NOT NULL CHECK (origin_id ~ '^[0-9a-f]{64}$'),
    scheme        TEXT        NOT NULL CHECK (scheme IN ('http', 'https')),
    host          TEXT        NOT NULL CHECK (length(host) BETWEEN 1 AND 255),
    port          INTEGER     NOT NULL CHECK (port BETWEEN 1 AND 65535),
    base_path     TEXT        NOT NULL CHECK (left(base_path, 1) = '/' AND length(base_path) <= 2048),
    vhost         TEXT        NOT NULL DEFAULT '' CHECK (length(vhost) <= 255),
    first_seen_at TIMESTAMPTZ NOT NULL,
    last_seen_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (schedule_id, origin_id),
    CONSTRAINT asm_api_origins_identity_uq UNIQUE (schedule_id, scheme, host, port, base_path, vhost),
    CONSTRAINT asm_api_origins_seen_check CHECK (first_seen_at <= last_seen_at)
);

CREATE TABLE IF NOT EXISTS asm_api_operations (
    schedule_id          BIGINT      NOT NULL REFERENCES asm_schedules(id) ON DELETE CASCADE,
    operation_id         TEXT        NOT NULL CHECK (operation_id ~ '^[0-9a-f]{64}$'),
    service_id           TEXT        NOT NULL CHECK (service_id ~ '^[A-Za-z0-9_-]{1,128}$'),
    origin_id            TEXT,
    method               TEXT        NOT NULL CHECK (length(method) BETWEEN 1 AND 32),
    kind                 TEXT        NOT NULL CHECK (kind IN ('declared_template', 'observed_safe_path')),
    safe_path            TEXT        NOT NULL CHECK (left(safe_path, 1) = '/' AND length(safe_path) <= 2048),
    documented_first_at  TIMESTAMPTZ,
    documented_last_at   TIMESTAMPTZ,
    observed_first_at    TIMESTAMPTZ,
    observed_last_at     TIMESTAMPTZ,
    PRIMARY KEY (schedule_id, operation_id),
    FOREIGN KEY (schedule_id, origin_id) REFERENCES asm_api_origins(schedule_id, origin_id) DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT asm_api_operations_documented_check CHECK ((documented_first_at IS NULL) = (documented_last_at IS NULL)
        AND (documented_first_at IS NULL OR documented_first_at <= documented_last_at)),
    CONSTRAINT asm_api_operations_observed_check CHECK ((observed_first_at IS NULL) = (observed_last_at IS NULL)
        AND (observed_first_at IS NULL OR observed_first_at <= observed_last_at)),
    CONSTRAINT asm_api_operations_seen_check CHECK (documented_first_at IS NOT NULL OR observed_first_at IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS asm_api_operations_origin_idx ON asm_api_operations (schedule_id, origin_id) WHERE origin_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS asm_api_parameters (
    schedule_id          BIGINT      NOT NULL REFERENCES asm_schedules(id) ON DELETE CASCADE,
    parameter_id         TEXT        NOT NULL CHECK (parameter_id ~ '^[0-9a-f]{64}$'),
    operation_id         TEXT        NOT NULL,
    direction            TEXT        NOT NULL CHECK (direction IN ('request', 'response')),
    response_selector    TEXT        NOT NULL DEFAULT '' CHECK (response_selector ~ '^(|default|unknown|[1-5]([0-9]{2}|XX))$'),
    location             TEXT        NOT NULL CHECK (location IN ('path', 'query', 'header', 'cookie', 'body')),
    name                 TEXT        NOT NULL DEFAULT '' CHECK (length(name) <= 256),
    media_type           TEXT        NOT NULL DEFAULT '' CHECK (length(media_type) <= 256),
    body_path            JSONB       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(body_path) = 'array' AND length(body_path::text) <= 4096),
    documented_first_at  TIMESTAMPTZ,
    documented_last_at   TIMESTAMPTZ,
    observed_first_at    TIMESTAMPTZ,
    observed_last_at     TIMESTAMPTZ,
    PRIMARY KEY (schedule_id, parameter_id),
    CONSTRAINT asm_api_parameters_operation_uq UNIQUE (schedule_id, parameter_id, operation_id),
    FOREIGN KEY (schedule_id, operation_id) REFERENCES asm_api_operations(schedule_id, operation_id) DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT asm_api_parameters_selector_check CHECK ((direction = 'request') = (response_selector = '')),
    CONSTRAINT asm_api_parameters_documented_check CHECK ((documented_first_at IS NULL) = (documented_last_at IS NULL)
        AND (documented_first_at IS NULL OR documented_first_at <= documented_last_at)),
    CONSTRAINT asm_api_parameters_observed_check CHECK ((observed_first_at IS NULL) = (observed_last_at IS NULL)
        AND (observed_first_at IS NULL OR observed_first_at <= observed_last_at)),
    CONSTRAINT asm_api_parameters_seen_check CHECK (documented_first_at IS NOT NULL OR observed_first_at IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS asm_api_parameters_operation_idx ON asm_api_parameters (schedule_id, operation_id, parameter_id);

CREATE TABLE IF NOT EXISTS asm_api_sources (
    schedule_id BIGINT      NOT NULL REFERENCES asm_schedules(id) ON DELETE CASCADE,
    source_id   TEXT        NOT NULL CHECK (source_id ~ '^[A-Za-z0-9_-]{1,128}$'),
    source_kind TEXT        NOT NULL CHECK (source_kind IN ('specification', 'observation')),
    last_seq    BIGINT      NOT NULL DEFAULT 0 CHECK (last_seq >= 0),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (schedule_id, source_id),
    CONSTRAINT asm_api_sources_kind_uq UNIQUE (schedule_id, source_id, source_kind)
);

CREATE TABLE IF NOT EXISTS asm_api_source_revisions (
    schedule_id          BIGINT      NOT NULL,
    source_id            TEXT        NOT NULL,
    revision_id          TEXT        NOT NULL CHECK (revision_id ~ '^[A-Za-z0-9_-]{1,128}$'),
    seq                  BIGINT      NOT NULL CHECK (seq >= 1),
    source_kind          TEXT        NOT NULL,
    fact_kind            TEXT        NOT NULL,
    scope_revision       TEXT        NOT NULL CHECK (scope_revision ~ '^[A-Za-z0-9_-]{1,128}$'),
    parser_revision      TEXT        NOT NULL CHECK (parser_revision ~ '^[A-Za-z0-9_-]{1,128}$'),
    policy_revision      TEXT        NOT NULL CHECK (policy_revision ~ '^[A-Za-z0-9_-]{1,128}$'),
    coverage             TEXT        NOT NULL CHECK (coverage IN ('complete', 'partial', 'failed', 'not_tested')),
    digest               TEXT        NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    operation_count      INTEGER     NOT NULL CHECK (operation_count BETWEEN 0 AND 2000),
    parameter_count      INTEGER     NOT NULL CHECK (parameter_count BETWEEN 0 AND 20000),
    comparison           TEXT        NOT NULL CHECK (comparison IN ('initial', 'compared', 'incomparable')),
    baseline_revision_id TEXT,
    run_id               BIGINT,
    observed_at          TIMESTAMPTZ NOT NULL,
    recorded_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    details_pruned_at    TIMESTAMPTZ,
    PRIMARY KEY (schedule_id, source_id, revision_id),
    CONSTRAINT asm_api_source_revisions_seq_uq UNIQUE (schedule_id, source_id, seq),
    CONSTRAINT asm_api_source_revisions_fact_uq UNIQUE (schedule_id, source_id, revision_id, fact_kind),
    FOREIGN KEY (schedule_id, source_id, source_kind) REFERENCES asm_api_sources(schedule_id, source_id, source_kind) ON DELETE CASCADE,
    FOREIGN KEY (schedule_id, source_id, baseline_revision_id) REFERENCES asm_api_source_revisions(schedule_id, source_id, revision_id)
        ON DELETE SET NULL (baseline_revision_id),
    FOREIGN KEY (run_id, schedule_id) REFERENCES asm_runs(id, schedule_id) ON DELETE SET NULL (run_id),
    CONSTRAINT asm_api_source_revisions_fact_check CHECK (fact_kind = CASE source_kind WHEN 'specification' THEN 'documented' ELSE 'observed' END),
    CONSTRAINT asm_api_source_revisions_empty_check CHECK (coverage IN ('complete', 'partial') OR (operation_count = 0 AND parameter_count = 0)),
    CONSTRAINT asm_api_source_revisions_baseline_check CHECK (comparison <> 'initial' OR baseline_revision_id IS NULL)
);
CREATE INDEX IF NOT EXISTS asm_api_source_revisions_complete_idx ON asm_api_source_revisions (schedule_id, source_id, seq DESC) WHERE coverage = 'complete';

CREATE TABLE IF NOT EXISTS asm_api_operation_observations (
    schedule_id  BIGINT      NOT NULL,
    source_id    TEXT        NOT NULL,
    revision_id  TEXT        NOT NULL,
    operation_id TEXT        NOT NULL,
    fact_kind    TEXT        NOT NULL CHECK (fact_kind IN ('documented', 'observed')),
    evidence_ref TEXT        NOT NULL DEFAULT '' CHECK (evidence_ref ~ '^([A-Za-z0-9_-]{1,128})?$'),
    observed_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (schedule_id, source_id, revision_id, operation_id),
    FOREIGN KEY (schedule_id, source_id, revision_id, fact_kind) REFERENCES asm_api_source_revisions(schedule_id, source_id, revision_id, fact_kind) ON DELETE CASCADE,
    FOREIGN KEY (schedule_id, operation_id) REFERENCES asm_api_operations(schedule_id, operation_id) DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX IF NOT EXISTS asm_api_operation_observations_op_idx ON asm_api_operation_observations (schedule_id, operation_id);

CREATE TABLE IF NOT EXISTS asm_api_parameter_observations (
    schedule_id  BIGINT      NOT NULL,
    source_id    TEXT        NOT NULL,
    revision_id  TEXT        NOT NULL,
    parameter_id TEXT        NOT NULL,
    operation_id TEXT        NOT NULL,
    fact_kind    TEXT        NOT NULL CHECK (fact_kind IN ('documented', 'observed')),
    evidence_ref TEXT        NOT NULL DEFAULT '' CHECK (evidence_ref ~ '^([A-Za-z0-9_-]{1,128})?$'),
    observed_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (schedule_id, source_id, revision_id, parameter_id),
    FOREIGN KEY (schedule_id, source_id, revision_id, fact_kind) REFERENCES asm_api_source_revisions(schedule_id, source_id, revision_id, fact_kind) ON DELETE CASCADE,
    FOREIGN KEY (schedule_id, parameter_id, operation_id) REFERENCES asm_api_parameters(schedule_id, parameter_id, operation_id) DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (schedule_id, source_id, revision_id, operation_id) REFERENCES asm_api_operation_observations(schedule_id, source_id, revision_id, operation_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS asm_api_parameter_observations_param_idx ON asm_api_parameter_observations (schedule_id, parameter_id);

CREATE TABLE IF NOT EXISTS asm_api_revision_changes (
    schedule_id BIGINT NOT NULL,
    source_id   TEXT   NOT NULL,
    revision_id TEXT   NOT NULL,
    fact_kind   TEXT   NOT NULL CHECK (fact_kind IN ('documented', 'observed')),
    kind        TEXT   NOT NULL CHECK (kind IN ('added_to_source', 'documented_removed')),
    entity      TEXT   NOT NULL CHECK (entity IN ('operation', 'parameter')),
    entity_id   TEXT   NOT NULL CHECK (entity_id ~ '^[0-9a-f]{64}$'),
    parent_id   TEXT   NOT NULL DEFAULT '' CHECK (parent_id ~ '^([0-9a-f]{64})?$'),
    PRIMARY KEY (schedule_id, source_id, revision_id, kind, entity, entity_id),
    FOREIGN KEY (schedule_id, source_id, revision_id, fact_kind) REFERENCES asm_api_source_revisions(schedule_id, source_id, revision_id, fact_kind) ON DELETE CASCADE,
    CONSTRAINT asm_api_revision_changes_removed_check CHECK (kind <> 'documented_removed' OR fact_kind = 'documented')
);
