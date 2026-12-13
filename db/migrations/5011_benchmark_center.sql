-- downgrade-safe: yes: four new tables and their indexes; earlier releases neither read nor write them
-- Benchmark Center storage (issue #251, ADR 0019). A benchmark run is a durable job: it survives a reload of the
-- browser and a restart of the server, and its raw samples are kept so that every aggregate can be recomputed.
--
-- benchmark_runs: one row per run. plan holds the validated plan (suites, cases, seed, repetitions, limits; no secret,
-- no path, no URL) and plan_hash its sha256. idempotency_key makes a repeated start return the same run; the same key
-- with a different plan hash is a conflict the application reports. state is the job state machine. lease_owner,
-- lease_expires_at and fence belong to the one process that executes the run: every write by the executor carries the
-- fence it was given, so a stale executor cannot write after it lost the lease. A run that is not terminal and has no
-- live lease at start-up is marked 'interrupted' and never replayed (a replay could repeat paid calls).
-- initiator_id is the account that started the run, kept as a plain number without a foreign key (the benchmark rows
-- must not depend on the users table). manifest and outcome are JSON written by the runner.
-- idx_benchmark_runs_one_active allows at most one non-terminal run at a time on an instance; a second concurrent
-- start fails on this index, not in application code.
--
-- benchmark_case_results: the result of one case of a run (execution status, verdict, cleanup status, skip reason).
-- benchmark_samples: raw measurements. (run, case, cohort, repetition, attempt, metric) is unique and a sample is
-- written once: the application inserts with ON CONFLICT DO NOTHING and never updates a sample. value is NULL when
-- there is no number; source says where it comes from (the provenance names of ADR 0019).
-- benchmark_baselines: a label that points at a run. It is metadata; the run's samples are never edited.
CREATE TABLE IF NOT EXISTS benchmark_runs (
    id               UUID        PRIMARY KEY,
    idempotency_key  TEXT        NOT NULL CHECK (length(idempotency_key) BETWEEN 8 AND 128),
    initiator_id     BIGINT,
    plan_version     INTEGER     NOT NULL CHECK (plan_version >= 1),
    plan_hash        TEXT        NOT NULL CHECK (plan_hash ~ '^[0-9a-f]{64}$'),
    plan             JSONB       NOT NULL,
    state            TEXT        NOT NULL DEFAULT 'queued'
                     CHECK (state IN ('queued', 'preflight', 'running', 'canceling', 'completed', 'failed', 'canceled', 'interrupted')),
    cancel_requested BOOLEAN     NOT NULL DEFAULT FALSE,
    lease_owner      TEXT,
    lease_expires_at TIMESTAMPTZ,
    fence            BIGINT      NOT NULL DEFAULT 0,
    manifest         JSONB,
    outcome          JSONB,
    error_class      TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at       TIMESTAMPTZ,
    finished_at      TIMESTAMPTZ,
    deadline_at      TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_benchmark_runs_idempotency ON benchmark_runs ((COALESCE(initiator_id, 0)), idempotency_key);
CREATE UNIQUE INDEX IF NOT EXISTS idx_benchmark_runs_one_active ON benchmark_runs ((TRUE))
    WHERE state IN ('queued', 'preflight', 'running', 'canceling');
CREATE INDEX IF NOT EXISTS idx_benchmark_runs_created ON benchmark_runs (created_at DESC, id);

CREATE TABLE IF NOT EXISTS benchmark_case_results (
    run_id         UUID        NOT NULL REFERENCES benchmark_runs(id) ON DELETE CASCADE,
    case_id        TEXT        NOT NULL,
    status         TEXT        NOT NULL CHECK (status IN ('pending', 'running', 'completed', 'failed', 'canceled', 'skipped')),
    verdict        TEXT        CHECK (verdict IN ('pass', 'fail', 'inconclusive', 'not_run', 'incompatible')),
    skip_reason    TEXT,
    cleanup_status TEXT        NOT NULL DEFAULT 'none' CHECK (cleanup_status IN ('none', 'done', 'incomplete')),
    detail         JSONB,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, case_id)
);

CREATE TABLE IF NOT EXISTS benchmark_samples (
    id          BIGSERIAL        PRIMARY KEY,
    run_id      UUID             NOT NULL REFERENCES benchmark_runs(id) ON DELETE CASCADE,
    case_id     TEXT             NOT NULL,
    cohort      TEXT             NOT NULL DEFAULT '',
    repetition  INTEGER          NOT NULL CHECK (repetition >= 0),
    attempt     INTEGER          NOT NULL DEFAULT 1 CHECK (attempt >= 1),
    metric      TEXT             NOT NULL,
    phase       TEXT             NOT NULL CHECK (phase IN ('warmup', 'measured')),
    status      TEXT             NOT NULL CHECK (status IN ('success', 'failed', 'timeout', 'canceled', 'skipped')),
    value       DOUBLE PRECISION,
    unit        TEXT             NOT NULL DEFAULT '',
    source      TEXT             NOT NULL CHECK (source IN ('counted', 'measured_bytes', 'measured_time', 'provider_reported',
                                 'recorded_not_applicable', 'absent', 'reported_zero', 'unknown', 'fixture_scripted', 'local_estimate')),
    error_class TEXT,
    started_at  TIMESTAMPTZ      NOT NULL DEFAULT now(),
    elapsed_ns  BIGINT           CHECK (elapsed_ns IS NULL OR elapsed_ns >= 0),
    UNIQUE (run_id, case_id, cohort, repetition, attempt, metric)
);

CREATE TABLE IF NOT EXISTS benchmark_baselines (
    label      TEXT        PRIMARY KEY CHECK (length(label) BETWEEN 1 AND 80),
    run_id     UUID        NOT NULL REFERENCES benchmark_runs(id) ON DELETE RESTRICT,
    created_by BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_benchmark_baselines_run ON benchmark_baselines (run_id);
