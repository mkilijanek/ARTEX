-- downgrade-safe: yes: additive (three tables); earlier releases never reference them
-- ASM working mode storage (issue #220, ADR 0018 phase 2): schedules, runs and run artifacts. Nothing reads or writes
-- these tables until the scheduler and the runner of the later phases exist; the HTTP API of this phase only manages
-- schedules and reads runs.
--
-- asm_schedules: one row per ASM schedule. A schedule is created disabled (enabled DEFAULT false) and the API refuses to
-- enable it while the scheduler is absent. scope and limits hold the VALIDATED documents (asm.ParseScope, asm.ParseLimits);
-- scope_allow_private records the operator's confirmation that private ranges may be listed as owned CIDRs, so the same
-- validation can be repeated at run start. cron is a 5-field expression, timezone an IANA name, window_start and
-- window_end local 'HH:MM' times (the window may cross midnight). last_slot is the scheduler's watermark (phase 6).
-- roe_id, roe_approver and roe_valid_until are the authorization record (ADR 0018 open question 3, assumed: a hard gate
-- the scheduler enforces; this table only stores it). summary_language is the language of summary.md (open question 12,
-- assumed: a per-schedule field). retention_runs is how many runs of artifacts to keep per schedule and actions_log_runs
-- how many of the newest runs keep their actions.log (open question 5, owner decision: 10 and 3 by default; both are
-- per-schedule integers, enforced by a later phase). The wordlist and wordlist_max of the phase 1 package are not
-- stored: the owner decided on passive discovery only (question 13). prompt is the editable system prompt; empty means the built-in default.
-- inventory holds the uploaded inventory CSV (capped at 2 MiB by the API); it is never sent to the model.
CREATE TABLE IF NOT EXISTS asm_schedules (
    id                  BIGSERIAL PRIMARY KEY,
    name                TEXT NOT NULL,
    enabled             BOOLEAN NOT NULL DEFAULT false,
    company_id          BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    cron                TEXT NOT NULL,
    timezone            TEXT NOT NULL DEFAULT 'UTC',
    window_start        TEXT NOT NULL,
    window_end          TEXT NOT NULL,
    scope               JSONB NOT NULL,
    scope_allow_private BOOLEAN NOT NULL DEFAULT false,
    limits              JSONB NOT NULL,
    prompt              TEXT NOT NULL DEFAULT '',
    summary_language    TEXT NOT NULL DEFAULT 'en',
    roe_id              TEXT NOT NULL DEFAULT '',
    roe_approver        TEXT NOT NULL DEFAULT '',
    roe_valid_until     TIMESTAMPTZ,
    retention_runs      INTEGER NOT NULL DEFAULT 10 CHECK (retention_runs >= 1),
    actions_log_runs    INTEGER NOT NULL DEFAULT 3 CHECK (actions_log_runs >= 0),
    inventory           BYTEA,
    inventory_name      TEXT NOT NULL DEFAULT '',
    last_slot           TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_asm_schedules_name UNIQUE (name)
);

-- asm_runs: one row per run of a schedule, including the rows of runs that were skipped. status is one of 'queued',
-- 'running', 'complete', 'partial', 'failed', 'skipped_overlap', 'skipped_window' (validated in code, not by a CHECK, so
-- a later phase may add one without a migration). complete is the baseline gate: only a complete run is the next run's
-- baseline. task_id is the task the run created (ON DELETE SET NULL: deleting the task keeps the run record); there is
-- no foreign key on conversation_id for the same reason. owned_prefixes is the list of prefixes the owned ASNs were
-- expanded to at run start, frozen for the run. out_of_window and out_of_window_by record an admin-confirmed run-now
-- outside the window (open question 10, owner decision: admin-only with a confirmation); reserved, nothing writes them
-- in this phase. counters and stop_reason are written by the runner.
CREATE TABLE IF NOT EXISTS asm_runs (
    id              BIGSERIAL PRIMARY KEY,
    schedule_id     BIGINT NOT NULL REFERENCES asm_schedules(id) ON DELETE CASCADE,
    task_id         BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    conversation_id BIGINT,
    status          TEXT NOT NULL DEFAULT 'queued',
    started_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at     TIMESTAMPTZ,
    window_end      TIMESTAMPTZ,
    complete        BOOLEAN NOT NULL DEFAULT false,
    owned_prefixes  JSONB NOT NULL DEFAULT '[]'::jsonb,
    counters        JSONB NOT NULL DEFAULT '{}'::jsonb,
    stop_reason     TEXT NOT NULL DEFAULT '',
    out_of_window   BOOLEAN NOT NULL DEFAULT false,
    out_of_window_by TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS asm_runs_schedule_idx ON asm_runs(schedule_id, id DESC);
CREATE INDEX IF NOT EXISTS asm_runs_task_idx ON asm_runs(task_id) WHERE task_id IS NOT NULL;

-- asm_run_artifacts: the files of a run (actions.log, assets.json, findings.json, changes.json, summary.md), stored in
-- the database so that backup and restore cover them and no file path is exposed. sha256 is the hex digest of content,
-- size its length, truncated says the content was cut at the size cap of its name (16 MiB for actions.log, 32 MiB for
-- the others, enforced by the db layer).
CREATE TABLE IF NOT EXISTS asm_run_artifacts (
    run_id     BIGINT NOT NULL REFERENCES asm_runs(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    content    BYTEA NOT NULL,
    sha256     TEXT NOT NULL,
    size       BIGINT NOT NULL,
    truncated  BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (run_id, name)
);
