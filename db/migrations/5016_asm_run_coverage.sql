-- downgrade-safe: yes: two new tables, no change to an existing table, column or constraint; earlier releases neither read nor write it
-- ASM run coverage manifest (issue #377, part of #246 step 1, ADR 0022 with its clarification 3): the durable form of
-- asm.CoverageManifest, one row per (run, check, target), so a crash does not lose what a run already checked. Only fixed
-- tokens are stored: check_name is a lower-case tool or check name, target a normalized host key (asm.NormalizeHost) or an
-- endpoint key (64 lower-case hex digits), outcome one of the nine asm.CoverageOutcome values, detail an optional fixed
-- token such as a breaker stop reason (at most 64 bytes), evidence an optional opaque evidence reference (never evidence
-- content or an observed value).
--
-- outcome, detail and evidence are the effective attempt: the precedence of asm.CoverageManifest over all attempts
-- (failed > timeout > interrupted > budget_exhausted > out_of_scope > partial > ok > empty > not_run). attempts keeps every
-- attempt in recording order as a JSON array of {seq, outcome, detail?, evidence?} (1 to 16 elements, asm.MaxCoverageAttempts),
-- so a failed attempt followed by a successful retry stays auditable; attempts beyond the bound are counted in
-- attempts_truncated and still decide outcome and observed. observed is true when any attempt was ok: a positive
-- observation is never discarded because another attempt failed. db.RecordASMCoverage applies asm.MergeCoverageAttempt
-- under a per-run advisory lock, so an exact replay of an attempt writes nothing and the retained attempts of one run are
-- bounded by asm.MaxCoverageEntries exactly under concurrent writers. asm_run_coverage_totals keeps the number of retained
-- attempts of a run (the sum of the attempt arrays of its rows), advanced in the same transaction under that lock, so the
-- bound is checked without scanning the run. Deleting a run (or its schedule) deletes its coverage and its total.
CREATE TABLE IF NOT EXISTS asm_run_coverage (
    run_id             BIGINT      NOT NULL REFERENCES asm_runs(id) ON DELETE CASCADE,
    check_name         TEXT        NOT NULL CHECK (check_name ~ '^[a-z0-9_.-]{1,64}$'),
    target             TEXT        NOT NULL CHECK (length(target) BETWEEN 1 AND 255),
    outcome            TEXT        NOT NULL CHECK (outcome IN ('ok', 'empty', 'partial', 'failed', 'timeout', 'out_of_scope',
                                                               'budget_exhausted', 'interrupted', 'not_run')),
    detail             TEXT        NOT NULL DEFAULT '' CHECK (length(detail) <= 64 AND detail ~ '^[A-Za-z0-9_.:-]*$'),
    evidence           TEXT        NOT NULL DEFAULT '' CHECK (evidence ~ '^[A-Za-z0-9_-]{0,128}$'),
    observed           BOOLEAN     NOT NULL DEFAULT false,
    attempts           JSONB       NOT NULL,
    attempts_truncated INTEGER     NOT NULL DEFAULT 0 CHECK (attempts_truncated >= 0),
    recorded_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (run_id, check_name, target),
    CONSTRAINT asm_run_coverage_attempts_check CHECK (jsonb_typeof(attempts) = 'array'
        AND jsonb_array_length(attempts) BETWEEN 1 AND 16 AND length(attempts::text) <= 8192
        AND NOT jsonb_path_exists(attempts, '$[*] ? (!exists(@.seq) || !exists(@.outcome) || !(@.outcome like_regex "^(ok|empty|partial|failed|timeout|out_of_scope|budget_exhausted|interrupted|not_run)$"))'))
);

CREATE TABLE IF NOT EXISTS asm_run_coverage_totals (
    run_id   BIGINT  PRIMARY KEY REFERENCES asm_runs(id) ON DELETE CASCADE,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 200000)
);
