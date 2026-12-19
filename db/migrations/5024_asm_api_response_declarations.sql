-- downgrade-safe: yes: two new tables, no change to an existing table, column or constraint; earlier releases neither read nor write them
-- ASM API response declarations (issue #324, owner decision of 2026-12-19, option 3; parent #314). Provisional number:
-- the next free one after 5023 when this was written; renumber before merge if another migration lands first.
--
-- A specification revision states, per operation, whether it declares responses, and per declared response its status
-- selector, whether it declares content, and its bounded, sanitized description or the reason it was withheld. Before
-- this migration a response was stored only through its header and body parameters, so a response declared without
-- content (a 204, a description-only 404) left no row and no description was ever kept.
--
-- asm_api_response_sets: one row per (revision, operation) of a revision stored with response declarations. status is
-- "declared" (a responses object was read), "none" (the operation declares no responses object), "invalid" (the
-- responses object is not an object) or "capped" (the revision held more declarations than one revision may store, so
-- none of its operations has any). An operation of a revision without a row (every revision stored before this
-- migration, and every observation revision) has unknown responses: nothing is reconstructed for it. fact_kind must be
-- documented, by CHECK: a declaration is never an observed HTTP response. The composite foreign key to
-- asm_api_operation_observations means a set exists only for an operation that is a member of the same revision, and
-- makes the sets follow the retention of the details of a revision (pruneAPIDetails deletes the operation observations,
-- which cascade here and on to the declarations). The ledger row of the revision stays.
-- asm_api_response_declarations: one row per (revision, operation, selector) of a "declared" set. selector is 100..599,
-- 1XX..5XX or default. description is the retained text (1 to 1024 bytes, no control character and no angle bracket;
-- inert and untrusted, never interpreted) exactly when description_status is "retained"; otherwise it is NULL and
-- description_status names the reason it was withheld.
CREATE TABLE IF NOT EXISTS asm_api_response_sets (
    schedule_id  BIGINT NOT NULL,
    source_id    TEXT   NOT NULL,
    revision_id  TEXT   NOT NULL,
    operation_id TEXT   NOT NULL CHECK (operation_id ~ '^[0-9a-f]{64}$'),
    fact_kind    TEXT   NOT NULL CHECK (fact_kind = 'documented'),
    status       TEXT   NOT NULL CHECK (status IN ('declared', 'none', 'invalid', 'capped')),
    PRIMARY KEY (schedule_id, source_id, revision_id, operation_id),
    FOREIGN KEY (schedule_id, source_id, revision_id, fact_kind) REFERENCES asm_api_source_revisions(schedule_id, source_id, revision_id, fact_kind) ON DELETE CASCADE,
    FOREIGN KEY (schedule_id, source_id, revision_id, operation_id) REFERENCES asm_api_operation_observations(schedule_id, source_id, revision_id, operation_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS asm_api_response_sets_op_idx ON asm_api_response_sets (schedule_id, operation_id);

CREATE TABLE IF NOT EXISTS asm_api_response_declarations (
    schedule_id        BIGINT  NOT NULL,
    source_id          TEXT    NOT NULL,
    revision_id        TEXT    NOT NULL,
    operation_id       TEXT    NOT NULL,
    selector           TEXT    NOT NULL CHECK (selector ~ '^([1-5][0-9][0-9]|[1-5]XX|default)$'),
    declares_content   BOOLEAN NOT NULL,
    description_status TEXT    NOT NULL CHECK (description_status IN ('retained', 'absent', 'too_long', 'unsafe', 'markup',
                                                                      'redacted', 'source_policy', 'unresolved')),
    description        TEXT    CHECK (description IS NULL OR (octet_length(description) BETWEEN 1 AND 1024 AND description !~ '[[:cntrl:]<>]')),
    CHECK ((description_status = 'retained') = (description IS NOT NULL)),
    PRIMARY KEY (schedule_id, source_id, revision_id, operation_id, selector),
    FOREIGN KEY (schedule_id, source_id, revision_id, operation_id) REFERENCES asm_api_response_sets(schedule_id, source_id, revision_id, operation_id) ON DELETE CASCADE
);
