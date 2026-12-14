-- downgrade-safe: yes: two new tables, no change to an existing table, column or constraint; earlier releases neither read nor write them
-- ASM API schema claims (issue #323, parent #314, decisions D1-D5 on #323): sanitized, schedule-scoped statements about one
-- parameter of one source revision, and the field-level changes between revisions. A claim value is a closed enum or a
-- bounded structural token (asm.APISchemaClaim): a type, a format, a constraint name with an integer bound, a requiredness,
-- an auth scheme, a media type or the parameter id of a referenced schema node (D5). Never a sample, example, enum member,
-- pattern, default or specification text: the CHECK on claim_value admits only lower-case tokens of [a-z0-9_.+/=-].
--
-- asm_api_schema_claims: one row per (revision, parameter, claim kind, value). fact_kind is copied from the revision by
-- composite foreign key, so a documented revision can never hold an observed claim; an observed claim is only a type, a
-- media type or an auth scheme (a sample never proves format, constraints, requiredness or refs), by CHECK. The composite
-- foreign key to asm_api_parameter_observations means a claim exists only for a parameter that is a member of the same
-- revision of the same schedule, and makes the claims follow the retention of the details of a revision: pruneAPIDetails
-- deletes the operation observations, which cascade to the parameter observations and on to their claims. The ledger
-- row of the revision stays.
-- asm_api_claim_changes: the changes of asm.DiffAPISchema for a revision (D2: a table of its own; the CHECK of
-- asm_api_revision_changes is not altered). type_added and type_union_changed exist only for an observed revision, the
-- documented and conflict kinds only for a documented one, by CHECK. added/removed are JSON arrays of claim values.
-- pruneAPIDetails deletes them with the other details; the ledger row stays.
CREATE TABLE IF NOT EXISTS asm_api_schema_claims (
    schedule_id  BIGINT      NOT NULL,
    source_id    TEXT        NOT NULL,
    revision_id  TEXT        NOT NULL,
    parameter_id TEXT        NOT NULL CHECK (parameter_id ~ '^[0-9a-f]{64}$'),
    fact_kind    TEXT        NOT NULL CHECK (fact_kind IN ('documented', 'observed')),
    claim_kind   TEXT        NOT NULL CHECK (claim_kind IN ('type', 'format', 'constraint', 'requiredness', 'auth', 'media_type', 'ref')),
    claim_value  TEXT        NOT NULL CHECK (claim_value ~ '^[a-z0-9][a-z0-9_.+/=-]{0,127}$'),
    confidence   TEXT        NOT NULL CHECK (confidence IN ('low', 'medium', 'high', 'unknown')),
    observed_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (schedule_id, source_id, revision_id, parameter_id, claim_kind, claim_value),
    FOREIGN KEY (schedule_id, source_id, revision_id, fact_kind) REFERENCES asm_api_source_revisions(schedule_id, source_id, revision_id, fact_kind) ON DELETE CASCADE,
    FOREIGN KEY (schedule_id, source_id, revision_id, parameter_id) REFERENCES asm_api_parameter_observations(schedule_id, source_id, revision_id, parameter_id) ON DELETE CASCADE,
    FOREIGN KEY (schedule_id, parameter_id) REFERENCES asm_api_parameters(schedule_id, parameter_id) DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT asm_api_schema_claims_observed_check CHECK (fact_kind = 'documented' OR claim_kind IN ('type', 'media_type', 'auth')),
    CONSTRAINT asm_api_schema_claims_ref_check CHECK (claim_kind <> 'ref' OR claim_value ~ '^[0-9a-f]{64}$')
);
CREATE INDEX IF NOT EXISTS asm_api_schema_claims_param_idx ON asm_api_schema_claims (schedule_id, parameter_id, claim_kind);

CREATE TABLE IF NOT EXISTS asm_api_claim_changes (
    schedule_id  BIGINT NOT NULL,
    source_id    TEXT   NOT NULL,
    revision_id  TEXT   NOT NULL,
    fact_kind    TEXT   NOT NULL CHECK (fact_kind IN ('documented', 'observed')),
    parameter_id TEXT   NOT NULL CHECK (parameter_id ~ '^[0-9a-f]{64}$'),
    claim_kind   TEXT   NOT NULL CHECK (claim_kind IN ('type', 'format', 'constraint', 'requiredness', 'auth', 'media_type', 'ref')),
    slot         TEXT   NOT NULL DEFAULT '' CHECK (slot ~ '^[a-z_]{0,32}$'),
    kind         TEXT   NOT NULL CHECK (kind IN ('type_added', 'type_union_changed', 'documented_changed', 'conflict_opened', 'conflict_resolved')),
    added        JSONB  NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(added) = 'array' AND length(added::text) <= 8192),
    removed      JSONB  NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(removed) = 'array' AND length(removed::text) <= 8192),
    PRIMARY KEY (schedule_id, source_id, revision_id, parameter_id, claim_kind, slot, kind),
    FOREIGN KEY (schedule_id, source_id, revision_id, fact_kind) REFERENCES asm_api_source_revisions(schedule_id, source_id, revision_id, fact_kind) ON DELETE CASCADE,
    CONSTRAINT asm_api_claim_changes_fact_check CHECK ((kind IN ('type_added', 'type_union_changed')) = (fact_kind = 'observed')),
    CONSTRAINT asm_api_claim_changes_no_observed_removal_check CHECK (fact_kind = 'documented' OR removed = '[]'::jsonb)
);
