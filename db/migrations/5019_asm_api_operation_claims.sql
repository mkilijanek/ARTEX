-- downgrade-safe: yes: two new tables, no change to an existing table, column or constraint; earlier releases neither read nor write them
-- ASM API operation claims (issue #442, split out of #323; parent #314): the documented authentication of an operation of
-- one specification revision, as tokens of a closed set (asm.APIAuthTokens). The parameter claims of 5013 cannot hold it:
-- their key and foreign key name a parameter. A token names only the kind of a documented security scheme, never the
-- document's scheme name, the apiKey parameter name, a URL, a scope or a description: the CHECK on claim_value admits the
-- ten tokens and nothing else. Each row is one alternative of the operation's requirement list; "none" is the explicit
-- anonymous alternative.
--
-- asm_api_operation_claims: one row per (revision, operation, claim kind, value). fact_kind is copied from the revision by
-- composite foreign key and must be documented, by CHECK: an observation never states an operation claim (#442 non-goal:
-- no scanner-side inference). The composite foreign key to asm_api_operation_observations means a claim exists only for an
-- operation that is a member of the same revision of the same schedule, and makes the claims follow the retention of the
-- details of a revision: pruneAPIDetails deletes the operation observations, which cascade to these claims. The ledger
-- row of the revision stays.
-- asm_api_operation_claim_changes: the values a documented revision states for an operation that its baseline did not
-- (asm.DiffAPIOperationClaims, kind documented_changed). Additions only (#314 A11): there is no removed column.
-- pruneAPIDetails deletes them with the other details; the ledger row stays.
CREATE TABLE IF NOT EXISTS asm_api_operation_claims (
    schedule_id  BIGINT      NOT NULL,
    source_id    TEXT        NOT NULL,
    revision_id  TEXT        NOT NULL,
    operation_id TEXT        NOT NULL CHECK (operation_id ~ '^[0-9a-f]{64}$'),
    fact_kind    TEXT        NOT NULL CHECK (fact_kind = 'documented'),
    claim_kind   TEXT        NOT NULL CHECK (claim_kind = 'auth'),
    claim_value  TEXT        NOT NULL CHECK (claim_value IN ('apiKey-header', 'apiKey-query', 'apiKey-cookie', 'http-basic',
                                                             'http-bearer', 'http-other', 'oauth2', 'openIdConnect', 'mutualTLS', 'none')),
    confidence   TEXT        NOT NULL CHECK (confidence IN ('low', 'medium', 'high', 'unknown')),
    observed_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (schedule_id, source_id, revision_id, operation_id, claim_kind, claim_value),
    FOREIGN KEY (schedule_id, source_id, revision_id, fact_kind) REFERENCES asm_api_source_revisions(schedule_id, source_id, revision_id, fact_kind) ON DELETE CASCADE,
    FOREIGN KEY (schedule_id, source_id, revision_id, operation_id) REFERENCES asm_api_operation_observations(schedule_id, source_id, revision_id, operation_id) ON DELETE CASCADE,
    FOREIGN KEY (schedule_id, operation_id) REFERENCES asm_api_operations(schedule_id, operation_id) DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX IF NOT EXISTS asm_api_operation_claims_op_idx ON asm_api_operation_claims (schedule_id, operation_id, claim_kind);

CREATE TABLE IF NOT EXISTS asm_api_operation_claim_changes (
    schedule_id  BIGINT NOT NULL,
    source_id    TEXT   NOT NULL,
    revision_id  TEXT   NOT NULL,
    fact_kind    TEXT   NOT NULL CHECK (fact_kind = 'documented'),
    operation_id TEXT   NOT NULL CHECK (operation_id ~ '^[0-9a-f]{64}$'),
    claim_kind   TEXT   NOT NULL CHECK (claim_kind = 'auth'),
    kind         TEXT   NOT NULL CHECK (kind = 'documented_changed'),
    added        JSONB  NOT NULL CHECK (jsonb_typeof(added) = 'array' AND jsonb_array_length(added) BETWEEN 1 AND 10 AND length(added::text) <= 1024),
    PRIMARY KEY (schedule_id, source_id, revision_id, operation_id, claim_kind, kind),
    FOREIGN KEY (schedule_id, source_id, revision_id, fact_kind) REFERENCES asm_api_source_revisions(schedule_id, source_id, revision_id, fact_kind) ON DELETE CASCADE
);
