-- downgrade-safe: yes: one added column with a default and two CHECKs on it; earlier releases neither read nor write it and their inserts get the default
-- ASM API partial reason (issue #323 S4, parent #314): why an observation revision of the API inventory is partial, as a
-- fixed token (the db.APIPartial* constants: body_not_read, body_truncated, body_unparsed, body_fields_capped, body_redacted).
-- Never a value, a message or target text: the CHECK admits only [a-z_]{0,32}, and the ingest admits only the Go
-- allowlist. The empty string means "no reason recorded" (a complete revision, a revision without a reason, and every
-- revision stored before this migration). A complete revision never has a reason (CHECK). The reason is not part of the
-- revision digest: a revision stored before this migration replays as a no-op.
-- Provisional number: renumbered at the final rebase if an earlier number is free.
ALTER TABLE asm_api_source_revisions ADD COLUMN IF NOT EXISTS partial_reason TEXT NOT NULL DEFAULT ''
    CONSTRAINT asm_api_source_revisions_partial_reason_check CHECK (partial_reason ~ '^[a-z_]{0,32}$');
-- Idempotent like the other fork migrations (a start may re-run it on a schema that already has it): drop, then add.
ALTER TABLE asm_api_source_revisions DROP CONSTRAINT IF EXISTS asm_api_source_revisions_partial_reason_coverage_check;
ALTER TABLE asm_api_source_revisions ADD CONSTRAINT asm_api_source_revisions_partial_reason_coverage_check
    CHECK (coverage <> 'complete' OR partial_reason = '');
