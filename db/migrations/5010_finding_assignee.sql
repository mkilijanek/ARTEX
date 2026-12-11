-- downgrade-safe: yes: one nullable column, one table and one partial index; earlier releases neither read nor write them
-- Finding assignee (issue #78, docs/design-analyst-accounts.md section 5). Operator metadata, like findings.ticket_id: it is
-- never written to an exploration node payload and never shown to an agent.
--
-- assignee_id names the account the finding is assigned to. NULL means unassigned, and every finding that exists before this
-- migration is unassigned. The reference is the immutable account id, never a user name or a display name, so a rename
-- cannot move an assignment. ON DELETE SET NULL is only a backstop: an account is never deleted (the row is a tombstone), and
-- the application clears the assignments of an account in the same transaction that disables or deletes it.
-- The partial index serves the "assigned to me" filter and the per-account clearing; it holds only assigned findings.
--
-- finding_assignment_events is the audit trail: who changed the assignment, from whom to whom, and why. reason is 'assign',
-- 'clear' (an operator action) or 'disable' / 'delete' (the account was taken out of service, the assignment was cleared by
-- the system; actor_id is the administrator who did it). finding_id has no foreign key on purpose: the history outlives the
-- finding, and an archive restore re-inserts findings under the same ids. from_id / to_id are accounts and so never dangle.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS assignee_id BIGINT REFERENCES users(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_findings_assignee ON findings (assignee_id) WHERE assignee_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS finding_assignment_events (
    id         BIGSERIAL PRIMARY KEY,
    finding_id BIGINT      NOT NULL,
    actor_id   BIGINT      REFERENCES users(id),
    from_id    BIGINT      REFERENCES users(id),
    to_id      BIGINT      REFERENCES users(id),
    reason     TEXT        NOT NULL CHECK (reason IN ('assign', 'clear', 'disable', 'delete')),
    at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_assignment_events_finding ON finding_assignment_events (finding_id, id);
