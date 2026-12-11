-- downgrade-safe: yes: three defaulted columns on chat_bridges and one new table; earlier releases neither read nor write them
-- Remote approvals from a chat app (issue #9, ADR 0017 phase S6). A pending interception request can be pushed to a
-- one-to-one chat and decided from it, with a one-time code. Group chats are not part of this change.
--
-- chat_bridges.approval_chats is the subset of allowed_chats that receives pushes and may decide: a JSON array of chat
-- ids, empty (nobody) by default. approval_excerpt is the per-bridge setting of ADR 0017 section 2.7: off (the default)
-- keeps the push to fixed wording, on adds a filtered excerpt of the tool input. approval_key is a random per-bridge
-- key, created on first use, from which the code hashes and the approver references of the audit row are derived. It
-- is never returned by the API and never logged; it exists so that a hash in the database means nothing without it.
-- A key that was lost is not a loss of data: open codes stop working (they expire in minutes anyway) and approver
-- references of later decisions differ from earlier ones.
--
-- chat_bridge_approvals is one row per (pending request, chat) that was offered the decision. code_hmac is the keyed
-- hash of the one-time code, never the code. attempts counts wrong codes, used_at is set by the first accepted one, and
-- expires_at is the earlier of ten minutes and the request's own timeout. The row is deleted with its request and with
-- its bridge. Nothing here changes how a request times out: no row means no chat can decide, and the request ends the
-- way it always did.
ALTER TABLE chat_bridges ADD COLUMN IF NOT EXISTS approval_chats JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE chat_bridges ADD COLUMN IF NOT EXISTS approval_excerpt BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE chat_bridges ADD COLUMN IF NOT EXISTS approval_key BYTEA;

CREATE TABLE IF NOT EXISTS chat_bridge_approvals (
    id          BIGSERIAL PRIMARY KEY,
    kind        TEXT NOT NULL REFERENCES chat_bridges(kind) ON DELETE CASCADE,
    pending_id  BIGINT NOT NULL REFERENCES intercept_pending(id) ON DELETE CASCADE,
    chat_id     TEXT NOT NULL,
    code_hmac   BYTEA NOT NULL,
    message_id  TEXT NOT NULL DEFAULT '',
    attempts    INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    UNIQUE (kind, pending_id, chat_id)
);
CREATE INDEX IF NOT EXISTS chat_bridge_approvals_pending_idx ON chat_bridge_approvals(pending_id);
