-- downgrade-safe: yes: two nullable columns; earlier releases neither read nor write them
-- Who decided an interception request (issue #9, ADR 0017 phase A0). A remote approval from a chat app must be
-- attributable the way a web decision is, before any chat can decide anything.
--
-- decided_via is the channel of the human decision: 'web', 'chat:signal' or 'chat:signal-group'. It is NULL for a row
-- that was not decided by a person (a rule or the model decided it, a timeout, a cancelled run) and for every row written
-- before this migration. decision_source keeps its old meaning (what created the decision: 'rule', 'model', 'unknown') and
-- the approvals list still filters on it, so it is not overwritten.
--
-- approver_ref names the person who decided, when the channel knows one: for a chat, a keyed hash of the sender's account
-- UUID (never the phone number, never the profile name), computed by the caller. The web has one operator account and
-- leaves it NULL. The column holds no secret and no identifier that works without the key; the retention period of the
-- reference is an open question of ADR 0017 (section 8, item 5).
--
-- Both columns are nullable with no default, so existing rows and older binaries that INSERT without them are unchanged.
ALTER TABLE intercept_pending ADD COLUMN IF NOT EXISTS decided_via TEXT;
ALTER TABLE intercept_pending ADD COLUMN IF NOT EXISTS approver_ref TEXT;
