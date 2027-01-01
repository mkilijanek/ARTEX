# ADR 0017: Signal as an inbound chat bridge (commands and remote approvals)

- **Status:** Proposed; remote approvals for one-to-one chats (A0, S5, S6) are implemented, everything else in this ADR is
  design only. Not verified on a live account. The owner has answered the open questions of the first draft
  (section 0, 2026-12-06); that records decisions on direction, not approval of this text or of any implementation.
- **Implementation status (2026-12-11, remote approvals):** phases A0, S5 and S6 are built on the branch
  `feat/chatbridge-remote-approvals`, for **one-to-one chats only** (G1, G2 and M1 to M3 are not built). A0: the
  decision actor, `decided_via` and `approver_ref` (migration 5006) were already on `main`; this change adds the
  channel `chat:telegram`, records the logged-in web account (`user:<id>`) through the same field, and writes a keyed
  chat hash and the approval row id to the audit JSON. S5, reduced to what S6 needs: `listIdentities` in the RPC
  allowlist, `GET /v1/identity?uuid=` on the private socket, and a refusal to push or accept for an identity that is not
  trusted; the password-gated trust action is **not built** (the recovery is to verify on the phone and decide in the
  web page meanwhile). S6: migration 5009 (`chat_bridge_approvals`, `approval_chats`, `approval_excerpt`, `approval_key`),
  push, `/allow` `/deny` with the code on Signal, Allow and Block buttons on Telegram (the code travels in the button
  data), expiry, single use, 3 tries, fail closed. Differences from sections 2.7 and 2.12 as built: the HMAC key is a random
  per-bridge value stored in `chat_bridges.approval_key` (the open question of section 8 and "Not verified"); the code
  hash covers `id || chat || code` (no sender, because in a direct chat the sender is the chat; the sender field arrives
  with groups); Telegram uses buttons and shares the table, the limits and the checks; `/deny` needs a row for the chat
  but not an unexpired code. **Nothing of this has run against a live Signal or Telegram account**; see
  [../chat-bridge.md](../chat-bridge.md) "Remote approvals".
- **Implementation status (2026-12-10):** phases S2, S3 and S4 are built on the branch `feat/chatbridge-signal-transport`
  (1:1 only; see [../chat-bridge.md](../chat-bridge.md)). S1 (real envelopes from the owner's number), G1, G2 and M1 to M3 are not built (S5, A0 and S6: see the entry above). The envelope shapes the sidecar parses are
  still **not verified on a live account**; section 9 stays open until the owner has run the check in
  `chat-bridge.md`. Differences from this text, as built: the sidecar cursor is an **offset** (the id after the last
  update taken over) and ids are `startTimeMilliseconds << 20 | counter`, so there is no boot id and no reset path in
  the database; a text over 4096 bytes is offered as a stub and the sender is told once; the unknown-sender list returns
  the **full** UUID to the administrator-only route (the "add" action needs it); the counters in `/v1/about` are by
  reason; Signal has `refuse_reply` and nothing else in its configuration; choosing a transport in the UI is a view only
  and both bridges keep independent `enabled` flags.
- **Date:** 2026-12-06
- **Issue:** #9 (mirrored upstream issue 5: drive ARTEX from a chat app). The owner uses Signal, not Telegram.
- **Related:** [ADR 0007](0007-signal-bridge-over-private-socket.md) (private socket), [ADR 0011](0011-signal-sidecar-with-database-config.md)
  (the `artex-signal` sidecar, DB role, "receive but keep nothing"), [ADR 0015](0015-mcp-servers-in-separate-containers.md)
  (MCP servers in containers), [ADR 0016](0016-isolated-execution-threat-model.md) (trust boundaries),
  [../chat-bridge.md](../chat-bridge.md) (Telegram bridge, "Deferred": remote approvals),
  [../threat-model-mcp-launcher.md](../threat-model-mcp-launcher.md)
- **Method:** statements about ARTEX come from files read on `main` at `33bf6e7f` and are cited by path. Statements about
  signal-cli come from its manual pages at tag `v0.14.10` (`man/signal-cli-jsonrpc.5.adoc`, `man/signal-cli.1.adoc`)
  fetched on 2026-12-06 and summarized by a fetch tool, not from running signal-cli. Anything else is marked
  **(assumption)** or listed under "Not verified". No figure here is measured. Numbers marked "proposed" are starting
  values chosen by the author, not measurements.

## 0. Decisions (owner's answers, 2026-12-06)

The owner answered the nine open questions of the first draft of this ADR on 2026-12-06. The answers are recorded here as
given; the sections below were changed to match. Where an answer departs from the draft's recommendation, the draft's
analysis is kept (sections 3 and 4) as the recorded risk assessment.

| # | Question | Owner's answer | Where it lands |
|---|---|---|---|
| 1 | MCP or sidecar | MCP "as more universal", to be used **also for inbound**, "with restrictions". **Departs from the draft, which recommended against MCP for inbound and approvals.** | 3.1 to 3.3 (design, hard requirements, residual risk) |
| 2 | Dedicated bot account | A second Signal number is available (the owner has two extra numbers). | 2.3 |
| 3 | Strangers | Silent, listed in the UI (as recommended). | 2.3 |
| 4 | UUID-only allow-list | Accepted. | 2.3 |
| 5 | Audit and approvals | Approvals **are wanted in groups** (the draft said never), so that on theft of an account or phone the number can be removed from the group. The approver audit change is a prerequisite phase. | 2.4, 2.12, 6 |
| 6 | Approval content | Both: fixed wording and a filtered tool-input excerpt, as a per-bridge setting. Default fixed wording; the excerpt is opt-in because every group member sees it. | 2.7 |
| 7 | Groups | Yes. The group phase is moved forward. | 2.4, 6 |
| 8 | Limits | The proposed values are accepted as starting values (10 minute code, 3 attempts, 20 messages a minute, 4096 bytes in, 2000 bytes out). They remain unmeasured. | 2.5, 2.6, 2.7 |
| 9 | Own account as the bot | Not asked again: the owner has a dedicated number (answer 2). | 2.3 |

Not decided by these answers: where the Signal keys live (3.2 proposes), the MCP inbound mechanism (3.1 and 3.2
propose), and everything in section 8.

## 1. Recon: what exists today

### 1.1 Can `artex-signal` receive messages today?

**No for ARTEX: the code drops every inbound message.** signal-cli is configured to receive, per the v0.14.10 manual, but receipt has not been observed with a real account (ADR 0011 says the same). The drop counter (`Client.Notifications()`) is not read anywhere outside `signalsidecar/rpc.go` (searched), so a running deployment cannot show that messages arrive; S1 adds that evidence.

- signal-cli is started as `jsonRpc --receive-mode on-start --ignore-attachments --ignore-stories --ignore-avatars
  --ignore-stickers` (`signalsidecar/supervisor.go`, `JavaCommand`). The manual for v0.14.10 says messages "are
  automatically received in jsonRpc mode (`--receive-mode=on-start`)" and "are sent as JSON-RPC notifications" with method
  `receive`. The documented envelope has `source`, `sourceNumber`, `sourceUuid`, `sourceName`, `sourceDevice`,
  `timestamp` and `dataMessage` (`message`, `expiresInSeconds`, `viewOnce`, `mentions`, ...). A `syncMessage` envelope
  appears in the manual's examples. The man page for jsonRpc lists `on-start` and `manual` as modes (and
  `subscribeReceive` / `unsubscribeReceive` for `manual`); `daemon` also lists `on-connection`.
- `signalsidecar/rpc.go` `Client.dispatch` counts every line that has a `method` field into `notifications` and returns.
  The doc comment says so: "Incoming requests and notifications ... are counted and dropped without being looked at."
  ADR 0011 decision 6: "incoming messages are counted and dropped, never parsed beyond the method name, logged, stored or
  forwarded."
- The method allowlist of the client is `version`, `listAccounts`, `startLink`, `finishLink`, `listGroups`, `send`
  (`allowedMethods`). `receive` is a notification from signal-cli, not a call, so on-start mode needs **no new RPC
  method**. `manual` mode would need `subscribeReceive`, which is not allowed today. Not needed here.
- The socket API answers `POST /v2/send` and `GET /v1/about` only; every other path is 404 (`signalsidecar/api.go`).
  There is no way for Core to read an inbound message.

### 1.2 Core to sidecar protocol

- Unix socket `api.sock`, mode 0600 in a 0700 directory, volume `artex-signal-sock` mounted in `artex` under
  `/run/artex-private/signal`; the tool uid cannot open it (C12). `ARTEX_SIGNAL_API=unix:/run/artex-private/signal/api.sock`
  (`example-deployment/docker-compose.signal.yml`, ADR 0011 decision 2).
- HTTP/1.1 over that socket, JSON. `POST /v2/send` body `{number, recipients[], message, text_mode}` (limit
  `MaxSendBody` 64 KiB); recipients are E.164 numbers or one `group.<id>`. `GET /v1/about` returns service, version,
  signal-cli version, state, `child_down_seconds`.
- Refusals: `not_linked` and `not_confirmed` (400), `config_stale` and `child_down` (503).
- The account is linked and confirmed from the UI through the database (migration `5004`), not through the socket.
- Outbound text limit is `signalTextLimit = 2000` bytes in `notify/signal.go`, whose comment says "Conservative against
  Signal's long-text threshold (the exact value is not verified)". ADR 0011 also lists it as not verified.

### 1.3 Database role of the sidecar

From ADR 0011 decision 3 and `db/migrations/5004_signal_sidecar.sql`: role `artex_signal` (`LOGIN NOINHERIT CONNECTION
LIMIT 5`, SCRAM, created and checked by the server at start). It can `SELECT` from one view (`signal_sidecar_config_v`) and
`EXECUTE` three SECURITY DEFINER functions (`signal_sidecar_heartbeat`, `signal_sidecar_set_link`,
`signal_sidecar_set_groups`). Nothing else. It polls the view every 2 s. It has no access to `chat_bridges`,
`chat_bridge_chats`, `intercept_pending` or any task data.

### 1.4 The existing Core side (Telegram)

- `chatbridge.Transport` (`chatbridge/bridge.go`): `Poll(ctx, cfg, offset)`, `Send`, `SendButtons`, `EditText`,
  `AnswerCallback`, `Identity`, `Validate*`. The registry has only `KindTelegram`. Transports are stateless; config
  arrives as `map[string]any` per call.
- `chatbridge.Router` (`chatbridge/router.go`): chat allowlist; in a non-private chat the sender must also be in the user
  allowlist; one refusal per unknown chat, then silence (max 1024 remembered); stale updates (`MaxUpdateAge` 2 minutes)
  dropped; bot-sent updates ignored; command parsing. There is **no inbound rate limit** in `chatbridge/` or
  `server/chatbridge*.go` (searched); only Telegram's `RetryAfterError` for outbound.
- Cursor (`server/chatbridge.go`): "commit the cursor, then act". A crash loses a batch instead of running it twice.
  `chat_bridges.poll_offset` plus `config_version` so an old config cannot write a cursor (migration `5005`).
- Outbound text: default is fixed wording, titles, statuses, counts and links. `share_text` opt-in sends excerpts through
  `chatbridge.SafeText` (`chatbridge/outbound.go`): fenced and indented code dropped, task credentials masked, common secret
  shapes masked, cut to 1500 runes (`chatBridgeAnswerRunes`).
- Admin API: `GET /api/chat-bridges`, `PUT /api/chat-bridges/{kind}`, `POST /api/chat-bridges/{kind}/test`
  (`server/chatbridge_api.go`), administrator routes, token from the `Authorization` header only, JSON content type
  required.
- Remote approvals are **deferred** (`docs/chat-bridge.md`, "Deferred"): `Interceptor.Decide(pendingID, allowed)`
  (`intercept/intercept.go`) "records no approver", so a decision from a chat cannot be attributed as a web decision can.
  `Decide` returns `ErrAlreadyDecided` when the row was already resolved. `intercept_pending` has a `decision_source`
  column (`db/intercept.go`). The pending request has its own timeout and `TimeoutAction` of `deny` or `allow`
  (`intercept/intercept.go`, settings struct); a chat code must never extend or replace that.

### 1.5 What a Signal inbound path has to add

1. The sidecar parses the `receive` notification (fixed fields only) and offers the result to Core.
2. A new `chatbridge` transport `signal` that implements `Poll` against that offer and `Send` through the existing
   `/v2/send`.
3. A Signal-specific identity model (UUID, not a chat id issued by a bot platform).
4. Replacement for buttons (approvals).
5. UI and admin configuration for kind `signal`.

## 2. Decision (proposed)

### 2.1 Where inbound messages go: a long-poll on the existing private socket

The sidecar gains one more read route on `api.sock`: `GET /v1/updates?after=<cursor>&wait=<seconds>`. It returns the
updates newer than `after`, waiting up to `wait` seconds (proposed 25) for the first one, like Telegram's long poll.

Why not the database (a table written by a new SECURITY DEFINER function): it would give the least trusted component a
write path into the schema with attacker-chosen text and need a migration, a second privilege review and a retention job.
It would buy durability across a sidecar restart, which the Telegram bridge deliberately does not want (a lost command is
retyped; a replayed one is dangerous). ADR 0011 rejected an outbox for sending for similar reasons. **The sidecar's DB
privileges do not change.** That is the main trust-boundary property of this design.

Properties of the offer:

- **In memory, bounded, consumer-driven.** A ring of at most 256 updates (proposed), drop-oldest. Nothing is kept while no
  consumer has polled in the last 60 s (proposed): text is not retained for nobody, and a disabled bridge sees no text.
- **Nothing on disk, nothing in logs.** Same rule as today: message text is never logged (`mask.go`, supervisor comment).
- **Only for a confirmed account.** An unlinked or unconfirmed sidecar answers 400/503 with the existing refusal reasons
  and buffers nothing.
- **Cursor = ack.** `after=N` tells the sidecar it may free everything up to `N`. The sidecar assigns a monotonic number;
  to survive its own restart without a replay or a stall, the number is `bootEpochSeconds << 24 | counter` (proposed
  encoding, fits `int64` and the `chat_bridges.poll_offset BIGINT`). A restart gives a higher epoch, so an old cursor
  still compares lower than everything new. Two restarts within one second would share an epoch; a random boot id in
  the response that makes Core reset its cursor avoids that and is the better choice at S2.
- **Dedupe.** The sidecar keeps the last 1024 (`sourceUuid`, `timestamp`) pairs (proposed) and drops a repeated envelope,
  in case signal-cli re-delivers after a reconnect **(assumption: re-delivery is possible; not verified)**.
- **Only plain 1:1 text is offered in v1.** An envelope is offered only if it has a `dataMessage` with a non-empty
  `message` and a `sourceUuid`, is not a `syncMessage`, edit, reaction, quote, forward, or view-once item
  **(field names for edits, quotes and group info in v0.14.10 are not verified; the filter must be written against real
  captured envelopes, see "Not verified")**. A text over 4096 bytes (proposed) is not offered; the bridge answers once that
  it was too long. Attachments are already ignored by flag.
- **Parsing is the hostile step.** The existing 1 MiB line cap (`DefaultMaxLine`) stays. The parser decodes into a fixed
  struct, copies at most the listed fields, and runs a Go fuzz test (see section 5).

### 2.2 Cursor semantics

| | Telegram (today) | Signal (proposed) |
|---|---|---|
| Source of truth for "not yet seen" | Telegram server queue, `offset` | sidecar ring; the Signal server does not replay after signal-cli received it **(assumption)** |
| When the cursor moves | committed by Core before acting | same: Core commits `poll_offset` for the config version it read, then acts |
| Crash between commit and act | batch lost | same, batch lost |
| Crash of the sidecar | n/a | ring lost; unconsumed messages are lost (at-most-once end to end) |
| Backlog while ARTEX was off | up to a day queued at Telegram, dropped by the 2-minute age rule | the age rule applies to the sender timestamp; a message older than `MaxUpdateAge` is dropped. A timestamp more than 5 minutes in the future (proposed) is dropped as well, because the sender controls it |

At-most-once is the intended semantic for commands. For approvals it is also the safe side: a lost "allow" leaves the
request pending until its own timeout.

### 2.3 Identity and allow-list

- **The identity is the Signal account UUID (`sourceUuid`)**, not the phone number. A number can be reassigned; the UUID
  names the account. `Update.ChatID` = `UserID` = the UUID for a 1:1 chat, `ChatType = private`. `sourceName` (the profile
  name) is attacker-controlled display text: it goes into `UserName`, is stripped of control characters, is cut to 64
  runes (proposed) and is never used for a decision.
- **v1 allow-list is UUIDs only** (`allowed_chats`). `ValidateChatID` accepts a UUID, and `group.<id>` once groups are
  built. A number is rejected with a message saying to use the UUID. The router's `refuse` always returns a refusal text, so a silent default needs a small change: a `Router` option that turns a refusal into `DecisionMuted` while still recording the sender for the unknown-sender list (the runner owns that list). That change is part of S3.
- **How the operator learns a UUID:** the Telegram bridge answers a stranger with a refusal naming its ID. For Signal that
  is a risk of its own: a reply to an unknown sender confirms to anyone who finds the number that a bot lives there, and
  costs outbound traffic that Signal may rate limit. So the Signal transport gets `refuse_reply` (default **off**).
  Instead the status card lists the last few unknown senders as masked UUID, count and last-seen time (bounded to 20,
  kept in memory), and an "add" button copies the UUID into the allow-list. The bridge can still be switched to answering
  with the ID (`refuse_reply` on). **Decided (section 0, answer 3): silent, listed in the UI; `refuse_reply` stays off by default.**
- **Account model.** `ADR 0011` recommends a dedicated account, because a linked device reads every message of the
  account. For inbound the dedicated account is required, not recommended: with the operator's own account the operator's
  messages from their other devices would probably arrive as sync messages **(assumption)** and would be ignored by the v1 filter, and the "bot" would be the
  operator's personal account. The operator messages the bot's number from their own phone. **Decided (answer 2): a second
  number is available for a dedicated bot account.** UUID-only allow-lists are accepted (answer 4).
- **Safety number change.** signal-cli's default is `--trust-new-identities on-first-use`: "changed keys must be verified
  manually" (man page). The sidecar does not change that default and never runs `always`. **(Assumption: a sender whose
  key changed is still received but the next send to them fails or is blocked; not verified.)** Design: v1 does not read
  trust state, relies on send failure, and surfaces it as an error state. Remote approvals (phase 5) are blocked until
  the sidecar can read the sender's trust level (`listIdentities` is documented; it is not in the method allowlist today)
  and refuses to push an approval to, or accept one from, an identity whose key is not trusted. The UI shows "identity
  changed, verify the safety number on the phone". Trusting a changed key from the UI is a separate, password-gated step
  (phase 4) and is not part of v1.

### 2.4 1:1 versus groups

v1 serves 1:1 chats. **Decided (answer 7): groups are wanted**, so group support moves forward in the phases (section 6,
G1 and G2). The router already supports groups (chat allowlist plus user allowlist), and the sidecar can already send to
`group.<id>`. Two cautions remain: every group member sees every reply (`docs/chat-bridge.md`, "An allowed group is a
shared audience"), and the group id in the `receive` envelope is a field this ADR has not seen **(not verified; S1
captures it)**.

**Decided (answer 5): approvals are wanted in groups**, replacing the draft's "never in a group". The reason given is that
if an account or phone is stolen, the number can be removed from the group and loses the ability to approve. The controls
that make this acceptable are hard requirements in section 2.12; without them approvals stay 1:1 only.

### 2.5 Message size

- Outbound: keep `signalTextLimit = 2000` bytes, cut on a rune boundary, never split into several messages (a command
  reply is one message; the full text stays in ARTEX behind a link, as for Telegram). The real limit for Signal's long-text
  threshold is **not verified**; the manuals for signal-cli v0.14.10 state no message length limit.
- Inbound: 4096 bytes accepted (proposed), larger refused with one line.

### 2.6 Rate limiting

All values are proposed, none measured.

- Per allowed sender: token bucket, 20 messages per minute, burst 5, in Core, in front of the router. Over the limit:
  dropped with one notice per minute.
- Unknown senders: no reply by default (2.3), so no outbound traffic can be provoked. The unknown-sender list is bounded.
- Outbound replies: at most 1 message per second per chat; the sidecar already maps a Signal rate limit to HTTP 429 "rate limited" without signal-cli's text (`signalsidecar/api.go`), which `notify/signal.go` classifies as retryable; the bridge backs off like `RetryAfterError`.
- Sidecar queue: 256 entries, drop-oldest, counter exposed through `/v1/about` (without content).
- Approvals: see 2.7.

### 2.7 Remote approvals without buttons

Signal has no inline buttons usable from signal-cli. **(Assumption: signal-cli 0.14.10 has no interactive button message;
not verified.)** The replacement is a one-time code in the pushed message and a typed reply.

**Push (Core to chat).** When an `intercept_pending` row is created for a task, Core pushes one message to each 1:1 chat, and (section 2.12) to each group, on
the approval list (a per-chat flag, off by default):

```
ARTEX approval #<id> (task <n>, <rule or tool name>)
The full input is not shown here, so this chat can only block it. Review it and decide in ARTEX.
Deny:   /deny <id>
Expires in <m> min. Decide: <approvals page URL> Details: <link-back URL>
```

With `approval_excerpt` on and an input that the excerpt shows in full (see below), the push also carries
`Allow:  /allow <id> <code>` (Signal) or the Allow button (Telegram).

- `code` is 8 characters from a 32-character alphabet without look-alikes, from `crypto/rand` (about 40 bits), one per
  (pending request, chat). Core stores only `HMAC-SHA256(key, id || chat || code)` (the key source is open: an existing Core secret or a new random value stored with the bridge row; not decided, see Not verified); the clear code exists in the
  outbound message only. It is never logged, never written to a task conversation and never given to a model.
- Expiry: the code expires at the earlier of 10 minutes (proposed) and the pending request's own timeout. It never extends
  a request. The pending request's `TimeoutAction` stays the authority; if it is `allow`, a chat code is irrelevant to that
  outcome and this ADR does not change it.
- **What the message may disclose.** **Decided (answer 6): both variants exist, chosen by a per-bridge setting
  `approval_excerpt` (default off = fixed wording).** Fixed wording: pending id, task id and title, rule name, tool name,
  and a link. No tool input, no target, no evidence. In a group the excerpt is visible to every member, which is why it is
  opt-in per bridge. With `approval_excerpt` on, a filtered excerpt of the tool input (`SafeText`: code dropped,
  secrets masked) of at most 200 runes (proposed) may be added, in a clearly delimited line. The excerpt is model-influenced
  text addressed to a human who is about to approve something; it can be written to persuade. That is why the default is
  off and why the approve command never takes its parameters from the excerpt.
- **Allow only for an input shown in full.** **Revised (owner decision 2026-12-31, GHSA-3p4r-g8cg-6r5m, #842).** The
  earlier text accepted that the fixed-wording push offers Allow without showing the input. That is withdrawn: a person
  must not allow a command they have not seen. Allow (the `/allow <id> <code>` line on Signal, the Allow button on
  Telegram) is offered only when `approval_excerpt` is on and the excerpt is the whole tool input, unchanged by the
  filter (nothing masked, dropped, cut or folded). Otherwise, which includes the default fixed wording, the push offers
  Block only and points to the approvals page in ARTEX (with a link when a public base URL is set), where the full input
  is reviewed and allowed. The code is then in neither the text nor a button, so the chat has no way to allow.

**Decide (chat to Core).** A deterministic command parser in Core, before and outside any model path:

- `/deny <id>` needs no code (the safe direction), is accepted from any allowed 1:1 chat that received the push, and calls
  `Decide(id, false)`.
- `/allow <id> <code>` is accepted only if all hold: the sender UUID equals the chat the push went to; the code row exists
  and is unexpired and unused; the HMAC matches (constant-time compare); attempts for this row are below 3; the identity is
  trusted (2.3); the pending row is still pending. Marked used with `UPDATE ... WHERE used_at IS NULL RETURNING`, then
  `Decide(id, true)`. A wrong code increments attempts; the third wrong code kills the code and tells the chat to decide in
  ARTEX.
- `ErrAlreadyDecided` (the web or a timeout got there first) is reported as "already decided".
- Replay protection: single use, bound to chat and request, expiry, attempt limit, and the dedupe/cursor in 2.1/2.2. A
  quoted or forwarded `/allow` from another chat fails the sender-equals-chat check.
- A text that merely contains `/allow ...` inside a message to the main agent is not special: only a message whose first
  token is the command is parsed as one. The model cannot call `Decide`: it is not a tool.

**Mapping to the existing decision API.** `Interceptor.Decide(pendingID, allowed)`, the same call the HTTP decide endpoint
uses. **Prerequisite (phase A0, section 6; the owner wants the approver recorded, answer 5):** `Decide` records no approver.
Before this ships, the audit row must carry who decided: `decision_source = "chat:signal"` and an approver reference (the UUID hash, never the number)
in the `audit` JSON. `docs/chat-bridge.md` already names that as the blocker.

**What the code does not protect against:** theft of the allowed Signal account or an unlocked phone. Anyone who can read
the chat can use the code. It protects against a blind or replayed approval, a wrong chat, a stale request and a
forwarded message. The operator should keep approvals off if the phone is not trusted to that degree. In a group the owner's mitigation is
removal of the member (section 2.12), which limits the window but does not undo anything already approved.

### 2.8 What outbound text may contain

Reuse the Telegram rules unchanged: fixed wording, titles, statuses, counts and links by default; excerpts only with
`share_text`, through `chatbridge.SafeText` (code dropped, task credentials and secret shapes masked), at most 1500 runes
(`chatBridgeAnswerRunes`), then cut to the 2000-byte limit on a rune boundary. The Signal transport needs no separate
filter. The approval message (2.7) is fixed wording with the exceptions listed there.

### 2.9 Configuration

DB-backed, like ADR 0011, with no new third-party credential (the approval HMAC key below is Core's own):

- `chat_bridges` row of kind `signal` (the table exists in migration `5005`; `kind` has no CHECK, **assumption: the row is
  created by the first `PUT`, as for Telegram; not verified**). `config` is `{}` plus `refuse_reply` (bool); there is no
  token, because the account is the sidecar's confirmed account. `allowed_chats` = UUIDs. `allowed_users` unused in v1.
  `share_text`, `enabled`, `poll_offset`, `config_version` as for Telegram.
- New in the transport, not in `chatbridge.Transport`: `SecretKeys()` and `DestinationKeys()` return empty. The socket
  path stays operator configuration (`ARTEX_SIGNAL_API`), as for notifications, so an admin cannot point the bridge at
  another socket.
- `Identity()` returns the masked account (last digits, the same masking as the Signal card) from Core's own Signal status data (the source of the Signal card), not from the sidecar socket: `GET /v1/about` "names the service, never an account".
- Buttons: add an optional capability to the interface (`type Interactive interface{ SendButtons...; EditText...;
  AnswerCallback... }`, or a `Capabilities()` method) so a transport without buttons is not forced to implement them. The
  runner and the approval code take the typed-code path when the capability is absent.
- Approvals need a new table `chat_bridge_approvals` (kind, pending_id, chat_id, code_hmac, expires_at, attempts,
  used_at). Additive migration; the row is deleted with the bridge.
- UI: the web client has `chatBridges()` on `GET /api/chat-bridges` (`web/src/lib/api.ts`); the Chat Bot page itself was not read, so how it renders kinds is **not verified**. The Signal kind gets a card with the link state
  (read from the Signal account card), the allow-list, the unknown-sender list, `share_text`, `refuse_reply`, and later the
  approval toggle per chat. Linking and confirming stay in System > Notifications.

### 2.10 Failure behaviour (fail closed)

- Sidecar down, account not linked or not confirmed, configuration stale: `Poll` returns an error; the bridge shows
  `error`, retries with the existing backoff (2 s to 1 min); no text is accepted from anywhere else.
- Sidecar restarted: ring and unknown-sender list are lost; the epoch makes the cursor safe.
- Core down: nothing is consumed; the ring drops oldest; stale messages die by the age rule.
- An approval push that fails to send: the request stays pending and decides by its own timeout. No fallback channel.
- Unknown field or shape in an envelope: the update is not offered.
- Identity of the sender changed or unknown trust state (once read): no approval push, no approval accepted.
- A bridge that is disabled: the sidecar stops retaining after 60 s without a poll.

### 2.11 Trust boundaries and prompt injection

- **Sidecar** keeps its DB role unchanged (1.3). It gains an in-memory queue and one more read route on a socket that only
  `artex` (uid root, not the tool uid) can open. It must still be treated as compromisable: it parses hostile Signal input.
  Core therefore treats every field from `/v1/updates` as untrusted: re-validates the UUID format, re-caps lengths, and
  never lets a field choose a command, a task or a recipient.
- **Inbound text is untrusted, model-influencing input.** From an allowlisted sender it has the trust of the web chat
  (operator-authored), but the operator can paste hostile content into it, and a stolen account turns it hostile. From a
  non-allowlisted sender it never reaches storage or a model: it is dropped by the router before any handler runs.
  Commands (`/pause`, `/resume`, `/findings`, `/allow`, `/deny`) are parsed by Core code; only plain text goes to the main
  agent, as a user message through the same path and the same data envelope as the web chat (envelope: ADR 0002, cited in
  ADR 0015, not re-read here). Model output, tool results and target data are never parsed as commands.
- ADR 0016 section 1.3: "Model-derived data ... may select among operator-approved choices; it must never create a new
  capability." Applied here: the model cannot add an allow-list entry, a chat, a recipient, a code or an approval. ADR 0016
  lists prompt-injection prevention as a non-goal ("isolation limits what an injected agent can reach; it does not stop
  injection (#7 does the audit)"), so this ADR relies on the structure above, not on a filter.
- Outbound channel: the bridge sends only to allow-listed UUIDs. A model cannot choose a recipient or trigger a send of
  arbitrary text; excerpts go through `SafeText` and are opt-in.

### 2.12 Approvals in groups (owner decision, answer 5)

Requirements, all of which must hold before group approvals are enabled for a chat. Numbers are proposed starting values.

1. **Who may approve.** Only members whose `sourceUuid` is in the bridge's approver list, which is a subset of the
   allow-listed UUIDs and is set by an administrator in the UI. Being in the group is necessary but not sufficient. A
   message from a UUID that is a group member but not an approver is ignored silently. The check uses the UUID from the
   envelope, never `sourceName`.
2. **Code binding.** One-time code per (pending request, group, approver UUID): each approver gets their own code, so one
   member's code is useless to another. The HMAC covers `id || chat || sender || code`. Verification requires sender UUID
   equal to the code row's approver, chat equal to the group the push went to, request still pending, code unused and
   unexpired, and fewer than 3 attempts per code row (plus, proposed, 6 wrong codes per sender per chat per hour). In a
   group the code must not appear in the group message: the group message carries only the request and `/allow <id>`, and
   Core delivers each approver their code in a **1:1 message to that approver**. This is the main structural difference
   from the 1:1 flow, where code and request travel together. An approver with no 1:1 channel cannot approve.
3. **Expiry and attempts.** Code expiry is the earlier of 10 minutes and the request's own timeout. A group approval never
   extends a pending request or changes its `TimeoutAction`. `/deny <id>` needs no code and is accepted from any approver.
4. **Membership and what removal revokes.** Removing a member from the group, or removing the UUID from the approver list,
   revokes only **future** approvals: every unused code for that (group, UUID) is deleted, and `/allow` from that UUID is
   refused. **An approval already given is not undone**: the decision on a pending request is final once `Decide`
   returned. Mitigation: short expiry and a single decision per request. Removal does not take back anything the account
   already saw.
5. **How Core learns membership changes.** Not verified, so two layers are specified. (a) The sidecar already calls
   `listGroups` (method allowlist, ADR 0011) and writes groups through `signal_sidecar_set_groups`; Core re-reads group
   membership before **every** approval push and again at verification time, and refuses if the sender is not currently a
   member. This needs no envelope support. Whether `listGroups` returns members with UUIDs in v0.14.10 is **not verified
   (assumption)**; if it returns numbers only, group approvals are blocked until S1 shows otherwise. (b) Group-update
   envelopes, if S1 shows signal-cli delivers them, shorten the delay but are not trusted as the only source. A membership
   read that fails or is older than 60 s (proposed) means fail closed: no push, no accept.
6. **Safety number.** As in 2.3: an approver whose identity key is not trusted cannot approve (S5 is a prerequisite).
7. **Audit record of the approver.** `Interceptor.Decide(pendingID, allowed)` takes no approver and `docs/chat-bridge.md`
   names that as the blocker. Prerequisite phase A0 (section 6) changes the interface to carry a decision actor (for
   example `Decide(pendingID, allowed, actor)`), adds an approver reference to `intercept_pending` (additive migration),
   sets the existing `decision_source` to `chat:signal` or `chat:signal-group`, and writes an audit row with: source,
   chat id (`group.<id>` or the 1:1 UUID hash), the approver as a keyed hash of the UUID (never the number, never the
   profile name), the request id, the code row id and the time. The web decision path records the logged-in user through
   the same field. The exact schema is settled in A0; **the columns of `intercept_pending` beyond `decision_source` were
   not re-read for this amendment (not verified)**.
8. **Excerpt exposure.** With `approval_excerpt` on, the excerpt goes to every group member, approver or not. The default is
   fixed wording (answer 6).
9. **Rate and abuse.** The sender rate limit of 2.6 applies in groups. A group message from a non-member or non-approver
   never reaches a conversation (router rule: in a non-private chat the sender must also be allow-listed).

**Residual risk.** A stolen account that is still a member and an approver, with its phone for the 1:1 code, can approve
until an administrator removes it. Group approvals are weaker than 1:1 because the request is visible to more people and
because member management becomes a control that someone must actually exercise.

## 3. Alternative: Signal as an MCP server in its own container

The owner asked: "something like a container with an MCP server?" That is a reasonable instinct, because ADR 0015 already
wants MCP servers in separate containers. Compared against the sidecar plus `chatbridge.Transport`:

| Aspect | Sidecar + Transport (this ADR) | Signal as an MCP server |
|---|---|---|
| Who initiates | Core: a long-poll loop, a cursor, an allow-list, an approval state machine. Control plane. | The model: an MCP server is pull, answers `tools/call` made by an agent. Inbound chat messages and approvals are events that Core must act on whether or not a model is running. |
| Event path | `GET /v1/updates` consumed by `chatbridge.Runner` | MCP defines server notifications, but whether the Norma v0.22.0 stdio client surfaces them to the host **(not verified)**. Without that, the only way to receive is a model-called `signal_receive` tool, which makes message delivery depend on a model turn. |
| Allow-list, cursor, approvals | Core code, DB rows, tested | Would have to be re-implemented inside the MCP server (which holds the Signal keys) or duplicated in Core. The server would be the allow-list enforcement point. |
| Exfiltration | Only Core can send, only to allow-listed UUIDs, with fixed wording or `SafeText`. | A model-callable `signal_send` tool is an exfiltration channel: anything the model can read can be sent to a phone, and a prompt-injected model chooses the text. Restricting the recipient helps; it does not stop a message that carries data. |
| Inbound text | Dropped by the router unless the sender is allowed; plain text enters as a user message through the web chat path. | Delivered as a tool result: untrusted data inside a model turn. Every message from anyone reaches the model unless the server filters. |
| Approvals | Deterministic parser, one-time code, `Decide`. The model has no path to it. | If approval were a tool, the model could approve its own pending request. Approvals must never be decidable by a tool the model can call. This alone rules out MCP for approvals. |
| Fit with ADR 0015 | Not an MCP server at all; consistent with ADR 0007/0011. | ADR 0015 is "Accepted in direction", nothing built; the launcher does not exist. Option B runs servers with `--network none` or an internal network; the launcher's validated input is the task, because egress is per task (threat model, finding 1). A Signal server needs Internet egress to Signal's servers, not per task. Option C (HTTPS to long-running containers) is deferred by the owner ("maybe someday"). So it would wait for work that is not scheduled. |
| Fit with ADR 0016 | Sidecar boundary already analysed (ADR 0011). | The MCP server is a new component holding account keys, parsing hostile input, reachable by a model. Its rows come from `mcp_servers`, which agents can propose (threat model, finding 2); the launcher design replaces that with an operator-owned name list. |
| New code | A route in the sidecar, a transport, tests; reuses the runner, router, SafeText. | MCP server, launcher integration, an event path, and the Core-side controls anyway. |

**Hybrid.** It works if the sidecar stays the only holder of the Signal account and the control plane. A later, optional,
**outbound-only** capability for agents ("tell the operator X") can exist, but not as a container that holds keys or talks
to the sidecar socket (the socket trusts Core fully, and a model-reachable client would bypass the allow-list and
`SafeText`). It should be a Core-side platform tool that calls the same Core notify path, with fixed recipients,
`SafeText`, rate limit and human approval like `create_mcp` today. A read-only MCP server ("status of ARTEX tasks") has
nothing to do with Signal and is a separate decision. If the owner still wants an MCP container later, it is a thin client
of that Core path, behind the same egress rules (ADR 0015 option C conditions), with no keys.

**Recommendation:** sidecar plus `chatbridge.Transport` for inbound and approvals. Do not use an MCP server for inbound or
approvals. Revisit a Core-side outbound tool only if a concrete need appears. This was open question 1 of the first draft.

**Superseded in part by the owner's decision (section 0, answer 1; 2026-12-06):** MCP is chosen "as more universal", also
for inbound, "with restrictions". This section and section 4 are **kept unchanged as the recorded risk assessment** of that
choice; the design that follows from the decision is 3.1 and 3.2, and what it costs is 3.3.

### 3.1 What MCP can and cannot do for inbound

Checked on 2026-12-06 against the MCP specification (2025-06-18, transports and resources pages, fetched) and the code of
the clients (`mcphttp/client.go`, `mcphttp/modern.go` in this repository, and Norma v0.22.0 `mcp/mcp.go` from the module
cache):

- MCP is request/response. The server answers `tools/call`; it does not start work on its own account.
- The specification lets a Streamable HTTP server send notifications and requests on an optional GET SSE stream
  (resumable per stream with `Last-Event-ID`; a server may answer GET with 405). `resources/subscribe` plus
  `notifications/resources/updated` carries **only the resource URI**: the client must call `resources/read` afterwards.
  So even in the push case the content arrives by a pull.
- **Both clients drop server notifications and refuse server requests.** Norma's `dispatch` returns on a frame with a
  method and no id; for a request it answers `ping` and otherwise `-32601 method not found`; its client capabilities are
  `{}`. `mcphttp` skips server messages on the response stream (`env.isServerMessage()`) and advertises empty
  capabilities; the modern profile has no handshake, no session and no GET stream. **Not verified:** that no other path in
  either client surfaces a notification to Core; the code read says none does.
- Therefore the only inbound mechanism that works with today's clients is a **Core-driven long-poll over `tools/call`**:
  Core calls a tool such as `signal_poll(after, wait_seconds)`, which returns the next updates or an empty result after the
  wait, with `after` as the cursor. This is the shape of section 2.1's `GET /v1/updates`, carried over MCP. A push design
  (server notification, then `signal_poll`) needs client changes and is an optimisation, not a requirement (open
  question 11).

Consequence: MCP "for inbound" cannot mean "the model receives messages from MCP". It can only mean "Core's bridge talks to
the Signal component over MCP instead of over the private HTTP socket". The control plane stays in Core.

### 3.2 Design: MCP with restrictions (owner decision)

One Signal MCP server, in its own container per ADR 0015 (a service container with Signal-only egress, which is ADR 0015
option C and therefore depends on work that is deferred; until it exists, the `artex-signal` sidecar with the 2.1
long-poll is the implementation). It exposes **two tool surfaces on separately authenticated endpoints**:

- **Control surface** (Core only): `signal_poll(after, wait)`, `signal_send(recipients, text)` for the bridge, and group and
  identity reads (`listGroups`, later `listIdentities`). Reachable only by Core, with a credential that no tool or model
  process holds. It is not a row in `mcp_servers` that an agent can propose, and it is never listed to a model.
- **Agent surface** (optional, off by default): only `notify_operator(text)`. No receive, no list, no history read.

**Hard requirements** (each becomes a test or a deployment check; "must" is meant literally):

1. **Own container, minimal egress.** The server runs in a container per ADR 0015; the only permitted egress is Signal's
   servers. No route to Postgres, the ARTEX API, tool containers or targets.
2. **Core owns the control plane.** The allow-list, cursor, rate limits, approval codes and decisions live in Core (DB
   rows, section 2). The MCP server never decides who may command ARTEX, never stores a decision and holds no second
   allow-list that could disagree with Core.
3. **Approvals are never decidable through a model-callable tool.** No tool on the agent surface, and none on the control
   surface that a model can reach, can create a code, read a code, approve, deny or call `Decide`. Approval is parsed by
   Core from inbound updates only (2.7, 2.12). A test enumerates every tool both surfaces register and fails if one can
   affect a pending request, so the model cannot approve its own request.
4. **Any model-callable send tool has fixed recipients.** `notify_operator` takes no recipient argument: recipients are the
   allow-listed operator UUIDs from Core's configuration. The text goes through `SafeText`, is capped (1500 runes), is
   rate limited (proposed: 6 per hour per task and 30 per hour per bridge) and, proposed, needs human approval in the web
   UI on first use per task, like `create_mcp` today. A model-callable send is an exfiltration channel (table above); these
   controls reduce it and do not close it.
5. **Inbound text reaches a model only as labelled untrusted data via Core.** Updates from `signal_poll` are consumed by
   Core's router; only allow-listed senders' plain text is passed on, in the same data envelope as web chat, marked as
   chat-bridge input. The agent surface cannot return inbound text, and no tool result is ever an inbound message.
6. **Keys and credentials.** The MCP server holds **no database credentials** and no ARTEX API token. **Proposed (open
   question 10):** the Signal account keys stay where they are, in the signal-cli state of the `artex-signal` container
   (ADR 0011), and the MCP server is that container's process or a thin front on it, not a second key holder. It then holds
   no keys beyond what the sidecar already holds, and its DB role stays the unchanged `artex_signal` (1.3). A separate MCP
   container with its own copy of the keys is rejected.
7. **Fail closed.** Server down, account not confirmed, config stale, parse failure, unknown field or shape, a call on the
   wrong surface or a credential mismatch: nothing is delivered, nothing is retried through another channel, and a pending
   approval decides by its own timeout (2.10).
8. **Core treats the server as untrusted.** Everything from `signal_poll` is re-validated in Core (UUID shape, length caps,
   timestamp window) as in 2.11, because the server parses hostile input.
9. **No message text in logs**, as today (`mask.go`).
10. **Transport limits.** Core's MCP calls use a bounded wait and the response caps of `mcphttp`; its same-origin check
    (`checkSameOrigin`) applies.

Phasing consequence: the first implementation is the sidecar plus 2.1; the MCP front (M1 and M2 in section 6) follows the
ADR 0015 service-container work and replaces only the Core-to-Signal hop.

### 3.3 Where this departs from the earlier recommendation, and residual risk

- **Departure.** The draft recommended against MCP for inbound and approvals because (a) MCP is pull, (b) a model-callable
  tool is an exfiltration channel, (c) approvals reachable by a tool would let a model approve itself, and (d) the server
  would hold keys and parse hostile input while reachable by a model. The decision accepts MCP but, by the requirements
  above, makes (c) impossible by construction (3.2 item 3), shrinks (b) to a fixed-recipient, filtered, rate-limited,
  approvable tool, and removes the model from the inbound path (item 5). (a) is handled by a Core-driven poll. (d) is
  reduced by item 6, not removed.
- **Residual risk.**
  - A compromised MCP server can forge updates from an allow-listed UUID and read outbound text including approval codes
    (the same class as a compromised sidecar, section 7). The control credential limits who can call it, not what it
    returns.
  - `notify_operator`, if enabled, can carry data out: a prompt-injected model chooses the text within the cap. `SafeText`
    removes code blocks and secret shapes; it does not understand meaning.
  - A second protocol hop adds parsing code and a credential to manage compared with the private socket.
  - Whether a model can reach the MCP endpoint depends on ADR 0015/0016 network rules that are not built; until then,
    requirement 1 and the surface split are not enforced by the platform. This is why the sidecar remains the first
    implementation.
  - Push from the server is not available with today's clients (3.1), so latency is the poll interval.

## 4. Alternatives rejected (for the sidecar design)

- **Inbound through a database table written by the sidecar.** Larger privilege growth, retention, durability the bridge
  does not want.
- **LISTEN/NOTIFY or a second socket for push.** Same reasons as ADR 0011; a long-poll is the shape of the Telegram
  transport and needs no new mechanism.
- **`daemon --socket` or a separate `signal-cli receive` process.** ADR 0011 rejected a process per call and a second
  socket.
- **`--receive-mode manual` with `subscribeReceive`.** Widens the method allowlist for no gain over on-start.
- **Matching on phone numbers.** Numbers are reassigned; UUIDs name accounts.
- **Replying to every stranger with an ID.** It confirms the bot to anyone and invites outbound abuse. Kept as an opt-in.
- **Approval by a short numeric code alone, or by "reply yes".** No binding to the request, no replay protection.
- **Approvals in groups.** Shared audience. **Overturned by the owner (answer 5); 2.12 lists the controls.** Kept here as
  the recorded reason for those controls.

## 5. Test plan

No real Signal account in CI. The repo already has a fake signal-cli (`cmd/artex-signal/main_test.go`, `fakecli`).

1. **Sidecar parser.** Extend the fake to emit scripted `receive` lines: plain text, sync message, empty text, missing
   `sourceUuid`, oversize text, oversize line, non-object JSON, duplicate (uuid, timestamp), unknown fields, hostile
   unicode. Assert what is offered and what is dropped. A Go fuzz test on the decoder. Tests for ring bound and drop-oldest,
   consumer presence (no retention without a poll), epoch encoding across a simulated restart, `after` freeing entries,
   refusal when unlinked or unconfirmed, and that no log line contains text, a UUID or a number.
2. **Socket API.** `GET /v1/updates` long-poll timing, cancellation, method and path 404/405 behaviour like the existing
   tests; the old routes unchanged.
3. **Transport.** `httptest` over a Unix socket: `Poll`, `Send` (2000-byte cut on a rune boundary), `Identity`,
   `ValidateChatID` (UUID yes, number no, `group.` later).
4. **Router and runner.** Allowed and unknown UUID, `refuse_reply` off and on, rate limit, age rule, future timestamp,
   cursor committed before acting, config version change, disabled bridge.
5. **Approvals** (real Postgres, as the other `db` tests): correct code, wrong code, third wrong code, expired, reuse,
   other chat, other sender, concurrent web decision (`ErrAlreadyDecided`), `/deny` without a code, request timed out,
   code never in logs or conversations, audit row carries the source and approver reference.
6. **Prompt-injection regression.** A message from an unknown sender never reaches a conversation; a model output or a
   tool result containing `/allow 1 CODE` changes nothing; the approval excerpt is delimited and `SafeText`-filtered.
7. **Isolation.** C12 still reports the socket volume unreachable by the tool uid; the sidecar's DB role privilege test
   (`db/signal_privilege_test.go`) is unchanged and still passes (proves no new privileges).
8. **Manual acceptance by the owner** with a real dedicated account: a 1:1 message arrives; the real envelope shapes are
   captured and checked in as fixtures; the message length limit, a safety number change and a re-delivery after reconnect
   are observed and recorded.

## 6. Phased delivery (small issues)

Updated 2026-12-06 for the owner's decisions (groups forward, approvals in groups, MCP).

1. **S1: capture real envelopes (owner-assisted), with the dedicated number.** Run the sidecar with a temporary, local-only
   capture of `receive` shapes (no text) to settle the "Not verified" list, **including group envelopes, member data from
   `listGroups`, and group updates**. Docs and fixtures only.
2. **S2: sidecar inbound queue and `GET /v1/updates`.** Parser, ring, dedupe, epoch, presence, fake-cli tests, fuzz.
3. **S3: `chatbridge/signal.go` transport and registry entry.** UUID validation, `Poll`, `Send`, `Identity`; capability
   split for buttons; commands and plain text to the main agent for allow-listed 1:1 chats; rate limit; silent strangers.
4. **S4: admin API and UI.** Signal card in Chat Bot, unknown-sender list, docs in `docs/chat-bridge.md`.
5. **G1 (formerly S7, moved forward): group inbound.** Group id and sender in the parser, `group.<id>` and a user
   allow-list in `ValidateChatID`, member sync from `listGroups`, no approvals yet. Depends on S1.
6. **S5: identity trust.** `listIdentities` in the method allowlist, trust state, "identity changed" state, password-gated
   trust action.
7. **A0: approver audit (prerequisite for any remote approval, 1:1 or group).** Change `Interceptor.Decide` to take a
   decision actor, add the approver reference and source to `intercept_pending` (additive migration), write the audit row
   (2.12 item 7), make the web path record its user through the same field. Tests on real Postgres.
8. **S6: remote approvals, 1:1.** Needs A0 and S5. Table `chat_bridge_approvals`, push, `/allow` `/deny`, per-bridge
   `approval_excerpt` setting (default fixed wording), tests.
9. **G2: group approvals.** Needs S6 and G1. Approver list, per-approver code delivered 1:1, membership re-read before the
   push and at verification, revocation on removal, tests for every item of 2.12.
10. **M1: MCP front on the Signal component.** Two surfaces, control credential, `signal_poll` and `signal_send` for Core;
    Core's transport talks MCP instead of the private socket. Depends on the ADR 0015 service-container work. The tool
    enumeration test of 3.2 item 3 lands here.
11. **M2: Core-side MCP client wiring and fail-closed tests.** Includes the decision on push (open question 11).
12. **M3 (optional): agent surface `notify_operator`.** Fixed recipients, `SafeText`, rate limit, approval.

S1 comes first because several design points rest on unverified envelope shapes.

## 7. Consequences

- No change to the sidecar's database role, and no new migration until approvals (S6).
- The sidecar now holds inbound text in memory for as long as a consumer polls. ADR 0011 decision 6 ("Receive, but keep
  nothing") must be amended: "keeps nothing" becomes "keeps a bounded in-memory queue for the bridge, never on disk or in
  logs". That amendment is part of S2.
- The operator needs a second Signal account for the bot, and must send the bot its UUID through the UI flow once.
- A compromised sidecar can inject updates (forged text from an allowed UUID). Core cannot tell. The limit is what an
  allow-listed operator can do anyway through the bridge; approvals bind to a code that the sidecar sees in outbound sends
  (it carries the message), so a compromised sidecar can read a code and could answer it. Accepted risk, same class as
  "a linked device can read the account's messages" (ADR 0011). Operators who cannot accept it keep approvals in the web UI.

## 8. Open questions

The nine questions of the first draft were answered on 2026-12-06 (section 0) and are removed from this list. Still open:

1. **Model-callable `notify_operator` (M3).** Wanted at all? If yes, are 6 per hour per task, 30 per hour per bridge and
   first-use approval right?
2. **Own account as the bot.** Moot now that a dedicated number exists. Confirm the personal account is never used.
3. **Approver list and code delivery for groups.** Who is an approver, and is a per-approver 1:1 code delivery acceptable
   (2.12 item 2), or should the code be in the group message (weaker: every member sees it)?
4. **Order.** The plan builds 1:1 approvals (S6) before group approvals (G2). Acceptable?
5. **Audit schema in A0.** Is the proposed content (source, chat, approver as keyed hash, request id, code id, time) what
   you want, and how long should the approver reference be kept?
6. **Excerpt length.** 200 runes in the excerpt variant: acceptable?
7. **Membership staleness.** Is up to 60 s (proposed) acceptable for a group member read, or must it be read on every
   verification only?
8. **Safety-number policy for approvers (S5).** Block approval until re-verified, as proposed?
9. **Unknown-sender list.** 20 entries in memory: enough?
10. **Where the Signal keys live.** Proposed: only in the `artex-signal` container's signal-cli state, the MCP server being
    that container (3.2 item 6). Confirm, or choose a separate key-holding container (more isolation for the model-facing
    surface, a second key holder to protect).
11. **MCP inbound mechanism.** Core-driven poll over `tools/call` (works today, 3.1) or push via GET-stream notification
    plus read (needs changes in `mcphttp` and/or Norma). Proposed: poll first.
12. **MCP before or after the ADR 0015 service-container work?** The plan keeps the sidecar first and adds the MCP front
    after it (M1).

## 9. Not verified

- That signal-cli v0.14.10 delivers `receive` notifications for 1:1 messages to a linked device with the flags in
  `JavaCommand`. The manual says so; nothing here ran it. ADR 0011 also says delivery from a real account is not verified.
- The exact envelope for group messages (`groupInfo` or similar), edits, quotes, forwards, reactions, view-once and
  disappearing messages in v0.14.10. The fetched manual page does not mention group info.
- That `sourceUuid` is always present, including for senders that hide their number.
- Whether signal-cli re-delivers an envelope after a reconnect or restart, and whether the Signal server queues messages
  for a linked device that was offline, and for how long.
- Behaviour on a changed identity key: whether a message is still received, and whether a send is blocked.
- The Signal long-text limit (2000 bytes outbound is conservative and unverified; ADR 0011 says the same). No inbound limit
  is stated in the manual.
- That signal-cli has no usable button or interactive message.
- Whether the Norma v0.22.0 stdio MCP client surfaces server-initiated notifications to the host.
- The text of ADR 0002 (data envelope) and the full text of `docs/threat-model-mcp-launcher.md` beyond its summary and
  findings 1 and 2.
- Where in `intercept/` a pending request is created in a way a push can hook into without a new seam, and the timeout
  values of pending requests.
- That the first `PUT /api/chat-bridges/signal` creates the row without a migration.
- The source of the approval HMAC key.
- How the Chat Bot page renders a new kind.
- Every "proposed" number in this ADR.
- Whether `listGroups` in signal-cli v0.14.10 returns members with their UUIDs (needed for 2.12 item 5), and whether
  group-update envelopes are delivered.
- The full column set and constraints of `intercept_pending` for the A0 schema change (only `decision_source` is cited).
- That no path in the Norma v0.22.0 stdio client or `mcphttp` delivers a server notification to Core: read from the
  code (notifications dropped, capabilities `{}`), not exercised with a running server. The MCP specification statements
  in 3.1 are from the 2025-06-18 pages as fetched on 2026-12-06.
- Whether a Signal MCP server can run as an ADR 0015 service container today: option C is deferred and the launcher does
  not exist.
- Every "proposed" number in 2.12 and 3.2.
