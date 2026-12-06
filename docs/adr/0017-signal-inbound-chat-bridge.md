# ADR 0017: Signal as an inbound chat bridge (commands and remote approvals)

- **Status:** Proposed. Design only; nothing is built. Not approved by the owner.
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
  with the ID (`refuse_reply` on). **(Open question 3.)**
- **Account model.** `ADR 0011` recommends a dedicated account, because a linked device reads every message of the
  account. For inbound the dedicated account is required, not recommended: with the operator's own account the operator's
  messages from their other devices would probably arrive as sync messages **(assumption)** and would be ignored by the v1 filter, and the "bot" would be the
  operator's personal account. The operator messages the bot's number from their own phone.
- **Safety number change.** signal-cli's default is `--trust-new-identities on-first-use`: "changed keys must be verified
  manually" (man page). The sidecar does not change that default and never runs `always`. **(Assumption: a sender whose
  key changed is still received but the next send to them fails or is blocked; not verified.)** Design: v1 does not read
  trust state, relies on send failure, and surfaces it as an error state. Remote approvals (phase 5) are blocked until
  the sidecar can read the sender's trust level (`listIdentities` is documented; it is not in the method allowlist today)
  and refuses to push an approval to, or accept one from, an identity whose key is not trusted. The UI shows "identity
  changed, verify the safety number on the phone". Trusting a changed key from the UI is a separate, password-gated step
  (phase 4) and is not part of v1.

### 2.4 1:1 versus groups

v1 serves **1:1 chats only**. The router already supports groups (chat allowlist plus user allowlist), and the sidecar can
already send to `group.<id>`, so groups are a later phase. Two reasons to wait: every group member sees every reply
(`docs/chat-bridge.md`, "An allowed group is a shared audience"), and the group id in the `receive` envelope is a
field this ADR has not seen **(not verified)**. **Approvals are never offered in a group**, in any phase, unless the owner
decides otherwise (open question 7).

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

**Push (Core to chat).** When an `intercept_pending` row is created for a task, Core pushes one message to each 1:1 chat on
the approval list (a per-chat flag, off by default):

```
ARTEX approval #<id> (task <n>, <rule or tool name>)
Allow:  /allow <id> <code>
Deny:   /deny <id>
Expires in <m> min. Details: <link-back URL>
```

- `code` is 8 characters from a 32-character alphabet without look-alikes, from `crypto/rand` (about 40 bits), one per
  (pending request, chat). Core stores only `HMAC-SHA256(key, id || chat || code)` (the key source is open: an existing Core secret or a new random value stored with the bridge row; not decided, see Not verified); the clear code exists in the
  outbound message only. It is never logged, never written to a task conversation and never given to a model.
- Expiry: the code expires at the earlier of 10 minutes (proposed) and the pending request's own timeout. It never extends
  a request. The pending request's `TimeoutAction` stays the authority; if it is `allow`, a chat code is irrelevant to that
  outcome and this ADR does not change it.
- **What the message may disclose.** Default: pending id, task id and title, rule name, tool name, and a link. No tool
  input, no target, no evidence. With `share_text` on, a filtered excerpt of the tool input (`SafeText`: code dropped,
  secrets masked) of at most 200 runes (proposed) may be added, in a clearly delimited line. The excerpt is model-influenced
  text addressed to a human who is about to approve something; it can be written to persuade. That is why the default is
  off and why the approve command never takes its parameters from the excerpt.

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
uses. **Prerequisite (owner decision, open question 5):** `Decide` records no approver. Before this ships, the audit row
must carry who decided: `decision_source = "chat:signal"` and an approver reference (the UUID hash, never the number)
in the `audit` JSON. `docs/chat-bridge.md` already names that as the blocker.

**What the code does not protect against:** theft of the allowed Signal account or an unlocked phone. Anyone who can read
the chat can use the code. It protects against a blind or replayed approval, a wrong chat, a stale request and a
forwarded message. The operator should keep approvals off if the phone is not trusted to that degree.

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
approvals. Revisit a Core-side outbound tool only if a concrete need appears. This is open question 1.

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
- **Approvals in groups.** Shared audience.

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

1. **S1: capture real envelopes (owner-assisted).** Run the sidecar with a temporary, local-only capture of `receive`
   shapes (no text) to settle the "Not verified" list. Docs and fixtures only.
2. **S2: sidecar inbound queue and `GET /v1/updates`.** Parser, ring, dedupe, epoch, presence, fake-cli tests, fuzz.
3. **S3: `chatbridge/signal.go` transport and registry entry.** UUID validation, `Poll`, `Send`, `Identity`; capability
   split for buttons; commands and plain text to the main agent for allow-listed 1:1 chats; rate limit; `refuse_reply`.
4. **S4: admin API and UI.** Signal card in Chat Bot, unknown-sender list, docs in `docs/chat-bridge.md`.
5. **S5: identity trust.** `listIdentities` in the method allowlist, trust state, "identity changed" state, password-gated
   trust action.
6. **S6: remote approvals.** Prerequisites: owner decision on the audit record; S5. Table, push, `/allow` `/deny`, tests.
7. **S7: groups (optional).** Group id and sender in the envelope, user allow-list, no approvals.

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

## 8. Open questions for the owner

1. **MCP or sidecar?** Recommendation: sidecar plus Transport for inbound and approvals; no MCP server for them (section 3).
   Is a model-callable "notify the operator" tool wanted at all, later, as a Core platform tool?
2. **Dedicated bot account.** Required in this design. Is a second Signal number available?
3. **Strangers.** Silent with a "unknown senders" list in the UI (recommended), or an ID reply like Telegram?
4. **UUID only.** Is it acceptable that the allow-list takes UUIDs only, with numbers rejected?
5. **Audit record for remote decisions.** What must an approval record show (source `chat:signal`, hashed UUID)? Is a
   code-only approval acceptable given that theft of the Signal account or phone defeats it?
6. **Approval content.** Fixed wording only (recommended), or a filtered excerpt of the tool input behind `share_text`?
7. **Groups.** Wanted at all? Approvals in a group: never (recommended)?
8. **Expiry and limits.** Are the proposed values (10 minute code, 3 attempts, 20 messages a minute, 4096 bytes in, 2000
   bytes out) right for you?
9. **Own account as the bot.** Do you want to use your personal account (needs sync-message handling and is not
   recommended)?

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
