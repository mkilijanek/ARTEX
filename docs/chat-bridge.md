# Chat Bot (Inbound Chat Bridge)

The chat bot lets an operator talk to ARTEX from a chat app instead of the web UI. Two chat apps
are supported, **Telegram** and **Signal**, and **System → Chat Bot** has a selector between them
(Telegram is shown first). This page covers connecting a bot, who may use it, the task commands and
the main-agent conversation ([issue #9](https://github.com/mkilijanek/ARTEX/issues/9), mirrored from
upstream issue 5).

**It is off by default.** A fresh install has no bot row, no token and an empty allowlist. A bot
starts only after an administrator configures it, switches it on and lists at least one chat (a
Telegram bot also needs its token). An empty allowlist serves no chat at all: there is no open mode.

**The selector only chooses which app's settings you see.** Choosing saves nothing. Each app keeps its
own saved configuration and its own **Enabled** switch, so switching the view, or turning Signal on,
never changes or loses the Telegram token and settings, and the other way round. Both can run at the
same time; a chat app you do not use stays off.

**Not included in this version:** remote approvals (Allow and Block buttons for pending interception
decisions), Signal groups, and a Signal identity (safety number) check. The chat bot cannot decide an
approval; decide in ARTEX. See **Deferred** at the end.

Outbound notifications (pushing findings to a chat) are a separate feature under
**System → Notifications** and keep working without the bot.

---

## Setup (Telegram)

1. Create a bot with [@BotFather](https://t.me/BotFather) and copy its token. Give ARTEX a bot of
   its own: Telegram allows one consumer per token, so a token already used by another poller or by
   a webhook fails with a conflict error.
2. Open **System → Chat Bot**, paste the token, switch the bot on and save. **Test connection** asks
   Telegram which bot the token belongs to; it sends no message. The status card shows **Online**
   and the bot's username once it is polling.
3. With the allowlist still empty the bot serves no chat. From each chat you want to use (a private
   chat or a group), send the bot any message: it answers once with a refusal that names the chat ID.
4. Add those chat IDs to **Allowed chat IDs** and save. The change applies at once.
5. For a group, also add the user ID of each person who may give the bot commands to **Allowed user
   IDs**. A member who is not listed gets a refusal naming their user ID. The list belongs to the
   bot, not to one group: a listed user can use the bot in every allowed group.
6. Send `/help` to see the commands. `/whoami` shows the chat ID and your user ID.
7. Send `/tasks`, then `/task <id>` to pick the task this chat works on.

## Setup (Signal)

Signal uses the `artex-signal` service that already sends Signal notifications
([../example-deployment/README.md](../example-deployment/README.md#signal-notifications-optional),
[adr/0017-signal-inbound-chat-bridge.md](adr/0017-signal-inbound-chat-bridge.md)). There is no token and no
address to enter: the bot is the account that is linked and confirmed under **System → Notifications**.

1. Run the Signal service and link an account there (**System → Notifications**, Signal account card), then
   confirm it. **Use a dedicated Signal number for the bot, not your personal one:** a linked device reads
   every message of its account, and your own messages from your other devices would not reach the bot.
2. Open **System → Chat Bot**, choose **Signal** and switch it on. The status card shows the account the bot
   uses. **Test connection** checks that the service answers and an account is confirmed; it sends nothing.
3. With the allowlist empty the bot serves nobody **and answers nobody**. From your own phone, send the bot's
   number any message: the sender appears under **Unknown senders** with its account UUID (the list is in
   memory and starts empty after a restart of ARTEX).
4. Press **Add** next to your UUID and **Save**. From now on your messages are served. Use only a sender you
   recognise: the display name next to a UUID is chosen by the sender.
5. Send `/help`, then `/tasks` and `/task <id>` as with Telegram.

What differs from Telegram:

- **Direct chats only.** Groups are not supported yet; a group message is ignored. There is no user allowlist.
- **The allowlist holds account UUIDs, not phone numbers.** A number can be reassigned to someone else; the UUID names
  the account. A phone number or an upper-case UUID is refused when you save.
- **Strangers are not answered.** Telegram refuses an unknown chat once and names its ID. Signal stays silent, so
  nobody who finds the number learns that a bot lives there; the UUID is shown in the UI instead. The setting
  **Answer unknown senders with their UUID** (`refuse_reply`) switches the Telegram behaviour on for Signal.
- **No buttons.** Commands are typed. This is why remote approvals will need a typed one-time code (later phase).
- **Limits.** A sender may send 20 messages a minute (a burst of 5 passes); the excess is dropped and the sender is
  told once a minute. A message over 4096 bytes is not delivered and the sender is told so. A reply is cut to 2000
  bytes on a character boundary and is never split. A message dated more than 5 minutes in the future (the sender's
  clock decides the date) or more than 2 minutes in the past is dropped.
- **Delivery is at most once.** The queue lives in memory in the Signal service. Messages that arrive while ARTEX is not
  polling (bot switched off, ARTEX down for more than a minute) are lost, never replayed. A restart of the Signal
  service loses what it had not handed over.
- **Only plain text is read.** Attachments, stickers, reactions, quotes, edits, view-once messages and messages your
  account sent from another device are ignored.

### Check Signal with your own number

The format of the messages signal-cli delivers (the `receive` notifications) and the use of an account UUID as the
recipient of a reply are taken from the signal-cli v0.14.10 manual. **They have not been verified against a real
account** (ADR 0017, phase S1, needs the owner's number). Nothing in the tests talks to Signal. Before you rely on
the Signal bot, check it once, with a dedicated number:

1. Link the account and confirm it (**System → Notifications**), then in **System → Chat Bot → Signal** switch the bot
   on with an empty allowlist. The status should become **Online**.
2. From another Signal account (your phone), send the bot's number the text `hello`. Within a few seconds your UUID
   should appear under **Unknown senders**. If it does not, the message format differs from the manual: see step 5.
3. **Add** your UUID, **Save**, send `/whoami`. You should get a reply with your chat ID (your UUID). If the unknown
   sender appeared but the reply does not arrive, signal-cli did not accept the UUID as a recipient: the Chat Bot
   status card shows the error.
4. Also try: a message over 4096 bytes (you get "too long"), a reply after the phone was offline, and a message
   from a second account that is not on the list (no reply, listed). Optionally change the safety number of
   the sender and send again; ARTEX does not read the trust state yet, so note what happens.
5. If something is dropped, the service counts it by reason without any content. Read `GET /v1/about` on the private
   socket with any HTTP client that can use a Unix socket (the socket is `/run/artex-private/signal/api.sock` inside
   the `artex` container and the `artex-signal` container; whether `curl` exists in the image was not checked), and
   look at `inbound.dropped`: reasons such as `unsupported`, `no_sender`, `no_data` or
   `empty_text` point at the field that differs. Send the (content-free) counters, and the signal-cli manual page
   of your version, with the report. Do not paste message text or UUIDs into an issue.
6. Record what you saw (message arrived, re-delivery after a reconnect, the long-message limit, the safety-number
   case) in ADR 0017, section 9 "Not verified".

## Commands

| Command | What it does |
| --- | --- |
| `/tasks` | The ten most recent tasks (pinned first) with status and finding counts |
| `/task <id>` | Select the task this chat works on. Without an id, show the selected task |
| `/pause [id]` | Pause the task, as the pause button in the web UI does |
| `/resume [id]` | Resume the task. It may be queued if the concurrency limit is reached |
| `/findings [id]` | Finding counts and the ten most severe findings: title, severity and status |
| `/whoami` | The chat ID and your user ID |
| `/help` | The command list |

`[id]` defaults to the selected task. Each chat keeps its own selection, stored in the database, so
it survives a restart and two chats can work on different tasks. The selection is a convenience,
not a limit: like an administrator in the web UI, an allowed user can name any task, for example
`/pause 12`.

Any message that is not a command goes to the **main agent** of the selected task. It is the same
conversation as the task's web chat: the message shows up there, the agent works as it would for a
web message, and when the turn ends the chat is told that it answered, with a link (see
**Text excerpts** below for relaying the answer itself). While the agent is still
answering, a new message is refused; send it again after the answer arrives. Pausing the task stops
the turn in progress, and the chat is told so.

Replies link back to ARTEX when **Link-back URL** is set under **System → Notifications**.

## Text excerpts

**Send text excerpts** is off by default. Off, everything the bot sends is fixed wording, titles,
statuses, counts and links: a main-agent answer is announced with a link, and an unnamed task is
listed as `(unnamed)` rather than by its description. On, the bot also relays the answer and shows
the description of unnamed tasks, filtered as described below. Turn it on only if the chat may
receive what agents write about the target.

## Security model

- **Only allowlisted chats are served.** A chat that is not listed gets one refusal line, naming its
  chat ID, and is then ignored. The bot remembers up to 1024 refused chats, across saves of the same
  bot; past that it starts over, so a chat may be refused one more time but a new chat always learns
  its ID. An empty allowlist serves no chat at all; that is the state a new bot starts in while you
  collect chat IDs.
- **In a group, only allowed users give commands.** The sender must also be in **Allowed user
  IDs**, and a group with no allowed users serves nobody. A member who is not listed gets one refusal
  naming their user ID. A private chat is its own user and needs no entry.
- **An allowed group is a shared audience.** The user list decides who can give commands, not who
  reads the replies. Every member of an allowed group sees everything the bot sends there (task
  lists, findings and replies), including members added later and, depending on the group's
  history setting, earlier messages too. Allow a group only if every member may see that.
- **Summaries and links only by default.** Replies carry task and finding titles, statuses and
  counts, never finding evidence or summaries. Free-form text goes out only with **Send text
  excerpts** on, and then through a filter: code is dropped (fenced and indented blocks, where agents
  put requests, responses and tool output), the task's stored credentials are masked, and so are
  common secret shapes (credentials in URLs, authorization and cookie headers, bearer tokens, JWTs,
  well-known API key formats, `curl -u`, session cookies and `password=…`-style pairs, quoted values
  included). The text is cut to 1500 characters, and the full answer stays in ARTEX. A filter cannot
  know every shape a credential takes, which is why excerpts are opt-in.
- **Late answers are re-checked.** An answer is dropped if, while the agent worked, the bridge was
  switched off, the chat was removed from the allowlist or, in a group, the user who asked was
  removed from the user list.
- **No inbound port.** The bot uses long polling (`getUpdates`) over outbound HTTPS.
- **The token is a secret.** It is stored in the database in clear, in the same way as the
  credentials of a notification channel (this release has no encryption at rest for either), so
  anyone who can read the database can read it; revoke it with @BotFather if the database leaks.
  It is shown masked in the UI and API and never written to logs or error messages (errors keep
  only the scheme and host of the API address). Changing the API address requires entering the
  token again, so a stored token is never sent to a new host. The API address must use `https`:
  the token travels in the URL path, and the replies are the updates the bot acts on. Plain `http`
  is accepted only with `ARTEX_NOTIFY_ALLOW_LOCAL=1`, for a local test server.
- **Same network guard as notifications.** Calls refuse loopback and link-local addresses (including
  cloud metadata) unless `ARTEX_NOTIFY_ALLOW_LOCAL=1`, never follow a cross-host redirect, and
  ignore the proxy environment variables, so a proxy cannot be used to reach what the guard blocks.
- **No replays.** The update cursor is committed before a batch is acted on, so a crash loses a
  batch rather than running it twice. Messages older than two minutes when they reach ARTEX (for
  example a backlog queued while ARTEX was down) are dropped and logged instead of executed.
- **Message text is not logged.** Logs (tag `[tgbot]`) record the chat, the sender and the decision,
  plus which user paused, resumed or messaged which task.

Signal, in addition:

- **Fail closed.** If the Signal service is down, the account is not linked or not confirmed, or its configuration is
  stale, the bot reports an error and takes no message from anywhere else. An empty allowlist serves and answers nobody.
- **The Signal service is untrusted input.** It parses what Signal delivers, so ARTEX checks everything it hands over
  again: the sender must be a lower-case account UUID, text is capped at 4096 bytes, the display name is stripped of
  control characters and cut to 64 characters and is never used for a decision. A sender who is not allowed never
  reaches a conversation; the router drops the message before any command or agent runs.
- **No identifiers in the logs.** The bridge's log lines (tag `[chatbridge:signal]`) name a chat by the last four
  characters of its UUID, never by profile name, number or text. The Signal service counts what it drops by reason
  only. The list of unknown senders is in memory, bounded to 20, and starts empty after a restart.
- **The socket is the operator's.** The path comes only from `ARTEX_SIGNAL_API`, never from the bot's settings, and
  only ARTEX (not the tool user) can open it. The Signal settings accept `refuse_reply` and nothing else, so a field
  meant for Telegram (a token, an API address) is never stored for Signal.
- **A compromised Signal service could forge a message from an allowed sender.** ARTEX cannot tell. What an allowed
  sender can do through the bot is what the operator can do anyway; this is one reason remote approvals are not part
  of this version.
- **Not verified on a live account:** see [Check Signal with your own number](#check-signal-with-your-own-number).

## Configuration changes

Saving the form takes effect immediately, without a restart: a poll in progress is interrupted and
the new configuration is read. A new token clears the update cursor, because Telegram update IDs
are per bot. A batch fetched under a configuration that was replaced during the poll is dropped.

## API

All routes are administrator routes: they return the masked token and decide who may drive ARTEX
from a chat. Today ARTEX has one operator account, so that is the logged-in operator;
[docs/design-analyst-accounts.md](design-analyst-accounts.md) will classify routes when analyst
accounts exist, and these three belong in the admin-only class (an analyst must not be able to add
a chat that can then pause tasks). Like the Signal routes they read the token from the
`Authorization` header only (a cookie or `?token=` is refused), and a `POST` or `PUT` must send
`Content-Type: application/json`, so a cross-site form cannot reach them.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/chat-bridges` | Every transport with its masked configuration, allowlist and live status |
| `PUT` | `/api/chat-bridges/{kind}` | Save `enabled`, `config`, `allowed_chats`, `allowed_users` and `share_text`; omitted fields keep their stored value |
| `POST` | `/api/chat-bridges/{kind}/test` | Check the stored token and return the bot identity |

`config` follows the notification channel convention: a masked value sent back unchanged keeps the
stored secret, and an empty string clears a field. Telegram's fields are `bot_token` and the
optional `base_url` (an `https` address of a self-hosted Bot API server). Signal has no secret
(`secret_keys` is `[]`); its only field is the boolean `refuse_reply`, and any other field is refused with `400`.
`allowed_chats` for Signal are lower-case account UUIDs (a number or an upper-case UUID is `400`) and
`allowed_users` must stay empty. The live `status.state` is `off`, `connecting`, `online` or `error`,
with `last_error` when it fails. For Signal `status.bot.id` is the masked account (`…1234`) and
`unknown_senders` lists the senders turned away since ARTEX started and not allowed since (`id` is the
full UUID so the operator can allow it, which is why the route is administrator-only; `name` is the
sender's own claim; `count`; `last_seen`).

The three routes are the same for every chat app: choosing Telegram or Signal in the page adds no route
and no request, and saving one app never writes the row of the other.

## Database

Migration `5005_chat_bridges.sql` adds two tables: `chat_bridges` (one row per transport: enabled
flag, config with the token, allowlists, `share_text`, update cursor) and `chat_bridge_chats` (the
task each chat selected). Neither is part of a task archive; archiving a task removes its
`chat_bridge_chats` row. The migration is downgrade-safe: older releases never read the tables. To
drop them after a rollback use `db/testdata/upgrade/rollback-drop-5005.sql` (run `rollback-drop-5006.sql` before it: the 5005 recipe refuses while 5006 is recorded)
([docs/schema-upgrade.md](schema-upgrade.md)).

Signal needs **no migration**: its row is a second row of `chat_bridges` (`kind = 'signal'`, `config` is
`{}` or `{"refuse_reply": true}`, `allowed_chats` are UUIDs), created by the first save. `poll_offset` holds the id
after the last Signal message taken over; the Signal service builds its ids from its start time so they only
grow, also across its restarts. The service's database role and privileges are unchanged.

## Deferred

- **Remote approvals** (Allow and Block buttons for pending interception requests, with one-time
  nonces). The audit prerequisite is built: `Interceptor.Decide(pendingID, allowed, actor)` now records the channel
  (`decided_via`: `web`, `chat:signal`, `chat:signal-group`) and, for a chat, an approver reference
  (`approver_ref`, `intercept.ApproverRef`: a keyed hash of the account UUID) on the row in the statement that settles
  it (migration `5006`, [schema-upgrade.md](schema-upgrade.md)). Nothing calls it from a chat yet: the approval push,
  the typed one-time code and the key that `ApproverRef` needs are phases S6 and later of
  [ADR 0017](adr/0017-signal-inbound-chat-bridge.md), and the owner's answers on the audit content and its retention
  are still open there (section 8, item 5).
- **Signal groups, the identity (safety number) check and the typed one-time code for approvals** (ADR 0017
  phases G1, S5, S6 and G2), and the MCP front of the Signal service (M1 to M3). None is built.
- **A "too long" notice for a stranger** is not sent (strangers get nothing); an allowed sender gets one.
- **Encryption of the token at rest**, the same open item as for notification channels.
- **A per-chat or per-user role.** Every allowed chat user has the same control as the operator over
  every task, until analyst accounts exist.
