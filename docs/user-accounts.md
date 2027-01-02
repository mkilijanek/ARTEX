# Accounts and roles

ARTEX has two roles. This page is the operator's reference: who can do what, how accounts are managed, what changes
when you upgrade, and the limits of the separation between the roles. The design and the threat model are in
[design-analyst-accounts.md](design-analyst-accounts.md); the route table that enforces the roles is the golden file
`server/testdata/route_classes.txt`.

## Roles

| Role | Who | Access |
|---|---|---|
| Admin | The account created at first-run setup (user name `ARTEX`). There is exactly one. | Everything, including the System section and account management. |
| Analyst | Local accounts the admin creates (System, Users). | The Functions section of the menu: Dashboard, Chat, Tasks, Findings, Traffic, Tool Execution, LLM Recording, Assets, Asset Sync, Workspace. No System section. |

An analyst can create and run tasks and choose among the LLM profiles the admin defined, triage findings, comment, set
ticket IDs, assign findings and export. An analyst cannot read or change LLM profiles and their keys, agents and
prompts, MCP servers, skills, custom tools, notification channels, interception rules, system settings or accounts.
The enforcement is on the server: every route is classified `public`, `any` or `admin`, an analyst gets `403` with the
code `forbidden_role` on an admin route, and a route without a class does not start. Hiding a menu entry is not the
control. An analyst who opens a System URL directly sees a "not allowed" page. Pickers on Functions pages (LLM
profiles, agents, skills) use secret-free `/api/options/*` routes.

## Managing accounts (admin)

- System, Users (or `GET/POST /api/users`, `PATCH/DELETE /api/users/{id}`, `POST /api/users/{id}/password`): create,
  disable, re-enable, delete and reset the password of analysts. An analyst changes their own password from the user
  menu.
- A new or reset account gets a temporary password that you type or let ARTEX generate. It is shown once and never
  logged. The analyst must change it at first login: until then the server answers `403 password_change_required` to
  everything except `GET /api/auth/me` and `POST /api/auth/change-password`.
- Login takes a user name (case-insensitive) and a password. Failures are indistinguishable and the per-source throttle
  applies to every account.
- Disabling, deleting or resetting the password ends the account's sessions at once, open streams included. The role is
  read from the account on every request, so there is no token to wait out.
- Deleting is a tombstone: the name is reserved for ever and cannot be reused. The admin cannot be disabled or deleted,
  nobody deletes their own account, and there is no role-change API and no second admin.
- Findings assigned to a disabled or deleted account become unassigned (the Users page reports how many); enabling the
  account again does not restore them.
- Creating an analyst is refused (`403 isolation_not_enforced`) unless tool isolation is enforced, or the server
  environment sets `ARTEX_ALLOW_ANALYSTS_WITHOUT_ISOLATION=1`. See the limits below.
- **Analysts are read-only while tool isolation is not enforced (#673).** Whenever the status is anything but
  `enforced`, every write of the `any` class by an analyst (creating or steering a task, a chat message, a hint, a
  workspace file, a comment, ...) answers `403 isolation_not_enforced` and is logged as
  `[authz] denied ... reason=isolation_not_enforced isolation=<status>`; reads keep working, and so does
  `POST /api/auth/change-password`. Tasks and chats are shared, so any analyst write could start or steer an agent whose
  tools would not be confined. `ARTEX_ALLOW_ANALYSTS_WITHOUT_ISOLATION=1` only allows creating the account; it does
  not lift this rule. The status is read on every request, so the rule follows a status that changes at run time.

Actions that record an author (finding comments, finding assignment changes) use the real account; comments written
before the upgrade keep their stored author.

## Upgrade notes

- The existing account becomes the admin with no action and no data loss (migration `5008_users.sql`; the administrator
  is seeded from the stored password hash). Details and the rollback recipe: [schema-upgrade.md](schema-upgrade.md).
- Sessions issued before the upgrade to v0.8.6m (tokens without an account id) are no longer accepted from v0.9.0m
  (GHSA-wvw6-2jj4-h35g). Sessions issued by v0.8.6m to v0.8.9m carry the account id and stay valid after an upgrade to
  v0.9.0m until they expire; only an install upgraded straight from v0.8.5m or older asks the admin to log in once.
- A session token is accepted only when it carries the account id, the token version and its issue time, the issue
  time is not in the future, and it lives at most 7 days from that time. A token without them, or with a longer
  lifetime, is refused whoever signed it.
- The legacy `auth.password_hash` setting is kept in step for one release so a downgrade brings back no old password.
  `reset-password.sh` updates both places.
- Chats, tasks and findings are shared: every analyst sees every task, chat and finding. Per-user or per-task
  permissions, teams, custom roles, SSO and an audit log beyond the attribution above are not part of this release.
- **Task archives are admin-only (#673).** Archiving a task (single or batch), listing and reading archive metadata,
  restoring an archive and deleting one are `admin` routes: tasks are shared, so taking one out of every account's
  live list is a privileged state transition. This supersedes #77 AC10 ("archive and restore for both roles").
  Because tasks have no owner, there is no per-user archive scope to grant instead (task attribution is a follow-up
  after this release). Every refused call is logged as `[authz] denied route=... user=... uid=... role=analyst`.
  Every creation, list, read, restore and delete is logged as
  `[task-archive] action=... archive=... task=... operator=... uid=... result=...`, one line per batch item, without
  archive contents, package paths or search strings. No route streams an archive package, and no agent tool calls the
  archive store; when tool isolation is not `enforced`, agent tools could reach the package files directly, which is why
  tools are then refused, except in sessions an administrator starts in the trusted administrator LAB mode (see
  `tool-isolation.md`). The
  Archived tab and the Archive actions of the Tasks page are shown to the admin only.

## Ending every session (signing-key rotation)

*(Q-WVW6 variant E, GHSA-wvw6-2jj4-h35g, #874; v0.9.0m.)* A session token is signed with a key derived from **two**
secrets: `jwt.key` (next to the executable, mode 0600, never in the data directory or in a backup) and a random
256-bit secret stored in the database, in the `settings` table under the key `auth.signing_secret_v1`. The key is
HKDF-SHA256 over both (the database secret as input, `jwt.key` as salt, a fixed label for domain separation), so
neither one alone can sign a token: a leaked `jwt.key`, or a leaked database dump, is not enough. Someone who holds
**both** (for example root on the server, who can read the file and the database) can still sign a token for any
account; treat that as a compromise of every account. Disabling, deleting or resetting an account ends that account's
sessions.

The database secret is created once, at the first start of v0.9.0m, with `crypto/rand`, under the schema lock and with
insert-if-absent plus a re-read, so two instances starting together end with one secret. It is never logged, never
returned by an API (`GET /api/settings` lists only named options) and cannot be set through `PUT /api/settings`.
It **is** in every database dump, because the dump holds the whole `settings` table; protect dumps like the rest of the
database. If the secret is missing, unreadable or malformed while the server runs, the server refuses to issue and to
verify tokens (`503` on authenticated requests, on login, on setup and on a password change; the password change checks first, so the password stays unchanged; the log line is written at most once a minute) and never falls back to `jwt.key` alone. It does not
re-create the secret at run time; restart the server to create a missing one (this ends every session).

To end **all** sessions, including any token signed outside the panel with a stolen key, rotate **either** half:

- *`jwt.key`* (the usual way): stop the panel (`artex`), remove `jwt.key` (`/app/jwt.key` in the container, or recreate
  the container, which does not keep it), start the panel. It writes a new random key and logs
  `[auth] new JWT key written to ...`.
- *The database secret*: stop the panel, run `DELETE FROM settings WHERE key = 'auth.signing_secret_v1';` in
  PostgreSQL, start the panel; the start creates a new one. Use this if the database (a dump, a backup) may have been
  read. If you suspect both halves, rotate both.

Every session ends and every user logs in again. The browser device cookie used by the login throttle is signed with
the same derived key, so after a rotation each browser is throttled by its source address until its next successful
login.

**Restoring a backup.** A dump holds the database secret of the moment it was taken, and backups do not contain
`jwt.key`. Restoring an older database therefore brings back the older secret: a token signed under the current secret
is refused (users log in again), and a token signed under the older secret verifies again if its `jwt.key` is still the
one in use and the account's `token_version` matches. A kept container keeps its `jwt.key`, so recreate containers
after a restore (see [schema-upgrade.md](schema-upgrade.md)): the new `jwt.key` ends every session whatever the
database held.

**Upgrade and rollback.** The first start of v0.9.0m invalidates every session once (the tokens of v0.8.9m are signed
with `jwt.key` alone): every user logs in again. Rolling back to v0.8.9m ignores the database secret, so tokens issued
by v0.9.0m are invalid there and users log in again; the row stays in `settings`, is ignored by v0.8.9m and is used
again when v0.9.0m starts.

A server-side session store with logout (variant D) is planned after v0.9.0m.

## Limits of the separation

The roles separate the API. They do not make an analyst unable to run code:

1. **Analysts keep an unprivileged host shell.** Chat and task agents have Bash and the file tools. With tool
   isolation `active` the shell cannot read `jwt.key`, `config.json`, the server environment or the database, so it
   cannot become an admin session or read a stored LLM key. It can still read the environment values an admin gave to
   MCP servers and custom tools while those processes run, the workspaces of all tasks and chats, and everything the
   panel host can reach on the network. "An analyst cannot see MCP credentials" is therefore true for the API and false
   for a determined analyst with an agent shell. See [tool-isolation.md](tool-isolation.md).
2. **With isolation not `active`** (degraded or unavailable, or `ARTEX_SANDBOX=off`) the separation does not exist: a
   shell can read the signing key and the database credentials. This is why creating analysts needs isolation or the
   explicit override above (deprecated; removal in #689), why analysts are read-only and get no tools until the
   status is `enforced`, and why execution-capable tools are then refused for every account and for automatic task
   work; only the administrator's own sessions get them, and only when the operator declares the trusted
   administrator LAB mode (`ARTEX_INSECURE_ADMIN_LAB=1`), which is not a supported multi-user deployment (see the "Deployment modes" section
   of [tool-isolation.md](tool-isolation.md)).
3. **Platform tools need the admin.** The six tools that change skills, custom tools and MCP servers
   (`create_skill`, `update_skill_file`, `create_custom_tool`, `update_custom_tool`, `create_mcp`, `update_mcp`) stop at
   an approval that only the admin can decide; an analyst sees the item with its content redacted. Because sessions
   have no owner, an analyst can still post into a conversation an admin started, and a model's tool-call arguments
   for these tools are visible in shared conversations. Runs of the custom tool editor's test button are recorded
   under `custom_tool_test` with the same treatment: the record (command, script or request, with stored
   credentials masked) is shown to the admin only, an approval for it is decided by the admin only, and it is not
   offered on a chat bridge.
4. **Workspace** is limited for analysts to `tasks`, `sessions`, `spill`, `drafts` and `noa`; the admin sees the whole
   data directory.
5. **LLM Recording and Tool Execution** are visible to analysts and show raw prompts and command lines (the recorder
   stores no API keys).
6. Analysts can run the destructive global deletes on Functions pages (for example deleting all assets) and the
   task-level asset interception rules. Changing a setting on a Functions page (the LLM Recording switch, the task
   concurrency limit) is admin-only.
7. Asset Sync: the admin configures the data source; analysts may run a sync with the stored key and cannot read it.
