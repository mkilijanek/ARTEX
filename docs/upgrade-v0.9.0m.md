# Upgrading to v0.9.0m

> **Status: draft.** This page is filled in as the v0.9.0m release blockers merge (tracker #559).
> Items marked *(pending #NNN)* describe owner-approved behaviour whose PR has not merged yet. The text follows the
> PR at the head named in the marker; it changes if the PR changes before it merges.
> The page is final only when every item is linked to a merged commit on the release candidate.
> Nothing on this page claims a release-candidate verification: the gates of #559 section B have not run on an RC SHA.

v0.9.0m is a stabilization release. It changes some defaults to **fail closed**. Read the
breaking changes before upgrading a deployment that runs without root, without tool isolation, or that uses the
recording proxy from the host.

## Breaking changes

### 1. Agent tools require enforced tool isolation *(pending #674 at `f6490799`; closes #673)*

Before v0.9.0m, a deployment whose tool isolation was not `enforced` (binary installs, non-root or `cap_drop: ALL`
containers, `ARTEX_TOOL_ISOLATION=off`, hosts whose status is `degraded`) still ran agents with tools and only logged
a warning. An agent that reads untrusted target content then ran its tools as the server user, which can read
`jwt.key`, the database credentials, the evidence ID key and every account's archives. **From v0.9.0m on, such
deployments refuse execution-capable tools** (shell, files, background and interactive tools, stdio MCP servers,
custom tools, skills) for every account and for automatic task work until isolation is `enforced`.

One check, `sandbox.Authorize`, decides who may hold execution-capable tools:

| Isolation status | `ARTEX_INSECURE_ADMIN_LAB` | Administrator | Analyst | Automatic work (no initiator) |
|---|---|---|---|---|
| `enforced` | ignored | allowed | allowed (RBAC applies) | allowed |
| `degraded` | unset | **denied** | **denied** | **denied** |
| `degraded` | `1` | allowed, flagged | **denied** | **denied** |
| `unavailable` / `disabled` | unset | **denied** | **denied** | **denied** |
| `unavailable` / `disabled` | `1` | allowed, flagged | **denied** | **denied** |
| `inactive`, unknown or failed | any | **denied** | **denied** | **denied** |

- *Automatic work* is work no request started: resumed task workers, planner rounds, new intents, retests, scheduled
  conversation turns, chat-bridge messages and the start-up MCP discovery. Tasks have no owner, so the LAB mode never
  gives such work tools.
- **Where the check runs:** at agent session creation; before **every tool call**; at every stdio MCP spawn; and in
  `POST /api/tools/custom/test` (`403 execution_not_isolated`).
- **When isolation stops being `enforced` at run time,** the tool user's processes are ended at once, on the status
  change itself, without waiting for a tool call. All tool processes run as the one tool user, so this also ends the
  processes of an administrator's LAB session. Running sessions lose their tools at their next call.
- **Refused task work is not lost:** each refused worker intent is marked `blocked`; rerun it with "Rerun blocked"
  once the server runs in a mode that allows it. A refused planner round logs `[planner] task ... planning error`
  until the next round.
- **Analysts are read-only while isolation is not `enforced`:** every write of the `any` route class by an account
  below administrator answers `403 isolation_not_enforced` (logged as `[authz] denied ... reason=isolation_not_enforced`).
  Only `POST /api/auth/change-password` is exempt. Reads (tasks, findings, reports, ASM views) keep working.
- **Kata (`ARTEX_SANDBOX=required`):** the shell runs in the task's guest, but the file tools still run on the panel,
  so the same check applies. Guest execution does not replace verified panel isolation. See
  [tool-isolation.md](tool-isolation.md), "Deployment modes".

**Migration paths**

1. **Recommended:** run the supported container image as root with isolation `enforced`. This is the default
   `docker compose` deployment. Check `GET /api/stats` → `tool_isolation.status` and `tool_isolation.deployment`
   (`multi_user`).
2. **Trusted single-admin lab only:** set `ARTEX_INSECURE_ADMIN_LAB=1`. Only the exact value `1` counts (no spaces),
   it is read from the environment at start, and it is never set automatically.
   - Only sessions an administrator starts get tools. Analysts and automatic work stay denied.
   - The server reports itself as **not a secure multi-user deployment**: in the start-up log
     (`[isolation] deployment=admin_lab ...`), each such session's activity trace and `[isolation] WARNING session`
     log line, `/api/stats` (`deployment: admin_lab`, `lab_mode: true`, `multi_user_supported: false`) and the web
     banner.
   - LAB does not relax RBAC, the network (egress, target) policy or the tool policy (capability profiles, approvals,
     interception).
   - **This is not a supported multi-user deployment.** Rootless isolation is not part of this release.

#### Server-native operations are not agent tool execution *(pending #674; holds only after #615 → #677 → #674 merge)*

Owner decision Q1 on #673 (2026-12-26). The finding detector's six tools and the ASM agent's thirteen tools are
reviewed **server-native operations**: code-owned tools that run inside the server process. They run in every
isolation state, because each of them:

- starts no external process of its own (the one exception, the Sigma compiler validation that
  `run_detection_query` and `record_detection_rule` invoke, is gated separately; see below);
- has no arbitrary filesystem access or command execution;
- keeps every authorization, network, scope and exclusion policy (ASM network probes keep their scope, exclusion,
  rate and window checks);
- cannot gain tools at run time.

The exception is a fixed, fail-closed registry (`serverNativeTools` in `agent/capability.go`, equal to the pinned
detector and ASM allow lists). A restricted session that holds any other tool name is execution-capable and goes
through the matrix above. A call of any name outside a restricted session's allow list is refused in every isolation
state. Any operation outside this boundary is subject to the matrix.

**The detector's Sigma compiler validation is not server-native.** It starts the operator's configured compiler as an
external process with model-written input, and is refused unless isolation is `enforced` (breaking change 4, #677).
The exception of #674 holds only together with that gate, so #615 and #677 must merge before #674.

### 2. Task archives are admin-only *(pending #674 at `f6490799`)*

Creating, listing, reading, restoring and deleting task archives, including the batch routes, now requires the
admin role; an analyst gets `403 forbidden_role`. This supersedes #77 AC10. The web UI shows the archive actions to
administrators only.

- Every admin archive operation is audited: `[task-archive] action=create|list|get|restore|delete archive=<id>
  task=<id> operator=<name> ... result=...`, one line per batch item.
- Every refused attempt is audited: `[authz] denied route=... user=... role=...`. A refused batch is one line naming
  the batch route, without object ids.
- Archive contents, package paths, search strings and credentials are never logged.
- Object-level task and archive ownership is not part of this release (#678, post-0.9.0m).

### 3. `ARTEX_ALLOW_ANALYSTS_WITHOUT_ISOLATION` is deprecated *(pending #674; removal: #689, post-0.9.0m)*

Creating an analyst account still requires isolation `enforced`. The variable still lets an administrator create
analyst accounts while isolation is not enforced, but those analysts get no tools and are read-only (breaking
change 1), so it grants nothing else. Setting it logs a deprecation warning at start
(`[accounts] WARNING ARTEX_ALLOW_ANALYSTS_WITHOUT_ISOLATION is deprecated and will be removed (#689) ...`). Its removal
is tracked in #689 for a release after v0.9.0m.

### 4. Sigma compiler requires enforced isolation and trusted paths *(pending #677 at `3dc72d68`, after #615; #556)*

When `ARTEX_DETECT_SIGMA_COMPILER` is set, the compiler runs only while tool isolation is exactly `enforced`
(`degraded` is refused too). The check runs at startup and before every compile; a refused compile starts no process
and leaves the rule `unvalidated`. At startup, the compiler path, its venv, the server user's home, the pySigma cache,
and the script and mapping files named in `ARTEX_DETECT_SIGMA_ARGS` (with the script's directory and every parent
directory) must be neither group- nor other-writable, and must not be owned by the tool uid. Otherwise the compiler is
refused until restart, and `GET /api/detection/status` reports `validation.sigma_compiler_refused` with
`sigma_compiler: false`. The validation backend itself stays up.

- Install the venv with `umask 022`.
- A `degraded` isolation state, such as a failed Signal socket check, disables the compiler until the status is
  `enforced` again.
- `scripts/detect/sigma_to_kql.py` refuses `diskcache`, `sigma.data.mitre*` and `sigma.validators` at run time
  (exit 3, "prohibited import refused"). This is defense in depth, not remediation (see "Dependency exception").

### 5. Recording proxy is no longer published on the host *(pending #664 at `139a0995`; #657)*

The recording proxy now listens on `127.0.0.1:8788` inside the container, and the shipped Compose files no longer
publish port 8788.

- A host-side `HTTP_PROXY=http://127.0.0.1:8788` no longer reaches it. Use the traffic capture browser extension
  (authenticated `POST /api/traffic/ingest`), or for a one-off request
  `docker compose exec artex curl -x http://127.0.0.1:8788 --cacert /app/data/public/traffic-ca-cert.pem ...`.
- An old local override that still publishes 8788 starts, but the publish leads nowhere. A custom `command:` with
  `-proxy :8788` restores the old exposure and is not supported.
- In-container consumers (WebFetch, the http tool, tool processes) are unchanged.

### 6. Legacy ASM import refuses truncated or invalid artifacts *(pending #675 at `fe3d0cc5`; #386)*

The one-time import of pre-durable ASM history (schedules not yet imported by v0.8.9m) now **refuses the whole
schedule** when an `assets.json` in its bounded import selection is truncated (`artifact_truncated`), invalid, empty or
whitespace-only (`artifact_invalid`), or a well-formed list with a field this release does not know
(`artifact_schema_incompatible`).

- The refusal happens in a preflight, before any lock or write. Nothing is partially imported, and other schedules are
  unaffected.
- The refused schedule stays *pending* and is logged at every start
  (`[asm] legacy import: schedule=<id> refused, nothing imported, still pending (not imported) ...`).
- **Retention while an import is pending:** the `assets.json` of the import's selection (at most the 500 newest legacy
  runs of the schedule) is kept; all other artifacts follow `retention_runs`. The kept set is released when the import
  succeeds.
- **`null` content (owner decision Q-N):** an `assets.json` that is exactly the JSON literal `null` is read as `[]`.
  Malformed JSON, values of any other type (object, string, number, boolean), trailing data (including a stray `]` or
  `}` after a complete value, such as `null]`, `[]]` or `[null]]`) and `null` entries inside the list stay
  `artifact_invalid`: the import requires the whole document to be one valid JSON value. An explicit `[]` is valid;
  empty or whitespace-only content is refused.
- **Schedules v0.8.9m already imported** keep their markers and rows and are not imported again.
- **Protected originals (owner decision Q-R, option 1):** for a schedule that v0.8.9m imported with
  `runs_truncated > 0`, retention no longer deletes the `assets.json` of its legacy runs (the cut originals and the
  imported ones), across restarts, upgrades and retention cycles.
  - Limit: 500 originals per schedule. Above it, the protection is reported as **exhausted** and still deletes
    nothing; an administrator decides.
  - State: `GET /api/asm/schedules/{id}/legacy-protection` (admin), and `[asm] legacy protection: ...` /
    `[asm] retention: ...` log lines at every start and prune (`EXHAUSTED: ...` when over the limit).
  - The only way to remove the protection is `POST /api/asm/schedules/{id}/legacy-protection/release` with
    `{"confirm": true}`, admin only. It records the operator, time and what was protected (in `settings`, no schema
    change) and writes one `[audit] asm legacy-protection release: ...` line per admin attempt, including an
    unconfirmed one (400, `result=unconfirmed`, nothing changes). A non-admin request is refused with 403 by the admin
    route gate and writes no line of its own. A successful release answers with the state after it
    (`protected: false`, `release` set). From the next prune on, the originals follow `retention_runs`: release only
    after the disposition is decided, and after a backup if they must be kept.
- **Recovery:** backups hold the same truncated bytes, so restoring one does not lift a refusal. Do not delete the run
  or the artifact; report it on #386. See [schema-upgrade.md](schema-upgrade.md), "Refused artifacts", for the
  operator procedure and the queries.

## Security changes (no action needed unless noted)

- **Recording proxy credentials** *(pending #662 at `c0ab9acf`, then #670 at `1c720a86`; #656)*. Two separate
  policies apply:
  - *Forwarding:* requests the recording proxy and the egress forwarder pass on lose every RFC 9110 hop-by-hop header
    and every header named in `Connection` (a WebSocket handshake keeps `Connection` and `Upgrade`). The target no
    longer receives `Proxy-Authorization`.
  - *Evidence* (`artex/evidence-redaction/v2`): `Proxy-Authorization` and `Proxy-Authentication-Info` are removed from
    every stored or served request and response head (new traffic, extension ingest, archive import and export,
    served snapshots, the index). Protocol headers (`Connection`, `Transfer-Encoding`, `TE`, `Upgrade`,
    `Content-Length`) are kept. Served evidence carries `evidence_view` (`sanitized`, `wire_exact: false`) and is
    never presented as wire-exact.
  - **What is remediated in place, and what is not.** SQLite traffic stores and their index are sanitized (see the
    maintenance item below), and legacy `request.http` files are rewritten atomically. PostgreSQL finding evidence
    snapshot rows are **not rewritten**: they are filtered when read, served or exported. Legacy `response.http` files
    and task archive packages also keep their original bytes on disk; they are filtered when read or restored.
  - **This is not forensic erasure.** Copies remain in PostgreSQL rows, TOAST, dead tuples, WAL, PITR archives,
    backups, dumps, task archive packages and earlier exports. The owner accepted this residual risk conditional on
    access controls, protected backups and credential rotation.
  - **Rotate any proxy credential that was sent through the recording proxy before this release.** Treat any
    credential found in a snapshot row, an archive or a backup as exposed.
  - End-to-end headers (`Authorization`, `Cookie`, custom headers) and bodies are still recorded unchanged. A task
    archive or export is therefore **not guaranteed to be free of sensitive data**. A sanitized derivative archive
    format is not part of this release (#672).
- **Public evidence IDs** *(pending #670)* are HMAC-derived (`ev1_…`) with a key in
  `<data>/secrets/evidence-id.key` (in the container `/app/data/secrets/evidence-id.key`).
  - **Back up this file with the data directory.**
  - The key is created automatically only when the database holds no evidence: no row in
    `traffic_evidence_snapshots` and no row in `task_archives` (a failed check counts as "evidence exists"). If the
    key is missing while evidence exists, no IDs are served (a `[evidence] WARNING: evidence public IDs are not
    served ...` line at start; `GET /api/evidence/id-key` and `/api/stats` → `evidence_id_key` report the state) until
    an admin restores it and calls `POST /api/evidence/id-key/reload`, or explicitly rotates it
    (`POST /api/evidence/id-key/rotate`, `{"confirm":"rotate"}`, audited).
  - A key left in the binary directory by a pre-release build is moved once, atomically.
  - **First upgrade of a deployment that already has evidence** *(owner decision Q11, option 1; pending #670 + #731)*.
    v0.8.9m has no evidence ID key, so there is no key to restore. The first v0.9.0m start on a database with a finding
    evidence snapshot or a task archive creates **no** key, at that or any later start, and serves no public evidence
    IDs. `GET /api/evidence/id-key` (admin) reports `"state":"missing"` with `detail` (why) and `remedy` (what to do);
    `/api/stats` → `evidence_id_key` reports `state` and `ids_served`. An administrator then creates the first key once:
    `POST /api/evidence/id-key/rotate` with `{"confirm":"rotate"}` (admin only; others get 403; without the
    confirmation 400). The answer is `{"ids_served":true,…,"origin":"initialized","state":"ok"}`, and the audit list
    `settings.evidence_id_key_audit` records action `initialize` with `previous_state: "missing"`, the administrator
    and the time (never key material). Later calls are rotations (action `rotate`, origin `rotated`). Use this only for
    the first key: a key that existed before is restored from backup and reloaded, because a new key changes every
    public evidence ID. Exact procedure: README, "First start after upgrading from v0.8.9m: evidence public-ID key".
    A deployment without evidence gets its key created at the first start. Automatic first-upgrade initialisation is
    deferred (#730).
- **One-time SQLite maintenance** *(pending #670)*: after the upgrade, traffic stores are sanitized in the background.
  - Stores up to 64 MiB are compacted (VACUUM) automatically.
  - Larger stores stay *physical cleanup pending* until an admin starts
    `POST /api/traffic/maintenance/physical-cleanup` in a maintenance window. Free space of twice the index plus 1 GiB
    is required. Recording pauses during the VACUUM (the proxy keeps forwarding), and dropped observations are counted.
  - Status: `GET /api/traffic/maintenance`.
- **WebFetch / http tool:** domain targets in scope work again in sandbox-required mode (#658, merged by #659
  `0c38a051`).
- **Loopback detection:** the recording-proxy checks recognise IPv4-mapped loopback and unspecified addresses
  (`[::ffff:127.0.0.1]` and similar) *(pending #671 at `f2426e1c`; #668)*.

## Release pipeline and images

- **A release publishes nothing unless the security audit of its exact commit passes** (#661, merged `213e3ffd`;
  #555).
- **Pre-tag candidate audit** *(pending #676 at `43099343`)*: before tagging, the `security-audit` workflow must be
  green on the exact RC SHA, dispatched with `release_candidate=v0.9.0m` and `candidate_sha=<full SHA>`, and its run URL
  and SHA recorded on #559. A `PENDING` exception state in PR and weekly audits is **not** release authorization. The
  release-time audit in `release.yml` stays mandatory.
- **CI actions pinned to commit SHAs, no persisted checkout credentials** *(pending #705 at `29c3187b`; #663)*.
- **bbot's `legba` module runs in the panel image** (#694, merged `e545a554`; #691): the binary is on PATH for the
  tool user, sha256- and version-pinned. No release-candidate panel image has been built with this change yet; one
  build before the tag is a #559 section B item.
- **Third-party tools in the panel image:** HIGH/CRITICAL scanner findings in bundled third-party tools, not ARTEX
  binaries (pre-RC triage of a local build of integration candidate `c17f5692` on #553; for example bbot's
  `fingerprintx` with an old Go standard library, and the npm bundled with Node): residual risk statement pending
  owner decision (Q9, see #553). The RC image scan (#559 section B) has not run.

## Dependency exception

- **diskcache 5.6.3** (GHSA-w8v5-vhqr-4h9v / CVE-2025-69872) is used only in the optional, operator-built Sigma
  compiler venv (`scripts/detect/requirements.txt`). No ARTEX image or release zip build step installs it; the RC image
  scan (#559 section B) has not run yet and must confirm this.
- Owner exception: v0.9.0m only, diskcache **5.6.3 only** (any other version fails the audit closed), expires
  2027-01-24, never renewed automatically *(pending #676; #556)*. Main still carries the v0.8.9m entry, which lapses at
  the first release after v0.8.9m, so without #676 the v0.9.0m release audit fails.
- Conditions: #615 merged before the tag, the Sigma compiler only with isolation `enforced` (#677), and the Kusto
  pySigma-2 re-evaluation trigger checked (#559 section D).
- The runtime import block in `sigma_to_kql.py` is defense in depth, not remediation (#677).

## ASM runs on a slow database

- **Discovery start** *(pending #720 at `e32b26c5`; #717)*. Today a database that is slow for more than 10 s when a
  run's discovery starts ends the run `partial` with no assets (stop reason `discovery_error`, log
  `discovery stage: recover work: timeout ...` or `retire stale work: timeout ...`), even with hours of its window
  left. With #720 the start waits within the run's window. If the window closes or the run is stopped first, the
  stage ends `window_closed` or `stopped`; the run is `partial` and removes nothing.
- **Deferred work** *(pending #723 at `80f8cd4e`, stacked on #720; #721)*. Today the items a run defers for lack of
  plan budget, and its cut port scans, are recorded in one batch bounded by 10 s in total. On a slow database the
  tail of a large batch is logged `coverage ... not stored: ... context deadline exceeded`, the run's coverage is
  marked lost and the stage fails. With #723 each write has its own 10 s bound, so a slow but answering database
  records every item. A write that gets no answer within its bound makes the rest of the batch fail at once (logged,
  counted in `coverage_write_failures`, coverage marked lost). The run stays fail-closed either way.
- No timeout is raised by either change.

## Known limitations

- **ASM run-files ZIP** (#239 D8): the ZIP is staged on disk in a private `0600` file and served only when complete;
  a failure before that is a plain 500 or 503, never a partial download (#598, merged `0c093e59`). At most 2 builds run
  at once (others get 503 with Retry-After), each with a 2-minute deadline. Residuals, post-0.9.0m (#711): no startup
  sweep of leftover staging files after a hard kill, and a slow client holds a build slot for its whole download.
- **Listed-address prune cost grows with `retention_runs`** (#610). Share of the prune in the db-level finalize
  transaction: 3.8% at the default of 10, 15% at 100, 33% at 300, 64% at the maximum of 1000. Measured with the opt-in
  harness of #707 *(pending)*, IPv4 only, 5,000 rows per run, on one shared host; the full server finalize was not
  measured, so its share is lower. Method and full results are on #610. Optimisation: #712, post-0.9.0m.
- **No sanitized archive format** (#672) and **no object-level task ownership** (#678): see above.
- **Sandbox required with capture on:** the panel's http tool and WebFetch are refused the loopback recording proxy
  (#647, deferred).

## Schema migrations

Migrations added since v0.8.9m (`git diff --name-only v0.8.9m origin/main -- db/migrations`):

| Migration | Adds | `downgrade-safe` |
|---|---|---|
| `5024_asm_api_response_declarations.sql` | `asm_api_response_sets`, `asm_api_response_declarations` (#324) | yes (two new tables) |
| `5025_asm_candidates.sql` | `asm_candidate_assets`, `asm_candidate_observations`, `asm_candidate_runs` (#386) | yes (three new tables) |
| `5026_asm_listed.sql` | `asm_listed_addresses` (#386) | yes (one new table) |

No open PR outside `beyond-0.9.0` adds a file under `db/migrations` (checked on 2026-12-26 against the merge base of
every such PR's head, including the heads named on this page). #675 and #670 make no PostgreSQL schema change; #670's
`maintenance_state` lives in the SQLite traffic store. #666 *(pending)* only sets `client_connection_check_interval`
on the migration connection. #725 *(pending)* changes only how the drift report hashes constraint definitions (and
the reference catalog hashes), not a migration. The latest migration remains **5026**. Details per migration:
[schema-upgrade.md](schema-upgrade.md).

## Upgrade procedure

1. **Back up**, with every ARTEX instance stopped: `umask 077; scripts/backup.sh --with-data` (database dump plus the
   `data/` directory, which holds the SQLite traffic stores and, after this release, `data/secrets/` — including the evidence public-ID key
   `data/secrets/evidence-id.key`; a database-only backup does not contain it). The script
   fails rather than write a partial archive: run it as a user that can read all of `data/`. See the README,
   "Backups", and [schema-upgrade.md](schema-upgrade.md), "Before you start".
   With Docker Compose, stop `artex` **and** `artex-runner` before `--with-data` and keep `postgres` running
   (`docker compose stop artex artex-runner`, then `sudo scripts/backup.sh --with-data`): the traffic index
   `data/traffic/_index/index.sqlite` is a live SQLite database in WAL mode, and an archive taken while the server
   writes can hold a torn index *(README procedure pending #722 at `8a0bdca3`)*.
   **Not in the backup:** `./skills` (skills you added or edited exist only there), `.env` (database password, runner
   token, settings) and `jwt.key`. Save `./skills` and `.env` yourself *(pending #722)*.
   **The JWT signing key is in neither backup** *(README text pending #715 at `f69451dd`)*. The server keeps `jwt.key`
   next to the executable (`config.BaseDir()`, `server/auth.go` `loadOrCreateJWTKey`), not in `data/`. In the image
   this is `/app/jwt.key` (root, 0600), in the container's writable layer and outside the data volume. A `jwt.key`
   placed in `data/` is not used: the server renames it `jwt.key.ignored-<unix>` at start. A restart keeps the key.
   **Recreating the container generates a new key**: an image upgrade, `docker compose up -d --build`, or `down` then
   `up` all recreate it. Every session token and the administrator's device cookie are then invalid, and **every user
   must log in again** after the upgrade. No other data depends on the key. A binary install keeps the key next to the
   `artex` binary.
2. Check the deployment mode **before** upgrading. If `tool_isolation.status` is not `enforced`, choose a migration
   path from breaking change 1. If you use the recording proxy from the host, see breaking change 5.
3. Upgrade the image or binary. Migrations 5024–5026 run at the first start if not yet applied.
4. After start, check:
   - the startup log `[isolation] deployment=…` line;
   - `GET /api/stats` → `tool_isolation`, `evidence_id_key`, `traffic_maintenance`;
   - if `evidence_id_key.state` is `missing` on an installation upgraded from v0.8.9m with evidence: create the key once
     as described in the README, "First start after upgrading from v0.8.9m: evidence public-ID key"
     (`POST /api/evidence/id-key/rotate`, `{"confirm":"rotate"}`, audited as `initialize`), then back up `./data`
     again *(pending #670 + #731)*;
   - `GET /api/traffic/maintenance`;
   - the log for `[asm] legacy import: schedule=… refused` and `[asm] legacy protection: …` lines;
   - `GET /api/detection/status` → `validation.sigma_compiler_refused`, if the Sigma compiler is configured.
5. If physical traffic cleanup is pending, schedule a maintenance window.

## Rollback

- **The supported rollback is a restore of the pre-upgrade backup**: the full database dump into a freshly created
  database ([schema-upgrade.md](schema-upgrade.md), "Restores"), and the `data/` directory. Restore both from the same
  backup. The step-by-step procedure is the README, "Backups" → "Restoring a backup" *(pending #722 at `8a0bdca3`)*:
  stop `artex` and `artex-runner`; `dropdb` and `createdb`, then the README restore command; move `data/` aside and
  extract the archive as root with `tar --numeric-owner -xzpf` at the installation root (never into the existing
  `data/`); restore `./skills` if you archived it; start and check the `[schema] drift` line. That procedure ends with
  `docker compose start`, which keeps the container and its `jwt.key`: recreate the container afterwards ("Sessions
  after a restore" below).
- **Schema drift after a restore.** Restoring the pre-upgrade (v0.8.9m) dump and starting v0.8.9m on it, or upgrading
  it again, logs `[schema] drift: none`. A database restored from a **v0.9.0m** dump (a backup taken after the
  upgrade) logs `[schema] drift: 1 difference ... changed constraint
  asm_api_response_declarations.asm_api_response_declarations_description_check` until #725 merges
  *(pending #725 at `582dd92a`)*: PostgreSQL re-parses that CHECK with a different AND nesting, and #725 normalizes
  the nesting in the catalog hash. The two forms mean the same constraint, and the drift report changes nothing.
  `[schema] drift: none` after restoring a v0.9.0m dump is expected only with #725.
- **Sessions after a restore** *(README and example-deployment text pending #715 at `f69451dd`)*. The dump holds each
  account's `token_version`, and a session token is accepted while its version equals the stored one (7-day lifetime).
  If an older dump is restored into a container that kept its `jwt.key`, the restore undoes every revocation made
  after the dump: password changes and resets, forced admin passwords, disabled and deleted accounts. The old sessions
  of those accounts become valid again. **After restoring, recreate the container** (`docker compose up -d
  --force-recreate artex`). The new key it generates ends every session, so old tokens cannot be revived. A binary
  install: remove `jwt.key` next to the binary, then restart.
- Migrations 5024–5026 are marked `downgrade-safe: yes`, but going back below 5026's producer switch is **not claimed
  as supported** ([schema-upgrade.md](schema-upgrade.md), "Going back below the producer switch"); its documented
  procedure is exercised only by the #714 gate (scenario A) *(pending #714 at `929966a8`)*. Starting v0.8.9m on the
  upgraded database without a restore is refused ("unknown migration applied") unless `ARTEX_SCHEMA_ALLOW_NEWER` is
  set; do not rely on that.
- A restored pre-upgrade `data/` directory brings back the unsanitized traffic stores and legacy files until the #670
  remediation runs again. Rotate the affected proxy credentials regardless.
- **Rollback, then upgrade again, with a refused legacy import** *(pending #675)*. Suppose v0.9.0m refused a truncated
  legacy schedule, which stays pending, and you then roll back to v0.8.9m. v0.8.9m imports that schedule as it always
  did: the cut runs become a counted skip. After the next upgrade the schedule is no longer pending; it carries a
  `runs_truncated > 0` marker. The owner's Q-R protection then keeps its legacy originals from retention, so nothing
  is deleted, but the refusal does not happen a second time. If you want the refusal, restore the pre-upgrade backup
  rather than downgrading the binary.
- **Not yet verified on the release candidate:** the restore-from-backup rollback. The reusable gate
  `scripts/upgrade-gate-v089m.sh` *(pending #714 at `929966a8`)* has four scenarios: (A) upgrade, guarded rollback and
  re-upgrade; (B) refusal of a truncated import; (C) a PostgreSQL restore drill using `scripts/backup.sh` and the
  documented restore command; (D) a data-volume restore drill with the real v0.8.9m and target servers
  (`backup.sh --with-data`, `data/` and database restore, v0.8.9m start on the restored installation, re-upgrade, and
  a restore of the target's own backup). A–C passed on a local integration probe; D ran on main `e545a554` and on a
  local merge of main with #670, where every D check that ran passed except D7b (the drift above, fixed by #725). None
  of this is release evidence. The gate must pass on the exact RC SHA (#559 section B, #393).

## References

Tracker #559 · #673/#674 · #615/#677 · #556/#676 · #386/#675 · #656/#662/#670 · #657/#664 · #668/#671 · #658/#659 ·
#555/#661 · #663/#705 · #691/#694 · #239/#598/#711 · #610/#707/#712 · #393/#652/#666/#714/#722/#725 · #715 ·
#717/#720 · #721/#723 · #553 · #689 · #672 · #678 · #647
