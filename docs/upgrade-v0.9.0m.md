# Upgrading to v0.9.0m

> **Status: draft.** This page is filled in as the v0.9.0m release blockers merge (tracker #559).
> State as of main `2f67ed57` (2026-12-29). Every item carries a marker:
> - *(MERGED #NNN `<merge commit>`)*: on main. MERGED is not VERIFIED: no item has been verified on a release
>   candidate.
> - *(PENDING #NNN at `<head>`)*: owner-approved behaviour whose PR has not merged. The text follows the PR at the head
>   named; it changes if the PR changes before it merges. *(PENDING, no PR yet)*: owner-approved, not implemented.
> The page is final only when every item is linked to a merged commit on the release candidate. Nothing marked
> PENDING ships unless it merges before the tag.
> Nothing on this page claims a release-candidate verification: the gates of #559 section B have not run on an RC SHA.

v0.9.0m is a stabilization release. It changes some defaults to **fail closed**. Read the
breaking changes before upgrading a deployment that runs without root, without tool isolation, or that uses the
recording proxy from the host. Image tool removals affect custom skills and scan presets that call the removed
tools: subfinder *(MERGED #600)*, fingerprintx *(MERGED #736)*, the worker's SSH client *(MERGED #750)* and the
panel's Java, jadx and build toolchain *(MERGED #762)* (breaking changes 7–9). Task runs and finding retests now
enforce their task scope in every sandbox mode, and remote MCP tools are disabled for them (breaking change 10).

## Breaking changes

### 1. Agent tools require enforced tool isolation *(MERGED #674 `d53f63c4`; closes #673)*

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
   - **LAB does not isolate tools from the server's secrets or privileges.** Tools running in LAB can read the Compose
     secrets that are present in the environment of PID 1 / `start.sh`, and tools running as root are not contained:
     LAB is not a protection against tools running as root. This holds for `ARTEX_SANDBOX=off` as well. Passing the
     secrets as files instead of environment variables is a separate issue after v0.9.0m, not part of this release.

#### Server-native operations are not agent tool execution *(MERGED #674 `d53f63c4`, after #615 `49d8fd5b` and #677 `290310ac`)*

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
The exception of #674 holds only together with that gate; #615 and #677 merged before #674, as required.

### 2. Task archives are admin-only *(MERGED #674 `d53f63c4`)*

Creating, listing, reading, restoring and deleting task archives, including the batch routes, now requires the
admin role; an analyst gets `403 forbidden_role`. This supersedes #77 AC10. The web UI shows the archive actions to
administrators only.

- Every admin archive operation is audited: `[task-archive] action=create|list|get|restore|delete archive=<id>
  task=<id> operator=<name> ... result=...`, one line per batch item.
- Every refused attempt is audited: `[authz] denied route=... user=... role=...`. A refused batch is one line naming
  the batch route, without object ids.
- Archive contents, package paths, search strings and credentials are never logged.
- **Crash recovery is bound to the archive (#941, #942).** After an interrupted archive or restore, start-up recovery
  no longer trusts the journal files on disk. Traffic hosts are deleted only if both the journal and the archive
  package's own manifest name them; the package must match its database row (managed path, SHA-256, task, format).
  Restore recovery moves back only transcripts of the manifest's exploration, and archive-staging recovery only those
  of the task's own exploration (from its task row). No schema change. **Fails closed:** if a committed archive's
  package is missing, damaged or does not match the database, or a journal names anything else, nothing is deleted or
  moved, the stage is left in place, and the server logs it (`[traffic] delete-staging journal refused ...`,
  `[task-archive] ... left in place`). The traffic stays in the hot store until an operator restores the package from
  backup or removes the stage by hand; the server still starts.
- Object-level task and archive ownership is not part of this release (#678, post-0.9.0m).

### 3. `ARTEX_ALLOW_ANALYSTS_WITHOUT_ISOLATION` is deprecated *(MERGED #674 `d53f63c4`; removal: #689, post-0.9.0m)*

Creating an analyst account still requires isolation `enforced`. The variable still lets an administrator create
analyst accounts while isolation is not enforced, but those analysts get no tools and are read-only (breaking
change 1), so it grants nothing else. Setting it logs a deprecation warning at start
(`[accounts] WARNING ARTEX_ALLOW_ANALYSTS_WITHOUT_ISOLATION is deprecated and will be removed (#689) ...`). Its removal
is tracked in #689 for a release after v0.9.0m.

### 4. Sigma compiler requires enforced isolation and trusted paths *(MERGED #677 `290310ac`; #615 MERGED `49d8fd5b`; #556)*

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

### 5. Recording proxy is no longer published on the host *(MERGED #664 `81d8dd8b`; #657)*

The recording proxy now listens on `127.0.0.1:8788` inside the container, and the shipped Compose files no longer
publish port 8788.

- A host-side `HTTP_PROXY=http://127.0.0.1:8788` no longer reaches it. Use the traffic capture browser extension
  (authenticated `POST /api/traffic/ingest`), or for a one-off request
  `docker compose exec artex curl -x http://127.0.0.1:8788 --cacert /app/data/public/traffic-ca-cert.pem ...`.
- An old local override that still publishes 8788 starts, but the publish leads nowhere. A custom `command:` with
  `-proxy :8788` restores the old exposure and is not supported.
- In-container consumers (WebFetch, the http tool, tool processes) are unchanged.

### 6. Legacy ASM import refuses truncated or invalid artifacts *(MERGED #675 `3491156f`; #386)*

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

### 7. fingerprintx is removed from the images *(MERGED #736 `f15337cc`; owner decision Q10a; #553)*

The bundled fingerprintx 1.1.4 was built with Go 1.19.5 and carries four CRITICAL findings. The build removes both the
binary and bbot's `fingerprintx` module from the panel image and the tools base image. Removing only the binary is not
enough: bbot would then either report success without running anything, or, without `--no-deps`, download the binary
again into the tool home.

- A scan that names it (`-m fingerprintx`, `-p tech-detect`) prints `[ERRR] Could not find scan module "fingerprintx"`
  and runs **nothing**, and **bbot still exits 0**; `-f service-enum` prints `Could not find flag`. Check scan output for
  these lines instead of relying on the exit code. Change saved scan presets or skills that name the module.
- **Consequence for `legba` and `medusa`:** these bbot modules act on `PROTOCOL` events, and fingerprintx was their main
  producer. They still load, but in a real scan they get almost no input. For credential testing, run `nmap -sV` first
  and then the standalone `legba` (on PATH) against the confirmed services. The shipped bbot-recon skill says so.
- A maintained replacement is evaluated after the release (#734).
- The image build of this change depends on #741 (Ansible collections, below).

### 8. The worker image has no SSH client *(MERGED #750 `b0f88e20`; #748)*

`openssh-client` (CRITICAL CVE-2026-60002, reachable: an agent could `ssh` to a hostile server) is removed from the
per-task worker image (`Dockerfile.worker`), and the build fails if it or `ssh`, `scp`, `sftp` or `ssh-keyscan`
returns.

- In the worker, `ssh`, `scp`, `sftp`, `ssh-keygen` and `ssh-agent` are absent ("command not found"), and git remotes
  `ssh://` and `git@...` fail. git over HTTPS works. No shipped skill or workflow uses SSH.
- `curl` still links libssh2, so `curl -V` lists `scp` and `sftp`; that is not the OpenSSH client.
- The panel image already had no `openssh-client`. Panel, runner and egress images are unchanged by this item.
- If your own skills or prompts use SSH from the worker, they stop working.

### 9. Java, jadx and the build toolchain are removed from the panel image *(MERGED #762 `a5d302c5`; owner decisions of 2026-12-27 and 2026-12-28 on #747)*

Owner decision (#747 items 2 and 4): the panel image no longer ships Java (default-jre, OpenJDK 17) or jadx, and the
packages bbot's `--install-all-deps` installed only to compile massdns, masscan and medusa are purged after the build:
gcc/cc, make, autoconf, automake, libtool, the `-dev` headers (libc6-dev, linux-libc-dev, libssl-dev,
libpcap0.8-dev), binutils (`strings`, `objdump`, `readelf`, `nm`), `lsb_release` and python3-apt. The removed package
names are listed in `/usr/share/artex/panel-removed-packages.txt` inside the image. The build fails if Java, gcc, make,
linux-libc-dev, libc6-dev, libaom3 or python3-apt come back, or if `file` or masscan's libpcap is missing.

- **Kept:** `file` (libmagic), libpcap (masscan), dnsutils, vim, and **xvfb** with its Mesa/LLVM chain. xvfb stays in
  v0.9.0m by owner decision (2026-12-28): the api-recon browser harvest
  (`skills/api-recon/scripts/runtime_harvest.js`) can run a headed browser (`"headless": false`), which needs it.
  Reducing that dependency is post-release work (#770).
- **jadx is not operational in the panel image or in the tools-base `slim` variant.** bbot still lists its `jadx`
  module, but the module has no binary there and finds nothing; bbot does not install Java or jadx again at run time.
  Removing or gating the module is deferred to after the release (#771). Java and jadx are available only in the
  tools-base `full` variant (`docker/base/Dockerfile`).
- Scripts, skills or custom tools in the panel that call `java`, `jadx`, `gcc`, `make`, `strings`, `objdump`,
  `readelf`, `nm` or `lsb_release` stop working; run them in an image built from the `full` variant instead.
- Python: Debian's Python 3.11 goes with python3-apt; `python3` on PATH is the image's Python 3.12.
- Tool profiles: [SANDBOX.md](SANDBOX.md).

### 10. Task scope in every sandbox mode; remote MCP disabled for task runs and retests *(MERGED #806 `f2673751`; #794, follow-up #805)*

A task's authorised scope (`task_scope`), its target rules and the global target rules now apply **cumulatively** to
every run bound to the task (its worker, planner and main-agent runs, and every turn of a finding retest, which acts
for the task that filed the finding), whatever `ARTEX_SANDBOX` says and with or without the administrator LAB mode.
Where a tool cannot enforce the scope in the current mode, it is refused (fail closed).

- **`ARTEX_SANDBOX=off`, network tools:** `WebFetch`, its redirects and `http` custom tools are checked against the
  task's scope in the panel's target policy (`TASK_SCOPE_DENIED`). Only operator (`manual`) and goal-agent (`agent`)
  `task_scope` rows and the task's `allow` rules grant anything. A private, loopback or link-local target needs an
  explicit scope CIDR, as in `required` mode. If the scope cannot be read, nothing is reached.
- **`ARTEX_SANDBOX=off`, process tools:** task runs and retests no longer get `Bash`, `command` and `script` custom
  tools, the interactive shell tools, the SDK background tools or stdio MCP servers (so also the skills that work
  through `Bash`). They are withheld when the session is assembled, stdio MCP servers are not started, and a call is
  refused again before it runs, with a message that names the mode and the reason.
- **Remote MCP, every mode (deliberate, temporary restriction):** a remote MCP server (`http`, `sse`) makes its own
  connections, so a task's scope cannot be enforced on them. Task runs and retests do not connect remote MCP servers
  or get their tools, also with `ARTEX_SANDBOX=required` and in LAB; a call that still arrives is refused with a message
  saying so. **MCP server configurations are kept**, and conversations that belong to no task use them as before.
  Per-server and per-tool declarations, scope enforcement and per-task authorisation are follow-up #805, after the
  release.
- **Retests:** a retest runs under the block and allow rules of its finding's task in every mode, on every turn. A
  retest of a finding that belongs to no task (never filed by one, or its task was deleted) is refused (HTTP 409 at
  start; a turn of an existing one is refused and the retest sealed).
- **Audit:** every refusal (withheld tool, refused call, MCP server not started or not connected) is written to the
  server log as `[audit] scope-refusal …`, without the call's arguments or results. A task's own refusals are also in
  its audit of blocked calls (`GET /api/audit?task=<id>`; in memory, lost on restart). A retest's record is the log
  line and the retest conversation's activity trace.
- **Unchanged:** conversations bound to no task (their own target rules, no task scope, every tool their profile
  permits); `ARTEX_SANDBOX=required` apart from remote MCP.

**Before upgrading a deployment that runs with `ARTEX_SANDBOX=off`:**
- An existing task with **no approved scope** (no `manual` or `agent` `task_scope` row and no `allow` rule, or a scope
  that cannot be read) reaches **nothing**: every `WebFetch` and `http` call of its runs and retests is refused with
  `TASK_SCOPE_DENIED`. Review each task's scope and add its targets (the scope list on the task's Overview tab,
  `POST /api/tasks/<id>/scope`, or `allow` rules), with explicit CIDRs for private targets, before resuming it.
- Work that needs `Bash` or other process tools, or stdio MCP, needs `ARTEX_SANDBOX=required` (the default), which
  runs them in the task's worker behind its egress proxy.
- Custom skills or presets that call remote MCP tools in task runs or retests stop working in every mode until #805.

Details: [SANDBOX.md](SANDBOX.md), "What `off` mode refuses to task runs and retests", and
[mcp-remote-clients.md](mcp-remote-clients.md).

### 11. An `https://` global egress proxy must present a trusted certificate *(#868, CVE-2026-162809 / GHSA-6p7p-3gxm-pc52)*

Up to v0.8.9m the recording proxy did not verify the TLS certificate of an `https://` global egress proxy: the
"accept any target certificate" setting it needs for targets was applied to the proxy as well. Any server that
answered on the proxy's address could receive the CONNECT requests and the proxy's `user:password` from the
`global_proxy` URL. This affected every request leaving the recording proxy (plain HTTP, intercepted HTTPS and
transparently tunnelled hosts). Turning capture off in the UI was **not** enough, because the recording proxy keeps
running and keeps using the global proxy while it is listening.

From v0.9.0m the recording proxy reaches an `https://` global proxy through an internal relay. The relay verifies the
proxy's certificate chain against the system trust store, and its name or IP address against the host in the URL,
before it sends anything. Only after that does it add the credentials. If verification fails, the request fails: there
is no unverified retry, no direct connection and no fallback to plain HTTP. The relay listens on an ephemeral loopback
port and accepts only the recording proxy, which authenticates with a random per-process ticket. The tools' egress
forwarder already verified the proxy and still does. `http://` and `socks5://` global proxies, and the recording
proxy's handling of target certificates, are unchanged.

**Before upgrading a deployment whose `global_proxy` is `https://…`:**
- Check that the proxy presents a certificate valid for the host in the URL. With an IP address in the URL, the
  certificate needs that IP address. The certificate must chain to a CA in the server's system trust store.
- If the certificate comes from a private CA, add that CA to the trust store of the server container. For example,
  mount it and point `SSL_CERT_FILE` (one PEM bundle) or `SSL_CERT_DIR` at it. Do not add an option that skips
  verification; there is none.
- Failures are logged as `[traffic] upstream proxy relay: …`, without the proxy's address or credentials. A captured
  request then fails with 502.
- If you think an earlier release sent credentials to a server that was not your proxy (for example, the proxy's
  address can be reached through an untrusted network), **rotate the proxy credentials**. This release does not check
  existing installations, and their exposure has not been measured.

## Security changes (no action needed unless noted)

- **Global proxy credentials are never shown or logged** *(#842, GHSA-vh6w-8q8w-qc48)*. `GET /api/traffic` (any
  account) returned the saved `global_proxy` URL with its `user:password` while capture was off, `GET
  /api/settings` returned it in clear, and proxy validation errors and a start-up log line quoted it. Now:
  `GET /api/traffic` shows the global proxy only to administrators, as `scheme://host:port` with
  `proxy_has_credentials`; `GET /api/settings` shows it as `scheme://__masked__@host:port`. **Behaviour change:**
  saving the settings page with that value unchanged keeps the stored credentials; to change the proxy's address or
  scheme, type the credentials again (a masked value on another address is refused with `400`). Validation errors
  no longer quote the submitted URL. A stored value that cannot be read safely (no scheme, or an `@`, path or query
  where no credentials can be told apart) is shown as `__masked__` alone: saving it back keeps it unchanged, only an
  empty field clears it, and a new value of that shape is refused. Nothing is migrated; a rollback shows and accepts
  the stored value as before.
- **LLM and web-search proxy credentials** *(#842, GHSA-vh6w-8q8w-qc48)*. The same masking applies to the LLM,
  LLM-profile and web-search proxies. The proxy's secrets are removed from LLM setup errors and the connection-test log line.
  **Behaviour changes:** model listing with a proxy it cannot use is refused; a stored web-search proxy that cannot be read safely (including one with a
  path or query) disables web search until it is entered again. The report export also removes the web-search and
  global proxy secrets and proxy tokens given as a user name.
- **An unusable LLM proxy now fails closed** *(#842)*. **Check before upgrading:** every LLM profile's proxy (and the
  environment one) must be `http://`, `https://` or `socks5://[user:password@]host[:port]` with at most a `/` after it.
  Anything else (a path or query, an `@` where no credentials can be told apart, no scheme) is never dialled. The
  profile is still selected: agents bound to it, and the engine when it is active, get an error on every request,
  with no fall-back to another profile. The one exception is the LLM failover pool, if you enabled it (and, for a bound
  agent, binding fall-back): it treats this error like any other failure of that member and moves on to the next
  member, over that member's own route. Correct or clear the proxy to recover.
  The task LLM view shows such a profile as unavailable, and a task that depends on it is not started: this includes a
  task whose LLM chain is headed by it, which therefore does not move on to the next chain member.
- **A failed read of the active LLM profile at start-up no longer falls back to the environment config** *(#842)*. The
  global LLM engine stays idle, and the LLM page and `GET /api/llm` (`load_error`) say why, until a profile is saved or
  activated or the server is restarted. An active profile that can be read but has no API key still falls back to the
  environment config, which replaces its endpoint and proxy, as before.
- **An unusable stored global proxy now refuses instead of going direct** *(#842)*. **Check before upgrading:** the
  saved `global_proxy` must be `http://`, `https://` or `socks5://[user:password@]host[:port]` with no path or query.
  Otherwise the server still starts, logs an error, and refuses every request that depends on the proxy: captured
  traffic, WebFetch, custom tools and tool egress through the forwarder. Nothing is sent directly and the value is
  never dialled. The settings page shows the error; enter a valid value or clear the field. Before this release such a
  value was ignored with capture on (targets were dialled directly).
  A bare `host:port` is refused too: `192.0.2.7:3128` must be written `http://192.0.2.7:3128` (or with `https://` or
  `socks5://`, whichever the proxy speaks); the server does not guess the scheme. The settings API never saved a value
  without a scheme, so one can only come from a direct database edit or a restore. With capture off, custom tools used
  such a value with `http://` in front of it.
  Saving an LLM profile or the LLM settings with an unusable proxy is refused, also when it is the value already
  stored: it has to be corrected or cleared, and it is never changed silently.
  The same refusal applies when the setting cannot be **read** at startup (a database error): it is never taken as
  unset. The form shows `__masked__` with the same error, saving it back writes nothing, and the stored value is used
  again after a restart that can read it, or replaced when a new value is entered.
  The web-search proxy follows the same rule: when it cannot be read or used, the search backends that use it are
  disabled (the DeepSeek backend uses the LLM profile's route instead), the settings page shows the error, and saving
  the shown value back writes nothing.
- **Session signing key bound to a database secret** *(Q-WVW6 variant E; GHSA-wvw6-2jj4-h35g, #874)*. Session tokens
  are now signed with a key derived from `jwt.key` **and** a random 256-bit secret in the database
  (`settings` key `auth.signing_secret_v1`, created at the first start, never logged or returned by an API). The file
  alone, or a database dump alone, can no longer sign a token. **Action: every user must log in again once after the
  upgrade**, because a v0.8.9m token (signed with `jwt.key` only) is refused. No migration: the secret is a row in the
  existing `settings` table. A database restore brings back the secret of the dump, so an older restore ends the
  sessions of the current secret; **the database dump now contains half of the signing key, so protect dumps**.
  Rolling back to v0.8.9m ignores the secret: v0.9.0m tokens are invalid there and users log in again. To end all
  sessions, rotate either half ([user-accounts.md](user-accounts.md), "Ending every session"). If the secret is
  missing or unreadable at run time the server refuses to issue and verify tokens. A server-side session store
  (variant D) is planned after this release.
- **No goal is marked met without a person** *(#967; #966, GHSA-592j-hmmj-89jw)*. Observed tool output is not
  trustworthy evidence on its own, so no automatic path sets a goal to `met`: every `prove_goal` call, with a fact or
  with a finding, waits for approval on the approvals page (tool `prove_goal`; a rejection, a timeout of 30 minutes, a
  cancellation or a failure to record leaves the goal open). **With no approver wired, goals are never auto-proven, and
  unattended tasks wait for a person.**
  - *Filters that refuse before anyone is asked:* `target_response` facts; facts whose evidence does not quote recorded
    tool output of the yielding intent; quoted text that an earlier tool input already contained (decoded JSON values,
    with quoting and string concatenation removed); results of ARTEX's own tools, subagents and local file reads. These
    filters are heuristics, not a boundary: text assembled at run time (base64, variables, format strings) passes them,
    and a target can plant any string. The person decides.
  - *Provenance:* a completed goal stores in `payload.proof` who approved (channel and account reference), when, the
    approval id, the digests of the proof and of the evidence, and a SHA-256 of each quoted tool result. Written by the
    server only; JSON in the existing column, no schema change and no migration.
  - *Rejections:* a person's rejection is remembered for that goal and quoted evidence (`evidence_denied`), also when
    another fact quotes the same lines. A timeout or cancellation is not a rejection and may be asked again.
  - *Editing a goal:* changing the text of a met goal reopens it, removes its `proves` links and keeps the old text and
    proof in `payload.superseded_proofs`.
  - *Existing data:* goals already met stay met, with the same behaviour (completion, triggers) as before. They carry no
    `payload.proof` and are not migrated.
  - *Rollback* to v0.8.9m restores the label-only check; goals reopened or approved in between keep their state.

- **Recording proxy credentials** *(MERGED #662, #670 and #731 together via #813 `2f67ed57`; #656)*. Two separate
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
- **Public evidence IDs** *(MERGED #670 via #813 `2f67ed57`)* are HMAC-derived (`ev1_…`) with a key in
  `<data>/secrets/evidence-id.key` (in the container `/app/data/secrets/evidence-id.key`).
  - **Back up this file with the data directory.**
  - The key is created automatically only when the database holds no evidence: no row in
    `traffic_evidence_snapshots` and no row in `task_archives` (a failed check counts as "evidence exists"). If the
    key is missing while evidence exists, no IDs are served (a `[evidence] WARNING: evidence public IDs are not
    served ...` line at start; `GET /api/evidence/id-key` and `/api/stats` → `evidence_id_key` report the state) until
    an admin restores it and calls `POST /api/evidence/id-key/reload`, or explicitly rotates it
    (`POST /api/evidence/id-key/rotate`, `{"confirm":"rotate"}`, audited).
  - A key left in the binary directory by a pre-release build is moved once, atomically.
  - **First upgrade of a deployment that already has evidence** *(owner decision Q11, option 1; MERGED #670 + #731
    via #813 `2f67ed57`)*.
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
- **One-time SQLite maintenance** *(MERGED #670 via #813 `2f67ed57`; the F1 part below was reviewed under
  #670 at `b9c95559`)*: after the upgrade, traffic stores are sanitized in the background.
  - Stores up to 64 MiB are compacted (VACUUM) automatically.
  - Larger stores stay *physical cleanup pending* until an admin starts
    `POST /api/traffic/maintenance/physical-cleanup` in a maintenance window. Free space of twice the index plus 1 GiB
    is required. Recording pauses during the VACUUM (the proxy keeps forwarding), and dropped observations are counted.
  - Status: `GET /api/traffic/maintenance`. Physical cleanup is never reported `done` before the VACUUM succeeded.
  - An administrator's physical cleanup, normal or forced, is refused with **409** (`ErrCleanupNotReady`) while a
    remediation pass or catch-up is running or index sanitization is not complete; a refused forced request changes
    nothing (`physical_invalidated` stays as it was). Retry when `GET /api/traffic/maintenance` shows
    `logical_sanitization` done and no `maintenance_activity`.
  - **Downgrade, then upgrade again (owner decision F1, option A).** Triggers stored in `index.sqlite` record every
    write by another build, v0.8.9m included, in the same transaction as the write. At the next v0.9.0m start, a
    recorded foreign write, a leftover marker of an unclean shutdown, or a missing or altered trigger puts physical
    cleanup back to `pending` (`physical_invalidated`). Rows an older release wrote and deleted again are compacted away
    too. **Behaviour change: the first upgrade from a release without the triggers (v0.8.9m and earlier) always runs
    one physical cleanup**, even on a store that held no affected row; after that, one after each detected downgrade
    or unclean shutdown. Above 64 MiB it waits for a maintenance window as above.
  - **Forced cleanup:** `POST /api/traffic/maintenance/physical-cleanup` with `{"force": true}` runs a cleanup even
    when the state says `done` or `not_needed`. It is **admin only**, and every request to the route, forced or not,
    is **audited** (server log and the bounded `traffic_maintenance_audit` list: actor, action, outcome).
- **WebFetch / http tool:** domain targets in scope work again in sandbox-required mode *(MERGED #659 `0c38a051`;
  #658)*.
- **Loopback detection:** the recording-proxy checks recognise IPv4-mapped loopback and unspecified addresses
  (`[::ffff:127.0.0.1]` and similar) *(MERGED #671 `e732df2c`; #668)*.
- **Task workers see the panel's task path** *(MERGED #782 `1d1eb8ed`; split from #777; corrected by #797)*. The agent is given
  absolute panel paths (`<data>/tasks/<id>/...`, for example attachments), but its Bash runs in the worker, where the
  task directory was mounted only at `/workspace`. A new worker now mounts the same task directory a second time at the
  panel's task path, when that path is a usable container path (absolute, not `/`, not covering `/workspace`, `/tmp`,
  `/home/exec` or a system directory). Same source, no parent or sibling task directory, no new capability, network
  or environment; the exec working directory stays confined to `/workspace`. **Existing workers keep `/workspace`
  only** until the runner replaces them; they are not recreated for this. With the shipped compose files
  (`ARTEX_WORKSPACE_ROOT=/app/data/tasks`) both paths name the same directory.
  - **A workspace root inside the worker's own scratch space gets `/workspace` only** *(MERGED #797 `4e3b4c05`)*. With
    #782 alone, an `ARTEX_WORKSPACE_ROOT` under `/tmp` or `/home/exec` put the second path inside the worker's tmpfs,
    and a worker's `rm -rf /tmp/*` deleted the task's files on the host (found by the B19 live test on #782's merge
    commit). The runner now leaves the second path out, keeps `/workspace` only and logs why, when the path is equal to,
    a parent of or inside `/tmp` or `/home/exec`, checked after normalisation. The shipped compose files are not
    affected. A worker that already exists keeps the mounts it was created with until the runner replaces it for its own
    reasons; no worker of an active task is recreated or interrupted for this.
- **Model-judge interception decisions are classified as `model` again** *(MERGED #769 `3ac5ea97`; owner decision
  on #768, option A; known issue fixed)*. The interception judge writes its reasons with the prefix `[model]`, but the
  classifier compared against `[Model]`, so every model-judge decision was stored and listed as `decision_source:
  unknown` and the `decision_source=model` filter missed them. The prefix now matches in any letter case when a
  decision is recorded, listed, filtered or restored from a task archive. **No migration and no data rewrite:**
  stored values stay as they are, and a historical row stored as `unknown` with no rule and a `[model]` reason is
  read as `model`; listing, filtering and archive restore use the same expression. The classification is a label
  only and plays no part in authorization. Migration `5026` stays the last migration of this release.
- **Recorded traffic belongs to a task** *(#842, GHSA-g4mw-cg56-22h8 / CVE-2026-162817, GHSA-j734-qc49-62qv)*. The
  agent tools `traffic_search`, `traffic_get` and `traffic_blob` read the whole traffic store, and evidence binding
  accepted any exchange id, so an agent of one task could read another task's exchanges, including the configured
  headers of HTTP custom tools sent through the recording proxy. Each exchange now records the task it was captured
  for, and an agent acting for a task reads and binds only that task's exchanges. **Action / behaviour change:**
  - What a task's WebFetch and HTTP custom tools record is attributed to that task. Exchanges that no task can be
    shown to own are not visible to any agent: everything recorded before the upgrade, the shared browser MCP,
    asset enrichment probes, chat conversations, and traffic recorded after a rollback to v0.8.9m. The Traffic page
    still shows all of them.
  - An agent tool call that acts for no task (a chat conversation) gets an error from the traffic tools.
  - The configured headers of an HTTP custom tool with `use_recording_proxy` (except `Accept*`, `Content-Type`,
    `Content-Length`, `Host`, `User-Agent`) are stored as `[REDACTED by ARTEX: custom tool secret]`.
  - **Secrets in the URL and the body of such a call are removed before they are stored or indexed.** The call is
    marked on its recording-proxy connection (redirect hops included; the marker never reaches the target or the
    store), and for its exchanges the recorder replaces: URL userinfo, the value of every query parameter whose name
    is a credential name (the list the chat bridge masking uses, `chatbridge.IsSecretName`: password, passwd, token,
    secret, api key, authorization, ...), the same in URLs inside headers (`Referer`, `Location`, ...; their fragment
    is dropped), the value of those names in a form or JSON request body, the `Authorization` header `net/http` derives
    from userinfo, and the registered secret values (configured header values, the userinfo password, the stored
    credentials of every task the run acts for, retests and trigger conversations included). A compressed response
    (`gzip`, `deflate`, `br`, `zstd`) is decoded before it is searched and, if it holds a secret, stored decoded.
    A request body of another content type is not stored. The wire is unchanged: the target receives exactly what
    the tool sent, and the tool gets the response unchanged. A call the recorder cannot mark is refused
    (`RECORDER_UNAVAILABLE`), never sent unprotected.
  - **When a secret cannot be removed safely, the exchange keeps only safe metadata**: method, host, status, sizes,
    content type, and the path if it holds no secret; no query, no other headers, no bodies. That happens when a
    registered secret shorter than 8 characters occurs in the URL or a body, when a secret is still readable after
    replacement (looked for after undoing percent, JSON, HTML and UTF-16 escaping), or when a response cannot be
    decoded (unknown or damaged coding, more than 2 content codings, more than 16 MiB decoded over all layers,
    more than 2 seconds of decoding, UTF-16/32). At most 4 exchanges are decoded and searched at once; one that
    gets no turn within 2 seconds also keeps only metadata. Extension ingests share this limit. **Trade-off:** this over-drops on
    purpose. A short credential or configured header value that is also a common string (`admin`, `1`) empties every
    recorded exchange of the call that contains it; use credentials and header values of 8 characters or more where
    the recorded evidence matters. Transformations other than the ones listed (base64, hashes, ...) are not detected.
  - **Not covered:** exchanges that are not a custom-tool call (the agent's own WebFetch, shell tools through the
    proxy, browser MCP) are recorded as before, so a password an agent tries against a target stays evidence;
    response bodies of custom-tool calls are redacted only for registered secret values; rows stored before the
    upgrade are not rewritten (no migration); the stored credentials of a task are registered only for its custom-tool calls.
  - Storage: `exchanges.task_id` is added to the server's own traffic index (`data/traffic/_index/index.sqlite`) at
    start, in place; it is not a PostgreSQL migration. v0.8.9m ignores the column, so a rollback keeps working, and
    rows it writes stay unattributed. Task archives carry the attribution; older archives restore unattributed.
  - An exchange id that repeats (a restart inside one second) no longer replaces the stored exchange, and full-text
    index rows of deleted exchanges left by earlier versions are removed at the first start (measured: about 45 ms
    per 100k rows).
- **Browser-extension capture is scoped to a task** *(#842, GHSA-8rf2-rphq-f7j4)*. The extension recorded every
  request of the captured tab, for any site and including the ARTEX panel's own requests with its token, and
  `POST /api/traffic/ingest` stored them verbatim, even with traffic capture off. **Action required for extension
  users:** reload the unpacked extension (1.1.0) and set the task ID in its popup. Extension 1.0.0 gets `400`
  (no `task_id`). The ingest now:
  - refuses everything with `409` while traffic capture is off (the extension then stops);
  - keeps only exchanges whose host is in the task's scope (`task_scope`, by name or CIDR) and never ARTEX's own
    origin; the rest is counted as `rejected`. A task without scope rows accepts nothing;
  - replaces `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` values, the values of headers named like
    credentials, and the caller's own ARTEX token and the task's stored credentials wherever they appear, with
    `[REDACTED by ARTEX ingest]`;
  - redacts URLs inside headers (`Referer`, `Location`, `Refresh`, `Link`, ...): userinfo, credential-named query
    values, and the fragment;
  - removes password-like fields before anything is stored or indexed (#915): URL userinfo; the value of every
    query parameter, form field and JSON key whose name is a credential name (the list the chat bridge masking uses:
    password, passwd, token, secret, api key, authorization, ...), in the URL and in request bodies, and in response
    bodies that are a form or a JSON document. A **request** body that cannot be redacted with certainty (another
    content type or none, multipart, binary, cut short by the extension, invalid or ambiguous JSON, a form with `;`
    separators) is not stored: the exchange keeps its metadata (method, host, path, status, sizes, content type) and
    the body reads `[body not stored by ARTEX: ...]`. Other **response** bodies (HTML, scripts, plain text) are stored
    as captured apart from known secret values, so a page that shows another secret is still stored. Rows stored
    before the upgrade are not rewritten (no migration).
  - keeps **only safe metadata** of an exchange (method, host, status, sizes, content type, and the path if it holds
    no secret) when a stored credential shorter than 8 characters occurs in its URL or a body, or when a known secret
    is still readable after replacement (looked for after undoing percent, JSON, HTML and UTF-16 escaping). This
    over-drops on purpose: a short credential that is also a common string empties every captured exchange that
    contains it.
  The extension itself captures only the tab's host at Start (with subdomains) and the hosts listed in its popup.

## Security hardening: behaviour changes operators will notice

One bullet per change: what changes, who is affected and what the operator does. Every item names the merged PR it
depends on; items whose PR is still open are not listed here and will be added when that PR merges.

- The runner and egress-proxy images build with the shared embedded-IPv4 parser *(MERGED #969 `42ff10f6`)*. Both images
  are built with it, and CI builds both of them on every pull request. *Affects:* installations that use the shipped
  images; there is no new setting. *Do:* upgrade the panel, runner and egress-proxy images together.

- Notification (webhook) delivery refuses internal addresses in every form, and goes direct *(MERGED #893 `a1161e63`,
  #932 `d7d39a56`)*. Delivery to private, metadata and IPv4-embedded forms of internal addresses is refused. Delivery
  does not use the process environment proxy (`HTTP(S)_PROXY`) (owner decision Q-NOTIFY-PROXY, #559). *Affects:*
  notification webhooks that point inside your own network, which are refused; and a panel that reaches notification
  services only through an environment proxy, which loses notification delivery. *Do:* point notification webhooks at an
  address the policy allows, and check before upgrading whether the panel depends on an environment proxy for
  notifications.

- ASM exclusions also match IPv6-embedded IPv4 forms *(MERGED #956 `67e332e9`)*. An excluded IPv4 address is excluded
  also when it is written in an IPv6-embedded form. *Affects:* ASM schedules whose exclusions name IPv4 addresses. *Do:*
  nothing.

- WebFetch checks task scope before DNS resolution *(MERGED #944 `942e01ad`)*. When the sandbox is required, a WebFetch
  under a task scope is checked against the task's sandbox egress scope before any DNS lookup, so an out-of-scope target
  is refused without a lookup. *Affects:* task runs under a task scope. *Do:* nothing; if such a call is refused, add
  the target to the task's scope (breaking change 10).

- Custom backups, installer secrets, supply inputs and the API-recon spider are hardened *(MERGED #877 `5d9dc0c3`, #886
  `4971e85d`, #878 `1b42046f`)*. The shipped backup and install scripts create their files owner-only (`umask 077`;
  backup output directory mode 700, backup files mode 600); base images in the Dockerfiles are pinned by digest and
  Dependabot has a 7-day cooldown; the API-recon spider never sends its `--cookie` session to another origin. *Affects:*
  operators who wrap the shipped backup or install steps in their own scripts. *Do:* check that your custom backup and
  install steps still work with this release.

- Mock data is not part of the production frontend build *(MERGED #965 `5f114ad4`)*. The demo dataset (`lib/mock`) is
  loaded on demand, behind a build-time `NEXT_PUBLIC_MOCK` check set in `web/next.config.mjs`, so the real build does
  not include it. *Affects:* no one visibly. *Do:* nothing.

- The `artex_token` cookie is no longer an API credential *(MERGED #894 `56303107`, #977 `311dd4aa`)*. API clients must
  send `Authorization: Bearer`. `?token=` is accepted only on the three event-stream routes `/api/logs/stream`,
  `/api/exploration/activity/stream` and `/api/side-questions/{id}/events`. *Affects:* scripts, integrations and proxy
  setups that call the API with the cookie, or with a `?token=` query on any other route. *Do:* move those clients to
  the bearer header.

- Deepseek web search sends its key only through the LLM profile's own proxy *(MERGED #888 `d5d3ddd2`)*. For deepseek
  web search, the API key goes only to the profile's own base URL, through the profile's own proxy. An invalid
  web-search proxy is refused when it is set, with a fixed error message. *Affects:* deepseek web-search profiles; an
  invalid web-search proxy is refused. *Do:* set the proxy on the LLM profile itself, and correct an invalid web-search
  proxy in the web-search settings.

- Worker egress: never-list, allow-rule width and global block rules *(MERGED #961 `1fc28d3b`; GHSA-x658, GHSA-2356)*. A
  never-list (metadata endpoints, link-local, loopback, the sandbox's own networks and other reserved ranges) is always
  denied, in every embedded IPv4 form. A `cidr`/`ip` task allow rule wider than IPv4 `/16` or IPv6 `/32` is refused by
  the scope guardrail (`db.ParseScopeLine`) and grants no worker egress. Global block rules, including the built-in
  `.gov`, `.gov.cn`, `.edu` and `.edu.cn` rules, are enforced by the worker egress proxy. *Affects:* `cidr`/`ip` allow
  rules wider than those prefixes; worker egress to the blocked names. **A new panel or runner with an old egress-proxy
  image leaves workers without egress until the proxy image is updated** (#961 PR body, fail-closed). *Do:* narrow such
  allow rules to prefixes within `/16` (IPv4) or `/32` (IPv6), and update the panel, runner and egress-proxy images
  together.

- The server process is non-dumpable and seals its startup secrets *(MERGED #973 `c6a890ac`; GHSA-prm8)*. At startup the
  server sets the process non-dumpable (`PR_SET_DUMPABLE` 0) and keeps its startup secrets out of its own `/proc` files.
  *Affects:* diagnostics that read the server's own `/proc/self` entries, and anyone relying on a core dump of the
  server. *Do:* collect that information from outside the process.

- Session tokens must carry the current claims *(MERGED #892 `fa388861`)*. A token older than 7 days or issued in the
  future is rejected, and the legacy subject-only admin token is refused. *Affects:* every session, and integrations
  that hold long-lived tokens. *Do:* check that long-lived integration tokens are renewed within the 7-day lifetime.

## Other fixes in scope

- **Shutdown waits for running work** *(#1023)*. On stop, the server cancels planner and worker runs, goal
  decomposition and chat turns and waits for them before it closes the database; an interrupted intent goes back to
  `open`. A stop can take up to about 35 s (HTTP requests 5 s, tool processes 15 s, task runs 15 s). The shipped
  `docker-compose.yml` sets `stop_grace_period: 45s` for `artex`. If you run the container another way, give it at
  least as long (`docker run --stop-timeout 45`, or the equivalent of your orchestrator). No migration.

- **JSON View on the ASM run page shows the file** *(MERGED #781 `26f248b9`; fixes #773)*. The preview opened
  below the file table, off screen, with nothing scrolled or focused, so "View" seemed to do nothing. The preview now
  opens visibly in a loading state, is scrolled into view and focused, and reports empty files, invalid JSON and HTTP
  errors. Web only; no backend change and no migration.
- **ASM findings in a task without a graph** *(MERGED #783 `f3ba1b39`; #772, integrates #775 by @barteqpl; owner
  decision variant A)*. The task's Findings tab lists the task's findings that have no graph node (ASM runs store their
  findings without one), paged.
  - **Operational limitation:** the findings of an ASM run that is **still running** are not shown until the run ends.
  - **Upgrade only after active ASM runs have finished naturally; do not interrupt them for the upgrade.** A restart or
    crash in the middle of a run can lose that run's findings; that is not new in this release.
  - Findings written before the upgrade are visible after it, with no rescan and no data change. Verification:
    `TestUpgradeV089mASMFindingsVisibleInTaskView` (on main).
  - Known characteristic: the task view polls this list; at 50,000 findings one poll costs about 136 ms (p50).
- **Finding retests run in their own sandbox** *(MERGED #784 `ac914792`; integrates #774 by @barteqpl; owner
  decision variant A)*. Under `ARTEX_SANDBOX=required` a retest's Bash and WebFetch were refused ("missing task sandbox
  context"). A retest now gets its own runner sandbox (`retest-<id>`: own worker, egress proxy and network) with the
  egress scope of the task that filed the finding; it never touches the task's worker. A retest is automatic work: it
  gets no tools unless isolation is `enforced`, also in LAB mode. A retest's WebFetch and `http` tools obey the target
  rules of the finding's task, its file tools stay in the directory its session works in, and a retest of a finding
  that belongs to no task is refused (see also breaking change 10).
  - **v0.9.0m limitation: retest workspaces (`data/tasks/retest-<id>`) are not archived and not removed
    automatically.** ARTEX never deletes retest evidence on its own: archiving a task neither packs nor removes its
    retests' workspaces. Only deleting a task with its files removes them; a workspace whose sandbox the runner could
    not remove is kept, counted in the response field `retest_workspaces_kept`, and logged with the `docker rm -f`
    command. Remove such workspaces by hand as described in [SANDBOX.md](SANDBOX.md), "Finding retests". Archiving,
    retention, recovery and removal are follow-up #787.
- **A parallel command no longer fails because a sibling's cleanup removed the shared worker** *(MERGED #786
  `dcfca893`; integrates #780 by @barteqpl)*. An exec whose worker was removed before its start request was sent is
  retried once on a new worker; Kill and Delete still stop every exec admitted before them.
  - **Behaviour change:** a pause (Kill) while a command is running now **removes the worker** instead of scanning it.
    `/workspace`, the egress proxy and the network are kept, but state outside `/workspace` (the `/tmp` tmpfs, the
    home directory, anything a command left in the container) is lost, and the next command gets a fresh worker. A
    pause with nothing running keeps the worker, as before.

## Release pipeline and images

- **A release publishes nothing unless the security audit of its exact commit passes** *(MERGED #661 `213e3ffd`;
  #555)*.
- **Pre-tag candidate audit** *(MERGED #676 via #814 `3e2a826d`)*: before tagging, the `security-audit` workflow must be
  green on the exact RC SHA, dispatched with `release_candidate=v0.9.0m` and `candidate_sha=<full SHA>`, and its run URL
  and SHA recorded on #559. A `PENDING` exception state in PR and weekly audits is **not** release authorization. The
  release-time audit in `release.yml` stays mandatory.
- **CI actions pinned to commit SHAs, no persisted checkout credentials** *(MERGED #705 `9876993b`; #663)*.
- **The migration immutability gate compares only fork release tags (`v*m`)** *(MERGED #728 `b9f5aafb`; owner
  decision on #559)*. `scripts/upgrade-gate.sh` no longer compares `db/migrations/` against upstream tags without the
  `m` suffix (such as `v0.7.1`), which use upstream's numbering and caused a false FAIL in clones that fetch upstream.
  Every published fork release (`v0.5.0m` … `v0.8.9m`) is still compared byte for byte, and the upstream pin check is
  unchanged. This affects only maintainers running the gate, not deployments.
- **bbot's `legba` module runs in the panel image** *(MERGED #694 `e545a554`; #691)*: the binary is on PATH for the
  tool user, sha256- and version-pinned. No release-candidate panel image has been built with this change yet; one
  build before the tag is a #559 section B item.
- **subfinder is no longer in the images** *(MERGED #600 `953620fe`)*. It is not installed in the panel or the tools
  base image, and the image check fails if a `subfinder` binary is present. Skills or scans that call it directly fail
  with "command not found"; bbot 3.0.2 has no module that runs it.
- **bbot's Ansible collections come from a hash-pinned wheel, not from Galaxy** *(MERGED #741 `0e5a9df4`; owner
  approved subject to the supply-chain review and a full panel build)*. At image build time bbot installs
  `community.general` without a version from galaxy.ansible.com, which was down (HTTP 503) and is unsigned. The images
  now seed `community.general` 14.1.0 and `community.library_inventory_filtering_v1` 1.1.5 from the sha256-pinned PyPI
  `ansible` 15.1.0 wheel (only unzipped, never pip-installed) and check both `MANIFEST.json` sha256 values before and
  after bbot's installer. The collection versions are pinned instead of floating. The collections' tests and docs are
  not shipped in the panel image, so `ansible-galaxy collection verify --offline` reports those files as missing.
- **Signal image base with fixed libc6** *(MERGED #729 `94f14b2e`; owner decision Q10b)*: the distroless
  `java25-debian13` base of `docker/signal/Dockerfile` is pinned to a new, cosign-verified digest with libc6
  `2.41-12+deb13u6`. It is still pinned by digest.
- **Image findings (Q9)**: the owner accepted residual risk only conditionally (2026-12-26 and 2026-12-27 on #559).
  Applicable, reachable CRITICAL findings without sufficient mitigation block the release. Fixable HIGH findings have
  the deadline 2027-02-03. Findings without a fix get a monthly review and a fix within 14 days of one appearing.
  Removals before the RC, all merged: fingerprintx (breaking change 7, #736), `openssh-client` in the worker (breaking
  change 8, #750), and Java, jadx and the build toolchain in the panel (breaking change 9, #762). They count as FIXED
  only once the RC image scan shows the findings absent. The per-finding register is *(MERGED #749 via #814 `3e2a826d`)*. The RC image scan on fresh
  images built from the RC SHA (#559 section B) has not run, and pre-RC scans are not release evidence.

## Dependency exception

- **diskcache 5.6.3** (GHSA-w8v5-vhqr-4h9v / CVE-2025-69872) is used only in the optional, operator-built Sigma
  compiler venv (`scripts/detect/requirements.txt`). No ARTEX image or release zip build step installs it; the RC image
  scan (#559 section B) has not run yet and must confirm this.
- Owner exception: v0.9.0m only, diskcache **5.6.3 only** (any other version fails the audit closed), expires
  2027-01-24, never renewed automatically *(MERGED #676 via #814 `3e2a826d`; #556)*. It replaces the v0.8.9m entry, which
  lapsed at the first release after v0.8.9m. The exception state `PENDING` is not release authorization: the pre-tag
  candidate audit and the release-time audit stay mandatory.
- Conditions: #615 merged before the tag *(MERGED #615 `49d8fd5b`)*, the Sigma compiler only with isolation `enforced` (#677), and the Kusto
  pySigma-2 re-evaluation trigger checked (#559 section D).
- The runtime import block in `sigma_to_kql.py` is defense in depth, not remediation (#677).

## ASM run outputs *(MERGED; read before comparing runs across the upgrade)*

These changes are on main. They change what a run writes to `assets.json`, `changes.json`, `summary.md` and the run
notification. Details are in [../CHANGELOG.md](../CHANGELOG.md).

- **Artifacts come from the durable model** *(MERGED #606 `5749499c`; #386, ADR 0022 C7, the "producer switch")*. A
  finalized run's `assets.json` and `changes.json` are computed from the run's stored observations, not from the
  in-memory buffer. Some display fields are no longer carried (`ports[].version` and `tls.issuer` become
  `not_retained`; `tls.subject`, `tls.sans`, `http.title`, `http.server`, `http.headers`, `http.redirects` are gone),
  without producing changes against an older baseline. New fail-closed stop reasons: `observation_missing`,
  `projection_unavailable`, `finalize_failed` and `projection_divergence` (all partial or failed, never a baseline).
  `http.requested_status` is new; `http.status` keeps its meaning (the final same-host hop).
  **Downgrade consequence:** v0.8.9m and earlier refuse an `assets.json` written by this release as a baseline, so
  their runs end failed `baseline_unreadable`. The way back is the pre-upgrade backup (see "Rollback").
- **An owned IP literal is listed, not present, until a probe observes it** *(MERGED #606 `5749499c`; migration
  `5026`)*. A literal recorded with `asm_record_asset` but never observed (no open port, service, TLS or HTTP answer)
  is no longer in `assets.json`, not a `new_assets` entry and no miss. It no longer creates a row on the Assets page.
  The run counter `assets` counts present assets only.
- **Candidates never produce `new_assets`; at most 20,000 in `assets.json`** *(MERGED #611 `a27679cb`; owner decision
  Q-C)*. The `new_assets` count of the notification, `summary.md` and the run explorer no longer include unverified
  candidates (also `external_hosting` names). Dropped candidates set the counter `candidates_dropped`. Related
  candidate fixes: #599 `ad8b9112`, #607 `df273e07`, #608 `9c61e6dd`.
- **No false certificate changes from TLS values a run did not observe** *(MERGED #660 `f14e53dc`; #654)*. A
  baseline TLS value the run lacks is carried, and listed in `changes.json` `unverified` with the new kind `tls`.
- **Conflict-aware multi-source projection** *(MERGED #567 `5271f371`; #561)*. Where sources disagree on `ips`,
  `ports[].service`, `ports[].version`, `tls.fingerprint` or `tls.not_after`, no winner is picked: the asset gets a
  `conflicts` marker, and `asm.Diff` keeps the last verified value (no version or certificate change from a conflict).
- **Ended runs** *(MERGED #612 `9d945766`, #613 `7abe4305`)*: durable writes to an ended run are refused, and a run
  that ends before discovery begins stops quietly.
- **Declared API responses** are stored, bodyless ones included *(MERGED #569 `39fba045`; migration `5024`)*.
- Image hardening with no operator action: Node.js from a sha256-pinned tarball (#602 `26714731`), ffuf and dalfox
  archives checked against pinned sha256 (#601 `75e994c6`).

## ASM runs on a slow database

- **Discovery start** *(MERGED #720 `12eeb06d`; #717)*. Before, a database that was slow for more than 10 s when a
  run's discovery started ended the run `partial` with no assets (stop reason `discovery_error`, log
  `discovery stage: recover work: timeout ...` or `retire stale work: timeout ...`), even with hours of its window
  left. Now the start waits within the run's window. If the window closes or the run is stopped first, the stage ends
  `window_closed` or `stopped`; the run is `partial` and removes nothing.
- **Deferred work** *(MERGED #723 `13cd4597`; #721)*. Before, the items a run deferred for lack of plan budget, its cut
  port scans, its closed work items and its step attempts were recorded in one batch bounded by 10 s in total. On a
  slow database the tail of a large batch was logged `coverage ... not stored: ... context deadline exceeded`, the
  run's coverage was marked lost and the stage failed. Now each step has its own 10 s bound, so a slow but answering
  database records every item. A write that gets no answer within its bound makes the rest of the batch fail at once
  (logged, counted in `coverage_write_failures`, coverage marked lost). A step that the run's end overtakes is counted
  the same way. The run stays fail-closed either way.
- No timeout is raised by either change.

## Known limitations

- **One ARTEX installation with a task sandbox per Docker daemon** (owner decision Q-B6b, #393). The runner adopts
  every container labelled `artex.managed_by=artex-runner` on its daemon at start, and task container names depend on
  the task ID alone, so two installations on one daemon interfere with each other's tasks. The backup and restore
  procedures of this release (`scripts/task-containers.sh`, `scripts/backup.sh --stop-services`,
  `scripts/restore.sh`) act only on this installation's task containers, but they do **not** isolate installations,
  and the runner's lifecycle is unchanged. Run independent installations on separate hosts or VMs with separate
  Docker daemons. Before installing or upgrading, check the daemon (README, "Installation" → "One installation per
  Docker daemon"); if a container belongs to another installation, or you cannot tell, do not start `artex-runner`
  and do not stop or remove that container. Per-installation runner identity is planned for after v0.9.0m (#837).
- **ASM run-files ZIP** (#239 D8): the ZIP is staged on disk in a private `0600` file and served only when complete;
  a failure before that is a plain 500 or 503, never a partial download *(MERGED #598 `0c093e59`)*. At most 2 builds run
  at once (others get 503 with Retry-After), each with a 2-minute deadline. **Startup sweep** *(#698 via #836)*: at
  start the server removes stage files (`asm-zip-<digits>.zip`) that a hard kill, an OOM or a power loss left in
  `<data dir>/export-staging`. It removes only regular files of that name directly in that directory, follows no
  symbolic link, leaves the task report export's `export-*` directories alone and never blocks the start (a failure is
  logged as `[asm] zip staging sweep: …`). It assumes **one server process per data directory**: a second process
  sharing the directory could have a download in progress fail with a 500 when it starts. The export limits are
  unchanged. Remaining residual, post-0.9.0m (#711): a slow client holds a build slot for its whole download.
- **Listed-address prune cost grows with `retention_runs`** (#610). Share of the prune in the db-level finalize
  transaction: 3.8% at the default of 10, 15% at 100, 33% at 300, 64% at the maximum of 1000. Measured with the opt-in
  harness of #707 *(MERGED #707 `6deda885`)*, IPv4 only, 5,000 rows per run, on one shared host; the full server finalize was not
  measured, so its share is lower. Method and full results are on #610. Optimisation: #712, post-0.9.0m.
- **No sanitized archive format** (#672) and **no object-level task ownership** (#678): see above.
- **Sandbox required with capture on:** the panel's http tool and WebFetch are refused the loopback recording proxy
  (#647, deferred).
- **Import deadline classes; maximum-size import capacity is not certified** (#426). The measurement on the dedicated
  host (a320/B550, main `4dfe3405`, 2026-12-28) **failed** at 50 % and at 100 % occupancy against the owner's
  criterion (p95 ≤ 10 s and zero timed-out samples): most first-insert and re-observation imports of a maximum-size
  API specification reached the 10 s import deadline. Owner decision of 2026-12-29 (variant (a)) *(MERGED #801
  `da70e860`)*:
  - an import whose mapped revision has **at least 15,500 rows** (operations, parameters, operation and parameter
    claims and declared responses) gets **30 s**; every other import keeps **10 s**. Both count from the start of the
    normalization, and normalization and mapping always run under 10 s. The threshold is a constant, not configurable;
  - the same policy applies to offline imports and to OpenAPI documents fetched by discovery; the run's window and stop
    still bound a discovery import;
  - unchanged: network timeouts, document size limits, concurrency and the ASM run budget; an import stays one
    transaction, and one that overruns its deadline rolls back completely.
  The 15,500-row threshold was derived from one diagnostic (worst 16,359 ms for the largest admissible revision,
  62,000 rows, on the shipped PostgreSQL defaults) on the assumption that cost grows linearly with rows. **The
  threshold is confirmed by owner decision after window A (2026-12-29);** window B (50 %) is done (#426 issuecomment-8207937144): on `da70e860`, a320, per-class C4 PASS at 100 % and at 50 %, 0 timeouts. 100 %: large (62,000 rows) p95 end-to-end 18.6 s, max over all imports of the set 21.5 s; standard boundary (15,469 rows) p95 end-to-end 4.1 s; 50 %: large p95 end-to-end 16.1 s, max over all imports of the set 18.6 s; standard p95 end-to-end 3.6 s. Thinnest margin: one shrink import at 50 % took 8.98 s against the 10 s deadline. NOT_RUN: the 15,500-row large-class minimum on its own, and discovery as a separate entry point. Atomic rollback was not exercised in this run.
  - **Slower hardware:** the threshold was derived on the dedicated measurement host (a320/B550, NVMe, shipped
    PostgreSQL defaults). On slower hardware (CPU or storage), an import below 15,500 mapped rows can exceed its 10 s
    deadline.
  - **A failed import is rolled back atomically:** an import that overruns its deadline, or fails for another reason,
    fails as a whole and nothing of it is stored. #801's tests check this: `TestAPIInventoryIngestDeadlineOverrunLeavesNothing`
    (`db`) and `TestASMAPIDocDiscoveryDeadlineMidTransactionLeavesNothing` (`server`, discovery path).
  - The threshold and both deadlines are constants in v0.9.0m and cannot be configured.
  - Capacity criterion C4 per import class, whatever the document's source (owner decision of 2026-12-29, #426): **standard** (< 15,500 mapped rows): p95 ≤ 10 s and 0 timed-out samples; **large** (≥ 15,500 mapped rows): p95 ≤ 30 s and 0 timed-out samples; both conditions must hold at 50 % **and** at 100 % occupancy. Until that gate passes with the owner's sample count, this release makes no capacity claim for
    imports of maximum size. Details: `docs/perf/api-inventory-ingest-426.md`.
- **Decided after v0.9.0m** (owner, 2026-12-28): optional SOCKS5 upstream for the ASM probes and task workers (#776),
  ASM `seed_ips` for owned addresses without a DNS name (#779), and isolation check C11 in an unprivileged LXD
  container (#777; its worker path fix ships separately as #782). None of them is part of this release.

## Schema migrations

Migrations added since v0.8.9m (`git diff --name-only v0.8.9m origin/main -- db/migrations`):

| Migration | Adds | `downgrade-safe` |
|---|---|---|
| `5024_asm_api_response_declarations.sql` | `asm_api_response_sets`, `asm_api_response_declarations` (#324) | yes (two new tables) |
| `5025_asm_candidates.sql` | `asm_candidate_assets`, `asm_candidate_observations`, `asm_candidate_runs` (#386) | yes (three new tables) |
| `5026_asm_listed.sql` | `asm_listed_addresses` (#386) | yes (one new table) |

No open PR outside `beyond-0.9.0` adds a file under `db/migrations` (checked on 2026-12-28 against the merge base of
each of the 51 open PRs' heads with main `a5d302c5`). Owner decision on #768 (2026-12-28): its fix (#769) adds no
migration, and **migration `5026` is the final migration of v0.9.0m**. #675, #670 and #731 make no PostgreSQL schema change; #670's
`maintenance_state` and triggers live in the SQLite traffic store. #666 *(MERGED `b3c9ba1d`)* only sets
`client_connection_check_interval` on the migration connection. #725 *(MERGED `e28c70a9`)* changes only how the drift
report hashes constraint definitions (and the reference catalog hashes), not a migration. #652 *(MERGED via #813
`2f67ed57`)* adds upgrade tests only: a migration interrupted from outside the process leaves no partial state
(`TestUpgradeV089mExternallyCancelledMigrationLeavesNoPartialState`, `TestUpgradeV089mExternallyCancelledDataMigrationIsAtomic`).
The upgrade gate minimum on main is 275. The latest migration remains **5026**. Details per migration:
[schema-upgrade.md](schema-upgrade.md).

## Upgrade procedure

1. **Back up**, with every ARTEX instance stopped: `umask 077; scripts/backup.sh --with-data` (database dump plus the
   `data/` directory, which holds the SQLite traffic stores and, after this release, `data/secrets/` — including the evidence public-ID key
   `data/secrets/evidence-id.key`; a database-only backup does not contain it). The script
   fails rather than write a partial archive: run it as a user that can read all of `data/`. See the README,
   "Backups", and [schema-upgrade.md](schema-upgrade.md), "Before you start".
   With Docker Compose, stop `artex` **and** `artex-runner` before `--with-data` and keep `postgres` running
   (`docker compose stop artex artex-runner`, check that no task container of the runner still runs, then
   `sudo sh -c 'umask 077; scripts/backup.sh --with-data'`): the traffic index `data/traffic/_index/index.sqlite` is a
   live SQLite database in WAL mode, and an archive taken while the server writes can hold a torn index *(MERGED
   #722 `e4b1abd6`; README, "Backups")*.
   **Not in the backup:** `./skills` (skills you added or edited exist only there), `.env` (database password, runner
   token, settings) and `jwt.key`. Save `./skills` and `.env` yourself *(MERGED #722)*. **Keep `.env`: a restore needs
   the same `POSTGRES_USER`.** The dump keeps object ownership, and a restore under another user stops at
   `role "<old user>" does not exist` *(documentation MERGED #753 via #814 `3e2a826d`)*.
   **The JWT signing key is in neither backup** *(the code is on main; README, "Not in the backup", MERGED #722; the
   remaining README and example-deployment corrections MERGED #715 via batch #759 `4dfe3405`)*. The server keeps `jwt.key`
   next to the executable (`config.BaseDir()`, `server/auth.go` `loadOrCreateJWTKey`), not in `data/`. In the image
   this is `/app/jwt.key` (root, 0600), in the container's writable layer and outside the data volume. A `jwt.key`
   placed in `data/` is not used: the server renames it `jwt.key.ignored-<unix>` at start. A restart keeps the key.
   **Recreating the container generates a new key**: an image upgrade, `docker compose up -d --build`, or `down` then
   `up` all recreate it. Every session token and the administrator's device cookie are then invalid, and **every user
   must log in again** after the upgrade. No other data depends on the key. From v0.9.0m the session key also depends on
   a secret in the database (see "Security changes"); the database dump holds that half, `jwt.key` the other. A binary install keeps the key next to the
   `artex` binary.
2. Before upgrading:
   1. Check the Docker daemon: every container labelled `artex.managed_by=artex-runner` must belong to this
      installation. The check in the README, "Installation" → "One installation per Docker daemon", needs only Docker
      and works on v0.8.9m, which has no `scripts/task-containers.sh`. If a container is not this installation's, or
      you cannot tell, stop here: do not run `update.sh`, `docker compose up` or `artex-runner`, and do not stop or
      remove that container.
   2. Check the deployment mode. If `tool_isolation.status` is not `enforced`, choose a migration path from breaking
      change 1. If you use the recording proxy from the host, see breaking change 5.
3. Upgrade the image or binary. Migrations 5024–5026 run at the first start if not yet applied.
4. After start, check:
   - the startup log `[isolation] deployment=…` line;
   - `GET /api/stats` → `tool_isolation`, `evidence_id_key`, `traffic_maintenance`;
   - if `evidence_id_key.state` is `missing` on an installation upgraded from v0.8.9m with evidence: create the key once
     as described in the README, "First start after upgrading from v0.8.9m: evidence public-ID key"
     (`POST /api/evidence/id-key/rotate`, `{"confirm":"rotate"}`, audited as `initialize`), then back up `./data`
     again *(MERGED #670 + #731 via #813 `2f67ed57`)*;
   - `GET /api/traffic/maintenance`;
   - the log for `[asm] legacy import: schedule=… refused` and `[asm] legacy protection: …` lines;
   - `GET /api/detection/status` → `validation.sigma_compiler_refused`, if the Sigma compiler is configured.
5. If physical traffic cleanup is pending, schedule a maintenance window.

## Rollback

- **The supported rollback is a restore of the pre-upgrade backup**: the full database dump into a freshly created
  database ([schema-upgrade.md](schema-upgrade.md), "Restores"), and the `data/` directory. Restore both from the same
  backup run *(MERGED #722 `e4b1abd6`)*. The procedure is the README, "Backups" → "Restoring a backup": `sudo scripts/restore.sh
  --existing <timestamp>` (or `--new-host` on a new host), described in [schema-upgrade.md](schema-upgrade.md),
  "Restores"; for the example deployment, its README, "Backups". In short: stop `artex`, `artex-runner` and this
  installation's task containers (`scripts/task-containers.sh stop`);
  back up the current state; `dropdb` and `createdb`, then restore the dump with `psql -v ON_ERROR_STOP=1`; move
  `data/` aside and extract the archive as root with `tar --numeric-owner -xzpf` (never into the existing `data/`);
  restore `./skills` if you archived it; **recreate** the containers (`docker compose up -d --force-recreate`), which
  gives a new `jwt.key` ("Sessions after a restore" below); check the `[schema] drift` line.
- **Same `POSTGRES_USER` for a restore** *(documentation MERGED #753 via #814 `3e2a826d`; Refs #714 C5)*. `scripts/backup.sh` dumps keep
  object ownership (`ALTER ... OWNER TO <user>` for every table, sequence, view and function). Restore into a stack with
  the `POSTGRES_USER` of the `.env` the backup was made with. With another user, the restore stops at
  `role "<old user>" does not exist` after `dropdb`; the recovery (a `NOLOGIN` role for the old owner, the restore
  again, then `REASSIGN OWNED` and `DROP ROLE`) is in #753.
- **Schema drift after a restore** *(MERGED #725 `e28c70a9`)*. Restoring the pre-upgrade (v0.8.9m) dump and starting
  v0.8.9m on it, or upgrading it again, logs `[schema] drift: none`. A database restored from a **v0.9.0m** dump (a
  backup taken after the upgrade) logs `[schema] drift: none` as well: PostgreSQL re-parses the CHECK
  `asm_api_response_declarations_description_check` with a different AND nesting, and the catalog hash now normalizes
  that nesting. Before #725 this showed as `changed constraint ...` after every restore. Re-verification by the #714
  gate (check D7b) on the RC SHA is still required.
- **Sessions after a restore** *(README "Restoring a backup" step 6 MERGED #722; the remaining README and
  example-deployment text MERGED #715 via batch #759 `4dfe3405`)*. The dump holds each
  account's `token_version`, and a session token is accepted while its version equals the stored one (7-day lifetime).
  If an older dump is restored into a container that kept its `jwt.key`, the restore undoes every revocation made
  after the dump: password changes and resets, forced admin passwords, disabled and deleted accounts. The old sessions
  of those accounts become valid again. **After restoring, recreate the container** (`docker compose up -d
  --force-recreate artex`). The new key it generates ends every session, so old tokens cannot be revived. (A restore
  also restores the database half of the session key from the dump, which alone cannot sign; the new `jwt.key` is what
  guarantees that the older sessions stay dead.) A binary
  install: remove `jwt.key` next to the binary, then restart.
- Migrations 5024–5026 are marked `downgrade-safe: yes`, but going back below 5026's producer switch is **not claimed
  as supported** ([schema-upgrade.md](schema-upgrade.md), "Going back below the producer switch"); its documented
  procedure is exercised only by the #714 gate (scenario A) *(MERGED #714 `ce67e023`)*. Starting v0.8.9m on the
  upgraded database without a restore is refused ("unknown migration applied") unless `ARTEX_SCHEMA_ALLOW_NEWER` is
  set; do not rely on that.
- A restored pre-upgrade `data/` directory brings back the unsanitized traffic stores and legacy files until the #670
  remediation runs again at the next v0.9.0m start, including one physical cleanup *(MERGED #670 via #813 `2f67ed57`)*. Rotate the
  affected proxy credentials regardless.
- **Rollback, then upgrade again, with a refused legacy import** *(MERGED #675 `3491156f`)*. Suppose v0.9.0m refused a truncated
  legacy schedule, which stays pending, and you then roll back to v0.8.9m. v0.8.9m imports that schedule as it always
  did: the cut runs become a counted skip. After the next upgrade the schedule is no longer pending; it carries a
  `runs_truncated > 0` marker. The owner's Q-R protection then keeps its legacy originals from retention, so nothing
  is deleted, but the refusal does not happen a second time. If you want the refusal, restore the pre-upgrade backup
  rather than downgrading the binary.
- **Not yet verified on the release candidate:** the restore-from-backup rollback. The reusable gate
  `scripts/upgrade-gate-v089m.sh` *(MERGED #714 `ce67e023`)* has four scenarios: (A) upgrade, guarded rollback and
  re-upgrade; (B) refusal of a truncated import; (C) a PostgreSQL restore drill using `scripts/backup.sh` and the
  documented restore command; (D) a data-volume restore drill with the real v0.8.9m and target servers
  (`backup.sh --with-data`, `data/` and database restore, v0.8.9m start on the restored installation, re-upgrade, and
  a restore of the target's own backup). A–C passed on a local integration probe; D ran on main `e545a554` and on a
  local merge of main with #670, where every D check that ran passed except D7b (the drift above, fixed by #725). None
  of this is release evidence. The gate must pass on the exact RC SHA, without `UPGRADE_GATE_ALLOW_NOT_RUN`, with at
  least the `MIN_UPGRADE_TESTS` value in `scripts/upgrade-gate.sh` at the RC SHA, which is never lowered (#559
  section B, #393).

## References

Tracker #559 · #673/#674 · #615/#677 · #556/#676 · #386/#675 · #656/#662/#670 · #657/#664 · #668/#671 · #658/#659 ·
#555/#661 · #663/#705 · #691/#694 · #239/#598/#711 · #610/#707/#712 · #393/#652/#666/#714/#722/#725/#813 · #715 ·
#717/#720 · #721/#723 · #553 · #689 · #672 · #678 · #647 · #728 · #729 · #600 · #741 · #736/#734 · #748/#750 ·
#747/#762/#770/#771 · #749 · #731 · #753 · #768/#769 · #426/#801/#815 · #794/#806/#805 · #797 ·
#772/#775/#783 · #773/#781 · #774/#784/#787 · #777/#782 · #780/#786 · #776 · #779
