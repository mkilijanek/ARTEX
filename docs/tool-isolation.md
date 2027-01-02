# Tool isolation

In the Docker image, every process that an agent starts (Bash, background tasks, `Monitor`, interactive shells, the
file tools, MCP stdio servers, custom command and script tools) runs as a separate unprivileged user, `artex-tool`
(uid/gid 30002). The server itself stays root. The server checks at every start that this works and reports the
result as the **tool isolation status** in its log, in each session's activity trace and as a banner in the web UI.

This page is the operator's reference: what the feature does, what each status and check means and what to do about
it, and what to set up when you do not use the shipped `docker-compose.yml`. The design is in
[adr/0006-agent-tools-run-as-a-separate-user.md](adr/0006-agent-tools-run-as-a-separate-user.md).

## Contents

- [What it does](#what-it-does)
- [The status](#the-status)
- [Deployment modes](#deployment-modes)
- [Checks and what to do](#checks-and-what-to-do)
- [Log lines](#log-lines)
- [Turning it off](#turning-it-off)
- [Custom Compose files](#custom-compose-files)
- [Running outside the official image](#running-outside-the-official-image)
- [Behind a reverse proxy](#behind-a-reverse-proxy)
- [Workspaces](#workspaces)
- [Limits](#limits)
- [Rollback](#rollback)

## What it does

### Users

| uid/gid | name | use |
|---|---|---|
| 30001 | `artex` | reserved, owns nothing |
| 30002 | `artex-tool` | every agent tool process; home `/home/artex-tool`, no login shell |
| 30003 | `artex-sandbox` | reserved, owns nothing |
| 30004 | `artex-mcp` | reserved, owns nothing |

On the host, workspaces of tasks and chat sessions are owned by uid 30002. Edit them on the host with `sudo`, or
through the web UI's workspace browser.

### How a tool process starts

The image puts a root-owned shim directory (`/usr/local/libexec/artex/shims`) first in the server's `PATH`. A shell
the SDK starts goes through these stages, each replacing the previous one:

1. `artex __astool` (root): builds a clean environment from a fixed allow-list, sets the process limit, and passes
   per-call variables in a root-only file instead of on the command line;
2. `setpriv`: changes to uid/gid 30002, clears supplementary groups, empties every capability set and sets
   `no_new_privs`;
3. `artex __toolenv` (uid 30002): applies the per-call variables;
4. the program.

The file tools (`Read`, `Write`, `Edit`, `MultiEdit`, `LS`, `Glob`, `Grep`) run in a short-lived `artex __toolfs`
process started the same way. A file-tool call that the helper cannot complete is a tool error; it never falls back
to running inside the server. The helper has 120 seconds and 16 MiB of output per call; `Read`, `Edit` and
`MultiEdit` refuse devices and files over 256 MiB.

The `__` subcommands are internal stages of the `artex` binary. Do not call them yourself, except
`__migrate-workspaces` (see [Workspaces](#workspaces)).

### What tools can and cannot reach

| Item | With isolation on |
|---|---|
| The server's signing key, configuration file, process environment, the `traffic` directory, the variables directory | not readable by tools (check C3) |
| Database | the bundled PostgreSQL has no network and is reached only through a Unix socket under `/run/artex-private` (root 0700), which tools cannot traverse (check C6). The database password is not readable by tools |
| Signal service `artex-signal` (only with `example-deployment/docker-compose.signal.yml`) | not reachable: `artex` shares no network with the service, and the server reaches it only through a Unix socket under `/run/artex-private` (root 0700), which tools cannot traverse (check C12). The service creates the socket with mode 0600 in its own 0700 directory, and the socket accepts only a send and a status request. The service's account data volume is mounted in the service only; never mount it in `artex`. See [Signal notifications](../example-deployment/README.md#signal-notifications-optional) |
| Targets and the recording proxy | reachable, as before |
| Global egress proxy (traffic capture off) | tools get a local forwarder, `http://127.0.0.1:8789`, in `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` (both cases). The forwarder adds the proxy's credentials itself, so tools see neither the proxy address nor its credentials |
| `ARTEX_USER_AGENT` | passed when the server has set it (only while the User-Agent switch resolves a value for API Recon); not a secret |
| Proxy variables that contain `@` in the server's environment | dropped before a tool starts |
| Workspaces (`<data>/tasks/<id>`, `<data>/sessions/<id>`) | owned by uid 30002, mode 0700 |
| Report export staging (`<data>/export-staging`) | root 0700, not readable by tools. Each export builds its files in its own `export-*` directory (0700, files 0600) and removes it when the request ends ([report-export.md](report-export.md)) |
| Other top-level directories of the data directory | `traffic`, `transcripts`, `evidence`, `archives`, `export-staging`: root 0700. `spill`, `drafts`, `noa`, `tasks`, `sessions`: root 0711 (search only) |
| `/tmp`, `/dev/shm`, `/home/artex-tool` | writable |
| Capabilities, raw sockets | none: `nmap -sS`, `-sU` and `-O` and packet capture do not work in this release; `nmap -sT` and `ping` (ICMP datagram sockets) do |

**Egress forwarder.** It listens on `127.0.0.1:8789` inside the container (loopback only, not published by Compose).
Change the address with the server flag `-egress <host:port>` (the host must be a loopback address). `-egress ""`
turns it off: with a global egress proxy set, tools are still pointed at `http://127.0.0.1:8789`, so their egress
through the proxy fails; the log says `[egress] forwarder disabled (-egress is empty): tools have no route through a
global egress proxy`, and the status does not change (no E1). It is a plain forward proxy (HTTP requests with an absolute URL, and `CONNECT`), with no TLS
interception and no recording, and it reads the global proxy setting on every connection, so a change applies without
a restart. It supports `http://`, `https://` and `socks5://` upstream proxies. **It never connects directly:** while
no global egress proxy is configured it answers `502` (`egress forwarder: no egress proxy is configured`) and logs
that at most once a minute. With traffic capture on, tools use the recording proxy as before. WebFetch and WebSearch
run inside the server and keep using the global proxy directly. The browser MCP server gets the forwarder address too.

**CA certificate for tools.** With traffic capture on, `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`,
`GIT_SSL_CAINFO` and `NODE_EXTRA_CA_CERTS` point at `<data>/public/traffic-ca-cert.pem`, a copy the server writes at
start (root, 0644).

**Process limit.** Tool processes have `RLIMIT_NPROC` 4096 (soft and hard). The kernel counts every process of uid
30002 together, so all running tools share these 4096. The shipped Compose file also sets `pids_limit: 8192` for the
whole `artex` container.

**When tool processes are ended.** At server start, at a graceful stop (the server waits up to 5 seconds for running
sessions first), and whenever no agent session holds a tool process (the idle sweep). MCP stdio servers are started
per run, so the idle sweep does not need them to reconnect.

**Pause and Stop of a task with `ARTEX_SANDBOX=off` (#940).** Every tool shell of a task (planner, workers, main
agent) starts with one extra supplementary group, gid `1000000000 + <task id>` (`2000000000 + <retest id>` is
reserved for retests). The root stage adds it through `setpriv --groups`; it owns no file and grants nothing. The
tool user has no capabilities, so it cannot drop the group, and the group stays with `setsid`, `nohup`, `env -i`,
double forks and re-parenting. Pause, delete and Stop run `artex __killtask <gid>` through the drop chain: it sends
SIGTERM to the tool user's processes that carry the group, waits up to 2 seconds, then runs all its SIGKILL rounds
(an empty scan does not end them) and a last double scan. This takes at least 2 seconds per stop. Other tasks'
processes are not touched. A second pause of an already paused task runs the kill again; pauses that
arrive while a kill of the task runs share the next one. A pause that cannot be saved still runs its kill and returns
its outcome with the error. An internal error in a bulk pause is reported on that task as an error
(`not_confirmed`).

Order of the kills. A pause persists the task as paused first and runs the kill after it, outside the lifecycle lock; a
bulk pause runs up to 8 at once. At server start every paused task is put behind its pause barrier before the server
listens, and the reload kills (up to 8 at once) run while it already serves requests; each outcome appears on the
task's activity when its kill returns. A resume does not repeat the kill of the pause, and it admits nothing while a
kill of the task is owed or running: it waits for it first. A failure (for example an unreadable `/proc`) or processes left after the last round are
logged (`[sandbox] off mode: end the tool processes of task ...`) and recorded on the task's activity. With
`ARTEX_SANDBOX=required` the runner ends the task's worker container instead.

What a task-bound run may start with `ARTEX_SANDBOX=off`: since #794 a run bound to a task (its worker, planner and
main agent, and every finding retest) is **not offered any tool that starts a process on the server**: Bash, the
interactive shell, the SDK's background tools (Monitor, TaskOutput, TaskStop, TaskList), command and script custom
tools and stdio MCP servers are withheld at session assembly and refused again per call. Such a run therefore starts
no process at all outside `ARTEX_SANDBOX=required`, so the group above is defence in depth: it covers the day that
restriction is relaxed, and `TestOffModeTaskBoundSessionHoldsNoProcessTool` fails if a process tool is offered to a
task-bound run again. In other words, these other process kinds are covered **by refusal**, not by the kill, and
because Bash is refused too, the per-task group is not used by any process in production today. There is also **no
spawn barrier**: nothing stops a run that is still unwinding from starting a process after the scan. MCP stdio servers and custom script tools are not given the group (their root stage starts with
the server's environment, not the task's) and must not be given to a task-bound run without adding it.

**What Pause, Stop, delete and archive report.** There is **no `confirmed` state** with `ARTEX_SANDBOX=off`. The
`/proc` walk is not atomic: a chain that forks and lets the parent exit can be missed by every scan while it keeps
running, and only an atomic mechanism (for example a cgroup per task, not implemented) could confirm a stop.

| state | meaning |
|---|---|
| `none_found` | the last two scans found no process of the task. Best effort, **not a confirmation** |
| `not_confirmed` | anything else: processes were seen after the last round, the scan or the helper failed or timed out, or check C13 failed (rootless, userns-remap). The task is still paused |

In `ARTEX_SANDBOX=required` mode the runner ends the worker container and no `tool_stop` is reported.

Where the outcome appears:

- every stop: the server log (`[sandbox] off mode: tool processes of task ...`);
- pause: `tool_stop.state` / `tool_stop.detail` in `POST /api/tasks/{id}/control` and per item in
  `POST /api/tasks/control/batch`, the chat bridge and orchestrator replies, the web UI, and the task's activity (an error
  row when `not_confirmed`);
- delete: `tool_stop` in the response, and the audit log;
- archive (a background job): a warning on the archive job (`GET /api/task-archives`), and the audit log.

The **evidence record is the server log**: one `[sandbox] [audit] task tool stop` line per delete or archive. The
`task_tool_stop_audit` setting is only a supplement to it: a copy of the last 200 entries, so that an outcome outlives
the task's activity in the database. A bulk delete or archive of more than 200 tasks evicts its own entries there, a
stored value that cannot be read is replaced, and no API returns it. Keep the server log.

Processes started by a version without the per-task group (before an upgrade), if the deployment keeps them alive
across a server restart, carry no group and are not found.

**Rootless engines and `userns-remap` (check C13).** The task groups (gid 1000000000-2999999999) are not mapped there.
A tagged tool shell then fails at `setpriv` and never runs without its group (fail closed); the isolation status carries a
C13 warning (it does not degrade the status: that would refuse the tools of every session, not only the task shells),
and Pause and Stop report `not_confirmed` with that reason. Run the container without a
user namespace remap (the shipped Compose file does).

With tool isolation off (`unavailable` or `disabled`; tools then run only in administrator sessions of the LAB mode),
tools run as the server user and carry no group. Pause and Stop are then weaker still: they end the server user's
processes whose environment still holds `ARTEX_TOOL_TASK=<task id>`. A process started with a cleared environment
(`env -i`), or one whose environment the server cannot read, keeps running; the latter is reported.

**MCP stdio servers** run as uid 30002 in `/home/artex-tool/mcp/<name>`. For a `stdio` row, environment names that
are not plain variable names, or that start with `LD_`, `GCONV_`, `GLIBC_`, `MALLOC_`, `PYTHON`, `PERL5`, `RUBY` or
`GIT_`, or that are `NODE_OPTIONS`, `BASH_ENV`, `ENV`, `PATH`, `HOME`, `IFS`, `SHELL` or `TMPDIR`, are refused when
saved (`denied variable name <KEY>`, HTTP 400 from the API) and when spawned (log
`[mcp] refused server <name>: denied variable name <KEY>`). `http` and `sse` rows use the same field for request
headers and are not affected.

**Platform tools need a human.** When an agent calls `create_skill`, `update_skill_file`, `create_custom_tool`,
`update_custom_tool`, `create_mcp` or `update_mcp`, the call waits on the **Approval Records** page for an operator.
The AI judge and the intercept rules are never consulted for them; a rejection, a timeout or an error writes nothing.
The record shows the content to be written. For MCP rows, environment values are shown except secrets: a value is
masked when a whole word of its key (split at `_`, `-`, `.` and at a lower-to-upper case change) is `TOKEN`, `SECRET`,
`PASSWORD`, `PASSWD`, `PWD`, `APIKEY`, `CREDENTIAL`, `CREDENTIALS`, `COOKIE`, `BEARER`, `DSN`, `PRIVATE` or
`AUTHORIZATION`, or when `KEY` is the last word or follows `API`, `ACCESS`, `SECRET`, `PRIVATE`, `SIGNING`,
`ENCRYPTION`, `CLIENT` or `AUTH`. In URLs (values and the row's `url`), a userinfo password and query parameters whose
name contains `token`, `key`, `secret`, `sig`, `signature`, `password`, `auth` or `code` are masked.

**Skills** are loaded from a snapshot that the server copies from the skills directory without following links:
`/var/lib/artex/skills/<generation>` in the image (root 0755), `<data>/.skills-snapshot` for binary installs. Symbolic
links, devices, FIFOs and sockets in the skills tree are skipped and logged (`[skills] refused non-regular entry
<path>`). If the skills cannot be loaded for an agent that has skills, that agent's run gets no MCP tools, and status
entry S13 is raised.

**Script tools** write their script to `<data>/spill/scripts/` (removed after the run) and run the interpreter as the
tool user in the workspace. **`ask_operator`** accepts an image only as a regular file with one name, at most 10 MB,
inside the task's working directory or the browser MCP server's directory `/home/artex-tool/mcp/browser`.

**Spill files** (long tool output) are under `<data>/spill/<kind>/<session>`; directories untouched for 7 days are
removed at the next server start.

## The status

| Status | Meaning | Tools run as |
|---|---|---|
| `enforced` | isolation works and every check passed. The shipped image with its default settings | uid 30002 |
| `degraded` | isolation works, but a check failed: something tools should not reach is reachable, a probe could not run, the host lacks link protection, or a server part failed. The reason names the check | uid 30002 |
| `unavailable` | the platform cannot change users (P1-P4 below): binary installs, `cap_drop: ALL`, no `setpriv` | **the server's own user, with its access** |
| `disabled` | `ARTEX_TOOL_ISOLATION=off` | **the server's own user, with its access** |

Only the platform preconditions P1-P5 switch isolation off. A check that runs a tool process (C1-C12) can only move the
status from `enforced` to `degraded`.

**What runs in each status is the deployment mode** (next section, #673). With isolation `unavailable` or `disabled`,
agent sessions that hold tools are refused unless the operator declared the trusted administrator LAB mode; with any
status other than `enforced`, analyst accounts are read-only. A session start also fails, with
`[workspace] session start refused: ...`, when its workspace cannot be created or handed to the tool user, for example
with a reduced capability set or a link where a workspace directory belongs. The status is reported:

- **Server log:** `[isolation] status=<status> tool_uid=<30002|none>` at every start. For any status other than
  `enforced`, a block of `[isolation] WARNING` lines follows; it is repeated every 6 hours.
- **Every session start:** `[isolation] WARNING session <kind>/<id>: <reason>` in the log and an error entry in the
  session's activity trace (task and chat views).
- **Web UI:** a banner above every page.
  - `unavailable` and `disabled`: red, cannot be dismissed;
  - `degraded`: red, can be collapsed for the browser session;
  - `enforced` with warnings (C7, C8 or C9 whose probe ran and connected): a yellow notice that can be dismissed;
  - the page reads the status every 60 seconds and when the window gets focus. After 2 failed reads in a row it shows
    "Tool isolation status is unknown".
- **API:** `GET /api/stats` (authenticated) returns
  `tool_isolation: {status, reason, warnings, deployment, multi_user_supported, lab_mode}`. `GET /api/health` is
  public and does not carry the status or the mode: it would tell anyone how the server is protected.

The self-check runs once, at start. After fixing the cause of a C1-C9, C11, S13 or E1 entry, **restart the server**
(`docker compose restart artex`). Two entries can change without a restart: C10 clears by itself, and C12 is re-run
on its own (see C12 below).

## Deployment modes

Documentation alone does not keep agents away from other accounts' data when tools run without verified isolation
(owner decisions on #673, final matrix of 2026-12-26). One centralized check, `sandbox.Authorize`, decides who may
hold **execution-capable tools**. It is enforced in the server, not in the UI:

| Isolation | `ARTEX_INSECURE_ADMIN_LAB` | Mode (`deployment`) | Administrator | Analyst | Automatic work (no initiator) | Supported as multi-user |
|---|---|---|---|---|---|---|
| `enforced` | ignored | `multi_user` | allow | allow (RBAC) | allow | **yes** |
| `degraded` | unset | `restricted` | deny | deny | deny | no |
| `degraded` | `1` | `admin_lab` | allow, flagged | deny | deny | **no** |
| `unavailable`, `disabled` | unset | `restricted` | deny | deny | deny | no |
| `unavailable`, `disabled` | `1` | `admin_lab` | allow, flagged | deny | deny | **no** |
| `inactive`, unknown, failed | any | `restricted` / `inactive` | deny | deny | deny | no |

- **Initiator.** Every authenticated request carries its account's role as the initiator (`classGate`). It travels
  with a conversation turn, a main-agent turn and a message to a worker that the request starts. Work that no request
  started has **no initiator**: resumed task workers, planner rounds, new intents, retests, scheduled conversation
  turns, chat-bridge messages and the start-up MCP discovery. Tasks have no owner, so the LAB mode never lends such
  work the administrator's authority: it gets no tools unless isolation is `enforced`.
- **Where the check runs.**
  - At agent session creation (`agent/session_guard.go`, `newSession`), for every session that holds a tool, a
    deferred tool, the SDK's skills or its background tools. A refused session gets no tool; the error
    `execution_not_isolated: ...` goes to the log (`[isolation] session <kind>/<id> refused: ...`) and to the
    session's activity trace, and the turn fails with it.
  - Again before **every tool call** (`guardHooks.PreToolUse`). When the status drops at run time (C10, C12, E1),
    running sessions lose their tools at their next call (`[isolation] session ... tool <name> refused`), and the tool
    user's processes are ended (`[isolation] tools refused after a status change: tool processes killed`, at most once
    a minute from this path).
  - On the **status transition** itself: when the status leaves `enforced`, the tool user's processes are ended at
    once, whether or not any session makes another tool call, so a background process (`nohup`, `&`) that a session
    started while isolation was enforced does not outlive the change (`[isolation] tool isolation left enforced (now
    <status>): tool processes killed`). This sweep is not rate limited; it runs once per exit from `enforced`. All tool
    processes run as the one tool user, so it also ends the processes of an administrator's LAB session.
  - At every stdio MCP spawn (`connectStdioMCP`: start-up discovery, the administrator's discover, ScopeSentry setup,
    and MCP tools of a session).
  - In `POST /api/tools/custom/test`, which runs a custom tool's command outside any session (`403 execution_not_isolated`).
- **Analysts read-only.** While the status is not `enforced`, every write of the `any` route class by an account
  below administrator answers `403 isolation_not_enforced` and is logged as `[authz] denied ... reason=isolation_not_enforced`.
  Only `POST /api/auth/change-password` is exempt. Reads keep working.
- **Trusted administrator LAB mode.** `ARTEX_INSECURE_ADMIN_LAB=1` in the server environment (exactly `1`, no spaces;
  read at start; never set automatically) is the operator's statement that this server is a trusted,
  single-administrator lab. It never overrides RBAC, the network (egress, target) policy or the tool policy
  (capability profiles, approvals, interception): it only lets the administrator's own sessions hold tools while
  isolation is not verified. The start-up log, every such session's activity trace and `[isolation] WARNING session`
  log line, `/api/stats` (`deployment: admin_lab`, `lab_mode: true`, `multi_user_supported: false`) and the web banner
  say that this is **not a secure multi-user deployment and is not supported as one**.
- **LAB does not isolate tools from the server's secrets or privileges.** Whether LAB is selected by this flag or by
  `ARTEX_SANDBOX=off` ([ADR 0016](adr/0016-isolated-execution-threat-model.md)), tools running in LAB can read the
  Compose secrets that are present in the environment of PID 1 / `start.sh`, and tools running as root are not
  contained: LAB is not a protection against tools running as root. Passing secrets as files instead of environment
  variables is tracked as a separate issue after v0.9.0m.
- **Not a fix.** Running tools as a second user without root (rootless isolation) needs a change of architecture and
  is deferred; the supported multi-user deployment is the official image with its default settings (`enforced`).
- **`ARTEX_ALLOW_ANALYSTS_WITHOUT_ISOLATION` is deprecated** (a warning at start; removal in #689). It only allows
  creating analyst accounts; they get no tools and are read-only until isolation is enforced.
- **Server-native operations vs agent tool execution** (owner decision Q1 on #673, 2026-12-26). The isolation matrix
  governs *agent tool execution*: any tool that can start a process, read or write files, or load tools at run time
  (shell, file, background, interactive, MCP, custom tools, skills). Reviewed *server-native operations* are code-owned
  tools that run inside the server process. Each one starts no external process, has no arbitrary filesystem access or
  command execution, keeps every authorization, scope, exclusion and network policy, and cannot gain tools at run time.
  They are not tool execution and run in every isolation state.
  - Today these are the finding detector's six tools and the ASM agent's thirteen tools. Their allow lists are pinned
    (`server/detection_agent.go` `detectorToolNames`, `server/asm_agent.go` `asmToolNames`) and equal the registry
    `serverNativeTools` in `agent/capability.go` (test `TestServerNativeRegistryIsThePinnedProfiles`).
  - The registry fails closed: a restricted session that holds any name outside it is execution-capable and goes
    through the matrix like every other session. A call of any name outside a restricted session's allow list (`Bash`,
    `Read`, an MCP tool) is refused in `PreToolUse` in every isolation state. The restricted profile also refuses skills,
    deferred (MCP) tools, background tools, WebFetch, WebSearch, memory and unlock sets
    (`checkRestrictedOptions`), and the tool list is rebuilt from code on every turn, so a binding cannot add a tool.
  - ASM tools open network connections (DNS, CT, whois, a TCP connect scan, TLS and HTTP probes) from the server
    process; the exception changes none of their scope, exclusion, rate or window checks
    (`TestASMScopeHoldsWithoutEnforcedIsolation`).
  - The tool files of both agents import no `os/exec` or `plugin` and call no process-starting function
    (`TestServerNativeToolFilesStartNoProcess`).
  - **The detector's Sigma compilation is not server-native.** `run_detection_query` and `record_detection_rule`
    validate a rule through `detectvalidate`, whose `ExecCompiler` starts the operator's configured compiler as the
    server user with the rule text the model wrote on its standard input. That is an external process with
    model-controlled input, so it is outside the exception: it is gated separately and refused unless isolation is
    `enforced` (#677, which must be merged, together with #615, before the exception of #674 holds). This is the one
    process path the detector reaches (the architecture test pins its single call site).
  - Any tool outside the registry, and any change that would make one of these tools start a process, read files or
    widen a scope, is subject to the matrix and needs a new review.
- **Other execution paths, outside agent tools.** The Sigma compiler of detection validation (`detectvalidate`, runs
  the configured compiler as the server user; the command is administrator-configured, its input is the rule text,
  which the detector's model writes; gated by #677 as above) and the Signal sidecar (`signalsidecar`, runs `signal-cli`
  in its own container, no model or analyst input as a command) start processes too.
- **Kata contract.** With `ARTEX_SANDBOX=required` the shell runs in the task's guest
  (`docs/adr/0016-isolated-execution-threat-model.md`), but the file tools still run on the panel (E4 of ADR 0016),
  so the same check applies: guest execution does not replace verified panel isolation. Stdio MCP servers are not
  started at all in that mode. The official image runs with isolation `enforced` in both modes.
- **Upgrade note.** Binary installs, non-root or `cap_drop: ALL` containers, `ARTEX_TOOL_ISOLATION=off` and hosts whose
  status is `degraded` used to run agents with a warning. They now refuse execution-capable tools until isolation is
  enforced, or, for an administrator's own sessions only, until the operator sets `ARTEX_INSECURE_ADMIN_LAB=1`. Task
  workers and planner rounds get no tools in the LAB mode. A task that runs into the refusal is not damaged and does
  not retry in a loop: each refused worker intent is marked `blocked` (rerun it with "Rerun blocked" once the server
  runs in a mode that allows it), and a refused planner round only logs `[planner] task ... planning error` until the
  next round.

## Checks and what to do

### Platform preconditions (read by the server; no tool process involved)

| Id | Fails when | Status | What to do |
|---|---|---|---|
| P1 | the server does not run as root | `unavailable` | run the official image as root (its default). A container started with `--user` or Kubernetes `runAsNonRoot` with a non-zero user exits at start, as in earlier releases |
| P2 | `CAP_SETUID`, `CAP_SETGID` or `CAP_SETPCAP` is missing from the server's effective set | `unavailable` | keep Docker's default capability set (remove `cap_drop: ALL`). Adding back only these three is **not enough**: P2 then passes, but the server also changes the owner and mode of each new workspace (`CAP_CHOWN`, then `CAP_FOWNER` for the mode of a directory it no longer owns) and must enter the tool user's 0700 directories (`CAP_DAC_OVERRIDE`); without them every session start fails with `[workspace] session start refused: ...` |
| P3 | `/usr/bin/setpriv` is missing, not a root-owned regular file, writable by group or others, or not executable | `unavailable` | use the official image (`setpriv` comes from util-linux) |
| P4 | `/app/artex` is not a static executable, or the shim directory or `bash` shim is not root-owned and closed to others | `unavailable` | build the image from the shipped `Dockerfile`; do not mount anything over `/app/artex` or `/usr/local/libexec/artex` |
| P5 | `ARTEX_TOOL_ISOLATION=off` is set | `disabled` | remove the override |

### Self-check (a shell started exactly as a session starts one, run as the tool user)

| Id | Fails when | Status | What to do |
|---|---|---|---|
| C1 | the tool shell is not the dropped one: wrong uid, gid or groups, a capability left, `no_new_privs` not set, an environment name outside the allow-list, or the shell could not run | `degraded` | read the detail in the log. Usually an image that differs from the shipped `Dockerfile`; rebuild it |
| C2 | the tool uid is not 30002, or equals the server's uid | `degraded` | as C1 |
| C3 | tools can read one of: the environment of process 1 or of the server, the signing key, the configuration file, the `traffic` directory, the variables directory, or a top-level entry of the data directory that is a symbolic link | `degraded` | check the `[isolation] permissions:` lines in the log. Remove symbolic links at the top of the data directory; do not mount the key or configuration file with modes the server cannot close |
| C4 | a fresh tool-owned directory under `<data>/tasks` cannot be created or written | `degraded` | free disk space; make sure the data volume is writable and accepts `chown` (some Docker Desktop and rootless setups do not; not tested) |
| C5 | the skills directory is writable by the tool user | `degraded` | on the host, make `./skills` not writable for uid 30002 (for example owned by your user, mode 0755) |
| C6 | the database socket accepts a connection from the tool user, or the probe could not run | `degraded` | mount the socket volume only under `/run/artex-private` (the image makes it root 0700), as the shipped Compose file does |
| C7 | the database's TCP endpoint accepts a connection from tools (custom Compose files, external PostgreSQL) | warning; `degraded` if the probe could not run | switch to the socket layout of the shipped Compose file, or restrict the database with `pg_hba.conf` and a firewall. Tools still cannot read the password |
| C8 | `/var/run/docker.sock` exists in the container and accepts a connection | warning; `degraded` if the probe could not run | remove the Docker socket mount |
| C9 | the cloud metadata address `169.254.169.254:80` is reachable | warning; `degraded` if the probe could not run | block that address for containers in the host firewall |
| C10 | tool processes are still running after the kill at start, or a cleanup of tool processes failed | `degraded`; cleared automatically once none are left | the server kills again every few seconds while no session needs tools. If it persists, restart the container |
| C11 | `fs.protected_hardlinks` or `fs.protected_symlinks` is not `1` on the host, or cannot be read | `degraded` | on the host: `sudo sysctl -w fs.protected_hardlinks=1 fs.protected_symlinks=1`, and persist both in `/etc/sysctl.d/`. Most distributions already set them |
| C12 | only when `ARTEX_SIGNAL_API` is set. The Signal service socket is absent or not a socket (`not verified: socket absent`); the tool user can connect to it (`tool user can connect to <path>`); the tool user can list the directory that holds it (`tool user can list <dir>, which holds <path>`); or the probe proved nothing (`... could not be verified`; this includes a socket file that refuses the connection because nothing listens on it) | `degraded` | "socket absent" at start: the service had not opened its socket yet; it clears at the next C12 re-run once the socket exists (every 15 seconds for about an hour, see below). Any other C12: follow the incident runbook, [Incident: isolation check C12 appeared](../example-deployment/README.md#incident-isolation-check-c12-appeared). Mount the socket volume only under `/run/artex-private`, as `docker-compose.signal.yml` does |
| C13 | only with `ARTEX_SANDBOX=off`. The per-task groups (gid 1000000000-2999999999) are not mapped in the container's user namespace (rootless engines and `userns-remap` usually map only 0-65535), or `/proc/self/gid_map` cannot be read | a warning in the isolation status (the status stays `enforced`) | run the container without a user namespace remap, as the shipped Compose file does. While C13 fails, a task's tool shell cannot start (setpriv refuses the group); it never starts without the group, and Pause and Stop report `not_confirmed` |

C7-C9 are warnings when their probe ran and connected; the status stays `enforced` and the UI shows the yellow notice.
When a probe cannot run (`python3`, `timeout` or `bash` missing) or gives no answer, the check degrades: it proved
nothing.

**C12 in detail.** The server (root) first looks at the path from `ARTEX_SIGNAL_API`; when no socket is there, C12 is
`not verified: socket absent` and no tool shell runs. Otherwise a tool shell tries to connect to the socket and to list
its directory. Passing means both were refused. C12 is the only check that runs again after start, alone:

- every 15 seconds while its result is `not verified: ...` (usually because the Signal service had not created its
  socket yet when the server started), for at most 240 re-runs, about an hour. It stops as soon as C12 passes or has
  a real result. After that hour, only the two triggers below re-run it;
- after the first successful Signal send, in the background, for at most 2 minutes. When that re-run cannot take
  place (for example it timed out waiting for the tool shell), the log shows
  `[notify] signal: isolation recheck skipped: <error>` and the next successful send tries again;
- on every test of a Signal channel that gets as far as the send (System, Notifications, "Send test message", or
  `POST /api/notify/channels/{id}/test`), whatever the send's outcome, for at most 30 seconds. A test that fails
  validation first (an invalid recipient, `ARTEX_SIGNAL_API` missing or invalid, or a sender problem: no linked or
  confirmed account, or the service not connected) answers 400 and does not re-run C12.

When the result of a re-run differs from the previous one, the server logs `[isolation] status=...` again (with the
warning block when the status is not `enforced`). With the shipped override, `artex` does not wait for the service,
so `socket absent` is normal for the first seconds after a start (the service opens its socket only once the
database has confirmed password authentication) and clears through the 15-second re-runs; it stays when the service
is stopped or keeps failing.

### Status entries raised after start

| Id | Raised when | What to do |
|---|---|---|
| S13 | the skill snapshot cannot be set up at start (`skills will not load (...)`), or a run cannot load the skills of an agent that has skills (`skills cannot be loaded (...): agents with skills get no MCP tools`) | check the `[skills]` lines in the log, the free space and that `/var/lib/artex/skills` is writable by root; restart |
| E1 | the egress forwarder cannot listen at start (`the egress forwarder is not running (...)`) or stops (`the egress forwarder stopped (...)`); tools then cannot use the global egress proxy | check the `[egress]` lines; free the port or fix `-egress`; restart |

Both make the status `degraded` and stay until the server restarts.

## Log lines

| Line | Meaning |
|---|---|
| `[isolation] status=enforced tool_uid=30002` | the start-up result |
| `[isolation] cleanup: no tool process left` / `cleanup: N tool processes survived the kill` | the kill at start |
| `[isolation] warning <id>: <detail>` | with status `enforced`: a check that only warns (C7, C8 or C9 whose probe ran and connected) |
| `[isolation] WARNING ...` | the warning block; repeated every 6 hours while the status is not `enforced` |
| `[isolation] WARNING session <kind>/<id>: ...` | a session started while the status is not `enforced` |
| `[isolation] deployment=<mode> multi_user_supported=<bool> lab=<bool>` | the deployment mode, at start and with every warning block; followed by a `WARNING` line for every mode but `multi_user` |
| `[isolation] session <kind>/<id> refused: execution_not_isolated: ...` | an agent session with tools refused in the `restricted` mode |
| `[authz] denied route=... reason=isolation_not_enforced isolation=<status>` | an analyst write refused while the status is not `enforced` |
| `[isolation] N leftover tool processes; killing again every few seconds` / `leftover tool processes are gone` | C10 |
| `[isolation] idle sweep failed: ...; trying again every few seconds` | a failed cleanup (at most once a minute; C10) |
| `[isolation] idle sweep skipped: N leases held for > 1 h` | sessions have held tool processes for more than an hour |
| `[isolation] permissions: ...` | an entry the permission step could not close (see C3) |
| `[isolation] C12 re-run skipped: ...` | a C12 re-run did not run: it could not take the lease that every tool process holds (see C12) |
| `[notify] signal: isolation recheck skipped: ...` | a C12 re-run after a Signal send or test did not run; after a send, the next successful send tries again |
| `[isolation] stop: no tool process left` | graceful stop |
| `[toolfs] <tool>: <reason>` | a file tool failed in its helper |
| `[mcp] refused server <name>: denied variable name <KEY>` | an MCP stdio row was not started |
| `[skills] refused non-regular entry <path>` | a link or special file in the skills tree was skipped |
| `[egress] forwarder on 127.0.0.1:8789: ...` | the forwarder is listening |
| `[egress] refused a request: no egress proxy is configured; ...` | a tool used the forwarder while no global proxy is set |
| `[workspace] session start refused: ...` | a session's workspace could not be created or handed to the tool user; that session does not start |
| `[workspace] ...` | ownership hand-over of a workspace (see [Workspaces](#workspaces)) |
| `[auth] ignored a legacy key file in the data directory` | a `jwt.key` left in the data directory by an older release was renamed `jwt.key.ignored-<unix>` and is not used |

## Turning it off

```bash
# .env
ARTEX_TOOL_ISOLATION=off
```

Then `docker compose up -d`. Only `off` changes anything (an empty value means unset). It is read from the
environment only; there is no setting in the UI. The mode is then `restricted`: agent sessions with tools are refused
and analysts are read-only, unless you also set `ARTEX_INSECURE_ADMIN_LAB=1` for a trusted single-administrator lab
(see [Deployment modes](#deployment-modes)); tools then run as the server's user, and every start, session and page
shows the warnings. The other changes of this release (socket-only database, workspace API, archives, login
throttling, platform-tool approval, MCP name checks) stay.

## Custom Compose files

If you run your own Compose file, carry over these parts of the shipped `docker-compose.yml`:

```yaml
services:
  postgres:
    network_mode: "none"
    command: ["postgres", "-c", "listen_addresses="]
    environment:
      POSTGRES_INITDB_ARGS: "--auth-local=scram-sha-256 --auth-host=scram-sha-256"   # new volumes only
    volumes:
      - pgdata:/var/lib/postgresql/data
      - pgsock:/var/run/postgresql:z
  artex:
    init: true
    pids_limit: 8192
    environment:
      ARTEX_PG_DSN: postgres://${POSTGRES_USER:-artex}:${POSTGRES_PASSWORD}@/${POSTGRES_DB:-artex}?host=/run/artex-private/postgres&sslmode=disable
    volumes:
      - pgsock:/run/artex-private/postgres:z
volumes:
  pgdata:
  pgsock:
```

- **Capabilities:** keep Docker's default set. With `cap_drop: ALL` the status becomes `unavailable` (P2); adding back only `SETUID`, `SETGID` and `SETPCAP` makes session starts fail (see P2).
- **User:** run the `artex` service as root (the default). Do not set `user:`.
- **`init: true`:** Docker's init as PID 1 collects ended tool processes. Without it, `start.sh` as PID 1 does the
  same while it waits for the server.
- **`pids_limit: 8192`:** an upper bound for the whole container; tool processes are held at 4096 on their own.
- **`:z`** on both socket mounts matters on hosts with SELinux enforcing; elsewhere it does nothing.
- **Database over TCP** (an external PostgreSQL, or a Compose file that keeps the network): it keeps working; the
  self-check warns (C7). Tools cannot read the password.
- **The skills mount** (`./skills:/app/skills`) must not be writable by uid 30002 (C5).
- Do not mount the Docker socket (C8).
- **Signal service:** mount its socket volume only under `/run/artex-private` (C12), keep `artex` off every network
  the service is on, and never mount the service's data volume in `artex`. Copy the layout of
  `example-deployment/docker-compose.signal.yml`.

## Running outside the official image

- **Binary installs** (`./start.sh`, `start.bat`, `install.sh` option 2, `update.sh` option 2): the server runs as
  your login user and cannot change users, so the status is `unavailable`. Agent tools run as your login user and can
  read what it can read, including this server's configuration, its database and your home directory. `install.sh`
  and `update.sh` print this. Agent sessions with tools are therefore refused unless `ARTEX_INSECURE_ADMIN_LAB=1` is
  set, which is only for a trusted single-administrator lab ([Deployment modes](#deployment-modes)). Use the Docker
  image when you need tools separated from the server or more than one account.
- **Kubernetes or `docker run`:** run the container as root with Docker's default capabilities, and mount the
  database socket under `/run/artex-private/postgres`. Without an init process, `start.sh` as PID 1 collects ended
  processes. `runAsNonRoot` with a non-zero user exits at start, as in earlier releases.
- **Other OS images or a modified `Dockerfile`:** the image must keep the users 30001-30004, `/home/artex-tool`
  (30002, 0700), `/run/artex-private` and `/run/artex-private/vars` (root 0700), `/run/artex-tmp` (root 0711), the
  shim directory, a static `/app/artex` and `/usr/bin/setpriv`. P3, P4 and C1 report what is missing.
- **arm64, Docker Desktop and rootless Docker or Podman** have not been tested.

## Behind a reverse proxy

The login throttle keys on the address the connection comes from and never reads `X-Forwarded-For`. Behind a reverse
proxy, or when clients reach the server through the Docker gateway, **all clients share one source**: repeated wrong
passwords from any of them lock all of them out for a while, and concurrent logins without a device cookie whose password comparisons
overlap beyond the source's remaining failures (5 when none failed) can briefly get `429`. Login and change-password
bodies are limited to 64 KiB (`413`) and must arrive within 10 seconds (`400`, connection closed); neither counts as a
failure. A browser that logged in successfully before carries the
`artex_device` cookie and is counted on its own. Details: the README, "Login throttling".

## Workspaces

Workspaces are created owned by uid 30002, mode 0700. Content written by an older release (owned by root) is handed
to uid 30002 at the first session start of that workspace:

- nothing is followed: links are changed as links, and a file with more than one name (a hard link) is left alone and
  logged (`[workspace] ...: left alone, it has N names: ...`);
- set-id bits are cleared by the kernel;
- each session start hands over at most 200,000 entries or works 10 seconds; the rest is done at the next session
  start (`[workspace] ...: stopped at the limit ...`);
- a root-only stamp, `<data>/.isolation/workspaces`, lets later walks skip unchanged subtrees. It is safe to delete:
  the next walk is a full one.

To finish a large workspace in one go, with the server stopped:

```bash
docker compose stop artex
docker compose run --rm --no-deps --entrypoint /app/artex artex __migrate-workspaces            # every task and chat session
docker compose run --rm --no-deps --entrypoint /app/artex artex __migrate-workspaces --task 42  # one task
docker compose start artex
```

Options: `--data DIR` (default: `data` next to the binary, `/app/data` in the image) and `--task ID` (a number; a
non-numeric id exits `1`; an id without a workspace prints `0 workspaces done` and exits `0`). It prints
`[migrate-workspaces] N workspaces done, ...`. Exit codes: `0` done; `1` failed, a workspace was refused or not
finished, or not run as root; `2` usage; `3` a server is running against the data directory (it holds
`<data>/.isolation/server.lock`).

**Workspace API** (`/api/workspace/*`, the UI's file browser). Every path is opened one component at a time without
following links:

- a symbolic link, or a path through one, answers `400 invalid path`; deleting a link removes the link itself;
- a file with more than one name answers `400 invalid path` for read, download and write: such a file cannot be viewed
  or overwritten through the API;
- a FIFO, device or socket answers `400` for list, read, write, mkdir and upload, `404` for download, and can be
  deleted;
- a path that changes while it is being opened answers `400`; a write to a file that is replaced by a FIFO at that
  moment fails with `500` instead of waiting.

**Task archives** skip symbolic links and files with more than one name (both counted in the manifest's
`skipped_entries`). If an entry changes while it is packed, the archive job fails with
`entry changed during packaging`; archive the task again once it is idle.

**Who can read archive packages (#673).** Packages are written 0600 in 0700 directories under `data/archives`. With
isolation `active`, `archives` is root 0700 and agent tools, which run as the tool user, cannot open it. With
isolation `unavailable` or `disabled` (non-root containers, `cap_drop: ALL`, binary installs, or
`ARTEX_TOOL_ISOLATION=off`), agent `Bash` and file tools run as the server's own user and **can read, modify or delete
the original archive packages**, including any credential-bearing snapshots in them. Restore hashes the package
against the SHA-256 stored in the database before it unpacks it, which catches a package changed at rest; it does not
stop a process of the same user that rewrites the file between the hash and the read. A deleted package is lost. Fixing this needs a second user, so it cannot
be done without a change of architecture, and is deferred. Instead, in those statuses no agent session with tools
starts unless the operator declared the trusted administrator LAB mode ([Deployment modes](#deployment-modes)), and
analysts are read-only, so an analyst cannot drive an agent to the packages. Run the official image as root when
archives must stay out of agents' reach in a multi-user deployment. The archive API (creation included) is admin-only
whatever the isolation status, every call is audited, and no agent tool calls it.

## Limits

- **One tool user for all tasks.** Tools of different tasks and chats run as the same uid. While one session is
  running, a tool can read the workspaces of other tasks and the command lines and environment of other tool
  processes, including values the operator gave to MCP servers and custom tools. A process left running in the
  background keeps running until its task is paused or stopped (it carries the task's group, #940) or until the
  next point where all tool processes are ended (no session holding tool processes, a graceful stop, or a start).
- **Values you give tools are readable by tools.** MCP environment values and custom tool parameters are meant for
  tools and are not hidden from them.
- **No raw sockets in this release.** `nmap -sS`, `-sU`, `-O` and packet capture need capabilities that tools do not
  get. A separate tool runner that restores them is planned for the next release.
- **Process limit.** All tools together can run at most 4096 processes; a tool that forks without bound slows other
  tools until it is ended. The server and its kill helper stay usable.
- **File tools are slower.** Each file-tool call starts a helper process: a `Read` took about 160 ms against about
  55 ms before (median of 100 calls on one host).
- **Sparse files grow on restore.** A sparse file in a workspace is restored from a task archive at its full size.
- **`Monitor` commands** do not use the recording proxy or the global egress proxy (as before): they connect from the
  host's own address, unrecorded. Use Bash for target traffic.
- **Tool interception rules for Bash** do not see custom command and script tools.
- **Hosts without link protection** (C11) run `degraded`.
- **Binary installs** are `unavailable`: agent sessions with tools are refused, or, with
  `ARTEX_INSECURE_ADMIN_LAB=1`, run with the server's access in a mode that is not a secure multi-user deployment.

## Rollback

To go back to 0.5.17m:

1. Restore its Compose file (`git checkout v0.5.17m -- docker-compose.yml`, or your own copy) and its image
   (`git checkout v0.5.17m`, then `docker compose up -d --build`).
2. **Set `ARTEX_SCHEMA_ALLOW_NEWER=5003`** in `.env`. This release also applies database migration `5003`; without
   the override 0.5.17m refuses to start (`[migrate] refused: unknown migration applied ...`). See
   [schema-upgrade.md](schema-upgrade.md), "Migration 5003".
3. Data: nothing to do. Files owned by uid 30002 stay readable to the older release; `<data>/public`,
   `<data>/spill`, `<data>/.isolation` and `jwt.key.ignored-*` are ignored by it.

After the rollback, agent tools run as root again, the database uses the older TCP layout, and the throttling,
approval and workspace rules of this release are gone.

A partial rollback keeps this release and only turns the user change off: `ARTEX_TOOL_ISOLATION=off`
([Turning it off](#turning-it-off)).
