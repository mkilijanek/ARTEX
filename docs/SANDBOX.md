# ARTEX per-task sandbox

The sandbox separates the privileged **panel** (`artex`, holding
PostgreSQL credentials, `jwt.key`, `secret.key`, `config.json`, and LLM keys)
from disposable per-task **worker** containers (`artex-worker:local`).

## Components

1. **`artex` (panel)**: API, UI, DB-only tools (`report_finding`, `insert_assets`,
   `record_fact`). Never mounts `/var/run/docker.sock` and never executes agent
   commands locally when `ARTEX_SANDBOX=required` (default).
2. **`artex-runner` (`:8789` on internal `runner-net`)**: The **only** service
   mounting `/var/run/docker.sock`. Requires `Authorization: Bearer $ARTEX_RUNNER_TOKEN`
   on every endpoint including `GET /v1/health`. Creates and tracks one worker +
   one egress proxy per task by Docker label (`artex.task=<id>`).
3. **`artex-worker-<id>` (`artex-worker:local`)**: Runs as `30002:30002` (the panel's tool user, so the file tools and the worker share `data/tasks/<id>`),
   `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`,
   `--pids-limit 512`, `--memory 2g`, `--cpus 2`, bounded `tmpfs` on `/tmp` and
   `/home/exec`, mounted **only** with the task's own `/app/data/tasks/<id>` (read-write, at `/workspace` and at the
   same path as in the panel, which is the one agents are given), and
   attached **only** to the per-task `internal: true` network `artex-task-<id>`.
   The second path is the runner's `ARTEX_WORKSPACE_ROOT/<id>`; it matches the panel's path when
   `ARTEX_WORKSPACE_ROOT` is the panel's `<data>/tasks` (`/app/data/tasks` in the shipped compose files). The
   second path is left out, and the worker gets `/workspace` only (the runner logs why), when `ARTEX_WORKSPACE_ROOT/<id>`
   is relative, `/`, contains `:`, or is equal to, a parent of or inside `/workspace`, a system directory, or the
   worker's scratch tmpfs `/tmp` or `/home/exec`. Inside the tmpfs the task directory would be reachable by anything
   that cleans scratch space: a worker's `rm -rf /tmp/*` deleted the task's files on the host before this guard
   (found by B19 on #782). The path is checked after `filepath.Join` normalises it (`..`, `.`, repeated and trailing
   slashes); symlinks are not resolved, because Docker resolves the mount point inside the worker's read-only image,
   whose only symlinks (`/bin`, `/sbin`, `/lib*`) are refused paths.
   Exec working directories stay confined to `/workspace`. A worker's mounts are fixed when it is created, so a
   worker that already exists (running, or adopted after a runner restart) keeps the mounts it was created with,
   including a second path that this guard now refuses, until the runner replaces it for its own reasons (an exec
   timed out, the worker cannot be started or cleanly killed, or the task is deleted and created again). The runner
   never recreates or interrupts a worker of an active task for this.
4. **`artex-egress-<id>` (`artex-egress-proxy:local`)**: Attached to
   `artex-task-<id>` and `egress-net`. Enforces the task's domain suffix and CIDR
   allowlists (deny by default, blocking RFC1918, loopback, link-local, metadata
   endpoints `169.254.169.254`, `fd00:ec2::254`, `168.63.129.16`, `100.100.100.200`,
   and IPv6 unless explicitly in `ARTEX_SCOPE_CIDRS`) on both HTTP/HTTPS CONNECT
   (`:3128`) and SOCKS5 (`:1080`) with DNS pinning (no rebinding window). Logs
   one JSON line per connection to `/app/data/egress-audit/<id>/egress.jsonl` and stdout.

## Scratch space and storage layout

Every location a tool can write must have a bound, so that one scan cannot fill the Docker
storage shared by all containers on the host (issue 175).

| Mode | Location | Bound |
|---|---|---|
| `required` | worker `/tmp`, `/home/exec` | tmpfs 512m / 128m |
| `required` | worker `/workspace` (`data/tasks/<id>`) | the data volume |
| `off` | panel `/tmp` | tmpfs `ARTEX_TMP_SIZE` (default 1g) |
| `off` | panel `/run/artex-tmp` (server TMPDIR) | tmpfs `ARTEX_SERVER_TMP_SIZE` (default 256m) |
| `off` | task workspace `/app/data/tasks/<id>` | the data volume |
| `off` | tool home `/home/artex-tool` (HOME, pip/npm caches, bbot config) | container overlay, not bounded |

Large scratch output (downloads, and bbot scans in `off` mode) goes to the task workspace on the data
volume: the bbot-recon skill runs with `TMPDIR` and `-o` under `/app/data/tasks/<id>`. The worker image has no
bbot (see "Tool profiles"), so a bbot scan runs only in `off` mode. The tool home in `off`
mode is in the overlay layer (it holds the preinstalled bbot tools), so keep Docker's storage on
its own filesystem, separate from the database volume.

### Tool profiles: panel image and worker image

The two images are separate profiles and are not meant to match. Where a command runs decides which tools it finds:
in `required` mode (the default) agent commands run in the worker, in `off` mode on the panel.

| Tool | Panel image (`Dockerfile`) | Worker image (`Dockerfile.worker`) |
|---|---|---|
| bash, ca-certificates, curl, dig/nslookup (`dnsutils`), git (HTTPS remotes), ping, jq, netcat, nmap, python3, perl, openssl, ps | yes | yes |
| ripgrep, wget, vim, unzip, whois, telnet, Node.js and npm | yes | no |
| nuclei, httpx, katana, vulnx, ffuf, dalfox (pinned release binaries), sqlmap | yes | no |
| bbot (venv `/opt/bbot`) with its preinstalled module tools (not jadx, see below), Playwright CLI and MCP, Chromium | yes | no |
| `file` (libmagic) | yes | no |
| Removed in v0.9.0m with the build toolchain: binutils (strings, objdump, readelf, nm), lsb_release; java/jadx; the C toolchain with its `-dev` packages (gcc, make, autoconf, automake, libtool, libssl-dev, libpcap0.8-dev) | no | no |
| `require('playwright')` from a Node script | no (#572) | no |
| python3 | 3.12, standard library only | 3.11 (Debian), standard library only |
| pip | installed, not for agents | no |
| xxd, bc, column, ss, ip, getfacl, zip, tesseract, javac/javap (#573) | no | no |
| third-party Python libraries: requests, httpx, aiohttp, websockets, PySocks, bs4, lxml, dnspython, PyJWT, pycryptodome, cryptography, Pillow, PyYAML, brotli, paramiko (#574) | no | no |
| sudo | no | no |
| subfinder | no | no |
| OpenSSH client (`ssh`, `scp`, `sftp`); curl keeps its libssh2 `sftp://`/`scp://` support | no | no |

bbot's `--install-all-deps` pulls in Java (for its `jadx` module) and a C toolchain (to compile massdns, masscan and
medusa). The panel build removes them again after the install, as the tools base `slim` variant does (#747): the
compiled tools and every library they load stay, and the removed package names are listed in
`/usr/share/artex/panel-removed-packages.txt` inside the image. `file` and its libmagic are kept on purpose; binutils
(strings, objdump, readelf, nm) and lsb_release go with the toolchain. bbot's `jadx` module therefore has no binary in the
panel image, and nothing installs Java again at run time: scans run with `--no-deps`, and bbot's core-dependency
check finds its marker in the tool home. **jadx is not operational in the panel image or in the tools base `slim`
variant**: bbot still lists the `jadx` module, but it finds nothing there; removing or gating the module is post-release
(#771). Java, jadx and the toolchain are available only in the `full` variant of the tools base image
(`docker/base/Dockerfile`). Xvfb and its Mesa/LLVM chain stay in the panel for v0.9.0m (owner decision 2026-12-28, the
api-recon browser harvest can run a headed browser); minimizing them is post-release (#770).

Before #575 the worker's ping was present but could not run: it carried the file capability `cap_net_raw+ep`, and
under `--cap-drop ALL` the kernel refuses to execute such a file (EPERM). The worker image now drops the capability,
as the panel image does, and ping uses ICMP datagram sockets.

In the worker, outbound traffic leaves only through the task's egress proxy (`HTTP_PROXY`, `HTTPS_PROXY`,
`ALL_PROXY`). Tools that connect directly (ping, nmap, nc, dig against an outside resolver) work inside the task
network only. In `required` mode the Bash tool's prompt states this profile, so the model does not reach for Node,
pip or the panel's tools there.

#### Checking a profile

`docker/profiles/<profile>.manifest` declares each profile, one entry per line, in five classes:

| Class | Meaning | Check |
|---|---|---|
| `supported` | offered to agents | present, and its probe succeeds |
| `present` | installed for another component, not offered to agents | present |
| `excluded` | not in the profile, by decision | absent |
| `unavailable` | not in the profile, requested in an issue, no decision yet | absent |
| `prohibited` | never available (privilege elevation) | absent |

`docker/profiles/run-check.sh` runs `check-profile.sh` in a built image as uid 30002, with the environment the server
builds for an agent command and the confinement of the profile (the worker container's flags, `--network none`).
It prints a versioned record (`artex-profile-inventory v1`: image id, identity, Python and Node versions, the fixed
path variables) and one PASS/FAIL row per entry, and fails on any FAIL. The record grants nothing: what an agent may
call is decided in code (`agent/capability.go`).

```bash
docker build -f Dockerfile.worker -t artex-worker:check .
docker/profiles/run-check.sh worker artex-worker:check
docker build -t artex:check .
docker/profiles/run-check.sh panel artex:check
```

CI (`worker-profile` in `.github/workflows/ci.yml`) builds and checks the worker on every pull request. The panel
image takes tens of minutes to build and is checked by hand.

The worker stays minimal on purpose. A skill or prompt that names a tool from the panel column cannot run it in
a `required`-mode task. subfinder is shipped in neither image: the only release (v2.17.0) carries known advisories
and no fixed release exists, so it is back only after a fixed, verified version is pinned.
Neither image ships the OpenSSH client binaries (`ssh`, `scp`, `sftp`, `ssh-keyscan`; #748): `openssh-client`
carried a client-side CRITICAL (CVE-2026-60002) with no bookworm fix, and nothing shipped uses it. git uses HTTPS
remotes; an `ssh://` or `git@host:` remote fails in both images. curl (and nmap) still link libssh2, so
`curl sftp://` and `curl scp://` remain available as curl protocols. The worker build fails if a package brings
`openssh-client` or one of those binaries back.

### Disk-pressure guard

A statfs check covers the container root `/` and the data volume (`ARTEX_WORKSPACE_ROOT`, default
`/app/data`). A path is at a level when its free space is below the percentage **or** below the GiB value:

| Env | Default | Effect |
|---|---|---|
| `ARTEX_DISK_WARN_PCT` / `ARTEX_DISK_WARN_FREE_GIB` | `10` / `5` | warn: logged before a heavy tool, `/api/health` degraded |
| `ARTEX_DISK_REFUSE_PCT` / `ARTEX_DISK_REFUSE_FREE_GIB` | `5` / `2` | refuse: heavy tools return a tool error, `/api/health` degraded |

`0` disables a criterion; an unparsable value keeps the default.

- `/api/health` keeps `ok: true` and HTTP 200 (liveness never fails on disk space). Under a warn or
  refuse level it adds `"status": "degraded"` and a `disk` object with `state` (`ok`/`warn`/`critical`) and, per
  path, `total_bytes`, `free_bytes` and `free_pct`.
- With `ARTEX_SANDBOX=off`, a Bash call that starts a heavy tool (`bbot`, `playwright`, chromium/chrome/firefox,
  `wget`, `aria2c`, `yt-dlp`, `git clone`, `docker pull`, `curl -O/-o`) is refused under the refuse level and
  logged under the warn level. The match is by command text, so it is a guard against accidents, not a security boundary.
  `required` mode is already bounded by the worker tmpfs and is not gated.
- The check fails open: if statfs errors (or the path does not exist), that path is skipped and nothing is blocked.

## Running with the sandbox

The runner, worker and proxy are part of `docker-compose.yml` and
`docker-compose.ghcr.yml`. `install.sh` and `update.sh` generate
`ARTEX_RUNNER_TOKEN` and build the three images:

```bash
./install.sh   # first install
./update.sh    # existing checkout
```

Manual, from a source checkout (put `ARTEX_RUNNER_TOKEN` in `.env` once):

```bash
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

The three services are defined in `docker-compose.yml`; there is no overlay file.

## `ARTEX_SANDBOX=required` is the default

`ARTEX_SANDBOX` defaults to **`required`**. If
`artex-runner` is unavailable, ARTEX refuses to start new tasks and pauses
running tasks rather than falling back to local execution on the panel.

To opt out explicitly in development (degraded mode — logs a prominent startup
warning banner and records `sandbox=off` in every task event log):

```bash
ARTEX_SANDBOX=off
```

## What `required` mode refuses on the panel

Everything that would run an agent-controlled process, or connect out, from the
panel process instead of the task's container is routed, gated or refused:

| Path | In `required` mode |
|---|---|
| `Bash`, command custom tools | run in the task's worker container; with no task context (chat, triggered runs, sub-agents, follow-up turns of a finding retest) they fail, never run locally |
| `WebFetch`, `http` custom tools | the task's egress policy applies to the URL, every redirect hop and every connection (pinned IP) |
| `script` custom tools (Python) | refused: the interpreter would run on the panel |
| stdio MCP servers, including the seeded Playwright `browser` MCP | refused: no browser tool in this mode (remote MCP transports work for conversations bound to no task; task runs and retests do not get them, see below) |
| interactive shell tools (`shell_*`) | not offered |

**The global egress proxy does not cover task commands (GHSA-69mv-fq27-cmv9).** The `global_proxy` setting
(Settings, Global proxy) applies to traffic the panel sends itself: `WebFetch`, `http` custom tools that use the
recording proxy, and, with `ARTEX_SANDBOX=off` only, the agent's local tools (through the egress forwarder). With
traffic capture on it is the recording proxy's upstream for that same traffic. In `required` mode, `Bash` and
command custom tools run in the task's worker, whose proxy variables name the task's egress proxy and cannot be
overridden by the panel; the egress proxy has no upstream and connects to targets directly from the runner host's
network (`egress-net`). Those connections therefore leave from the deployment's own address, not the global
proxy's, and traffic capture does not record them (the egress proxy's audit log lists each connection). Route
the runner host's egress yourself if task commands must leave from another address.
`TestTaskCommandsDoNotUseThePanelGlobalProxy` pins this behaviour.

If the runner is unreachable, new tasks are refused and running tasks are paused
and their containers killed; there is no local fallback. Pausing or deleting a task
kills its worker and egress proxy.

A pause (runner `Kill`) while any command of the task is in flight removes the
task's worker container instead of only stopping its processes, so that no
command admitted before the pause can start afterwards (#780). `/workspace`, the
egress proxy and the network are kept; everything else inside the worker (the
`/tmp` tmpfs, the home directory, state a command left in the container) is
lost, and the next command starts in a fresh worker. A pause with no command in
flight stops the worker's processes and keeps the container.

### Finding retests

The turn that executes a finding retest runs `Bash` in a sandbox of its own, runner key
`retest-<retest id>`: its own worker, egress proxy and internal network, with the egress scope
of the task that filed the finding. It never uses the task's worker, so stopping the retest,
or a retest command that times out (both remove the retest's worker), does not end a command
of the task. `WebFetch` is not run in the worker: it is the panel-side fetch with that same
task scope applied to the URL, every redirect hop and every connection.

- Every `Bash` call and every `WebFetch` connection of the retest is admitted again. It is
  refused while the task is paused, once it is being deleted or deleted, once the finding no
  longer belongs to the task, and once the task's scope changed or cannot be resolved since
  the retest started (start a new retest then). A finished task does not refuse a retest; a
  paused one does until it is resumed.
- A command already running is **not** stopped when the task is paused or deleted, or when
  its scope changes. It runs until its own timeout (10 minutes by default, at most 60
  minutes) or until the retest is stopped, and keeps the egress scope the retest started
  with until then, through the retest's own proxy.
- Residual risk: the check and a pause, delete or scope change are not serialized. A change
  that lands after a call was admitted and before the runner starts it does not stop that
  call. The next call is refused.
- Cost: each admission reads the task, the finding and the task's scope from PostgreSQL. For
  `WebFetch` this happens for every connection and every redirect hop of a retest (it does
  not apply to task workers).
- When the turn ends (completed, failed or stopped) new calls are refused, calls already at
  the runner are waited for, and the retest's worker, proxy and network are removed; a
  failed removal is tried twice more (after 2 and 5 seconds). At every server start, the
  sandbox of every retest that is not running and still has a workspace is removed again,
  which covers a server stop during a retest and a removal that failed at turn end. When the
  runner cannot be reached then either, `[retest] remove sandbox retest-<id>` is logged and
  `docker rm -f artex-worker-retest-<id> artex-egress-retest-<id>` removes them.
- Deleting a task with its files removes the sandboxes and the workspaces
  (`data/tasks/retest-<id>`) of its findings' retests together with the task's own
  workspace (same staging and rollback). The delete makes one removal attempt per retest
  sandbox, bounded by the request and 10 seconds in all, and stops at the first failure,
  so a hung runner does not stall it. The task is still deleted; the workspaces of the
  retests whose sandbox may remain are kept, the response reports their number in
  `retest_workspaces_kept`, and a warning is logged with the `docker rm -f` command. The
  sweep at the next start removes those sandboxes; it never removes a workspace. Remove a
  workspace reported as kept by hand once its sandbox is gone: check that
  `docker ps -a --filter name=retest-<id>` lists nothing (else run
  `docker rm -f artex-worker-retest-<id> artex-egress-retest-<id>`), then
  `rm -rf data/tasks/retest-<id>`. A delete with `delete_files: false` keeps all retest
  workspaces, like the task's own.
- v0.9.0m limitation: ARTEX never deletes retest evidence on its own. Archiving a task does
  not take its retests' workspaces into the archive package and does not remove them. They
  stay in `data/tasks/retest-<id>` after the archive, also after the archive is deleted or
  restored. Workspaces kept by a task delete (above) stay too. Both are removed only by hand,
  as above. Their sandboxes are removed at the next start. Archive, retention, recovery and
  removal of retest workspaces are tracked in #787 (after the release).
- Workspace: `/workspace` of the retest's `Bash` is `data/tasks/retest-<id>`. Its file tools
  are confined to the conversation directory `data/sessions/conv-<id>`, where they start, so
  they and `Bash` do not share files: a file written with `Write` or `Edit` is not visible to
  `Bash`, and a file `Bash` writes under `/workspace` is not readable with `Read`. Pass data
  between them through the conversation. The task's workspace is not reachable from a retest.
  The `retest-<id>` directory is kept after the retest, until its task is deleted
  with its files.
- A finding with no task has no scope: its retest's `Bash` and `WebFetch` stay refused.
- Follow-up messages on a finished retest conversation get no sandbox: their `Bash` is refused.
- Tool isolation applies as to all automatic work: a retest has no initiator, so it holds
  tools only while isolation is `enforced`, also when an administrator started it in the
  trusted administrator LAB mode ([tool-isolation.md](tool-isolation.md#deployment-modes)).

## What `off` mode refuses to task runs and retests

**Behaviour change in 0.9.0m (#794).** A task's authorised scope (`task_scope`), its target rules and the global
target rules apply cumulatively to every run bound to a task, whatever `ARTEX_SANDBOX` says and with or without the
administrator LAB mode (`ARTEX_INSECURE_ADMIN_LAB`). A run is bound to a task when it is the task's own worker,
planner or main-agent run, or a turn of a finding retest (which acts for the task that filed the finding). With
`ARTEX_SANDBOX=off`:

| Path | For a task run or a retest with `ARTEX_SANDBOX=off` |
|---|---|
| `WebFetch`, its redirects, `http` custom tools | the panel's target policy checks the URL, every redirect hop and every direct connection against the task's scope as well as the rules; a destination outside the scope is refused with `TASK_SCOPE_DENIED` and is not contacted. A configured proxy (recording, global, environment or the tool's own) resolves the destination name itself, so an IP-based rule cannot be enforced behind it: a name that only an `exact_ip`/`fuzzy_ip`/`cidr` allow rule admits is refused with `TARGET_PROXY_IP_SCOPE`; domain and url rules, the scope's domains and a literal address keep working. A tool's own proxy is itself checked against the task's scope (as `required` mode does through the sandbox dialer). The block rules, the built-in denylist and the scope's address filter are judged on the local resolution only behind a proxy |
| `Bash`, `command` and `script` custom tools, interactive shell tools (`shell_*`), the SDK background tools (`Monitor`, `TaskOutput`, `TaskStop`, `TaskList`), stdio MCP servers (including the Playwright `browser` MCP) | refused: they would run on the panel, where the scope cannot be enforced. The session does not get them (its trace says which tools were withheld and why), stdio MCP servers are not started, and a call that still arrives is refused with a message naming `ARTEX_SANDBOX=off` and the reason. Skills that work through `Bash` (bbot, playwright-cli and the like) are therefore unavailable too |

The scope is the one `required` mode enforces (see "Egress scope" below): only operator (`manual`) and goal-agent
(`agent`) rows and the task's `allow` rules grant anything. A literal IP must lie in a scope CIDR; a name must
match a scope domain, and of the addresses it resolves to only those in a scope CIDR or public ones are dialled, so a
private, loopback or link-local target needs an explicit CIDR, as in `required` mode. A task with an empty scope
reaches no target. If the scope cannot be read, nothing is reached.

Conversations bound to no task are unchanged: their own (global) target rules apply, no task scope, and they keep
every tool their profile permits. Run the server with `ARTEX_SANDBOX=required` to give task runs `Bash` and the other
process tools in the task's worker container behind its egress proxy.

**Remote MCP servers (`sse`, `http`) in every mode.** The remote server makes its own connections, so ARTEX cannot
confine them to a task's scope in any mode. In v0.9.0m task runs and retests therefore do not connect remote MCP
servers or get their tools, with `ARTEX_SANDBOX=required` too and with or without LAB; a call that still arrives is
refused. This is a deliberate, temporary restriction (owner decision on #794; follow-up #805). The servers'
configurations are unchanged and conversations bound to no task keep them. See
[mcp-remote-clients.md](mcp-remote-clients.md).

Every refusal of this section (a withheld tool at session assembly, a refused call, an MCP server not started or not
connected) is written to the server log as an audit line: `[audit] scope-refusal stage=… kind=process|remote-mcp
tool=… task=… run=task|retest session=… sandbox=off|required`. For a task's own runs it is also recorded in the
task's audit of blocked calls (`GET /api/audit?task=<id>`, action `block`, reason `task_scope: <kind> refused at
<stage> (sandbox=<mode>)`): every refused call, a refused MCP server connection once per task, server and mode, and
one "withheld at session setup" entry per task, tool kind and mode, so that repeated sessions cannot push the
guard's own blocks out of that 2,000-entry audit; that audit is kept in memory and is lost when the server restarts. A retest has no
task audit of its own: its record is the log line and the retest conversation's activity trace (the withheld tools
and the refused call's error). Neither record holds a call's arguments or results.

**Before upgrading a deployment that runs with `ARTEX_SANDBOX=off`:** a task reaches only its approved scope. An
existing task with no `manual` or `agent` `task_scope` row and no `allow` rule reaches **nothing**: every WebFetch
and `http` call of its runs and retests is refused with `TASK_SCOPE_DENIED`. Add the task's targets as operator
scope entries (the scope list on the task's Overview tab, or `POST /api/tasks/<id>/scope`, which records `manual` rows; or `allow`
rules on the task) before resuming such a task, and run the server
with `ARTEX_SANDBOX=required` for work that needs `Bash` or other process tools. `WebSearch` is the model provider's
search, not a connection from ARTEX to a target, and is not affected.

## Egress scope

A task's egress allowlist is built from its own scope domains and CIDRs and its
enabled `allow` intercept rules (`exact_domain`, `domain_suffix`, `cidr`, `ip`,
`exact_ip`). **Company assets grant no egress** in this release: upstream freezes a
company's hosts at operator approval (migrations `0019`-`0025` of the upstream
line), and that record is not ported, so live company assets must not let the
planner widen egress by itself. A task that needs a company's hosts needs explicit
scope entries or allow rules. Porting the approval record is a follow-up.

## Known limits

- **Intercept command rules are a guard against accidents and naive obfuscation, not a security boundary.** The
  deny and ask rules on `Bash`, `shell_*` and `Monitor` commands are matched against the command text and against
  forms decoded from it (quoting, brace expansion, wrappers, values assigned or derivable in the command itself,
  though not every assignment made inside a function body).
  A command whose program or script is only known at run time is refused; one with an argument only known at run
  time is refused when a deny or ask rule names its program (the default; the stricter mode refuses any such
  argument, `intercept.IncompleteArgs`, a build-time switch, not an operator setting). They cannot see what an interpreter or a script file does: `python3
  x.py`, `node -e "..."`, a script written with `Write` and then run, a config file read by the program (`curl -K
  file`) or an action spelled as an option (`find / -delete`) pass unless a rule names them. The boundary is the
  task sandbox (`ARTEX_SANDBOX=required`: the worker container), its egress proxy and the task scope. An `ask`
  rule shares these limits: a command the decoder does not read may run without the approval prompt. The mandatory
  approvals are the ones built in code: platform-tool approval, goal approval (`server/goal_approval.go`) and global
  asset approval (`server/trigger_asset_guard.go`); see [SECURITY.md](../SECURITY.md). When a rule cannot evaluate a command, a deny rule further down
  that matches it refuses the call, also past a matching allow or ask ranked between them. Only an allow or ask
  ranked above the rule that could not evaluate the command decides instead.

  **Warning for `allow` rules.** An `allow` rule matches raw text anywhere in the call. If an operator ranks an
  `allow` above a `deny`, the model can satisfy the `allow` with a comment or a description field, for example
  `rm -rf ./d # git status`, and so suppress the `deny` for another part of the command. Keep `allow` rules below
  the built-in denies (new rules default to priority 0), and avoid broad `allow` patterns.

  *Contract of the decoder (proposed wording, awaiting the owner, #887).* A command that spells a ruled program or
  pattern literally, or through the decode classes the decoder lists (quoting and escapes, brace expansion, values
  assigned or derivable in the command (not every assignment made inside a function body), command substitutions
  including those inside arithmetic and `${...}`
  operands, here-documents and here-strings, `bash -c`/`eval`/`find -exec`/`xargs`, the wrappers and remote or
  container runners it knows, and what a `shell_send` call types into a line editor), is matched. Anything the
  decoder cannot fully resolve is refused with the rule's own action. The decode cost is strictly bounded (input
  of at most 32 KiB, 32 MiB of charged work, about 500 ms, nesting and value-length caps); a command that reaches a
  bound is refused, never truncated. Everything else is outside the contract and is covered by the sandbox, the
  egress proxy and the task scope.

  *Accepted as a filter-only limitation (owner decision, #1018).* `PS4` with `set -x`: octal escapes in the value
  are taken as clean, so the decoder does not see the command they spell. The fix is deferred.

  *Not covered (unresolved, awaiting the owner).* These run a command that the decoder does not read. They are
  listed so that nobody mistakes them for covered; none of them is accepted as residual risk by this change, and
  the owner decides whether to close them (a wider wrapper table, a re-decode of every argument that contains
  blanks, or a deny by default) or to accept them:
  - programs that run a command given in an option or an argument of their own: `git -c alias.x='!cmd' x`, `git
    rebase --exec`, `git bisect run`, `git filter-branch --tree-filter`, `ssh -o ProxyCommand=...`, `rsync -e`,
    `gdb -batch -ex 'shell cmd'`, `tmux new|run-shell|send-keys`, `screen -dm`, `systemd-run`, `at`, `crontab -`,
    `bwrap`, `numactl`, `cpulimit`, `valgrind`, `perf`, `faketime`, `fd -x`;
  - text that runs later or elsewhere: `PS0`, `PS1`, `PROMPT_COMMAND`, `BASH_ENV`, `bind -x`;
  - an alias defined on an earlier line of a command (`shopt -s expand_aliases`, newline, `alias x=rm`, newline, `x
    ...`); the one-line form is decoded;
  - a command split over several `shell_send` calls (a line typed in pieces, edited by a later call, or recalled
    by a later `up`/`enter`): the per-call decoder sees one call at a time (the guard's line tracking, #975, is the
    separate change);
  - terminal state that an earlier call sets up and a later call uses (this is the same "split over several calls"
    class, named here because each piece looks harmless on its own): readline key macros (`bind '"\C-t":"..."'`,
    not only `bind -x`; a `bind` that changes a binding is refused in `shell_send`, but `~/.inputrc` written
    by a file tool is not read), lines loaded with `history -r` or `history -n` and recalled by a later call (refused in
    `shell_send`), kill and yank (`Ctrl-U` in one call, `Ctrl-Y` in the next: a `Ctrl-Y` that submits in the same call is
    refused), and `histchars` or `set -o histexpand` set through a path the decoder does not read (`shell_send`
    refuses the spellings it decodes: `histchars`, `set -H`, `set -o history`);
  - a program run under another path or name: through the dynamic loader (`/lib64/ld-linux-x86-64.so.2 /bin/rm`),
    as a copy, link or moved binary (`cp /bin/rm zz; ./zz`), or named by a glob (`/bin/r?`);
  - a value assigned inside a function body that reaches another sink (`f(){ c=rm; }; c=ls; f; bash -c "$c x"`);
  - text a program reads at run time: interpreters, script files written and then run, config files, and commands
    that content-only rules (SQL, Redis, MongoDB, HTTP DELETE in Python) would match when the text is built at run
    time in the default incomplete-argument mode (`psql -c "$Q"`); the stricter mode refuses them.

  *Values the decoder does not know (owner decision for #904: variant (i), fix the known sinks and allow-list the
  rest; #887).* Command rules are an additional layer, not a boundary: the boundaries are the sandbox, system
  isolation, authorisation, the task scope and egress control. Bash evaluates data as code in more places than can
  be listed (arithmetic, subscripts, variable names, indirection, prompts), so the decoder does not list them. A
  value is *tainted* when it is not fully known at decode time (input of `read` and `mapfile`, output of `$(...)`,
  the environment, positional parameters, a bash shell variable), when it holds `$(`, a backtick or `[`, or when
  it names a tainted variable; taint does not depend on the order of the text. A tainted value may only be:

  - a double-quoted bare expansion (`"$x"`, `"${x}"`, `"$1"`, `"$(cmd)"`, also with literal text around it) in an
    argument of an external command, of `echo`, of the data of `printf`, of `export NAME=`, in a `for`/`select`
    list, or in a here-string of `read`;
  - a bare expansion in the value of a plain assignment to a name that is not a bash shell variable.

  Text that bash takes from the file system or the environment while it expands a word is a value of the same
  kind: an unquoted `*`, `?` or `[...]`, an extended glob when `shopt` is mentioned, `~` and `$"..."`. External
  commands may take such a word (`ls *.txt`); a builtin or a program name may not, so `cd ~/proj`,
  `test -d ~/x`, `[ -f ~/x ]` and `source ~/.profile` are refused (write the path out). A builtin argument or a
  command word spelled by a brace expansion is refused too. The prefixes `time`, `command`, `builtin`, `exec`,
  `env`, `nice`, `timeout`, `stdbuf`, `setsid`, `nohup`, `xargs`, `sudo` and `!` are looked through; an option of
  theirs that the decoder does not know is refused.

  Every other use is refused, among them: an unquoted `$VAR`, `[`/`test`/`[[`/`case`/`cd` with a tainted value,
  operators (`${x:-d}`, `${#x}`, `${x#p}`, array elements of an unknown array), redirection targets, here-documents
  that expand it, and arithmetic on it. `declare`/`typeset`/`local -i` and `-I` are refused. These refusals apply
  in both incomplete-argument modes, and they are broad: on the corpus of this repository's skill and documentation
  commands, review probes and typical task commands the refused share went from 14% to 29%. The rule is checked
  against bash by `cmdpolicy/testdata/difffuzz/run.sh` (fixed seed and budget; verified with bash 5.2.15 of
  Debian bookworm, which must be re-checked when the release images are built). Decoding stays a guard, not a
  boundary: what it does not read is listed above. Policy enforcement where processes are executed, independent of
  this decoder, is a separate issue before v1.0.0.

- **One installation with a task sandbox per Docker daemon** (owner decision Q-B6b, #393). The runner adopts every
  container labelled `artex.managed_by=artex-runner` on its daemon at start, and task container names
  (`artex-worker-<id>`, `artex-egress-<id>`) are unique only per daemon. Two installations on one daemon interfere with
  each other's tasks. Use separate hosts or VMs with separate Docker daemons, and check the daemon before every
  install and upgrade (README, "Installation" → "One installation per Docker daemon"). `scripts/task-containers.sh`
  scopes backup and restore to one installation; it does not isolate installations. Per-installation identity in
  the runner is tracked for after v0.9.0m in #837.
- `ARTEX_SANDBOX=off` keeps the panel-side exposure for conversations bound to no task (their tools run in the panel
  container); task runs and retests are limited as described in "What `off` mode refuses to task runs and retests".
- The panel's own database tools, the file tools and the file manager still run on the panel
  (tool isolation `artex-tool` applies there), not in the worker.
- **File tools are confined to the task directory.** `Read`, `Write`, `Edit`, `LS`, `Glob` and `Grep` run on the
  panel as the tool user, which owns every `data/tasks/<id>`, and the worker writes the task directory, so a worker
  can plant a link into another task. In `required` mode the helper therefore restricts itself with Landlock to
  the task directory (read and write below it, read and execute of the system paths) before the tool runs, and a
  link that leads out is refused when it is followed. This needs a kernel with Landlock (Linux 5.13+, `landlock`
  in the active LSMs) and tool isolation; without isolation the file tools refuse. A host without Landlock can set
  `ARTEX_SANDBOX_FILETOOLS_UNCONFINED=1` to accept the bridge between tasks. Chat and other sessions that carry no
  task sandbox context are not confined.
- A proxy configured on an `http` custom tool must itself be inside the task scope.

### Intercept rules and the effective method of an `http` custom tool (#889)

The intercept rules match an `http` custom tool's operation as JSON and as decoded text (method, url, headers, body).
The text carries, as method lines, the method override forms of common frameworks: the `X-HTTP-Method-Override`,
`X-Method-Override`, `X-HTTP-Method` and `X-Method` headers, `_method` in the query or in a form body, and a `method`
or `_method` key of a JSON object body, so the built-in DELETE rule matches them. An override that is encoded
otherwise (XML, multipart, nested JSON) or that only the origin defines is not seen by a rule; do not rely on the
DELETE rule alone where an origin honours such overrides.

An agent's call of a `command` custom tool is now decoded like `Bash`, so some templates that used to run are refused
or ask for approval. An approval of the call's parameters does not cover the rendered operation: an `ask` rule that matches both
asks twice.
