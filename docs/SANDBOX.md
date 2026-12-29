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
| stdio MCP servers, including the seeded Playwright `browser` MCP | refused: no browser tool in this mode (remote MCP transports work) |
| interactive shell tools (`shell_*`) | not offered |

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

## Egress scope

A task's egress allowlist is built from its own scope domains and CIDRs and its
enabled `allow` intercept rules (`exact_domain`, `domain_suffix`, `cidr`, `ip`,
`exact_ip`). **Company assets grant no egress** in this release: upstream freezes a
company's hosts at operator approval (migrations `0019`-`0025` of the upstream
line), and that record is not ported, so live company assets must not let the
planner widen egress by itself. A task that needs a company's hosts needs explicit
scope entries or allow rules. Porting the approval record is a follow-up.

## Known limits

- `ARTEX_SANDBOX=off` keeps the panel-side exposure (tools run in the panel container).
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
