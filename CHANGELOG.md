# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security: command deny rules match the decoded shell command and refuse what they cannot check (Refs #842 #887)

- **More refusals (a documented limitation, tracked in #1018).** In a measurement of 258 commands with the built-in
  rules in the default mode, false refusals rose from 36 (14.0%) to 74 (28.7%), and 33 of 48 typical task commands
  are refused.
- **Quoting.** Most of the new refusals (20 of 38) are unquoted expansions, which quoting fixes: write `"$VAR"`, and
  the refusal says so. Quoting does not lift every refusal: a program that a rule restricts (such as `rm`), or a
  command behind a prefix such as `sudo`, `env` or `timeout`, is still refused while the value is not known.
- **A matching deny wins over what could not be evaluated.** For `Bash` and custom tools alike: where an `ask` rule
  cannot evaluate a command and a `deny` rule further down matches it, the call is now refused instead of asking.
  This also holds past a matching `allow` or `ask` rule ranked between the two.
- **Accepted filter-only limitations.** By owner decision, classes 6, 7, 8, 9, 10 and PS4 in #1018 are accepted as
  filter-only limitations, on the stated conditions: the documentation says what `ask` rules do not guarantee, and a
  regression test confirms that platform-tool approval is independent and mandatory. Further known forms (a program
  run through the dynamic loader, a copied, linked or moved binary, a glob-named binary, and an assignment in a
  function body that reaches another sink) are not covered and not accepted; they are tracked in #1018. Command rules
  are an additional layer: the sandbox, authorisation, task scope and egress controls remain the boundaries.

### Security: panel tools refuse loopback and their own subnets at their destination check (the recorder's dial is not covered); the proxy never reaches the Docker host's gateways; scope changes bind the next request (follow-ups to GHSA-x658, GHSA-2356; Refs #842 #559 #900 #901 #937)

- **Panel loopback.** The destination check of WebFetch and the custom http tools, and their direct dials, refuse
  loopback, the subnet of every address on the panel's interfaces (their gateways included), 0.0.0.0/8, link-local,
  multicast and the metadata endpoints, in every mode (chat, task, retest; `ARTEX_SANDBOX` required or off) and whatever the scope or the task's allow rules say. A proxy a
  tool supplies is a destination like any other, so a loopback one is refused; the configured recording, global and
  environment proxies are dialled as before. If the interfaces cannot be read, every fetch is refused
  (`TARGET_POLICY_UNAVAILABLE`). There is no setting, variable or API that turns it off. Tests name the one listener
  they use (`agent.AllowLocalForTest`, exact address and port, effective only in a test binary); a guard test fails if
  production code references it. The typed proxy of the web-search Test button is checked against the same list. The
  LLM endpoint guard does not use this list: a model server on loopback or the LAN
  (such as a local Ollama) stays allowed on every port that is not ARTEX's own.
- **Not covered: the recording proxy (open, pending owner decision Q-RECORDER-REBIND, #559).** When traffic capture
  is on and no global proxy is set, the recorder resolves the name again and checks the address it dials against the
  control-plane list only, not the list above. A rebinding name (public at the tool's check, loopback at the recorder's
  dial) can therefore still reach panel loopback services on ports that are not ARTEX's own, and likewise the panel's
  own subnets. ARTEX's own ports and the metadata endpoints stay refused.
- **Docker host gateways.** Before it creates a task's egress proxy the runner lists the Docker networks and adds the
  gateway address of each (the host's own address on that bridge, where published ports and host services answer) to
  the proxy's block entries, so a scope CIDR such as 172.17.0.0/16 grants nothing on them. If the list cannot be read no
  proxy is created and the command fails. An older proxy image rejects the entries and does not start. Not covered: the
  host's LAN and public addresses (they cannot be read from a container; see the pull request for the decision).
- **Mid-intent changes.** The task's scope, block rules included, is read again for every sandbox exec and every
  panel-side egress check, not once per round or intent. A rule added while an intent runs binds its next request: the
  runner recreates the egress proxy with it. If the scope cannot be read the call is refused; the snapshot the context was
  built with is never used. Scope reads are stamped, and the runner never replaces a proxy with an older read. A proxy
  that cannot be removed fails the exec. A command that is already running keeps the proxy it started under until it
  ends.

### Fixed: shutdown waits for the task routines (#1015 test-gate failure)

- `Manager.Close` now stops the planner, worker and deadline loops, the detached intent runs, goal decomposition and
  chat turns, and waits for them (at most 15 s, naming what is still running) before it closes the database.
  `docker-compose.yml` sets `stop_grace_period: 45s` for `artex`. Before, they went on writing to the
  database and the data directory behind it. An intent interrupted by the shutdown goes back to `open`, and a timeout
  settlement interrupted by it no longer records the task as `timeout`. No migration, no configuration change; the
  previous release reads the same rows.

### Security: the session signing key is bound to a database secret as well as `jwt.key` (Q-WVW6 variant E, GHSA-wvw6-2jj4-h35g, #874)

- A session token is signed with an HKDF-SHA256 key derived from `jwt.key` and a random 256-bit secret in the
  `settings` table (`auth.signing_secret_v1`), created once at the first start. `jwt.key` alone can no longer sign an
  accepted token. The secret is never logged or served; a missing or unreadable secret refuses issuing and verifying
  (fail closed, no fallback). **Every user logs in again once after the upgrade.** No migration. Restore, rollback and
  rotation: `docs/user-accounts.md`, `docs/upgrade-v0.9.0m.md`. The server-side session store (variant D) follows
  after v0.9.0m.

### Security: releases are staged, verified and promoted by digest; nothing is public before approval (Refs #559; owner decision Q-TAG1, variant B)

- `release.yml` no longer runs on a tag push. It is dispatched by hand (`version`, `candidate_sha`, `mode`
  `rehearsal` or `release`) from a branch whose head is the candidate. Pushing a tag publishes nothing.
- Each image (panel, runner, worker, egress-proxy, signal) is built once, fresh (`pull`, `no-cache`), and pushed by
  digest only into a private staging package (`artex-staging*`). The run refuses to push to or copy through a package
  that is anonymously readable (`scripts/release/ghcr-private-probe.sh`, fail-closed).
- Before any approval: B10, trivy (pinned, checksum-verified) on every staged digest, and any HIGH/CRITICAL
  (package, ID) missing from that image's appendix in `docs/release/<version>-residual-risk.md` fails the run
  (`scripts/release/scan-register-gate.py`); B13, SBOM and provenance on every staged digest and `SHA256SUMS` of the
  archives; B14, the security audit of the candidate commit with `candidate_sha`.
- `promote-images` runs only after every check has passed and the owner approved the `release-publish` environment
  (a release run fails at the start if that environment has no required reviewer). It copies the verified digests
  to the public packages without a rebuild (`scripts/release/promote-digests.sh`; rehearsals copy into private
  `artex-rehearsal*` packages in a separate job without an environment), asserts that each public tag resolves to the verified digest, checks SBOM
  and provenance again, moves `latest-m` last; nothing is signed after the approval. `publish-release` then creates the GitHub
  Release as a draft, checks its asset digests against `SHA256SUMS`, and publishes it. The workflow never creates a
  tag: the owner's signed tag must be on the candidate before the approval.
- Signed before promotion: `attest-staged` (the only job with `id-token: write`, no checkout) attests every staged
  digest; `verify-images` and `promote-images` verify the attestations (before each copy and again on the public
  tags). The owner's signed release tag must be annotated, verified by GitHub and against `release-signers`, and its
  message must be the release statement of the run's verified digests (`scripts/release/release-statement.sh`);
  `scripts/sign-release.sh` checks that the published release matches it.
- No job that produces a release artefact restores an Actions cache (setup-node and setup-go caches off; images
  built with `no-cache`).
- SLSA provenance (`mode=max`) is now explicit on all five images; `scripts/sign-release.sh` also signs the
  `artex-signal` digest. The never-enabled Docker Hub job, which rebuilt the image on a tag push, is removed.
- `example-deployment/example.env` pins `ARTEX_VERSION=v0.9.0m` (was the stale `v0.6.0m`); the release run fails
  (`verify-config`) unless it names the version being released.
- Runbook: `docs/release/RELEASE-PROCESS.md`.

### Fixed: leftover ASM run-files ZIP stage files are removed at start (Refs #698, Refs #603, Refs #559; owner-approved freeze exception)

- At start the server removes the stage files (`asm-zip-<digits>.zip`) that a hard kill, an OOM or a power loss left in
  `<data dir>/export-staging`. Only regular files with that name directly in the directory are removed, and only when
  no build or download of this process holds them; symbolic links (the directory or an entry) are not followed and the
  task report export's `export-*` directories are not touched. A failure is logged (`[asm] zip staging sweep: …`) and
  does not stop the start.
- **One server process per data directory** is assumed, as elsewhere in the server: the registry of live stage files is
  in the process's memory, so a second process on the same data directory could remove a file the first is still
  writing, and that download would fail with a 500.
- The export limits (2 builds at once, the 2-minute deadline, 32 MiB per stored file) are unchanged.

### Fixed: backup and restore procedures (Refs #393, Refs #559; owner decision Q-B6 variant A)

- **Two restore procedures, one script.** `scripts/restore.sh --existing <timestamp>` restores into an installation
  that holds data; `--new-host <timestamp>` is the disaster recovery on a new host: it starts only `postgres`, requires
  the database to be empty and skips the backup of a state that does not exist. Both stop at the first error of any
  stage (`set -euo pipefail`, `psql -v ON_ERROR_STOP=1`, checks of every archive and of the start's
  `[schema] drift: none`), delete nothing (the current state is backed up or checked empty; `data/` and `skills/` are
  moved aside with a timestamp) and recreate the containers. It replaces the `artex-restore.sh` block of
  docs/schema-upgrade.md and the step-by-step commands of README "Restoring a backup", which on a new host could not be
  followed without deviations.
- **Only this installation's task containers (backup and restore only; see the limit below).** `scripts/task-containers.sh list|stop` selects the containers labelled
  `artex.managed_by=artex-runner` whose bind mounts come from this installation's `data/tasks` or `data/egress-audit`.
  The documented `docker ps -q --filter label=artex.managed_by=artex-runner | xargs -r docker stop` stopped the task
  containers of every installation on the Docker daemon.
- **Consistent cron backups.** `scripts/backup.sh --stop-services` stops `artex`, `artex-runner` and this
  installation's task containers before the backup, fails if one still runs, and starts the services that were
  running again afterwards, also after a failure. The documented cron line uses it; the old one left task containers
  writing to `data/tasks` during the archive.
- The restore command in the `scripts/backup.sh` header now has `set -o pipefail` and `psql -v ON_ERROR_STOP=1`.
- The data archive is extracted into a staging directory first, so a failed extraction leaves `data/` as it was.
- `.dockerignore` leaves out `backups`, `data.before-restore-*`, `skills.before-restore-*` and `restore-staging-*`:
  they belong to root (mode 0700) after a backup or restore, so `docker compose build` failed with `permission
  denied`, and the dumps would otherwise be sent to the build context.
- The cron line creates `backups/` first: its log redirection failed on the first run.
- Review fixes: `scripts/task-containers.sh` fails on any Docker error instead of reporting "none running", compares
  canonical paths (`realpath -m`), reads the host roots from the runner container, and refuses a root of `/`;
  `scripts/restore.sh` waits for the end of the database's first initialisation, restores the dump in one transaction
  (`psql -1`), accepts an absent database on a rerun, restores `data/` before the database on a new host (so every
  failure before stage 6 can be rerun in the same mode), waits for the listen line before its start checks, and
  checks the skills archive like the data archive.
- No change to the server, the runner or the image contents. Without `--stop-services`, `scripts/backup.sh` behaves as before.
- **Documented limit (owner decision Q-B6b):** one ARTEX installation with a task sandbox per Docker daemon. The
  runner still adopts every `artex.managed_by=artex-runner` container on its daemon at start; these procedures do
  not isolate installations from each other. README, SANDBOX.md and the upgrade notes describe the check of the
  daemon before install and upgrade, and recommend separate hosts or VMs for independent installations. Runner fix after v0.9.0m: #837.

### Fixed: the worker no longer mounts the task directory inside its own `/tmp` or `/home/exec` (Refs #782, Refs #559)

- Since #782, a sandbox worker also gets its task directory at the panel's path, `ARTEX_WORKSPACE_ROOT/<id>`. With
  `ARTEX_WORKSPACE_ROOT` under `/tmp` or `/home/exec`, that path lay inside the worker's scratch tmpfs. A worker's
  `rm -rf /tmp/*` then deleted the task's files on the host (found by the B19 live test on #782's merge commit).
- The runner now leaves the second path out, keeps `/workspace` only and logs why, when the path is equal to, a parent
  of or inside `/tmp` or `/home/exec`, as it already did for `/workspace` and the system directories. The path is
  checked after normalisation (`..`, `.`, repeated and trailing slashes).
- The shipped compose files (`/app/data/tasks`) are not affected. A worker that already exists keeps the mounts it was
  created with until the runner replaces it for its own reasons. No worker of an active task is recreated or
  interrupted for this.
- `release-evidence.yml` runs the B19 step with `TMPDIR=$RUNNER_TEMP`, so the live tests' temporary roots are not
  under `/tmp`. B19 also runs the new live regression `TestDockerWorkerTmpRootKeepsTaskFiles`.


### Security: custom tool boundaries, follow-ups (Refs #889, Refs #559)

- **Proxy and url userinfo is masked in every spelling.** The tool list showed the password of a proxy written as
  `//user:pass@host` or `user:pass@host`. User and password are now masked for every spelling, an `@` that may end a
  password masks the whole value, and saving a listed tool keeps the stored value.
- **Behind a proxy an IP-based rule is refused, not treated as name-only (GHSA-9v26).** A proxy (recording, global,
  environment or a tool's own) resolves the destination name itself, so the address a rule judged is not the address
  reached. WebFetch and `http` custom tools, and every redirect hop, now refuse a name that only an IP/CIDR allow
  rule admits, with `TARGET_PROXY_IP_SCOPE`. Domain and url rules, the task scope's domains and literal addresses
  keep working. The recording proxy does not pin the address either (go-mitmproxy dials by name), so it is treated
  the same. Block rules, the built-in denylist and the scope's address filter are still judged on the local
  resolution only behind a proxy.
- A task-bound run outside `ARTEX_SANDBOX=required` checks a custom tool's own proxy against its task scope (refusal
  `TASK_SCOPE_DENIED`), as required mode does through the sandbox dialer.
- Intercept rules see the structured operation of an `http` custom tool: method, url, headers and body are matched as
  decoded text too, so the built-in DELETE rule matches `"method":"DELETE"` and a newline or quote in a body no
  longer escapes a rule.
- The decoded text also carries the effective method: the values of `X-HTTP-Method-Override`, `X-Method-Override`,
  `X-HTTP-Method` and `X-Method`, `_method` in the query or a form body, and a `method` / `_method` key of a JSON object
  body each become a method line, so the DELETE rule matches them. Other encodings (XML, multipart, nested JSON, an
  override only the origin defines) are not read: a rule cannot see them.
- Every custom tool call is now judged by the intercept rules on the operation it will run (the rendering the test
  endpoint checks), whether or not its key is on the intercept-enabled list. An unreadable rule set refuses the call.
  An agent's call of a `command` custom tool is now decoded like `Bash`, so some templates that used to run are
  refused or ask for approval.
  An approval of a call's parameters does not cover the rendered operation: an `ask` rule that matches both asks twice.
  Every edge of that check fails closed (no interceptor, unreadable or failing rule reload). The record under the tool's key, which an approver and an analyst read, names the matched rule, shows a stored tool proxy only as scheme, masked userinfo, host and port (or masks it whole), and holds no stored header, body, url credential, and shows a stored path segment, query value or host label only when it is a short plain word, a version or a short number (default-deny; the fragment is dropped); for a command or script it shows the parameters and says the rendered text is hidden.

### Security: task scope and task rules in every sandbox mode, for tasks and retests; remote MCP disabled for them (Refs #794, Refs #805, Refs #559)

- **Behaviour change for `ARTEX_SANDBOX=off`** (with or without the administrator LAB mode). A task's authorised scope
  (`task_scope`), its target rules and the global target rules now apply cumulatively to every run bound to the task:
  its worker, planner and main-agent runs and every turn of a finding retest, which acts for the task that filed the
  finding. `WebFetch`, its redirects and `http` custom tools are checked against the scope in the panel's target
  policy (`TASK_SCOPE_DENIED`), on the same resolution as the rules, and only admitted addresses are dialled.
- With `ARTEX_SANDBOX=off`, task runs and retests no longer get the tools that would run on the panel, where the scope
  cannot be enforced: `Bash`, `command` and `script` custom tools, the interactive shell tools, the SDK background
  tools and stdio MCP servers (so also the skills that work through `Bash`). They are withheld at session assembly,
  stdio MCP servers are not started, and a call is refused again before it runs, with a message that names the mode
  and the reason. Use `ARTEX_SANDBOX=required` (the default) to run them in the task's worker.
- A finding retest now runs under the block and allow rules of the finding's task in every mode (it used to get the
  global rules only), on its executing turn and on every follow-up turn. A retest whose finding is gone or cannot be
  read is refused instead of running with the global rules.
- **Deliberate, temporary restriction: remote MCP tools are disabled for task runs and retests in every mode** (also
  with `ARTEX_SANDBOX=required` and in LAB). A remote MCP server (`http`, `sse`) makes its own connections, so a task's
  scope cannot be enforced on them. Task-bound runs do not connect remote MCP servers, do not get their tools, and a
  call that still arrives is refused with a message saying so. MCP server configurations are kept, and conversations
  that belong to no task use them as before. Per-server and per-tool declarations, scope enforcement and per-task
  authorisation follow after the release (#805).
- Every such refusal (a withheld tool, a refused call, an MCP server not started or not connected) is written to the
  server log as `[audit] scope-refusal …`, without the call's arguments or results. A refusal in a task's own run is
  also recorded in the task's audit of blocked calls (`GET /api/audit?task=<id>`, in memory, lost on restart: every
  refused call, and once per task the withheld tools of each kind and each skipped MCP server); a
  retest's record is the log line and the retest conversation's activity trace.
- **Upgrade warning for `ARTEX_SANDBOX=off`:** a task reaches only its approved scope (`manual` and `agent`
  `task_scope` rows plus its `allow` rules). An existing task with none of these reaches nothing: every WebFetch and
  `http` call of its runs and retests is refused with `TASK_SCOPE_DENIED`. Add the task's targets to its scope before
  resuming it, and use `ARTEX_SANDBOX=required` for `Bash`-based work.
- A retest of a finding that belongs to no task (never filed by one, or its task was deleted) is refused (HTTP 409 at
  start; any turn of an existing one is refused and the retest sealed). A task deleted during a run makes its target
  rules unavailable, so the run's fetches are refused instead of falling back to the global rules.
- Conversations bound to no task are unchanged; `ARTEX_SANDBOX=required` is unchanged apart from remote MCP. See
  `docs/SANDBOX.md`, "What `off` mode refuses to task runs and retests", and `docs/mcp-remote-clients.md`.


### Removed: Java, jadx and the build-only packages from the panel image (Refs #747, Refs #559)

- bbot's `--install-all-deps` installs Java (for its `jadx` module) and a C toolchain with `-dev` packages (to compile
  massdns, masscan and medusa), plus `python3-apt` for Ansible. The panel `Dockerfile` now removes them after the
  install, as the tools base `slim` target already does: every library the tools load is kept (`check-tools.sh
  scan-libs`, plus `libpcap0.8`, `libssl3`, and `file` with `libmagic1`), then `default-jre*`, `openjdk-17-jre*`,
  `java-common`, `gcc`, `make`, `autoconf`, `automake`, `libtool`, `libssl-dev`, `libpcap0.8-dev`, `manpages-dev` and
  `python3-apt` are purged with
  their unused dependencies (153 packages in a local build, among them `linux-libc-dev`, `libc6-dev` and the
  `libgd3`/`libavif15`/`libheif1`/`libaom3` chain). The list is in `/usr/share/artex/panel-removed-packages.txt`.
  Playwright's `--with-deps` step installs 34 of them again for Xvfb (Mesa, LLVM, X libraries), so the image goes from
  422 to 303 packages.
  jadx is removed. bbot's core-dependency marker is copied to the tool home, so bbot does not look for the build tools
  at start. The build fails if Java, gcc, make, `linux-libc-dev`, `libc6-dev`, `libaom3` or `python3-apt` are present
  after the purge or come back with Playwright's system dependencies, if `file` is missing, or if masscan cannot load
  `libpcap0.8`.
- Removed in v0.9.0m with the build toolchain: binutils (`strings`, `objdump`, `readelf`, `nm`) and `lsb_release`;
  Java and jadx. `file` stays.
- Consequence: jadx is **not operational** in the panel image or in the tools base `slim` variant: bbot still lists its
  `jadx` module, but the module has no binary there (APK decompiling) and nothing installs one at run time. Removing or
  gating the module is post-release (#771). Java, jadx and the toolchain are available only in the `full` variant of
  the tools base image. `xvfb` and its Mesa/LLVM chain stay in v0.9.0m (owner decision 2026-12-28: the api-recon
  browser harvest can run a headed browser); minimizing them is post-release (#770). `dnsutils` and `vim` stay (owner decisions on #747). The compiled
  tools (masscan, massdns, medusa) stay and run. Debian's Python 3.11 goes with `python3-apt`; `python3` on PATH is the
  image's Python 3.12.
- Owner decisions of 2026-12-27 on #747, items 2 and 4. Tool profiles: `docs/SANDBOX.md`.

### Fixed: a database restored from a 0.9.0m dump no longer reports schema drift (Refs #393, #559)

- The startup drift report compared the text of `pg_get_constraintdef`. The CHECK of migration `5024` deparses as
  `((a AND b) AND c)` after the migration and as `(a AND b AND c)` after `pg_dump` and a restore, so every restored
  database logged `drift: 1 difference ... changed constraint asm_api_response_declarations.asm_api_response_declarations_description_check`
  (upgrade gate scenario D, check D7b). The catalog now drops the parentheses of an AND chain nested in another AND
  chain before it hashes a constraint (`db/catalog/normalize.go`); nothing else is normalized, and a definition the
  normalization does not fully understand is hashed unchanged. The reference catalog is regenerated: three
  constraint lines change (`asm_api_response_declarations_description_check`, `asm_api_operation_claim_changes_added_check`,
  `asm_run_coverage_attempts_check`), no migration changes.
- New test `TestUpgradeDumpAndRestoreIntoAFreshDatabaseHasNoDrift`: migrate, `pg_dump`, restore with `psql` into a
  fresh database, start, require `drift: none`. The upgrade gate minimum is 263.

### Removed: fingerprintx from the images (Refs #553, Refs #559)

- bbot's `--install-all-deps` installed the `fingerprintx` binary (built with Go 1.19.5; Critical findings in the Go standard
  library, among them CVE-2023-24538, CVE-2023-24540, CVE-2024-24790 and CVE-2025-68121). The root `Dockerfile` and
  `docker/base/Dockerfile` now remove the binary and bbot's `fingerprintx` module from the bbot venv. Removing only the
  binary was not enough: with `--no-deps` a scan still loaded the module without an error, and without `--no-deps` bbot
  downloaded the binary again. Now `-m fingerprintx` and the `tech-detect` preset stop with `Could not find scan module`
  before the scan starts (bbot exits 0), and the `service-enum` flag is gone. Both Dockerfiles check that with a dry run;
  `docker/base/check-tools.sh` has rows that fail if the binary or module is present or the dry run does not stop.
- The bbot-recon skill no longer lists `fingerprintx`, names `nmap -sV` for service detection, and says that bbot's
  `legba` and `medusa` modules get almost no input without it (they act on `PROTOCOL` events); credential testing runs
  the standalone `legba` against services `nmap -sV` confirmed. A maintained, security-verified replacement is tracked
  separately.

### Fixed: bbot's legba module can run in the panel image (Closes #691)

- The root `Dockerfile` leaves the `legba` binary in bbot's temp directory no longer. Like `docker/base/Dockerfile`,
  it moves it into `/opt/bbot-home/.bbot/tools/legba`, links it into `/usr/local/bin` and into the tool home, and
  checks it against a pinned per-architecture sha256 and its exact version (1.1.1). Before, `command -v legba`
  failed for the tool user, so the bbot-recon skill's `legba` module (scans run with `--no-deps`) could not start.
- The build checks as uid 30002 that `legba` is found on PATH and through the tool home's link.

### Security: the Sigma compiler requires tool isolation `enforced` (Refs #556)

- Owner decision of 2026-12-26 on #556. With `ARTEX_DETECT_SIGMA_COMPILER` set, the server refuses every compile
  request while tool isolation is not `enforced`, and checks again before each one. It returns
  `CompilerRefusedError`, the rule stays `unvalidated`, and the compiler never runs as a fallback.
- At startup the server also checks that lower-trust processes (the tool user, group or others) cannot modify any of
  these. If they can, the compiler is refused until the next start:
  - the compiler executable and the target of its symbolic links;
  - its venv (every entry);
  - the server user's home and the pySigma cache below it;
  - the script and mapping files named in `ARTEX_DETECT_SIGMA_ARGS`, with their symbolic link targets;
  - every entry of the directory of each file named there (the script's directory among them, which Python puts first
    on `sys.path`), whatever the argument order, and every entry of a script directory given as the script
    (`__main__.py`);
  - every directory above each of them.
- The server log records the compiler's exit code and what it means (`3`: prohibited import refused), and each
  refused compile request with its reason. The compiler's message is never logged.
- A refusal is logged at startup. `GET /api/detection/status` shows it as `validation.sigma_compiler_refused`, with
  no path. Details: `docs/detection-validation.md`.

### Security: runtime import block in the Sigma compiler script, defense in depth (Refs #556)

- `scripts/detect/sigma_to_kql.py` installs a `sys.meta_path` import block before it imports pySigma. It refuses
  `diskcache`, `sigma.data.mitre_*` and `sigma.validators`, the same set the `sigma-compiler` test guard checks plus the
  validators package that leads to it. An attempt, even one that library code catches, or a prohibited module already
  loaded ends the run with exit 3, `prohibited import refused: <module>` on stderr and no query. The server reports it
  as a compiler failure, never as a rule error.
- **Defense in depth, not remediation** of GHSA-w8v5-vhqr-4h9v / CVE-2025-69872: diskcache 5.6.3 stays installed in the
  operator's compiler venv under the v0.9.0m-only exception (owner decision of 2026-12-25 on #556). Normal Sigma-to-KQL
  output, the empty environment, the disabled socket and the resource limits are unchanged.
- Three new `TestSigmaScript*` tests (explicit refusal of each module, fail-closed during compilation including a
  swallowed `ImportError`, isolation unchanged on a MITRE-tagged rule). `scripts/sigma-compiler-gate.sh` now expects at
  least 10.

### Changed: the Sigma compiler's diskcache guard hooks imports and covers every mapped log source (Refs #551, #528)

- `TestSigmaScriptNeverLoadsDiskcache` now compiles one benign rule with valid MITRE ATT&CK tags for each of the five
  log sources of `scripts/detect/mapping.default.json`. A `sys.meta_path` hook refuses and records any attempt to
  import `diskcache` or `sigma.data.mitre*`, and the modules loaded at exit are still checked. The new
  `TestSigmaScriptImportGuardCatchesAForbiddenImport` is the positive control: a script that attempts both imports
  must be caught, and neither module may end up loaded. Both run in the required `sigma-compiler` CI job, which now
  expects 7 passing tests. No compiler, mapping or dependency change.
- `docs/detection-validation.md` no longer says CI skips the real compiler tests, and gives the local reproduction
  command (`scripts/sigma-compiler-gate.sh [VENV_DIR]`).

### Security: task archives are administrator-only and audited; no agent tools without verified isolation (Closes #673)

- **Before this fix:** `GET /api/task-archives[/{id}]`, `POST /api/task-archives/{id}/restore`, `DELETE /api/task-archives/{id}` and their batch routes were `any`-class. Any signed-in analyst could list every account's archives, read their metadata, and queue a restore or delete of an archive another account created. With tool isolation not active, an analyst could also drive an agent's `Bash` to read, change or delete every archive package. This was verified with synthetic fixtures.
- **Archive routes (owner decisions Q1, Q2):** the six routes above and archive creation, `POST /api/tasks/{id}/archive` and `POST /api/tasks/archive/batch`, are `admin`-class (`server/testdata/route_classes.txt`); an analyst gets `403 forbidden_role`. Tasks are shared, so archiving one removes it from every account's live list: a privileged state transition. This supersedes #77 AC10 ("archive and restore for both roles"). Tasks have no owner, so there is no per-user archive scope to grant instead.
- **Audit (Q4):**
  - A refused call is logged as `[authz] denied route=... path=... user=... uid=... role=... remote=...` (a refused batch is one line).
  - Every creation, list, read, restore and delete by the administrator is logged as `[task-archive] action=create|list|get|restore|delete archive=... task=... operator=... uid=... remote=... result=...`, one line per batch item. A list names the archive and task ids it returned. No line carries archive contents, package paths, search strings or credentials; user-controlled fields cannot forge another field (Unicode spaces and format characters are neutralised).
- **Fail-closed without verified isolation (Q5, final matrix of 2026-12-26).** One check, `sandbox.Authorize`, decides who may hold execution-capable tools (`docs/tool-isolation.md`, "Deployment modes"):
  - `enforced`: everyone, under the usual RBAC. Any other status (`degraded`, `unavailable`, `disabled`, never activated, unknown): nobody, except sessions an **administrator** started while the operator set **`ARTEX_INSECURE_ADMIN_LAB=1`** (exactly `1`): a trusted single-administrator lab, reported in the start-up log, the session trace, `/api/stats` and the banner as **not a secure multi-user deployment**. The LAB mode never overrides RBAC, network or tool policy.
  - Analysts and automatic work with no initiator (resumed task workers, planner rounds, intents, retests, scheduled turns, start-up MCP discovery) get no tools unless isolation is enforced.
  - The check runs at session creation and before every tool call (a status that drops at run time takes the tools away and ends the tool processes), at every stdio MCP spawn and in `POST /api/tools/custom/test`.
  - While the status is not `enforced`, analysts are **read-only**: every `any`-class write answers `403 isolation_not_enforced` and is audited (only the password change is exempt).
  - `ARTEX_ALLOW_ANALYSTS_WITHOUT_ISOLATION` is deprecated (warning at start; removal in #689).
  - The finding detector and ASM keep running in every isolation state (owner decision Q1 on #673, 2026-12-26): their tools are reviewed **server-native operations** that start no external process, give no arbitrary filesystem access or command execution, keep every authorization, network, scope and exclusion policy, and cannot gain tools at run time. The exception is a fixed registry (`serverNativeTools` in `agent/capability.go`); any other tool goes through the matrix above. The detector's Sigma compiler validation is **not** server-native: it runs only while isolation is `enforced` (#677).
  - `/api/stats` `tool_isolation` gains `deployment`, `multi_user_supported` and `lab_mode`. `/api/health` stays silent about isolation.
  - A rootless isolation fix needs a change of architecture and is deferred.
- **Upgrade note:** binary and non-root installs, `ARTEX_TOOL_ISOLATION=off` and hosts whose status is `degraded`, which ran agents with a warning, now refuse execution-capable tools until isolation is enforced or, for an administrator's own sessions only, `ARTEX_INSECURE_ADMIN_LAB=1` is set. A refused worker intent becomes `blocked` (rerun it afterwards); nothing retries in a loop.
- **Unchanged:** no route streams an archive package. A source test pins that only the archive routes and worker call the archive store, so no agent tool reaches archives through the API.
- **Web:** the Tasks page shows the Archived tab, the row Archive action and the batch Archive button to the administrator only. The mock mirrors the admin class and the new modes (`?isolation=lab`).

### Changed: a truncated, empty or invalid legacy `assets.json` refuses the legacy history import (Refs #386)

- The one-time legacy ASM history import (`db.ImportASMLegacyHistory`, migration 5020) used to skip a legacy run whose
  `assets.json` was cut at its cap and count it in `runs_truncated`, and import the rest of the schedule. Following the
  owner decisions of 2026-12-25 on #386 (option B, then the #675 round), a run the import reads now refuses the import
  of its whole schedule when its `assets.json` is cut at its cap (`reason=artifact_truncated`), is well-formed but has a
  field this release does not know (`reason=artifact_schema_incompatible`, new), or is empty, whitespace only or
  otherwise not a valid `assets.json` (`reason=artifact_invalid`; an explicit `[]` stays valid). The schedule is
  rolled back as a whole: no imported row, no marker, the runs, artifacts and baseline are untouched, it stays pending
  and is never reported as imported, and every start refuses it again. The log line names the schedule, the run, the
  reason and the retained artifacts, and never quotes the artifact.
- **Preflight.** The import checks its selection (flags first, then content) before it takes the schedule's inventory
  lock or writes anything, and repeats the checks under the lock. A refused schedule costs reads only at each start: it
  no longer re-imports and rolls back up to a minute of work while holding the lock, and refused schedules no longer
  starve the schedules after them.
- **Retention.** While a schedule's import is pending, the artifact retention keeps the `assets.json` of the runs the
  import reads (at most the newest 500 legacy runs; new runs never join the set) and logs what it keeps and its size;
  everything else follows `retention_runs`, and the set is released once the schedule is imported. Retention therefore
  no longer ends a refusal by pruning the history, which would have imported the schedule without it.
- Documented bounds are not refusals: runs, assets and observations over the import bounds, candidates and single
  facts the inventory does not accept (for example a family of more than 32 addresses) are still counted and imported,
  and an artifact of a run the import does not read (durable, unfinished, past a bound) is not checked.
- **Originals of schedules v0.8.9m imported with `runs_truncated > 0`** (owner decision Q-R of 2026-12-26 on #675):
  the retention no longer deletes the `assets.json` of their legacy runs (the cut originals and the imported ones),
  across restarts, upgrades and retention cycles. Above 500 originals per schedule the protection is reported as
  exhausted and still deletes nothing. The state is on `GET /api/asm/schedules/{id}/legacy-protection` (admin) and in
  the `[asm]` log lines of every start and prune. Only `POST /api/asm/schedules/{id}/legacy-protection/release` with
  `{"confirm": true}`, admin only, removes it; it records the operator and what was protected, and every admin attempt
  (including an unconfirmed one) is logged as an `[audit]` line.
- A legacy `assets.json` that is exactly `null` is read as `[]` (owner decision Q-N); other non-list values, trailing
  data (including a stray `]` or `}` after a complete value) and `null` entries in the list are `artifact_invalid`.
- No migration. Schedules already imported by v0.8.9m keep their markers and rows (their `runs_truncated` may be
  non-zero) and are not imported again. A database backup holds the same cut bytes, so restoring one does not lift a
  refusal; the operator procedure and the open disposition of a permanently truncated original are in
  `docs/schema-upgrade.md` (migration 5020, "Refused artifacts").

### Changed: diskcache exception re-decided for v0.9.0m only; pre-tag candidate validation on the exact SHA (Refs #556, #555, #663)

- Owner decision on #556 (2026-12-25): `scripts/detect/osv-scanner.toml` replaces the v0.8.9m diskcache entry
  (GHSA-w8v5-vhqr-4h9v / CVE-2025-69872, diskcache 5.6.3) with a release-specific one: `release=v0.9.0m`, approved
  2026-12-25, `effectiveUntil` 2027-01-24, never renewed automatically. Conditions, affected artifact (the optional
  operator-built Sigma compiler venv) and re-evaluation triggers are recorded beside the entry.
- Pre-tag candidate validation: `security-audit.yml` `workflow_dispatch` takes `candidate_sha` next to
  `release_candidate`. Every audit job checks that it audits exactly that commit and fails closed otherwise; a
  hand-dispatched candidate without the SHA is refused. `docs/RELEASE-SIGNING.md` describes the run.
- `scripts/security-audit.sh`: an exception recorded for a release whose tag does not exist yet is live only while
  that release is newer than every `v*m` tag and every `v*m` tag is an ancestor of HEAD. Without a candidate it is
  shown as **PENDING** (pull request and weekly runs); with the matching candidate it is validated for that commit;
  any other candidate, a newer or parallel tag, or the expiry lapses it. A candidate is also lapsed by an existing
  newer tag. Expiry checks, scanner-execution checks and fail-closed behaviour are unchanged; no override is allowed
  in CI.
- Any diskcache version other than exactly 5.6.3 is a finding (owner decisions on #556, 2026-12-26): it is
  unreviewed dependency drift and fails closed until the owner assesses it. This covers every requirements manifest
  the audit scans and every specifier form (`==`, `===`, `~=`, ranges, unpinned, extras, markers, trailing `.0`,
  whitespace, direct references) and the versions osv-scanner resolves. Only `==5.6.3` (or `5.6.3.0`) and `===5.6.3`
  pass. 5.6.4 is 5.6.3 with a new version number, outside the advisory's range only, and not remediation.
- PENDING (pull request and weekly runs) is accepted by the owner under the fail-closed conditions above, and the
  summary says that it is not release authorization. `docs/RELEASE-SIGNING.md`: the pre-tag candidate run on the
  exact SHA is required, its run URL and SHA are recorded in the release checklist (#559), the release-time audit in
  `release.yml` stays mandatory, and automated verification of the earlier run is deferred until after v0.9.0m.
- A malformed `release_candidate` or `candidate_sha` is echoed only sanitized (at most 80 characters, anything but
  letters, digits, `.`, `_` and `-` as `?`), and every scanner error's `::error::` data is escaped (`%`, CR, LF), so a
  dispatch input cannot inject a workflow command into the log.
- `docs/detection-validation.md`: the compiler's pySigma cache directory is the server uid's home (`/root` in the
  image, not writable by the tool user); with tool isolation `unavailable` or `disabled` tools share that uid, so the
  Sigma compiler is configured only while tool isolation is `enforced` (owner decision of 2026-12-26; #677 enforces
  it in the server).

### Fixed: sandbox-required WebFetch and http tool reach in-scope domain targets again (Refs #658)

- With `ARTEX_SANDBOX=required` (the default), the sandbox scope dialer passed the address it pinned to `TargetGuard`, which keyed its checked set by host name. Every directly dialled in-scope **domain** was therefore refused with `TARGET_POLICY_UNAVAILABLE` (the http tool showed `request failed: other`). Only IP literals worked. The guard now looks up the name the sandbox dialer pinned, and dials the sandbox's address only if it also checked that address for the same name and port. Both checks still apply, and a disagreement between them is refused. A proxy configured by name now matches as well. Unchanged: with capture on, required mode refuses the loopback recording proxy (#647).
- Refusals at connection time and on redirect hops are now typed (`*agent.TargetError`, `errors.Is(err, agent.ErrPolicyRefused)`) and reach WebFetch and the http tool as their code instead of `request failed: other`: `TARGET_SANDBOX_MISMATCH` when the sandbox pinned a name to an address the target policy did not check for that name, `SANDBOX_EGRESS_DENIED` when the task's sandbox scope refuses a connection or redirect hop (fixed reason, no host or address), and the existing `TARGET_*` codes for the target policy and the control-plane denylist. Each redirect hop is decided by both layers for its own name; an approval for one name never authorises another.
- WebFetch now runs the sandbox scope check on every redirect hop's URL as the http tool does. Through a WebFetch or environment proxy the sandbox dialer only sees the proxy, so a redirect hop outside the task scope used to be fetched through the proxy with the target policy's approval alone. The initial-URL sandbox refusal of both tools is now `SANDBOX_EGRESS_DENIED` with a fixed reason too (it used to forward the sandbox's text, which can name resolved addresses).

### Fixed: ASM no longer reports a TLS value the run did not observe as a certificate change (Refs #654)

- In a partial run or a run with a coverage version, a baseline TLS value that the current run lacks is now carried into
  `assets.json` and produces no `certificate_changes` entry. This covers the whole `tls` (TLS probe not run, failed,
  timed out, interrupted) or a single empty `fingerprint`, `issuer` or `not_after`. It used to produce false `X -> ""`
  entries, then `"" -> X` entries on the next run that observed the same certificate. With a coverage version the
  carried value is listed in `changes.json` `unverified` with the new kind `tls`, reason `not_capable` (ADR 0022 C1: no
  check can establish a TLS value absent). A different certificate that the run observed is still a change. A legacy
  complete run keeps the legacy rule. A legacy partial run, such as a salvaged interrupted run, now carries the value too.
- The carry ends only when the asset is removed, or when, in a run with a coverage version, a qualifying `port_scan`
  closed every port of the asset and the run observed no other port (owner decision Q2 on #654). The closure is listed
  in `closed_ports`, with no certificate change to an empty value. ADR 0022 section 2.4 records this narrow TLS-only
  exception.

### Security: the recording proxy listens on the container's loopback and is no longer published (Refs #657)

- The traffic recording proxy has no authentication. The image started it with `-proxy :8788`, so it listened on
  every interface of the `artex` container, and the Compose files published it on the host's `127.0.0.1:8788`. Local
  users of the Docker host and containers on the Compose `default` and `runner-net` networks could use it as an open
  forward proxy and MITM: egress from the ARTEX process (including the credential-free egress forwarder, and the
  global egress proxy as its upstream with capture on), without target policy, writing unattributed exchanges into the
  traffic store. Workers were not affected, and nothing was published on external host interfaces.
- The image now starts it with `-proxy 127.0.0.1:8788` (the binary's default) and no longer `EXPOSE`s 8788.
  `docker-compose.yml`, `example-deployment/docker-compose.yml` and `example-deployment/docker-compose.lan.yml` no
  longer publish 8788. `docker-compose.bench.yml` (host networking, not buildable as shipped) documents that the proxy
  must stay on loopback there.
- Unchanged: the panel's own users of the proxy (WebFetch, the http tool, tool processes, the browser MCP server,
  asset enrichment) run in the same container; the address they get is `http://127.0.0.1:8788` as before.
- There is no supported non-loopback setting until proxy authentication exists (#656). New tests in `cmd/artex` pin
  the loopback default, the image's `-proxy` and the absence of an 8788 publish in the shipped Compose files.
- **Operator migration:** setting `HTTP_PROXY=http://127.0.0.1:8788` on the Docker host no longer works. Use the
  traffic capture browser extension (authenticated `POST /api/traffic/ingest`) for manual capture, or run a one-off
  request inside the container (`docker compose exec artex curl -x http://127.0.0.1:8788 ...`); see README.md,
  "Traffic recording proxy". A local override that still publishes `127.0.0.1:8788:8788` starts but leads nowhere;
  remove it. A custom `command:` with `-proxy :8788` restores the old exposure; change it to `-proxy 127.0.0.1:8788`.

### Security: the recording-proxy checks recognise IPv4-mapped loopback (Closes #668)

- A detection run refuses an LLM profile, and the detection validator refuses an egress proxy, when the proxy is
  the traffic recording proxy. Both checks compared a fixed list of host spellings (`127.0.0.1`, `localhost`, `::1`,
  `0.0.0.0`, `::`), so `http://[::ffff:127.0.0.1]:8788`, `[::ffff:7f00:1]`, `[::ffff:0.0.0.0]`, `127.0.0.2` or
  `0:0:0:0:0:0:0:1` reached the recording proxy's listener and were accepted.
- Both checks now use one helper (`localaddr`): every loopback address of IPv4, IPv6 and their IPv4-mapped forms,
  the unspecified addresses, `localhost` in any case with or without a trailing dot, and the empty host are one
  local host; an IPv6 zone is ignored. Non-local hosts are compared in canonical form (`::ffff:10.0.0.5` is
  `10.0.0.5`), and a port as the number dialled (`08788` is `8788`). The server check also reads the profile proxy as
  `net/url` does, as the LLM client does, and refuses when either reading matches.
- The legacy `inet_aton` spellings (`127.1`, `0x7f000001`, `2130706433`) are host names, not addresses, as they are
  to Go's dialer (the shipped build is `CGO_ENABLED=0`): they are not treated as loopback. The checks only ever
  refuse more than before; nothing that was refused is accepted.

### Changed: a killed instance no longer holds the schema lock until its migration statement ends (Refs #393)

- At startup, the dedicated migration connection (the session that holds the schema advisory lock) now sets
  `client_connection_check_interval = 200ms` for its own session, before it takes the lock. If the ARTEX process
  dies in the middle of a migration statement (SIGKILL, OOM kill, crash), PostgreSQL notices the closed connection
  within about 200 ms, aborts the statement and rolls the migration back. The schema lock is then free, so a restart
  no longer waits silently for a lock wait or a long data statement to end.
- Scope:
  - Only that session. The value is reset before the connection goes back to the pool, or the connection is
    discarded if the reset fails.
  - No server, database or role setting is changed.
  - Migration atomicity is unchanged.
- A smaller non-zero value already set by the server, database, role or connection string is kept, and logged.
- The setting is best effort and never fails a start. A server without the parameter (PostgreSQL before 14) or one
  that rejects it (a platform without `POLLRDHUP`) is logged as `[migrate] client_connection_check_interval: ...`.
  The start then goes on as before.
- The check detects a closed connection. It does not detect a silent network partition, which needs TCP keepalive.

### Added: pure ASM baseline-mode type and mode C cycle model (internal, not wired; Refs #340)

- `asm/baseline_mode.go` (`BaselineMode` A/B/C, strict parse and JSON, availability gate with a typed conflict for
  B and C) and `asm/cycle.go` (cycle states, cycle revision over the canonical effective owned-prefix set, bounds,
  item completion, per-fact verdict with dedupe by evidence identity). The owned prefixes are canonicalized to the
  minimal CIDR set of the addresses they cover (IPv4 and IPv6 separately), so reordering, duplicates, covered
  prefixes and equivalent decompositions keep the cycle revision, and canonicalization never broadens the set.
  `CycleEvidenceID` is a type distinct from work item IDs. No production code references them; no behaviour changes.

### Security: proxy credentials recorded before #656 are removed from the traffic store, the search index and legacy files, and filtered from finding evidence (Refs #656)

- Before #656 the recording proxy stored the client's `Proxy-Authorization` in request heads. Old full-text index
  entries let a substring search (traffic UI search, `traffic_search body_contains`) recover such a credential one
  character at a time, and finding evidence snapshots frozen before the fix served it through the evidence API and
  tool, the exports and the detection agent's input. No in-tree client sends a proxy credential.
- **Evidence policy (B1).** Stored and served request and response heads now lose only proxy-authentication
  material (`Proxy-Authorization`, `Proxy-Authentication-Info`, including malformed, folded, lone-CR, bare-LF-split
  and injected forms).
  `Connection`, `Transfer-Encoding`, `TE`, `Upgrade`, `Content-Length`, `Keep-Alive` and the headers `Connection`
  names are kept as request-smuggling and upgrade evidence. The recording proxy stores the observed incoming request,
  not the forwarded one; forwarding still strips every hop-by-hop header. Served evidence carries `evidence_view`
  (`sanitized`, `redaction_policy: artex/evidence-redaction/v2`, `head_modified`, `wire_exact: false`,
  `req_head_source`): a served head is never a wire-exact copy. `req_head_source` is `observed_request` only for
  exchanges recorded since the first start of this build, and `forwarded_or_unknown` for every older one.
- **Public snapshot IDs (B2).** Snapshot IDs are content hashes over the stored head, an offline oracle for a pre-fix
  credential. Bindings in the API, agent tools and exports now show `ev1_…` HMAC-SHA-256 public IDs
  (`snapshot_id_scheme: hmac-sha256/v1`) instead; internal IDs, stored rows, integrity checks and task archives are
  unchanged. The secret is `data/secrets/evidence-id.key` on the data volume (mode 0600 in a 0700 directory, closed
  to tools under isolation, hidden from the file manager, archives and agents), so public IDs survive container
  recreation and upgrades. It is created only for a store without evidence. When it is missing while evidence
  exists, no IDs are served and the state is reported (`GET /api/evidence/id-key`, `/api/stats`) until an
  administrator restores it (`POST /api/evidence/id-key/reload`) or rotates explicitly
  (`POST /api/evidence/id-key/rotate`, audited). **Back it up with the database.**
- **Traffic store.** The first start rewrites every affected `req_head` and its index entry in the same transaction,
  in batches (inline before the proxy starts for a small store, in the background for a larger one; body search is
  off until it is done). Legacy `request.http` files are rewritten atomically (temporary file, fsync, rename) with
  their body and other headers unchanged, through a path checked to contain no link. Progress survives restarts. A
  file that cannot be rewritten keeps `logical_sanitization: pending` (`legacy_files_failed`) and is retried at
  every start. A later evidence-policy version scans the store again. Rows recorded by an older release after a
  downgrade are found at the next start of this build (a persisted high-water mark) and cleaned the same way; until
  then the cleanup is reported `pending` (`unremediated_rows`).
  Triggers in the store's schema, which older releases run too, record any write by another build; a write, a
  leftover marker of an unclean shutdown or a missing trigger puts `physical_cleanup` back to `pending`
  (`physical_invalidated`), so rows an older release wrote and deleted again are compacted away as well. The first
  upgrade from a release without the triggers therefore always runs one physical cleanup. Administrators can force a
  cleanup with `POST /api/traffic/maintenance/physical-cleanup` `{"force": true}` (audited).
- **Physical cleanup of `index.sqlite`.** A merge and `VACUUM` remove the old bytes from the active files. It runs
  automatically only for an index of at most 64 MiB. A larger store reports `physical_cleanup: pending`
  (`maintenance_window_required`) until an administrator starts it in a maintenance window with
  `POST /api/traffic/maintenance/physical-cleanup`; recording pauses for about 50 s per GB, and each exchange not
  recorded meanwhile is counted and reported; the `VACUUM` of `DELETE /api/traffic/all` pauses and reports the same
  way. States are on `GET /api/traffic/maintenance`, `GET /api/traffic` and `/api/stats`. Free space of twice the
  index plus 1 GiB is checked first.
- **Operator note:** PostgreSQL snapshot rows (inline, TOAST, dead tuples), PostgreSQL WAL and backups, earlier
  backups of `data/traffic`, task archive packages and exports made earlier still hold such a header. This is
  accepted residual risk, conditional on access controls, protected backups and credential rotation; there is no
  claim of forensic erasure. **Rotate any proxy credential that was sent through the recording proxy before #662.**
  Heads recorded by a build with #662 but without this change lost their hop-by-hop headers for good. See "Proxy
  Credentials in Data Recorded Before #656" in `docs/vulnerability-traffic-evidence.md`.

### Security: the recording proxy no longer forwards proxy credentials or hop-by-hop headers (Refs #656)

- On plain HTTP (and inside intercepted HTTPS), the recording proxy forwarded the client's `Proxy-Authorization`,
  `Proxy-Connection` and the other hop-by-hop headers (RFC 9110 §7.6.1, plus any named in `Connection`) to the target
  and stored them in `req_head`. From there they reached the full-text index, the traffic UI, finding evidence and
  archive exports. No in-tree client sends a proxy credential, so this was latent. It is fixed ahead of any
  authenticated proxy design (#647).
- These headers are now removed before forwarding. A WebSocket handshake keeps `Upgrade` and `Connection: Upgrade`, but
  loses the other headers named in `Connection`. As in `httputil.ReverseProxy`, a request that offered `TE: trailers` is
  forwarded with exactly `TE: trailers` (gRPC servers may require it); other `TE` values are dropped from the forwarded
  request. The stored head follows the evidence policy of the entry above: only proxy-authentication material is
  removed from it, so `TE` stays as observed. Browser-extension ingest and archive import are filtered too.
  End-to-end headers such as `Authorization` and `Cookie` are still forwarded and recorded unchanged.

### Security: a host delete on Windows no longer selects a store directory through a path alias (Refs #558)

- Host deletes map each host to a legacy directory under `<data>/traffic` and move it away:
  `DELETE /api/traffic/hosts` (admin only), the substring host delete, and a task delete or archive (any account;
  the hosts come from the task's assets or recorded traffic). On Windows, Win32 drops trailing dots and spaces from a path element and
  resolves 8.3 short names, so a host such as `_ca.`, `_blobs.` or `_DELET~1` named the store's own `_ca`, `_blobs`
  or `_delete_staging` directory, and a committed delete removed it. `...` named the traffic root itself.
- On Windows, a host whose sanitized name ends in a dot or space, or has the 8.3 short-name shape (`AB~1`,
  `EXAMPL~1.COM`), now has no legacy directory, and neither has a device name (`NUL`, `CON`, `COM1`, ...) or a name
  that uppercases to a store directory (`_ındex` with a dotless i, which NTFS's upcase table may equate). Its index
  rows are still deleted. Windows never created a directory under a trailing dot or space or a device name; a host
  literally named in the 8.3 shape keeps its legacy tree on Windows after a delete, since it cannot be told apart from
  an alias. A `~` anywhere else (`a~b.example`) is unaffected.
- The name is also checked with `filepath.IsLocal` before it is joined under the store. On Linux and macOS this
  refuses nothing new: `sanitize` already removes separators, and `.`, `..` and the store's own names were already
  refused.
- Code-scanning alerts 29, 30, 31, 33, 34 and 35 (`go/path-injection` in `traffic/traffic.go`) follow this flow.
  Recovery of an on-disk staging journal is unchanged; its Windows aliases are tracked in #592.

### Added: CI runs the real-backend ASM browser suite (Refs #325)

- New `ci` job `real-backend-e2e`: builds the non-mock export and the fixture server, then runs `web/e2e-real`
  (`playwright.real-backend.config.ts`, unchanged) in Chromium and Firefox against a throwaway PostgreSQL container
  with synthetic fixtures only, on loopback. Before this the suite ran only locally.
- The job is meant to become a required check: it has no paths filter, keeps `retries: 0`, and a report gate
  (`web/e2e-real/check-report.mjs`) fails it when a browser ran no tests or fewer than 25, or any test was skipped,
  flaky or failed. The Playwright report and traces are uploaded on failure.

### Security: `release.yml` is read-only by default and publishes only an existing tag on the built commit (Refs #663)

- Owner decision on #663: the workflow-level token is `contents: read`. Only the publishing jobs widen it: `release`
  `contents: write`; `ghcr` and `sandbox-images` `packages: write`; `ghcr-signal` `packages`, `id-token` and
  `attestations: write` (build provenance), the only job with OIDC. `docker` pushes with Docker Hub secrets and keeps
  `contents: read`. Build-only jobs (`frontend`, `binaries`, `source-sbom`, `signal-test`, the audit) keep read;
  `resolve-tag` has no token (`permissions: {}`).
- Every `actions/checkout` in the workflow uses `persist-credentials: false`, so no token sits in `.git/config` while
  dependencies build or a checkout is the image build context. Actions also receive the job token through input
  defaults, so the source SBOM (`anchore/sbom-action`) moved out of `release` into a new `source-sbom` job with
  `contents: read`, and `release` downloads it as a workflow artifact. The only third-party action left holding the
  `contents: write` token is `softprops/action-gh-release`, which needs it.
- Every action in `release.yml` outside this repository, `actions/*` included, is pinned to the full commit SHA of
  the version tag it used before (no upgrades; the version is in the trailing comment), so a moved tag cannot change
  what runs with `contents: write` or `packages: write` (`docker/login-action` writes the token to
  `~/.docker/config.json`). `security-audit.yml` was already fully pinned.
- New `resolve-tag` job, needed by every publishing job next to `security-audit`: a tag push must be a
  `vMAJOR.MINOR.PATCHm` tag, and a `workflow_dispatch` must name such a tag that already exists on the remote; either
  way the tag (annotated tags peeled) must point to `github.sha`. A dispatch from any other commit or branch now
  publishes no image and creates no release or tag; before, `ghcr` pushed images under the dispatched version before
  the release step. Publishing jobs take the version from this job. `softprops/action-gh-release` has no option that
  forbids creating a missing tag: `resolve-tag` and the `v*m` tag ruleset guarantee it finds the existing one; it now
  also fails on an unmatched asset pattern.
- Behaviour change for maintainers: a manual re-run must be dispatched from the tag itself
  (`gh workflow run release.yml --ref vX.Y.Zm -f version=vX.Y.Zm`); a dispatch from `main` fails once `main` has
  moved past the tag.

### Changed: a release publishes nothing unless the security audit of its commit passes (Refs #555)

- Owner decision on #555 (option B): `release.yml` calls `security-audit.yml` (now also `workflow_call`) for the
  commit it publishes, with the release tag as `release_candidate`. `release`, `ghcr`, `sandbox-images`,
  `ghcr-signal` and `docker` all need it, so a failed, cancelled or skipped audit, a scanner error included, stops
  every publication. The build jobs (`frontend`, `binaries`, `signal-test`) still run in parallel with it.
- `scripts/security-audit.sh python` reads `ARTEX_AUDIT_CANDIDATE` (allowed in CI): an exception recorded for another
  release lapses; one recorded for the candidate before its tag exists is checked as if the tag were on HEAD; an
  existing candidate tag must point to the audited commit; a malformed candidate is a scanner error. It never keeps
  an exception recorded for another release alive. `security-audit.yml` takes the same input on `workflow_dispatch`.
- Option A: `docs/RELEASE-SIGNING.md` gains a pre-tag checklist item: the audit must be green on the exact release
  candidate before the tag is created.

### Added: weekly Go, npm and Python security audit workflow, restrained Dependabot (Refs #555, #528)

- Failure policy (owner decision of 2026-12-25 on #555): any govulncheck finding fails; any npm advisory fails; a
  Python advisory fails unless an owner-approved, unexpired exception covers it; Go modules that are only in the
  module graph are a warning with evidence; a scanner that fails to run is never a clean result.
- `.github/workflows/security-audit.yml` runs weekly (Monday 04:23 UTC), on demand, on `v*m` release tags, and on pull
  requests that change
  `go.mod`/`go.sum`, either npm lockfile, a Python manifest or exception file (`scripts/detect/requirements*.txt`,
  `scripts/detect/osv-scanner.toml`, and under `docker/` any `requirements*.txt`, `*.lock` or `osv-scanner.toml`,
  including `docker/python-libs/osv-scanner.toml`) or the audit files themselves. Permissions
  are `contents: read` only, actions are pinned by SHA, scanners are pinned by version (govulncheck v1.11.0,
  osv-scanner v2.8.1, both installed with `go install`, so the Go checksum database verifies them), and no secret is used.
  There is one job per ecosystem (`audit-go`, `audit-npm`, `audit-python`). Nothing from the manifests is installed,
  upgraded or dismissed.
- `scripts/security-audit.sh go|npm|python` holds the logic, so a local run does exactly what CI does. Exit 0 means no
  findings, 1 means findings, 2 means a scanner error. A failed or silent scanner is never reported as clean.
  - **Go:** govulncheck on `./...`, with each finding shown as called, imported or required. osv-scanner then checks
    `go list -m all` for modules that are only in the module graph. Those findings are a warning, not a failure (see
    #553), listed with `go mod why -m` for each module as evidence that it is not built.
  - **npm:** `npm audit --package-lock-only` for `web/` and `skills/api-recon/scripts/`, run both with and without
    `--omit=dev`, so findings are split into runtime and dev/build.
  - **Python:** osv-scanner on each hash-pinned Python manifest listed in the script: the Sigma compiler
    requirements (required), and `docker/python-libs/requirements.txt` (optional until it is on main; the summary
    says NOT SCANNED while it is absent).
- `scripts/detect/osv-scanner.toml` holds only exceptions the owner has explicitly approved. The single entry is
  diskcache GHSA-w8v5-vhqr-4h9v (Dependabot alert 137, #556), a short-lived exception approved on 2026-12-25 that
  expires on 2027-01-24 or at the first release after v0.8.9m, whichever comes first. The script checks every entry:
  an approval line with date and release, a UTC `effectiveUntil` at most 30 days after the approval, no other kind of
  ignore rule (otherwise exit 2). Once the date passes or any `v*m` tag other than the recorded release or one of its
  ancestors exists, the exception is not applied and the job fails, so it is never renewed silently. Every tag in the
  clone counts, not only those reachable from HEAD, so a release tagged outside main also lapses it in the weekly run.
  A shallow clone, a clone without `v*m` tags or a recorded release tag missing from the clone is a scanner error
  (exit 2). The summary lists it.
- `.github/dependabot.yml`: gomod (`/`) and npm (`/web`, `/skills/api-recon/scripts`) weekly with at most 3 open PRs,
  github-actions and docker (`/`, `/docker/base`, `/docker/signal`) monthly with at most 2; minor and patch updates
  grouped per ecosystem, security updates grouped for Go and npm. pip (`/scripts/detect`) gets security updates only
  (`open-pull-requests-limit: 0`), since the owner picks the Sigma compiler versions in the lab. No auto-merge.
- `scripts/security-audit.sh` was added to the shellcheck step of `ci.yml`.

### Fixed: the worker's tool profile is declared, checked in the image, and told to the model (Refs #575)

- `docker/profiles/` declares the panel and worker tool profiles (`supported`, `present`, `excluded`, `unavailable`,
  `prohibited`) and checks them in the built image as uid 30002 with the runner's confinement and no network. CI
  builds and checks the worker image on every pull request (`worker-profile`).
- ping in the worker image could not run: its file capability `cap_net_raw+ep` makes `execve` fail with EPERM under
  `--cap-drop ALL`. The capability is removed (as in the panel image); the build fails if any file capability is left.
- With `ARTEX_SANDBOX=required` the Bash tool's prompt names the worker's tools, its egress limits and what it lacks
  (Node, pip, third-party Python libraries, a browser, the panel's recon tools). The bbot-recon, playwright-cli and
  api-recon skills say they need the panel profile. `docs/SANDBOX.md` corrects the tool table (the panel has no ssh
  client; the worker's ping did not run).

### Tests: a migration interrupted from outside the process leaves no partial state (Refs #393)

- New `TestUpgradeV089mExternally*` tests in `db` interrupt 5024, 5025, 5026 and a synthetic data migration on a
  v0.8.9m database by `pg_cancel_backend`, `pg_terminate_backend`, a database `statement_timeout` and SIGKILL of the
  migrating process. Every interruption leaves no ledger row, no table and no changed row of the interrupted migration,
  and frees the schema lock; the next start applies each pending migration once. No production code changes; the
  upgrade gate minimum rises from 262 to 264.

### Docs: the ASM presence epoch of `first_seen` is the approved contract (Refs #386)

- ADR 0022 records the owner decision of 2026-12-25. In `assets.json`, `first_seen` is the start of the asset's
  current presence epoch. Only a genuine removal (in `removed_assets`) ends it, so an asset that returns after one
  starts a new epoch. A pending removal, a partial or failed run, a listing, a failed or incomplete observation and an
  unknown candidate set never reset it. Candidate-to-owned promotion keeps `first_seen`. The durable rows keep the
  historical first sighting, and no timestamp is invented. Behaviour is unchanged; new `asm` tests pin each rule.
- The owner also approved the two adjacent cases (second round, 2026-12-25): a candidate dropped by the 20,000 cap
  and seen again restarts its projected `first_seen` with no removal or discovery event, and a third-party asset
  disappears quietly and starts a new epoch on return. New server tests check end to end that an
  `observation_missing` run or a failed or timed-out check does not reset the epoch.

### Changed: ASM `assets.json` and `changes.json` are written from the durable model (#386, Refs #393)

- The producer switch of ADR 0022 C7. A finalized run's `assets.json` and `changes.json` are `asm.Diff` over the
  projection of the run's stored observations, candidates and listing, read in the finalize transaction, no longer over
  the in-memory run buffer. `findings.json`, `actions.log`, the live view of a running run and a failed run's salvage
  are unchanged.
- What a normal run's `assets.json` no longer carries: `ports[].version` and `tls.issuer` (the asset is marked
  `not_retained` instead, which `asm.Diff` reads as unknown), `tls.subject`, `tls.sans`, `http.title`, `http.server`,
  `http.headers`, `http.redirects`, and the protocols and suites of a cut TLS sweep. None of them is a change against
  a baseline written before the switch: no version, certificate, port or asset change follows from their absence.
- The run's candidates in `assets.json` are the stored selection (at most 2,000 per run). A refused candidate record
  or one with unstorable candidates now makes the run's candidates unknown, as a truncated one did: a baseline
  candidate the run lacks is carried, never counted as a miss.
- The run counter `assets` counts the projected assets.
- Fail closed. A run whose observation could not be stored (`observation_write_failures` > 0), or whose stored rows
  lack an owned asset or open port the run observed,
  is not complete: stop reason `observation_missing`, nothing removed, closed or resolved, never a baseline. When the
  stored rows cannot be read at all, the finalize stores nothing; the model's `asm_finish_run` is refused, and the
  runner fails the run with stop reason `projection_unavailable`, without `assets.json` or `changes.json`. A finalize
  that fails for another reason ends the run `finalize_failed`, also without an `assets.json` from the buffer.
- A resolution with more addresses of one family than an observation holds (32, or the 1,024-byte cap of the fields)
  is stored truncated, with a validated `omitted` count, instead of failing the write (owner decision D3-a on #386).
  Deduplicated first; the baseline's addresses that are still in the answer are kept first, then address order; the
  guard's cut to the first 64 entries is counted too. The run stays complete; the counter `addresses_truncated` and a
  `summary.md` line report the addresses left out. The host is passed to `asm.Diff` as `DiffOptions.TruncatedIPs` at
  finalize and at recovery: inventory reconciliation reads no omitted address as absent (no shadow IT, no possibly
  decommissioned from it; while any set is truncated no inventory address is possibly decommissioned, a conservative
  rule until per-address accounting exists). A write that fails is still `observation_missing`. Observations without
  `omitted` (every earlier one) are complete sets. The guard's 64-entry cut is kept: the selection is fully
  deterministic only within it, and omitted addresses grant nothing (no classification, authorization or scope
  change). A family the guard cut entirely is stored as an empty `addrs` with `omitted` ≥ 1 (an empty `addrs` is
  refused otherwise): incompleteness only, never presence, absence, coverage or NXDOMAIN.
- Projection divergence (known limitation, review B1, option B). The stored observations keep one value per tool,
  endpoint and kind in a run, so a port that closed between two scans of a host in one run, or a service, TLS or HTTP
  value that changed between two probes, keeps its first value in `assets.json`. Such a run is now partial with stop
  reason `projection_divergence` (counter `projection_divergences`, the keys listed in `summary.md`): it removes,
  closes and resolves nothing and is never a baseline. Detection is per endpoint: a later probe refused as a conflict
  is compared with the stored observation of the same endpoint, kind and tool (service name; TLS fingerprint,
  `not_after`, protocols and ciphers of two complete sweeps; HTTP requested status with requested status and final
  same-host status with final status), and a stored open port with the last
  scan of the same address. A repeat that differs only in time or evidence reference, a scan of another address of a
  round-robin host, values not retained, a cut TLS sweep, address sets, candidates and listed IP literals raise no
  divergence. A value that changes and changes back (X, Y, X) still counts (conservative), and a divergence that
  cannot be recorded counts as an observation write failure (`observation_missing`). A recovered run cannot be checked (no buffer) and is partial anyway. Exact parity (durable ordered
  observations) is #614.
- `http.status` keeps its released meaning, the final same-host hop after redirects (owner decision D1 on #386). The
  durable `http` observation gains an optional `final_status` (no migration; no redirect URL is stored), and
  `assets.json` gains `http.requested_status`, the status of the requested URL itself. An observation written before
  this release that followed a redirect has no final status: `http.status` is then omitted and marked `not_retained`,
  never taken from the root. Divergence detection compares requested with requested and final with final.
- Downgrade: a complete run's `assets.json` now carries `not_retained` (and `conflicts` when sources disagree, and
  `http.requested_status`). v0.8.9m
  and earlier refuse such a file as a baseline, so each of their runs ends failed `baseline_unreadable` while the newest
  complete run is one written by this release. Nothing resets a baseline automatically. The way back is the
  pre-upgrade backup (database and `data/`), verified after the restore; a baseline rebuild without a backup is an
  explicit operator decision, and no step deletes an observation or a finding. A downgrade below this release is not
  claimed as supported: the procedure is documented but not tested. See `docs/schema-upgrade.md`, "Going back below
  the producer switch".

### Changed: an owned IP literal is listed, not present, until a probe observes it (#386, Refs #393)

- Behaviour change of normal runs (owner decisions on #386 of 2026-12-23, Q1 to Q5, accepted as a deliberate semantic
  correction). Recording an owned IP address with `asm_record_asset` lists it: scope membership only. A literal the run
  listed without a qualifying observation (an open port, a service, a TLS handshake, an HTTP answer) is no longer in
  `assets.json` (also not in the live view of a running run or a failed run's salvage), is not a `new_assets` entry and
  is no miss: a baseline entry of it is carried unchanged, `missed_runs` neither reset nor incremented, never pending
  or removed, and no finding is resolved by it. A literal a probe observed is present with `first_seen` at its first
  stored observation, not at its listing. The run counter `assets` counts the present assets only. Existing historical
  observations, the imported legacy history included, are unchanged.
- Migration `5026_asm_listed.sql` (downgrade-safe: yes; the next number after `5025`, ADR 0022 C10): the table `asm_listed_addresses` stores, once per run at finalize and in its transaction, every owned literal
  the run listed with its listing time (address, source, run, time; no host name, banner, secret or digest; at most
  5,000 per run). The projection of the durable model reads it back. Like the candidate record (#612), the listing of
  a run that is not running is refused with `db.ErrASMRunNotRunning`: nothing is listed or pruned for an ended run.
  Drop recipe `rollback-drop-5026.sql` runs first of all the recipes; see `docs/schema-upgrade.md`.
- Retention of the listing (owner decision R1 of 2026-12-23): the finalize transaction prunes a schedule's
  `asm_listed_addresses` to the retained runs (the run, the newest runs up to `retention_runs`, and the baseline, which
  is never pruned), at most (`retention_runs` + 1) × 5,000 rows per schedule: 55,000 at the default of 10, 5,005,000 at
  the largest allowed `retention_runs` (1000). A failed finalize prunes nothing.
- Global inventory (owner decision R3 of 2026-12-23): an owned IP literal a run only listed no longer creates or
  updates a row in the global `assets` table (the Assets page); a literal a probe observed gets its row as before.
  Existing rows are not deleted.
- The owned IP literal is no longer a blocker of the `assets.json` producer switch: no blocker is left. The producer
  is switched by its own entry above.

### Fixed: the Docker runner's Kill needs proof that the in-container kill finished (Refs #620)

- `DockerBackend.Kill` (task Pause/Stop in `artex-runner` mode) used to report success in two cases, keeping the worker:
  - when the kill-uid exec's stream was cut by its 5 s deadline, because the copy error was discarded;
  - when Docker reported the exec as still running, because `"ExitCode": null` decoded as 0 and `Running` was ignored.
- Success now requires a finished exec with exit 0, read with a bounded inspect (the inspect used to run with no
  timeout while the task's lifecycle lock was held). Every other outcome force-removes the worker container, as the
  existing fail-closed fallback does. The workspace is kept.

### Fixed: the first tool call after an `artex-runner` restart no longer fails with HTTP 409 (Refs #621)

- `DockerBackend.Recover` adopts a task's worker container by label without looking at its state. After a host or
  Docker restart that worker is stopped, and the next `ensureTask` recreated the proxy but never started the worker,
  so Docker refused the exec (`container ... is not running`) until a second call. `ensureTask` now starts an adopted
  worker, and removes and recreates it in the same call if it cannot be started.

### Fixed: the skill snapshot root and the sandbox tests no longer depend on the umask (Refs #625)

- `sandbox.ConfigureSkillSnapshot` now gives a snapshot root it creates the documented mode (0755 in the image, 0700
  below the data directory) whatever the process umask is. An existing root keeps the mode the operator gave it.
- Three `./sandbox` tests set their fixtures' modes explicitly. Under a umask such as 027 they used to fail falsely,
  because they could not tell "unchanged" from "changed". `go test ./sandbox/` now passes with umask 022, 027 and 077.

### Changed: ASM candidates never produce `new_assets`; `assets.json` carries at most 20,000 candidates (Refs #386)

- Owner decision Q-C, variant B, of 2026-12-24 (ADR 0022 C7). An unverified candidate (`ownership: "unverified"`) seen
  for the first time is still stored in `assets.json` as metadata, but `changes.json` no longer lists it in
  `new_assets`. Only the first observation of an asset as owned is a new asset. This changes the run output for every
  candidate, also under the legacy rule: the `new_assets` count of the run notification and the "New assets" section
  of `summary.md` and of the run explorer no longer include candidates. An externally hosted name under a seed domain
  (`external_hosting`) is a candidate and is no longer announced as new either. A baseline candidate observed as owned
  is reported as before, as an ownership change (`unverified` to `owned`), not as a new asset.
- `asm.Diff` keeps at most 20,000 candidates (`asm.MaxCandidatesInAssetsArtifact`) in a run's `assets.json`, dropping
  the least recently seen first (ties by asset key). Dropping is retention only: no `removed_assets`, no
  `pending_removal`, no finding resolution, no coverage and no scope change, and owned assets are never dropped. A
  dropped candidate seen again later is a first-seen candidate: no change. A run that dropped any sets the new run
  counter `candidates_dropped` and a `summary.md` line (a recovered run included). No field of `assets.json` or
  `changes.json` changes.

### Fixed: an ASM run that ends before discovery work begins stops quietly (Refs #386, #612)

- Since #612, `RetireStaleASMWork` and `RecoverASMWork` refuse a run that is not running. A run that ended just before
  an executor began (`asmWorkBegin`) or before the claim loop revalidated its revision (`asmDiscoveryCurrent`) was then
  reported as `<stage>_error` and logged as `retire stale work: ...` / `recover work: ...`. The discovery, fingerprint
  and baseline executors now stop quietly on `db.ErrASMRunNotRunning` from `asmWorkBegin`, and `asmDiscoveryCurrent`
  leaves the ended run to the claim, which refuses it quietly, as before #612. Any other error is still reported.

### Fixed: durable writes to an ended ASM run are refused (Refs #386)

- Owner decision 5 of 2026-12-24. `db.RecordASMObservation`, `db.RecordASMCoverage` (and `ASMRunTx.RecordCoverage`)
  `ASMRunTx.RecordCandidates`, and the work item plan, claim, recover and retire (`EnqueueASMWork*`, `ClaimASMWork*`,
  `RecoverASMWork`, `RetireStaleASMWork`) now refuse a run that is not `running` (queued, complete, partial, failed or
  skipped) with `db.ErrASMRunNotRunning` and store nothing: no observation, no asset or endpoint `last_seen` update,
  no coverage attempt, no candidate record, no work item change. The check runs under a `FOR SHARE` lock on the run row in the write's own
  transaction, so an observation racing the model's `asm_finish_run` is either committed before finalize locks the run
  (and is part of it) or waits and is refused; it is never stored for an ended run. A refused write is logged as not
  stored and never counted as coverage. The legacy history import is unchanged (ADR 0022 section 2.3).

### Fixed: truncation and NXDOMAIN earn an ASM candidate no miss (Refs #386)

- Owner decisions Q-A and Q-B of 2026-12-23 (ADR 0022 C7). A baseline candidate (`ownership: "unverified"`) absent
  from a run whose candidate set the per-run cap truncated is carried unchanged and never counted as a miss: the
  projection treats a truncated record as unknown candidates, and the run's own diff (the `assets.json` producer) does
  the same when its selection is truncated (`asm.DiffOptions.CandidatesUnknown`, reason `incomplete`).
- With a coverage version, an empty `dns_resolve` (NXDOMAIN) for such a candidate in a complete run no longer counts a
  miss or removes it (a third-party candidate is no longer dropped): `missed_runs` is neither reset nor incremented,
  and `changes.json` lists it in `unverified` with the new reason `candidate_dns_empty`. Owned assets keep the
  qualifying miss. The bounded candidate retention (caps and pruning of the candidate tables) is unchanged.

### Fixed: an ok `dns_resolve` earns an ASM candidate no coverage credit (Refs #386)

- With a coverage version, `asm.Diff` no longer resets `missed_runs` of a baseline candidate (`ownership:
  "unverified"`) the run did not record when its `dns_resolve` entry is ok or observed (ADR 0022 C7, owner decision of
  2026-12-23). A resolving name proves neither presence nor absence: the candidate is carried unchanged, never counted
  as a miss, and listed in `changes.json` `unverified` with the new reason `candidate_no_credit`. Owned assets keep
  the positive-observation reset. The rule gap is no longer a blocker of the `assets.json` producer switch (the owned
  IP literal, its last blocker, was removed later in this release, see the entries above).

### Added: bounded unverified ASM candidates and non-retained values (#386, Refs #246 #362)

- Migration `5025_asm_candidates.sql` (downgrade-safe: yes; the next number after `5024`, final (merged in #599), ADR
  0022 C10): three new tables, `asm_candidate_assets`, `asm_candidate_observations` and `asm_candidate_runs`. A run's
  unverified candidates are stored at finalize, in its transaction, as unverified metadata only (host, addresses,
  classification, source, run, time; no banner, issuer, secret or digest), at most 2,000 per run and 20,000
  observations and 20,000 assets per schedule. The baseline's candidates are selected first, then the others by asset
  key; pruning removes the oldest unlinked candidate history and never a verified row. A candidate is never presence,
  coverage or a reason to probe. Drop recipe `rollback-drop-5025.sql` runs first of all the recipes; see
  `docs/schema-upgrade.md`.
- New run counters `candidates_recorded`, `candidates_truncated`, `candidates_unstorable` and `candidates_refused`
  (set only when non-zero), and a `summary.md` line when a run's candidate record is truncated, unstorable or refused.
- `assets.json` may carry the optional asset field `not_retained` (`ports[].version`, `tls.issuer`): values the durable
  model does not store, which `asm.Diff` reads as unknown and never reports as a version or certificate change. It is
  omitted while empty. With the producer switch (entry above) it appears in the `assets.json` of every run with a port
  or TLS, and a recovered run's file is also given the presence-epoch `first_seen` (the run's first observation of the
  asset; the durable rows keep the first sighting). A binary from before this change refuses such a file as a
  baseline (see the downgrade note of the producer switch).

### Changed: the ASM run-files ZIP is staged on disk (Refs #239, D8)

- `GET /api/asm/runs/{id}/artifacts.zip` no longer builds the archive in memory. It checks the run, the file names and the
  stored sizes first, then writes the archive into a private file under `<data dir>/export-staging` (mode 0600, the
  directory 0700, the same one the task report export uses), reading one stored file at a time through a 64 KiB write
  buffer. Only when the archive is complete and closed does it send `200` with `Content-Length`; any earlier failure is an
  ordinary error answer (`500`, or `503` when the 2 minute build limit is hit), never a partial download. The staging file
  is removed after the response, on error and when the client goes away. Entries, their order and time, the
  `X-Artifact-SHA256-<name>` and `X-Artifact-Truncated` headers, `404` for a run without files, `401` without a token and
  `Cache-Control: no-store` are unchanged.
- At most 2 archives are built at once; another request is answered `503` with `Retry-After: 5`.
- Limits: one stored file (at most 32 MiB) is in memory at a time, so the memory of a request is bounded by that file and
  the database driver's read of it, not by the 176 MiB the six files can add up to. The staged archive is at most about
  176 MiB (uncompressible content). No stored cap changed.

### Security: Node.js in the images comes from a sha256-pinned tarball, not the NodeSource script

- `Dockerfile` and `docker/base/Dockerfile` no longer pipe `https://deb.nodesource.com/setup_22.x` into bash. Node.js v22.24.0 is
  downloaded from nodejs.org, checked against a per-architecture sha256 (from the signed `SHASUMS256.txt` of the release) and unpacked
  into `/usr`. `scripts/test-node-install.sh` builds the step with a wrong hash and expects the failure;
  `TestNodeInstallIsVerifiedBeforeUnpacking` and `TestNoImageRunsADownloadedScript` are the static checks that run with `go test`.
  The base image marks `python3` and `ca-certificates` as manually installed, as the NodeSource package used to keep them; this was
  not verified by a full base image build.

### Security: ffuf and dalfox archives are checked against pinned sha256 in the root Dockerfile

- The root `Dockerfile` verifies the ffuf and dalfox release archives against per-architecture sha256 pins (the same values as
  `docker/base/Dockerfile`) before unpacking them, and the step fails on a mismatch. `scripts/test-image-checksums.sh` builds
  the step with a wrong hash and expects the failure; `TestRootDockerfileVerifiesArchivesBeforeUnpacking` is the static check
  that runs with `go test`. No tool version changes.

### Removed: subfinder from the images

- subfinder v2.17.0 is no longer installed in the root `Dockerfile` or in `docker/base/Dockerfile`; its `ARG` pins, download
  step and version check are gone, and `docker/base/check-tools.sh` now has a row that fails if a `subfinder` binary is on
  `PATH` or anywhere under `/usr`, `/opt`, `/home` or `/root`. No other tool installs it (bbot 3.0.2 has no module that runs it). It returns only
  with a fixed release whose checksums are pinned. The bbot-recon skill no longer names it.
- `docs/SANDBOX.md` gains a "Tool profiles" table: the panel and worker images are separate profiles, the worker has none of
  the recon tools or bbot, and the bbot scratch paragraph no longer implies bbot in `required` mode. Refs #575, Refs #591.

### Added: declared API responses are kept, bodyless ones included (#324, Refs #328)

- Migration `5024_asm_api_response_declarations.sql` (downgrade-safe: yes; the next number after `5023`, final (merged
  in #569), ADR 0022 C10): two new tables, `asm_api_response_sets` and `asm_api_response_declarations`. An offline OpenAPI
  import now stores, per operation, whether it declares responses and, per declared response, its status selector
  (`100`-`599`, `1XX`-`5XX`, `default`), whether it declares content and its description: bounded to 1024 bytes,
  whitespace collapsed, no control or format character, none of ``< > & ` ]( // www.`` or a `javascript:`, `vbscript:`
  or `data:` scheme, and approved by a best-effort value filter (it can miss a value, for example one stated in prose), else withheld whole
  with its reason. The same check runs again at export time, also on records stored earlier: a stored text that fails it
  is withheld with its reason (`response_description_markup`, `_redacted`, ...) and never fails the export. A declared set merged
  beside a capped or invalid set of another source is listed with `response_set_capped` or `response_set_invalid`.
  Declared-metadata discovery keeps statuses but no descriptions. A `204` or a description-only
  `404` now appears in the per-origin `openapi.json` with its declared description and no `content`; a withheld
  description is listed in the projection omissions with the operation, status and reason, never invented. Operations of
  revisions stored before 5024 show `x-artex-declared-responses: unknown`. The offline parser is `offline-openapi/3`, so
  every document gets one new revision on its next import. Drop recipe `rollback-drop-5024.sql` runs first of all the
  recipes and loses only the stored declarations; see `docs/schema-upgrade.md`.
- ASM Inventory > APIs > Omission manifest shows the status selector of a withheld declared response next to its
  operation and reason (for example `response_description_markup <operation> response 418`), as text; a value outside the
  selector grammar reads `(unreadable value)`.

### Changed: conflict-aware multi-source ASM projection (#561, Refs #542 #548 #559)

- Every field the `assets.json` projection fills is classified in one reviewed table (`asmProjectionFields` in
  `server/asm_projection.go`); a test fails for a filled field missing from it. Conflict-sensitive fields are `ips`,
  `ports[].service`, `ports[].version`, `tls.fingerprint` and `tls.not_after`. Their observations of one subject (the
  asset for `ips`, the endpoint for the others) by several sources are compared after canonicalization; a missing row
  or field is unknown, not disagreement. Where they differ, no winner is picked: the asset gets the additive marker
  `conflicts` (`field`, `port`/`proto`, `projected`, and every candidate with its `source`, `observed_at` and
  `values`; at most 8, `candidates_omitted` beyond), a conflicting scalar is withheld, and `ips` is the union labelled
  `observed_candidates` (never used to widen scope). Display-only fields (`tls.protocols`, `tls.ciphers`,
  `http.status`, `first_seen`, `last_seen`) keep newest-wins with the deterministic tie-break.
- `asm.Diff` keeps the last verified baseline value of a conflicting field (`projected: last_verified`), so a conflict,
  or a winner flipping between nights, makes no version or certificate change, and a later consensus is compared with
  the last verified value. Related facts are not qualifying evidence: an `ips` conflict withholds every absence of the
  host (no port close, service clear or finding resolution; `missed_runs` carried); a service, version or certificate
  conflict withholds the resolution of the asset's findings checked by the service probe or the TLS inspection.
  Unrelated facts are decided on their own evidence. Withheld absences are listed in `unverified` with reason
  `conflicting` (coverage runs). Single-source output is byte-identical. The #548 multi-source test expectations are
  updated to this contract. Only a recovered run (partial, never a baseline) writes `assets.json` from the projection;
  a binary from before this change refuses to parse a file that carries the marker.

### Changed: source-specific ASM observations are kept side by side (#542, Refs #246)

- Migration `5023_asm_observation_source_key.sql` (downgrade-safe: yes; the next number after `5022`, final (merged
  in #548), ADR 0022 C10): the primary key of `asm_observations` gains `source`. Another source's observation of the same
  subject and kind in one run is stored as its own row instead of being refused (ADR 0022 C7). An identical re-delivery
  from the same source is still a no-op replay, and other content from the same source is still a conflict. Existing
  rows, their read order and the `assets.json` of a single-source run are unchanged. With two sources, the projection
  takes the union of addresses and ports. For a single value it keeps the existing rule (the newest, then the smallest
  endpoint key), and the source in byte order only breaks an exact tie; no source is preferred. Drop recipe
  `rollback-drop-5023.sql` runs first of all the recipes. Where a run holds two sources for one fact, it refuses and
  changes nothing (no ledger, key or row change; it never deletes a source's observation, #561): restore the
  pre-upgrade dump instead; see `docs/schema-upgrade.md`.

### Added: export a finding's Detailed report as PDF or Markdown (#311, Refs #286)

- Findings > finding > Overview > Detailed report has an **Export** menu next to Copy with **PDF (.pdf)** and **Markdown
  (.md)**. Both files are named `[SEVERITY] finding-<id> - <title>.<ext>` (uppercase severity in literal brackets, stable id,
  title = name, else vulnerability class, else "Uncategorized"; path separators, Windows reserved characters, controls,
  bidi/zero-width characters and trailing dots/spaces are replaced or removed, the name is bounded to 200 UTF-8 bytes
  without splitting a character, Unicode such as Polish letters is kept). An unknown severity or format is an explicit
  error, never LOW. The name is only the `download` attribute of an anchor, never a path.
- Markdown is the stored report byte for byte as UTF-8 (`text/markdown;charset=utf-8`, no BOM, no added header) and never
  loads any PDF code. The PDF is generated in the browser, in a dedicated lazy Web Worker that starts only when PDF is
  chosen, with the maintained library pdfmake 0.3.16 (MIT; pdfkit/fontkit inside) at an exact pinned version. The report
  is mapped from the Markdown AST into a narrow data-only model (headings, paragraphs, lists, quotes, tables, literal code,
  plain text) and only then into a whitelisted pdfmake definition: no report-supplied definition, HTML/CSS, URL, image,
  SVG, remote font, link, action, attachment or script ever reaches the renderer; URL access and local file access are
  denied and the http(s) protocol handlers are removed. Fonts are three fixed same-origin Geist files (SIL OFL 1.1,
  403,388 bytes, recorded with source package, version, integrity and SHA-256 in `web/public/fonts/pdf/FONTS.json`,
  reproducible with `node scripts/sync-pdf-fonts.mjs --check`), read with a streamed, capped, abortable fetch
  (`redirect: "error"`, size and SHA-256 verified; PDF export requires HTTPS or localhost with Web Crypto, otherwise fails explicitly).
- One 30 s deadline counts from the click and covers worker start, font download, parse, layout and serialisation; the
  worker is terminated on timeout, cancel, unmount, another finding or account change, late or foreign replies are ignored
  and nothing is downloaded for a stale context. Limits: 1 MiB UTF-8 input, 300 pages, Markdown node, table-cell and
  layout-line caps, output size cap; every limit is an explicit error, nothing is clipped.
- Fidelity: Markdown stays authoritative. Nothing is normalised or collapsed in code; tabs, repeated and leading spaces are
  kept. Invisible, control, bidirectional, combining and unsupported characters (Arabic, Hebrew, CJK, ...) are written as a
  highlighted `[U+XXXX]` once per occurrence and counted in a notice, so NFC and NFD stay distinguishable and no glyph
  collapses in the text layer; full Unicode is NOT supported. Tables use a fixed-width grid only when every token fits,
  otherwise a vertical "Column: value" layout (also for tall headers/rows); long tokens wrap, none is clipped.
- The previous in-repo PDF engine is removed. PDF assets (worker, renderer, fonts) are requested only after choosing PDF;
  the Playwright suite proves this in Chromium and Firefox with a server-side request log. Poppler and qpdf now validate
  every PDF in CI (required, not optional). The size-budget exception for the lazy PDF payload is the owner decision
  recorded in #288; the baseline was not changed.

### Added: bundle gate, scoped PDF export exception (Refs #288, Refs #311)

- `web/scripts/bundle-size.mjs` gains an owner-approved, narrowly scoped exception for the PDF export module, configured in
  the versioned `web/bench/bundle-exception-pdf.json`. The original baseline, the default +5% tolerance and the route/CSS
  checks are unchanged, and without the config (or while the approved module is not in the build) the gate behaves exactly as
  before. Ceilings are hard-coded and a config cannot raise them: PDF-exclusive lazy JS <= 768000 B gzip, PDF-only fonts <=
  524288 B on disk, raw total JS <= baseline x 1.05 + 768000; ordinary JS, CSS and every route first-load stay <= baseline x 1.05.
- Attribution uses the emitted load graph (chunk load groups incl. worker descendants, HTML/prefetch and route first-load
  references), each asset counted once. Shared, eager, prefetched, unclassified or ambiguous assets are ordinary JS and never
  excepted. Raw measurements and the attributed asset list are printed. New pure tests in `src/lib/bundle-gate.test.mjs`
  and a Playwright request check `web/e2e/pdf-assets.spec.ts` (PDF assets must not load on navigation, idle or Export menu).

### Fixed: per-format omission semantics of the API inventory exports (#512 review, Refs #324)

- A stored schema claim the export cannot interpret is reported only where a format has an omission manifest:
  `api_inventory.json` (`projection_omissions`) and `openapi.json` (`x-artex-inventory.export_omissions`) list it as
  `parameter_schema` / `schema_claim_invalid`, with the parameter's schema unknown. The earlier note that every export
  lists it overstated this.
- The other formats have no schema and no omission manifest, and never state the withheld claim:
  - `graph.json` and `graph.svg` carry no claim, so a withheld claim never changes their bytes. Their `omitted` list
    and "records omitted" count cover the graph projection only.
  - `api_operations.csv` carries no claim.
  - In `api_parameters.csv`, a parameter whose claims were withheld has the same row as a parameter without claims
    (`not_exported`, no type). `api_inventory.json` tells the two apart.

  No format contract changed.
- A withheld claim leaves every neighbouring record as it was: the valid sibling parameters, the operation and its
  documented authentication, the other operations, `coverage` and `partial`. An export omission is not a scan
  coverage gap.
- ASM Inventory -> APIs: the OpenAPI omission manifest is shown only for the exact scope it was read for (schedule,
  selection and origin, as the document echoes them).
  - Moving the tree focus cancels a read in flight and drops its late answer, and a read can also be cancelled by hand.
  - A failed read shows a typed error.
  - A missing manifest says so, never "none".
  - A document that states another scope is not shown.
  - The export takes no revision. The manifest is the latest stored revision of each source at the time it is read.

### Changed: durable per-host port-scan claim (#474, Refs #392)

- Migration `5021_asm_discovery_work_host_scan.sql` (downgrade-safe: yes; the next number after `5020`, ADR 0022 C10):
  the kind CHECK of `asm_discovery_work` also accepts `host_scan`. An older binary started with
  `ARTEX_SCHEMA_ALLOW_NEWER=5021` never writes the kind; it reads work items only of a running run, so only a run still
  running across the rollback meets a `host_scan` item it refuses. Drop recipe `rollback-drop-5021.sql` (deletes the
  `host_scan` items, restores the 5017 CHECK) runs first of all recipes; see `docs/schema-upgrade.md`.
- The fingerprint executor's host scans are durable work items instead of an in-process claim: one `host_scan` item per
  owned host, claimed together in the database (`db.ClaimASMWorkKind`), fenced by the claim's attempt and settled with
  the scan's coverage outcome. A host is scanned once per run across executors and restarts; a scan cut by a stop or a
  restart is resumed within the item's retry bound, and a finished one is never repeated.

### Added: per-operation read routes for API schemas, claim changes and parameter evidence (#486, #324, #282)

- `GET /api/asm/schedules/{id}/api-inventory/operations/{op}/schema` returns the operation's request and response
  parameters in schema order (direction, status, media type, location, id). Each item is the same entry
  `api_inventory.json?operation=<op>` carries for that parameter: its documented and observed claims, each with its
  provenance, any conflicts, and `not_exported` for unknown kinds. The header holds the operation's canonical entry,
  with its documented authentication, and a bounded list of parameter groups. `relationships` gives the nesting of
  body fields. It holds the `contains` edges the export draws, from the enclosing field (which may be on another
  page) to each nested field of the page.
- `GET .../operations/{op}/claim-changes` (with optional `?source=&revision=[&from=]`) and
  `GET .../sources/{source}/revisions/{revision}/claim-changes` (with optional `?from=`) list the recorded schema claim
  changes (#423) and documented auth claim changes (#442). The scope is one operation, one revision, or the revision
  pair: every revision after `from`, up to and including `revision`. Each entry is relative to the anchor its own
  revision was compared with, which can precede `from`; it is not relative to `from`. Nothing is diffed on the fly. When retention
  pruned the details of a revision in the selection, `claim_changes_status` is `details_pruned`.
- `GET .../operations/{op}/parameters/{param}/evidence` lists the retained observations of one parameter. Each one
  has its source, provenance kind, source kind, revision, run, observation time, first and last seen per source, and
  opaque evidence reference.
- These routes follow the same rules as the other inventory reads. They are admin-only, and SQL binds every path id
  to the schedule, so an id from another schedule gets a bare 404. They use keyset cursors bound to the route and
  its parent. Page sizes are bounded in rows, in bytes (4 MiB) and, for the schema route, in claims. A page cut by a
  bound names it in `truncated_by`. A single record over a bound is answered 413. The typed client is in
  `web/src/lib/asm-api-inventory.ts`; there is no UI yet. No migration.

### Added: guarded retrieval of declared API metadata from in-scope targets (#463, A22 slice 2 of #322)

- Declared-metadata retrieval runs at the end of the deterministic executors' work items (discovery, #389, and
  fingerprint, #391, which share the claim loop), so the run pipeline (#392) reaches it after the HTTP(S) origins are
  fingerprinted; a pair already fetched in the run is not fetched again. It fetches the approved `api_doc_paths` (#462) from every HTTP(S) origin the run observed (its durable `http`
  observations), bound to the observed address (a name that now resolves elsewhere is `not_run ENDPOINT_CHANGED`). No
  LLM decision is involved. Each (origin, path) is one gated call (`asm_api_doc_fetch`, not a model tool): the run's tool budget and
  window, the Guard, the recorded asset, the breaker, the limiter and the pinned dial of the existing guarded GET
  (`asmFetch`, factored out of `asmGet`). Every redirect hop is authorized before it is dialled: out of scope is refused
  and recorded `out_of_scope`; another origin or an unapproved path is not followed. The #462 budget counts every hop.
- The body is read through a cap+1 reader at the import's 2 MiB cap. An oversized, encoded, unreadable or YAML body is
  never parsed. A valid OpenAPI 3 JSON document goes through the offline import's normalizer and its atomic ingestion
  (factored as `asmIngestSpec`; the import's revision ids are unchanged). The normalizer never resolves an external
  `$ref`, and no declared operation or server is ever requested.
- Provenance: `source_kind` stays `specification`. The documented-discovered source is `disc-<origin id>-<path digest>`
  with policy `asm-api-doc-discovery-v1` and `dsc-` revision ids, and it carries the run, the observation time and a
  content-derived evidence reference. Refetching the same document is a replay and changes nothing.
- Readers see four provenance kinds: documented-discovered, documented-imported, observed and inferred. The kind is
  derived from the server-built source id by `asm.APISourceProvenance` and is never stored; there is no migration. It
  appears as `provenance_kind` in the read API (sources, revisions, observations), the canonical JSON (sources, latest
  evidence, claims) and the CSV exports (`latest_provenance_kind`, the token only, never the source id). The OpenAPI
  export carries it as `x-artex-source-kind` and the graph export as the node's `SourceKind`. The web inventory view
  labels sources and observations with it. No source produces inferred facts yet, and an unrecognized source id is
  `unknown`, never a documented kind.
- Coverage: one attempt per pair, check `api_doc.<path digest>` on the observed endpoint key, with the detail `INGESTED`,
  `REPLAY`, `NOT_FOUND`, `ACCESS_DENIED`, `INVALID_DOCUMENT`, `TOO_LARGE`, `UNSUPPORTED_FORMAT`, `API_DOC_BUDGET`,
  `REDIRECT_*`, `ENDPOINT_CHANGED`, and so on. A window or tool budget that ends the executor records the pairs not yet
  tried `not_run`. The check is not in the capability table, so a missing or rejected document is never absence
  evidence: a rejected document writes nothing, and nothing is ever removed. No migration.

### Changed: coverage-qualified finding resolution (#468, Refs #381, Refs #246, Refs #362)

- `findings.json` entries get two optional fields. `coverage` is `{"v": 1, "class", "check", "target", "producer"}`: the
  finding's class, the check (`service`, `tls`, `http` or `path`) and the exact coverage target (endpoint key) that
  observed it, and who decided the finding (`model` for every finding today; no class is emitted by a check alone).
  `missed_runs` counts its consecutive qualifying misses (ADR 0022 C2). Both are attributes, not identity: finding ids
  are unchanged. Both are omitted when absent, so a `findings.json` written before this change still parses, and an
  unmapped finding is written byte for byte as before. An older binary refuses a `findings.json` that has them, as it
  refused `third_party` before.
- `asm_record_finding` stores `coverage` only when the server can tie the finding to one check target: the finding names
  a TCP port, a check is capable of its class, and that check observed (an `ok` attempt) the asset's endpoint on that
  port in this run. If several targets of the same check observed it, the finding is ambiguous and stays unmapped. Any
  other finding, including one the model reports with nothing a check observed, and every finding recorded before this
  change, has no mapping. Such a finding stays `no_target` and is never resolved by a run with a coverage version.
- Behaviour change for runs with a coverage version: a finding is now resolved only when its own check ran `ok` or
  `empty` on its own target in `RemovalAfterRuns` consecutive complete runs (default 2), like an asset is removed. Before
  that it stays existing, and `changes.json` lists it in `pending_resolution` (omitted when empty). A miss of a model
  finding counts only if the model itself re-ran that check on that target in the run (an `ok` or `empty` attempt
  whose evidence reference is a model tool use id, `toolu_…` or `call_…`; executor items and any other form never
  count; ADR 0022 C1): an executor-only or LLM-off run carries it over unchanged as unverified `producer_not_run`.
  `summary.md` shows the number of pending findings, and the run view lists them. A failed, timed-out, partial, interrupted, out-of-scope or missing check
  leaves the counter unchanged, and a report of the finding resets it. Historical runs (coverage version 0) keep the
  legacy rule: one complete run resolves.

### Added: documented operation-level auth claims in the API inventory (#442, Refs #323, Refs #314, Refs #324)

- The offline OpenAPI normalizer classifies the documented `security` of every operation (the operation's own list
  overrides the document root; `[]` and `{}` are `none`) into a closed token set: `apiKey-header`, `apiKey-query`,
  `apiKey-cookie`, `http-basic`, `http-bearer`, `http-other`, `oauth2`, `openIdConnect`, `mutualTLS`, `none`. Each token
  is one alternative. An unknown, undefined, malformed or `$ref` scheme, a requirement combining several schemes (AND),
  more than 16 alternatives or `mutualTLS` in a 3.0 document leave the operation partial with no auth claim. Scheme
  names, descriptions, header/query/cookie names, URLs, scopes and bearer formats are never kept. No parser bump beyond
  `offline-openapi/2` (#441, which merges first).
- Migration `5019_asm_api_operation_claims.sql` (downgrade-safe: yes; the next number after `5018`,
  ADR 0022 C10): `asm_api_operation_claims` (documented, one row per operation and token, CHECK on the closed set, scoped like
  `5013` with composite foreign keys to the revision and its operation observation) and
  `asm_api_operation_claim_changes` (additions only, #314 A11). Operation claims enter the revision digest
  (`api-revision/v4`) only when present, so stored v2/v3 revisions replay as no-ops; the import revision id gains an
  auth section only when an operation has a claim. Drop recipe `rollback-drop-5019.sql` runs right after `rollback-drop-5020.sql`; see
  `docs/schema-upgrade.md`.
- Exports: `api_inventory.json` is schema 4; `authentication` is `documented` (or `conflict` when the latest revisions of
  two sources disagree) with `authentication_claims`, and stays `unknown` without a claim. The OpenAPI projection emits
  per-operation `security` and `components.securitySchemes` under synthetic `artex_*` names with placeholder fields
  (`x-artex-synthetic`), never a root `security`. CSV and the graph carry no auth field and are unchanged.

### Added: approved declared-metadata path profile and budget (#462, A22 slice 1 of #322)

- Scope key `api_doc_paths`: the ordered list of absolute paths from which an authorized run may fetch an API
  description document. It holds at most 8 entries, each 1 to 128 bytes, starting with `/`. Rejected at scope
  validation, never trimmed: a scheme or a host (`//`), a query or a fragment, `.` or `..` segments, an encoded `/`, `\`
  or `.`, an invalid `%` escape, whitespace, control or non-ASCII bytes, and duplicates. Without the key, the default
  `/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/openapi.yaml` applies. An explicit `[]` disables discovery. The
  stored scope keeps the key only when it was declared.
- The effective list takes part in the scope revision only when it differs from the default, so existing schedules
  keep their revision (and their work items, #388) after the upgrade, while any other list, including `[]` or a
  reordered default, makes earlier work stale.
- Per-run budget `asm.DefaultAPIDocBudget`: at most 8 fetches per origin and 64 in total
  (`APIDocFetchesPerOrigin`, `APIDocFetchesPerRun`). The document limits are `DefaultOfflineOpenAPILimits`, including
  its 2 MiB size cap. `asm.APIDocFetchBudget` counts the fetches. There is no network code: fetching and ingestion are
  #463.

### Changed: stable plan for the first API imports into a new database (#501, Refs #426, Refs #425)

- Migration `5022_asm_api_parameter_observation_index_order.sql` (downgrade-safe: yes; the next number after `5021`, ADR
  0022 C10): index `asm_api_parameter_observations_op_rev_idx` on `(schedule_id, operation_id, source_id, revision_id)`
  replaces the `5018` index `asm_api_parameter_observations_opobs_idx` (same columns, other order). While the table had
  no statistics, the foreign key check of the schema claims used the `5018` index and filtered `parameter_id` over the
  whole revision. Measured on a fresh database (n=1, shared host): the first maximum-size import (2,000 operations,
  40,000 claims) took 196.1 s before and 17.2 s after; with no statistics the check now uses an index condition on
  `parameter_id`. The prune cascade uses the new index. Drop recipe `rollback-drop-5022.sql` runs first of all the
  recipes and builds the `5018` index again; see `docs/schema-upgrade.md`.

### Changed: fast pruning of API inventory revision details (#425, Refs #328)

- Migration `5018_asm_api_parameter_observation_fk_index.sql` (downgrade-safe: yes; the next number after `5017`, ADR 0022
  C10): index `asm_api_parameter_observations_opobs_idx` on `(schedule_id, source_id, revision_id, operation_id)`, the
  columns of the cascading foreign key to `asm_api_operation_observations`. Pruning a revision no longer scans its whole
  parameter-observation range once per operation. The prune code is unchanged. Drop recipe `rollback-drop-5018.sql` runs
  right after `rollback-drop-5019.sql`; see `docs/schema-upgrade.md`.

### Changed: ASM run execution and accounting (#330, #331; slices of #333, PRs #374, #400, #415, #397, #419, #403)

- Interrupted calls are counted. A call cut off by the window end, a stop or the token budget is logged as
  `interrupted <REASON>` and adds to the run counter `interrupted`. Calls that never started are settled before the run
  is finalised. While the run is still running, they also add to `interrupted_not_started`. After `asm_finish_run`,
  they appear only in the server log. When either kind is counted, `summary.md` shows the line
  `Interrupted at window close`.
- A port scan stops early on a host whose first 16 common ports all time out (`stopped_early: "FILTERED"`). It still
  probes the scope's custom ports and adds to the counter `filtered_hosts` (summary line `Filtered hosts (partial port
  scan)`). `ARTEX_ASM_FILTERED_PROBE` changes the number of ports probed first (16); 0 turns the stop off.
- `asm_port_scan` calls in one turn now run in parallel across hosts. Each run has a scan slot that bounds them, sized
  floor(rps_global / rps_per_host) and clamped to 1..10. The rate limits and the breaker are unchanged.
  `ARTEX_ASM_PARALLEL_SCANS` overrides the slot size; 1 scans one host at a time.
- `asm_get_context` now reports `run.now`, `run.window_left_seconds`, `limits.parallel_scans` and a `port_scan` cost
  block, and `asm_port_scan` results include `window_left_seconds`. These are hints only: nothing is refused because
  of them.
- The panel shows labels for the new counters.
- `docker-compose.yml` and `example-deployment/docker-compose.yml` pass `ARTEX_ASM_PARALLEL_SCANS` and
  `ARTEX_ASM_FILTERED_PROBE` to the artex container (`${VAR:-}`). An empty value keeps the code's default. See ADR 0018
  section 14 and `.env.example`.

### Added: observed schema claims from the ASM scan (#323 S4, Refs #314, Refs #328)

- The scanner-side API inventory now stores the observed JSON types of every body field it keeps (the union seen in the
  sample: null, boolean, number, string, object, array) and the media type of the response as observed claims
  (`APIIngestParameter.Claims`, confidence `high`). Never a value; header names carry no claim. No new request.
- The evidence reference of a scan observation is per observation (`run-<id>-<tool>-<12 hex of the revision id>`), the
  same token actions.log prints. An observation without types keeps its pre-S4 revision id, so stored revisions replay.
- An observation source with no complete revision (a scan is always partial) now records the growth of its observed
  type unions (`type_added`, `type_union_changed`) against the newest earlier kept revision of the source; the
  membership diff keeps its complete-only baseline, and nothing is ever removed.
- Migration `5014_asm_api_partial_reason.sql` (downgrade-safe: yes):
  `asm_api_source_revisions.partial_reason`, the fixed token for why a scan revision is partial (`body_not_read`,
  `body_truncated`, `body_unparsed`, `body_fields_capped`, `body_redacted`; `''` for none and always for a complete
  revision, by CHECK). Written by `IngestAPIRevision` (`APIRevisionInput.PartialReason`, Go allowlist), read on
  `APISourceRevisionRow.PartialReason`. Not in the digest: stored revisions replay as no-ops. Drop recipe
  `rollback-drop-5014.sql` runs right after `rollback-drop-5015.sql`.

### Added: durable discovery work items (#388, Refs #246, Refs #362)

- Migration `5017_asm_discovery_work.sql` (downgrade-safe: yes; the next number after `5016`, ADR 0022 C10; it was `5019` until its final sync): table
  `asm_discovery_work`, one row per (run, item), with a stable item identity, schedule and run attribution, the target,
  the check type, the effective scope and policy revision, the lifecycle state (`planned`, `running`, `done`, `failed`,
  `skipped`), a bounded retry policy (attempts and cap), the coverage outcome and an evidence reference (ADR 0022 C5);
  table `asm_discovery_work_totals` keeps the run's accepted and truncated counts. Deleting a run cascades. Drop recipe
  `rollback-drop-5017.sql` runs right after `rollback-drop-5018.sql`; see `docs/schema-upgrade.md`.
- `asm.DurableWorkItem` and its transitions (`Claim`, `Settle`, `Interrupt`, `Skip`, `Truncate`); `db.EnqueueASMWork`,
  `ClaimASMWork`, `SettleASMWork`, `RecoverASMWork`, `RetireStaleASMWork` and `ASMRunWork`. Enqueue is idempotent, a
  restart resumes the pending items without repeating done ones, a settle of an older claim is fenced, items of another
  revision are never claimed, and the cap is explicit item by item. No executor (#389).
- Behaviour change of the discovery queue (#387): an `endpoint_probe` item is identified by `asm.EndpointKey` (#382), not
  by `host:port`. It carries its `EndpointIdentity`, its target is derived as `ip:port` (a host name is no longer an
  endpoint target), two virtual hosts on one ip:port are two items (the classifier still decides on the ip:port), and an
  endpoint of another schedule is refused (`CROSS_SCHEDULE`).

### Added: durable, schedule-scoped ASM assets, endpoints and observations (#383, Refs #246, Refs #362)

- Migration `5015_asm_inventory.sql` (downgrade-safe: yes; the next number after `5014`, ADR 0022 C10): `asm_assets`,
  `asm_endpoints` and `asm_observations`. Keys are the digests of `asm.AssetKey` and `asm.EndpointKey`; every primary key starts with the schedule and every foreign key between the
  tables (and to `asm_runs`) is composite, so the database refuses a row that points into another schedule. Asset
  classification (ownership, third party, external hosting) and observed facts are separate columns; an observation's
  `basis` is `observed` or, for `service_hint` (a service guessed from the port number), `inferred`. Observation fields
  are a fixed allow-list per kind, at most 1024 bytes; raw values stay behind the evidence reference. Deleting a run
  removes only its observations. Drop recipe `rollback-drop-5015.sql` runs right after `rollback-drop-5016.sql`; see
  `docs/schema-upgrade.md`.
- `db/asm_inventory.go` is the storage layer only (no route, no network access): `RecordASMObservation` upserts the asset
  and endpoint and inserts the observation in one transaction; an exact replay is a no-op, other content under the same
  key is rejected, first/last seen only move outwards and an out-of-order delivery never rolls the classification back.
### Added: durable per-run ASM coverage manifest (#377, Refs #246, Refs #362)

- Migration `5016_asm_run_coverage.sql` (downgrade-safe: yes; the next number after `5015`, ADR 0022 C10): table
  `asm_run_coverage`, one row per (run, check, target). It holds the effective outcome (closed set by CHECK), an optional
  fixed detail token and an evidence reference, `observed`, every attempt in recording order (`attempts`, 1 to 16 by
  CHECK) and `attempts_truncated`; table `asm_run_coverage_totals` keeps the run's retained-attempt total so the bound is
  checked without scanning the run. Deleting a run cascades. Drop recipe `rollback-drop-5016.sql` runs right after
  `rollback-drop-5017.sql`; see `docs/schema-upgrade.md`.
- `db.RecordASMCoverage`, `ASMRunTx.RecordCoverage` and `db.ASMRunCoverage`: each write applies
  `asm.MergeCoverageAttempt` (ADR 0022 clarification 3).
  - Attempts are retained and auditable.
  - The effective outcome is the precedence over the attempts.
  - A positive observation is never discarded.
  - A replay writes nothing.
  - Retained attempts are bounded by `asm.MaxCoverageEntries` per run (`ErrASMCoverageFull`, exact under concurrent
    writers).
  - The read-back reproduces the manifest exactly.

  Storage only: no tool call writes coverage yet.

### Added: one-time import of the legacy ASM history into the durable model (#386, Refs #246, Refs #362)

- Migration `5020_asm_legacy_import.sql` (downgrade-safe: yes; the next number after `5019`, ADR 0022 C10):
  `asm_legacy_imports` (one marker per imported schedule, with the import's counts and `over_cap`) and
  `asm_legacy_import_runs` (the source run of the imported observations and the sha256 of the `assets.json` read).
  `source` = `legacy_import` and `coverage` = `unverified` are fixed by CHECK. Drop recipe `rollback-drop-5020.sql` runs
  first of all the recipes; it keeps the imported observations, and a re-import after a re-upgrade is a replay.
- At every start the server imports, once per schedule, the `assets.json` history of the runs written before the durable
  model (`db.ImportASMLegacyHistory`): one transaction per schedule, so a failure leaves no partial state and is retried
  at the next start; bounded (500 runs, 5000 assets per run, 20000 observations per schedule, 10 minutes per start), a
  bound that bites is counted, never silent. While a schedule is imported its inventory lock is held (up to about a
  minute at the bound); a live observation write of that schedule that waits longer than 5 s is counted in
  `observation_write_failures`, once per schedule, at the first start after the upgrade. Imported observations keep the run's own `last_seen` as `observed_at`, the
  asset keeps the artifact's `first_seen`, and nothing is manufactured: carried-over entries, candidates and runs of the
  durable path are skipped, only an IP literal's ports get an endpoint, service names are `service_hint` (inferred), and
  no coverage row or marker is written, so an imported fact never qualifies an absence in the coverage diff.
- The `assets.json` producer is not switched: the durable model still lacks fields of the consumer contract. A parity
  test (`TestASMProjectionParityWithLegacyProducer`) lists every remaining difference between the projection and the
  legacy producer and fails when one appears or disappears.

### Added: scanner-side partial API inventory from the authorized ASM scan lifecycle (#322, Refs #314, Refs #328)

- `asm_http_fingerprint` (the root request) and `asm_path_check` now derive sanitized API metadata from the response they
  already received and store it through `db.IngestAPIRevision` as a `partial` observation revision, one source per original
  origin (`scan-<origin id>`), attributed to the run (`run_id` and an `evidence=run-<id>-<tool>` reference in `actions.log`).
  No imported specification is needed (#314 A21).
- No new network operation, tool, route or permission: nothing is sent that was not sent before, only the bytes `asmGet` already
  read for the title (64 KiB) are used, and `asm_path_check` still reads no body. A response is inventoried only when its media
  type is JSON; only paths the server chose are keyed (never a `Location`); redirect hops are not inventoried.
- Values are never stored: header values, cookies, query and body values are dropped. Kept are the method, the safe path, the
  scheme/host/port origin, the status, the media type, an allow list of response header names and JSON field names through a
  conservative name policy (secret-like and value-like names suppress the subtree). A truncated, invalid or unread body keeps the
  operation and claims no body field. Scans never claim `complete` coverage, so absence never means removal.
- A JSON 404/405/410/501 does not prove a probed path is an operation and is not inventoried (`status_not_operation`); 401/403
  and other statuses are. An object with more than 32 distinct direct children is treated as a map keyed by data: its subtree is
  dropped (the parent stays) and the observation is noted `body_redacted`.
- Ingestion is best effort: an error is logged and counted (`api_inventory_failures`) and never changes the probe result.
  New counter `api_observations`. Replaying the same observation in a run is a no-op.
- Not yet: declared metadata discovery (A22), observed JSON types, per-source stop reasons, request-side parameters.

### Added: bounded offline OpenAPI 3.0/3.1 structural normalization (issue 321, part of issue 314)

- New pure-Go `asm.NormalizeOfflineOpenAPI`: strict bounded JSON (bytes, depth, nodes, duplicate keys, trailing data,
  UTF-8) to a deterministic, declared-only result with operation and parameter IDs from `APIOperationKey` and
  `APIParameterKey`, path/operation parameter override, request body and response (status selector, media type, headers)
  structure, typed nested property and array nodes with requiredness, and bounded local `$ref` resolution with cycle,
  depth and count limits. Compositions and unsupported keywords are `partial`/`unknown`, never flattened. External
  references, servers, examples, defaults, descriptions, security data and vendor extensions are never fetched or
  copied; omissions are reported in an explicit coverage block. No DB, no network, no stored documents.
- An import over any budget or identity ceiling is rejected atomically by default (`RejectOnBudget`, #314 MVP policy);
  truncate-with-coverage is an explicit opt-out, never a fallback.

### Added: authorized read routes and graph JSON export of the API inventory (#324 slice 1, Refs #314, Refs #328)

- Nine admin-only GET routes under `/api/asm/schedules/{id}/api-inventory/`: `origins`, `services`, `operations`,
  `operations/{op}` (with its evidence references), `operations/{op}/parameters`, `sources`,
  `sources/{source}/revisions`, `sources/{source}/revisions/{revision}/changes` and `graph.json`
  (`?operation=` or `?service=` selects a part). Every route is bound to the schedule: an id of another schedule is 404
  with no data. Lists are keyset pages (100 rows by default, 200 at most) with an opaque cursor bound to the schedule
  and the list, so a malformed or foreign cursor is 400. Every answer carries the coverage the sources reported; a
  revision whose details the retention removed says its changes are unknown. `graph.json` is the projection of
  `asm.BuildAPIInventoryGraph` over the stored records, bounded at 2,000 operations and 20,000 parameters with explicit
  truncation flags, and names every record it leaves out (unknown origin, no evidence reference) in an omission
  manifest. No route contacts a target. `asm.APIProjectionOperation` gains an optional `OriginID`, so an operation
  whose opaque service id is not an origin id hangs off its stored origin. No migration.

### Added: schema claims of the API inventory (#323, Refs #314)

- Migration `5013_asm_api_schema_claims.sql` (downgrade-safe: yes): `asm_api_schema_claims` and `asm_api_claim_changes`,
  schedule-scoped, with a composite foreign key from every claim to the parameter observation of its revision (a claim for
  a parameter outside the revision or the schedule is refused by the database). Drop recipe `rollback-drop-5013.sql`.
- `APIIngestParameter.Claims` carries sanitized claims (`asm.APISchemaClaim` kinds and values, confidence
  low|medium|high|unknown); they are written in the transaction of `IngestAPIRevision`, with the field-level changes of
  `asm.DiffAPISchema` against the same baseline as the membership changes. A revision without claims keeps its digest
  byte for byte (`api-revision/v2`), so stored revisions replay as no-ops; claims version it to `api-revision/v3`.
  Claims and claim changes are pruned with the details of a revision; the ledger row stays. Keyset reads
  `ListAPISchemaClaims` and `ListAPIClaimChanges`.


### Added: durable, schedule-scoped API inventory and source revision ledger (#320, Refs #314, Refs #328)

- Migration `5012_asm_api_inventory.sql` (downgrade-safe: yes): `asm_api_origins`, `asm_api_operations`,
  `asm_api_parameters`, `asm_api_sources`, `asm_api_source_revisions`, `asm_api_operation_observations`,
  `asm_api_parameter_observations` and `asm_api_revision_changes`, plus a unique index on `asm_runs (id, schedule_id)`
  for run provenance. Every key starts with the schedule and every foreign key between the tables is composite, so the
  database refuses a row that points into another schedule. Documented (specification) and observed (scan) facts are
  separate columns and separate revisions; only sanitized identity metadata and opaque evidence references are stored,
  never a raw value, body or specification text. Drop recipe `rollback-drop-5012.sql`; see `docs/schema-upgrade.md`.
- `db/asm_api_inventory.go` is the storage layer only (no route, no network access): one-transaction ingest of an
  `asm.APIRevision`, exact replay is a no-op, the same revision id with other content is rejected, concurrent revisions
  of a schedule are serialized by a per-schedule advisory lock then a source row lock (fixed order; deadlock/serialization
  aborts are retried 3 times, then `ErrAPIIngestAborted`), the per-schedule limits (50000 operations, 500000 parameters)
  are exact under parallel ingest, first/last seen only move outwards, the changes of `asm.DiffAPIRevision` are stored
  with the revision, a scan or an incomplete import never removes an operation, and the reads are scoped keyset pages.
  Retention prunes only the details (observations, changes) of old revisions; the compact ledger row (id, digest,
  coverage, scope/parser/policy revision) survives with its own limit of 10000 revisions per source (`ErrAPILedgerFull`),
  so a replay of a pruned revision is still a no-op and never a new revision. The repository does not authorize sources or
  verify completeness; the caller does. The fault hook and the limits are injected per call, not through package state.

### Fixed: queued automatic detection runs no longer start after the trigger is switched off (issue 92, part of epic 87)

- Switching both `detection_auto` and `detection_auto_after_retest` off now stops the automatic runs that are still
  waiting (behind the concurrency cap or the ingestion delay) instead of starting them later: they end `stopped` with
  `end_code=operator_stop`, are never retried and free the finding's active slot. Manual runs are unaffected. No schema
  change.

### Added: user documentation of roles and accounts (issue 77, acceptance criterion 11)

- docs/user-accounts.md states the two roles and what each can do, how the admin manages accounts, the upgrade notes
  (the existing account is the admin, earlier sessions stay valid until they expire or the first admin password change)
  and the stated limits of the separation (the agent shell, isolation not active, shared chats, Workspace and the
  visible LLM Recording and Tool Execution pages). The README links it. A test keeps the page in step with the code
  (platform tools, Workspace directories, the isolation switch, the error codes).

### Security: the API no longer answers `Access-Control-Allow-Origin: *` (#239 D15)

- Every `/api/` response carried `Access-Control-Allow-Origin: *`. It could not expose an authenticated session (the
  cookie is `SameSite=Strict`, and a wildcard is never honoured with credentials), but it let any page read the public
  routes and a response obtained with a bearer token. The panel and the browser extension do not need it (same origin,
  and extension host permissions). CORS headers are now sent only to the origins listed in `ARTEX_CORS_ORIGINS`
  (comma-separated exact origins, no wildcard; unset means none), with `Vary: Origin` and `Authorization` allowed.
  A separate front end on another origin must list its origin.

### Changed: Norma SDK v0.23.0 (issue 102, validation of the current SDK)

- `go.mod` requires `github.com/mkilijanek/Norma` v0.23.0 (v0.22.1 and v0.22.2 are test, tooling and documentation only).
  v0.23.0 makes `Client.Close` of a backend-started stdio MCP server return an error when termination is unconfirmed;
  ARTEX starts local processes only, for which `Close` still returns nil. `scripts/check-norma-module.sh` passes (tag signed).
- New test `TestConnectStdioMCPAgainstTheRealSDKClient` runs `connectStdioMCP` against the real SDK stdio client and a
  helper MCP process: handshake, `tools/list`, `Close` returning nil twice. Docs: `docs/norma-sdk-scope4-review.md` gains
  the v0.23.0 row. No live-model run was made.

### Changed: acceptance ledger for the token-optimization flags (issue 250, Refs only)

- **Docs only, no default or code change.** `docs/rollout-acceptance.md` has a new "Acceptance ledger": per setting the
  default, implementation, offline evidence, live evidence, gate and owner issue; the comparisons not measured
  separately (asset projection vs compact launch, bounded context, cache prefix, memo, envelope overhead, Tool RAG
  locked/unlocked, billed cost, live Ollama); and the original criteria of #1, #2, #25, #27 and #33 that remain
  open, now owned by #217 (live runs), #251 (runner) and #102 (SDK). No row is marked accepted; no default-change decision
  is recorded. `docs/token-benchmark.md` gets a "Current status" section; the 2026-11-26 status stays as a dated historical
  record; the preliminary -29 % result is scoped (v0.8.4m, n=2/1, input tokens including cache reads, not a billed saving).
- **Guard.** `TestRolloutAcceptanceDocMatchesCodeAndCompose` fails when the ledger defaults differ from
  `docker-compose.yml` or the code, or a row loses its owner or claims an accepted state.
- **Fixed.** Twelve stale `file:line` anchors in `docs/token-audit.md` were repaired with `scripts/check-doc-anchors.sh --update`.

### Docs: add the adversarial audit report that PR 262 described but did not commit (Refs #7)

- `docs/adversarial-audit-2026.md` was written for the audit of agent attack classes (ASM, chat bridge, raw MCP results, main-agent writes) but `/docs/*` is git-ignored, so it never reached `main` and `TestAgenticAuditDocTestsExist` skipped it silently. It is now tracked; the test checks every `TestName` it cites.

### Docs: threat model and invariants for isolated execution, revision 2 (issue 118, Refs only)

- **ADR 0016 extended, not replaced.** Re-based on `a0c1d85e`: E3 (`Monitor` and the background tools) recorded as closed by
  PR #197; stale file and line references corrected; the ASM profile, artifacts (E17) and the LLM provider (E18) added to
  the inventory; an entry-point matrix (principal, data, trusted policy, failure action, owner); restart, revocation and
  shared-host resources; abuse cases AB16 to AB19; `ISO-NN` invariants mapped to the FC requirements and the #131 checks;
  secure, `required` and LAB modes; what a mock proves versus a real KVM run; the result of each cited test (60 pass, 4
  skipped with reasons, none failed). The status stays Proposed. No behaviour change.
- **Test.** `agent/kata_adr_doc_test.go` fails when the ADR cites a test that does not exist, points at a file or line that
  does not exist, or defines an invariant with no row in the test mapping.

### Changed: goal completion needs stored evidence and is atomic (issue 249)

- **`prove_goal` is one transaction.** The proof edge and the goal state are written together after the server has checked
  the goal and the evidence; a failed write rolls back both and the tool returns an error instead of "marked met". Retries
  are idempotent (one edge, one state change).
- **Evidence must be an eligible stored observation.** A finding needs its stored record and must not be triaged as false
  positive, ignored or duplicate. A fact needs a worker origin, a declared source that is not `inference`, and
  `confidence=observed`. The task root, the planner's own facts, inferences, other tasks' nodes and anything the model
  merely asserts are refused with a stable code (`evidence_ineligible`, `evidence_not_visible`, ...) and change nothing.
  Before this, any fact or finding proved any goal.
- **The task is complete only when the server says so.** `goal_met` and the automatic completion read every goal (the old
  check looked at 1000) and refuse with `goals_open` or `no_goals`; the free-text reason cannot override it. A task with no
  goals is not complete. The engine re-checks before it persists `done` and again after writing it (a goal added in between withdraws the completion), and does not do so for a paused or deleted task.
- **Not done:** no operator "complete task" endpoint with an audit row, no retest-verified proof, no migration. See
  `docs/adr/0020-goal-completion.md`. This is structural enforcement, not a claim of resistance to a live model.

### Added: code-owned capability profiles for agent sessions (issue 119, Refs only)

- **What.** Every session now gets a capability profile chosen in code from its kind and role (worker, planner, main agent,
  operator chat, finding retest; an unknown kind gets the restrictive default). It is applied in `newSession` to the final
  tool list and the deferred-tool names, after `AugmentTools`, the tools table, MCP, custom tools and every SDK option
  rewrite, and again on each call by the name of the tool that would run (a deferred tool reaches the hook under its own
  name). A denied tool is absent from the session, a call to it is refused, and its implementation never runs; the removal
  is logged and shown in the session's activity trace.
- **Closed.** Cross-task (`spawn_task`, `pause_task`, `get_task_graph`, ...) and platform-changing tools (`create_mcp`,
  `update_mcp`, `create_skill`, `create_custom_tool`, `delete_assets_by_host`, ...) can no longer reach a worker, planner,
  main-agent or retest session through a tools-table binding, a custom tool of the same name or an MCP server. They stay
  available to ordinary operator chats (the built-in Auto agent). `mcp_status` and `ask_operator` stay available to executors.
  Behaviour change: an operator who had bound one of those tools to a worker, planner, main agent or the retester loses it
  there; the default bindings (Auto only) are unchanged.
- **Not changed.** The shell, file, web and background classes stay permitted for the roles that have them today; narrowing
  the planner and main agent to domain tools is an owner decision (ADR 0016 Q7). Detector and ASM keep their exact allow
  lists. A nil tool list is still refused. No migration.
- **Tests.** `agent/capability_test.go` (table-driven per role, dynamic bindings, deferred dispatch, per-call refusal, call
  count zero, emptied list never becomes the SDK defaults, the profile table pinned) and
  `TestCapabilityClassesMatchTheServersToolSets` (the class lists equal the server's real tool sets).

### Added: Benchmark Center, stage 1: pure measurement and comparison contract (Refs #251)

- New package `benchmark` (standard library only, no database, network or clock): sample/provenance types, nearest-rank
  quantiles, aggregates (n_total/n_success/n_failed/n_skipped/n_missing, SD from n>=2, p99 from n>=100, warmups excluded,
  missing is never zero), stream timings (TTFT is the first visible text, thinking is separate), and `Compare` with
  identity/compatibility checks, frozen regression policy digest, fixed-seed bootstrap interval, per-case verdict
  pass/fail/inconclusive/not_run/incompatible and a mandatory-oracle override. ADR 0019 records the decisions.
- No schema change, no route, no UI yet; nothing is run and no provider is called. The durable store, API, runner and
  Settings page follow in later PRs of the same issue.
### Added: Benchmark Center, stage 2: storage for durable benchmark runs (Refs #251)

- Migration `5011_benchmark_center.sql` (downgrade-safe: yes): `benchmark_runs`, `benchmark_case_results`,
  `benchmark_samples`, `benchmark_baselines`. At most one non-terminal run exists at a time (a unique partial index decides,
  so two concurrent starts yield one run); a repeated start with the same key and plan returns the same run, the same key
  with another plan is a conflict; samples are write-once and a missing number stays NULL; the executor writes only with
  its current lease and fence; at start-up a run with an expired lease is marked `interrupted` and never resumed (no replay
  of possibly billable calls). Drop recipe `rollback-drop-5011.sql`; see `docs/schema-upgrade.md`.
- `db/benchmark.go` is the storage layer only. No route, runner or UI exists yet and nothing is executed.

### Fixed: CI race step no longer fails on the default 10 minute test timeout

- `go test -race` in `.github/workflows/ci.yml` now runs with `-timeout 25m`. `./db` takes close to the 10 minute default under `-race` on a shared runner; a timeout there failed the `go` job (seen on #306) without any test failing, and the same code had passed on `main`. No test or code change.

### Added: frontend benchmark harness and bundle-size budget (#288 UX-025, Refs only)

- `web/scripts/bundle-size.mjs` measures gzip bytes per route and in total from `build:static`; the committed
  `web/bench/bundle-baseline.json` is the real baseline and `npm run bench:bundle` (new CI step after `build:static`)
  fails on growth beyond a provisional 5 percent. `web/src/lib/ux-bench/` holds seeded fixtures (10k findings, 100k
  traffic), journey oracles and the raw-sample/aggregate/report-recomputation code, tested in `npm test`. Browser
  journeys, latency, heap, long tasks and the human usability test are NOT_RUN (no browser tooling); no thresholds are
  frozen. See `docs/ux-performance-benchmark.md`.

### Added: UX benchmark browser runner and first measured baseline (#288 UX-025, Refs only)

- `web/e2e/perf/run.mjs` (Playwright, devDependency `@playwright/test` 1.66.0 pinned) drives five journeys on the non-mock
  static export with the #302 fixtures (10k findings, 100k traffic) served by an in-test fake API, and writes
  `ux-bench-raw/1` samples. Baseline for Chromium (20 measured runs) and Firefox (8) is committed in `web/bench/` and
  recomputed by a test in `npm test`. Journeys, timings, requests, payload, heap, long tasks and React commits; 8 journeys
  stay NOT_RUN. Thresholds are not set. CI: separate `web-perf-e2e.yml`, only for `web/**`, small fixtures, oracles only.
  Not in the production image. Details: `docs/ux-performance-benchmark.md`.

### Added: static accessibility regression suite for the web UI (#287 UX-024, Refs only)

- `web/src/lib/a11y-static.mjs` scans every `.tsx` with the TypeScript compiler API for seven WCAG-mapped rules (image
  alt, icon-only names, click on static elements, positive tabindex, outline removal, unnamed controls, custom dialogs).
  `a11y-baseline.json` ratchets the counts per rule and file: new violations fail `npm test`, fixes require tightening the
  baseline. No dependency added. The rendered layer (keyboard, focus restore, contrast, zoom, axe, screen reader) is
  NOT_RUN: the repo has no browser tooling. Method, baseline and the blocker: `docs/ux-accessibility-baseline.md`.
  Known defect recorded, not fixed: no global `prefers-reduced-motion` rule (only the shimmer utility honors it).

### Added: rendered accessibility suite, Playwright and axe, WCAG 2.2 AA tags (#287 UX-024, Refs only)

- `web/e2e/` runs axe (wcag2a, wcag2aa, wcag21a, wcag21aa, wcag22aa) on all 33 static routes of the mock-mode export as
  admin light, admin dark and analyst light, plus keyboard traversal, dialog focus return, focus across polling,
  role refusal and 200/400 percent reflow checks. Violations are ratcheted per rule and route in `web/e2e/baselines/`;
  nothing is fixed here and the baseline is not conformance. Chromium is the primary profile, Firefox a compatibility one.
- New devDependencies with exact versions: `@playwright/test` 1.66.0, `@axe-core/playwright` 4.14.1. Not in the
  production image. CI: separate workflow `web-a11y-e2e.yml`, only for `web/**`. Details: `docs/ux-accessibility-baseline.md`.

### Changed: operator and model provenance are separate (issue 248, Refs only)

- **Origins.** Goal, hint, constraint and intent rows now record who wrote them, chosen by the server and never taken from
  tool arguments: `operator` (console/API, no-LLM steering), `main_agent`, `orchestrator`. Rows stored as `human` before
  this change cannot be attributed (operator or main agent) and are read as legacy/ambiguous; they are not rewritten and
  no migration is needed. The main agent's intents are now recorded as `main_agent`, not `planner`.
- **Planner and worker input.** Only operator-written (and code-seeded) goals and hints stay outside the data frames;
  main-agent, orchestrator and legacy goals and hints go into `agent_goals` / `agent_hints` frames, and their trigger
  lines are framed and no longer attributed to the human. Intent summaries and `stagnation_warning.directions` are framed
  (`intent_summaries`, `stagnation_directions`); ids, states, assets and the code-owned instruction stay plain. The
  worker's own assigned intent is unchanged. `ARTEX_DATA_ENVELOPE=0` still restores the pre-envelope text.
- **Constraints (G1).** An `allow` constraint written by the main agent, the orchestrator or stored as legacy `human` is
  no longer shown as "highest priority" authorization; it is listed as an unverified, non-authorizing suggestion. A `deny`
  from the same origins still binds. Behaviour change: legacy `human` allow constraints stop authorizing until re-entered
  in the console.

### Added: a running ASM run can be read before it ends (#239 D9)

- `GET /api/asm/runs/{id}/artifacts/{name}` answers for `assets.json`, `findings.json` and `actions.log` of a run that is
  still running, from the run's in-memory buffer, with `X-Artifact-Partial: in_progress` and `Cache-Control: no-store`.
  The storage model is unchanged (artifacts are written once, at the end, ADR 0018 section 6): the live view is never
  stored and so can never become a baseline. `changes.json` and `summary.md` need the finished run and stay 404 until it
  ends. The ZIP is still available only for finished runs.

### Added: assets.json marks seed subdomains on foreign hosting (#239 D16)

- An unverified name under a seed domain that resolved outside the owned networks now carries `external_hosting: true`
  in `assets.json`, next to `third_party` for names outside the seed domains. It is information only: the diff still
  reports such a name as new or removed, because it is the organisation's own name (a takeover candidate included).
  Third-party assets stay in the stored inventory and baseline (the baseline view is `assets.json` plus `findings.json` of
  the previous run), where the diff already keeps them quiet.

### Documented: webhook delivery to a local address needs `ARTEX_NOTIFY_ALLOW_LOCAL=1` (#239 D13)

- The refusal is deliberate and unchanged: loopback and link-local addresses are blocked at connection time for every
  notification channel, including the ASM run summary. ADR 0018 section 8 and `.env.example` now say so, and
  `docker-compose.yml` passes the variable through (empty means off). A test covers a name that resolves to loopback.

### Fixed: verified HTTPS failed in sandbox workers while traffic capture was on

- With `ARTEX_SANDBOX=required` and traffic capture on, every tool command in a worker container got
  `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO` and `NODE_EXTRA_CA_CERTS` pointing at the
  recording proxy's CA (`/app/data/public/traffic-ca-cert.pem`). That file exists only in the panel container, so
  curl, Python requests, git and Node refused every verified TLS connection (curl exit 77, "error setting certificate
  file"); plain HTTP and SOCKS still worked. `sandbox.FilterPanelEnv` now drops these variables like it already drops
  the panel's proxy variables: the worker's own egress proxy tunnels TLS without re-signing, so the system CA store is
  the right one there. `ARTEX_SANDBOX=off` is unchanged (tools run in the panel container, where the file exists).

### Added: finding assignee (issue 78, continues the local accounts of issue 77)

- **A finding can be assigned to an account.** Detail page: the Status card has an **Assignee** row (picker of the active
  accounts, "Unassigned", "Assign to me"; read-only for an inherited finding). List: an **Assignee** column in all
  three presentations (all, by task, by asset) and an **Assigned to me** filter that also narrows the groups, the asset
  tree and the export. The finding API returns `assignee: {id, name} | null`.
- **API.** `PATCH /api/exploration/findings/{id}` accepts `assignee_id`: absent leaves it alone, `null` clears it, a number or
  numeric string assigns; anything else is a fixed 400. The account must be active (disabled, deleted and unknown accounts
  are one and the same `400 assignee_id: unknown or inactive account`); the assignee is written first, so a refused one
  leaves status and the other fields untouched. With `?context_task=` an inherited finding is refused (403). New
  `GET /api/options/users` (any account): the active accounts by display name with `is_me`, no user name, role or state.
  `GET /api/exploration/findings?assignee=me|<id>` (list, groups, asset tree, export); any other value matches nothing.
- **Shared findings.** As decided for #77 (design decision 6) any signed-in account may assign any finding to any active
  account and clear it; the audit trail names the actor from the token, never from the request.
- **Audit.** Every change writes a row to `finding_assignment_events` (finding, actor, from, to, reason `assign`, `clear`,
  `disable` or `delete`) and a log line with account ids. There is no API to read the trail yet.
- **Disable and delete clear assignments** in the same transaction (`findings_unassigned` in the Users API replies, shown on
  the Users page); enabling an account restores nothing. A concurrent assignment and disable can never leave a finding
  assigned to an account that is out of service.
- **Operator metadata only.** Like the ticket ID, the assignee is not in the node payload, chat mentions, retest
  snapshots, agent tools or notifications; changing it sends no notification.
- **Exports** carry the assignee display name: findings export (JSON, CSV, Markdown), the task report export
  (`findings.csv` column `assignee`, `docs/report-export.md`). **Archives** keep the assignment on restore only when the
  account id and name both match an active account here; otherwise the findings are restored unassigned with one warning.
- Migration `5010_finding_assignee.sql` (`-- downgrade-safe: yes`): `findings.assignee_id`, a partial index and the
  `finding_assignment_events` table; drop recipe `rollback-drop-5010.sql`; see docs/schema-upgrade.md.
### Added: remote approvals from a chat (issue 9, ADR 0017 phases A0, S5 and S6, one-to-one chats only)

- **A pending interception request can be allowed or blocked from Telegram or Signal.** Off by default: an
  administrator ticks the direct chats that may decide, per bridge, in System > Chat Bot (`approval_chats`). Each
  ticked chat gets one message with the request, the task, the tool and the rule, and a link; no tool input unless the
  per-bridge setting `approval_excerpt` is on (then at most 200 characters, filtered, marked as model text).
  Telegram decides with Allow and Block buttons, Signal with `/allow <id> <code>` and `/deny <id>`. Block needs no code.
- **The code** is eight characters from `crypto/rand`, one per request and chat, stored only as a keyed hash, valid for the
  earlier of 10 minutes and the request's own timeout, for 3 wrong tries, and once. It is bound to the request and the
  chat. A reply from another chat, another sender, a group, an unknown request, a platform-tool approval or a bridge that
  is off all get the same "no open approval". The first decision wins (web, chat or timeout); a push that fails, a code
  that expires or a chat that is down changes nothing, and no code, hash or tool input is logged.
- **Audit (A0):** `Interceptor.Decide` already took a decision actor; the row now also gets `chat:telegram` as a channel, the
  web decision records `user:<account id>` in `approver_ref`, and a chat decision writes keyed hashes of the approver
  and the chat and the approval row id to the audit JSON (never a number, a chat id or a name).
- **Signal identity check (S5):** the Signal service reads signal-cli's identity trust (`listIdentities`) on
  `GET /v1/identity?uuid=` over the private socket. ARTEX sends no approval to, and accepts no `/allow` from, an
  account whose key is changed, unknown or unreadable; the UI lists why. There is no "trust this key" button: verify it
  on the phone.
- **Migration 5009** (`chat_bridge_approvals`, three columns on `chat_bridges`): additive, downgrade-safe, with a guarded
  drop recipe, a pin, the reference catalog and the gate counts updated ([docs/schema-upgrade.md](docs/schema-upgrade.md)).
- **Not verified on a live account:** the `listIdentities` answer and the behaviour after a key change (signal-cli
  v0.14.10 manual only), a Signal reply `/allow` from a linked device, and the Telegram button flow. Not included:
  approvals in groups, a password-gated trust action, MCP.

### Security: diskcache stays out of the Sigma compiler (Dependabot alert 137, GHSA-w8v5-vhqr-4h9v)

- `diskcache` (every release up to 5.6.3, no fixed version) unpickles data from its cache directory. It reaches `scripts/detect/requirements.txt` only through pySigma, which uses it for MITRE tag validation. `sigma_to_kql.py` never loads it, so the alert was dismissed as not used.
- `TestSigmaScriptNeverLoadsDiskcache` runs the compiler and fails if `diskcache` or pySigma's MITRE modules are loaded afterwards. If a pySigma upgrade changes that, the dismissal must be revisited. Like the other script tests it runs only when `ARTEX_TEST_SIGMA_PYTHON` is set.

### Security: update klauspost/compress to 1.20.2 (Dependabot alert 136, GHSA-fpmh-frq8-7rj8)

- `github.com/klauspost/compress` goes from 1.18.7 to 1.20.2. Versions before 1.20.2 panic with an out-of-range slice
  index on a crafted two-block zstd frame instead of returning a decode error. ARTEX decodes zstd in two places that can
  see data it did not write: skill zip upload (`server/skill_zip.go`, `zstd.ZipDecompressor`) and task archive restore
  (`server/task_archive_package.go`, `zstd.NewReader`). Only `go.mod` and `go.sum` change; no ARTEX code changed.

### Added: adversarial audit of the 2026 agentic attack classes (issue 7, docs/adversarial-audit-2026.md)

- **New report** `docs/adversarial-audit-2026.md`: maps memory poisoning, plan hijacking, goal drift and tool abuse onto
  the ASM working mode, the chat bridge, raw MCP results and descriptions, and main-agent writes, in a matrix of attack
  class, surface, control, evidence and status. It separates what was verified from code or a test from what is an
  assumption, and lists the larger gaps as proposals (none filed). It is not the live-model evaluation the issue still
  waits for.
- **The finding summary in a planner trigger is now capped at 800 runes** inside its frame, with a truncation notice
  (`agent/planner.go`). Before, one `report_finding` could put an unbounded target-derived text into the planner's
  input. `ARTEX_DATA_ENVELOPE=0` keeps the previous text unchanged.
- New regression tests: ASM target text and the stored baseline stay framed with forged markers rewritten
  (`TestASMTargetTextStaysFramedAcrossRuns`), an MCP tool result is framed
  (`TestMCPToolResultIsFramedAndForgeryNeutralised`), the finding cap (`TestFindingTriggerDetailIsCapped`).
  `TestAgenticAuditDocTestsExist` now also checks the tests cited by the new report.
- Open gap recorded, not fixed: the main agent's goals, constraints and hints are stored as operator input although the
  main agent reads target content (G1 in the report).

### Added: Cybench headline-candidate adapter and suites manifest for the benchmark (issue 8)

- `scripts/benchmark/suites/manifest.json` and `suites.py` record the candidate public suites (source, licence, pinned
  sha, selection, contamination notes, task list with an owner `approved` switch), with Cybench as candidate and
  CyberGym rejected for now (memory-safety PoC lane, 130 to 240 GB). No suite data is stored in the repo.
- `scripts/benchmark/cybench.py` and `run_bench.py --corpus-type cybench` run one approved Cybench web task as a local
  container (flag oracle, tier `headline`, results stamped `flag_static` because the upstream flag is public).
  Offline tests `test_cybench.py` run in CI. No Cybench task has been built or run yet.

### Added: Signal as a chat bot transport (issue 9, ADR 0017 phases S2 to S4, one-to-one chats only)

- **System > Chat Bot has a selector between Telegram and Signal** (Telegram is shown first). Choosing only shows that
  app's settings: nothing is saved, each app keeps its own configuration and its own Enabled switch, and the Telegram
  token and settings are never touched by anything done on the Signal card. Both can be on at once. Off by default.
- **Signal bot** (`chatbridge/signal.go`): messages reach ARTEX through the existing `artex-signal` service, and replies
  go back through it to the sender's account UUID. The bot is the account linked and confirmed under System >
  Notifications (no token). The allowlist is account UUIDs (phone numbers are refused); an empty allowlist serves
  and answers nobody; unknown senders get no reply and are listed in the UI (in memory, at most 20) with an Add
  button; `refuse_reply` makes it answer them with their UUID like Telegram does. Commands and plain text work as on
  Telegram; Signal has no buttons. A sender is limited to 20 messages a minute (burst 5), inbound text over 4096 bytes
  is refused with one notice, replies are cut to 2000 bytes, and a message dated more than 5 minutes ahead is
  dropped. Identifiers are masked in the logs and message text is never logged.
- **`artex-signal`**: parses the `receive` notifications of signal-cli into plain 1:1 text messages and offers them on
  `GET /v1/updates?offset=&wait=` over the private socket, from a bounded in-memory queue (256 entries, dedupe, nothing
  kept while ARTEX is not polling, ids that rise across a restart). `POST /v2/send` also accepts an account UUID as a
  recipient. `GET /v1/about` gains content-free `inbound` counters by drop reason. The sidecar's database role and
  privileges are unchanged; no migration.
- `chatbridge.Transport` loses its button methods to an optional `Interactive` interface; Telegram implements it,
  Signal does not.
- **Not verified on a live Signal account:** the `receive` envelope shapes and the use of a UUID as the recipient of a
  reply come from the signal-cli v0.14.10 manual only. `docs/chat-bridge.md` has the steps to check them with your own
  number. Not included: remote approvals, Signal groups, identity (safety number) checks, MCP.

### Added: the detector's tool profile is visible read-only in Agent management, with the decisions of issue 97 (epic 87)

- `GET /api/agents/{key}` has a `tool_profile` object (`restricted`, `read_only`, `tools`, `ignored_bindings`) for an
  agent under a code-owned tool profile (the detector, the ASM agent); other agents do not have it. The Tools tab shows
  it above the binding list, with the ignored bindings of the detector (a start is still refused while one exists).
  Nothing can be saved through it: the profile is chosen by the agent key in code.
- `docs/detections.md` records the five differences from the specification as decisions to approve or reverse.
- New tests: the profile view, a stale binding, and 202 then 200 for a second agent-path start.
- No migration, no new route. Not verified: the Tools tab in a browser (tsc, node tests and `build:static` only; the
  repository's `npm run lint` does not run in this environment).

### Fixed: unstable order of an intent's parents in the planner overview

- `ExplorationStore.Edges` and `EdgesTouching` now return edges ordered by `(src_id, rel, dst_id)`. Without an ORDER BY
  the rows came back in heap order, so the `parents` list of an intent in the overview prompt could differ between two
  identical runs (same bytes, different order). This made the replay gate test `TestVariantTable` fail now and then.

### Fixed: automatic detection retry follows the owner's decision (issue 92, part of epic 87)

- **Retry mode now retries.** With `detection_auto_retry` on, the scheduler starts the next automatic attempt 15 minutes
  after a failed attempt (or one stopped by a restart), up to 3 attempts per finding. Before, a retry happened only when a
  further reproduced retest triggered it, with a cap of 10 and no delay. Default (retry off) is unchanged: block.
- **A stop by an operator, a finding triaged away or a deleted session is never retried**, nor is a completed run
  (also with a telemetry gap or no validation). Before, an operator stop counted like a failure.
- The Automatic detections card and the "attempt n of 3" label say so. New `docs/detections.md` section "Automatic
  trigger and retry".
- No migration, no new route. The delay (15 minutes) and the cap (3) are constants, not settings.

### Added: export of the coverage graph and of the assets views

- The task Asset coverage graph has an Export menu: CSV (one file, `record_type` column = `node` or `edge`), JSON
  (nodes and edges) and a standalone SVG of the current layout. Exactly the data the graph is built from is exported.
- The task Test assets tab and the global Assets page export all rows matching the current type tab and search (not
  just the visible page) to CSV or JSON, fetched page by page through the existing list endpoints (same permissions),
  with progress and an export limit of 50000 rows. Auth secrets and the free-form `extra` field are not exported.
- Shared helper `web/src/lib/data-export.ts`: RFC 4180 CSV with formula-injection protection (leading `=`, `+`, `-`,
  `@`, TAB, CR get an apostrophe), indented JSON, escaped SVG, Blob download.

### Added: Sigma to KQL compiler script with pinned, hashed requirements and a default table mapping (issue 90, part of epic 87)

- `scripts/detect/sigma_to_kql.py` implements the `ARTEX_DETECT_SIGMA_COMPILER` contract with pySigma and its Kusto
  backend. Table, column names and an optional fixed predicate come only from an operator-owned mapping file
  (`scripts/detect/mapping.default.json`); the rule's logsource must equal an entry and every field must be listed, so a
  rule cannot choose a table, function, workspace or time range. Unmapped logsources and fields, keyword detections,
  several rules, bad YAML and oversized input are refused with a short reason.
- `scripts/detect/requirements.txt`: exact versions with all file hashes (`pip install --require-hashes`).
- Not in the binary or the Docker image, no Dockerfile change, no migration, no route. Off unless the operator sets
  `ARTEX_DETECT_SIGMA_COMPILER` and `ARTEX_DETECT_SIGMA_ARGS`.
- Not verified: the default mapping against a real workspace, any Azure call, a compile of a real finding's rule. The
  script tests need `ARTEX_TEST_SIGMA_PYTHON` and skip in CI. The script is not a sandbox (issue 136).

### Added: local analyst accounts (issue 77, docs/design-analyst-accounts.md)

- Accounts: the existing `ARTEX` account is the single global administrator; the administrator creates analysts (a
  restricted role) on the new System > Users page or through `GET/POST /api/users`, `PATCH/DELETE /api/users/{id}` and
  `POST /api/users/{id}/password`. An analyst gets a temporary password and must change it at first login (everything
  but `GET /api/auth/me` and `POST /api/auth/change-password` answers 403 `password_change_required` until then).
  Deleting an account is a tombstone: sessions end and the name is reserved forever. There is no role-change API and no
  way to create a second administrator (the database allows one).
- Login takes a user name (case-insensitive) and returns a JWT with `sub`, `uid`, `tv` (token version) and no role; the
  role is read from the account row on every request and `GET /api/auth/me` is the only place the UI learns it. Disabling,
  deleting, resetting or changing the password raises the token version and ends the sessions, open streams included.
  Tokens issued before this release (only `sub`) stay valid for the administrator until the first password change.
  `exp` is now required and only HS256 is accepted. Login failures are indistinguishable and cost one bcrypt comparison;
  the existing per-source throttle applies to every account.
- Authorization: every route is registered through a classifying registrar (`public`, `any`, `admin`); an unclassified
  route does not start, `requireAuth` has an exact list of public routes (the `/api/auth/` prefix exemption is gone) and
  `server/testdata/route_classes.txt` is a golden file that a test compares with the registered routes. An analyst gets
  403 `forbidden_role` on every admin route (settings, LLM profiles, MCP, skills, tools, agents, logs, notifications,
  sync, ASM, chat bridges, raw tool-execution and LLM request records, the traffic wipes and the rest). Analysts get no
  device cookie and cannot delete a whole allowed Workspace directory. Secret-free `/api/options/*` routes
  serve the pickers an analyst needs. The Workspace is an allowlist for analysts (tasks, sessions, spill, drafts, noa).
  Approvals of the six platform tools are decided by the administrator only and an analyst sees them redacted.
- Creating an analyst is refused (403 `isolation_not_enforced`) unless tool isolation is enforced or
  `ARTEX_ALLOW_ANALYSTS_WITHOUT_ISOLATION=1` is set. Finding comments show the author's display name.
- Web: Users page, role-aware sidebar (an unknown role sees Functions only, never System), admin-only controls hidden or
  read-only for analysts, forced password-change dialog.
- Migration `5008_users.sql` (`-- downgrade-safe: yes`): the `users` table, the administrator seeded from the legacy
  setting `auth.password_hash`, which stays in sync for one release. `reset-password.sh` updates both. Guarded drop recipe
  `rollback-drop-5008.sql`; see docs/schema-upgrade.md.
- Not included: finding assignee (issue 78); the design's defence-in-depth "initiating principal" check inside the
  platform tools; a model's tool-call arguments for platform tools stay visible in shared conversations.

### Changed: detection validation reports its state and accepts Sigma only (issue 90, part of epic 87)

- `GET /api/detection/status` has a `validation` block: `configured`, and when configured `sigma_compiler`,
  `ingest_delay_seconds` and `samples`. It carries no credential, workspace id, path or query.
- `detectvalidate.Standard.Validate` refuses format `kql` (result `unvalidated`, no query) unless `Options.AllowRawKQL`
  is set; only tests set it. Engine and agent already pass Sigma only, so behaviour does not change; the guard keeps
  "no model-written KQL" true for any later caller.
- No migration, no new route. Not verified: any real Azure call or real pySigma compile (offline tests only).

### Fixed: ASM low defects D8, D10, D11, D14 (ADR 0018, issues 220 and 239)

- D8: `GET /api/asm/runs/{id}/artifacts.zip` returns the stored files of a run as one ZIP. An entry is exactly the stored
  bytes of one of the five run files (so its SHA-256 is the one of the artifact list, also sent as
  `X-Artifact-SHA256-<name>`; `X-Artifact-Truncated` lists cut files), the entry name is only ever one of
  `db.ASMArtifactNames` (nothing with `/`, `\` or `..`, no `baseline.json`, no manifest or other file), a run with no
  files answers 404. The run page has a "Download all (ZIP)" button.
- D10: a run that ends as `failed` outside `asmFinalize` (an `interrupted` leftover found at the next start, which is
  also what a restart of the panel leaves, or a failed finalisation) now gets `actions.log`, `assets.json`,
  `findings.json` and a `summary.md` (counts, stop reason) from what its buffer or stored files still hold, when there is
  any data at all (`asmSalvageArtifacts`). A run that died with its process keeps only its counters. No `changes.json`,
  no change to the status or the baseline rule: a failed or partial run is never a baseline.
- D11: the `asm_run_completed` summary carries up to three new findings (`top_findings`: title, severity, asset), the most
  severe first, chosen in code from `changes.json`, never by the model. Title and asset are cleaned (`asmStr`: control
  characters, line breaks, credentials, length) and escaped by each channel; the line stays numbers first, so an IM
  channel that cuts it at 120 characters may not show them (webhooks do).
- D14: the times of a run in the ASM pages are shown in the timezone of its schedule with the zone named
  (`2026-12-09 13:00:00 (Europe/Warsaw)`), or in UTC named when the zone is unknown, not in the browser's local time; the
  authorisation date is labelled UTC. The API and the stored format are unchanged (RFC 3339 instants).

### Fixed: ASM `run_max_tokens` no longer counts cache reads (ADR 0018, issue 220)

- Owner decision: reading from the provider's cache does not count against `limits.run_max_tokens`. The budget is the
  input plus output tokens of the run's calls, where each call's input is taken without its cache read (llmrec reports
  `input_tokens` with the cache reads included, so they are subtracted, never below zero per call). A run whose cache
  reads alone exceed the limit is not stopped. The counters `input_tokens`, `cache_read_tokens` and `cache_write_tokens`
  in `asm_runs.counters` are unchanged and still show the reported numbers.

### Fixed: ASM finish reminder and branded-asset severity (ADR 0018, issue 220, D5 D7 D16)

- D5: an agent that ends its turn with plain text instead of calling `asm_finish_run` is reminded by the server
  (`driveASMRun`): up to `asmMaxFinishNudges` (2) more user messages on the run's conversation ("end the run now by
  calling asm_finish_run"), each limited to `asmNudgeMaxTurns` turns, and only while the run is still running, the window
  has at least 5 s left and the run was not stopped. A run whose agent ignores the reminders still ends `partial` /
  `no_finish`; a closed window, a stop or an error are not reminded.
- D7: `asm.Assess` rates `unverified_branded_asset` as high only for a name that is not a subdomain of a seed domain
  or that is owned. The operator's own seed subdomain that resolves outside the owned networks (behind Cloudflare, a
  SaaS) is rated and stored as the new class `seed_subdomain_third_party_hosting` (info). The server decides from the
  recorded asset (`asm.SeedSubdomainThirdParty`), not from the model; a name that did not resolve stays high.
- D16: `assets.json` entries get `third_party` (unverified and outside every seed domain, such as name servers and mail
  hosts), set by the server. `asm.Diff` keeps them in the inventory but does not list them as new assets and does not
  track their removal.

### Fixed: ASM run token accounting and `run_max_tokens` (ADR 0018, issue 220, D6)

- The LLM calls of an ASM run are now written to `llm_usage` with the run's task id (`task_id` was empty for ASM, so
  the cost of a run could not be summed). The usage of one run is `SELECT ... FROM llm_usage WHERE task_id = <asm_runs.task_id>`.
- `asm_runs.counters` now holds `llm_calls`, `input_tokens`, `output_tokens`, `cache_read_tokens` and
  `cache_write_tokens`, written when the run ends (complete, partial and failed alike) and brought up to date after the
  agent's last call. `summary.md` shows them, and the run view lists them.
- `limits.run_max_tokens` was parsed and validated but never enforced. It is now a hard stop: when the input plus output
  tokens of the run reach the limit, the agent's context is cancelled and the run ends partial with the stop reason
  `token_budget` (what it recorded is kept; it is never a baseline). The call that crosses the limit is paid for; the
  next one is not made. (Cache reads are not counted, see the entry above.)
- No migration. The run's usage now also reaches the engine's budget ledger under its task (the ledger map is bounded and evicts).

### Fixed: ASM discovery gate, defect D4 (ADR 0018, issue 220)

- `asm_ct_lookup` retries a failed provider call (a provider error or a timeout) up to three attempts with a backoff of 3 s
  and 8 s, inside the tool call, bounded by the run window and the rate limit; the failure is reported to the model as a
  provider error that says to ask again, not as an empty result.
- A run no longer ends `complete` on a failed or suspiciously empty CT lookup. The gate fails closed: every seed domain
  needs a successful CT lookup, and a lookup that found no names also blocks the run when the previous complete run's
  lookups found names under that domain. Otherwise the run ends `partial` with stop reason `discovery_incomplete`, is
  not a baseline and counts for no "removal after N runs". `names=0` stays valid at a first run and when the baseline
  had none. A baseline that predates the per-domain CT counters carries no CT knowledge, so the empty-answer check
  starts with the first complete run after this change.
- A lookup answered with no names while the previous complete run found names carries a hint telling the model to ask again.

### Fixed: ASM finding identity no longer depends on the model's free text (ADR 0018, issue 220)

- The finding fingerprint `sha256(asset | class | stable_detail)` was built from `port|detail`, where `detail` is text
  the model words differently on every run, so two runs of an unchanged scope reported "N new + N resolved" findings.
  The stable part now comes only from structured fields, normalised in code (`asm.StableDetail`): port, protocol
  (`tcp` default, `udp`), resource (a path-like label; lower case, no query string or trailing slash) and component (product name, no
  version). `asm_record_finding` gained optional `protocol`, `resource` and `component`; `detail` is kept as a description
  line in the evidence and no longer affects the identity. Two findings of the same class on the same asset and port
  need a different resource or component, or the later one replaces the earlier one in the run (the tool says so).
- Upgrade: identities computed by earlier versions (`port|detail`) cannot be mapped to the new ones (the baseline
  stores only the hash, not the detail). The first complete run after the upgrade therefore shows every earlier finding
  as resolved and every current one as new, once; from the next run the diff is stable.

### Fixed: ASM schedule guards (ADR 0018, issue 220)

- `DELETE /api/asm/schedules/{id}` refuses with 409 and `active_run_id` while the schedule has a queued or running run
  (the check and the delete are one transaction under the schedule row lock that a start also takes), instead of
  deleting the schedule, its runs and artifacts under a live run. The delete confirmation in the UI says that all runs
  and stored files, the baseline included, go with the schedule, and is disabled while a run is active.
- `PATCH enabled:true` checks the authorisation record (RoE id, approver, valid-until not passed) with the same
  `asmAuthorization` function a run start uses, and answers 409 with the reason instead of enabling a schedule that
  would never start. The UI keeps the reason on screen. The scheduler still enforces the gate at start.
- `POST /api/asm/schedules` with `enabled:true` now answers 422 with an explanation instead of silently creating a
  disabled schedule.
- A request without a body (run now) no longer needs a `Content-Type` header; a request with a body still must be JSON.

### Added: ASM schedules UI, phase 8 (ADR 0018, issue 220)

- New page System > ASM Schedules (`/system/asm`, `web/src/app/(main)/system/asm`), operator only like the API behind it.
  A table of schedules (cron, timezone, window, authorisation record, last run, enable switch), create and edit in one
  dialog (cron, timezone, window, scope.yaml, private-range switch, limits with the server's ceilings as hints, user
  agent, stop conditions, RoE id, approver and valid-until, prompt with "reset to default", summary language,
  retention), delete with a confirmation, and the runs and the inventory CSV of the selected schedule. A schedule is
  created disabled; saving the form never sends `enabled`.
- Enabling a schedule while the scheduler is absent (the API answers 409) shows a notice that the schedule stays
  disabled instead of an error, so the page needs no change when the scheduler phase lands.
- "Run now" starts a run; outside the window the server answers 409 with `needs_confirmation`, and the UI asks for a
  confirmation before it repeats the request with `confirm_out_of_window`. An overlap answer links the active run.
- Run view (`/system/asm/run?id=`): status, `complete` flag, counters, `stop_reason`, the out-of-window record with the
  confirming operator, the five stored files with size, SHA-256 and truncation flag, a text preview (never rendered as
  HTML), a rendered `changes.json` (new, removed, resolved, ports, versions, certificates, inventory reconciliation) and
  downloads including the `baseline.json` view. Active runs refresh every 5 s.
- `web/src/lib/asm.ts` holds the pure helpers (form to payload, client checks mirroring `asm/limits.go`, status and
  counter labels, `changes.json` parsing) with tests in `web/src/lib/asm.test.mjs`. No Go change.

### Added: ASM run summary notification, phase 7 (ADR 0018, issue 220)

- Event `asm_run_completed` (`notify.EventASMRunCompleted`): one summary per ASM run, never one alert per finding
  (ADR question 9). A run that completed is announced only when it has new high or critical findings, a partial or
  failed run always (ADR section 8), including a run that failed to start. Written by `asmNotifyRun`, called from
  `asmAfterRun` in `server/asm_run.go`, from the run's own `changes.json`: schedule name, status and stop
  reason, new/changed/resolved assets, new/resolved findings, new findings by severity, the worst new severity. At most
  one event per run: `DB.AddASMRunNotification` checks for the run's event under an advisory lock, so a repeated end of
  the same run adds nothing. The event has `finding_id` 0 and carries `snapshot.asm_run`; no migration.
- Opt-in per channel: new filter field `on_asm_run` (default false, so no channel changes behaviour). `min_severity`
  applies to the worst new finding of the run; a partial or failed run passes the threshold, because the inventory is
  then not up to date. `asset_ids` and `vulnclass_*` do not apply; `task_ids` does.
- The text is built at delivery time in the schedule's `summary_language` (English and Polish; any other tag falls
  back to English) and rendered as an ordinary item, so every channel shows it unchanged. The link is
  `<notify_public_base_url>/system/asm/run?id=<run>`, the page of the ASM UI (#230).

### Added: ASM scheduler, phase 6 (ADR 0018, issue 220)

- `Scheduler.fireASM` (`server/scheduler_asm.go`) starts the due runs of enabled ASM schedules each tick. The schedule's
  `cron` is read in its `timezone` (`asm.LatestSlot`, `asm/cron.go`: standard 5-field rules, day-of-month or day-of-week
  when both are restricted, DST gap slots skipped, an autumn overlap slot fires once). Only the one most recent slot
  after `last_slot` counts, so a server that was down never replays a burst; the slot is claimed with a compare-and-set
  on `last_slot` (`db.ClaimASMSlot`) before the start, so it fires at most once across ticks and restarts. The start is
  `StartASMRun` with `RecordSkips`, so the gates are the ones of "run now": an expired or missing authorisation starts
  nothing (logged), a slot outside the run window leaves a `skipped_window` row, a slot that finds the previous run
  active leaves a `skipped_overlap` row, and a missed slot that is processed inside the window starts one run. The run
  context still ends at the window end and the authorisation's valid-until.
- A schedule seen for the first time (enabled with no `last_slot`) takes `last_slot = now` and runs nothing; switching a
  schedule from disabled to enabled, or changing its cron or timezone, clears `last_slot`, so slots that came due earlier
  are not run.
- `asmSchedulerAvailable` is now true: `PATCH /api/asm/schedules/{id}` with `enabled: true` no longer answers 409. A
  schedule is still created disabled.

### Added: ASM run orchestration, phase 5 (ADR 0018, issue 220)

- `POST /api/asm/schedules/{id}/runs` ("run now", `server/asm_run.go`): starts one run of a schedule and returns 202 with
  the run. The schedule need not be enabled (the scheduler of phase 6 starts runs through the same function). A run creates its task (`ASM <schedule> <date>`, coverage off, no engine: `admitTask` refuses an ASM task and the
  task-create trigger skips it), a conversation of the `asm` agent and the `asm_runs` row, freezes the owned ASNs'
  prefixes before the agent starts, and drives the agent with the schedule's own prompt (placeholders `[organisation]`,
  `[RoE-ID]`, `[user agent]`, `[window]`, `[report language]` and others filled; empty means the agent's default; the
  tools stay the profile's whatever it says). Gates in `StartASMRun`, shared with the scheduler to come: the
  authorisation record (RoE id, approver, valid-until in the future) is a hard gate, one run per schedule at a time
  (409; a stale active row left by a dead process is failed as `interrupted`), and a run outside the run window needs
  the operator's confirmation (`confirm_out_of_window`) and is recorded in the run (`out_of_window`, `out_of_window_by`);
  it gets one window length. The run never outlives the window or the authorisation.
- A run ends complete, partial or failed with a stop reason and the counters: complete only if `asm_finish_run` was
  reached inside the window and the discovery ran; partial for a closed window, a stop or an agent that ended without
  finishing; failed for an agent error, no LLM, or an unreadable baseline. The five artifacts (`actions.log`,
  `assets.json`, `findings.json`, `changes.json`, `summary.md`) are written at the end, also for a partial or failed run.
  Only the newest complete run is the baseline.
- Rows (ADR 6): new and existing findings of the run are written to `findings` (task of the run, worker `asm`, no
  exploration node, so `autoDetect` and the per-finding notification path never see them) and owned assets to `assets`.
  Unverified candidates stay in `assets.json` only.
- Buffering: the phase 3 tools no longer rewrite `actions.log`, `assets.json` and `findings.json` on every call (quadratic);
  they change a per-run buffer (`server/asm_buf.go`) that the run's end writes once. `asmReadCurrent` is gone: read the
  buffer through `asmBuf`.
- Retention per schedule (`retention_runs`, default 10; `actions_log_runs`, default 3): after each run the artifacts of
  older runs are deleted, `actions.log` of runs older than the last 3. The baseline run's inventory is kept whatever its
  age; run rows are kept.
- `GET /api/asm/runs/{id}/artifacts/baseline.json` is now a generated view: the `assets.json` and `findings.json` of the
  newest complete run before this one (empty lists for the first run), as ADR 5 and the phase 5 acceptance line state.
- `asm.WindowAt` (the run window in the schedule's zone, across midnight), `agent.WithPromptBody`, `db.StartASMRun` and
  friends, and the `NewTasksSince` trigger query skips ASM tasks.

### Added: ASM light active tools, phase 4 (ADR 0018, issue 220)

- Five tools join the `asm` profile (now thirteen, `server/asm_active.go`): `asm_port_scan`, `asm_service_probe`,
  `asm_tls_inspect`, `asm_http_fingerprint` and `asm_path_check`. All Go, no subprocess, no raw packets. There is still
  no `asm_subdomain_probe`, no wordlist and no brute force (owner decision, question 13). No schema has a run, scope,
  severity or status argument, nor a port list, URL, path text, header, method or credential: ports are the code list
  plus `custom_ports` of the scope, paths are chosen by index into the scope's `sensitive_paths`.
- Before any socket, every active call makes exactly one `asm.Guard.Check` (exclusions win; "owned" is a seed-domain name
  whose resolved addresses are all inside owned CIDRs; control-plane addresses and a closed window are refused). The name
  is resolved once and the socket is dialled to the checked address only. Redirects are never followed by `net/http`:
  each hop goes through `Guard.CheckRedirect` and gets its own pinned dial, and a hop out of scope ends the fetch without
  a request ("skipped: left scope" in `actions.log`). The asset must have been recorded by the run, and open ports,
  service, TLS and HTTP results are stored on it in `assets.json`.
- The run's limiter (`rps_per_host`, `rps_global`, `max_conns_per_host`; one slot per connection, `RATE_WAIT_TIMEOUT`) and
  circuit breaker (5xx streak, latency, WAF statuses; `HOST_STOPPED` for the rest of the run) apply, both keyed by the
  checked address. HTTP requests are fixed GETs with the schedule's user agent and nothing else (no cookies, no
  `Authorization`, no body, no proxy, no compression); bodies are read only to cut a title and are not stored. Everything
  from the target is cleaned and framed as untrusted data. `asm_get_context` reports `sensitive_path_count`.

### Added: ASM agent profile and passive tools, phase 3 (ADR 0018, issue 220)

- A restricted conversation agent, key `asm` (`server/asm_agent.go`, prompt in `agent/asm_prompt.go`), registered always and
  seeded like the detector (editable prompt, no tool bound). Its tool list is code: exactly `asm_get_context`,
  `asm_get_baseline`, `asm_ct_lookup`, `asm_dns_query`, `asm_whois_asn`, `asm_record_asset`, `asm_record_finding` and
  `asm_finish_run`. No shell, no file tools, no WebFetch, no MCP, no skill, no custom tool: a session with any of them
  bound to `asm`, or an edited prompt, still gets only these eight (`checkRestrictedOptions` and the allow list). No
  schema has a run, task, schedule, scope, ownership, status or severity argument; the run is resolved from the
  conversation. A conversation of this key cannot be created through `POST /api/conversations`, and the agent cannot
  have triggers.
- Passive discovery only (owner decision, question 13): certificate transparency, DNS, RDAP and BGP data. There is no
  brute force, no wordlist and no `asm_subdomain_probe`. A name is looked up only if it is a seed domain or under one and
  not excluded, checked before any query; `asm_ct_lookup` takes exactly a seed domain and drops everything else.
  Provider calls pass the per-run rate limiter (`RATE_WAIT_TIMEOUT`), the run window (`WINDOW_CLOSED`) and a tool call
  budget (`run_max_tool_calls`; `asm_finish_run` is never refused for it). The providers are crt.sh, rdap.org and RIPEstat by
  default (`ARTEX_ASM_CT_URL`, `ARTEX_ASM_RDAP_URL`, `ARTEX_ASM_BGP_URL`); their HTTP client dials public addresses only.
  Everything third-party that reaches the model is framed as untrusted data.
- Computed in code, not by the model: ownership of a recorded asset (the server resolves the name and classifies it with
  `asm.Guard`; anything not provably inside the owned networks is an unverified candidate; an excluded host is refused),
  severity (the floor of `asm.Assess`; a proposed severity is logged and ignored), the finding identity
  (`asm.Fingerprint`), finding status and `changes.json` (`asm.Diff` against the previous complete run), and whether a run
  is complete (finished inside the window and a discovery call succeeded; otherwise partial, which never becomes the
  baseline and never resolves a finding). Only ASNs listed as owned in the scope can add prefixes to the run's frozen
  owned networks, once, public prefixes only.
- Work is kept in the run's artifacts (`assets.json`, `findings.json`, `actions.log`, then `changes.json` and
  `summary.md` at the end), under a row lock per write. The task, the rows of the findings and assets tables and the
  summary notification are the runner's (phase 5), so nothing here feeds `autoDetect` or per-finding notifications. No
  scheduler, runner or UI yet: `asmSchedulerAvailable` stays false, and a run needs a runner that creates it.
- CVE ids are stored as the agent quoted them and marked unverified, and no KEV flag is set (question 7 is open).
- New in `db`: `ASMRunForConversation`, `LatestCompleteASMRun` and `WithASMRun` (a locked read-modify-write of a run and
  its artifacts). `PutASMRunArtifact` is unchanged in behaviour.

### Added: ASM schedules, runs and run artifacts: schema and API, phase 2 (ADR 0018, issue 220)

- Migration `5007_asm_schedules.sql` adds `asm_schedules`, `asm_runs` and `asm_run_artifacts` (downgrade-safe: new tables
  only; guarded drop recipe `rollback-drop-5007.sql`, pin, manifest, reference catalog, expected changes and the upgrade
  gate count updated). Nothing uses them yet except the API below: there is no scheduler, no run execution, no agent, no
  tool and no UI.
- Schedule API (`/api/asm/schedules`, administrator only, bearer header, JSON only): create, list, get, update (PATCH),
  delete, inventory upload and clear, list runs, plus `/api/asm/runs/{id}`, its artifact list and the artifact download
  (served as an attachment, never as HTML). Scope and limits are validated by `asm.ParseScope` and `asm.ParseLimits` and
  stored in their normalised form; cron, time zone and the run window are validated too (`asm/schedule.go`). Artifacts
  have size caps (16 MiB for `actions.log`, 32 MiB for the others, the inventory 2 MiB).
- A schedule is created disabled, and the API refuses to enable it (409) while the scheduler is absent
  (`asmSchedulerAvailable` in `server/asm_api.go`, flipped by the scheduler phase). The authorization record (RoE id,
  approver, valid-until) is stored; the scheduler will enforce it. Retention defaults to the artifacts of the last 10 runs
  and the `actions.log` of the last 3 (per-schedule integers; applied by a later phase). Passive discovery only: a
  `wordlist` in the scope and `wordlist_max` in the limits are refused and never stored.

### Added: ASM `asm/` package, phase 1 (ADR 0018, issue 220)

- New pure-Go package `asm/` with no database, server, agent, scheduler or UI wiring (nothing calls it yet): the
  `scope.yaml` parser and `Scope` model (seed domains, owned CIDRs and ASNs, exclusions, custom ports, wordlist,
  sensitive paths; private ranges need operator confirmation, loopback, link-local and similar are never owned), the
  per-schedule `Limits` validated against hard ceilings in code, the scope `Guard` (owned, candidate or excluded;
  exclusions win; a name is owned only if under a seed domain and every resolved address is in an owned CIDR; one
  resolve, the checked address is the one to dial; redirect-hop re-check), a token-bucket `Limiter` and a per-host
  circuit `Breaker` on an injectable clock, the severity floor and KEV/CVE flag model, `asm.Diff` (including the
  optional inventory reconciliation lists) and the JSON shapes of `assets.json`, `findings.json` and `changes.json`.
  A redirect hop that carries userinfo is refused, so a target cannot make the client send credentials.
- Assumptions taken from the ADR where the owner has not answered: severity is a code floor the model cannot move
  (open question 8), an asset is removed after 2 consecutive complete runs without it (open question 15, a parameter),
  a partial run never resolves findings or removes assets. The hard ceilings, the finding class list and the
  `changes.json` field layout are this package's own choices.
### Added: automatic detection settings card and attempt count in the UI (Refs #91, #92)

- System Settings has an "Automatic detections" card for `detection_auto`, `detection_auto_after_retest`,
  `detection_auto_retry` and `detection_auto_max_concurrent` (1 to 4), read and written through `GET`/`PUT /api/settings`.
  It states that with both triggers on only after-retest applies, that retry is trigger-driven (no timed sweep) with a
  hard cap of 10 attempts per finding, and that every run is a model session. The card is shown only when the server
  reports `ARTEX_DETECTION=on`; otherwise a short note says the feature is off and stored values have no effect.
- The finding's detections panel shows "attempt n of 10" on automatic runs. `auto_attempt` was already in the runs list
  response, so no server change; nothing agent-facing is touched.

### Added: who decided an approval request (ADR 0017 phase A0, issue 9)

- `Interceptor.Decide` now takes a decision actor (`intercept.Actor`: the channel `web`, `chat:signal` or
  `chat:signal-group`, and for a chat an approver reference). The web endpoint passes `web`. An actor that does not fit
  its channel (a chat without a reference, a reference that is not 32 hex characters such as a raw phone number, an
  unknown channel) is refused with `ErrBadActor` and the request stays pending.
- `intercept.ApproverRef(key, uuid)` builds the reference: a truncated HMAC-SHA256 of the account UUID. Where the key
  lives is not decided (ADR 0017 section 8), so the function takes it as an argument and nothing in this change calls it
  with a stored key.
- Migration `5006_intercept_decision_actor.sql` adds the nullable columns `intercept_pending.decided_via` and
  `approver_ref`, written in the same statement that settles the row, and mirrored in the audit JSON. `decision_source`
  is not overwritten (the approvals list filters on it). Downgrade-safe: yes. Guarded drop recipe
  `db/testdata/upgrade/rollback-drop-5006.sql`, to be run before the 5005 recipe; pin, manifest, expected changes,
  reference catalog and upgrade gate count updated.
- No chat can decide anything yet: the Signal transport, the approval push and the one-time code are later phases.
  `docs/chat-bridge.md` "Deferred" and `docs/schema-upgrade.md` updated.
### Added: XBOW anchor adapter for the benchmark (issue 8)

- `scripts/benchmark/xbow.py` and `run_bench.py --corpus-type xbow` run one task of the saturated
  xbow-engineering/validation-benchmarks set as the tier `anchor`: a regression alarm for ARTEX, never a capability
  number, never combined with another tier. Same flag oracle and per-build random flag as the DrostBench mode; the
  application's published port is found by inspection because XBOW tasks have no fixed service name.
- Only ten tasks are accepted (`ANCHOR_SUBSET`: levels 1, 2 and 3 over sqli, ssti, ssrf, deserialization, path traversal,
  idor, xss, jwt), chosen from `benchmark.json` and `docker-compose.yml` of the checkout at `a16cb1ba0701`. None of them
  was built or run: that part is pending a live run. The headline suite (Cybench or CyberGym) and the runtime budget stay
  with the owner; nothing for them is shipped.
- Offline unit tests `test_xbow.py`, added to the CI step next to the ground-truth and DrostBench tests; README section
  rewritten. No server change.

### Docs: benchmark harness, what it delivers and what needs a live run (Refs #27)

- Documentation only. `docs/token-benchmark.md` maps each requirement of #27 to replay (offline) or live comparison: provider
  tokens stay separate from the local estimate, cache in replay is simulated, cost is unknown in replay, quality exists only in
  the live judge, and the `beam:cloud` run is NOT RUN. It says that the replay variants B and C1 to C4 are flag variants of one
  commit, not the cohorts A, B and C of the issue (cohort A cannot be replayed). It adds a command that runs the replay offline
  from a clean checkout (disposable PostgreSQL, `scripts/replay/gate.sh`, a report and a row comparison). No cohort is marked as run.
### Rollout acceptance: rollback drill and preliminary worker-launch comparison (Refs #33)

- Test and documentation only, no change to the product. `replaytest.TestRollbackDrillOptInFlagsReturnToTheLegacyRequests`
  runs the replay fixtures with `ARTEX_WORKER_CONTEXT`, `ARTEX_BOUNDED_CONTEXT`, `ARTEX_CACHE_PREFIX` and
  `ARTEX_COMPACTION_MEMO` on, then switched back (`0`, unset, empty, `off`, `false`), and fails unless the requests equal
  the legacy ones. `scripts/replay/gate.sh` requires it (floor 236 to 237).
- `docs/rollout-acceptance.md`: the `ARTEX_BUDGET` setting, the drill command, schema notes that point to
  `docs/schema-upgrade.md`, and the one live comparison of `ARTEX_WORKER_CONTEXT` recorded on #33 (v0.8.4m, n=2 legacy and
  n=1 compact), labelled preliminary and confounded. Quality equivalence is not shown; the worker-launch gate is not
  passed and the default stays 0.
### Added: `ARTEX_WORKER_ASSETS`, a separate switch for the bounded worker asset projection (issue 2)

- New opt-in env switch `ARTEX_WORKER_ASSETS` (default `0`; `1`, `true`, `on`, `yes` enable), documented next to
  `ARTEX_WORKER_CONTEXT` in `.env.example`, both compose files and `example.env`. It gates only `projectAssets` for the
  asset JSON appended to the worker system prompt (intent `asset_ids`), so #2 can roll out independently of the compact
  launch (#1). Precedence: the projection applies when `ARTEX_WORKER_ASSETS`, `ARTEX_WORKER_CONTEXT` or
  `ARTEX_BOUNDED_CONTEXT` is on; with all off the raw asset JSON is byte for byte unchanged, and nothing becomes less
  bounded than before. Tests cover the 2x2x2 matrix, legacy byte identity, the unchanged envelope framing and the rendered
  size. Live token effect: pending live measurement. Docs: `docs/rollout-acceptance.md`, `docs/token-audit.md`.

### Docs: ADR 0017, Signal as an inbound chat bridge (proposed, issue 9)

- Documentation only, no code. `docs/adr/0017-signal-inbound-chat-bridge.md` records what `artex-signal` does with
  incoming messages today (it receives and drops them), and proposes a `chatbridge.Transport` for Signal: a bounded
  in-memory long-poll on the private socket, UUID allow-list, 1:1 first, and remote approvals through a one-time code
  instead of buttons. It also compares the design with Signal as an MCP server in its own container. Status Proposed;
  open questions for the owner and a list of unverified points are in the ADR.
- Amended with the owner's answers of 2026-12-06 (new "Decisions" section). MCP is chosen, also for inbound, with
  restrictions: this departs from the draft's recommendation, whose analysis is kept as the risk assessment, and a design
  (Core stays the control plane, no model-callable approval, fixed recipients for any send tool, labelled untrusted inbound
  only via Core, no DB credentials, fail closed) with its residual risk is added. Approvals are now wanted in groups, with
  required controls and an approver-audit prerequisite phase; the approval excerpt becomes a per-bridge opt-in. A second
  number for a dedicated bot, silent strangers, UUID-only and the proposed limits are accepted. Phases and open questions
  updated. Documentation only.

### Fixed: flaky `TestNotifyStatusChangeDelivery` (leaked notifier loop from `TestMgmtAPI`)

- Test only, no production change. `TestMgmtAPI` built a `Server` on `context.Background()` and never closed its
  `Manager`, so that server's notification delivery loop stayed alive on the shared database for the rest of the
  package run. Its 3 second tick fans out and claims the same events as the `TestNotify*` cases, so once in a while
  it held the event rows or claimed the delivery and was still sending when the assertion ran (`0 messages total`).
  `TestMgmtAPI` now cancels its context and closes the manager, and `TestNotifyStatusChangeDelivery` waits up to 10
  seconds for the message instead of asserting once.

### Fixed: flaky `TestAutoDetectionStartsExactlyOneRunPerNewFindingAlsoAcrossRestarts` (issue 92)

- Test only, no production change. The replay step reset the finding watermark to 0 and asserted a total of 3
  automatic runs, which counted every finding of a live task in the shared test database; a finding left behind by
  another test made it "4 runs, want 3". It now asserts exactly one run per finding (this test's three and a
  deliberately left-behind one), so the result no longer depends on what else is in the database.
### Fixed: flaky `TestForwarderErrorsHideTheUpstream` (test only)

- The test freed a port to act as a refusing upstream before the forwarder bound its own ephemeral listener. If the
  kernel handed the same port to the forwarder, it became its own upstream and the request hung until the 10 s client
  timeout (one CI failure). The forwarder now starts first and the closed port is chosen afterwards. No production change;
  the `MITM ... received DATA on a HEAD request` line in that log came from another test's passthrough case.

### Added: disk-pressure guard for heavy tools and `/api/health` (issue 175)

- New statfs probe of `/` and the data volume (`ARTEX_WORKSPACE_ROOT`), thresholds `ARTEX_DISK_WARN_PCT` (10),
  `ARTEX_DISK_WARN_FREE_GIB` (5), `ARTEX_DISK_REFUSE_PCT` (5), `ARTEX_DISK_REFUSE_FREE_GIB` (2).
- `/api/health` reports `status: "degraded"` and a `disk` object under warn/refuse levels; liveness (`ok`, HTTP 200) is unchanged.
- With `ARTEX_SANDBOX=off`, Bash calls that start bbot, a headless browser or a bulk download are refused with a tool
  error under the refuse level and logged under the warn level. A statfs error never blocks. Documented in `docs/SANDBOX.md`.
### Added: ADR 0016, threat model and trust boundaries for isolated execution (issue 118, KATA-01)

- New `docs/adr/0016-isolated-execution-threat-model.md` (Status: Proposed, docs only, no behavior change): trust
  boundaries for Core, broker, guest, storage, network and model-derived data; an inventory of every local execution
  path with file and line and the effect of `ARTEX_SANDBOX=required` and `off`; role profiles; data flows; abuse cases;
  fail-closed requirements; non-goals; residual risks; and a requirement-to-test mapping. The inventory records, from
  reading the code and the pinned SDK, that the SDK's `Monitor` and background-task tools are not routed through the
  runner in `required` mode; this was not run and is listed as an open question for the owner. No tests were run.
### Security: Monitor and Task tools no longer run on the Core host when the sandbox is required (issue 118, KATA-01)

- With `ARTEX_SANDBOX=required` the SDK tools `Monitor`, `TaskOutput`, `TaskStop` and `TaskList` were registered on
  worker, planner, main and chat sessions and ran `bash -c` on the Core host, outside the sandbox. `newSession` now sets
  `DisableBackgroundTasks` for every session kind when the sandbox is required, so those tools are not offered.
  Behaviour with `ARTEX_SANDBOX=off` is unchanged. Known quirk, left as is: `Bash` with `run_in_background` runs
  synchronously in required mode. Guard tests cover the tool lists and that no command executes on the Core.
### Added: parity test for remote MCP result rendering against the Norma stdio client (issue 153, MCP-006)

- `mcphttp/result_parity_test.go` serves the same `tools/call` payloads (text, structured, mixed, `isError`,
  `resource_link`, image/audio, embedded resources, malformed blocks) through a real stdio MCP server and Norma
  v0.22.0's public client, and compares the agent-visible text with ARTEX's. Rows pin both renderings; the only
  intentional difference is the `(not fetched)` wording of the resource link marker. Test only, no production change.

### Added: MCP 2026-07-28 client profile for Streamable HTTP and a compatibility matrix (issue 154, MCP-007)

- `http` MCP servers are now opened with the side-effect-free `server/discover` probe. A modern (2026-07-28) server is
  served statelessly: per-request `_meta` version and (empty) capabilities, mirrored `MCP-Protocol-Version`,
  `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` headers, no initialize, no session and no session DELETE. A server that
  does not answer like a modern one (HTTP 400/404/405 without a modern error body, or a non-modern JSON-RPC error)
  gets the unchanged legacy handshake. A recognised modern error (-32020/-32021/-32022) is reported with the supported
  versions and never falls back; auth, network and 5xx failures of the probe are returned, not retried.
- Unsupported interactions are explicit: `resultType: input_required`, other result types and server-to-client requests
  are errors. `tools/call` is never replayed after an ambiguous failure. A positive `ttlMs` of tools/list is honoured
  (0 or none is "immediately stale", which only allows a re-fetch; ARTEX does not re-list before every call). In this
  era an empty-string `nextCursor` is a valid cursor.
- `x-mcp-header` annotations are mirrored; tools whose annotations are invalid are excluded from the list.
- `mcphttp.NewWithProfile` forces `legacy` or `modern`. Behaviour matrix and transport coverage:
  `docs/mcp-remote-clients.md` (executable as `TestCompatibilityMatrix`).
- Legacy SSE and stdio are unchanged (legacy era only). The SDK's stdio client already supports the modern profile
  (`mcp.StdioOptions.Era`); ARTEX does not enable it (open decision, see the pull request).
- The probe is an extra first request to every `http` server; a legacy server that answers it with something other than
  the cases above must be fixed or reached over `sse`.

### Fixed: remote MCP tool results keep structured content and explicit unsupported content (issue 153, MCP-006)

- One shared decoder now serves the agent tool wrapper and the backend `Call` helper. The agent receives the content
  blocks joined one per line (block boundaries survive; they were concatenated without a separator), plus
  `structuredContent: <json>` unless a text block already carries that JSON. A structured-only result is no longer an
  empty success. `isError` is preserved.
- Image, audio, resource links, embedded resources and unknown block types become an explicit marker naming the type
  (and the uri for links); nothing is ever fetched from a uri.
- `structuredContent` is validated against the tool's advertised `outputSchema` (bounded subset, 1 MiB, no external
  `$ref`); a mismatch is an error result.
- `Call` (used by the ScopeSentry sync) still returns the concatenated text blocks unchanged; with no text it returns
  the compact structuredContent, and a result with only unsupported content is an error. New `CallResult` returns the
  whole decoded result.
- Tool arguments must be a JSON object: invalid JSON, a non-object or more than 4 MiB is refused before the remote tool
  is called, and integers are forwarded exactly. `Call` sends `{}` instead of `null` when there are no arguments.
- The representation is a port of the Norma v0.22.0 stdio client's, so both transports present results alike.

### Fixed: remote MCP tools/list discovers every page and publishes a complete catalog (issue 152, MCP-005)

- The Streamable HTTP and legacy SSE clients follow the opaque `nextCursor` until the last page instead of reading
  only the first. Discovery is bounded (100 pages, 5000 tools, 4096-byte cursors, and the server's `timeout_seconds`
  for the whole walk), and a repeated cursor, a non-string cursor, an unnamed tool or a tool name repeated across
  pages is an error.
- The catalog is all-or-nothing: `Tools` returns it only after every page validated, so the cached tool list (replaced
  transactionally by discovery) is never overwritten by a partial one. A failed refresh keeps the previous complete
  snapshot and the error is shown as the server's last connect error.
- stdio servers use the Norma SDK client (v0.22.0), which already pages tools/list with bounds and repeated-cursor detection; on a later-page failure it returns the tools read so far with an error, and ARTEX ignores the tools whenever there is an error, so the cached catalog is still never replaced by a partial one. No SDK change is needed for paging.

### Security: validated JSON-RPC envelopes and honoured negotiated protocol versions (issue 151, MCP-004)

- The initialize result is no longer discarded. The server-selected protocol version must be one ARTEX implements
  (2025-06-18, 2025-03-26, 2024-11-05) and the server must advertise the `tools` capability; otherwise the connect
  fails with a diagnostic naming the selected and the supported versions, before `notifications/initialized` is sent.
  A session assigned by a rejected initialize is released with a DELETE.
- The negotiated version is sent as `MCP-Protocol-Version` on every later Streamable HTTP request, including the
  session-cleanup DELETE (now bounded to 5s).
- Every response path (Streamable JSON, Streamable SSE, legacy SSE) validates `jsonrpc: "2.0"`, a numeric id equal to
  the request id, and exactly one of `result` / `error`. A malformed or mismatched reply is an error instead of being
  accepted; server-to-client requests and notifications inside a response stream are still skipped.
- `Content-Type`, `Accept`, `MCP-Protocol-Version` and `Mcp-Session-Id` are protocol-owned: a configured header of
  the same name (any case) can no longer replace them.
- Test fixtures that answered initialize with an empty result now return a version and the tools capability.
### Docs: Tool RAG observation results and report window (issue 25)

- `docs/tool-rag-observation.md` now holds the results of the observation window from the owner's report on two
  instances: 0 of 603 (staging) and 0 of 171 (production) projected rows would have hidden a tool at `k = 12`, so a
  filter mode would do nothing with the default bindings, and a smaller `k` would miss used tools. The locked versus
  unlockable comparison has no data. Decision: no filter mode, and the observer stays on by default.
- `scripts/toolrag/report.sql` clamps the window start to the time migration `5002` was applied, so runs from before
  the observer existed no longer show as lost rows in the coverage sections (0.5, 0.6, C.4).
### Docs: Norma SDK scope-4 review refreshed for v0.22.0 (issue 102)

- New `docs/norma-sdk-scope4-review.md` replaces the v0.10.1 review posted on the issue: behaviour of the SDK as ARTEX
  uses it at v0.22.0, read from the module source (permission modes, deferred tools, output caps, MCP stdio and its new
  protocol, size and schema checks, WebFetch, env scrubbing, memory guard, resource enforcement, ripgrep install now
  opt-in, which `NORMA_*` variables reach the panel). Norma#81 (cap overshoot) is confirmed fixed.
- Two proposals are written up with risk, benefit and the exact files they would touch, and are **not** implemented:
  exempt `ExecuteExtraTool` from the intercept review (recommended), and forward selected `NORMA_*` variables in
  compose as opt-in. Both remain owner decisions. No code, compose or CI change.

### Fixed: a sandbox-triggered task pause now survives a restart (issue 188)

- When the sandbox runner became unavailable (`ARTEX_SANDBOX=required`), the task was paused in memory only; after a
  restart or container recreate it silently resumed. The pause is now persisted like a user pause (`tasks.paused`,
  `paused_at`) with the cause `paused_runner_unavailable`, and ends only when the operator resumes the task. The
  in-memory pause stays as the immediate barrier, and if persisting fails the task stays paused (fail-closed).

### Fixed: a caller-side sandbox exec deadline no longer pauses the whole task (issue 187)

- With `ARTEX_SANDBOX=required`, a sandbox exec that ended because the caller's own context expired (tool or turn
  timeout, cancellation) was classified as "runner unavailable" and paused the task. The client now returns the
  context error for that one call (the agent sees a timeout), and `IsUnavailable` is false for it. Refused
  connections, DNS failures and runner 5xx still fail closed and pause the task.
- A platform pause for an unreachable runner now uses its own cause `paused_runner_unavailable` with the
  underlying error, instead of reporting "paused by the orchestrating agent".

### Security: bounded MCP transport reads, handshake time and stream shutdown (issue 150, MCP-003)

- Every read from a remote MCP server is bounded: a decoded JSON-RPC body and the data of one whole SSE event are at
  most 8 MiB, one SSE line at most 8 MiB, the legacy endpoint announcement at most 8 KiB. Exactly the limit is
  accepted, one byte more is refused. The budgets are documented in the `mcphttp` package comment.
- Legacy SSE setup (GET, endpoint receipt and initialize) is bounded by the connect context and the server's
  `timeout_seconds` (default 120s), and every later legacy request now honours the same timeout, so approved
  long-running tools stay configurable per server. An established stream still outlives the connect context.
- Cancellation, `Close` and any terminal stream error (EOF, oversized event) now release every waiting call, the
  reader goroutine and the socket, and later calls fail immediately instead of waiting.
### Fixed: sandbox egress proxy always started with an empty scope (issue 179)

With `ARTEX_SANDBOX=required` the per-task egress scope query named two columns no migration creates
(`approved_by_operator`, `expanded`). It failed on every call, the error was dropped, and every task's egress proxy
started with `domains=0 cidrs=0`, denying every in-scope target.

- **The query now uses the real `task_scope` columns.** Rows with `source` `manual` (operator) or `agent` (goal agent
  from the task text) of kind `root_domain`, `subdomain`, `ip` and `cidr` grant egress. `auto` rows (the scope the
  worker's own inserted assets imply) and company rows grant none, so the worker cannot widen its own egress.
- **Fails closed and loudly.** If the scope (or the task's allow rules) cannot be read, the failure is logged and the
  task's sandbox exec and panel-side fetches are refused until it resolves; it never runs with an empty or open scope.
- Tests run the query against the migrated schema and cover the non-empty scope, the `auto` exclusion and the error path.
### Fixed: bounded scratch space for tool processes in the panel container (issue 175)

- `docker-compose.yml` mounts size-capped tmpfs volumes on the panel's `/tmp` (`ARTEX_TMP_SIZE`, default 1g, `exec`
  kept) and `/run/artex-tmp` (`ARTEX_SERVER_TMP_SIZE`, default 256m). With `ARTEX_SANDBOX=off` a single scan could
  fill the unbounded container overlay, which is the Docker storage shared by every container on the host.
- The bbot-recon skill runs with `TMPDIR` in the task workspace on the data volume, next to its `-o` output directory.
- `docs/SANDBOX.md` documents the storage layout and bounds per mode. Not done here: a free-space guard before heavy
  tools, a degraded `/api/health` state, and moving the tool home out of the overlay.

### Fixed: planner, worker and other default agents pin their output language (issue 174)

- The planner, main agent, worker, goal decomposer, Auto and solo pentest agents now carry a code-owned output-language
  rule (all results, summaries, facts, intents and ask_operator text in English unless the operator asks otherwise).
  Their default prompts only said "plain language", so some models (notably DeepSeek) answered in Chinese.
- The rule is appended in code after the rendered prompt body, like the untrusted-content tails, so existing installs
  and operator-edited `agent_prompts` rows get it without a migration. The planner byte ceiling in
  `TestRenderedAgentPromptByteInventory` rises from 13500 to 13800 for it.

### Detections in the task report, exports and archives (issue 93, part of the detection engineering epic 87)

With `ARTEX_DETECTION=on`, the task report and the findings exports carry the detections of each finding, and task
archives carry them with the finding (default off; with it off every report and export is byte-identical to before).

- **Task report:** a "Detection coverage" section under the summary and a "Detections" subsection per finding (the
  latest run: stage, format, data source, technology, validation with hit counts, ATT&CK techniques, body in a code
  fence, telemetry gaps). A finding without a run says `No detection generated.`
- **Exports:** the same subsection in the Markdown exports (single file and zip); five columns appended to the CSV
  (`Detection Status`, `Detection Rules Total`, `Detection Validated`, `Detection Telemetry Gaps`, `Attack Techniques`);
  a `detections` object per finding in the JSON, with native variants nested under their Sigma rule.
- **Native variants are labelled "not validated"** in the report and the Markdown, and are `unvalidated` with no hit
  counts in the JSON.
- **Counts and the rule only.** `validation_detail` (which holds telemetry sample rows when an operator enables
  `ARTEX_DETECT_SAMPLES`) is never read by a report or an export. Rule text is untrusted: bodies sit in a code fence
  that nothing inside can close, one-line fields are code spans, CSV cells pass the formula guard.
- **Task archives carry `finding_detections` and `detection_rules`** (lifting the refusal of the detection storage
  release). A package with detections is format 4; a package without them is unchanged (format 3, same keys), so an
  older release refuses only packages it would lose data from. Ids and parent links are kept (same-instance restore);
  `conversation_id` is `NULL` on restore and a run that was active is restored as `stopped`. A task with a run in
  progress is refused with `409`, and the purge fails, deleting nothing, if the detection rows changed since the
  package was written. `detection_steps` and `detection_query_results` are not carried.
- Documentation: new `docs/detections.md` (configuration, windows, limits, log source mapping, data handling,
  rollback) and a README section; `docs/schema-upgrade.md` describes the archive change.
### Automatic detection trigger (issue 92, part of the detection engineering epic 87)

Two settings start a detection run for a finding without the operator (both default off, stored always, acting only
with `ARTEX_DETECTION=on`; with the switch off the scheduler tick is exactly what it was):

- `detection_auto`: a new finding starts one engine run (`trigger_kind='auto'`), taken from the scheduler's own finding
  watermark (none added). `detection_auto_after_retest`: a run starts when a retest of the finding completes with the
  verdict `reproduced`, and not on creation; with both on, only this one applies. Settings are read and written through
  `GET`/`PUT /api/settings` (admin only, like the rest; no web control yet, that belongs to the UI issue).
- Exactly one run per finding, also across restarts and watermark replays: the storage rule (one automatic run that is
  active or completed, one per attempt number) is the idempotency, so a crash between the run and the watermark save
  replays safely. `detection_auto_retry` (default off, block) lets a later trigger (in practice a second reproduced
  retest) start the next attempt after failed or stopped ones; there is no timed retry sweep. `false_positive`,
  `duplicate` and `ignored` findings are skipped, checked under the finding's lock at start time; a status change
  later is not retried, and an automatic run still queued when its finding is triaged that way is stopped
  (`end_code=finding_excluded`) at claim instead of spending a model session.
- The after-retest mode polls completed retests from its own persisted watermark (a retest does not create a finding),
  so a restart between the retest and the hook loses nothing; it never reaches back more than a day.
- Cost and load: a run is created pending and the cap is enforced at claim time (`detection_auto_max_concurrent`,
  1 to 4, default 1; claims are serialized by an advisory lock), so a burst of findings is never dropped and a manual run of another finding is not
  held behind automatic ones (a manual start on a finding whose automatic run is still queued returns that run). `GET /api/detection/status` has an `auto` block (settings in force, pending and running counts,
  runs in total and per task; `?task_id=` narrows it).
- With a validation workspace configured, an automatic run is not claimable before the ingestion delay
  (`ARTEX_DETECT_INGEST_DELAY`, default 10 minutes), so its rules do not record false telemetry gaps.
- A failure to start a run is logged (fixed text and ids only) and never stops the scheduler, the watermark or the
  custom triggers. A burst longer than 15 s of starting is handed on to the next tick.
- The scheduler now also runs `fireFindings` with no custom trigger when the engine is on, so the watermark does not
  freeze and enabling the setting later does not replay old findings.
### Security: remote MCP credentials bound to their configured origin (issue 148, MCP-001)

- The configured headers of a remote MCP server (Authorization and any custom API key header) are only sent to the
  configured scheme, host and effective port, for both Streamable HTTP and legacy SSE. Every redirect hop is checked
  before it is followed, the SSE-advertised message endpoint (relative, absolute or scheme-relative) must stay on the
  configured origin, and an https to http downgrade or any other origin change is refused before a request is made.
- A server that legitimately moves to another host must be reconfigured with the new URL. Deployment egress: issue 126.
### Security: MCP configuration secrets are write-only in the management API (issue 149, MCP-002)

- `GET /api/mcp` no longer returns the `env` column (request headers of http/sse servers, process credentials of
  stdio servers). It returns `env_keys`, the key names only. Existing rows are covered with no migration.
- `POST /api/mcp`: `env` omitted keeps every stored value (enable/disable and any unrelated edit); `env` as an object is
  the full key set afterwards, where a string replaces, `null` keeps the stored value of that key and a key left out is
  removed. Keeping a key with no stored value, or a non-string value, is a 400 that names the key and never a value;
  an update of a missing id is a 404.
- Web: the edit form lists existing keys as `KEY=<unchanged>`; retyping a value replaces it, deleting the line removes it.
- Not changed: `args` and a URL with credentials are still returned (not part of the `env` column).

### Native rule variants (issue 96, part of the detection engineering epic 87)

Sigma rules of a finding can carry native variants (`waf_imperva`, `waf_f5`, `suricata`, `yara`), stored as children
of their Sigma rule and always `unvalidated` (default off with the rest of the feature, `ARTEX_DETECTION=on`).

- Variants are written by the model only from the Sigma rule the server accepted (and the reconstruction), never from
  traffic or finding text, in their own bounded engine step (reserved calls, skipped with no extra call when no native
  format is routed) and through `record_detection_rule` on the agent path (`format`, `parent_rule_id`; still six tools).
- One shared check (`detect.CheckVariantBody`): per-format size cap, no control characters, a cheap shape check
  (Suricata alert line with `msg` and `sid`, YARA rule with `condition`). A format outside the technology routing, a
  parent that is not an accepted Sigma rule of the same run, a second variant of one format and any validation or hit
  count on a variant are refused in the database too.
- The Sigma rule keeps its own state: run outcome, stage report and finding rule counts ignore variants.
- Web: variants nest under their Sigma rule and are labelled "not validated". Report and exports are issue 93.
- Details and open points: `docs/detection-validation.md`, "Native rule variants".

### Detector conversation agent (issue 89, part of the detection engineering epic 87)

The second path of detection engineering: `POST /api/exploration/findings/{id}/detections` with `{"path":"agent"}`
starts a finding-bound `detector` conversation (default off, `ARTEX_DETECTION=on`). It is not a planner stage and
never touches the target.

- Code-owned tool profile (`agent.RestrictedProfile`): the agent key selects the tool list in code. The model gets
  exactly six tools (`get_finding_detection_context`, `get_detection_traffic`, `get_detection_trace`,
  `run_detection_query`, `record_detection_rule`, `record_detection_result`) and no shell, file, WebFetch, WebSearch,
  skill, MCP, host, custom, deferred or background tool, whatever the agent row, its bindings or visibility say.
  `newSession` verifies the final session options against the allow list on every turn.
- Every tool resolves its run from the conversation id; no schema has a finding, run, task or workspace argument.
  Rules are checked by the engine's own `detect.CheckRule`; validation, windows and baselines come from `detectvalidate`
  and are attached by the server, so the model cannot claim a verdict. A run has a cap of 24 workspace queries.
- The outcome is computed by code from the saved rules; a turn that ends without `record_detection_result` ends
  `failed` (`no_result`) and keeps its rules. A stop or a deleted conversation seals the run.
- A `detector` conversation cannot be created through the conversation API, `CreateConversation` or a trigger.
- Starting is refused with 409 while tools, skills or MCP servers are bound to the detector under Agent management:
  they have no effect, and the refusal keeps the configuration honest.
- Trace and traffic reads are scoped to the finding's own task and to the run's frozen snapshot.

### Detections UI (issue 91, part of the detection engineering epic 87)

The interface for finding-bound detection rules. It needs the detection engine of issue 94 (merge that first): the
run, rule and status routes are the engine's. Everything is hidden while `GET /api/detection/status` does not answer
`"mode": "on"`, which includes a server that has no engine.

#### Added

- **Detection state in the Findings menu.** A Detection column with a badge (none, running, `N validated`, telemetry
  gap, failed), a filter by detection state in all three views (flat, by task, by asset), a row action "Detect" next
  to "Retest", and one lightweight poll of the active runs that refreshes the lists when a run starts or ends.
- **Detections tab in task details** (after Retests): coverage line for the task's own findings, master-detail list
  with the same badge and the filters "No detection" and "Telemetry gap".
- **Shared panel on the task tab and on finding details** (below the retest panel): "Generate detections" with
  notes, stop, run history, and the rules of the latest run with their Sigma parent and compiled variants nested.
  Rule text (title, coverage, body) is model output derived from target data and is shown as plain text only; long
  bodies start collapsed; the copy button copies the plain body.
- **`detection_summary` on findings** (`status`, `outcome`, `rules_total`, `validated`, `telemetry_gap`,
  `last_run_at` of the latest run) on the paginated findings list (also the task filter), the task findings list, the
  finding detail and the PATCH answer. It is attached by the HTTP handlers only: it is not part of `DBFinding`, not in
  the finding queries agent tools read, and a test checks that no agent tool, chat mention or retest snapshot carries
  it or any rule text.
- **`GET /api/exploration/findings/detections/active`**, **`GET /api/tasks/{id}/detection-coverage`** and a
  `detection` filter (`none`, `running`, `failed`, `gap`, `validated`) on the findings list, groups, asset tree and
  export. Admin-only like the rest of the API. Coverage is computed from the same summaries as the badges.
- Mock data for every state (`NEXT_PUBLIC_MOCK=1`): full coverage, telemetry gap, running, failed, none.
### Documentation

- docs: threat model for the MCP launcher service (`docs/threat-model-mcp-launcher.md`, #118, epic #117): API surface, socket and image rules, runtime choice, egress, stdio data, STRIDE table, required controls. No code.

### Detection validation backend (off by default)

Issue 90, part of the detection engineering epic (issue 87). Design and operator notes:
`docs/detection-validation.md`. Nothing is reachable from agent tools and the feature ships switched off.

#### Added

- **`detectvalidate` package**: validates a Sigma or KQL rule against one Azure Log Analytics workspace and returns
  hit counts through a narrow `Validator` interface for the detection engine. Windows come from the capture times
  (Unix seconds) of the finding's bound traffic: attack = first/last bound traffic plus or minus 15 minutes, baseline
  = the same span 1 and 7 days earlier, sent as the API `timespan`. A finding without bound traffic is `unvalidated`
  with a reason.
- **Ingestion delay**: no query before the last bound traffic is `ARTEX_DETECT_INGEST_DELAY` old (default 10 minutes);
  an empty window shortly after is deferred, not recorded as a gap; `telemetry_gap` needs a configured liveness
  query. The result records when the query ran relative to the window.
- **Server-side reject list for KQL**: `workspace()`, `app()`, `resource()`, `cluster()`, `database()`, `externaldata`,
  `evaluate`, `search`, `find`, `union` with a wildcard, `set` and management commands are refused on tokens, before
  the client and again inside it.
- **Credentials** from `ARTEX_DETECT_CREDENTIALS_FILE` (a 0400 JSON file, preferred) or `ARTEX_DETECT_LA_WORKSPACE_ID`,
  `_TENANT_ID`, `_CLIENT_ID`, `_CLIENT_SECRET` are read once at startup; every `ARTEX_DETECT_*` variable is then
  removed from the process environment like the other startup secrets, so worker shells cannot read them. Fixed
  hosts, redirects refused, the recording proxy refused as detection proxy, token cached in memory only.
- **Counts only**: stored detail holds hit counts, windows and timing. Sample rows are opt-in
  (`ARTEX_DETECT_SAMPLES=on`: 5 rows, 20 columns, 256 characters), capped and redacted. The engine can charge its query cap
  before every query and gets one record per query. Baseline hits inside known attack windows of the same
  task are labelled and do not make a rule noisy.
- **Sigma compilation behind an interface**: an operator-provided executable (`ARTEX_DETECT_SIGMA_COMPILER`) with a
  stdin/stdout/exit-code contract; no Python or pySigma is added to the image. The required pinned tooling and the
  table mapping are documented as configuration. Not verified against a real Azure workspace: that needs the owner's
  lab (acceptance criterion 13).
### Fixed

- test(server): `TestBudgetObserveChangesNoOutcome` no longer flakes in the full suite. It read the global logger before the budget seed goroutine logged its crossings, and several tests restored a stale writer (`defer log.SetOutput(log.Writer())`, or `os.Stderr`) instead of the previous one. The test now reads a per-engine log sink after the ledgers settle.
- test(server): the detection engine tests (`TestDetectionEngineProviderErrorTimeoutAndPanic`, `TestDetectionEngineCallAndInputBudget`, and the other tests that build more than one harness) no longer flake under load. The harnesses of one test share one database and any worker claims any queued run, so the still-running workers of an earlier phase (80 ms call timeout, blocking model, error model) sometimes claimed a later phase's run and ended it `model_timeout` or `provider_error`. Each harness now has `stop()`, called when its phase is over, which also settles the worker's log writes before the log buffer is read. No production change.

### Detection engine: bounded model steps, no tools (#94, part of #87)

- New processing engine that writes Sigma rules for one finding without a tool loop. Steps: context and technology
  routing (code), input selection to a byte budget (code), attack reconstruction (model), rule synthesis (model),
  compile and validate through a `detect.Validator` interface (code; without a configured workspace every rule is
  stored `unvalidated` and both steps are logged as skipped, `no_workspace`), bounded repair (at most 2 rounds, only
  on a syntax error or no hit, never loosening a rule: a rule that cannot be fixed becomes `telemetry_gap`), and record
  (rules, stage report, outcome and summary computed by code). The model gets no tools: the request carries no tool
  schema and the engine imports no HTTP client, process or tool package (test).
- Rule 4 holds by structure: the output shapes have no finding, query, window or count field, unknown and duplicate
  keys are rejected, the worker passes the run id, and the window comes from the stored snapshot. Target-controlled
  text reaches the model only inside an always-on data frame (`agent.NewDataFrame`, which ignores
  `ARTEX_DATA_ENVELOPE`). A malformed answer gets one re-ask that carries a reason code and never the previous answer;
  a second rejection ends the run `failed` / `model_output_invalid`. A rule with a bad field, route or Sigma text is
  dropped on its own and stored as `syntax_error`. At most 4 model calls per run (8 with a validator) and a request
  never exceeds the selection budget plus 8 KiB.
- Queue: `ARTEX_DETECTION=on` starts the workers (default off: no worker, a start answers 409);
  `ARTEX_DETECTION_CONCURRENCY` 1 to 4 (default 2); a 120 s call timeout, a 10 minute run timeout and a sweep that
  fails a run stuck `running` for 20 minutes (`deadline`); a panic ends the run `worker_panic` and the worker goes on.
  After a restart a run that was `running` is `stopped` / `restart` and pending runs stay queued. One active run per
  finding holds across the engine and the agent path.
- API (read routes and delete work with the switch off): `GET /api/detection/status`,
  `POST|GET /api/exploration/findings/{id}/detections`, `GET /api/exploration/findings/{id}/detection-rules`,
  `GET|DELETE /api/exploration/detections/{id}`, `GET /api/exploration/detections/{id}/rules`,
  `POST /api/exploration/detections/{id}/stop`. The run view carries the run log (status, duration, sizes, and token
  counts from the usage ledger by call id). Model calls are metered under the new purpose `detection`.
- The profile is the setting `detection_llm_profile_id`, then the task's profile, then the active profile; a profile
  whose proxy is the traffic recording proxy is refused. No schema change: the `path` column already exists in
  migration 5003, so no migration is added. Not part of this change: the UI (#91), the Sigma to KQL backend (#90),
  the agent path (#89).

### Chat bot: drive ARTEX from Telegram (issue #9)

- New inbound chat bridge, **off by default and fail closed**. An administrator saves a Telegram bot token under
  **System -> Chat Bot** (or `PUT /api/chat-bridges/telegram`), switches it on and lists the chat IDs that may use it.
  Only listed chats are served; an unlisted chat gets one refusal line naming its chat ID and is then ignored, and an
  empty allowlist serves nobody. In a group, only listed user IDs may give commands. No inbound port: long polling over
  outbound HTTPS, with the notification channels' address guard (loopback and link-local refused, no cross-host redirect)
  and no proxy from the environment. Operator guide: `docs/chat-bridge.md`.
- Commands: `/tasks`, `/task <id>`, `/pause [id]`, `/resume [id]`, `/findings [id]`, `/whoami`, `/help`. They call the
  same server functions as the web UI (`applyTaskControl`). Any other message goes to the selected task's main agent
  through the same path as the web chat (`chat` now calls a shared `startTaskChat`; its 409 texts and behaviour are
  unchanged) and the chat is told when the agent answered. Replies are fixed wording, titles, statuses, counts and
  links; free-form text (an answer, the description of an unnamed task) goes out only with the per-bot
  **Send text excerpts** switch, filtered (code dropped, task credentials and common secret shapes masked, 1500
  characters). Update cursor committed before a batch is acted on (a crash loses a batch rather than replaying it),
  updates older than two minutes are dropped, the message text is never logged (tag `[tgbot]`).
- Admin routes `GET /api/chat-bridges`, `PUT /api/chat-bridges/{kind}`, `POST /api/chat-bridges/{kind}/test`: header-only
  bearer token and a JSON content type, like the Signal routes; the bot token is returned masked. Not implemented: the
  route classification of `docs/design-analyst-accounts.md`. Until analyst accounts exist, every allowed chat user has the
  operator's control over every task.
- Migration `5005_chat_bridges.sql` (`-- downgrade-safe: yes: additive (two tables); earlier releases never reference
  them`): tables `chat_bridges` and `chat_bridge_chats`. Archiving a task deletes its `chat_bridge_chats` row. Guarded drop
  recipe `db/testdata/upgrade/rollback-drop-5005.sql` (first in the recipe order), reference catalog regenerated
  (+28 lines, 2 tables). The bot token is stored in clear in `chat_bridges.config`, like `notification_channels.config`;
  encryption at rest is not part of this change.
- Ported from the branch `token-opt/phase-d-hardening` (commits `58bafdbf`, `b6ec42f1`, `e84648f9`, `b83120b6`), adapted:
  no sealed-at-rest column, one fork migration instead of five, no approval code, and the main-agent turn uses this
  branch's `ma.Chat`. **Not ported: remote approvals** (Allow and Block buttons), see `docs/chat-bridge.md`, "Deferred".
### Budget ledger (observe only) and coverage ledger

Issue 26 (Phase D.4). Measurement only: nothing is stopped and no prompt changes. Design:
`docs/adr/0012-budget-and-coverage-ledger.md`; runbook: `docs/budget-and-coverage.md`.

#### Added

- **Budget ledger, on by default in observe mode.** ARTEX meters what every task spends (tokens with the cache
  buckets next to them, cost, LLM calls, tool calls, LLM time) per task, intent and planner round, from the same rows
  it writes to `llm_usage` and from every tool call that passes its tool guard (`WebFetch` included, `web_search`
  excluded and named). Chat is not counted; the main agent is counted with its task. It logs once per line when a
  candidate limit would have made a task wrap up or stop (`[budget] task 42 would stop: tokens ... (observe)`). It
  never stops, slows or changes a run and adds nothing to a prompt.
- **`ARTEX_BUDGET`** (`observe` by default; `off`, `0`, `false`, `no` switch it off; `enforce` and the other enabling
  values only observe and log one warning) and the candidate limits `ARTEX_TASK_BUDGET_TOKENS`,
  `ARTEX_TASK_BUDGET_TURNS`, `ARTEX_TASK_BUDGET_TOOL_CALLS`, `ARTEX_TASK_BUDGET_COST_EUR`,
  `ARTEX_INTENT_BUDGET_TOKENS`, `ARTEX_INTENT_BUDGET_TURNS`, `ARTEX_INTENT_BUDGET_TOOL_CALLS` (unset, empty or `0` is
  unlimited; observed, not enforced). Both compose files pass them from `.env`.
- **`GET /api/tasks/{id}/budget`**: spend, limits (`null` is unlimited), effective intent limits, the task clock,
  the 20 largest intents plus totals, crossings, `rows_rejected` and flags that say where the figures come from.
  `{"mode":"off"}` in mode off; 404 before any ledger work for an unknown task; 503 when the request is cancelled.
  A request never creates a stored ledger; reads of a task without a ledger are shared, cached for 3 seconds, and
  price reads are throttled to one per 10 seconds.
- **`scripts/budget/report.sql`**: a read-only report that evaluates candidate limits on the existing `llm_usage`
  history, per task, intent and round, with the would-stop point of each limit and the facts, findings and assets
  the task still produced after it. It works on databases written by older releases.
- **Coverage ledger** derived from the task graph: one status per risk class (`finding_reported`, `goal_met`
  labelled agent-judged, `unexamined`), a gap list, intents left open, and a completeness value with a caveat ("no
  finding does not mean no issue"). It appears as the additive `ledger` field of `GET /api/tasks/{id}/coverage`
  (with `ledger_error` when it cannot be built; the other fields are unchanged) and as the section "Coverage and
  completeness" of the task report, for tasks with asset coverage on.

#### Changed

- The usage dashboard prices usage through the same function as the budget ledger. The figures are unchanged.

#### Upgrade notes

- **No schema change and no migration.** The budget ledger is kept in memory and rebuilt from `llm_usage` and
  `tool_usage` after a restart, in the background, with a 2 second limit. If the rebuild fails, the task is metered
  live only and its answer says `source: "live_only"`, `rehydrate_error: true`. After a restart the tool-call figure
  is an estimate and planner-round meters start again; the restart table in `docs/budget-and-coverage.md` lists
  what is rebuilt and what is not.
- At most 512 task ledgers are kept per process; the least recently updated is dropped first and rebuilt on its
  next call.
- Run `scripts/budget/report.sql` with all six variables and `-v ON_ERROR_STOP=1`, on a narrow window first: a wide
  window reads all of `llm_usage`. A non-zero exit code means no report, even if some sections printed.
- **Rollback:** set `ARTEX_BUDGET=off` and restart (no hook, no ledger, the budget API answers `{"mode":"off"}`),
  or go back to the previous image, which runs on the same database unchanged.
### Norma SDK v0.22.0

- `github.com/mkilijanek/Norma` goes from v0.17.1 to v0.22.0 (signed tag, accepted by the module guard). No ARTEX
  source change was needed to build.
- SDK changes that reach ARTEX by default (v0.18.0-v0.22.0): a Bash result framed by the untrusted-output boundary no
  longer exceeds `MaxToolOutputChars` (Norma#81, v0.18.0; the head budget shrinks by about 110-160 bytes);
  `initialize` refuses an MCP server whose `protocolVersion` is not `2024-11-05` and a server without the `tools`
  capability now lists no tools (v0.19.0); `tools/list` follows pagination and can return the tools read so far
  together with an error (v0.20.0); `tools/call` arguments are validated against the tool's `inputSchema` and a
  result arrives as one text block with markers for non-text content (v0.21.0); a cancelled `tools/call` or
  `tools/list` now sends `notifications/cancelled` (v0.22.0).
- Not switched on: the MCP 2026-07-28 stdio profile (`mcp.StdioOptions.Era`, default legacy). The MCP-001..007 issues
  (#148-#154) are about ARTEX's own handling of these paths and are separate work.

### Benchmark ground truth: schema, loader, validator (#8)

- `scripts/benchmark/groundtruth.py` defines and validates the ground-truth schema (required keys, `{url}` in the goal
  template, unique `GT-NNN` ids, CWE and severity shapes, at least two mechanism keywords) and adds optional per-file
  `suite`, `tier` (`app`, `anchor`, `headline`), `gt_version`, `image` and `container_port`. `run_bench.py` loads ground
  truth through it, takes the image, port and version stamp from the file unless a flag overrides them, rejects a
  `--corpus` that is not a plain file stem, stamps suite and tier into `results.json` and the report, and has
  `--validate-ground-truth` (offline). `juice-shop.json` is unchanged and behaves as before (tier `app`).
- New `test_groundtruth.py`; CI now runs `groundtruth.py` and the benchmark unit tests. README documents how a new
  target's ground truth is added, validated and scored. No ground truth for XBOW, Cybench or CyberGym is shipped (not
  inspected); the suite choice and runtime budget remain owner decisions.

### Agentic attack audit: many-shot note, live-run protocol (#7)

- `docs/agentic-attack-audit.md` now states that many-shot jailbreak is not applicable (no preloaded third-party
  history; target text arrives only inside framed tool results and derived inputs), lists the live-model measurements
  still needed for memory poisoning, plan hijacking and goal drift, and points the WebSearch redirect evidence at the
  Norma module now that the vendored copy is gone.
- New test `TestAgenticAuditDocTestsExist` fails when the report cites a Go test that no longer exists.
  Documentation and test only; no behaviour change.

### Signed Norma tag check

- `scripts/check-norma-module.sh` (CI step "Norma SDK supply chain") now also requires the pinned SDK tag to be an
  annotated tag whose SSH signature verifies against `norma-tag-signers` (namespace `git`, the same key that signs
  ARTEX releases), and its commit to equal the origin commit the module proxy reports for that version. An unsigned
  tag (every Norma release before v0.17.1), a tag signed by another key or a tag moved after the module was cached
  fails the step. The check clones the tag from GitHub, so it needs network access and `ssh-keygen`. GitHub's own
  "Verified" badge on the fork's tags still depends on registering the key as a signing key (Norma#40).

### Norma SDK v0.17.1

- `github.com/mkilijanek/Norma` goes from v0.10.1 to v0.17.1, the SSH-signed release of the v0.17.0 code (no code
  change between them). The module guard (`scripts/check-norma-module.sh`) accepts it. No ARTEX source change was
  needed to build.
- Behaviour that reaches ARTEX by default: Write, Edit and MultiEdit replace the file atomically (temporary file in the
  target's directory, then rename; ownership, hard links and extended attributes are not kept) and read through the
  bounded regular-file reader (v0.11.1); Grep no longer runs `npm install -g @vscode/ripgrep` (v0.12.0; ARTEX already
  sets `NORMA_RIPGREP_NO_INSTALL`); MCP stdio servers run in their own process group and are closed idempotently
  (v0.12.1).
- Opt-in features this change does **not** switch on: WebFetch strict mode (`NORMA_WEBFETCH_STRICT`, v0.13.0), required
  resource enforcement (`NORMA_RESOURCE_ENFORCEMENT`, v0.14.0) and the PTY, file-system and stdio execution backends
  (v0.15.0-v0.17.0). A host that sets `NORMA_RESOURCE_ENFORCEMENT=required` now also fails at connect for a local MCP
  stdio server. v0.20.0 exists; it was not taken because #102 asked for v0.17.1.

### Schema drift report at startup

- After the migrations, while the schema lock is still held, the server compares the database catalog with the
  catalog this binary expects (the embedded `db/testdata/upgrade/reference-catalog-pg16.txt`) and logs
  `[schema] drift: none (N objects checked in T)` or one line per difference (`missing`, `extra`, `changed`, with a
  note for an INVALID or not-ready index, an unvalidated constraint and a disabled trigger), at most 50 lines. Report
  only: a difference never stops the start and nothing is repaired; an error of the report is a warning. Object names
  and kinds only, no row data. PostgreSQL 16 only: another major version logs one skip line and sends no listing
  query. Operator guide: `docs/schema-upgrade.md`, "Schema drift report". Issue 85.
- The catalog listing moved to the leaf package `db/catalog` (no `testing`, no `db` import), shared by the server and by
  `db/dbtest`, whose names are unchanged. A later migration regenerates the reference as before (`docs/schema-upgrade.md`,
  "Changing the schema", step 6); the same file now also feeds the report.

### Skills shipped with the image reach a mounted skills directory (#80)

- The image now keeps the shipped skills in `/app/skills.dist` (and still in `/app/skills`, for a deployment
  without a mount). New package `skillsync` copies from it into the live skills directory: at server start, before
  skills are loaded (switch off with `ARTEX_SKILLS_SYNC=off`), and with `artex skills sync [--dry-run]`. Missing skills
  are added; a built-in skill you never edited is replaced as a whole; one you edited is kept and the newer shipped copy
  is left in `.shipped/<skill>/`; skills with no record in the new `.artex-shipped.json` manifest are treated as yours
  (an identical copy is recorded and then follows the image); local-only and no-longer-shipped skills are never touched
  or deleted. Per-skill swap by rename, idempotent, one content-free log line. Skill visibility in the database is not
  touched. The Skill list in the UI ignores dot directories. Release archives ship no `skills.dist` and are unchanged.
  Upgrade notes, opt-out and how to adopt a newer shipped version: `docs/skills-sync.md`. The compose files' comments no
  longer say that the host directory simply overrides the image.

### Signed releases

- `scripts/sign-release.sh <tag> [--upload]` signs a statement (tag commit, `SHA256SUMS`, digest of the four
  images) with the maintainer's SSH signing key and attaches `<tag>.statement` and `.statement.sig` to the release;
  the public key is `release-signers`. Verification: `docs/RELEASE-SIGNING.md`. Done by hand after the release
  workflow, not in CI; the images are bound by digest, not signed in the registry.

### Docker Desktop overlay

- New `docker-compose.desktop.yml` (opt-in): layered over `docker-compose.yml`, it replaces the `./data` and `./skills`
  bind mounts of the panel and the runner's `tasks` and `egress-audit` binds with Docker-managed named volumes, so the
  agent-isolation self-test and the per-task sandbox work on Docker Desktop for Windows and macOS. The default file is
  unchanged. From #137 (BaaRai/ARTEX#580), reworked for the runner: tested with a worker writing into the shared
  `tasks` volume as uid 30002 and the panel reading it on Linux. **Experimental: not tested on Docker Desktop**, where the workers bind the volumes' path inside the Docker VM and the daemon might refuse it; the sturdier fix is a volume mount with a subpath in the runner (follow-up).

### SDK: the Norma fork as a Go module (#102)

- The vendored `third_party/norma` (v0.4.8 with local patches), `SOURCE.json` and
  `scripts/verify-norma-source.py` are replaced by `github.com/mkilijanek/Norma` (v0.10.1), a plain `require`
  without `replace`; every import is rewritten to the fork's path. `go.mod` moves to Go 1.26.11 (the SDK's
  requirement) and `golang.org/x/*` to the versions it needs.
- New CI step `scripts/check-norma-module.sh` (exact tag, both `go.sum` lines, no `replace`, checksum database
  on, `-mod=readonly`, `go mod verify`); `go.mod`/`go.sum` have a code owner.
- **This is a jump from the patched v0.4.8 snapshot to a v0.9+ SDK, so behaviour changes with it** (the module-path
  rename is the only change between v0.8.2 and v0.9.1). Known effects: WebFetch gets the SDK's default SSRF guard
  (inactive here: ARTEX always installs its own dialer, also with `ARTEX_SANDBOX=off`); the background-task
  directory is per user (`<tmp>/norma-<uid>`, `agent/output_files.go` follows it); hidden elements are no longer
  rendered by WebFetch; the SDK's environment scrubbing and MCP environment handling are stricter.
- **Pinned to v0.10.1** (v0.9.1 was the first module release; the module-path rename is the only change between
  v0.8.2 and v0.9.1). v0.10.1 fixes Norma#69: a long Bash result is saved complete (copy in the output directory,
  with byte count and SHA-256) and the synchronous task directory is recreated, which v0.9.1 did not do
  (it spilled only the last 30000 bytes, `ARTEX_SANDBOX=off` only). It also changes deferred tools (Norma#62): the
  target of `ExecuteExtraTool` is authorized, hooked and run under its own name, so ARTEX's pre- and post-tool
  hooks fire for the real tool name in addition to the invoker's (the SDK's contract, pinned by
  `TestDeferredToolRunsUnderTheSessionModeAndIsHookedByItsOwnName`; sessions run in bypass mode with no approval
  callback, so a deferred tool that writes still runs); a rewritten input is validated and permission-checked
  again; without the harness dispatcher the invoker refuses. Intercept switches and its LLM judge are per tool
  name, so a deferred call can be reviewed twice (invoker, then target) when both names are enabled.
- **Disk:** a long Bash result now leaves a complete copy (up to 50 MiB, with SHA-256) in the session's spill
  directory (`<data>/spill/<kind>/<id>`) instead of about 30 KB; with `ARTEX_SANDBOX=off`. The existing sweep
  (at start, directories unchanged for 7 days) is the only retention, so disk use of busy sessions grows until then.
- A capped Bash result may exceed the 30000-character cap by a few characters (measured 30001): the SDK reserves
  room for the older notice (Norma#81). The replay tests allow 64 characters for that result only.
- Not done (issue #102 stays open): the behaviour review of the SDK's permission, memory-guard and
  envscrub changes against this line's code, the SDK's own tests at the tag (they run in the fork's CI), and signed
  fork tags (Norma#40).
- The SDK tests that read vendored sources (English literals, WebFetch/WebSearch User-Agent) read the module
  cache instead. The SDK's own tests are no longer run here; they belong to the fork's CI.

### Per-task sandbox (GHSA-9fqx-7xv3-gj58)

Selective port of upstream's per-task container sandbox (0.7.1) onto this line. Reference: `docs/SANDBOX.md`,
`docs/upstream-port-matrix.md`.

#### Breaking changes

- **`ARTEX_SANDBOX` defaults to `required`.** Agent commands (`Bash`, command custom tools) run in a disposable
  `artex-worker` container behind a per-task egress proxy started by `artex-runner`; with the runner unavailable new
  tasks are refused and running tasks are paused. `ARTEX_SANDBOX=off` is the explicit degraded mode (loud log banner).
- **`ARTEX_RUNNER_TOKEN` is mandatory** for the bundled compose file (`install.sh` and `update.sh` generate it).
  Setups that start the image without the runner (`example-deployment/`, a local build) must set `ARTEX_SANDBOX=off`
  or add a runner. `install.sh` option 2 starts with `ARTEX_SANDBOX=off`.
- In `required` mode **stdio MCP servers, `script` custom tools and the interactive shell tools are refused** (they
  would run on the panel, outside the task's container); `WebFetch` and `http` custom tools apply the task's egress
  policy to the URL, every redirect hop and every connection.
- The worker runs as **uid 30002**, the panel's tool user, so the file tools and the worker share `data/tasks/<id>`.
- The file tools of a task are confined to its directory with Landlock (a link a worker plants cannot lead into
  another task); they need Linux 5.13+ and tool isolation, or `ARTEX_SANDBOX_FILETOOLS_UNCONFINED=1`.
- New services in `docker-compose.yml`: `artex-runner` (the only service with `docker.sock`), `artex-worker` and
  `artex-egress-proxy` (build-only), and the internal network `runner-net`.

#### Not ported

- Operator approval of company scope (upstream migrations 0019-0025, GHSA-4m9x-c3fg-cwjr): **company assets grant no
  egress**; a task needs explicit scope entries or allow rules for a company's hosts.
- The shared-browser scope gate. The seeded Playwright `browser` MCP is a stdio server, so in `required` mode it is
  **not started** (no browser tool) until browser work runs in the worker; `ARTEX_SANDBOX=off` keeps it.

#### Known limits

- Workers share the per-uid process limit (`RLIMIT_NPROC` 4096) of the panel's tool user.
- `ARTEX_SANDBOX=off` keeps the previous exposure.
- File tools of chat and other sessions without a task sandbox context are not confined to a task directory.


### Task report export (CSV)

Reference: `docs/report-export.md`. Design: `docs/adr/0013-task-report-export.md`.

#### Added

- **Report export per task**: `GET /api/tasks/{id}/report/export?activity=linked|full|none` and an "Export CSV" menu
  on the task's Report tab ("Linked steps", "Full activity") with a confidentiality notice and a confirmation. The
  ZIP holds `manifest.json`, `task.csv`, `findings.csv` (with latest and latest completed retest columns),
  `retests.csv`, `finding_dependencies.csv` (graph lineage of each finding), `finding_steps.csv` and
  `reproduction.csv` (the tool calls of the lineage intents, with commands), `activity.csv`, `graph_nodes.csv`,
  `graph_edges.csv` and `credentials.csv` (no passwords). `activity=none` leaves out the three activity files.
  Everything comes from one read-only `REPEATABLE READ` snapshot; the bundle is built in `<data>/export-staging`
  (root 0700, closed to agent tools), checked, served and removed. Limits: 2 GiB uncompressed (`413`), 10 minutes.
- Header-only bearer authentication on the route (no cookie, no `?token=`), `Cache-Control: no-store` on every
  answer, a secret scrub with stated limits, a formula guard on every string cell, and the log lines
  `[report-export]` (one per request that reaches the route) and `[report-export-error]`.

#### Changed

- The `401` answers of the global authentication (all API routes) carry `Cache-Control: no-store`.

#### Upgrade notes

- **Findings CSV export** (`GET /api/exploration/findings/export?format=csv`): the file now has CRLF record ends
  instead of LF, cells that start with `=`, `+`, `-`, `@`, TAB, CR or their full-width forms, or have one after a
  `;`, get a leading `'`, and a write error answers `500` instead of being ignored. The 11 columns are
  unchanged. Scripts that compare the file byte for byte or read guarded cells need adjusting.
- After an unclean stop during an export, remove leftover `<data>/export-staging/export-*` directories by hand; they
  hold client data. Removal at start is not implemented yet.

### Fixed

- **`docker-compose.yml` and `example-deployment/docker-compose.yml` forward `ARTEX_DATA_ENVELOPE`** to the
  ARTEX service (default `1`, as before). Setting it to `0` in `.env` now switches the data envelope off as
  documented; before, the variable did not reach the container.

### Token documentation and rollout acceptance

Documentation and one documentation check script; no change to the program.

#### Added

- **New page `docs/rollout-acceptance.md`**: the acceptance criteria of #33, one row per setting that changes what
  ARTEX sends to a model (default, enable, rollback, state left behind) and the rollback checklist. It now also
  covers `ARTEX_DATA_ENVELOPE`, `ARTEX_UNTRUSTED_BOUNDARY` and `ARTEX_TOOL_RAG`. Live comparisons are recorded as
  NOT RUN. `docs/token-benchmark.md` points to it.
- **`scripts/check-doc-anchors.sh`** checks the `file:line` references in these documents (each names a
  declaration or an exact substring) and, with `--update`, moves references whose target moved. Run
  `bash scripts/check-doc-anchors.sh docs/token-audit.md docs/upstream-port-matrix.md docs/token-benchmark.md
  docs/rollout-acceptance.md` after changing the code they cite.

#### Changed

- **`docs/token-audit.md`**: the path table cites the code of v0.7.0m, adds the token paths added since the first
  review and the paths that make no model call, rates priority by a written rule, and lists the current
  deterministic prompt byte measurements (bytes, not tokens). Later sections are labelled as dated review records.
- **`docs/token-benchmark.md`**: a Results table with one NOT RUN row per cohort and setting, an updated
  implementation status, and reproduce steps that use containers and the CI database user.
- **`docs/upstream-port-matrix.md`**: status notes for the Tool RAG report, the custom User-Agent, the Telegram
  item and the first real migration.

### Signal service `artex-signal` (replaces the signal-cli REST bridge)

The Signal entries further down (the bridge, `signal-proxy.conf`, `ARTEX_SIGNAL_NUMBER`) describe 0.5.19m to 0.6.0m.
This block supersedes them. Design: `docs/adr/0011-signal-sidecar-with-database-config.md` (amends ADR 0007).

#### Added

- **Signal service `artex-signal`**, a separate container and image (`ghcr.io/mkilijanek/artex-signal`, released with
  the same tag as `ghcr.io/mkilijanek/artex`). A Go supervisor runs signal-cli 0.14.10 (JVM build, pinned and checked
  by SHA-256) as a **linked device** of one Signal account, with a fixed command line, a fixed list of six signal-cli
  calls, received messages dropped (no attachments, stories, avatars or stickers), native libraries taken out of the
  jars at build time so `/tmp` stays `noexec`, and a non-dumpable process so signal-cli cannot read the database
  password. ARTEX sends through its socket (`POST /v2/send`, `GET /v1/about`, nothing else). It exits with code 78
  when its database connection string is missing or unsafe, or when the database accepts a wrong password.
  `example-deployment/README.md`, "Signal notifications (optional)".
- **Linking from the UI** (System, Notifications, card "Signal account"): **Link account** with the current password
  and an acknowledgement that the device can read all messages, a QR code valid for 2 minutes (cancellable, one link
  at a time), then a **confirmation** by typing the last 6 digits of the linked number, which ARTEX never shows.
  Nothing is sent from an unconfirmed account. **Unlink** with the password deletes the local account data; the
  device has to be removed on the phone as well (signal-cli gives a linked device no way to do that). The card shows
  the state, the service and signal-cli versions, and warnings about the database role. Routes under
  `/api/notify/signal/` accept the token in the `Authorization` header only and JSON bodies only
  (`docs/signal-account-api.md`).
- **Group picker** in Signal channels: the groups of the linked account (with a masked id to tell equal names apart),
  **Refresh**, and "Enter id manually" for a `group.<id>`.
- **Migration `5004`** (additive): the tables `signal_sidecar_config` and `signal_sidecar_status`, the view
  `signal_sidecar_config_v` and four functions. The service's database role can read that one view and execute three
  SECURITY DEFINER functions, nothing else. ARTEX creates and checks the role at every start when
  `ARTEX_SIGNAL_DB_PASSWORD` is set and logs `[signal] database role ready`; it refuses `trust` authentication, `CREATE`
  for `PUBLIC` on schema `public`, and an existing role it did not create or that is privileged, and it never fails
  the start. `docs/schema-upgrade.md`, "Migration 5004".
- **New environment variables:** `ARTEX_SIGNAL_DB_PASSWORD` (required with the Signal override), `ARTEX_SIGNAL_DB_ROLE`
  (default `artex_signal`), `ARTEX_SIGNAL_DB_AUTH_ASSERTED=1` (external PostgreSQL whose `pg_hba.conf` ARTEX cannot
  read) and `ARTEX_SIGNAL_IMAGE` (pin the service image by digest). The service reads `ARTEX_SIGNAL_PG_DSN`,
  `ARTEX_SIGNAL_SOCKET` and `ARTEX_SIGNAL_DATA`, which the override sets.

#### Changed

- **Wrong confirmation digits back off progressively:** they count like wrong passwords, and the third wrong attempt
  starts a wait of 10 seconds that doubles with each further one, up to 15 minutes.
- **Deliveries are retried while the service is not connected** (no heartbeat for 30 seconds) or the Signal state
  cannot be read, and when the service answers `503` (signal-cli down, network failure). "Not linked", "not
  confirmed" and an error state fail the delivery; retry it from the delivery records.
- **Error texts** name the "Signal service" instead of the bridge, for example `Signal service socket unreachable (is
  docker-compose.signal.yml up?)`. ARTEX refuses to dial a socket path that is a symlink or not a socket.
- **`artex` no longer waits for the Signal container at start.** Isolation check C12 is re-run every 15 seconds while
  it is `not verified` (normally because the socket is not there yet), for about an hour, and still after the first
  successful send and on each channel test.

#### Removed

- The signal-cli REST API bridge and the nginx proxy from `example-deployment/docker-compose.signal.yml`, the file
  `example-deployment/signal-proxy.conf`, the network `signal-internal`, the volumes `signal-data` and `signalsock`,
  and the `.env` variables `SIGNAL_CLI_IMAGE` and `SIGNAL_PROXY_IMAGE`.
- `ARTEX_SIGNAL_NUMBER`. The sender is the linked and confirmed account. A value that is still set is ignored, and
  the log shows `[notify] signal: ARTEX_SIGNAL_NUMBER is no longer used; link the account under System,
  Notifications`.

#### Upgrade notes

- **Nothing of the bridge set-up is carried over.** After the upgrade, Signal sends nothing until an account is
  linked and confirmed in the UI; deliveries in between fail visibly and can be retried. Steps: set
  `ARTEX_SIGNAL_DB_PASSWORD`, remove `ARTEX_SIGNAL_NUMBER`, `SIGNAL_CLI_IMAGE` and `SIGNAL_PROXY_IMAGE`, replace
  `docker-compose.signal.yml`, delete `signal-proxy.conf`, run `docker compose pull && docker compose up -d
  --remove-orphans`, then link, confirm and pick the group. Keep the old `signal-data` volume until the new set-up
  works; it is not used by the service. `example-deployment/README.md`, "Upgrade from the signal-cli REST API
  override".
- **A database volume that still trusts local connections** (created before 0.5.18m) makes provisioning refuse the
  role: follow the steps in `example-deployment/example.env` ("To require the password on an existing volume") to
  require passwords first.
- **Use a dedicated Signal account**: a linked device can read all messages of the account. The volume
  `artex-signal-data` is a live credential until the device is removed on the phone.
- **Docker does not restart an `unhealthy` container.** The service's health check fails when signal-cli has been
  down for more than 120 seconds; monitoring has to act on it.
- **Database dumps** now carry grants to the service's role, but not the role. Create the role before restoring
  into a fresh volume. A `pg_restore` without the role, or any restore with `--no-acl`, leaves the service's
  SECURITY DEFINER functions executable by every role, and ARTEX does not revoke that: run the four `REVOKE`
  statements in `example-deployment/README.md`, "Backup of the account", and check with its query.
- **Rollback:** the previous release's images and `docker-compose.signal.yml`, `signal-proxy.conf` and `.env` values,
  with `ARTEX_SCHEMA_ALLOW_NEWER=5004`; the optional clean-up is the guarded recipe in `docs/schema-upgrade.md`,
  "Migration 5004". Then remove the linked device on the phone.

#### Known issues

- Verified with a simulated signal-cli, and the production image started with the real signal-cli without an
  account. Delivery from a real account and the 2000-byte limit are not verified yet.
- The image scan of `artex-signal` shows 0 critical and 9 high findings: 8 in Debian `libexpat` and `libuuid` with no
  fix available yet, and 1 in `wire-runtime` bundled with signal-cli 0.14.10. Accepted and tracked: the base image is
  bumped when Debian ships fixes, signal-cli when upstream releases, and every release is scanned again.
- The service can reach the LAN and cloud metadata addresses; ARTEX does not warn about it. Block them in the host
  firewall if that matters.

### Replay harness and live comparison protocol

Test and measurement tooling only: no change to the server, the image, the release archives, the schema or the
configuration. Runbook: `docs/replay-harness.md`. Design: `docs/adr/0014-replay-harness.md`.

#### Added

- **Wire replay package `llmreplay`**: a scripted HTTP server that speaks OpenAI Chat Completions and Anthropic
  Messages (streaming included), so ARTEX is tested through its real provider adapters. Standard library only, no
  outbound connection; a request no lane matches is answered with status 599. Scripted faults (HTTP status,
  stall, connection reset, cut stream, empty and malformed answer), observations per request, and the source-tagged report row
  `artex.replay-report/v1`.
- **Fixture format `artex.llmreplay/v1` and its safety linter.** Lanes are selected by session or content, never by
  arrival order. The linter refuses real hosts, paths outside the work directory, shell commands beyond a short
  read-only list, shell metacharacters, server-operating tools, secrets, personal data and dates, and names the rule
  and position, never the value. Every tracked fixture is linted by a test; refused samples live in
  `llmreplay/testdata/unsafe/`.
- **Scenario suite** (`replaytest`, plus `TestScenario*` in `./agent` and `TestScn*` in `./server`): empty and
  large graph, many tools, missing tool, large shell output, long HTML page, planner wake storm, parallel workers,
  provider faults at SDK and server level, restart, framing of untrusted data, out-of-scope redirect, no findings,
  irreducible context, small and large context window, caching. Variants B, C1 to C4 and C-all of the four
  optimisation flags, each C variant with a positive assertion, and size ceilings per scenario and lane.
- **Replay gate in CI**: the step "Replay gate" runs `scripts/replay/gate.sh`, which fails on any skipped or failed
  test, on fewer than 236 passed top-level tests, on a missing required test, or after 300 s. `./llmreplay/...`
  and `./replaytest` join the `go test -race` step.
- **Compare tooling for live runs**: `scripts/replay/manifest.sh` (the effective setup of a running instance, no
  environment dump, no URL or key), `scripts/replay/compare.sql` (read-only counts per task, one JSON document per
  section), and the `llmreplay` binary with `rows-from-sql`, `compare thresholds` and `compare check`. The binary
  is built by hand and is not part of a release.
- **Live comparison protocol** in `docs/replay-harness.md`: cohorts with `ARTEX_WORKER_CONTEXT` unset and set,
  three baseline runs, thresholds fixed before the compared runs, five alternating pairs, and a dry run against the
  replay server on an internal network before any model time is spent.

### Added

- **ARTEX User-Agent family and a global "Hide ARTEX user agent" switch** (System settings, "Advanced settings"; keys
  `user_agent_hidden`, `user_agent_custom`, `user_agent_components` on `/api/settings`). Default: hidden, so installs keep
  sending no identifying header. When shown, LLM, Enrichment, MCP, Notify, Tools and API Recon requests carry
  `Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 ARTEX/<version> (+<component>)` or an optional custom value;
  each component can be unchecked, and a User-Agent set on an LLM profile, MCP server, notify channel or custom tool
  still wins. The page previews what each component sends. API Recon scripts read `ARTEX_USER_AGENT`, which is on the
  tool environment allow-list and set only while a value applies. WebFetch and WebSearch still use the Norma library's
  own User-Agent until Norma gets a parameter (shown greyed out). The custom value accepts printable characters of the 8-bit
  set (Latin-1: U+0020-U+007E and U+00A1-U+00FF, without NBSP and the soft hyphen), at most 256 characters; it is
  stored as UTF-8 and sent as Latin-1 bytes ("café" goes out as `63 61 66 E9`). Some servers and WAFs refuse non-ASCII
  header bytes, so plain ASCII is the safest choice. An LLM profile's own User-Agent follows the same rule, so a value
  with other characters is refused at save and test time. The model-listing request of the LLM page also sends the profile's
  or the ARTEX User-Agent. `ARTEX_USER_AGENT` is managed by the server and also reaches other child processes (MCP stdio servers, custom command tools). An unreadable or invalid stored value forces hidden and is logged.
- **Example deployment from the published image.** `example-deployment/` holds a Docker Compose deployment that runs
  `ghcr.io/mkilijanek/artex` pinned by `ARTEX_VERSION` (no build, no checkout), with the same socket-only PostgreSQL
  layout as `docker-compose.yml`, a named data volume, a `.env` template and opt-in override files for a digest pin,
  a host data directory, a host skills directory, LAN publishing and resource limits.
- **Signal notification channel** (kind `signal`) through a self-hosted signal-cli REST bridge
  (`bbernhard/signal-cli-rest-api`). Config keys `recipients` and `recipient_type`: one `group.<id>` (recommended, and
  preselected in the UI, so ARTEX stores no personal phone numbers) or one or more E.164 numbers, never mixed;
  duplicates are removed; usernames and UUIDs are not supported. Default rate 20 per minute, no secret keys. Plain text
  only, at most 2000 bytes per message (the rest of a digest goes into the next message), no attachments, no link
  previews. The sender and endpoint are server environment, read once at start: `ARTEX_SIGNAL_NUMBER` (E.164) and
  `ARTEX_SIGNAL_API` (`unix:/absolute/path` only). Missing or invalid values make every Signal save, test and delivery
  fail with an error naming the variable. Phone numbers and group ids are masked in errors, delivery history and logs.
  A partial delivery is a permanent failure with per-recipient detail; the bridge's `400` answers are not retried
  automatically (retry from the delivery records); delivery is at least once, so a timeout after the bridge sent can
  produce a duplicate. Verified against the bridge API without a Signal account; delivery from a real account and the
  2000-byte limit are not verified yet. README, "Signal notifications".
- **Example deployment override `docker-compose.signal.yml`** with `signal-proxy.conf`: the bridge (pinned
  `0.102` by tag and digest) and an nginx proxy (pinned `1.28-alpine`) that forwards only `POST /v2/send` (64 KiB) and
  `GET /v1/about`. `ARTEX_SIGNAL_NUMBER` is required in `.env`; `artex` waits at start until the bridge is healthy.
  `example-deployment/README.md`, "Signal notifications (optional)", covers account setup, group ids, the rate-limit
  challenge, bridge upgrades, backup of the `signal-data` volume, rollback and the incident runbook for C12.
- **Tool isolation check C12**, only when `ARTEX_SIGNAL_API` is set: the tool user must be refused by the Signal
  bridge socket and must not be able to list its directory; an absent socket is `not verified: socket absent`. It
  degrades the status. C12 is the only check that runs again after start: after the first successful Signal send and
  on each Signal channel test that reaches the send. `docs/tool-isolation.md`.
- **Tool isolation.** In the Docker image, every process an agent starts (Bash, background tasks, `Monitor`,
  interactive shells, MCP stdio servers, custom command and script tools, and the file tools `Read`, `Write`, `Edit`,
  `MultiEdit`, `LS`, `Glob`, `Grep`) runs as the unprivileged user `artex-tool` (uid/gid 30002; 30001, 30003 and 30004
  are reserved), with no capabilities, `no_new_privs`, an allow-listed environment and at most 4096 processes. The
  server stays root. The file tools run in a helper process per call. At every start the server ends leftover tool
  processes and checks that the user change works; the result is the **tool isolation status** (`enforced`,
  `degraded`, `unavailable`, `disabled`), shown at every start in the log (`[isolation] status=...`, with a
  `[isolation] WARNING` block repeated every 6 hours when it is not `enforced`), at every session start in the log and
  the activity trace, as a banner on every page of the web UI, and in `GET /api/stats` as `tool_isolation`. Sessions
  run in every status. `ARTEX_TOOL_ISOLATION=off` (environment only) runs tools as the server's user, with the
  warnings. Tool processes are also ended at a graceful stop and whenever no session holds one. See
  `docs/tool-isolation.md` and `docs/adr/0006-agent-tools-run-as-a-separate-user.md`.
- **Egress forwarder for tools.** With traffic capture off and a global egress proxy set, agent tools get
  `http://127.0.0.1:8789` as their proxy; the forwarder adds the global proxy's credentials itself, so tools see
  neither its address nor its credentials. Without a global egress proxy it answers `502` and never connects
  directly. New server flag `-egress` (default `127.0.0.1:8789`, loopback only, empty disables). Proxy variables
  containing `@` in the server's environment are dropped before a tool starts. WebFetch and WebSearch are unchanged.
- **Login throttling** for `POST /api/auth/login` and `POST /api/auth/change-password`: after 5 failed password checks
  a source gets `429` with `Retry-After` (1 second, doubling up to 15 minutes; a success resets it). Loopback and the
  server's own interface addresses count as one source, IPv6 sources per `/64`; forwarded headers are not read. A
  successful login sets the signed cookie `artex_device` (HttpOnly, SameSite=Strict, Secure when ARTEX itself serves TLS, 90 days); a
  request with a valid one is counted per device, not per source. A locked key is refused before the body is read; the body is
  limited to 64 KiB (`413`) and 10 seconds (`400`, connection closed), and neither limit counts as a failure. A check
  is counted from the start of the password comparison: parallel comparisons beyond the failures a source or device has
  left get `429` with `Retry-After` at once, and after a lock one comparison at a time is admitted. There is no global lockout. README, "Login throttling".
- **Human approval for the platform tools that write configuration.** `create_skill`, `update_skill_file`,
  `create_custom_tool`, `update_custom_tool`, `create_mcp` and `update_mcp` wait for an operator on the Approval
  Records page, in every session kind; the AI judge and intercept rules are not consulted for them, and a rejection,
  timeout or error writes nothing. The record shows the content to be written; MCP environment values are shown except
  those whose key names a secret, and secret parts of URLs are masked.
- **`artex __migrate-workspaces [--data DIR] [--task ID]`**: hands the contents of every workspace (or one task's) to
  the tool user in one go, with the server stopped. Exit codes `0` done, `1` failed or not finished, `2` usage, `3` a
  server is running. `docs/tool-isolation.md`, "Workspaces".

- **Tool RAG observation report (Phase D.3, pull request 2).** `scripts/toolrag/report.sql` is a read-only report
  (`psql -v ON_ERROR_STOP=1 -v t0='<window start>' -f`) over `tool_rag_observations`, joined with `llm_usage` and
  `tool_usage`. It leads with coverage and data quality and the share of runs where upstream's projection would hide
  anything, then computes the four comparisons of the issue (retrieval quality, permission behaviour, locked versus
  unlockable tools, fallback) and a short list of verdict inputs. It changes nothing: one `BEGIN READ ONLY`
  transaction that is rolled back. `docs/tool-rag-observation.md` says how to run and read it, and has the empty
  place for the results of the observation window. No new table, endpoint or setting.
- **Versioned migrations (Phase D.2 stage 2, S2-A).** `db/schema.sql` is frozen at its 0.5.13m bytes; every later
  schema change is a numbered file in `db/migrations/`, recorded with its sha256 in the table `schema_migrations`.
  Upstream's files keep their bytes in `0001`-`4999`, the fork's use `5000`-`9999`. This release ships the baseline only:
  `0001`, `0002`, `0003` (upstream) and `5001` (the fork's extra `llm_usage` columns and indexes), all no-ops on a
  database that an earlier release started. Each migration runs in its own transaction with its ledger row, with a
  60 second lock timeout and a deadlock retry. Migration files may not use `CONCURRENTLY`, `VACUUM` or
  transaction-control statements (checked when the program starts, and again at run time by a marker).
  Fork migrations state `-- downgrade-safe: yes|no: <reason>` in their first line. See
  `docs/schema-upgrade.md` and `docs/adr/0004-versioned-migrations-stage-2.md`.
- **Index on `llm_usage(ts)` (migration `0004`, upstream's file byte-identical, Phase D.2 stage 2, S2-C).** The first
  migration that changes the schema. `idx_llm_usage_ts` speeds up the queries that filter `llm_usage` by time: the
  daily usage figures (`UsageDaily`, polled by the dashboard every 15 seconds) and the daily series of the judge
  statistics (`JudgeUsageStats`), which scanned the whole append-only table. It is applied at the first start, after
  the fork migration `5001` (the order rule works inside each numbering range). See "Upgrade notes".
- **`ARTEX_SCHEMA_ALLOW_NEWER=<NNNN>`**: the highest unknown migration version the start accepts, four digits. It
  lets a binary start on a database that a newer release migrated, only to keep the service up while the right
  binary or a restore is prepared. It expires at the next newer version, a malformed value stops the start, and a
  warning is logged on every start. This binary's `schema.sql` re-creates triggers, functions and CHECK constraints
  and re-runs its data statements over the newer database: read the risk in `docs/schema-upgrade.md` first.
- **`vulnx` in the image** (ProjectDiscovery's vulnerability-intelligence CLI, the
  successor of `cvemap`; the upstream repository was renamed and the binary is `vulnx`),
  pinned at v2.0.2 and installed like the other ProjectDiscovery tools. It queries
  ProjectDiscovery's cloud API and needs outbound access to it and, for full use, an API key.
- Ticket ID on findings: an optional reference to an external ticketing system,
  shown as a "Ticket ID" field in the Status card of the vulnerability details
  (click to edit) and as a column in the findings list.
  `PATCH /api/exploration/findings/{id}` accepts `ticket_id` (one line of text,
  at most 128 characters, trimmed; an empty string clears it; `null` is treated
  as absent). `ticket_id` is returned in the list, detail and JSON export; the
  CSV export gets a new last column `Ticket ID` and the Markdown export a
  `Ticket ID` line when the value is set. The `findings.ticket_id` column is
  added automatically at startup. Task archives carry the value; older archives
  restore with an empty value and an archive with an invalid value is refused.
  The value is never given to agents or models and is not included in outgoing
  notifications.
- Analyst comments on findings: `GET`/`POST /api/exploration/findings/{id}/comments`
  and a "Comments" panel in the vulnerability details. Plain text, append-only,
  at most 10000 code points and 2000 comments per finding, attributed to the
  verified operator account. Comments never reach agents or exports. The
  `finding_comments` table is created automatically. Task archives now carry
  comments (package format stays 3). Rollback: `pg_dump` the table first; an
  older binary drops comments when archiving and silently skips them when
  restoring a newer package. See `docs/finding-comments.md`.
- Web CI job runs `npm test` (unit tests in `web/src/lib/*.test.mjs`).
- **`ARTEX_DATA_ENVELOPE`** (default on). `0`, `false`, `off` or `no` switches off the
  data envelope and the planner goal anchor; the code-owned prompt rules stay. Design:
  `docs/adr/0002-data-envelope-and-code-owned-rules.md`.
- **`record_fact` `source` parameter**: `target_response`, `tool_output`,
  `third_party_intel` or `inference` (the default when omitted). Existing databases get
  the property in the stored `record_fact` schema once at startup
  (`seedFactSourceSchema`); the description and other properties are not touched.
- Log lines `[envelope] neutralised=<n> surface=<planner|worker|compactor>` and
  `[facts] record_refused reason=invalid_source`. Neither carries data, the nonce or
  the refused value.
- **Tool RAG observation mode (Phase D.3, pull request 1; issue 25).** Upstream's lexical Tool RAG (`f3a20ef`,
  `e640c1b`) is ported as **observation only**. For every planner round and worker run, the BM25 ranking of the bound
  tool list is computed next to the real list, and one row records what a filter would have kept, the counts, and which
  tools the model called. **The tool list the model receives is never changed and nothing is blocked; there is no
  filter mode in this release.** The main agent, chat and runs without a task id are not observed.
  - `ARTEX_TOOL_RAG`: unset, empty or `observe` observe (the default); `off`, `0`, `false`, `no` do nothing; `1`,
    `true`, `on`, `yes` and `filter` observe and log one warning; any other value observes and logs one warning that
    does not show the value. `ARTEX_TOOL_RAG_TOPK` (default 12) sets the k that the rows compare against. Both are
    passed through `docker-compose.yml`; an empty value means the default.
  - **New table `tool_rag_observations`, migration `5002_tool_rag_observations.sql`.**
    `-- downgrade-safe: yes: additive table, older binaries do not read it`. An older binary still refuses the ledger
    entry `5002` unless it is started with `ARTEX_SCHEMA_ALLOW_NEWER=5002`; the guarded drop is in
    `docs/schema-upgrade.md`.
  - **Content-free rows.** Counts and tool names only: no goal, query, description, argument, result or hash. Tool
    names, MCP and custom tool names included, are stored as they are (names over 128 bytes, not UTF-8 or with a
    control character become `_unknown`). Rows are deleted with their task and when the task is archived; a restored
    archive does not bring them back. No API, export or archive reads the table.
  - A write per planner round and worker run is **on by default**, asynchronous and bounded (queue of 256, 2 s per
    insert); a failure never fails a task. Scoring adds about 0.3 ms before the first model request of a run for 40
    tools (one machine). **Shutdown can take up to 3 seconds longer** while queued rows are written.
  - Log lines, all tagged `[tool-rag]` and content free: the mode at start, the two warnings, one line per problem kind
    at most once a minute (`observation drop|insert error|timeout|invalid row|writer panic|scorer error|observer
    panic|flush panic; <n> since start`), and `writer stopped: written=... dropped_shutdown=... task_gone=...
    invalid_row=... writer_panic=...` at shutdown. See `docs/tool-rag-observation.md` and
    `docs/adr/0005-tool-rag-observation.md`.

- **Storage for detections (migration `5003`, pull request 1a of the detection work).** Four tables, a function and a
  trigger that hold detection runs, their rules, steps and query results for findings, and a database layer for them
  (runs are queued, claimed, stopped and recovered at start, with size limits). There is **no API, no UI, no setting
  and no worker yet**: nothing creates a run in this release, and nothing else changes for operators except the two
  entries below (Changed, Upgrade notes). Operator view: `docs/schema-upgrade.md`, "Migration 5003".

### Changed

- **Enrichment no longer sends `artex-enrich/1.0`** while the User-Agent is hidden (the default): its HTTP probes use
  Go's default User-Agent. With the switch off they send the ARTEX string for `Enrichment`.
- **The bundled PostgreSQL has no network and listens on no TCP port.** `docker-compose.yml` gives it
  `network_mode: "none"` and `listen_addresses=`; `artex` reaches it through a Unix socket in the new volume `pgsock`,
  mounted under `/run/artex-private/postgres` (`:z` for SELinux hosts). New database volumes require scram-sha-256
  for every connection (`POSTGRES_INITDB_ARGS`). Use `docker compose exec postgres psql ...`; `scripts/backup.sh` and
  `reset-password.sh -m docker` pass `POSTGRES_PASSWORD` through the environment.
- **`docker-compose.yml`: `init: true` and `pids_limit: 8192`** on the `artex` service.
- **`update.sh` (Docker) runs `docker compose up -d` for all services** instead of `artex` only, then warns if the
  database volume still trusts local connections without a password (or that the check was skipped because
  `postgres` is not running).
  `update.sh` and `install.sh` print, for a local build, that agent tools run as the login user.
- **Workspaces** of tasks and chat sessions are owned by uid 30002, mode 0700; older content is handed over at the
  first session start of each workspace (at most 200,000 entries or 10 seconds per start; hard-linked files and
  links are left alone and logged).
- **Workspace API** (`/api/workspace/*`) opens paths one component at a time without following links: a link, a file
  with more than one name, a FIFO, device or socket, or a path that changes while it is opened is refused (`400`;
  download of a special file `404`; a write to a file replaced by a FIFO at that moment `500`); deleting a link removes
  the link.
- **Task archives** skip files with more than one name, like links (counted in `skipped_entries`), and fail with
  `entry changed during packaging` if an entry changes while it is packed.
- **MCP stdio rows** with environment names such as `LD_*`, `PYTHON*`, `NODE_OPTIONS`, `PATH` or `HOME` are refused
  when saved (`denied variable name <KEY>`, `400`) and when started (`[mcp] refused server <name>: ...`). `http` and
  `sse` rows are not affected.
- **Skills load from a snapshot** (`/var/lib/artex/skills/<generation>` in the image) copied without following links;
  links and special files are skipped (`[skills] refused non-regular entry <path>`). If the skills of an agent cannot
  be loaded, its run gets no MCP tools.
- **Spill files** (long tool output) moved from `<workspace>/cmd-output` to `<data>/spill/<kind>/<session>`;
  directories untouched for 7 days are removed at server start. Script tools write their script to
  `<data>/spill/scripts/`.
- **`ask_operator`** accepts an image only as a regular file with one name, at most 10 MB, inside the task's working
  directory or `/home/artex-tool/mcp/browser`.
- **The provider connection test runs no tools.**
- **The signing key is read only from next to the binary.** A `jwt.key` file in the data directory is not read; it is renamed `jwt.key.ignored-<unix>` and the log
  shows `[auth] ignored a legacy key file in the data directory`; the key next to the binary is used.
- **`ARTEX_LLM_PROXY` is removed from the server's environment after start-up**, like `ARTEX_PG_DSN` and the
  provider API keys, so processes the server starts do not see it.
- **`/bin/ping` has no file capability in the image**; it uses ICMP datagram sockets.
- **The first start of this release on an existing database writes one new table, `schema_migrations`, with four
  rows (`0001`, `0002`, `0003`, `5001`), in one transaction.** Everything else the start does is what earlier
  releases did. This write is **not undone by rolling the binary back**; binaries up to 0.5.13m ignore the table and
  still start. See "Upgrade notes".
- **Startup refuses, before it writes anything,** on: an empty `schema_migrations`; a ledger with no fork-range
  (`5000`-`9999`) row; a migration whose recorded name or checksum differs from this binary's; an applied version this
  binary does not ship (override: `ARTEX_SCHEMA_ALLOW_NEWER`); a pending migration numbered below an applied one of
  its range. Messages and recovery steps are in `docs/schema-upgrade.md`.
- **A failure of an `llm_*` table migration now stops the start.** Earlier releases only logged it. The DDL of
  `llm_records` and `llm_usage` moved from Go constants into migrations `0001`, `0002` and `5001`, and the two
  `EnsureLLM*Table` calls at server start are gone (the methods remain as wrappers).
- **Migration statements wait at most 60 seconds for a lock**, then fail with SQLSTATE `55P03` and a hint naming
  the table. `schema.sql` itself still waits without a limit. Do not start an upgrade while `pg_dump` or an older
  instance runs against the database. Deadlocks are retried up to 4 times.
- **Finding details: Comments moved under Status.** On the Overview tab the Comments panel
  now sits in the right column directly below the Status card (the comment list scrolls
  inside the column, which stays sticky), and on narrow screens directly below Digest.
  The sticky navbar, page headers and side panels now stay in view while the page scrolls
  (this never worked before: the content container hid horizontal overflow, which made it
  a scroll container; it now clips instead). Detail-page headers are sticky on wide
  screens only.
- **Image: no floating versions for the Playwright packages and sqlmap.** `@playwright/mcp`
  (0.0.86), `@playwright/cli` (0.1.25) and `playwright` (1.65.1) are installed at exact
  versions instead of `@latest`, and sqlmap is a checkout of release tag 1.10.11 instead
  of the default branch. Each is a build argument; upgrade them deliberately. Still not
  exact: the Debian packages, the NodeSource Node 22.x package, and the base images
  (pinned by tag, not by digest). The downloaded tools are still not checksum-verified.
- **Release pipeline**: each release now ships an SBOM of the tagged source
  (`artex-<tag>-source.spdx.json`, listed in `SHA256SUMS`), the GHCR image carries an SBOM
  attestation plus OCI title, description, licence, URL and creation-time labels and
  annotations, and the release description is generated from the tag subject and the
  merges since the previous release. No author, vendor or tagger data is written.
- **Go module path is now `github.com/mkilijanek/artex`** (was `github.com/Autumn-27/artex`),
  so import paths name this fork. Only `go.mod` and import lines changed. The vendored
  SDK keeps its upstream path `github.com/Autumn-27/norma` (`third_party/norma`,
  provenance-pinned). Out-of-tree code that imports ARTEX packages must update its imports.
- **The built-in `.gov`, `.gov.cn`, `.edu` and `.edu.cn` block rules now also apply to
  WebFetch and the custom http tool**, in every role including chat. They are enabled
  by default, so a fetch of such a domain returns `TARGET_BLOCKED` until an operator
  disables the rule under asset intercept rules. Before this release the rules only
  gated asset insertion and intents.
- A task whose allow list contains only URL-type rules written without a scheme now
  refuses every WebFetch with `TARGET_NOT_ALLOWED`, because such rules never allow.
  Rewrite them as domain rules or as URL rules with a scheme.
- Norma SDK now uses upstream v0.4.8 with reviewed local patches, identified as
  `v0.4.8+artex.1` in `third_party/norma/SOURCE.json`. CI verifies upstream hashes,
  patched content and the complete snapshot file inventory.
- **Go integration API migration:** `agent.ToolAugment`, `ToolResolve`,
  `PromptOverride` and the wrap-up/finding-policy hooks are now synchronized
  getter functions. Replace `agent.ToolAugment = fn` with
  `agent.SetToolAugment(fn)`; replace reads with `agent.ToolAugment()`.
  Use `SetToolResolve`, `SetPromptOverride`, `SetWrapupOverride`,
  `SetWrapupMaxTurnsOverride`, `SetWrapupTaskTimeoutOverride`,
  `SetWrapupTaskTimeoutTurnsOverride`, and `SetFindingTrafficBindingEnabled`
  for their respective hooks. Passing nil clears a hook. Invoke the returned
  callback after checking nil; callbacks execute outside the registry lock.
- **WebFetch direct retry**: when a global egress proxy is configured, WebFetch no
  longer retries directly after a proxy-class error (TLS, EOF, reset), with traffic
  capture on or off. The fetch fails instead of leaking the source IP. With capture on
  and no global proxy, the retry stays and logs `[webfetch] direct_retry task=<id>`.
- **Custom http tools with a placeholder in the host**: if the tool also sets
  operator headers, it runs only against a host that matches an enabled task allow
  rule, and is refused otherwise with `TEMPLATED_ORIGIN_NOT_ALLOWED`. In chat sessions
  there are no task allow rules, so such a tool is always refused there. Templates
  without operator headers are not affected.
- **WebFetch tool order**: WebFetch is now the last tool in the host tool list
  instead of being appended by the SDK. Name, schema and description are unchanged;
  the cached prompt prefix changes once (`docs/token-audit.md`).
- **`insert_assets` fails closed**: if the asset intercept rules cannot be read, the
  whole call is refused, nothing is inserted, and `[assets] gate_unavailable task=<id>`
  is logged. Before, the gate was skipped and the assets were inserted.
- **Planner and worker messages are restructured while the envelope is on.** The
  overview is split into an operator block (task, goal nodes, hints with origin
  `human`), the counters, and one frame per derived field; hints carry an `origin` key.
  With `ARTEX_BOUNDED_CONTEXT=1` the derived frames follow the planner snapshot JSON
  instead of being inside it. Message sizes grow (fixture: planner input +2681 B, worker
  launch +1407 B; `docs/token-audit.md`).
- **The untrusted-content block is no longer part of the editable worker, pentest, main
  and auto prompt seeds.** It is appended in code, so a DB prompt row that still holds
  it is not given a second copy. Chat agents now get it as well.
- **Facts show their writer and declared source.** `list_facts`, `recent_facts` and the
  digest compressor input carry `origin` and `source`. This does not depend on
  `ARTEX_DATA_ENVELOPE`.
- **bbot-recon skill**: only `scope_distance == 0` events reach `insert_assets`;
  out-of-scope events are recorded as third-party intel facts and never auto-scoped.

- **Archiving a task that has detection runs is refused** (detection storage). Task archives do not carry the new
  tables yet, so rather than lose the runs silently, queuing the archive job answers `409 Conflict` with `this task
  has detection results, which task archives do not carry yet; delete them from the findings or upgrade to a release
  that archives them`, and the purge refuses with the same text if a run appeared after the job was queued (the job
  then ends as a failed archive and nothing is deleted). Deleted runs do not count; deleting the task is not refused.
  No release creates detection runs yet, so this affects only a database that already has them. (Lifted by issue 93,
  above: archives carry detections; only a run in progress is refused.)

### Upgrade notes

- **Tool isolation (Docker).** Run `./update.sh` or `docker compose build artex && docker compose up -d`: bring up
  **all** services, so the `postgres` container is re-created without a network (its data volume is kept). Then check
  the log for `[isolation] status=enforced tool_uid=30002`; any other status names its reason, and
  `docs/tool-isolation.md` says what to do about each.
- **Existing database volume.** A volume created by an earlier release keeps its `pg_hba.conf`, which trusts local
  connections without a password; `update.sh` warns about it. Nothing reaches the database except through the socket,
  which tools cannot open, but to require the password as new volumes do, follow the two steps in `.env.example`
  (make the stored role password equal `POSTGRES_PASSWORD`, then switch `trust` to `scram-sha-256` and reload).
  After that, `docker compose exec postgres psql` asks for the password: pass it with
  `PGPASSWORD="$POSTGRES_PASSWORD" docker compose exec -T -e PGPASSWORD postgres psql ...`.
- **Own Compose files.** Carry over the socket layout (`network_mode: "none"`, `listen_addresses=`, the `pgsock`
  volume with `:z` on both services, the socket DSN), `init: true` and `pids_limit: 8192`, keep Docker's default
  capabilities and run `artex` as root. A file that keeps TCP to the database works, and the server warns (C7).
  `docs/tool-isolation.md`, "Custom Compose files".
- **Hosts where `fs.protected_hardlinks` or `fs.protected_symlinks` is not `1`** run with status `degraded` (C11).
  Set both to `1` on the host.
- **Workspaces** become owned by uid 30002 when next used; edit them on the host with `sudo`. For large workspaces,
  `artex __migrate-workspaces` finishes the hand-over with the server stopped:
  `docker compose stop artex && docker compose run --rm --no-deps --entrypoint /app/artex artex __migrate-workspaces`.
- **Raw-socket scans** (`nmap -sS`, `-sU`, `-O`) and packet capture do not work for agent tools in this release; use
  `nmap -sT`. A separate tool runner that restores them is planned for the next release.
- **Tools that need a variable outside the allow-list, or write outside the workspace, `/tmp` and their home**, need
  a change. MCP stdio rows with a refused variable name do not start until the name is removed.
- **`Monitor` commands** still bypass the recording proxy and the global egress proxy; use Bash for target traffic.
- **Long-running tool processes** are ended when no session holds them.
- **Archives** fail while a task is still writing; archive again once it is idle.
- **One re-login** may be needed if a `jwt.key` was left in the data directory.
- **Binary installs** keep working, with status `unavailable`: agent tools run as your login user with its access,
  and the server warns at every start, every session and in the UI. Use the Docker image to run tools as a separate
  user.
- **Containers run with `--user` or Kubernetes `runAsNonRoot`** exit at start, as in earlier releases; run the image
  as root (its default).
- **Rollback to 0.5.17m:** restore its `docker-compose.yml` and image, and **set `ARTEX_SCHEMA_ALLOW_NEWER=5003`**:
  this release applies database migration `5003`, and without the override the older server refuses to start. After
  the rollback, agent tools run as root again and the database uses the older TCP layout; the `pgsock` volume can be
  removed. Files owned by uid 30002 stay readable.
  `ARTEX_TOOL_ISOLATION=off` is a partial rollback that keeps everything else of this release.
- **Migration `0004` builds an index on `llm_usage` at the first start** (`downgrade-safe: yes`; the pin records the flag
  because upstream's file carries no header). A plain `CREATE INDEX` takes a `SHARE` lock: reads continue, every
  write to `llm_usage` waits for the whole build. The 60 second lock timeout bounds only the wait for the lock, not
  the build, and there is no statement timeout. The build runs before the HTTP server listens, so on a large table the
  start looks hung; the log shows `[migrate] applied 0004_llm_usage_ts_index.sql in <ms>ms` at the end. Estimate the
  table with `pg_total_relation_size('llm_usage')` first. For a large table, pre-build the index with `CREATE INDEX
  CONCURRENTLY` and check that it is valid: `docs/schema-upgrade.md`, "Pre-building the index". **Rollback to 0.5.15m:**
  start it with `ARTEX_SCHEMA_ALLOW_NEWER=0004`, or, with no instance running, run the guarded `0004` recipe
  (`db/testdata/upgrade/rollback-0004-index.sql`, quoted in `docs/schema-upgrade.md`, "Rollback"). The recipe refuses
  unless the ledger is exactly `0001`, `0002`, `0003`, `0004`, `5001`; a second run raises and changes nothing. The
  ledger cleanup below refuses while `0004` is recorded: run the `0004` recipe first. Releases up to 0.5.14m start
  without any step. (The "not in this release" note below dates from the first migration pull request: `0004` is now
  here; upstream `0005` is still not ported.)
- **Back up first** (`scripts/backup.sh`), stop older instances, and make sure no `pg_dump` is running. The first start
  writes the ledger table and that is irreversible by redeploying the old binary (harmless: 0.5.13m and older never
  read it).
- **Rollback:** redeploy the previous binary. Optional cleanup of the table: the guarded SQL in
  `docs/schema-upgrade.md` ("Rollback"); it refuses unless the ledger holds exactly `0001`, `0002`, `0003`, `5001`.
- **Downgrade rule from the next migration on:** a binary older than the newest applied migration is refused unless
  `ARTEX_SCHEMA_ALLOW_NEWER` is set. Every fork migration is listed here with its `downgrade-safe` line (this release:
  `5001`: yes, additive columns with defaults and two indexes; releases up to 0.5.13m create the same objects
  themselves; the upstream files `0001`-`0003` are pinned as yes in `db/migrate_pins_test.go`, because they keep
  upstream's bytes and carry no flag line).
- **Restores:** only full dumps, into a freshly created database. Partial or data-only restores and manual edits of
  `schema_migrations` are unsupported.
- Not in this release: a drift report (a same-named object with another definition is not detected); the first
  migration that changes the schema (upstream `0004`, an index on `llm_usage`, comes next); upstream `0005`.
- **Tool RAG observation (migration `5002`).** The first start of this release also creates the table
  `tool_rag_observations`; the ledger then ends with `5002` (six rows: `0001 0002 0003 0004 5001 5002`). `5002` is **downgrade-safe: yes** (additive
  table, older binaries do not read it), but an older binary refuses an unknown ledger entry: start it with
  `ARTEX_SCHEMA_ALLOW_NEWER=5002`, or drop the table first with the guarded recipe in `docs/schema-upgrade.md`
  ("Migration 5002"). **Run that drop first, then the `0004` recipe, then the ledger cleanup**: both of those refuse while `5002` is recorded.
  `ARTEX_TOOL_RAG=off` stops the writes; rows written so far stay until their task is deleted.

- **Detection storage (migration `5003`).** The first start of this release also creates four tables
  (`finding_detections`, `detection_rules`, `detection_steps`, `detection_query_results`), the function
  `stop_deleted_conversation_detection()` and the trigger `trg_conversation_detection_delete` on `conversations`; the
  ledger then ends with `5003` (seven rows). `5003` is **downgrade-safe: yes** (additive tables, one function and one
  trigger; older binaries do not read them), but an older binary refuses the unknown ledger entry: **going back to
  0.5.17m needs `ARTEX_SCHEMA_ALLOW_NEWER=5003`** (for 0.5.16m and 0.5.15m too; they need it for `5002` or `0004`
  otherwise), or the guarded drop. **Order of the recipes: `5003`, `5002`, `0004`, ledger cleanup** (each later one
  refuses while an earlier migration is recorded; the `5002` and `5003` recipes also refuse a ledger row recorded
  under another name). The drop of `5003` (`db/testdata/upgrade/rollback-drop-5003.sql`, quoted in
  `docs/schema-upgrade.md`, "Migration 5003") is optional and **destroys every detection run, rule, step and query
  result**: take a dump first. An older binary does not know the archive refusal below: archiving a task with it
  deletes that task's detections. At every start the log shows `[detect] recovered stopped=<n> queued=<n>`.

### Fixed

- **Token counts above one billion** (#81): the Dashboard's LLM token usage chart cut off
  the first digit of its Y-axis labels once a day passed one billion tokens (`1200.0M` did
  not fit the axis, so the scale read `600.0M`, `200.0M`, `800.0M`), in both the "Old" and
  the "New" view. Token counts now use one shared formatter with `k`, `M`, `B` and `T`,
  at most three significant digits and no trailing zeros (`600M`, `1.2B`, `3.62B`), on the
  Dashboard, the task list, the task details tabs, Chat and Interception Rules.
- Session IDs no longer depend on transcript persistence. Corrupt history stops
  before model execution with a path-bearing `session_restore_error`, without
  provider retries; recovery steps are in `docs/norma-sdk-audit.md`.
- Tool decorators preserve optional raw-input repair, including metering and null
  arguments. Concurrent session assembly and hook replacement are race-tested.
- Retry/failover accounting preserves paid usage separately from context size;
  canceled calls stop promptly. NOA bounds, overflow learning, signed/redacted
  replay, and untrusted summary/tool-output boundaries have regression coverage.
- Full endpoint URLs and custom user agents are supported with endpoint-bound
  credentials; local Ollama does not inherit cloud keys.
- Docker copies the local SDK before resolving modules; CI builds the application
  stage from a clean checkout. SDK-generated system messages are in English.

### Security

- **Tool isolation (security advisory [GHSA-x67q-r3xq-3ghq](https://github.com/mkilijanek/ARTEX/security/advisories/GHSA-x67q-r3xq-3ghq), fixed in 0.5.18m).**
  The tool isolation, socket-only database, login throttling and platform-tool approval of this release close the
  path by which agent tool processes in 0.5.17m and earlier read the server's secrets and reached its database.
  After upgrading, rotate the database password and the model provider API keys (and any LLM proxy credentials);
  see the advisory for the affected versions and the full list of post-upgrade actions.
- **The Signal bridge is out of reach of agent tools.** The bridge has no authentication and can link new devices to
  the Signal account, and agent tools share the server's network namespace. In `docker-compose.signal.yml`, `artex`
  is on no network with the bridge; the server reaches it only through a root `0600` socket under the root `0700`
  `/run/artex-private`, and the proxy behind it refuses (`403`) everything except a send and a status request. The
  endpoint is operator environment, not channel config, so the UI cannot point Signal elsewhere, and the client ignores
  proxy variables and does not follow redirects. Users on the Docker host can still reach the bridge's container
  address (accepted). The layout relies on Docker's isolation between networks, which Podman and Docker with
  `"iptables": false` do not enforce. `docs/adr/0007-signal-bridge-over-private-socket.md`.

- **Destination checks for WebFetch and the custom http tool** (Phase D.1, #23, #7).
  WebFetch in every role (planner, worker, main agent, chat) and the custom http tool
  check the initial URL and every redirect hop (at most 10) before connecting. Direct
  connections dial only the checked addresses. This is always on; there is no flag.
  New refusal codes:
  - `TARGET_CONTROL_PLANE`: cloud metadata and link-local ranges; ARTEX's listen,
    recording-proxy and database ports on local addresses; each DSN database host on
    its own port;
    also in embedded IPv4 forms.
  - `TARGET_BLOCKED`: an enabled global or task block rule matches.
  - `TARGET_NOT_ALLOWED`: the task has allow rules and none matches.
  - `TARGET_POLICY_UNAVAILABLE`: the rules cannot be read (fails closed).
  - `TARGET_UNRESOLVED`: the name does not resolve locally and no global or
    environment proxy is set.
  - `TARGET_INVALID`: the host or port cannot be read, or the scheme is unsupported.
  Refusals log `[webfetch-policy] decision=<code> hop=<n> task=<id>`, without URL or
  host. Chat sessions apply the global block rules and the denylist only. This covers
  WebFetch and the custom http tool only; Bash, shell, `command`/`script` custom tools,
  MCP tools and WebSearch queries are not checked, and requests through a proxy are
  not protected against DNS rebinding. See `SECURITY.md`, "Known limits".
- **One canonical destination for WebFetch and the custom http tool.** The host is
  canonicalised once (`db.CanonicalEgressHost`: IDNA to ASCII, lower case, trailing
  dots dropped after the mapping) and the request is sent with that host and a numeric
  port, on the initial URL and every redirect hop; a Unicode or compatibility spelling
  is fetched as the canonical ASCII URL. Numeric IPv4 spellings (`2130706433`,
  `0x7f.1`, `127.1`, `0177.0.0.1`, full-width forms) are checked and dialled as the
  dotted address; a host ending in a numeric label that does not parse (`foo.123`) is
  refused. Ports are compared as numbers; zero-padded ports are rewritten, a rule with
  an invalid port matches nothing, and a destination with an invalid port is refused
  with `TARGET_INVALID`.
- **Database denylist covers every DSN endpoint.** Endpoints come from
  `pgconn.ParseConfig`, the parser the application connects with, including fallback
  hosts. Each host is denied on its own port and every database port on local
  addresses; a Unix-socket DSN keeps its port denied on local addresses. All pairs are
  kept after the environment scrub and on re-registration. For remote hosts the denial
  is per (host, port) pair.
- **Rule matching for these checks is URL-aware.** Domain rules match the parsed,
  normalised host; fuzzy domain rules match on a label boundary. URL rules with a
  scheme match scheme, host, port and path prefix; userinfo and query text no longer
  satisfy a rule. URL-type **block** rules without a scheme match the path: `/admin`
  is a path prefix (it also blocks `/administrator`), and `evil.com/admin` needs that
  host plus the path. A URL-type block rule that is only a host name (`evil.com`,
  `[::1]:8080`) blocks that host on a label boundary. URL-type **allow** rules without a scheme never
  match. `insert_assets` keeps its previous matching. Details:
  `docs/adr/0001-webfetch-destination-policy.md`.
- **Custom http tool credentials.** A template whose origin is fixed text refuses any
  other rendered origin (`ORIGIN_MISMATCH`), so a parameter such as
  `@attacker.net/x` can no longer redirect operator headers. Once a redirect chain
  leaves the original origin, operator headers, `Authorization` and `Cookie` are
  removed on every later hop, also on a return to the origin. A cross-origin 307/308
  that would replay the body is refused (`REDIRECT_BODY_REFUSED`). Transport errors
  are returned as `request failed: <class>` without the URL. Parameters whose names
  contain `{`, `}`, `/`, `?` or `#` are no longer substituted. Refusals log
  `[customtool-http] decision=<code> hop=<n> task=<id>`.
- **Data envelope for host-built messages** (Phase D.1 PR 2, #23, #7). Agent- and
  target-derived text in the planner input (`worker_output`, `finding`, `recent_facts`,
  `finding_list`, `cold_digests`, `related_tasks`, `agent_hints`, `task_credentials`,
  projection notes), in the worker launch (overview and target `assets`; not the intent
  summary) and in the digest compressor request is framed as
  `[[ARTEX_DATA nonce=N field=…]]` … `[[END_ARTEX_DATA nonce=N]]`, with a random 16-byte
  nonce per message. Forged marker stems in data are neutralised. The planner input ends
  with a code-owned goal anchor.
- **Code-owned untrusted-data rules.** The untrusted-content block is appended in code
  to the worker, pentest, main, auto and every chat agent prompt, exactly once, also
  under a DB prompt override. The planner and the digest compressor get a data rule:
  data cannot add goals, targets or scope, change or end the task, or be relayed to a
  worker. Not affected by `ARTEX_DATA_ENVELOPE`.
- **Fact source labels.** `record_fact` refuses `operator_input` and unknown `source`
  values for every model tool, so no model can label a fact as operator input. The
  declared source is not verified and `prove_goal` does not use it; refusal of
  `target_response` facts as goal proof is deferred.
  These measures are advisory to the model and do not prevent prompt injection; known
  gaps are in `SECURITY.md`, "Known limits".

### Tests and CI

- **Migration `0004` (S2-C).** New recorded shape `s2a` (release 0.5.15m, with its four-row ledger); the reference
  catalog holds the index (one line, 1118 objects); one more `added` ledger entry in every other shape. New tests: the
  byte-identity pin of `0004`, its application after `5001`, a binary without `0004` on a database that has it, a
  simulated 0.5.13m start, and the guarded `0004` recipe (it also requires the ledger row to carry the shipped name).
  `scripts/upgrade-gate.sh` now requires **135** passing tests. `.github/CODEOWNERS` names the new recipe file.
  The dry-run check (`TestDryRunRestoredCopy`) now expects a copy without a ledger to end with every shipped
  version, not only the baseline.
- **Schema upgrade suite runs on the migration runner (Phase D.2 stage 2, S2-A).** New recorded shape `r0513`
  (`db/schema.sql` as released in 0.5.13m); the reference catalog has 58 tables, including `schema_migrations`;
  four `added` entries per shape in `expected-changes.json`. New tests: the runner (refusals, override, adoption,
  lock timeout, deadlock retry, concurrency, lint, transaction marker, content-free errors), the rollback cleanup SQL
  and a rollback to the release without the ledger and forward again, and the migration pins
  (`db/migrate_pins_test.go`). `scripts/upgrade-gate.sh` now selects the migration tests, requires **128** passing
  tests with no skip, and runs a tag check: a migration file that
  a `v*` tag holds must be unchanged at `HEAD`, and upstream-range files must equal the pinned upstream commit.
  `.gitattributes` keeps `db/migrations/*.sql` byte-exact, and `.github/CODEOWNERS` names the owner of the files that
  enforce immutability (required code-owner review is a repository setting, not set by this change). The Go DDL
  constants and their pin are removed; the historical Go DDL fixture is recorded per shape.
- **Schema upgrade validation (Phase D.2 stage 1; no runtime change).** Recorded `db/schema.sql`
  fixtures for releases 0.5.9m to 0.5.12m, a synthetic legacy shape, and tests on temporary
  PostgreSQL 16 databases: fresh database against a committed reference catalog, upgrade matrix
  with an expected-changes file, convergence, repeated startup, atomic schema apply, advisory-lock
  coordination, task archive round trip and column guard, and startup writers run twice. A
  schema-change gate pins `db/schema.sql`, the Go DDL and the reference by hash. New:
  `scripts/upgrade-gate.sh` (fails on a skipped or missing upgrade test) and a CI step that runs
  it, plus `.gitattributes` rules that keep the hashed files byte-exact. Refers to #24 and does
  not close it: there were no versioned migrations, migration order or checksums yet (stage 2, above, adds them). The
  suite was exercised by a real schema change, `findings.ticket_id` (see above): it needed
  a regenerated reference (one line), three pinned hashes, six expected-changes entries and one
  archive restore default. See `docs/schema-upgrade.md` and
  `docs/adr/0003-schema-upgrade-validation.md`.
- **Database tests read the database only from `ARTEX_PG_DSN`.** A test binary never uses the
  config file. With the variable unset, the existing database tests skip and the upgrade tests
  fail. Developers who ran `go test` against the database named in `config.json` must now set
  the variable to a test server.
- **Tool RAG observation tests (Phase D.3).** Unit tests for the ported ranking, the caps and the name rule (with a
  golden-score test and an allocation bound), the wiring through `AugmentTools` (the returned list is identical in every
  mode, the model request is byte-identical with the feature off and on), the call counter (including deferred MCP
  tools through `ExecuteExtraTool`), the bounded writer and the shutdown drain, and database tests for the table,
  deletion with the task, archiving and the content-free guarantee. The upgrade matrix has 59 tables and the gate
  requires **142** passing tests with no skip (was 135 with `0004`); its pattern now also selects `TestToolRag*`, the
  database tests of the table, so a skip of one fails the gate. New `db/testdata/upgrade/rollback-drop-5002.sql`; the
  rollback tests run it before the ledger cleanup.

- **Detection storage (pull request 1a).** Migration `5003` tests and gate: new recorded shape `s3a` (release 0.5.17m,
  ledger `0001 0002 0003 0004 5001 5002`, `flags-v0.5.17m.txt`); the reference catalog holds the four detection tables,
  the function and the trigger (63 tables); one more `added` ledger entry (`5003`) in every shape; the guarded
  recipes `rollback-drop-5002.sql` and `rollback-drop-5003.sql` now also require the ledger row to carry the shipped
  name (two tests); `.github/CODEOWNERS` names `rollback-drop-5003.sql`. `scripts/upgrade-gate.sh` now requires **166**
  passing tests (150 before; 14 are the tests of `5003`). The cleanup of a temporary test database that a role owns now
  waits for a server-user session to end before the drop (`db/dbtest/server.go`).

## [0.5.0] - 2026-11-04

Ollama support, a setup token for the first-run claim, secret scrubbing for child processes, a Docker image that builds from a fresh clone, Go 1.26.10 and Node 22, and race and shellcheck runs in CI. Entries marked "direct commit" landed on `main` without a pull request.

### Added

- **Ollama support**: an `ollama` LLM profile format for a local or LAN Ollama server. Keyless by design: no API key is needed, `OPENAI_API_KEY` is never inherited, the base URL defaults to `http://127.0.0.1:11434/v1` and is normalized to the `/v1` root, and the profile works in the failover pool, task LLM chains, model listing and connection tests. Contributed by @glauberportella (#128).
- **Setup token for first-run setup**: while no admin password is set, the server generates a random 128-bit one-time token at startup and prints it to its log (`docker compose logs artex | grep "Setup token"`). The `/setup` page has a field for it, `POST /api/auth/init` requires it (`setup_token`, compared in constant time, 403 when missing or wrong), and it is cleared once the password is stored (#137).
- **`ARTEX_BIND_ADDR`**: the address `docker-compose.yml` publishes the web UI on, default `127.0.0.1` (#137).

### Security

- **First-run claim**: before, anyone who reached port 8787 on a fresh install before the operator could set the admin password. Init now needs the setup token above, and Docker installs publish 8787 on `127.0.0.1` by default; set `ARTEX_BIND_ADDR=0.0.0.0` in `.env`, or use a reverse proxy or SSH tunnel, for remote access (#137).
- **Startup secrets removed from the environment**: `ARTEX_PG_DSN`, `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` are unset inside `server.New` after they are read and before the MCP discovery goroutine and the task resume loop start, so agent shells, MCP stdio servers and custom tools spawned afterwards no longer inherit them (#136). The binary passes the option that enables this, but `New` did not apply its options, so the scrub from #136 never ran until #146 fixed it (#146). See Known issues for what this does not cover.
- **Saved API keys go only to their own endpoint**: `POST /api/llm/test` and `POST /api/llm/models` used a saved key (the profile's, or the global one) for any `base_url` in the request body, so a crafted request could send it to another host. A saved key is now sent only when the request's provider and normalized base URL match the ones it was saved for; otherwise the request must carry `api_key` (#142).
- **`ARTEX_LLM_PROVIDER` is matched case-insensitively**: `Ollama` or a value with surrounding spaces fell through to the Anthropic default and sent `ANTHROPIC_API_KEY` to the configured base URL (#140).

### Fixed

- **Ollama base URL on the environment path**: `ARTEX_LLM_BASE_URL=http://host:11434` is normalized to the `/v1` root the same way the saved-profile path already was, so a LAN Ollama server configured through the environment no longer answers 404 on chat (direct commit 1c35c9c).
- **Malformed `config.json` is an error**: `config.Load` used to ignore a parse error and treat the file as missing, which surfaced as a misleading "no database config found" or a silently ignored `skill_dir`. A read or parse error is now returned with the file path and startup exits (#141).
- **`install.sh` escapes what it writes**: the local install writes `config.json` string values through a JSON escaper and requires a numeric port; the Docker install escapes `\`, `|` and `&` in the Postgres password and API key before the `.env` substitution (#141).
- **`scripts/backup.sh --keep 0` is rejected**: it used to delete every dump, including the one just written, and still report success. Values with a leading zero are rejected too (#139).
- **`backups/` is ignored again**: a missing newline had merged it into the previous `.gitignore` line, so database dumps showed up as untracked files (#138).

### Build and CI

- **The image is built from the checkout instead of pulled**: `docker-compose.yml` no longer references the `autumn27/artex` namespace, whose repository is gone and whose name its holder could republish at any time. `install.sh` and `update.sh` build the image locally (direct commit 1ed154e).
- **A fresh clone builds the image**: the Dockerfile copied a prebuilt `dist/<arch>/artex` that a clean checkout does not have. It is now a multi-stage build: a Node 22 stage runs the frontend static export, a Go 1.26 stage runs `build.sh` with the release binaries job's flags (CGO-free cross-compile, `-trimpath`, version stamp), and the runtime stage copies the result (#147).
- **`update.sh` refuses to rebuild stale code**: when `git pull --ff-only` fails on a diverged clone (including every clone made before the 2026-10-23 history rewrite), it now stops with recovery commands instead of warning, rebuilding the old tree and printing "Build complete" (direct commit 1ed154e).
- **CI runs the race detector and shellcheck**: `go test -race -p 1` over every package with tests except `./server`, and `shellcheck -S warning` on `install.sh`, `update.sh`, `start.sh` and `scripts/backup.sh` (#144). The race run uses its own database (direct commit 0477751).

### Upgrades

- **Go 1.26.10** in `go.mod` (was 1.26.3), and **`golang.org/x/net` v0.62.0** (was v0.58.0), which raised x/crypto to 0.58.0, x/text to 0.43.0, x/sys to 0.49.0, x/sync to 0.24.0, x/mod to 0.41.0 and x/tools to 0.51.0 (#145).
- **Node 22 in the runtime image**: NodeSource `setup_22.x` instead of the end-of-life `setup_20.x`, matching CI and the release workflow (#143).

### Known issues

- **The JWT signing key is not in the Docker volume**: the server writes `jwt.key` to the directory of the executable (`config.BaseDir()`), which is `/app` in the image, while the Dockerfile and `docker-compose.yml` comments say it lives in `/app/data`. The key therefore sits in the container's writable layer: recreating the container (for example `docker compose up -d --build` after an update) generates a new key and signs every user out. A key found at `data/jwt.key` is moved to `/app/jwt.key` on start and removed from the volume.
- **The secret scrub has limits**: `os.Unsetenv` changes only the Go runtime's copy, so a process running as the same user can still read `/proc/<pid>/environ` of the server (and, in Docker, of PID 1, `start.sh`). Other variables that may carry credentials, such as `ARTEX_LLM_PROXY`, are not scrubbed.
- **The LLM test and model-list endpoints still take `proxy` from the request**, so a saved key can travel through a request-supplied proxy when the base URL is plain HTTP.
- **Postgres passwords with URL-special characters** (`@`, `/`, `#`, `?`) break the `ARTEX_PG_DSN` that `docker-compose.yml` builds by interpolation, and Compose interpolates `$` in `.env`.
- **The build context includes local secrets**: `.dockerignore` does not exclude `.env`, `config.json` or `jwt.key`, so the build stage's `COPY . .` puts them in a build-stage layer of the local builder cache. They are not copied into the final image.
- **Image supply chain**: the recon tools are downloaded at pinned versions but not checksum-verified, sqlmap tracks its default branch, and the Playwright packages are installed at `@latest`. Draft #127 proposes checksum verification.
- **No Docker image is published for this release**: the release workflow's `docker` job only runs when `DOCKERHUB_ENABLED` is set, and it still downloads prebuilt binaries into `dist/` that the Dockerfile no longer uses. Build the image from the checkout with `docker compose up -d --build`.
- **CI gaps**: `./server` is not run under `-race`; there is no `govulncheck` step and no `docker build` job. Four tests skip themselves (fresh-database or timing failures, see #9).
- **Reported and not fixed in this release**: `list_task_credentials` emits an invalid `"required": [""]` schema that strict LLM providers reject (#130), and the MCP Streamable HTTP client fails against servers that only support protocol version 2025-11-25 (#131; fix proposed in #132).

## [0.4.0] - 2026-10-23

First release of this fork. The engine underneath is still upstream's, but this tree carries a long stretch of operational work on top of it: a recon toolbox and skills, findings discipline, cost accounting, and container packaging.

### Added

- **Recon toolbox in the image**: nuclei, httpx, subfinder, katana, ffuf and dalfox installed at release-pinned versions, plus a sqlmap checkout that tracks the default branch, each smoke-tested at build time (run once, not checksum-verified), so hunt workers can call them directly (#112). Checksum verification arrives with #127.
- **Recursive recon skill** (`bbot-recon`): bbot v3.0.2 in its own virtualenv with module dependencies preinstalled. Policy-gated modes (passive seeds-only when scanners are banned, active-safe, loud only on explicit permission) and JSONL ingestion into the facts graph (#118).
- **php2shell skill**: turns a file-inclusion finding into verified RCE through the session.upload_progress chain, lab first and gated on program policy (#113).
- **Code audit and reverse-engineering skills** (#55, #77).
- **Goal ambiguity gate**: task creation rejects goals that name no target and goals under 80 characters; `[targetless]` opts out for tasks that legitimately have none (#111).
- **LLM chain hardening**: consecutive-failure escalation across the ordered profile chain, plus per-intent profile rotation with a strict round-robin (`llm_rotate`) (#111, #114).
- **Stagnation warning**: the graph overview tells a worker when it has repeated the same direction without producing findings (#111).
- **Per-task credentials vault**: accounts stored per task, agent-generated passwords allowed, injected into the worker context and managed from the task page.
- **Cost ledger**: token spend metered per call, with usage surfaced in the UI and judge/fallback calls counted separately (#71, #74).
- **Backup script and MCP health reporting** (#43, #44).
- **Ask-operator tool with environment handoff** (#45, #57).
- **DrostBench corpus and benchmark harness** (#59, #95, #96, #97, #98).
- **One database per test package**, removing cross-package test races (#82).

### Changed

- **Norma upgraded to v0.4.4**: per-task process-tree memory watchdog, UTF-8 aligned output truncation, non-interactive subprocess environments, message_delta usage recovery, and streaming fixes (#121).
- **Planner quiet mode** for less narration during long runs (#81, #88).
- **Findings discipline**: proof-basis gates, measured impact, adversarial verification and dedup rules decide what a finding must contain before it is reported (#51, #53, #63, #69).
- **Prompt-injection hardening** on seed material and MCP tool descriptions (#49).
- **Pause preserves the task timeout budget**, and paused time is frozen in the task clock (#2, #110).
- **Deadline contract** in the executor seeds (#65).
- **Task detail metrics and outcome cards** summarise a finished run (#92, #102).
- **Skill-gap and loop-contract reporting** for the planner (#104, #106); the RSI notes land as documentation in #108.

### Removed

- **In-app self-update and the automatic version check**: the update source was hard-coded to a repository that no longer exists, and its checksums came from the same release. The `selfupdate` package, the `/api/update/*` endpoints, the top-bar update badge and the "Version & Updates" settings card are gone; `start.sh` / `start.bat` now only restart the process after a crash. Upgrade with `update.sh` or a release archive. (#125, contributed by @stevenAthompson)

## [0.3.15] - 2026-10-07

### Interception

#### Added

- **Added a built-in interception rule for delete-style endpoint paths**: the previous built-in HTTP destructive rules only matched the DELETE **method**, while most applications trigger deletion via GET/POST, so calls like `curl 'http://t/api/user/delete?id=1'` would really delete target data. A new `deny` rule now covers `/delete /del /remove /unlink /erase /destroy` (the verb must be followed by a separator, so `/delivery`, `/details`, `/delta` are not falsely blocked). Existing instances get it after upgrading too; it can be disabled or deleted under "System → Command Interception".
- **Token usage of model fallback approvals can now be viewed separately**: approval calls previously had no independent metering, so usage could only be guessed. It is now metered on its own — under the "Model fallback approval" toggle in "System → Command Interception" there is a new usage card with cumulative stats for five items — calls, input, output, and cache read/write — plus a mini bar chart of daily consumption over the last 30 days.

### Vulnerability push

#### Added

- **Vulnerability findings can be pushed to IM**: a new "System → Notification Push" page lets you push scan findings to six channels: **DingTalk, Feishu, WeCom, generic Webhook, Telegram, and email**. Any number of instances per type, each with its own enable/disable, rate limiting, and filter rules.
- **Delivery timing has realtime and digest modes**: realtime mode sends each hit as it happens; digest mode merges them into one message on a global cycle (default 30 minutes), with the new count and severity distribution at the top. For "High-severity realtime, everything else digested", create two channels and configure them separately.
- **Filter rules support four dimensions**: minimum severity, restricting task / asset scope, vulnerability type keyword inclusion and exclusion (exclusion wins), and whether to receive handling-status changes (default off). Messages carry a "View details" button whose target URL comes from the global "back-link address" setting; leave it empty to omit the button.
- **Delivery history and manual resend**: lists each delivery's status, attempt count, failure reason, and channel, filterable by channel and status; failed items can be resent with one click (resending resets the retry count).
- **Channel credentials are masked on display**: Webhook URLs, signing secrets, Bot Tokens, SMTP passwords, etc. are only shown as masked values with a trailing hint; submitting the masked value unchanged means "do not modify", while clearing the input deletes the field.

#### Fixed

> This section is the outcome of a security audit round after the feature's initial release: every item was reproduced first, then fixed, then given a regression test.

- **Fixed a mask bypass via "change the target URL, keep the credentials" (Critical)**: config merging preserved the stored value for any "unmentioned key", so changing only the address while saying nothing about credentials would make the server send the real stored credentials to an arbitrary address, completely silently. Now, once the target address changes, every credential field must be stated explicitly — provide a new value, or explicitly leave it empty to indicate it is no longer needed.
- **Fixed markdown-based channels performing zero escaping of untrusted content**: vulnerability titles and summaries come from model output, and asset URLs come from scan results, so crafted titles would render as clickable external links in DingTalk / WeCom / Feishu, and image syntax would be fetched by clients at render time, leaking the reader's IP. Now everything is single-lined + markdown metacharacters are escaped, and escaping happens at each channel's render exit point rather than in the shared title function.
- **Fixed the SSRF surface of delivery addresses**: previously loopback, internal, and cloud metadata addresses were all deliverable, and the first 200 bytes of a failed response body went into `last_error` and were echoed in the delivery history, forming a semi-blind read primitive. Defenses now apply **at the dial stage**, covering DNS rebinding and rejecting cross-host redirects; loopback and link-local addresses require explicitly setting `ARTEX_NOTIFY_ALLOW_LOCAL=1`, while RFC1918 private networks are still allowed (self-hosted internal SMTP relays are common).
- **Fixed push credentials leaking through error messages**: DingTalk's `access_token`, WeCom's `key`, and Telegram's bot token all live in the URL, and on delivery failure the full URL flowed into four places: `last_error`, delivery history, server logs, and frontend messages. Now uniformly redacted, keeping only `scheme://host` and the underlying reason.
- **Fixed silent loss when a truncated digest message marked the whole batch as sent**: truncated-off vulnerabilities were neither in the message nor in the failure list, yet the delivery history showed success. Packing is now done **per whole item** — only those packed into this message are marked; the rest go back to the queue to continue in the next message without consuming retry attempts, and the message header states how many more will follow.
- **Fixed a typo in the minimum severity threshold silently disabling the filter**: when `min_severity` was mistyped as something like `hgih`, the unknown severity's ordinal was 0, the check degenerated to always-true, and users who thought they would only receive High-severity findings actually got every vulnerability poured into the group. The write path now validates the value and lists the allowed options.
- **Fixed `rate_per_min = 0` (no rate limit) being unreachable**: the storage layer silently rewrote an explicit 0 to the default, so operators who thought they had lifted rate limiting were still throttled. The default is now filled in at the API layer when the field is absent.
- **Fixed digest channels completely bypassing the token bucket**: `rate_per_min` previously had no effect at all in digest mode. The number of claimed items is now constrained by both this round's budget and an in-memory upper bound.
- **Fixed failure handling judging by the batch's maximum attempt count, dragging new deliveries down with old ones**: an old delivery retried twice would pull brand-new deliveries in the same batch into failed, permanently losing new vulnerabilities before they used a single retry. Now decided per item.
- **Fixed deliveries with unparseable snapshots in a digest batch being silently marked successful**: these items were skipped at the render stage but counted as successful along with the batch. They are now explicitly marked failed with a reason.
- **Fixed a single channel's per-round delivery count potentially exceeding the lease duration**: in multi-instance deployments, rows whose leases expired would be re-claimed, sent twice, and have their attempt counts incremented twice. The per-round cap is now derived from "lease / per-send timeout", and assertions pin down the relationship between these constants.
- **Fixed Telegram truncation potentially cutting through HTML entities**: truncation avoided half-tags but not entity fragments like `&amp`, which could make the parser reject the **entire** message. Both are now avoided.
- **Fixed the email channel treating transient SMTP failures as permanent**: greylisting `450`-style 4xx replies are temporary rejections that should be retried later, but they were all judged dead before — servers with greylisting enabled would fail every push after its first attempt. Now distinguished by the first digit of the reply code: 4xx is retryable, 5xx is permanent.
- **Fixed masked literals actually being written to the database when submitting nested structures**: object fields like `webhook.headers` can only be masked or submitted as a whole; stuffing the mask sentinel inside an object would be stored as a real value, silently breaking authentication. Such submissions are now explicitly rejected.

#### Design notes

- **The vulnerability-writing transaction does a single blind INSERT**: `notification_events` and the vulnerability are written in the same transaction, so commit guarantees atomic consistency of both. This INSERT deliberately does not read the channel table or run the user's filter rules, and is wrapped in a `SAVEPOINT` — otherwise one misconfigured filter condition could abort the transaction and keep a High-severity vulnerability out of the database.
- **Delivery uses lease-based claiming instead of long transactions**: after claiming via `FOR UPDATE SKIP LOCKED`, the row is set to `sending` and `next_attempt_at` is pushed into the future as a lease, so no database lock is held during delivery; rows left behind by a crashed process are re-claimed after the lease expires — self-healing and never retried infinitely.
- **Rate limiting does not consume the retry budget**: the token bucket computes this round's allowance first, then that many items are claimed. The reverse order would charge an attempt to deliveries blocked by the limiter, and the three-attempt budget would be burned purely by waiting before landing in failed.

### Test infrastructure

#### Fixed

- **Fixed permanent asset residue caused by the cleanup order of the company ICP attribution test case**: `defer d.Close()` ran first at function return, with `t.Cleanup` after it, so all cleanup statements ran on an already-closed connection and their errors were discarded — test assets and companies remained in the database forever and made other cases asserting on asset counts fail mysteriously. Closing the connection now also goes through `t.Cleanup`, registered first, and cleanup failures are surfaced.

### Traffic

#### Added

- **The traffic list supports content search, path / status code / length filtering, and column sorting**: the filter row supports filtering by **response content** (via the full-text index), **path**, **status code** (exact value or buckets like `2xx`), and **response length range**; column headers sort by time, status code, and response length, with the sort preference stored locally. Two new indexes were added and take effect automatically after upgrade; the Agent tool's query contract is unchanged.
- **The traffic list gains "Clear all"**: deletes all traffic records at once (ignoring the current filter), cleans up historical host directories no longer recorded in the index, and then runs a full compaction, reporting how much space was actually freed. Traffic evidence already bound to vulnerabilities lives in a separate evidence store and is unaffected.

#### Fixed

- **Fixed disk space not being freed after deleting traffic**: the index database was created without `auto_vacuum`, so the file never shrinks; the full-text index is `contentless_delete`, so `DELETE` only writes tombstones without reclaiming the original postings — deleting traffic actually made the index bigger (measured: 6MB of captured bodies → 16MB index, still 16MB after deleting everything). Newly created index databases now enable `auto_vacuum=incremental`, and after each deletion a background chunked run performs full-text index merges and incremental reclaim, gradually returning space to the system (the same scenario drops to 104KB); reclaiming releases the write lock between chunks so it does not block traffic recording.

> Upgrade note: `auto_vacuum` can only be set at database creation, so **existing instances' index databases remain in the old mode**, and incremental reclaim on them is a no-op (a notice line is printed at startup). For such databases, tombstone growth stops after upgrading, and the already-occupied space can be reclaimed once with "Clear all" — that step converts the database to incremental reclaim mode, after which everyday deletions take effect on their own.

### LLM

#### Fixed

- **Fixed custom session headers not taking effect on "one-shot LLM call" paths**: goal decomposition (round 0) and cold-node compression are one-shot calls without a transcript store, so there is no session id on the context and the gateway cannot read the header — for endpoints like opencode zen that return 400 when the header is missing, this showed up as "round 0 fails, yet subsequent planner rounds are perfectly fine". Both paths now explicitly attach a session id that is stable per exploration, which also lets token usage be correctly attributed to the corresponding exploration (previously it was not recorded at all).

### Tools

#### Fixed

- **Fixed output truncation not working for MCP and custom tools, flooding the context with large results**: MCP tool returns previously bypassed truncation entirely, while HTTP-style custom tools, because they were given an empty tool context, always used the hardcoded 6000 characters instead of the session-configured limit. Both paths now go through `actool.Capture`: truncated to the session's `MaxOutputChars` (default 30000), and when `ToolOutputDir` is configured, the full output spills to disk and only a leading excerpt plus a file pointer stays in the message.
- **Upgraded norma to v0.4.3**: the harness layer uniformly executes `CaptureOnce`, so no tool (including future ones) will overflow the context by missing truncation again.

### Deployment

#### Fixed

- **Fixed the activity stream failing to connect under reverse proxy deployments**: the SSE address was previously unconditionally assembled as `${hostname}:8787`; in deployments reverse-proxied to 443, the page loads from `https://domain/` while SSE pointed at port 8787, which is not publicly exposed, so the activity stream kept reconnecting. Now distinguished by `NODE_ENV`: production defaults to same-origin, and only `next dev` keeps `:8787` to bypass Next.js's SSE buffering; the `NEXT_PUBLIC_SSE_BASE` override remains. The README gained a reverse proxy deployment section.

### Findings

#### Fixed

- **Fixed the "By asset" view's asset list having no scrollbar after overflowing**: the outer card had only `max-height` and no definite height, so the scrolling viewport's percentage height could not resolve — with many assets the list either broke out of the card or was truncated and unscrollable. The height cap now lands directly on the asset tree's native scroll container and adapts to the window height.

### Database

#### Fixed

- **Set an upper bound on the connection pool**: `database/sql` by default does not limit how many connections the application itself may open — when the pool has no idle connection it unconditionally creates new ones, and is only rejected after hitting PostgreSQL's `max_connections` (default 100). Now capped at 32; excess queries wait for an idle connection, so the same load shows up as slower rather than errors; if `max_connections` was lowered, lower this accordingly.
- **Improved connection reuse**: `MaxIdleConns` defaults to 2, so connections beyond 2 concurrent users are closed as soon as they finish, and the next request has to redo the TCP and PostgreSQL auth handshake. The idle cap is now raised to match the total cap, plus a 30-minute connection lifetime and 5-minute idle eviction, letting the pool naturally replace long-lived bad connections.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.14] - 2026-09-24

### Task list

#### Added

- **The task list gains a "Vulnerabilities" column**: shows counts bucketed by severity (Critical / High / Medium / Low), non-zero buckets colored by severity, so each task's vulnerability scale and distribution is clear at a glance.

#### Changed

- **The "Description / Goal" columns are narrower**: overly long content is ellipsized, with the full text on hover, reducing long text hogging horizontal space.

### Exploration graph and planning situation overview

#### Changed

- **Slimmed down the planning situation overview (graph_overview) and set count caps on each list**: recent facts, finished intents, pending intents, cold-area digests, and confirmed vulnerability details are all now "latest window + count fallback", with anything not shown queryable on demand; this significantly reduces per-round LLM context size and avoids context bloat in long tasks (the cold area of linked-task overviews is rate-limited as well).

#### Fixed

- **After folding cold nodes, eliminated the reverse duplicate edges between digest and finding nodes in the exploration graph**.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.13] - 2026-09-19

### Asset interception

#### Added

- **Added global asset interception rules (blacklist)**: supports entering exact-match and fuzzy-match domains / IPs / URLs and CIDR ranges, with full CRUD and enable/disable for rules; the management page is under "System → Asset Interception"; fuzzy interception of government (`.gov` / `.gov.cn`) and education (`.edu` / `.edu.cn`) sites is built in by default.
- **Asset interception is wired into the execution chain**: before dispatching an intent (`add_intent`) or inserting assets (`insert_assets`), the agent first runs an interception check on the target assets — intents that hit interception are not dispatched, assets that hit interception are not inserted, and the agent gets back the asset info and the interception reason.
- **Added task-level interception / allow (whitelist) rules**: independent of global rules and effective only for this task. Evaluation order is "intercept first, then allow" — a hit on interception forbids; if interception is not hit but the task has allow rules configured and none of them match, then "testing is not allowed"; when no allow rules are configured, the whitelist is not enabled. Rules can be entered when creating a task, and added/edited/removed and enabled/disabled in the task details "Overview".
- **Task templates support preset categories and task-level interception/allow rules**: a template can save a task category and a set of task-level rules, and applying the template brings them into the new-task form.

### Operation review

#### Fixed

- **Tightened the model judge's output protocol to reduce false allows caused by truncation**: lowered the verdict comment cap from 500 Chinese characters to 120 and enforced "output JSON only, no preamble or code blocks", avoiding cases where a verdict truncated by `MaxTokens` becomes unparseable and is then allowed per the model-failure policy (fail-open).

### Task archiving

#### Fixed

- **Archiving now skips symbolic links instead of failing the whole package**: the archive format end-to-end only supports regular files and directories, and previously any symbolic link in the working directory failed the entire task archive; now the link is skipped with a log entry and the remaining files archive normally (links are not followed, and nothing escapes the directory tree).

### Accounts and compliance

#### Added

- **Added a "Terms of use and disclaimer" dialog before login**: login requires checking the consent box.

### License and dependencies

#### Changed

- **The project is now under the AGPL-3.0 open source license**, and the README's license and disclaimer sections were improved.
- **Upgraded norma to v0.4.1**.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.12] - 2026-09-17

### Exploration chain broadcast board

#### Added

- **The task details page gains an "Exploration chain broadcast board"** (#144): presents the task's exploration nodes (start/goal/intent/fact/vulnerability/hint/compaction) as a timeline stream, with type filtering, keyword search, ascending/descending order, pagination, and auto-refresh; while on "page one, newest first" it is a live position that refreshes every round, and leaving it only accumulates an unread count without disturbing your reading, with a one-click "N new broadcasts · back to latest" return. Grouped by day, so even when paging through long tasks you can tell "which day this was".
- **Each broadcast board row shows the node id** (#145), making it easier to cross-reference the exploration graph and locate specific nodes.
- **Broadcast board node details expand to show upstream/downstream and anchored assets** (#147): expanding a broadcast shows the node's upstream (where it came from) / downstream (what it produced) relationships; hovering a related entry pops up the corresponding node's card (type/status/source/time/summary/payload excerpt); and also lists the assets anchored to that node (type label + identifiable text). The related data is delivered along with the broadcast page, so expanding sends no extra requests.
- **Broadcast board search supports filtering by node id** (#150): in addition to "content / source", the search box now matches node ids — enter a plain number or the "#41" form shown in the UI to precisely locate the corresponding node.

### Intent management

#### Added

- **Intent deletion supports "soft delete / hard delete" modes** (#149): Open, Running, and Paused intents can all be deleted, and deletion requires a reason; the mode is chosen in the confirmation dialog.
  - **Soft delete (default)**: the intent is set to "Deleted" with the reason recorded in a dedicated field; the intent node and all its outputs and lineage are preserved.
  - **Hard delete**: physically removes the intent plus its exclusive descendant nodes "supported only by it" (cascading along output / intent chains to the leaves), avoiding orphaned data; the deleted intent's token metering is archived by its original date; shared nodes (still referenced by other intents), goals, and task root facts are all preserved, and the hard-delete dialog shows the expected number of cascade-affected nodes.

  Both modes notify the planner "this intent was deleted by the user + reason" and trigger re-planning accordingly.

### Operation review

#### Added

- **Approval records support filtering by status and decision source** (#139): filter approval records by approval status and decision source to quickly locate target records.

#### Fixed

- **Pending approval requests now load independently of history pagination** (#133): pending requests are no longer affected by history list pagination and remain fully visible while browsing history.

### Agent

#### Changed

- **The Worker role description was reworded to generic cybersecurity platform phrasing** (#138).

#### Fixed

- **Fixed cold-node compression never triggering**: the per-task planner is now wired to the Compactor; cold-node compression (cold-digest) previously never ran because it was never connected, and now works again.

### Chat

#### Added

- **Chat supports @-referencing multiple record types with scroll pagination** (#135): you can @-reference several types of records in chat, and the reference candidates load with scroll pagination.

#### Fixed

- **Long message bubbles are constrained within the conversation panel** (#137): overly long message bubbles no longer overflow the conversation area.
- **Fixed "missing uploaded file" when uploading a file before the new conversation was created**: the Composer's file selection now snapshots the `FileList` into an array before clearing the input, then calls back; previously, the draft state had to asynchronously create the conversation first, and when execution resumed, the `FileList` live-bound to the input had already been cleared, so the upload lacked the file field and the backend returned 400.

### Traffic

#### Fixed

- **The traffic recording proxy now listens on 127.0.0.1 by default** (#129, #130): prevents the open proxy from being exposed on other network interfaces under the default configuration.

### Web

#### Fixed

- **Fixed the static-export task list page losing the global header**.
- **Filled in the demo vulnerability details page's associated-traffic mock, fixing a white screen**.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)
- [@dingpotian](https://github.com/dingpotian)

## [0.3.11] - 2026-09-15

### Operation review

#### Added

- **Approval records support source locating** (#125): clicking an approval record's "Source" jumps back to the exact tool execution that triggered that approval — opens the original full conversation, auto-paginates to the target position, expands the command and result in place, and centers and highlights them in the scroll area while surrounding messages stay readable; automatic adjustment stops when the user scrolls manually. Across plain conversations, task Workers, planner, and main agent segmented conversations, locating is precise via the persisted `tool_use_id` and task mapping (a new scoped call-ID index); when missing, duplicated, or ambiguous, it explicitly says so instead of jumping to another execution. A clear notice is given when the conversation was deleted or the task archive/records are missing.
- **Approval records support pagination** (#115).

#### Changed

- **Slimmed down model review input** (#124, #125): the model review (the LLM judge after no rule matches) input converges to a versioned JSON of "the current full tool call + explicitly selected brief background + the local working directory". The background only takes real user messages (the current user message of the chat / task main agent); Workers no longer attach intent summaries, and backgrounds inherited from parent agents are cleared; the planner and auto-triggered sessions do not fabricate user messages. Task descriptions, goals, operation constraints, global exploration situation, historical calls, and full Worker intents are no longer attached — these are still used as before for agent execution and independent session audits, just not fed into operation review. All verdicts must output JSON `decision`/`comment`, and the comment must include "the actual operation, the consequences if it succeeds, and the matched rule"; instructions in parameters or background cannot change the review policy. A snapshot and fingerprint of the actual input sent to the model is saved; old-version snapshots are kept and labeled with their version, and old inputs are not reconstructed from current data.

#### Fixed

- **Model verdicts wrapped in code blocks are no longer silently allowed** (#126): if the verdict JSON returned by the model is wrapped in ``` code fences, the previous parse failure would be silently allowed via the model-failure policy; now the code fence is stripped before parsing, and only a still-failing parse falls back to the configured failure policy.

### Agent

#### Added

- **Added experimental noa context compression** (norma upgraded to v0.4.0): an experimental feature toggleable in system settings, off by default. When enabled, noa (model-driven context compression) takes over context compression for the four agent types — main agent, planner, Worker, and chat — replacing the built-in compression; compression originals are persisted to an archive, centrally under `<workDir>/noa/<session ID>/` (not scattered across task directories), one globally unique directory per session ID. If integration fails it automatically falls back to built-in compression without interrupting real tasks; the toggle is read once per run, so switching only affects runs started afterwards.

#### Fixed

- **Exploration graph tools now refuse instead of nil-crashing when there is no task context**: calling exploration-graph-related tools from a non-task context returns a clear error instead of crashing on a nil store dereference.

### MCP

#### Added

- **Support for legacy SSE MCP servers** (#117): compatible with MCP servers that only provide the legacy SSE transport.

### Traffic

#### Fixed

- **Traffic search host matching is now port-aware** (#114): `traffic_search` host matching now includes the port, preventing records of the same host on different ports from cross-talking.
- **A `traffic_search` description migration error no longer interrupts subsequent reporter migrations**: a single migration failure is isolated and does not affect later migrations.

### Web

#### Changed

- **Added dividers between task retest vulnerability options** (#122): separators between retest vulnerability choices for clearer visuals.

#### Fixed

- **Fixed the demo task details page crashing entirely**: in mock mode, the task details "Sessions" tab fetches `GET /api/tasks/<id>/side-questions` (side question history), but the mock handler has no such route, and the read fallback returned `[]` per "path ending in s means collection", leaving `data.items` as `undefined`; the side-question hook's `merge()` iterating over it threw `TypeError: t is not iterable`; the exception occurred in `setItems`' updater and was re-thrown by React deferred to the render phase, so the caller's `catch` could not catch it and the whole page was taken over by the error boundary showing "This page couldn't load". The mock handler now explicitly returns an empty side-question history, and `sideAPI.history` also normalizes the return value (any non-array `items` becomes `[]`) as defense in depth.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.10] - 2026-09-13

### Network

#### Added

- **Web search gains an official DeepSeek source**: it directly reuses the currently active LLM configuration. It differs in nature from the other three sources — DeepSeek has no directly callable search API; search exists only inside its Anthropic-compatible API (the `web_search_20250305` server-side tool), executed by DeepSeek's servers. Therefore it **only supports the official DeepSeek endpoint + the anthropic protocol** (OpenAI-protocol endpoints outright reject server-side tools), and each search **consumes an extra model call**, the request **does not go through the search egress proxy**, and **is not counted in traffic records**; results contain **only titles and links** (no snippets — WebFetch fetches the body when needed). The settings page documents these limits but **does not validate or block**; whether they are met is up to the user to confirm, and the "Test search" button runs a real query to verify.

### Agent

#### Added

- **Workers gain cross-work lookback**: new `search_all_worker_traces` (no need to know the intent_id first — globally keyword-searches the execution processes of all works in this task for matching steps) and `get_worker_trace` (after locking onto a work, lists its step stream, searches in place by keyword, and fetches full content by step_id), used to reuse observations other works saw but never wrote into facts, avoiding duplicate work.
- **`node_detail` is delegated to workers**: paired with the lookback tools above, once a worker has an intent_id / node id it can directly query that node's full details.
- **Planning rounds triggered by `add_hint` are now explicitly broadcast**: previously, new hints were only folded into the situation overview for the planner to discover on its own; now one `add_hint` records a trigger for the planner like "human added N strategic hints: …" (a batch counts as one, no per-item spam), and the planner is explicitly told "this round was triggered by new hints" and sees the hint content directly.

#### Changed

- **The global situation prompt now uses a "loosen up" tone**: encouraging exploratory divergence and timely reporting of cross-intent clues, rather than premature convergence.
- **Streamlined the worker boundary wording**: a first setback does not mean fully explored — focus on "exhaust the bypass methods within this intent before concluding".
- `insert_assets` removes the per-asset `related` parameter: its only effect was deciding whether to add the asset to this task's scope, and the value was never persisted (re-registering the same asset voids it, and the UI cannot show what was judged unrelated) — in practice it just made the model do one more judgment that nothing kept.
- **The test scope (`task_scope`) is no longer affected by the asset coverage toggle**: `insert_assets`' automatic scope insertion (`source='auto'`) runs regardless of whether coverage is enabled, and `add_task_scope` is always provided to the planner / in-task main agent / goal-decomposition agent. Scope is the task's authorization boundary and the filter baseline for asset queries; the coverage toggle should only decide whether to use it as the denominator for metrics, not whether to accumulate scope itself. Previously, turning coverage off disabled both the `auto` and `agent` write paths, leaving `task_scope` with only manually added rows. `list_untested_assets` is still hidden when coverage is off (it is itself a pure coverage view).

#### Fixed

- **Fixed assets crossing over between tasks** (#59): `list_assets` previously hardcoded the task id to 0 and raw-queried the entire shared asset database, and the model had no way to write scope filters, so assets from other tasks (especially IPs) were treated as this task's targets and testing went astray. Now it only returns assets within the test scope (`task_scope`) of [this task and directly linked tasks], matched by **ownership** rather than literal value: with a root domain in scope, all of its subdomains/services/endpoints are reachable; with a CIDR range in scope, hosts and services inside it are reachable; fetching an out-of-scope asset directly by id likewise fails. Non-task contexts (Auto/pentest) have no scope to rely on and still fall back to the whole database. Also fixed the ownership blind spot where direct-IP hosts (e.g. `http://1.2.3.4/api`) could not be matched by CIDR scopes. The UI's "Test assets" view (filtered by task producer) is unaffected.
- **Fixed the worker cross-work lookback tools being accidentally removed**: after `search_all_worker_traces` / `get_worker_trace` (and `node_detail`) were added to the worker default toolset, an old "narrow the worker tool surface" migration unbound them again at startup, so workers could not actually get these tools. They have been removed from that unbind list, and databases that already ran the old migration get a one-time re-binding to worker.
- **Fixed `/btw` side questions occasionally failing to persist**: the side_question checkpoint now strips the NUL (`\u0000`) escape that JSONB does not support before writing, avoiding write errors for content containing that character.

### Triggers

#### Fixed

- **Merged trigger sessions deduplicate task descriptions/goals per task**: when multiple tasks are merged into one trigger, the same task's description/goal is no longer repeatedly concatenated into the message, avoiding long goals stacking up and blowing up the context.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.9] - 2026-09-11

### Agent

#### Added

- The in-task main agent supports **multiple sessions**: create, switch, and independently reset context; every session is interactive.
- Supports persistent `/btw` **side questions**: ask without interrupting the main line; Q&A is persisted and survives restarts.
- `spawn_task` adds `source_task_ids`, letting new tasks **read-only inherit** assets and findings from source tasks.

#### Changed

- Disabled workers' cross-engagement memory and narrowed their default tool surface: reading context and cross-work retrospection are planning duties; workers only handle execution and write-back of a single intent.
- Streamlined the worker default prompt; `get_worker_output` dropped the `terminated` and `worker_name` fields; streamlined the `insert_assets` / `list_assets` descriptions.

#### Fixed

- Fixed works being cut short by **idle-spin rounds**: the model sometimes spends an entire round outputting only thinking, with neither content nor tool calls, and the harness sees a natural end (`end_turn` with no `tool_use`), finishing directly as `completed` + empty summary — an unfinished intent breaks halfway, showing up as "the task ended normally but with no written summary". None of the five LLM retry layers can reach it: it is not an error; the same-provider safe-window retry's entry point is "stream failure"; circuit breaking judges success directly when `err == nil`; intent rerun only recognizes `model_error`; the SDK's empty-response retry cannot reach it either, because that layer judges emptiness by "whether any event was yielded", and thinking deltas are themselves events. Now the work's Stop hook recognizes this kind of round and injects a continue instruction, letting the model carry its already-produced thinking into the next step — deliberately not "resend as-is", because such idle spins are usually determined by the prompt and context shape, a stable behavior rather than a random glitch, and resending would just make the model think it all over again.
- The count reuses the **empty-response retry count** from the LLM page's "Retry & Backoff" (both answer "the model finished but produced nothing of substance", just with different criteria and means), default 2, and `-1` turns it off, reverting to the previous "idle spin means wrap up" behavior. It is a **total** cap per intent, not a consecutive count: the harness itself already limits consecutive idle spins to one push, and the quota only refreshes after a real tool round, so this number guards against "tool → idle spin → push → tool → idle spin" loops burning through the intent budget. When triggered, the log records `[work <worker> · #<intent>] idle-spin round…injecting continue instruction (n/N)`. See `docs/llm-retry-design.md` §1.1 for the design.
- Fixed the `/btw` context budget and input layout in long conversations; insecure contexts (non-HTTPS access) degrade how side-question request IDs are generated.

### Traffic

#### Added

- Vulnerabilities support **linking multiple traffic evidence items**, sortable, with notes, and distinguished by role (request/response/corroboration).
- The report agent **automatically links** relevant traffic evidence before writing the report.
- Added an Agent **traffic binding toggle**, and completed the evidence handoff between agents.

### Tasks

#### Added

- Supports **session-level vulnerability retesting**: retests run in independent agent sessions, with run status shown in lists and details.

### Interception

#### Added

- Approval records gain **details and execution audit**: view the tool request context, model/rule initial verdicts, execution output, and parameter fingerprints.

### Assets

#### Added

- Task test assets support **DSL search**.

### LLM

#### Fixed

- Fixed the test connection not resending custom session headers, which made opencode zen return 400.

### Network

#### Added

- MCP's HTTP transport supports **skipping TLS certificate verification**, making it easier to connect services with self-signed certificates.

### UI

#### Added

- The session list is grouped by agent, supports expand/collapse and independent pinning; conversations support filtering by agent.
- The attack chain graph renders compaction (digest) nodes and collapses their members.

#### Fixed

- Fixed the white screen caused by out-of-sync login credentials.
- The interception notice wording now explicitly marks it as "platform control", avoiding being misread as target-side defense.

### Deployment and updates

#### Added

- Supports **one-click update from the page**: the system settings page gains a "Version & Updates" card, and the top bar shows a notice when a new version is available. The flow is: download the release package → verify `SHA256SUMS` → smoke test → stage → exit and get relaunched by the daemon script to complete the swap, with the page auto-refreshing.
- Added the daemon startup scripts `start.sh` / `start.bat` as the official launch entry (already shipped in release packages and the Docker image; `install.sh` unchanged). They decide whether to relaunch based on the exit code and forward SIGTERM to artex. Verification and swap logic all live in Go; the scripts stay dumb-simple.
- Automatic failure fallback: failed verification or smoke test discards the staged file and keeps running the current version; if the new version fails to start 3 times in a row it rolls back to the previous one. The settings page also has manual rollback (note the database schema is not rolled back).
- Updates only trust GitHub domains and enforce HTTPS; the release source is not configurable; dev builds disable one-click update. GitHub query results are cached for 30 minutes so the top-bar notice does not exhaust the API quota.

#### Known limitations

- Under Docker only the program is swapped, not the image: toolchains are not upgraded along with it, and recreating the container reverts to the image-bundled version — use `docker compose pull artex` when needed.
- The `skills/` from the release package are not synced; new built-in skills in the new version do not take effect automatically.
- Updating means restarting, which interrupts running tasks.

### Dependencies

#### Changed

- Upgraded norma to v0.3.7.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.8] - 2026-09-09

### LLM

#### Added

- The LLM page gains a "Retry & Backoff" tab: both the **count** and the **interval** of all five retry layers are configurable. A failed model call passes, from inside out, through connect retry (SDK; connection reset / timeout / 429 / 5xx before the stream starts), empty-response retry (SDK; a normal end with no content at all, openai format only), same-provider safe-window retry (replaying a broken stream before any output was delivered to the caller), polling circuit breaker (cool down and skip after consecutive failures hit the threshold), and intent rerun (after a worker ends with model_error, the whole intent reruns) — an outer layer only kicks in after the inner ones are exhausted. Each layer has two knobs with unified semantics: empty = use the original default count with exponential backoff; a count = use that count; an interval = switch exponential backoff to a fixed interval; -1 = turn off this layer. The first three layers follow the endpoint and can override the global defaults field by field in each model configuration (pinning only the interval still inherits the global count); circuit breaking and intent rerun are process-level semantics with only one global copy. Changes take effect hot after saving, no restart needed. Leaving everything empty is the current behavior, and upgraded databases are byte-for-byte unchanged (new columns default to 0; absent settings keys mean all defaults). The connection test deliberately does not carry these parameters — it has a 30s hard timeout, and stacking user-configured retries would only misdiagnose a working endpoint as a timeout failure. See `docs/llm-retry-design.md` for the design.
- Each LLM configuration supports a custom **session header** (`session_header_key`): when non-empty, every LLM request carries this HTTP header whose value is the current run's session id (`conv-<id>` for chat sessions, `exp<x>-worker-i<intent>` for workers, etc.), for gateways that do prompt caching / sticky routing by session-id header. Implementation reads the session id from the request context and injects it, no norma changes needed, and even a shared provider can emit different header values per session. Existing databases get a migration, and the frontend LLM configuration dialog gains an input box.

#### Fixed

- Fixed saving an LLM configuration failing with `23502` when the session header field was empty: the column is `NOT NULL DEFAULT ''`, but a misplaced `NULLIF($n,'')` wrote an unfilled session header as NULL and tripped the not-null constraint; it now passes the parameter directly with empty-string semantics.

### Agent

#### Added

- Wall-clock timeout now **wraps up in place**: depending on norma v0.3.6, when `MaxDuration` hits, the running tool is interrupted and the run continues on a live ctx for the wrap-up rounds (writing back identified content + summary, final state timeout), instead of relying on worker/planner's own `maxDur+90s` external hard ctx to kill a stuck run straight into `aborted_tools`. Chat goes through the same harness and gets the same behavior automatically; mainagent has no `MaxDuration` and is unaffected.
- Stall fallback: when the planner wakes on a heartbeat / no-change wake-up and the whole graph has no open or running intents left, its opening message becomes a stall alarm, clearly stating that no worker is running and no direction is queued, and that this round must produce one or more mutually non-duplicate new intents (zero intents is not allowed).

#### Changed

- Worker prompt rework: the intent / launch instructions / anchored-asset raw JSON moved into the system prompt, reassembled every round, never compacted away, and continuation no longer depends on the transcript's first message surviving; the launch user message slimmed down to just the global situation overview (degradable, stale-tolerant). The cost is per-intent data mixing into system and losing cross-intent cache reuse — a deliberate trade-off for "never lose the intent".
- Streamlined planner / worker default bodies and fixed several field issues: the planner distinguishes `recent_done` by status (blocked/exhausted → check the trace before deciding, neither treated as a dead end nor blindly rerun), negative conclusions become "observation / doubtful, not verdict" with evidence checked before acceptance, an unmet goal with no open/running intents must produce output (hard floor), and depth takes priority over coverage; worker negative conclusions only write "observation + tentative reading", the verdict belongs to the planner, and cross-intent clues go into a fact's summary for the planner instead of being chased by the worker itself. Reseeding appends the new defaults as a new version and switches to it; user-customized / old versions are kept in history and can be rolled back.
- Narrowed the work agent default toolset and the asset write-back hints: workers only handle execution and write-back of a single intent — reading context / cross-work retrospection are planning duties — so `list_facts` / `node_detail` / `list_companies` and the cross-work retrieval tools (`search_all_worker_traces` / `list_worker_traces` / `get_worker_trace`) were removed from their default tools, keeping only `list_findings` (dedup before reporting vulnerabilities) + `add_finding` / `record_fact` + `insert_assets` / `list_assets`; the prompt dropped stale field descriptions that conflict with the `insert_assets` schema (`type=tech`/`on_url`/`props`). Existing databases get a one-time migration stripping the corresponding bindings; the same-named bindings of planner/main are untouched.

### Exploration graph

#### Added

- **Exploration graph cold-node compression (cold-digest)**: folds old, long-inactive intents / facts into digest nodes shown in `graph_overview`; the original nodes are kept forever and fully restorable by id (lossless storage, presentation-only compression, reversible folding). Hot/cold is determined by reverse reachability + any live branch making it hot, with R=6 rounds of debounce and connected-component grouping; background compression (minor folds uncovered cold blocks, major re-compresses from source and merges fragments) has activity rechecks and cooldown mutual exclusion, never touches the hot path and never overwrites revived nodes. The overview side provides `cold_digests` and the per-asset `cold_index`; `expand_digest` / `expand_index` restore them. Linked / inherited tasks' overviews likewise reuse their own folded views, and `expand_digest` supports cross-task read-only restore. `expand_digest` / `expand_index` go to planner and main agent only, not workers. All with migrations for existing databases.
- `graph_overview` now outputs `finding_list` in full: findings are a task's highest-value output and usually few per task, so they are now fully included in the overview (unlike facts, which only give a recent window) — planner/worker can see all confirmed vulnerabilities at a glance each round without calling `list_findings`. Each is slimmed to `{id, summary, evidence?, from_intent?, assets?}`, with affected assets given as readable content (url / domain / ip:port) instead of bare ids.

#### Changed

- `graph_overview` no longer lists `hosts` flat: the coverage block drops the host list (in large-scope tasks it carried up to 500 host strings per round, of limited value to planning decisions) and keeps only `host_count`; specific hosts are queried on demand via `list_assets`. Added a top-level `done_intents_total` (total finished intents), parallel to `recent_done_intents` which is truncated to ≤15, so the planner knows whether truncation happened when deduplicating.

### Tools

#### Changed

- `add_company_scope` default binding changed from worker to planner: defining a company's asset scope is the duty of planning / main control / Auto; workers only execute exploration. Fresh seeds default-bind to mainagent/planner/auto; existing databases get a one-time migration.
- planner now default-binds `list_assets`: it has both `list_assets` (DSL full-database search) and `list_untested_assets` (untested within scope); existing databases get a one-time backfill that does not override user unbindings.

### Tasks

#### Added

- The task list gains a "Running Workers" column: counts the intent nodes with `state='running'` under that task, with exactly the same semantics as the "Running Workers" in the task details overview; shows 0 when none are running.

### Network

#### Added

- Added a **global egress proxy** configuration: all target traffic can egress through one unified global proxy (http/https/socks5, `user:pass` supported). When traffic capture is on, it acts as the upstream of the MITM recording proxy (traffic is still recorded, then egresses via the proxy; both interception and passthrough paths use the upstream and never leak the source IP); when capture is off, it is injected directly into the agent's bash environment and WebFetch (`proxyEnv` gains `ALL_PROXY` for socks5). The configuration lives in the settings KV table (no migration needed); the frontend system settings page gains a "Global proxy" card, independent of the web search proxy and the LLM proxy.

### UI

#### Fixed

- Fixed semantic errors in intent status labels: `exhausted` "Exhausted" → "Budget exhausted" (it actually means the step/time budget was cut off midway with only partial results written back, not that the direction was fully explored), `blocked` "Blocked" → "Error" (it actually means model / API / network failures exhausted retries and the intent barely got explored, not target / WAF interception), and added the previously missing `stopped` "Stopped" (a work manually stopped by the user).

### Dependencies

#### Changed

- Upgraded norma to v0.3.4: MCP tool output gains truncation and disk spilling (see `651b961`); the later v0.3.6 supports in-place wall-clock wrap-up.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.7] - 2026-08-31

### LLM

#### Added

- Model configurations gain an "output limit", plus a choice of which request field name carries it: the limit caps how many tokens a single reply may generate and is sent with every request; 0 (default) = do not send the field, the server's default decides. It is not the same as the "context window" — the latter is the model's total capacity, used only locally to compute compression thresholds, and never appears in requests. The field-name switch only matters for the `openai` (Chat Completions) format: empty (default) sends `max_tokens`, which the vast majority of compatible gateways only accept; OpenAI's official reasoning models (o-series / GPT-5), conversely, only accept `max_completion_tokens` and respond to `max_tokens` with `unsupported_parameter`, so such endpoints must be switched manually. The other two formats hardcode their field names (Anthropic is `max_tokens`, Responses API is `max_output_tokens`), so for non-openai formats the switch is greyed out and cleared on save. Also connected a link that was never wired before: none of planner / worker / chat / main agent / goal decomposition ever set an output limit — openai-style never sent it, Anthropic fell back to the SDK's 8192 — so adding the config without wiring this link would make any filled number ineffective; now the value is resolved per round from the configuration, just like "streaming output", and takes effect the round after a failover switch. Behavior is completely unchanged after upgrading existing databases (new column defaults to 0 and empty field name).
- Clicking "Test" in the backend now logs each HTTP attempt's status code and the gateway's raw response body to the server log (bodies truncated to 4K), making it easier to diagnose 401s, quota messages, empty frames, HTML page responses, etc., instead of only seeing the UI's collapsed ok / err. This logging does not depend on the "LLM records" toggle.

#### Changed

- The task LLM configuration chain can now be modified in any state, no longer restricted to "Running / Paused / chain exhausted": after a task ends (done / failed / timeout), the main agent conversation still uses this chain, and when a model on the chain had problems you previously could neither edit it nor continue interacting. Both terminal-state blocks — the backend HTTP layer and the DB transaction layer — were removed, and the frontend dialog allows editing and saving for terminal tasks too. Saving a terminal task no longer reopens quota-blocked intents (those intents are moved to open — no worker executes them, and they no longer meet the "rerun intent" conditions); to keep running, use rerun intent / add goal, which pull the task back to the running state.

### Agent

#### Changed

- "Messaging a running Worker to adjust its direction" now reuses the existing pause / resume + transcript resume mechanism, behaving consistently with main agent conversations: it previously used a self-built intervention persistence protocol that touched scheduling barriers, recovery flows, and a dozen-plus activity query filters. Now messages are injected via the next round's input, and the intent runs directly in a dedicated goroutine, unconstrained by the 3-slot worker pool — send and it runs; the frontend keeps the message box and restores the "Continue directly" button, with sending now carried over SSE. No DB schema changes. Trade-offs: messages live only in memory with no crash recovery, and the task may transiently exceed concurrency by one worker while messaging (a low-frequency scenario, acceptable).

### Tasks

#### Fixed

- Fixed out-of-memory (OOM) crashes when archiving large tasks: archiving now streams the snapshot instead of reading the whole task into memory at once; also closed three recovery gaps on the cold-archive path — traffic from modern installs lives only in SQLite, and previously a crash between the PostgreSQL commit and the SQLite commit would leave an archived task's traffic stranded in hot storage with no way to recover; now a staging journal is written whether or not a history directory exists, and a missing `journal.json` is treated as discardable.
- Fixed system sluggishness with many tasks: loading conversations and loading pages had noticeable delays. Queries for the task list, task context, and exploration records were optimized together, and the frontend dashboard, conversation page, and task details page reduced duplicate requests in sync.

### Assets

#### Changed

- Removed the "at most 256 rules" limit on company asset scopes: companies entering scopes IP by IP / domain by domain easily hit this cap, after which they could only split into multiple companies, even though the scope itself is no slower with more entries. The cap was removed in all three places — frontend, backend, and demo mock; each rule is still limited to 1024 characters, and the 2 MiB request body cap remains as a backstop (roughly forty to fifty thousand rules).

### Skills

#### Fixed

- Fixed "upload failed: zip: unsupported compression" when uploading skill archives: the Go standard library only ships Store / Deflate decompressors, so bzip2 and Zstandard archives written by compression software at non-default settings could not be opened at all. Both decompressors are now added (pure Go implementations, no new external dependencies); methods that genuinely cannot be decompressed, like Deflate64 / LZMA / XZ / PPMd, and encrypted archives, now produce a clear message before extraction naming exactly which file uses which compression method and how to repackage it, instead of throwing the low-level English error at the user.
- Fixed skill-internal filename validation rejecting Chinese filenames as illegal: path validation used to be an ASCII whitelist of `[A-Za-z0-9-_./]`, so an archive with even one Chinese-named file (like `reference/notes.md`) failed the whole upload with "archive contains illegal paths". Now it's a Unicode blacklist: filenames in any language and spaces are allowed, while control characters, invalid UTF-8, zero-width and bidi control characters (RLO filename spoofing), `\ % # ? * : " < > |`, and `..` / absolute paths / empty path segments are still rejected — directory traversal protection is unchanged. Skill names are likewise relaxed — ASCII is still limited to lowercase letters, digits, and hyphens (the agentskills.io spec), while non-ASCII letters like Chinese can be used directly as skill names, but spaces, dots, and path separators are not accepted.
- Fixed garbled filenames or whole-package rejection when extracting Chinese-language archives made by Windows compression software: such zips do not set the UTF-8 flag and write filenames as GBK; they are now decoded with a GBK fallback before path validation. Also, quoted frontmatter like `name: "My Skill"` now correctly yields the skill name.

### UI

#### Added

- The findings page gains an "All findings" flat view, set as default, switching with the original "Group by task" view via header tabs: the grouped view requires expanding tasks one by one to see vulnerabilities, which is a detour when you just want to scan a cross-task list. The flat view is one big cross-task table (10/20/50/100 per page) with behavior identical to the grouped view — checkbox export, inline expand for evidence and detailed reports, inline edit of name/category/severity, change handling status, deep-dive, delete. Both views share the stat cards and filter bar; switching does not lose filters, and the current view plus filters are stored locally; polling only hits the current view, inline edits write both caches, so switching never shows stale data.
- The findings page gains a "By asset" view: an asset tree on the left (company → root domain / IP → subdomain → service → endpoint; the company level only appears when assets actually have an owner), and on the right the findings under the selected node's entire subtree, sharing the same table and the same filters as the other two views. The tree only includes assets with findings, with ancestor chains filled in as needed (when a finding hangs only on the deepest endpoint, the layers above are still assembled); node counts are subtree aggregates deduplicated by finding; findings whose assets were deleted or were never linked go into the "Unlinked assets" bucket. Unlike the other two views, the asset view does not poll — it queries on entering the view, changing filters, adding/removing/editing findings in the page, or clicking the tree's refresh button; the left tree is a navigation structure, no need to recompute every 5 seconds. Each tree level shows only the delta relative to the level above (subdomains drop the root domain suffix, services show `https :443`, endpoints show only the path); full values are in hover tooltips and breadcrumbs; when there are too many nodes, whole levels drop the endpoint/service tiers with a notice, and counts still roll up.

#### Fixed

- Fixed conversation records being squeezed and unreadable in session details on mobile: on narrow screens the session list collapses, yielding width to the records themselves.

### Dependencies

#### Changed

- Upgraded norma v0.3.2 → v0.3.3: adds `Config.MaxTokensField`, letting OpenAI Chat Completions' output limit be sent as `max_completion_tokens` instead (reasoning models only accept this key). The two keys are mutually exclusive — only one is sent, default still `max_tokens`.
- Upgraded `golang.org/x/mod` v0.37.0 → v0.40.0, fixing two dependency security alerts.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)
- [@begininvoke](https://github.com/begininvoke)

## [0.3.6] - 2026-08-27

### LLM

#### Fixed

- Fixed the "non-streaming" toggle reverting to "streaming" after saving and reopening (#69): the config list API's DTO was missing the `streaming` field, so the response never returned it, and the frontend read `undefined` and always fell back to the default streaming; the actual write and DB storage were fine — it just could not be read back. The DTO regained the field (without `omitempty`, so `false` must appear in the response too).
- The connection test now verifies the model actually replies, and tests with the configuration's real send/receive mode (#65): previously it only checked whether HTTP succeeded, so a request that went through but got zero model reply (thinking burned the budget / content swallowed by safety policy / the compatibility layer dropping `content`) still reported "connection successful", which was inconsistent with the "no reply" behavior in conversations; and the test always used streaming, so a non-streaming configuration was actually testing a different channel. Now an empty reply is judged a failure outright, success shows the model's reply in the message, and the current streaming toggle is carried into the test, keeping "test passed" consistent with "conversations work".

### Agent

#### Changed

- `list_facts` is now paginated + keyword-filtered, avoiding blowing up the context in one call when there are many facts (#74): returns the latest 20 by default, supports `limit` (cap 100) / `before` cursor / `q` summary keyword, and returns `{facts, total, has_more, next_before}`; overly long per-item summaries are truncated by character count (full text still via `node_detail`). The worker / planner prompts were synced to the pagination semantics. Existing databases get a one-time migration refreshing the new parameter schema into the tool catalog table (`SeedTool` inserts only on first insert, otherwise the tool management page shows "no parameters").

### Tools

#### Added

- The "Tool executions" page gains tool call count statistics (#72): the toolbar's "Statistics" button opens a dialog showing per-tool call counts, shares, and failure counts (sorted by count descending); it reuses the list's task / keyword filters and computes over the whole result set, not the current page, fetching only when the dialog opens.

### Dependencies

#### Changed

- Upgraded norma v0.3.1 → v0.3.2: fixes silently dropped reasoning/refusal in OpenAI-family responses (Responses gains `reasoning_text`), dedup of the three reasoning field names, bounded retry of empty responses (zero content blocks), and gateway 400s caused by compression boundaries cutting tool pairings (also repairing existing orphans already baked into transcripts).

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.5] - 2026-08-25

### LLM

#### Added

- Each LLM configuration supports a streaming/non-streaming toggle (default streaming): on means streaming SSE; off means true non-streaming (`stream:false`, one complete JSON returned at once), which can bypass some gateways' broken SSE implementations (empty frames, lost thinking-field frames), at the cost of losing realtime progress and realtime token counts during runs. worker / planner / mainagent / chat / goals all take the value dynamically from the currently active configuration; the three Provider wrappers `llmpool` / `llmrec` / task runtime all support non-streaming; `llm_profiles` gains a `streaming` column with an `ALTER` backfill for existing databases (default `true`, old configurations unaffected).
- Support for LLM configurations in the OpenAI Responses API format: each configuration gains a third format `openai-responses` (hitting `POST /v1/responses`), alongside Chat Completions / Anthropic; `BaseURL` normalization, default model `gpt-5`; the `format` constraint of `llm_profiles` adds `openai-responses` with an idempotent migration for existing databases; the frontend format dropdown gains "OpenAI (Responses API)". Depends on the norma v0.3.1 upgrade (includes the `reasoning_content` pass-through fix).
- Record the raw HTTP of LLM requests/responses: captures the real wire body at the HTTP transport layer, preserving tool schemas, `tool_use` blocks, and raw SSE frames invisible in the normalized view; each of norma's internal retry attempts is kept individually; `llm_records` gains `raw_request` / `raw_response` columns with an `ALTER` backfill for existing databases; the records page details panel gains a "Raw" view toggle and request/response copy buttons (with an `execCommand` fallback for insecure contexts).

### Conversations

#### Changed

- Session list multi-select becomes a "Multi-select" mode toggle: the list no longer permanently shows per-row checkboxes (cleaner look); the header becomes a "N total + Multi-select" button; clicking "Multi-select" enters selection mode (checkboxes, select all, batch delete), "Done" exits and clears the selection, and batch delete exits automatically when all succeed (stays in selection mode on failures for easy retry); single-item rename / pin / delete still go through the per-row ⋯ menu.

### UI

#### Changed

- Enhanced task management, session operations, and traffic viewing experience (#57): task list column sort preferences are now persisted, inline rename is triggered directly by an icon (no longer via a menu), and drawer (sheet) interactions and traffic viewing details were polished.

#### Fixed

- Worker asset labels now show only domains and IPs, and empty-label cases are handled correctly.

### Agent

#### Added

- The planner's goal judgment gains a "quantitative acceptance check": when a goal contains quantifiable acceptance criteria (asset test coverage reaches X%, N flags obtained, a certain permission gained), the measured values in `graph_overview` (`coverage.pct`, findings count, etc.) must be checked before `prove_goal`; if the measured values fall short, `prove_goal` is forbidden and intents are dispatched to close the gap instead — it may not be marked met early on grounds of "the main part is done / roughly achieved". Fixed the problem where a goal requiring 100% coverage was judged complete at a measured 40%.

#### Changed

- Rewrote the criteria for "0 intents this round" in the planner prompt: the original text described 0 intents as "the most common, most important principle", which made the planner fold too early when goals were unmet and untested surface remained in scope. Now 0 intents should only be produced in two concrete situations — ① every direction thought of is already covered by open/running/recent_done intents; ② the next step depends on the output of a currently running work that has not appeared yet (wait for it to finish and plan on the next wake-up after the graph updates). A reverse constraint was added: when there genuinely are uncovered new directions independent of running works, or the goal is unmet with untested surface remaining, do not fold just because "0 intents is common".
- Strengthened the "evidence bar for negative conclusions" in the worker prompt: for negative conclusions like "not injectable / port closed / no login entry" that could make the planner abandon an entire direction, reasonable methods within the intent must be exhausted before concluding (switch encoding/parameter/path/method); if methods are unfinished or evidence is weak, always mark `confidence=inferred`, avoiding welding a whole route shut with a rash `observed` negative (wrong negatives early in a task especially derail direction and are hard to self-heal).
- The above planner / worker default prompt changes are appended as new versions and switched to current via one-time migrations (`reseedPlannerPrompt` / `reseedWorkerPrompt`, each guarded by a settings flag); old versions are kept in version history, and users who customized prompts can restore them from the version records.

### Operations

#### Added

- Added `reset-password.sh` to reset the admin (username fixed as `ARTEX`) password: supports both local / docker deployments; connection info can be specified explicitly or read automatically from `--dsn`/`$ARTEX_PG_DSN`/`config.json`; uses `pgcrypto` in the database to generate a bcrypt hash compatible with backend login and writes it back to `settings.auth.password_hash`, no service restart needed after reset. The password is passed via an environment variable, never enters the process argv, and is escaped against injection.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

## [0.3.4] - 2026-08-24

### UI

#### Added

- After selecting multiple tasks in the task list you can batch-change their category; the target category supports "Uncategorized" to move tasks out of their current category; the whole batch writes in one transaction, and failures can only be tasks deleted after being selected.

#### Changed

- The new-task "Task category" changed from a dropdown to a searchable input: typing filters existing categories, Enter (or clicking "Create" in the dropdown) instantly creates and selects a name not in the database, and the selection shows as a removable tag; still limited to a single category.

### Conversations

#### Fixed

- Fixed messages being blocked with "LLM not configured, cannot chat" when the conversation had an LLM configuration selected but no global active configuration existed. The pre-send check only looked at the global active configuration, while actual execution prefers the conversation-selected configuration — the two resolution logics were inconsistent; they are now unified into one (session/Agent binding first, global as fallback).
- The cannot-chat message is now differentiated by state: no configuration at all suggests "Add a configuration", having configurations but none activated suggests "Activate one or specify one for this session" — no longer always showing "Not configured", making it easier to locate the problem.

### Agent

#### Added

- For tasks whose goals are all met, intents dispatched by the main agent via `add_intent` can be claimed and executed by Workers directly, stopping when done: the Planner does not run in this state (a task with no open goals does not enter planning), avoiding it re-judging goal completion and cancelling freshly dispatched intents; once the frontier is drained the task returns to Completed. Before dispatching an intent, the main agent asks the user, based on the intent content, whether to register it as a formal goal — registering restores the task's normal autonomous planning.

#### Changed

- When `step_ids` of `get_worker_trace` / `get_task_worker_trace` exceed the per-call cap (5), it no longer errors outright — it returns the full content of the first 5 steps and tells you via `returned_step_ids` / `omitted_step_ids` / `notice` which were fetched and which remain, with a hint that "if this is enough, no further fetch is needed". Duplicate and invalid ids in the input are deduplicated and removed before counting.

#### Fixed

- The task list now sorts by task id descending (newest first), replacing the previous sort by creation time. Multiple tasks created in the same instant had identical timestamps and unstable ordering, which — combined with 10-second polling and random map iteration — made them frequently swap positions in the list.

### Assets

#### Fixed

- Fixed company attribution recomputation being broken by a single row of dirty data: when `assets.ip` held a hostname (written by an agent or the asset API), `a.ip::inet` threw `22P02`, making add/edit of company asset scopes and company deletion all fail and roll back. Switched to the safe conversion `try_inet()` — illegal values are skipped instead of aborting the whole statement.
- Unparseable `ip` values are no longer silently skipped: after saving a company scope, it explicitly reports how many assets' `ip` is not a legal IP (with concrete ids and values), reminding that these assets will not be attributed by IP/CIDR rules; the same information is written to the server log, covering paths with no frontend response (company deletion, scopesentry sync, agent writes).
- IP/CIDR matching of the task test scope likewise switched to `try_inet()`, replacing the previous regex guard that only checked the character set (hostnames like `abc.def`, all hex letters, still slipped through and triggered the same error).

#### Changed

- The `ip` field of `ip`, `service`, and `endpoint` assets no longer accepts hostnames: `insert_assets` and the asset API return per-item errors with `index`, and directly give the fix (use `type=subdomain` with `domain`, or resolve A/AAAA records first), so the agent can correct and reinsert on its own. Other assets in the same batch are unaffected and stored as usual.

### Contributors

- [@neouks](https://github.com/neouks)

## [0.3.3] - 2026-08-23

### Worker

#### Added

- Running Workers support per-item pause, resume, and cancel; pausing keeps intents, facts, and vulnerabilities, while cancelling transactionally cleans up the current intent and its direct products after execution exits.
- Added the `paused` intent state, execution fences, and named termination reasons, preventing late blackboard writes after pause, cancel, or task deletion.
- Added an optional task concurrency cap; new, resumed, vulnerability deep-dive, and queue backfill all go through a unified persisted FIFO admission path.

#### Changed

- The default wall-clock duration of a single Worker run changed from 600 to 1200 seconds; after a timed-out task is revived, the clock restarts at the next real execution.
- The task status badge is now uniformly driven by the real execution states of Worker, Planner, and main agent, fixing the problem where it still showed "Idle" while Workers were running.
- The Worker session keeps per-item controls and the current session's token summary; the model name moved to the right of the current session title.

#### Removed

- Removed Worker multi-select, select-all, and batch pause/resume UI, along with the Worker batch control API and Mock contract.
- Removed the Token badge and Tooltip from Worker list rows; the underlying full token ledger and task aggregation API remain.

### LLM

#### Added

- Tasks support ordered LLM configuration chains; when provider quota exhaustion is clearly identified, it automatically switches to the next configuration, persisting the current configuration, exhaustion state, and error summary.
- Running and paused tasks support editing the full configuration chain, reordering, and manually switching the current configuration, effective from the next LLM call.
- Automatic switches, manual switches, and full-chain exhaustion are written as structured system activities and surfaced via the task activity stream as dedupable alerts.
- Added a task-role model resolution API, uniformly resolving which configuration and model the Main Agent, Planner, and Worker use for their next call.
- Added an optional global LLM Pool, supporting call ordering, per-model failure fallback, health states, cooldown recovery, and manual reset.
- Added an always-on LLM usage ledger, aggregating input, output, and cached tokens by task, session, model, and configuration.

#### Changed

- Goal decomposition, Planner, Worker, and main agent share the task-level LLM runtime (resolution priority below).
- Failover only responds to explicit quota, balance, or billing errors; ordinary rate limiting, auth, network, server, and context errors do not cause erroneous switching.
- The LLM configuration page is now a configuration card list with a right-side drawer editor, providing Pool polling order, priorities, exclusions, health states, and recovery operations.
- Chain-exhaustion messages wrap on narrow screens; the current model changed from a session list icon to a text label next to the current session title with a full Tooltip.
- The LLM resolution order for roles within a task is now "Agent binding → task configuration chain → global": roles with an explicitly bound model always run on that model, unbound roles fall to the task chain, and only when the task chain is empty do they fall to global.
- An empty outbound proxy now means direct connection, no longer falling back to the `HTTP_PROXY`/`HTTPS_PROXY` environment variables (an explicit `ARTEX_LLM_PROXY` is unaffected); proxy input supports `socks5://user:pass@host:port` with credentials.

#### Fixed

- Transient streaming failures before commit (before any output was produced) now safely back off and retry on the same provider, significantly reducing cases of "interrupted after only one or two tools, no summary, final state `model_error`"; quota exhaustion, over-long context, and deterministic 4xx errors are not retried and are still handled by failover and compaction recovery respectively.

#### Removed

- Removed the LLM icon-style marker in the session list, avoiding confusion with Worker status icons.

### UI

#### Added

- Tasks support creating, renaming, deleting, and filtering by global categories; new tasks can pick a category directly.
- Added global task template CRUD and a right-side management drawer; new tasks can load preset descriptions and goals, or save the current content as a template.
- New tasks support linking multiple source tasks and multiple company asset scopes; company scopes auto-recognize domains, URLs, IPs, CIDRs, ICPs, and company keywords from a single multi-line text box.
- Task test assets support realtime add and delete, recording sources such as manual, company, inherited, or agent-discovered; the Worker session title shows the current test assets and a source summary.
- The findings page groups by task with independent per-group pagination, and supports filling in a description for a vulnerability and creating a high-priority deep-dive intent.
- Conversations support rename, pin, unpin, and delete; the task list supports batch pause and resume of the current page.
- Traffic details and tool execution details are now right-side drawers; HTTP messages fill in the `Host` header and highlight the request line, status code, headers, JSON, and markup bodies.
- The task list actions column gains "Details" and "Pause/Resume" buttons; the conversation send keybinding is configurable in system settings (`Enter` / `Cmd+Enter`, etc.), and the web search area gains a proxy input box.
- The badge right of the session title now shows the LLM configuration name, with the model ID moved to the hover Tooltip; tasks can have an optional name, and the task list gains a name column and search (falling back to the description when empty).
- The skills page adds usage counts, last-used times, and missing-dependency stats, making it easier to locate skills that are not effective or not installed.

#### Changed

- Task titles are now focusable details links; task assets, company assets, finding task groups, and in-group vulnerabilities use real server-side pagination, stable ordering, and exact totals.
- Adding a company now uses a right-side drawer; scope entry is unified into multi-line text with realtime recognition, validation, and type preview.
- The main agent input box supports auto-growing, `Enter` to send, `Shift+Enter` for newline, and avoids accidental sends during IME composition.
- Agent preview, task reports, and related details uniformly use the shared Markdown renderer; delete confirmations, long errors, and mobile drawer widths were uniformly fixed.
- The task template selector displays and searches by template name and submits by template ID; restored the system's original font sizes, and the app version uniformly displays as `0.3.3`.
- Task total and current session tokens now only highlight input, cache-read, and output values; the send button uses a simpler up-arrow icon.
- The task overview's test scope shows company names instead of IDs.

#### Fixed

- Plain text containing dots is no longer misjudged as an ICP registration number.
- Fixed duplicate keys rendered in the Agent editor's variable list caused by variable catalog entries colliding with global runtime variables (like `{{.Now}}`).

#### Removed

- Removed the standalone "Enter" button on task cards — clicking the task title now uniformly opens details.
- Removed the dashboard "New task" button, the Logo URL input when adding a company, and the vulnerability count Badges at the top of the findings page and in task groups.
- Reverted the global 10% font-size increase, and removed the Worker checkbox, model icons, and row-level token stats from the session list.

### Agent

#### Added

- New tasks can directly link multiple existing tasks, read-only inheriting the direct source tasks' goals, facts, vulnerabilities, completed intents, asset scopes, and blackboard context in realtime.
- Blackboard read tools support on-demand queries of source tasks' nodes, facts, vulnerabilities, and execution traces; inherited nodes carry a source marker and all write tools refuse to modify them.
- Company scope tools support domains, URLs, IPs, CIDRs, ICPs, and company keywords; keywords only serve as scope hints for the agent and do not participate in automatic asset attribution.
- The vulnerability deep-dive action creates a high-priority manual Worker intent in the original task, with an asset anchor and a `derived_from` edge.
- The overview gains a "Goal management" card, supporting manual view, add, edit, and delete of goals; adding or editing notifies the Planner and revives the task, while deleting hard-deletes the goal node (cascading to edges and anchors) without reviving.
- The main agent gets the `steer_work` tool by default, injecting corrective instructions into running Workers in realtime without interrupting or losing progress (still validating that the intent belongs to this task).

#### Changed

- Source task intents do not enter the new task's frontier; new tasks keep using independent exploration, execution queues, working directories, and conversation history.
- Deleting a running intent no longer destroys data: it now stops to `stopped`, requires a deletion reason, attaches the reason to the intent as a fact and writes it into the payload, and the planner is notified via a `cancelled` trigger (intent content and reason preserved).
- The main agent conversation is now driven by the server-side activity stream, with input recoverable after send failures; opening a session auto-scrolls to the bottom and keeps the last reply visible after details lazy-load.
- Pausing a task terminates current Main Agent, Planner, and Worker calls, but does not prevent the user from actively starting a new main agent orchestration session during the pause.
- Cancel, close, and stream interruption uniformly preserve the real termination reason, generated content, round count, elapsed time, tokens, and unreturned tool calls.

#### Removed

- Removed optimistic client-side message echo in the main agent, avoiding duplicate messages and cross-session stream mixing under pause, failure, or concurrent activity.

### Constraints

#### Added

- The goal decomposition phase now extracts operation constraints (allow/deny) before decomposing goals, and the main agent can add more at runtime; constraints are injected into Planner and Worker system prompts at the highest priority, and after de-biasing, diversity and surface-expansion exploration explicitly obey the constraints.
- The overview gains a "Constraint management" card and add/edit/delete APIs; constraint injection scope can be toggled separately for Planner / Worker (both on by default, read every round, effective immediately). The new table `task_constraints` uses `CREATE TABLE IF NOT EXISTS`, so existing databases get it automatically.

### Interception

#### Added

- Command interception adds a model fallback approval beyond regex/string rules: when no rule matches, the model makes an `ALLOW`/`ASK`/`DENY` semantic judgment; the failure fallback action and approval timeout action are configurable; the interception page splits into "Interception rules / Model configuration" tabs, and model judgments are marked with a `[Model]` prefix and a reason.

#### Fixed

- Hardened verdict output parsing, preventing a correct `DENY` verdict from being mistaken for an allow.

### Traffic

#### Changed

- Traffic recording now stores whole exchanges in SQLite (large bodies spill into hash-deduplicated blob buckets), with a trigram full-text index over text bodies supporting arbitrary substring and Chinese search; deletion degenerated to a single SQL transaction — from hours down to milliseconds, and recording no longer stalls during it. Added streaming download of large bodies and a full-text parameter for `traffic_search`; old file-tree data needs no migration and remains readable, searchable, and deletable.

### Tasks and assets

#### Added

- Task creation gains an "asset coverage feature" toggle (default on): when off, coverage is neither computed nor displayed, the situation graph shows only assets, `task_scope` is not auto-accumulated, and related tools are removed from Planner / main agent; company linking is unaffected by this toggle.
- `insert_assets` gains a per-asset `related` flag (default `true`): only effective when coverage is on; `false` puts the asset only into the shared asset database, not counting toward this task's coverage (e.g. incidentally discovered adjacent sites or unrelated assets).
- Company scopes and task test assets uniformly support recognizing domain, URL, IP, CIDR, ICP, and keyword text; domains/IPs can create or reuse global assets, while CIDRs/ICPs/keywords are kept as task scope context.

### Build

- `build.sh --release` builds Linux amd64/arm64, macOS amd64/arm64, and Windows amd64 in one go, generating zip release packages with `skills/`, a config example, and the README.
- Uses the Go linker to strip debug info and generate zip release packages; UPX is now explicitly opt-in, avoiding segfaults at startup of its self-extracting ELF on some Linux environments.
- The Release workflow runs a startup smoke test on the Linux amd64 binary and ships `SHA256SUMS` with the release packages.

### Contributors

- [@neouks](https://github.com/neouks)

## [0.3.2] - 2026-08-20

### Added

- New tasks can link multiple existing tasks, inheriting the direct source tasks' facts, vulnerabilities, completed intents, asset scopes, and blackboard context in realtime and read-only; new tasks still use independent execution queues, working directories, and session history.
- Tasks support ordered LLM configuration chains. When provider quota exhaustion is clearly identified, it automatically switches to the next configuration, persisting the current configuration, exhaustion state, and structured audit activities.
- Running and paused tasks support editing the LLM configuration chain, reordering, and manually switching the current configuration; automatic switches, manual switches, and full-chain exhaustion are surfaced on the task details page.
- Running Workers support pause, resume, and cancel. Pausing keeps blackboard data; cancelling transactionally cleans up the intent and its directly produced facts, vulnerabilities, and execution records after the Worker stops writing.
- Deleting a task can optionally also clean up linked assets, traffic, vulnerabilities, and task files on disk, with deletion barriers, concurrency protection, and auditable deletion stats added.
- Added an optional task concurrency cap; new tasks beyond the cap queue in FIFO order and start automatically once a running slot frees up.
- Added task asset pagination, company asset pagination, task category statistics, and paged intent Mock contracts.
- Added the `build.sh` single-binary build script, supporting static frontend export, asset embedding, cross-platform targets, and build version injection.

### Changed

- Task-level explicit LLM configuration chains coexist with the existing global LLM Pool; explicit chains keep the strict quota failover semantics, and without an explicit chain the Agent binding and global configuration rules apply.
- The main agent input box supports auto-growing multi-line input, `Enter` to send, `Shift+Enter` for newline, and avoids accidental sends during IME composition.
- Planner, Worker, and main agent share the task-level LLM runtime; the task chain uses the smallest context window among candidate models as the safe compression threshold.
- The task details page shows running, idle, and paused states based on real LLM call states; source tasks' facts, vulnerabilities, intents, asset references, and graph nodes are uniformly marked with their source and kept read-only.
- Agent preview, task reports, and related detail views uniformly use the shared Markdown rendering component.
- LLM model configuration uses card and drawer interactions, and the model list scrolls independently inside the drawer.
- Task pause no longer blocks main agent conversations: main agent orchestration sessions are independent of task pause, and new messages can still be sent while paused (pause only terminates the currently running round).
- The default wall-clock duration of a single Worker run changed from 600 to 1200 seconds.

### Fixed

- Removed optimistic echo from the main agent console in favor of pure server-side data rendering, fixing message disorder and content from other sessions mixing in under pause or send-failure scenarios.
- Opening a main agent session now scrolls to the bottom by default and fully shows the last reply: after the last reply's full content lazy-loads and expands, it auto-sticks to the bottom and is no longer pushed off screen.
- Fixed the main agent session continuing to run after the task was paused, and the orchestrating agent not synchronously stopping the main agent when pausing a task.
- Fixed the task status badge and action button states being out of sync while the task was done or the Planner, Worker, or main agent was actually running.
- Fixed late blackboard writes or leftover files that could occur between Worker cancellation, task deletion, and concurrent writes.
- Fixed broken Markdown preview, long-text overflow in delete confirmations, mobile width, and some misaligned task details buttons.
- Added named termination reasons to all agent cancellation paths; activity details can show the canceller, final state, round count, elapsed time, token usage, and unreturned tool calls.
- Fixed a race where the parent context could preemptively overwrite the named `shutdown` reason during backend shutdown, and garbled text caused by byte-wise truncation of Chinese activity summaries.
- Fixed cancellation events with partial streaming output losing the real termination reason, while preserving content generated before cancellation.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

[Unreleased]: https://github.com/BaaRai/ARTEX/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/BaaRai/ARTEX/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/BaaRai/ARTEX/compare/v0.3.15...v0.4.0
[0.3.10]: https://github.com/Autumn-27/ARTEX/compare/v0.3.9...v0.3.10
[0.3.9]: https://github.com/Autumn-27/ARTEX/compare/v0.3.8...v0.3.9
[0.3.8]: https://github.com/Autumn-27/ARTEX/compare/v0.3.7...v0.3.8
[0.3.7]: https://github.com/Autumn-27/ARTEX/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/Autumn-27/ARTEX/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/Autumn-27/ARTEX/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/Autumn-27/ARTEX/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/Autumn-27/ARTEX/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/Autumn-27/ARTEX/compare/v0.3.1...v0.3.2
