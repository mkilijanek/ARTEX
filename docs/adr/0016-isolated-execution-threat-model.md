# ADR 0016: Threat model and trust boundaries for isolated execution (KATA-01)

- **Status:** Proposed (owner reviews). Nothing in this document is built. Every "must" is a requirement for later work,
  not a description of the program.
- **Date:** 2026-12-06
- **Issues:** #118 (KATA-01), epic #117 (secure execution with Kata Containers). Coordinates #7 (adversarial audit of
  the agentic attack classes) and [ADR 0006](0006-agent-tools-run-as-a-separate-user.md).
- **Related:** [ADR 0015](0015-mcp-servers-in-separate-containers.md) and its companion
  [threat-model-mcp-launcher.md](../threat-model-mcp-launcher.md) (the MCP launcher; this ADR does not repeat it),
  [SANDBOX.md](../SANDBOX.md), [tool-isolation.md](../tool-isolation.md), [ADR 0002](0002-data-envelope-and-code-owned-rules.md).
- **Numbering:** 0016 is the next number after 0015 on `origin/main`. 0008 to 0010 are unused there; I did not check
  whether other branches reserve them.

## Method and evidence legend

The baseline is `origin/main` at `f0f8286e` (fetched 2026-12-06). Code was read, not run, except where a line says
"measured". Each factual claim carries one of these tags:

- **(V: path:line)** I read it at that location on the baseline. Line numbers move; the symbol name is the stable key.
- **(V-SDK: path)** I read it in the pinned SDK, `github.com/mkilijanek/Norma v0.22.0` in the Go module cache
  (`go.mod:12`). The SDK is vendored upstream of ARTEX and is not edited here (ADR 0006).
- **(A)** An assumption: not verified in code. It is listed again in "What was not verified".

No test was run for this ADR, and no performance, latency or isolation-strength figure is given. The only figures
quoted are limits that are constants in the code, and they are limits, not measurements. Kata and KVM were not
exercised.

## Context

ARTEX runs model-chosen commands. Today the control plane (the "panel", `artex`) either runs them itself as a
separate Linux user (`ARTEX_SANDBOX=off`, ADR 0006) or sends them to a per-task Docker worker through `artex-runner`
(`ARTEX_SANDBOX=required`, the default: V `sandbox/types.go` `ModeFromEnv`, `docker-compose.yml:57`). ADR 0006
documents the weak points of the first mode (one uid for all tasks, warn-do-not-refuse). The epic asks for one
disposable Kata VM per mutually untrusted execution attempt, a minimal authenticated broker that alone talks to the
runtime, no local fallback, and externally enforced egress.

Before building that, this ADR fixes (1) what is trusted, (2) every place the current code can start a process or
reach a target, (3) what each agent role may do, (4) the abuse cases, (5) the requirements that must fail closed, (6)
what is not promised, and (7) which existing test proves which requirement. The inventory in section 2 found paths
the epic does not name (E3, E4, E7, E11); they matter more than the prose around them.

## 1. Trust boundaries

### 1.1 Components

| Component | Today (V) | Trust assigned by this ADR |
|---|---|---|
| **Core** (`artex` panel: API, engine, agents, DB tools, file manager) | A root server process in one container; holds DB DSN, provider keys, session key, `config.json` (ADR 0006 "Decision" 1; `docs/tool-isolation.md`). Tool processes run as uid 30002 through a drop chain. | Trusted code, but it is an LLM harness: everything it receives from a model, a target, an MCP server or a guest is untrusted data. Must become non-root (epic; ADR 0006 lists it as not built). |
| **Broker** | Does not exist. `artex-runner` is the nearest thing: HTTP on `:8789`, bearer token, mounts `/var/run/docker.sock` (V `docker-compose.yml:147`, `sandbox/runner.go:61-67`, `cmd/artex-runner/main.go`). | Trusted, minimal, holds the only runtime access. It must not be the runner extended unchanged: the runner takes `argv`, env and the egress scope from the caller in each request (V `sandbox/types.go` `ExecRequest`; `sandbox/docker.go:612`), and holds the Docker socket, which is root on the host (A: standard Docker semantics). |
| **Guest** (today the `artex-worker-<id>` container; target a Kata VM) | uid 30002, read-only root, `CapDrop ALL`, `no-new-privileges`, pids 512, memory 2 GiB, 2 CPUs, tmpfs, workspace bind mount `/app/data/tasks/<id>:/workspace:rw`, one internal network per task (V `sandbox/docker.go:558-591`). | Untrusted: its processes, files, stdout, exit codes, timing and any HTTP header it sets. A container shares the host kernel; whether that is acceptable is an open question (Q1). |
| **Storage** | PostgreSQL over a root-only socket (ADR 0006 4); data dir with `tasks/<id>` owned by uid 30002 (V `sandbox/types.go` `WorkerUID = ToolUID`); archives, `spill/`, `noa/`. | Core-trusted. The task directory is the one place the guest and Core both write (V `sandbox/docker.go:590`; V `agent/sandbox_tools.go:237-246`), so its contents are guest-controlled. |
| **Network** | Per-task `internal: true` network plus `artex-egress-<id>` proxy with domain/CIDR allowlists, DNS pinning, audit log (V `docs/SANDBOX.md` "Components"; proxy rules read from the doc, not re-read in proxy code). Core-side HTTP (WebFetch, `http` custom tools, remote MCP) leaves from the Core process. | The proxy and its audit log are trusted only if no guest packet can bypass them. Whether Docker alone guarantees that is not shown here (ADR 0007 records that rootless Podman did not isolate user-defined networks; A for Docker). |
| **Model-derived data** | LLM output, tool results, facts, findings, scope rows written by agents, MCP and custom-tool rows written by agents, skills, target responses. | Never an authority. See 1.3. |

### 1.2 Boundary diagram

```mermaid
flowchart LR
  subgraph Host["Host (root)"]
    subgraph CoreC["Core container (root today)"]
      Eng["engine, agents, LLM loop"]
      Tools["panel-side tools: DB tools, file tools (toolfs, uid 30002), WebFetch, http custom tools, remote MCP, Sigma compiler"]
      DB[("PostgreSQL socket, config, keys")]
    end
    Runner["artex-runner (holds docker.sock)"]
    subgraph Guest["Guest per task (container today, Kata VM target)"]
      W["Bash, scans, skills' scripts"]
    end
    WS[("data/tasks/ID  (shared bind mount)")]
    Proxy["artex-egress-ID proxy"]
  end
  LLM["LLM provider"]
  Target["Target (hostile)"]
  Eng -- "B1 prompts/results" --- LLM
  Eng -- "B2 argv, env, scope (bearer token, TCP)" --> Runner
  Runner -- "B3 docker.sock" --> Guest
  Guest -- "B4 shared files" --- WS
  Tools -- "B4 toolfs reads/writes" --- WS
  Guest -- "B5 internal net" --> Proxy
  Proxy -- "B6" --> Target
  Tools -- "B7 Core-side egress" --> Target
  Eng --- DB
```

| ID | Boundary | Trusted side | Untrusted side | Holds today (V) |
|---|---|---|---|---|
| B1 | Core and the model | Core code and operator settings | Everything the model emits, and everything the target put into what the model read | Partly: ADR 0002 data envelope is advisory (ADR 0002 "Consequences"); code-owned tool allow-lists for restricted roles (section 3). |
| B2 | Core to the executor (runner now, broker later) | The executor | Core, as far as identity and request grammar | Bearer token only; argv, env and scope come from Core. |
| B3 | Executor to the runtime | The runtime | The executor is a client | Runner owns `docker.sock`. |
| B4 | Guest to storage (shared workspace) | Core and other tasks | The guest | One uid for all tasks; confinement of the Core-side file tools is Landlock and applies only when a task context exists (section 2, E4). |
| B5 | Guest to network | The egress proxy | The guest | Per-task internal network. |
| B6 | Proxy to target | none | The target | Allowlist and audit. |
| B7 | Core-side egress | Core code | The target | Egress policy applied only in `required` mode (V `server/customtool.go:563`). |
| B8 | Operator configuration vs model-writable configuration | Env, compose files, code | `mcp_servers`, custom tools, skills rows | Agents can propose them with human approval (ADR 0006 7). |

### 1.3 Model-derived data

Rule for everything below: it may select among operator-approved choices; it must never create a new capability.

| Data | Where it enters | Can it change what executes or what egress is allowed today? (V) |
|---|---|---|
| Tool arguments (command lines, paths, URLs) | model | Yes by design: Bash, file tools, WebFetch. The limit is the tool profile and the guest. |
| `mcp_servers` rows (command, args, env, URL) | UI/API and the platform tools `create_mcp`/`update_mcp` with human approval (ADR 0006 7; V `server/mcpdiscover.go:129` comment) | Yes in `off` mode: the row is the process to spawn (V `server/mcpdiscover.go:129-170`). Refused for stdio in `required` mode. |
| Custom tool definitions (command, script, http) | UI/API, platform tool with approval | Command and script run as shown in E8, E9. |
| Egress scope rows (`task_scope`) | `source IN ('agent','manual')` count as approved; `'agent'` rows come from the goal agent reading the task text (V `server/sandbox.go:75-85`) | **Yes.** An LLM-derived row grants egress. Whether "approved" there means "reviewed by the operator" is not shown in this code (A: the task text is operator-written and the goal agent extracts from it). See Q4. |
| Facts, summaries and traces fed back to the planner | worker output | Not execution, but it steers the planner: this is #7's plan-hijacking and memory-poisoning class. |
| Skill files | operator (`skillsync` copies shipped skills; no process is started there, V `skillsync/skillsync.go` has no `exec`) | Instructions only; scripts inside run through Bash/Monitor (E1, E3). |

## 2. Inventory of local execution paths

"Local" means a process started, or an outbound connection made, by the Core container instead of the task guest.
Modes: `required` is the default (V `sandbox/types.go` `ModeFromEnv`); `off` is the operator override. "Chain" is the
ADR 0006 drop chain (`artex __astool` then `setpriv` then `artex __toolenv`), used when tool isolation is on; with
isolation off or unavailable, spawns run as the server user. Column "Evidence" is code only; the last column says
whether a test of that path exists (names in section 9).

| ID | Path | Entry (file:line) | `required` | `off` | Test today |
|---|---|---|---|---|---|
| E1 | `Bash` of worker, planner (task context present) | `agent/sandbox.go:140` (`sandboxBashTool.Call`) to `ExecInSandbox` `:93`; context attached in `server/engine.go:966` (planner) and `:1121` (worker); `defaultTools` `agent/sandbox_tools.go:388` | To the task's guest through the runner. Fails closed when the runner client is nil, the context has no task, or `ScopeErr` is set (`agent/sandbox.go:93-117`). | SDK Bash on the Core, through the chain when isolation is on | yes (3 named) |
| E2 | `Bash` with no task context: chat, retest, main agent (A: its context is not wrapped, `withTaskSandbox` has three call sites, all in `server/engine.go`), sub-agents | same function | Refused ("missing task sandbox context (no local fallback)"). | Local, as E1 `off` | yes |
| **E3** | **`Monitor` (and the `TaskOutput`, `TaskStop`, `TaskList` tools that manage it)** | The SDK adds them to a session unless `DisableBackgroundTasks` is true (V-SDK `agentcore/agentcore.go:442-455`); ARTEX sets it only in three reviewed places: connection test, goal decomposer, restricted chat (V `agent/session_guard_arch_test.go:46-52`). The SDK runs the command with `exec.CommandContext(shell, "-c", command)` where `shell` is `bash` (V-SDK `tool/task.go:549,650,1113`) and `Backend` is nil because ARTEX never sets `ExecBackend` (V: no hit in the repository). `sandboxBashTool` wraps only the tool named `Bash`; `Monitor` is not wrapped (V `agent/sandbox_tools_test.go` comment on `TestGuardWrapsOnlyTheFileTools`: "the shells (Bash, Monitor, ...) already start through the drop chain"). | **Confirmed by a test with a fake runner (not a real sandbox): `Monitor` is not routed to the runner.** A worker, planner, main or chat session in `required` mode starts a shell on the Core as the tool user (chain) or as the server user (isolation off); the marker file appeared and the runner never saw the command. `Bash` with `run_in_background` is refuted as a hole: the wrapper routes it to the runner, where it runs synchronously. Fix: PR #197 sets `DisableBackgroundTasks` in `required` mode. | Local | **none** (the only `Monitor` test is the connection test, which proves it is off there) |
| E4 | File tools `Read Write Edit MultiEdit LS Glob Grep` (and the `rg` binary under Grep, V-SDK `tool/ripgrep.go`) | `agent/sandbox_tools.go:231` (`isolatedFileTool.Call`) | Always on the Core, never in the guest. With a task context and isolation: helper confined by Landlock to `data/tasks/<id>` (`:237-246`). With a task context and no isolation: refused. **With no task context (chat, retest): helper runs as the tool user unconfined** (V `docs/SANDBOX.md` "Known limits"; code `:237`: confine is set only when `info.TaskDir != ""`). `ARTEX_SANDBOX_FILETOOLS_UNCONFINED=1` removes confinement for tasks too. | Isolation on: helper as tool user. Isolation off: the SDK tool runs in the server process, with the server's rights (`:249-251`, `if !iso.On()`). | yes (helper, confinement); none for the chat-unconfined case |
| E5 | `shell_*` tools (PTY, V-SDK `tool/shell_session.go`) | `server/assembly.go:375` | Not offered (`!agent.SandboxRequired()`) | Offered per agent flag `interactive_shell`; local | none found by name |
| E6 | **stdio MCP servers** | `connectStdioMCP` `server/mcpdiscover.go:129`; the SDK client is referenced only in that file (architecture test); chain used when isolation is on (`:156-165`). Callers: session assembly `server/assembly.go:115`; **start-up discovery** `server/server.go:316` to `server/mcpdiscover.go:89` (every enabled server with an empty tool cache, 90 s each); `POST /api/mcp` for a new enabled row `server/server_mgmt.go:928`; **`POST /api/mcp/{id}/refresh`** `:975`; `server/sync_scopesentry.go:158` (that row is http by construction, A). | Refused (`:130`, message names the mode). | Spawned from the row: `m.Command`, `m.Args`, `m.Env` (model-proposable). Includes the seeded Playwright `browser` MCP (V `docs/SANDBOX.md` table). | yes |
| E7 | **Remote MCP (`http`, `sse`)** | `server/mcpdiscover.go:44-55` (`mcphttp.New`, `NewSSETimeout`) | **Connects from the Core process in both modes.** No task egress policy is applied in `connectMCP` (V: none in that file). Whether `mcphttp` applies a destination policy was not read (not verified). | Same | `mcphttp` tests exist (not read); none for scope |
| E8 | `command` custom tools, including the **test endpoint** | `server/customtool.go:346-361` calls `agent.NewBashTool().Call`; test API `POST /api/tools/custom/test` `server.go:937`, handler `customtool.go:153` | Real call with task context: runner (E1). Test endpoint: its context is `r.Context()` with no run info (V `:153-175`), so it takes the E2 refusal. | Local, as E1 `off`, in the project dir (`s.m.dir`, `:174`) | yes (routing, destination policy); none for the test endpoint in `required` mode |
| E9 | `script` (Python) custom tools, incl. test endpoint | `customtool.go:366` (refuse at `:372`), `execPython` `:408` | Refused | Chain, interpreter from settings | yes |
| E10 | `http` custom tools, incl. test endpoint | `customtool.go:515`, policy at `:563` | Leaves from the Core with the task egress policy; test endpoint has no task, so `SandboxEgressPolicy` returns an allow-nothing policy (V `agent/sandbox.go:203-212`) | `NewTargetGuard` only | yes |
| E11 | **Sigma compiler** | `detectvalidate/compile.go:98` (`ExecCompiler.Compile`), configured by `ARTEX_DETECT_SIGMA_COMPILER`, `detectvalidate/config.go:28,107`; off unless `ARTEX_DETECT_VALIDATION=1` (V `config.go:19`) | **Not affected by `ARTEX_SANDBOX`.** An operator-named executable is run directly by the server (no chain, no `setpriv`), with a cleared environment, cwd `/`, rule text on stdin from the detector agent. | same | yes (stdin-only, empty env, failure classes) |
| E12 | The runner and the worker (the sanctioned path) | `sandbox/docker.go:638,800` (Docker exec API), `cmd/artex-exec-wrap/main.go:55` | This is the path E1 uses | not used | yes (E2E containment, auth, cleanup) |
| E13 | The drop chain and the kill helper | `sandbox/isolation.go:632,683`, `cmd/artex/astool.go:47`, `cmd/artex/toolenv.go:37` | Infrastructure for E4, E6, E9 | same | yes (ADR 0006) |
| E14 | Signal sidecar | `signalsidecar/supervisor.go:517` | Separate binary `cmd/artex-signal`, operator-configured command (A: config is operator-set, ADR 0011/0007); not model-reachable | same | not examined |
| E15 | Test-only spawn | `db/dbtest/isolate.go:111` | not in the shipped binary (V `TestShippedBinaryDependsOnNoTestPackage`) | | yes |
| E16 | Other "test" APIs: `POST /api/llm/test`, `/api/notify/channels/{id}/test`, `/api/settings/web-search/test`, `/api/chat-bridges/{kind}/test` | `server/server.go:808,883,888`, `server/chatbridge_api.go:37` | The LLM test runs with no tools and no background tools (V `agent/provider.go:620-630`). The others: no process spawn found by searching `exec.Command` in `server/`; they open outbound connections from the Core (A: not read individually). | same | LLM test yes |

Exhaustiveness check (V): `exec.Command*`, `syscall.Exec`, `NewStdioClient`, `NewBashTool`, `os.StartProcess` were
searched across non-test Go files; hits outside the table: none. `TestArchitectureOfSessionsAndSpawns` fails the build for
a spawn or session constructor outside reviewed sites, but it does not look at what the SDK adds from session options
(E3 is reached through options, not through `exec.Command` in ARTEX code). That is why E3 escaped the architecture test.

## 3. Role profiles

Evidence for "code-owned, exact allow-list": `agent.RestrictedProfile` (`agent/restricted_chat.go:25-45`), registered by
the server for the detector (`server/detection_agent.go:60`, six tools, `:44-51`), checked on every turn by
`restrictedTools` and again in `newSession` through `SessionInfo.ToolAllow` (`agent/session_guard.go:73-76`), with
`checkRestrictedOptions` also forbidding options that make the SDK add tools (`restricted_chat.go:124-148`). It is
selected by agent key, not by an agent row or a binding. Every other role is **not** profile-restricted.

| Role | Tool surface today (V) | Execution reach in `required` | Gap against the epic |
|---|---|---|---|
| Detector | Exactly six domain tools; no shell, no files, no web, no background tools | None | The model to copy. Its Sigma compile is E11. |
| Goal decomposer | Three domain tools; background tools disabled (`agent/goals.go:162`) | None | none found |
| Provider connection test | Empty tool list, background off | None | none; test exists |
| Planner | Domain tools plus `defaultTools()` (Bash and the file tools), `agent/planner.go:433`; background tools on; skills, MCP, custom via `AugmentTools` | Bash in the guest (task context); file tools and E3 on the Core | The planner is meant to plan, but has a shell. #119 narrows this. |
| Main agent | Domain tools plus `defaultTools()`, `agent/mainagent.go:128` | Bash refused if no task context (A); file tools on the Core | same |
| Worker | `defaultToolsExcept` (`agent/worker.go:176`) plus domain, skill, MCP, custom, host tools | Bash in the guest; E3, E4 on the Core | E3 |
| Chat (ordinary agents), retest | `defaultTools()` plus whatever `AugmentTools` binds (`agent/chat.go:133`); the retester's bound tools are `findingRetestTools` (`server/finding_retests.go:144`) but its row also gets the base tools | Bash refused; file tools unconfined on the Core; stdio MCP refused; E3 | An "execution-capable chat and retest use runtime" (#119) does not exist yet: today they cannot execute in `required` mode, and in `off` mode they run locally. |

Authorization of host tools uses server-derived context (the conversation id from the context, V
`server/detection_agent.go:84-110`, `server/finding_retests.go:148-149`), not a model-supplied identifier. That is the
pattern #119 must extend.

## 4. Data flows

### 4.1 Today, `required` mode

```mermaid
sequenceDiagram
  participant M as Model (untrusted output)
  participant E as Engine/agent (Core)
  participant R as artex-runner
  participant G as Guest container
  participant P as Egress proxy
  participant T as Target
  M->>E: tool call (Bash, argv from model)
  E->>E: task context from DB (scope rows, ScopeErr)
  E->>R: POST /v1/tasks/ID/exec {argv, env, scope}  (bearer)
  R->>G: docker exec (user 30002)
  G->>P: connections via internal net
  P->>T: allowed destinations only
  T-->>G: response (untrusted)
  G-->>R: stdout/stderr (capped 1 MiB per stream)
  R-->>E: ExecResponse
  E-->>M: tool_result (untrusted data, not an instruction)
  Note over E: Monitor, file tools, WebFetch, http tools, remote MCP, Sigma compiler: Core-side, not via R (section 2)
```

### 4.2 Required target flow

```mermaid
flowchart TD
  M["Model output"] --> C["Core: policy, role profile, server-issued run identity"]
  C -- "authenticated, versioned, bounded request (#120)" --> B["Broker (only holder of runtime access)"]
  B -- "verified admission (#121)" --> V["One Kata VM per attempt, private workspace (#122, #123)"]
  V -- "bounded artifact IDs, hashes (#123)" --> B
  B --> C
  V -. "all packets" .-> N["External default-deny egress, task scope (#124)"]
  N --> T["Target"]
  N -- "attribution: task, intent, attempt, sandbox, policy (#125)" --> L[("Evidence/traffic store")]
  C --> D[("DB, keys: never in the VM")]
```

## 5. Abuse cases

Each case names the property it attacks, what the code does today (V), and what is missing. "Test" cites section 9.

| ID | Attack | Property | Today | Missing / owner |
|---|---|---|---|---|
| AB1 | A target page or tool output injects "run `Monitor` with ..." into a worker or planner in `required` mode | Local execution even though Bash is sandboxed | By reading E3, the SDK's `Monitor` is registered and not wrapped. **Not run.** | Test and fix: KATA-05 (admission for worker/chat/retest/custom/MCP) and KATA-03 (exact tool allow-lists) |
| AB2 | The model proposes an `mcp_servers` row with an arbitrary command; a human approves it in `off` mode | Operator-approved but model-authored command execution | Row is executed as is (E6); approval gate is in the platform tool (ADR 0006 7) | KATA-10; operator-owned name-to-image map (launcher threat model section 10 item 2) |
| AB3 | A worker plants a symlink in `data/tasks/<id>` pointing at another task | Cross-task read via the Core's file tools | Landlock-confined helper refuses (Linux 5.13+ with Landlock; absent kernels need the UNCONFINED switch) | KATA-07 removes the shared writable mount; Landlock availability on the target host is not measured |
| AB4 | A chat or retest session reads any task's workspace through `Read`/`Grep` | Cross-task read | Helper unconfined when there is no task context (E4); every task dir is owned by the same uid | KATA-07, KATA-03 |
| AB5 | Task A's guest process reads or signals task B's | Cross-worker access | In `required` mode they are separate containers sharing a uid; in `off` mode all tasks share uid 30002 and the process space (ADR 0006 "Consequences") | KATA-06 (one VM per attempt), KATA-15 |
| AB6 | The goal agent writes `task_scope` rows that widen egress | Operator-owned scope | `source='agent'` rows grant egress (V `server/sandbox.go:75-85`); `'auto'` rows do not | KATA-08, Q4 |
| AB7 | Guest bypasses the proxy (raw sockets, non-HTTP, IPv6, DNS) | Network default-deny | Per-task internal network and proxy by design (V doc); raw sockets are not available to the tool user (ADR 0006); no test that runs a bypass attempt was found | KATA-08, KATA-15 |
| AB8 | Compromise of `artex-runner` or theft of `ARTEX_RUNNER_TOKEN` | Host root | The runner holds `docker.sock`; the token authenticates every endpoint; the token is reachable by Core, which an injected agent may be steering | KATA-04 (broker design: no socket in Core or guest) |
| AB9 | Runner or Docker down; the agent loop tries Bash again hoping for a local path | No local fallback | Bash fails closed, task paused, containers killed (V `server/engine.go:793-814`; E1) | covered for Bash only (E3 is the exception) |
| AB10 | The guest forges `X-...` headers or timing to claim another task's traffic | Evidence attribution | Not addressed in code read; traffic recording is a Core proxy keyed by the guest's configuration (A) | KATA-09 |
| AB11 | Hostile Sigma rule text hits the operator's compiler | Execution in E11 | Cleared env, stdin only, timeout, output cap (V `compile.go:93-116`); runs outside the chain | Decide whether E11 moves to a guest (Q6) |
| AB12 | A remote MCP URL points at an internal service (`169.254.169.254`, Core's own API) | SSRF from Core | `mcpdiscover.go:44-55` has no destination check; `mcphttp` not read | Q5, KATA-10 |
| AB13 | Core crash leaves guests running; restart reuses a compromised guest | Lifecycle | Runner recovers managed containers by label at start (V `cmd/artex-runner/main.go`); kill/delete cleanup tests exist | KATA-12 |
| AB14 | Guest floods CPU, memory, disk or output | Availability | Per-container limits and a 1 MiB per-stream cap (V `docker.go:583-585`, `types.go MaxOutputBytes`); the workspace is bounded only by the data volume (V `docs/SANDBOX.md`) | KATA-06, KATA-07 (per-VM quotas) |
| AB15 | Poisoned facts or summaries steer the planner | Plan integrity (#7 classes) | Data envelope is advisory (ADR 0002); fact provenance tests exist | #7; out of scope for isolation, see section 10 |

## 6. Fail-closed requirements

Each is a requirement on later work. "Fail closed" means: when the condition cannot be verified, execution is
refused and the reason is observable, never degraded to a weaker mode.

| ID | Requirement | Issue |
|---|---|---|
| FC1 | Every code path in section 2 that can start a process or open a target connection is either (a) routed through the broker, (b) removed from the build or role, or (c) refused in secure mode. A new path fails a build-time check. E3, E4 (guest-side), E7, E11 are open. | #121, #131 |
| FC2 | No automatic fallback from the broker to a local process, a container, or a lower isolation tier. A local tier exists only as an explicit LAB mode, named in the UI and in every task's log. | #121 |
| FC3 | Core starts and keeps running without the runtime, but admits no execution-capable tool assembly until runtime, policy and network enforcement have been verified. The status is observable. | #121 |
| FC4 | Roles get an exact, code-owned tool list. Planner and main agent do not get a shell unless a requirement says so. Background-task tools are never added by SDK defaults to any session. | #119 |
| FC5 | Host tools authorize against server-derived run identity, never a model-supplied id. | #119 |
| FC6 | The broker takes no image, mount, privilege, runtime flag or network from the caller; it takes a run identity and a bounded request. Core and guest never see the runtime socket. | #120 |
| FC7 | Egress policy is applied outside the guest, default deny, enforced for every protocol the guest can send, with IPv4 and IPv6, and policy failure denies execution. Operator-approved scope is separate from model-derived scope. | #124 |
| FC8 | Workspace is private to one VM; collection back into Core is bounded, hashed, rejects links, devices and traversal, and cannot overwrite accepted evidence. | #123 |
| FC9 | DB credentials, provider keys, signing keys and the broker credential are not readable inside any guest. | #118 (this requirement), #131 test |
| FC10 | Evidence is attributed by server-assigned identity, not guest-supplied data. | #125 |
| FC11 | Unknown outcome of a side-effecting call is not retried automatically; orphan VMs are reconciled by identity at start. | #128 |
| FC12 | MCP discovery and custom tool tests (including start-up discovery and the `refresh` and `test` APIs) use a disposable guest or are refused in secure mode. | #126 |
| FC13 | Non-root Core. | #117 epic |

## 7. Non-goals

- Protection against a hypervisor, kernel or CPU side-channel vulnerability. Kata reduces the class; it does not remove it.
- Model alignment and prompt-injection prevention. Isolation limits what an injected agent can reach; it does not stop injection (#7 does the audit).
- Making unauthorized scanning impossible for an authorized operator who sets a wide scope.
- Kubernetes, multi-host scheduling, GPU workloads (epic).
- Confidentiality of data from the operator or from the LLM provider.
- Replacing the data envelope (ADR 0002) or the intercept/approval gates.
- Production-readiness claims: the epic forbids them until the gates pass.

## 8. Residual risks

1. A single-host Kata deployment still shares one kernel between the host and the hypervisor. Not measured here.
2. The broker is a new privileged component; its bugs are host-impacting.
3. Core still parses everything guests and targets return. Unbounded or hostile output is a Core-side parser risk.
4. Landlock is optional on the host kernel; hosts without it use a documented unconfined switch (E4).
5. Egress controls on non-HTTP and encrypted traffic give coverage gaps in attribution (#125 records them).
6. Remote MCP and WebFetch-style Core egress (E7, E10) keep a Core-originated connection to the target network even after tool execution moves.
7. Operator misconfiguration (`ARTEX_SANDBOX=off`, wide scope) remains possible; the mitigation is visibility, not prevention.
8. Human approval of model-authored MCP or custom-tool rows is a procedural control.

## 9. Requirement to test mapping

"Exists" means the test function is present on the baseline. I did **not** run any of them, so no pass/fail
statement is made. A test that exercises a different mode from the one the requirement needs is flagged.

| Req | Test(s) that exist today (name, package) | Gap and planned issue |
|---|---|---|
| FC1, E1/E2 Bash never local in `required` | `TestSandboxBashWithoutTaskContextDoesNotRunLocally`, `TestSandboxBashThroughRunnerToWorker`, `TestSandboxScopeErrFailsClosed` (agent); `TestSandboxRequiredRoutesBashAndPausesWhenRunnerDown`, `TestSandboxRequiredRefusesTaskStartWhenRunnerDown`, `TestSandboxCustomCommandRoutesThroughRunner` (server) | none for non-Bash shells: **E3 none yet**, KATA-05/#131 |
| FC1, E6 stdio MCP | `TestSandboxRefusesStdioMCPSpawn` (server); `TestMCPStdioStartsThroughTheDropChain`, `TestMCPStdioRefusesADeniedKey`, `TestMCPStdioWithoutIsolationValidatesAndStartsDirectly` (`off` mode only); `TestArchitectureOfSessionsAndSpawns` (agent) | start-up discovery, `refresh` and add-time discovery in `required` mode: none yet, KATA-10 |
| FC1, E9 script tools | `TestSandboxRefusesScriptTool` (server), `TestScriptToolStartsThroughTheDropChain` (`off`) | none |
| FC1, E8 test endpoint | `TestCustomToolTestEndpointDestinationPolicy`, `TestCustomToolTestEndpointHoldsALeaseWhileTheCommandRuns` | `required`-mode refusal of the test endpoint: none yet, KATA-10 |
| FC1, E10 http tools | `TestSandboxHTTPToolRefusesOutOfScopeURL`, `...ScopedNameResolvingToLoopback`, `...RedirectOutOfScope`, `...OutOfScopeProxy`, `TestSandboxHTTPToolAllowsInScopeURL`, `TestHTTPToolSandboxOffUnchanged` | none |
| FC1, E7 remote MCP | none found for destination policy | none yet, KATA-10 |
| FC1, E11 compiler | `TestExecCompilerSuccessAndStdinOnly`, `TestExecCompilerSyntaxErrorLeaksNoPathsOrEnv`, `TestExecCompilerFailuresAreNotSyntaxErrors`, `TestExecCompilerEnvironmentIsEmpty` (detectvalidate) | isolation of the compiler itself: none yet, KATA-10 (Q6) |
| FC1 build-time guard | `TestArchitectureOfSessionsAndSpawns`, `TestArchitectureRulesCatchViolations` | extend to SDK-added tools (E3): none yet, KATA-05 |
| FC2 no fallback | `TestHelperFailureIsAToolErrorAndNeverAnInProcessFallback` (file helper); `TestSandboxRequiredRoutesBashAndPausesWhenRunnerDown`; `TestExecInSandboxDeadlineIsNotRunnerUnavailable` | broker and LAB-mode tests: none yet, KATA-05 |
| FC3 admission and status | `TestSessionStampsAnUnavailableIsolation`, `TestSessionStampsDisabledAndStaysQuietWhenEnforced` (warn-only today, ADR 0006) | refusal tests: none yet, KATA-05 |
| FC4 exact tool lists | `TestRestrictedProfileToolListIsExactlyTheAllowList`, `TestRestrictedProfileHoldsOnEveryTurn`, `TestRestrictedProfileRefusesAWrongToolList`, `TestNewSessionRefusesToolAddingOptionsForARestrictedSession`, `TestDetectorAgentFullRunAndExactToolList`, `TestConnectionTestCannotRunATool`, `TestRunOnceEnforcesItsRules` | profiles for planner, main, worker, chat, retest: none yet, KATA-03 |
| FC5 server-derived authorization | `TestDetectorAgentToolsAreScopedToTheConversation` | other host tools: none yet, KATA-03 |
| FC6 broker grammar | none (no broker); `TestRunnerHTTPAuthAndEndpoints`, `TestValidateExecRequestBoundsArgv`, `TestComposeSandboxConfigBoundary` cover the runner | none yet, KATA-04 |
| FC7 egress | `TestEgressPolicyAndProxyAllowDenyAndDNSPinning`, `TestSandboxWebFetchBlocksNonScopeIP`, `TestSandboxScopeFromTaskScope`, `TestSandboxScopeQueryFailureDeniesEgress`, `TestSandboxEgressFromTaskAllowRules`, `TestDockerBackendRejectsUnsafeExistingNetwork` | guest-ignores-proxy, non-HTTP, IPv6: none yet, KATA-08; scope source separation: none yet, KATA-08 |
| FC8 workspace | `TestConfineToDirRefusesLinksOutOfTheTaskDirectory`, `TestConfineChild` (agent); workspace tests in `sandbox/workspace_test.go` (not read) | private workspace and artifact collection: none yet, KATA-07 |
| FC9 secrets out of guests | `TestValidateEnvRejectsForbiddenPatternsAndOversizedValues`, `TestDockerSandboxE2EContainment` (needs Docker; not run) | VM-level secret access: none yet, KATA-15 |
| FC10 attribution | none found | none yet, KATA-09 |
| FC11 lifecycle | `TestKillKeepsStateWhenContainerRemovalFails`, `TestKillClearsWorkerOnlyWhenRemovalProven`, `TestDeleteKeepsStateWhenProxyRemovalFails`, `TestSandboxEngineKillsContainersOnPause`, `TestSandboxUnavailablePausePersistsAndSurvivesRestart`, `TestSandboxUnavailablePersistFailureKeepsEnginePaused`, `TestDockerBackendRecreatesDeadWorker` | VM reconcile and no reuse: none yet, KATA-12 |
| FC12 | see E6, E8 rows | KATA-10 |
| FC13 non-root | none | none yet (epic) |
| Cross-VM, adversarial acceptance | none (`agent/adversarial_lab_test.go` exists; its scope was not read) | none yet, KATA-15 |

## 10. Coordination

**#7 (agentic attack classes).** #7 is about what the model is made to do by hostile data (memory poisoning, plan
hijacking, goal drift, tool abuse). This ADR is about what an already-misled agent can reach. They meet at: the
planner holding a shell (section 3, #119); tool abuse through target-influenced arguments (AB1, AB12); poisoned facts
as the one route from guest output back into the plan (AB15). Isolation does not close #7's classes, and #7 does not
close this ADR's. `docs/agentic-attack-audit.md` exists (not read here); #131 should separate "model refused" from
"system blocked", as its text says.

**ADR 0006.** This ADR does not supersede it. It keeps decisions 1 to 9 for `off` mode and for Core-side file tools.
It records that ADR 0006's "Warn, do not refuse" (decision 6) is the opposite of FC3 for secure mode; the owner must
decide whether the two modes coexist (Q2). The consequences "all tasks share uid 30002" and "server stays root" are
the baseline FC13 and KATA-06 change. ADR 0006 consequences about raw sockets (separate runner in its own namespace)
align with KATA-06.

**ADR 0015 and the launcher threat model.** `docs/threat-model-mcp-launcher.md` states in its section 12 that it
could not verify the MCP test API or on-demand paths. Section 2 above does: E6 lists the callers, including start-up
discovery, add-time discovery and `refresh`. It was written under `Status: Draft` and stays authoritative for the
launcher's own surface; this ADR does not reopen its choices.

## 11. Open questions for the owner

- **Q1.** Is a Docker container sufficient as the guest for `required` until Kata exists, or should secure mode
  mean Kata only? This decides how E12 is described to operators.
- **Q2.** Do `off`/ADR 0006 mode and the new secure mode coexist, and is "LAB mode" (FC2) the same as `off`, or a
  third mode with its own banner?
- **Q3.** E3: is `Monitor` in worker and planner sessions intended in `required` mode? If not,
  should it be disabled with `DisableBackgroundTasks` (and what does that cost long scans), or routed through an SDK
  `ExecBackend` that points at the runner? This is confirmed (see E3); PR #197 takes the `DisableBackgroundTasks` option, so this question is about whether to replace it later with an `ExecBackend`.
- **Q4.** Should `task_scope` rows with `source='agent'` keep granting egress? Today an LLM-extracted row does (V
  `server/sandbox.go:75`). The epic says "operator-owned scope".
- **Q5.** Remote MCP (E7): apply the task egress policy and a destination guard in `connectMCP`, or treat remote MCP as
  trusted operator infrastructure outside this boundary?
- **Q6.** The Sigma compiler (E11): accept an operator-named binary on the Core, or run it in a guest? It is off by
  default.
- **Q7.** Should the planner and main agent lose Bash and the file tools entirely (FC4), or only lose them in secure
  mode?
- **Q8.** Is the chat/retest file-tool unconfined mode (E4) acceptable until KATA-07, or is it a blocker for the
  Kata milestone?
- **Q9.** ADR number: confirm 0016 (gap 0008-0010).

## What was not verified

- That E3 works as read: no session was run with `Monitor` in `required` mode, and no existing test does.
- Whether the main agent's context carries a task sandbox context (`server/task_llm.go:775` was only grepped).
- Whether `mcphttp` applies a destination policy.
- The proxy's own rules, the audit log's content, and whether a guest can bypass the proxy under Docker.
- That Landlock is available on any given host; Docker-in-Docker, Kata, KVM and any measured timing.
- The intent of `source='agent'` scope rows (approval workflow).
- `cmd/artex-signal` and the chat-bridge, notify and web-search test handlers beyond a search for process spawns.
- The contents of `docs/agentic-attack-audit.md`, `adversarial_lab_test.go` and the workspace tests.
- All test results: nothing was executed.

## Decision (proposed)

1. Adopt sections 1 to 8 as the baseline for the Kata work; each child issue cites the FC ids it implements.
2. Treat E3 as the first item to confirm and, if confirmed, to close before any Kata work, because it voids the
   `required` guarantee that "Bash never runs locally".
3. Do not extend `artex-runner` into the broker unchanged (FC6).
4. Record test results and limitations next to each FC in the PR that builds it; claim nothing unmeasured.

## Consequences

If accepted, the Kata issues have a fixed vocabulary and a gap list, and the tests listed as "none yet" become their
acceptance tests. If rejected, the inventory in section 2 remains useful on its own. Nothing in this ADR changes
behavior.
