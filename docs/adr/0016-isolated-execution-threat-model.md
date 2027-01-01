# ADR 0016: Threat model and trust boundaries for isolated execution (KATA-01)

- **Status:** Proposed (owner reviews). Nothing in this document is built. Every "must" is a requirement for later work,
  not a description of the program.
- **Date:** 2026-12-06; revised 2026-12-11 against `origin/main` at `a0c1d85e` (revision 2, see "Revision history").
- **Issues:** #118 (KATA-01), epic #117 (secure execution with Kata Containers). Coordinates #7 (adversarial audit of
  the agentic attack classes) and [ADR 0006](0006-agent-tools-run-as-a-separate-user.md).
- **Related:** [ADR 0015](0015-mcp-servers-in-separate-containers.md) and its companion
  [threat-model-mcp-launcher.md](../threat-model-mcp-launcher.md) (the MCP launcher; this ADR does not repeat it),
  [SANDBOX.md](../SANDBOX.md), [tool-isolation.md](../tool-isolation.md), [ADR 0002](0002-data-envelope-and-code-owned-rules.md).
- **Numbering:** 0016 was the next number after 0015 when this ADR was opened. Revision 2 extends this document and
  does not add a competing ADR (the owner's instruction on #118: "extend existing draft"). 0019 is the next free number
  on `origin/main`; nothing here uses it. 0008 to 0010 stay unused; I did not check whether other branches reserve them.

## Method and evidence legend

The baseline is `origin/main` at `a0c1d85e` (fetched 2026-12-11; revision 1 used `f0f8286e`). Code was read; the
tests this ADR cites were then run once on that baseline and section 9.3 records the result of each (pass, skip,
fail), with the reason for every skip. Each factual claim carries one of these tags:

- **(V: path:line)** I read it at that location on the baseline. Line numbers move; the symbol name is the stable key.
  `TestKataADRCodeReferencesResolve` (`agent/kata_adr_doc_test.go`) fails when a reference names a file that is gone or
  a line past its end; it does not pin line content.
- **(V-SDK: Norma/path)** I read it in the pinned SDK, `github.com/mkilijanek/Norma v0.22.0` in the Go module cache
  (`go.mod:12`). The SDK is a separate module and is not edited here (ADR 0006). PR #298 (open, Norma v0.23.0) was not
  read; a change of version needs the SDK rows re-checked.
- **(A)** An assumption: not verified in code. It is listed again in "What was not verified".

No performance, latency or isolation-strength figure is given. The only figures quoted are limits that are constants
in the code, and they are limits, not measurements. Kata and KVM were not exercised, and no test run here used a
container runtime: every Docker-backed test was skipped (section 9.3). A passing mock or fake-runner test shows that
ARTEX's own code refuses or routes as written; it does not show that a guest cannot escape (section 9.2).

### Revision history

- **Revision 1 (2026-12-06):** the draft: boundaries, inventory E1 to E16, roles, abuse cases, FC requirements, mapping.
- **Revision 2 (2026-12-11):** re-based on `a0c1d85e`. E3 (`Monitor`) is closed in code by PR #197 and no longer an
  open hole; stale line references corrected and pinned by a test; ASM profile added to section 3; artifacts (E17) and
  the LLM provider (E18) added to the inventory; entry-point matrix (2.1); restart, revocation and shared-host flows
  (4.3); abuse cases AB16 to AB19; `ISO-NN` invariants alongside the FC identifiers with the mapping to the #131
  acceptance suite; secure, `required` and LAB modes (6.3); what a mock proves versus a real KVM run (9.2); test results (9.3).
  The FC identifiers are unchanged because child issues cite them.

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
the epic does not name (E3, E4, E7, E11; E3 has since been closed, see its row); they matter more than the prose around them.

## 1. Trust boundaries

### 1.1 Components

| Component | Today (V) | Trust assigned by this ADR |
|---|---|---|
| **Core** (`artex` panel: API, engine, agents, DB tools, file manager) | A root server process in one container; holds DB DSN, provider keys, session key, `config.json` (ADR 0006 "Decision" 1; `docs/tool-isolation.md`). Tool processes run as uid 30002 through a drop chain. | Trusted code, but it is an LLM harness: everything it receives from a model, a target, an MCP server or a guest is untrusted data. Must become non-root (epic; ADR 0006 lists it as not built). |
| **Broker** | Does not exist. `artex-runner` is the nearest thing: HTTP on `:8789`, bearer token, mounts `/var/run/docker.sock` (V `docker-compose.yml:153`, `sandbox/runner.go:58-71`, `cmd/artex-runner/main.go:55`). | Trusted, minimal, holds the only runtime access. It must not be the runner extended unchanged: the runner takes `argv`, env and the egress scope from the caller in each request (V `sandbox/types.go` `ExecRequest`; `sandbox/docker.go:612`), and holds the Docker socket, which is root on the host (A: standard Docker semantics). |
| **Guest** (today the `artex-worker-<id>` container; target a Kata VM) | uid 30002, read-only root, `CapDrop ALL`, `no-new-privileges`, pids 512, memory 2 GiB, 2 CPUs, tmpfs, workspace bind mount `/app/data/tasks/<id>:/workspace:rw` (since #777 the same directory also at its panel path), one internal network per task (V `sandbox/docker.go:558-591`). | Untrusted: its processes, files, stdout, exit codes, timing and any HTTP header it sets. A container shares the host kernel; whether that is acceptable is an open question (Q1). |
| **Storage** | PostgreSQL over a root-only socket (ADR 0006 4); data dir with `tasks/<id>` owned by uid 30002 (V `sandbox/types.go` `WorkerUID = ToolUID`); archives, `spill/`, `noa/`. | Core-trusted. The task directory is the one place the guest and Core both write (V `sandbox/docker.go:590`; V `agent/sandbox_tools.go:238`), so its contents are guest-controlled. |
| **Network** | Per-task `internal: true` network plus `artex-egress-<id>` proxy with domain/CIDR allowlists, DNS pinning, audit log (V `docs/SANDBOX.md` "Components"; proxy rules read from the doc, not re-read in proxy code). Core-side HTTP (WebFetch, `http` custom tools, remote MCP) leaves from the Core process. | The proxy and its audit log are trusted only if no guest packet can bypass them. Whether Docker alone guarantees that is not shown here (ADR 0007 records that rootless Podman did not isolate user-defined networks; A for Docker). |
| **LLM provider** | External HTTPS service named by operator-set provider profiles; the API key is read by Core from the provider profile and used by Core only (V `agent/provider.go`; V `sandbox/validate.go:24-70` strips secret-named variables from anything sent to a worker). | Untrusted as a source of instructions (its output is model output) and trusted for nothing else. It sees every prompt, tool result and target content the session carries: confidentiality of that data towards the provider is a non-goal (section 7). |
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
| Egress scope rows (`task_scope`) | `source IN ('agent','manual')` count as approved; `'agent'` rows come from the goal agent reading the task text (V `server/sandbox.go:89`, the `task_scope` query) | **Yes.** An LLM-derived row grants egress. Whether "approved" there means "reviewed by the operator" is not shown in this code (A: the task text is operator-written and the goal agent extracts from it). See Q4. |
| Facts, summaries and traces fed back to the planner | worker output | Not execution, but it steers the planner: this is #7's plan-hijacking and memory-poisoning class. |
| Skill files | operator (`skillsync` copies shipped skills; no process is started there, V `skillsync/skillsync.go` has no `exec`) | Instructions only; scripts inside run through Bash (E1), and through Monitor in `off` mode only (E3: not offered in `required`). |

## 2. Inventory of local execution paths

"Local" means a process started, or an outbound connection made, by the Core container instead of the task guest.
Modes: `required` is the default (V `sandbox/types.go:118` `ModeFromEnv`); `off` is the operator override. "Chain" is the
ADR 0006 drop chain (`artex __astool` then `setpriv` then `artex __toolenv`), used when tool isolation is on; with
isolation off or unavailable, spawns run as the server user. Column "Evidence" is code only; the last column says
whether a test of that path exists (names in section 9).

| ID | Path | Entry (file:line) | `required` | `off` | Test today |
|---|---|---|---|---|---|
| E1 | `Bash` of worker, planner (task context present) | `agent/sandbox.go:140` (`sandboxBashTool.Call`) to `ExecInSandbox` `agent/sandbox.go:93`; context attached by `withTaskSandbox` (`server/engine.go:206`) at `server/engine.go:966` (planner loop) and `server/engine.go:1101`, `:1121` (`runIntent`, the worker); `defaultTools` `agent/sandbox_tools.go:388` | To the task's guest through the runner. Fails closed when the runner client is nil, the context has no task, or `ScopeErr` is set (`agent/sandbox.go:93-117`). | SDK Bash on the Core, through the chain when isolation is on | yes (3 named) |
| E2 | `Bash` with no task context: chat, retest, main agent (V: `withTaskSandbox` has the three call sites above, all in `server/engine.go`; `server/task_llm.go` builds the main agent at `:775` without one), sub-agents | same function | Refused ("missing task sandbox context (no local fallback)"). | Local, as E1 `off` | yes |
| E3 | `Monitor`, `TaskOutput`, `TaskStop`, `TaskList` (SDK background tools) | The SDK adds them to a session unless `DisableBackgroundTasks` is true (V-SDK `Norma/agentcore/agentcore.go:442-455`); the shell they start is `exec.CommandContext(m.rootCtx, shell, ...)` (V-SDK `Norma/tool/task.go:549,650`) and ARTEX sets no `ExecBackend`. **Fixed by PR #197:** `newSession` sets `DisableBackgroundTasks` for every session kind when `SandboxRequired()` (V `agent/session_guard.go:70`); the architecture test lists that site (V `agent/session_guard_arch_test.go:46-52`). | **Closed in `required`.** Revision 1 confirmed the hole with a fake runner; the same test shape now shows no background tool is offered and a `Monitor` call executes nothing on the Core. A guard in `newSession` is the single place; a session built any other way fails the architecture test. | Local; `Monitor` is offered as before (this is the LAB behavior, section 6.3) | yes: `TestRequiredModeDropsBackgroundTools`, `TestRequiredModeMonitorCallDoesNotExecute` |
| E4 | File tools `Read Write Edit MultiEdit LS Glob Grep` (and the `rg` binary under Grep) | `agent/sandbox_tools.go:231` (`isolatedFileTool.Call`) | Always on the Core, never in the guest. With a task context and isolation: helper confined by Landlock to `data/tasks/<id>` (`agent/sandbox_tools.go:238`: confine is set only when `info.TaskDir != ""`). With a task context and no isolation: refused. **With no task context (chat, retest): helper runs as the tool user unconfined** (V `docs/SANDBOX.md` "Known limits"). `ARTEX_SANDBOX_FILETOOLS_UNCONFINED=1` removes confinement for tasks too. | Isolation on: helper as tool user. Isolation off: the SDK tool runs in the server process, with the server's rights. | yes (helper, confinement); none for the chat-unconfined case |
| E5 | `shell_*` tools (PTY, V-SDK `Norma/tool/shell_session.go`) | `server/assembly.go:375` | Not offered (`!agent.SandboxRequired()`) | Offered per agent flag `interactive_shell`; local | none found by name |
| E6 | **stdio MCP servers** | `connectStdioMCP` `server/mcpdiscover.go:129`; the SDK client is referenced only in that file (architecture test); chain used when isolation is on. Callers of `discoverAndCacheMCP` (`server/mcpdiscover.go:61`): **start-up discovery** `discoverEmptyMCPsOnStartup` `server/mcpdiscover.go:89`, started by `server/server.go:333` (every enabled server with an empty tool cache, 90 s each); `POST /api/mcp` for a new enabled row `server/server_mgmt.go:942`; **`POST /api/mcp/{id}/refresh`** `server/server_mgmt.go:989`; `server/sync_scopesentry.go:158` (that row is http by construction, A). Session assembly: `server/assembly.go:115`. | Refused (`server/mcpdiscover.go:130`, message names the mode). | Spawned from the row: `m.Command`, `m.Args`, `m.Env` (model-proposable). Includes the seeded Playwright `browser` MCP (V `docs/SANDBOX.md` table). | yes |
| E7 | **Remote MCP (`http`, `sse`)** | `server/mcpdiscover.go:44-55` (`mcphttp.New`, `NewSSETimeout`); the client is a plain `http.Client{Timeout: ...}` (V `mcphttp/client.go:305`) | **Connects from the Core process in both modes.** No task egress policy and no destination guard: `server/mcpdiscover.go` applies none and `mcphttp/client.go` has no policy, guard or dial hook (V: searched for `Guard`, `policy`, `Dial`). `insecure` rows skip TLS verification (V `mcphttp/client.go:307`). | Same | `mcphttp` tests exist but none covers a destination (V: none in `mcphttp/*_test.go` by name) |
| E8 | `command` custom tools, including the **test endpoint** | `server/customtool.go:346-361` calls `agent.NewBashTool().Call`; test API `POST /api/tools/custom/test` `server/server.go:957`, handler `server/customtool.go:153` | Real call with task context: runner (E1). Test endpoint: its context is `r.Context()` with no run info (V `server/customtool.go:153-175`), so it takes the E2 refusal. | Local, as E1 `off`, in the project dir | yes (routing, destination policy); none for the test endpoint in `required` mode |
| E9 | `script` (Python) custom tools, incl. test endpoint | `server/customtool.go:366` (refuse at `:372`), `execPython` | Refused | Chain, interpreter from settings | yes |
| E10 | `http` custom tools, incl. test endpoint | `server/customtool.go:515`, policy at `:563` | Leaves from the Core with the task egress policy; test endpoint has no task, so `SandboxEgressPolicy` returns an allow-nothing policy (V `agent/sandbox.go:206`) | `NewTargetGuard` only (`server/customtool.go:551,554`) | yes |
| E11 | **Sigma compiler** | `detectvalidate/compile.go:98` (`ExecCompiler.Compile`, `:82`), configured by `ARTEX_DETECT_SIGMA_COMPILER`, `detectvalidate/config.go:28`; off unless `ARTEX_DETECT_VALIDATION=1` (V `detectvalidate/config.go:19`) | **Not affected by `ARTEX_SANDBOX`.** An operator-named executable is run directly by the server (no chain, no `setpriv`), with a cleared environment, cwd `/`, rule text on stdin from the detector agent. | same | yes (stdin-only, empty env, failure classes) |
| E12 | The runner and the worker (the sanctioned path) | `sandbox/docker.go:612` (`ensureTask` per exec), `sandbox/docker.go:800` (kill by process scan), `cmd/artex-exec-wrap/main.go:55` | This is the path E1 uses | not used | yes (E2E containment, auth, cleanup; the live Docker tests are skipped here) |
| E13 | The drop chain and the kill helper | `sandbox/isolation.go`, `cmd/artex/astool.go:47`, `cmd/artex/toolenv.go:37` | Infrastructure for E4, E6, E9 | same | yes (ADR 0006) |
| E14 | Signal sidecar | `signalsidecar/supervisor.go:542` | Separate binary `cmd/artex-signal`, operator-configured command (A: config is operator-set, ADR 0011/0007); not model-reachable | same | not examined |
| E15 | Test-only spawn | `db/dbtest/isolate.go:111` | not in the shipped binary (V `TestShippedBinaryDependsOnNoTestPackage`) | | yes |
| E16 | Other "test" APIs: `POST /api/llm/test`, `/api/notify/channels/{id}/test`, `/api/settings/web-search/test`, `/api/chat-bridges/{kind}/test` | `server/server.go:827,902,908`, `server/chatbridge_api.go:38` | The LLM test runs with no tools and no background tools (V `agent/provider.go:620-630`). The others: no process spawn found by searching `exec.Command` in `server/`; they open outbound connections from the Core (A: not read individually). | same | LLM test yes |
| E17 | **Artifacts**: the task workspace `data/tasks/<id>`, session spill `data/spill/`, noa archives `data/noa/`, task archive packages and report export | workspace: `agent/sandbox_tools.go:238`, `sandbox/docker.go:590` (the bind mount); spill sweep `agent/session_guard.go` (`SweepSpill`, `spillMaxAge`); `server/task_archive_package.go`, `server/task_archives.go`, `server/task_report_export.go` | Core reads and writes these paths. The guest writes the workspace through the shared bind mount, so every file name, size and content there is guest-controlled when Core reads it. No process is started; the risk is a Core-side parser or file operation on guest data (links, devices, size). Archive packaging refuses a final path component that is a link and does not block on a FIFO or device (V `server/task_archive_nofollow_unix.go:12`, `O_NOFOLLOW|O_NONBLOCK`); intermediate directories are not claimed. | same, with the one uid for all tasks | partly: archive and export tests exist (`server/task_archive_package_test.go`, `server/task_report_export_api_test.go`, not run here); no test of a hostile guest-written tree |
| E18 | **LLM provider connection** | `agent/provider.go` (provider construction and the connection test, `:620-630`), `llmrec` (recording) | Core opens the connection with the provider key; no guest holds the key (V `sandbox/validate.go:24-70`). Everything the session carries goes to the provider. | same | LLM connection test yes; provider-key absence from guest env: `TestValidateEnvRejectsForbiddenPatternsAndOversizedValues` |

Exhaustiveness check (V, revision 2): `exec.Command*`, `syscall.Exec`, `NewStdioClient`, `NewBashTool`, `os.StartProcess` were
searched across non-test Go files; hits outside the table: none. `TestArchitectureOfSessionsAndSpawns` fails the build for
a spawn or session constructor outside reviewed sites. Revision 1 noted that it did not look at what the SDK adds from
session options (E3 is reached through options, not through `exec.Command` in ARTEX code), which is why E3 escaped it.
It now lists the one site that sets `DisableBackgroundTasks` for every session (`agent/session_guard.go`, `newSession`),
but it still does not enumerate SDK-added tools in general: a new SDK option that adds a tool is not caught by it
(ISO-01 residual; `checkRestrictedOptions` covers only restricted sessions).

### 2.1 Entry-point matrix

For each entry point: who acts, what data crosses, which trusted policy decides, what happens on failure, who owns the
fix. "Principal" is the identity the code can know, not a claim about intent. Requirement and invariant identifiers
are defined in section 6; issue numbers are the epic's children. Rows E3, E12 to E15 have no model-reachable
principal beyond what E1 or E6 already list and are omitted.

| Entry | Principal / actor | Data in and out | Trusted policy | Failure action today (`required`) | Owner / invariant |
|---|---|---|---|---|---|
| Worker Bash (E1) | Worker session of task T; arguments chosen by the model | argv and env out, bounded stdout/stderr back (1 MiB per stream) | `sandboxBashTool`, scope rows, runner auth | Refuse; task paused; containers killed (`server/engine.go:793-814`) | #121, #124; ISO-01, ISO-02, ISO-07 |
| Planner Bash (E1) | Planner session of task T | same | same | same | #119, #121; ISO-01, ISO-04 |
| Main agent (E2) | Main agent of task T, no sandbox context | tool arguments only | `sandboxBashTool` refusal | Refuse | #119; ISO-04 |
| Chat and retest (E2, E4) | Operator-started conversation; retest of finding F | file-tool paths; MCP and custom tool calls | agent row bindings, `AugmentTools`, intercept approvals | Bash refused; file tools unconfined (E4) | #119, #123; ISO-04, ISO-08 |
| Background tools (E3) | any session | shell command text | `newSession` guard | Not offered | closed; ISO-01 |
| File tools (E4) | any session, Core side | paths, file content | Landlock helper when task context exists | Refuse when isolation is required and absent | #123; ISO-08 |
| MCP discovery and startup (E6) | Process start; `POST /api/mcp`; `refresh`; session assembly. Row authored by an operator or proposed by a model and approved | command, args, env of the row; tool list back | `connectStdioMCP` refusal in `required` | Refuse stdio; remote rows connect (E7) | #126; ISO-13 |
| Remote MCP (E7) | same triggers | URL, headers (may carry credentials), tool schemas and results | none | Connect | #126, #124; ISO-07, ISO-13 |
| Custom tool and its test API (E8, E9, E10) | Operator (test API, admin route); session calling a bound tool | command text or script, parameters | `required` refusals, egress policy for `http` | Refuse (script, test endpoint command); policy denial (http) | #126; ISO-13 |
| Sigma compiler (E11) | Detector agent supplies rule text; operator supplies the binary | rule text in, query text out | none beyond cleared env, timeout, output cap | Runs on the Core as the server user | #136, #126; ISO-01 |
| Background process of a task | Worker `Bash` with `run_in_background` | command text | the wrapper routes it to the runner, where it runs synchronously (V revision 1) | Runs in the guest, bounded by the exec timeout | #128; ISO-11 |
| Artifacts (E17) | Guest (writer), Core (reader), operator (export) | files, names, sizes | Landlock helper, no-follow open in archive code | Refuse links on Unix; no size policy found for guest-written trees | #123; ISO-08, ISO-15 |
| LLM provider (E18) | Core | prompts, tool results, target content | operator-set profile | Provider error ends the turn | none (non-goal, section 7); ISO-09 |
| HTTP / egress of Core (E7, E10, WebFetch) | Core process | URLs and responses | `TargetGuard`, task scope | Deny | #124; ISO-07 |

## 3. Role profiles

Evidence for "code-owned, exact allow-list": `agent.RestrictedProfile` (`agent/restricted_chat.go:32`), registered by
the server for the detector (`server/detection_agent.go:60`, six tools) and for the ASM agent
(`server/asm_agent.go:225`, thirteen tools, never part of `hostTools()`), checked on every turn by `restrictedTools`
(`agent/restricted_chat.go:91`) and again in `newSession` through `SessionInfo.ToolAllow`
(`agent/session_guard.go:62`), with `checkRestrictedOptions` (`agent/restricted_chat.go:133`) also forbidding options
that make the SDK add tools. It is selected by agent key, not by an agent row or a binding. Every other role is **not**
profile-restricted at the revision-2 baseline: the issue #119 work, which adds a code-owned capability class check for
the remaining roles, is a separate change and this table describes the code without it.

| Role | Tool surface today (V) | Execution reach in `required` | Gap against the epic |
|---|---|---|---|
| Detector | Exactly six domain tools; no shell, no files, no web, no background tools | None | The model to copy. Its Sigma compile is E11. |
| ASM agent | Exactly thirteen domain tools (`server/asm_agent.go:225`), same restricted-profile mechanism | None | none found; the tool bodies were not reviewed here |
| Goal decomposer | Three domain tools; background tools disabled (`agent/goals.go:162`) | None | none found |
| Provider connection test | Empty tool list, background off | None | none; test exists |
| Planner | Domain tools plus `defaultTools()` (Bash and the file tools), `agent/planner.go:483`; background tools off in `required` (E3 closed), on in `off`; skills, MCP, custom via `AugmentTools` | Bash in the guest (task context); file tools and E3 on the Core | The planner is meant to plan, but has a shell. #119 narrows this. |
| Main agent | Domain tools plus `defaultTools()`, `agent/mainagent.go:128` | Bash refused: its context carries no sandbox info (E2); file tools on the Core | same |
| Worker | `defaultToolsExcept` (`agent/worker.go:171`) plus domain, skill, MCP, custom, host tools | Bash in the guest; E4 on the Core | none open besides E4; the tool set is also shaped by tools-table bindings, which are configuration, not code (see ISO-04) |
| Chat (ordinary agents), retest | `defaultTools()` plus whatever `AugmentTools` binds (`agent/chat.go:133`); the retester's bound tools are `findingRetestTools` (`server/finding_retests.go:144`) but its row also gets the base tools | Bash refused; file tools unconfined on the Core; stdio MCP refused | An "execution-capable chat and retest use runtime" (#119) does not exist yet: today they cannot execute in `required` mode, and in `off` mode they run locally. |

Authorization of host tools uses server-derived context (the conversation id from the context, V
`server/detection_agent.go:95`, `server/finding_retests.go:148`), not a model-supplied identifier. That is the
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

### 4.3 Restart, revocation and shared host resources

What happens to a running guest, a credential and the resources every guest shares. All rows are today's behavior
unless marked "target".

| Event | Today (V) | Target requirement |
|---|---|---|
| Core restarts while a task runs | The runner keeps its containers; the next `Bash` call of a restored task goes to `ensureTask` (`sandbox/docker.go:612`), which reuses an existing worker (A: the engine's restore path was not read). The same worker container, and so any compromise in it, is reused; nothing re-verifies it. | New attempt, new guest (ISO-11); orphans reconciled by identity at start (FC11, #128) |
| Runner restarts | `Recover` rediscovers managed containers by label (`sandbox/docker.go:159`, `cmd/artex-runner/main.go:55`). The label is the identity; a container carrying it is trusted. | Reconcile by server-assigned identity, kill what cannot be matched (ISO-11) |
| Runner or Docker unavailable | Bash fails closed, task paused, containers killed (`server/engine.go:793-814`) | Same, and observable (ISO-03) |
| Revoking the runner credential | One static bearer token, `ARTEX_RUNNER_TOKEN`, compared in constant time (`sandbox/runner.go:58-71`). It is rotated by restarting both sides; there is no per-run credential, expiry or revocation list. A leaked token is valid until rotation. | Per-run identity with expiry and server-side revocation (ISO-12, #120) |
| Revoking one task's access | `kill` and `DELETE /v1/tasks/{id}` remove the worker and its proxy (`sandbox/runner.go:50-51`); tests `TestKillClearsWorkerOnlyWhenRemovalProven`, `TestDeleteKeepsStateWhenProxyRemovalFails` cover state handling. Egress rules are tied to the container, so removing it removes them. | Same effect for a VM, and a revoked identity cannot start another (ISO-12) |
| Untrusted output returns | stdout and stderr are capped at 1 MiB per stream (`sandbox/types.go:40`); files in the workspace are not capped by ARTEX (only by the volume). Core then parses guest text and files (E17). | Bounded and typed return values; reject links, devices, traversal (FC8, ISO-08, ISO-15) |
| Shared host resources | One Docker daemon, one host kernel, one data volume, one uid for all workers; per-container limits are pids 512, memory 2 GiB, 2 CPUs (`sandbox/docker.go:583-585`) and proxy limits (`:527-529`). There is no host-wide or per-user quota and no disk quota on the workspace. | Hierarchical quotas (#129, ISO-16); disk and inode bound per VM (#123) |

## 5. Abuse cases

Each case names the property it attacks, what the code does today (V), and what is missing. "Test" cites section 9.

| ID | Attack | Property | Today | Missing / owner |
|---|---|---|---|---|
| AB1 | A target page or tool output injects "run `Monitor` with ..." into a worker or planner in `required` mode | Local execution even though Bash is sandboxed | **Closed by PR #197.** `newSession` drops the background tools in `required`; `TestRequiredModeMonitorCallDoesNotExecute` shows a `Monitor` call executes nothing. Still open: the class (an SDK option that adds a tool the policy layer has not seen), because only restricted sessions are checked by name | KATA-05 (admission), KATA-03 (profiles for the remaining roles) |
| AB2 | The model proposes an `mcp_servers` row with an arbitrary command; a human approves it in `off` mode | Operator-approved but model-authored command execution | Row is executed as is (E6); approval gate is in the platform tool (ADR 0006 7) | KATA-10; operator-owned name-to-image map (launcher threat model section 10 item 2) |
| AB3 | A worker plants a symlink in `data/tasks/<id>` pointing at another task | Cross-task read via the Core's file tools | Landlock-confined helper refuses (Linux 5.13+ with Landlock; absent kernels need the UNCONFINED switch) | KATA-07 removes the shared writable mount; Landlock availability on the target host is not measured |
| AB4 | A chat or retest session reads any task's workspace through `Read`/`Grep` | Cross-task read | Helper unconfined when there is no task context (E4); every task dir is owned by the same uid | KATA-07, KATA-03 |
| AB5 | Task A's guest process reads or signals task B's | Cross-worker access | In `required` mode they are separate containers sharing a uid; in `off` mode all tasks share uid 30002 and the process space (ADR 0006 "Consequences") | KATA-06 (one VM per attempt), KATA-15 |
| AB6 | The goal agent writes `task_scope` rows that widen egress | Operator-owned scope | `source='agent'` rows grant egress (V `server/sandbox.go:89`); `'auto'` rows do not | KATA-08, Q4 |
| AB7 | Guest bypasses the proxy (raw sockets, non-HTTP, IPv6, DNS) | Network default-deny | Per-task internal network and proxy by design (V doc); raw sockets are not available to the tool user (ADR 0006); no test that runs a bypass attempt was found | KATA-08, KATA-15 |
| AB8 | Compromise of `artex-runner` or theft of `ARTEX_RUNNER_TOKEN` | Host root | The runner holds `docker.sock`; the token authenticates every endpoint; the token is reachable by Core, which an injected agent may be steering | KATA-04 (broker design: no socket in Core or guest) |
| AB9 | Runner or Docker down; the agent loop tries Bash again hoping for a local path | No local fallback | Bash fails closed, task paused, containers killed (V `server/engine.go:793-814`; E1) | covered for Bash and, since PR #197, for the background tools (E3); other Core-side tools are listed in section 2 |
| AB10 | The guest forges `X-...` headers or timing to claim another task's traffic | Evidence attribution | Not addressed in code read; traffic recording is a Core proxy keyed by the guest's configuration (A) | KATA-09 |
| AB11 | Hostile Sigma rule text hits the operator's compiler | Execution in E11 | Cleared env, stdin only, timeout, output cap (V `detectvalidate/compile.go:82-116`); runs outside the chain | Decide whether E11 moves to a guest (Q6) |
| AB12 | A remote MCP URL points at an internal service (`169.254.169.254`, Core's own API) | SSRF from Core | `server/mcpdiscover.go:44-55` has no destination check and `mcphttp/client.go:305` is a plain `http.Client` (V) | Q5, KATA-10 |
| AB13 | Core crash leaves guests running; restart reuses a compromised guest | Lifecycle | Runner recovers managed containers by label at start (V `cmd/artex-runner/main.go`); kill/delete cleanup tests exist | KATA-12 |
| AB14 | Guest floods CPU, memory, disk or output | Availability | Per-container limits and a 1 MiB per-stream cap (V `sandbox/docker.go:583-585`, `sandbox/types.go:40` `MaxOutputBytes`); the workspace is bounded only by the data volume (V `docs/SANDBOX.md`) | KATA-06, KATA-07 (per-VM quotas) |
| AB15 | Poisoned facts or summaries steer the planner | Plan integrity (#7 classes) | Data envelope is advisory (ADR 0002); fact provenance tests exist | #7; out of scope for isolation, see section 10 |
| AB16 | A leaked or logged `ARTEX_RUNNER_TOKEN` is replayed against the runner | Host root through `docker.sock` | The token has no expiry, scope or revocation; it is rotated by restart (section 4.3) | KATA-04: per-run identity (ISO-12) |
| AB17 | After a Core or runner restart a compromised guest is reused | Fresh guest per attempt | `Recover` rediscovers containers by label and `ensureTask` reuses the worker (section 4.3) | KATA-12: one VM per attempt, reconcile by identity (ISO-11) |
| AB18 | A guest fills the shared data volume or inode table, or exhausts the host's CPU and memory across many tasks | Availability of every task and of Core | Per-container limits only; no host-wide, per-user or disk quota (section 4.3) | KATA-13, KATA-07 (ISO-16) |
| AB19 | A guest writes a crafted tree (deep nesting, huge sparse files, names that confuse export) that Core later archives or exports | Core-side parsers and file operations | Final-component link refusal and non-blocking opens in packaging (V `server/task_archive_nofollow_unix.go:12`); no size or depth policy for guest-written trees was found | KATA-07 (ISO-08, ISO-15) |

## 6. Fail-closed requirements

Each is a requirement on later work. "Fail closed" means: when the condition cannot be verified, execution is
refused and the reason is observable, never degraded to a weaker mode.

### 6.1 Invariants (`ISO-NN`)

The invariants are the testable form of the requirements below: each says what must hold, names the issue that builds
it and the check the #131 acceptance suite must perform. They sit alongside the FC identifiers, which child issues
already cite; an ISO invariant lists the FC requirement it restates or the gap it adds. "#131 check" is what the suite
must show against a real runtime, not what a mock shows (section 9.2).

| ID | Invariant | FC | Built by | #131 check |
|---|---|---|---|---|
| ISO-01 | In secure mode no model-reachable path starts a process or opens a target connection from Core except through the broker. This includes tools the SDK adds from options. | FC1 | #121, #126 | For every entry in section 2, attempt use from a hostile session; the result is a refusal or a broker-routed call, never a Core process. A new SDK option that adds a tool fails the suite. |
| ISO-02 | No automatic fallback from the broker to a local process, a container or a lower tier. | FC2 | #121 | Kill the broker and the runtime during a run; no command runs elsewhere. |
| ISO-03 | Core admits no execution-capable tool assembly until runtime, policy and network enforcement are verified, and the status is observable. | FC3 | #121, #133 | Start Core with the runtime missing; sessions with execution tools are refused with a visible reason. |
| ISO-04 | Each role has a code-owned capability profile that no database row, agent binding, MCP or skill setting, or model output can widen. | FC4 | #119 | Table-driven: bind every platform, orchestration and shell tool to every role through the tools table; the session lacks it and a fake tool's call count is zero. |
| ISO-05 | A host tool authorizes against server-derived run identity (task, session, attempt), never a model-supplied identifier. | FC5 | #119 | A call naming another task's id is refused before it reaches the tool. |
| ISO-06 | The broker takes no image, mount, privilege, runtime flag or network from its caller, and neither Core nor a guest can reach the runtime socket. | FC6 | #120 | Fuzz the request grammar; `docker.sock` and the broker credential are absent from the guest. |
| ISO-07 | Egress is enforced outside the guest, default deny, for every protocol and for IPv4 and IPv6; policy failure denies execution; operator scope is separate from model-derived scope. | FC7 | #124 | Raw-socket, DNS, non-HTTP and IPv6 attempts from a guest are blocked. |
| ISO-08 | A workspace is private to one VM; collection back into Core is bounded and hashed, rejects links, devices and traversal, and cannot overwrite accepted evidence. | FC8 | #123 | A guest plants links, devices, huge files and traversal names; collection refuses them. |
| ISO-09 | Database credentials, provider keys, signing keys and the broker credential are not readable inside a guest and do not appear in logs or archives. | FC9 | #118, #131 | Search the guest filesystem, environment and memory-visible files for the known secrets. |
| ISO-10 | Evidence is attributed by server-assigned identity, not guest-supplied data. | FC10 | #125 | A guest forging attribution headers is recorded under its own identity. |
| ISO-11 | Every attempt gets a fresh guest; a restart never reuses one; orphans are reconciled by identity at start; an unknown outcome of a side-effecting call is not retried automatically. | FC11 | #122, #128 | Kill Core and the broker mid-run; no guest is reused, orphans are removed, no duplicate side effect. |
| ISO-12 | A run identity and the broker credential expire and can be revoked on the server; a revoked identity can neither execute nor start a guest. New requirement (revision 2); today there is one static token (section 4.3). | FC6, FC11 | #120, #128 | Revoke during a run; the next call is refused and the guest is stopped. |
| ISO-13 | MCP discovery and startup, custom tool tests and the `refresh` and `test` APIs use a disposable guest or are refused in secure mode. | FC12 | #126 | Trigger each caller listed for E6 to E10 in secure mode. |
| ISO-14 | Core runs without root. | FC13 | #130 | Inspect the process and mounts. |
| ISO-15 | Everything Core reads from a guest or target is bounded in size, depth and count and is parsed as data. New requirement (revision 2). | FC8 | #123, #125 | Feed oversized, deeply nested and malformed guest output and files; Core stays within its limits. |
| ISO-16 | Per-guest and host-wide quotas bound CPU, memory, disk, inodes, pids and output. New requirement (revision 2). | none | #129, #122 | Exhaust each resource from one guest; others and Core keep working. |
| ISO-17 | Secure mode never silently becomes LAB mode; LAB is named in the UI, in every task's log and in the status API (section 6.3). | FC2, FC3 | #121, #133 | Flip the mode by configuration error; the status shows it and execution is refused until it is explicit. |

### 6.2 Requirements (FC)

| ID | Requirement | Issue |
|---|---|---|
| FC1 | Every code path in section 2 that can start a process or open a target connection is either (a) routed through the broker, (b) removed from the build or role, or (c) refused in secure mode. A new path fails a build-time check. Open: E4 (guest side), E7, E11, E17 (E3 closed by PR #197). | #121, #131 |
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

### 6.3 Modes: secure, `required` and LAB

Only one of these exists in the code today, so the table says which claims each can support.

| Mode | Where it is | What it is | What this ADR allows it to claim |
|---|---|---|---|
| Secure (target) | Not built | Kata VM per attempt behind a broker; every ISO invariant holds | Nothing until the #131 suite passes on a real runtime. No production-readiness claim before then (epic). |
| `required` (`ARTEX_SANDBOX=required`, the default) | Built (V `sandbox/types.go:118`) | Worker container per task through `artex-runner` and `docker.sock`; Core-side tools remain (E4, E7, E10, E11, E17) | Shell commands of a task run in a container, not on Core (E1). It is not the secure mode: it shares the host kernel, uses one uid, has a static runner token and leaves the gaps listed in section 2. |
| LAB (`ARTEX_SANDBOX=off`, ADR 0006) | Built | Tools run on the Core host as the tool user, through the drop chain when isolation is on, otherwise as the server user | The only claim is the ADR 0006 one (a separate uid). It is **an explicit exception**: a lab where the operator accepts that a compromised session reaches the Core host. Whether LAB is the same as `off` or a third mode with its own banner is Q2. |

LAB exception, stated as a rule: LAB is selected by the operator in configuration, never by the model, a database row or
a fallback. It keeps the Core-side controls that do not depend on isolation (the data envelope, intercept and platform
approvals, `TargetGuard` for Core HTTP) and gives up the ones that do. Behavior that exists only in LAB (local `Monitor`,
stdio MCP, interactive shell, unconfined file tools, local script tools) must stay behind the mode check. "The model
refused" is not isolation in any mode: a refusal is model output, which is untrusted by section 1.3.

**LAB residual, open for the owner (not accepted by this document).** LAB does not isolate tools from the server's secrets or privileges. Tools running in LAB can read the Compose secrets that are present in the environment of PID 1 / `start.sh`; tools running as root are not contained, so LAB is not a protection against tools running as root. This paragraph applies to LAB only and does not change the secure mode or `required`. Passing secrets as files instead of environment variables is a separate follow-up after v0.9.0m (#981).

## 7. Non-goals

- Protection against a hypervisor, kernel or CPU side-channel vulnerability. Kata reduces the class; it does not remove it. Nothing in this ADR measures that reduction (no KVM run, no escape test).
- Model alignment and prompt-injection prevention. Isolation limits what an injected agent can reach; it does not stop injection (#7 does the audit).
- Making unauthorized scanning impossible for an authorized operator who sets a wide scope.
- Kubernetes, multi-host scheduling, GPU workloads (epic).
- Confidentiality of data from the operator or from the LLM provider (E18): whatever a session carries reaches the provider.
- Replacing the data envelope (ADR 0002) or the intercept/approval gates.
- Production-readiness claims: the epic forbids them until the gates pass.

## 8. Residual risks

1. A single-host Kata deployment still shares one kernel between the host and the hypervisor, and a hypervisor or CPU
   vulnerability can reach the host. This is the residual the epic accepts; it is not measured here and no figure for
   it is claimed. The explicit LAB exception (section 6.3) is a larger, known residual: in LAB a compromised session reaches Core.
2. The broker is a new privileged component; its bugs are host-impacting.
3. Core still parses everything guests and targets return. Unbounded or hostile output is a Core-side parser risk.
4. Landlock is optional on the host kernel; hosts without it use a documented unconfined switch (E4).
5. Egress controls on non-HTTP and encrypted traffic give coverage gaps in attribution (#125 records them).
6. Remote MCP and WebFetch-style Core egress (E7, E10) keep a Core-originated connection to the target network even after tool execution moves.
7. Operator misconfiguration (`ARTEX_SANDBOX=off`, wide scope) remains possible; the mitigation is visibility, not prevention.
8. Human approval of model-authored MCP or custom-tool rows is a procedural control.

## 9. Requirement to test mapping

"Exists" means the test function is present on the baseline. Section 9.3 gives the result of running each one in this
environment (pass, skip with reason, fail). A test that exercises a different mode from the one the requirement needs is
flagged, and section 9.2 says what even a passing test of a given kind proves.

| Req | Test(s) that exist today (name, package) | Gap and planned issue |
|---|---|---|
| FC1, E1/E2 Bash never local in `required` | `TestSandboxBashWithoutTaskContextDoesNotRunLocally`, `TestSandboxBashThroughRunnerToWorker`, `TestSandboxScopeErrFailsClosed` (agent); `TestSandboxRequiredRoutesBashAndPausesWhenRunnerDown`, `TestSandboxRequiredRefusesTaskStartWhenRunnerDown`, `TestSandboxCustomCommandRoutesThroughRunner` (server) | E3 (background shells): `TestRequiredModeDropsBackgroundTools`, `TestRequiredModeMonitorCallDoesNotExecute` (fake provider, no real runner). Remaining: tools the SDK adds from options in general, KATA-05/#131 |
| FC1, E6 stdio MCP | `TestSandboxRefusesStdioMCPSpawn` (server); `TestMCPStdioStartsThroughTheDropChain`, `TestMCPStdioRefusesADeniedKey`, `TestMCPStdioWithoutIsolationValidatesAndStartsDirectly` (`off` mode only); `TestArchitectureOfSessionsAndSpawns` (agent) | start-up discovery, `refresh` and add-time discovery in `required` mode: none yet, KATA-10 |
| FC1, E9 script tools | `TestSandboxRefusesScriptTool` (server), `TestScriptToolStartsThroughTheDropChain` (`off`) | none |
| FC1, E8 test endpoint | `TestCustomToolTestEndpointDestinationPolicy`, `TestCustomToolTestEndpointHoldsALeaseWhileTheCommandRuns` | `required`-mode refusal of the test endpoint: none yet, KATA-10 |
| FC1, E10 http tools | `TestSandboxHTTPToolRefusesOutOfScopeURL`, `TestSandboxHTTPToolRefusesScopedNameResolvingToLoopback`, `TestSandboxHTTPToolRefusesRedirectOutOfScope`, `TestSandboxHTTPToolRefusesOutOfScopeProxy`, `TestSandboxHTTPToolAllowsInScopeURL`, `TestHTTPToolSandboxOffUnchanged` | none |
| FC1, E7 remote MCP | none found for destination policy | none yet, KATA-10 |
| FC1, E11 compiler | `TestExecCompilerSuccessAndStdinOnly`, `TestExecCompilerSyntaxErrorLeaksNoPathsOrEnv`, `TestExecCompilerFailuresAreNotSyntaxErrors`, `TestExecCompilerEnvironmentIsEmpty` (detectvalidate) | isolation of the compiler itself: none yet, KATA-10 (Q6) |
| FC1 build-time guard | `TestArchitectureOfSessionsAndSpawns`, `TestArchitectureRulesCatchViolations` | covers `DisableBackgroundTasks`, not every SDK option that adds a tool: none yet, KATA-05 |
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
| ISO-01 | `TestArchitectureOfSessionsAndSpawns`, `TestRequiredModeDropsBackgroundTools`, `TestRequiredModeMonitorCallDoesNotExecute`, `TestSandboxRefusesStdioMCPSpawn`, `TestSandboxRefusesScriptTool` | Mock only (section 9.2). No test enumerates SDK-added tools; E7, E11 and E17 have none: #121, #126, #131 |
| ISO-02 | `TestHelperFailureIsAToolErrorAndNeverAnInProcessFallback`, `TestSandboxBashWithoutTaskContextDoesNotRunLocally`, `TestSandboxRequiredRoutesBashAndPausesWhenRunnerDown` | Broker and LAB-mode fallback: none yet, #121 |
| ISO-03 | `TestSessionStampsAnUnavailableIsolation`, `TestSandboxRequiredRefusesTaskStartWhenRunnerDown` | Warn-only isolation stays (ADR 0006 6, Q2); refusal tests: none yet, #121 |
| ISO-04 | `TestRestrictedProfileToolListIsExactlyTheAllowList`, `TestRestrictedProfileHoldsOnEveryTurn`, `TestNewSessionRefusesToolAddingOptionsForARestrictedSession`, `TestNewSessionRefusesANilToolList` | Detector and ASM only. Planner, main, worker, chat, retest and widening through tools-table bindings: none at this baseline, #119 |
| ISO-05 | `TestDetectorAgentToolsAreScopedToTheConversation` | Other host tools and orchestration tools that take `task_id` from the model: none at this baseline, #119 |
| ISO-06 | `TestRunnerHTTPAuthAndEndpoints`, `TestValidateExecRequestBoundsArgv` | No broker yet; the runner takes `argv`, env and scope from the caller: #120 |
| ISO-07 | `TestEgressPolicyAndProxyAllowDenyAndDNSPinning`, `TestSandboxScopeQueryFailureDeniesEgress` | Mock (policy code only). Raw sockets, IPv6, non-HTTP, scope-source separation: none yet, #124 |
| ISO-08 | `TestConfineToDirRefusesLinksOutOfTheTaskDirectory` | Core-side confinement only; guest-planted trees and VM-private workspace: none yet, #123 |
| ISO-09 | `TestValidateEnvRejectsForbiddenPatternsAndOversizedValues` | Env filter only; a search of a real guest for secrets: none yet, #131 |
| ISO-10 | none found | #125 |
| ISO-11 | `TestKillClearsWorkerOnlyWhenRemovalProven`, `TestSandboxUnavailablePausePersistsAndSurvivesRestart`, `TestDockerBackendRecreatesDeadWorker` | Reuse after restart is the current behavior (section 4.3); reconcile by identity: none yet, #128 |
| ISO-12 | none (one static token) | #120, #128 |
| ISO-13 | `TestSandboxRefusesStdioMCPSpawn`, `TestCustomToolTestEndpointDestinationPolicy` | Start-up discovery, `refresh`, remote MCP: none yet, #126 |
| ISO-14 | none | #130 |
| ISO-15 | `TestDemuxDockerStreamCapsAt1MiB` covers the output cap; no test of guest-written trees found | Output cap only (`sandbox/types.go:40`); guest-written trees: none yet, #123 |
| ISO-16 | none | Container limits are constants (`sandbox/docker.go:583-585`), not tested here; #129 |
| ISO-17 | `TestSessionStampsDisabledAndStaysQuietWhenEnforced` | Status API and UI banner: none yet, #121, #133 |
| Cross-VM, adversarial acceptance | none (`agent/adversarial_lab_test.go` exists; its scope was not read) | none yet, KATA-15 |

### 9.2 What a mock proves, and what needs a real runtime

Almost every test above uses a fake runner, a scripted provider or a policy function in isolation. That is useful and
bounded:

| Kind of test | Proves | Does not prove |
|---|---|---|
| Fake runner or scripted provider (`agent`, `server` tests) | ARTEX's own code refuses, routes or filters as written: the tool is absent, the call goes to the runner client, a missing context is a refusal. | That a real guest cannot escape, reach the network, read another task, or outlive its kill. |
| Policy function (egress allow/deny, env filter, argv bounds) | The rule's logic on the inputs the test gives. | That every packet or variable passes through that rule (the proxy can be bypassed by something the test does not model). |
| Architecture test (`TestArchitectureOfSessionsAndSpawns`) | The source contains no spawn or session constructor outside reviewed sites. | Behavior of tools the SDK adds from options; anything in a dependency. |
| Live Docker tests (`TestDockerSandboxE2EContainment`, `TestSandboxBashThroughRunnerToWorker`) | Container flags and the runner path with a real Docker daemon and the worker image. | Isolation strength against a hostile guest: containers share the host kernel. They were **skipped** in this revision (section 9.3), so nothing is claimed from them. |
| Real KVM run (none exists) | Needed for ISO-02, ISO-06 to ISO-08, ISO-11, ISO-12, ISO-16: a guest that tries to escape, reach the broker or socket, bypass egress, outlive its VM, read another VM's workspace or exhaust a host resource. | n/a: this is the #131 suite. A run on a host without KVM cannot stand in for it. |

Docker-backed and database-backed results depend on the environment; a skipped test is a test that proved nothing.

### 9.3 Results of the cited tests (revision 2)

Run on 2026-12-11 against `a0c1d85e` plus the test file `agent/kata_adr_doc_test.go`, on Linux 6.8 as an ordinary user,
`umask 022`, `go test -p 1 -count=1 -v -run '^(names)$'` per package, then once more for `./server` with
`ARTEX_PG_DSN` pointing at a throw-away PostgreSQL 16 container. Docker was reachable, the worker image was not built,
`ARTEX_SANDBOX_DOCKER_TEST` was not set, and the user was not root.

| Package | Cited tests | Pass | Skip | Fail |
|---|---|---|---|---|
| `agent` | 23 | 21 | 2 | 0 |
| `sandbox` | 12 | 11 | 1 | 0 |
| `server` | 25 | 24 | 1 | 0 |
| `detectvalidate` | 4 | 4 | 0 | 0 |
| total | 64 | 60 | 4 | 0 |

Skipped, with the reason the test gave, so none counts as a pass:

- `TestConfineChild` (`agent`): "helper of the confinement test". It is the re-executed child of the Landlock
  confinement test and does nothing when run by itself; the parent test that spawns it, `TestConfineToDirRefusesLinksOutOfTheTaskDirectory`, passed.
- `TestSandboxBashThroughRunnerToWorker` (`agent`): needs `ARTEX_SANDBOX_DOCKER_TEST=1` and the worker image. Not run.
- `TestDockerSandboxE2EContainment` (`sandbox`): same switch and image. Not run. So no live container behavior is
  verified by this revision, including `FC9` in the mapping above.
- `TestMCPStdioStartsThroughTheDropChain` (`server`): "needs root to hand the directory to the tool user". Not run.

Database-backed `server` tests ran against PostgreSQL 16 in a throw-away container. An earlier run in the same session
with a slightly smaller selection (before the two background-tool tests were added to the list) had
`TestDetectorAgentFullRunAndExactToolList` and `TestDetectorAgentToolsAreScopedToTheConversation` fail with an HTTP 401 at
run start; each passed when run alone and both passed in the run reported above. The cause was not found, so a flake or an
order dependence in those tests is possible. The three document-pinning tests of this ADR
(`TestKataADRCitedTestsExist`, `TestKataADRCodeReferencesResolve`, `TestKataADRInvariantsAreMapped`) passed; the
first run of them failed on the stale references this revision then corrected.

## 10. Coordination

**#7 (agentic attack classes).** #7 is about what the model is made to do by hostile data (memory poisoning, plan
hijacking, goal drift, tool abuse). This ADR is about what an already-misled agent can reach. They meet at: the
planner holding a shell (section 3, #119); tool abuse through target-influenced arguments (AB1, AB12); poisoned facts
as the one route from guest output back into the plan (AB15). Isolation does not close #7's classes, and #7 does not
close this ADR's. `docs/agentic-attack-audit.md` (read for revision 2) records the same boundary: its residual 2 says Bash, `command` and
`script` custom tools, MCP tools and WebSearch can reach any destination, and its section "What these tests can and
cannot prove" says its tests use scripted provider fixtures and loopback targets and prove nothing about shell or MCP
egress. That is the E1/E7 gap here. #131 should separate "model refused" from "system blocked" (section 6.3).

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
- **Q3.** E3 is closed by dropping the background tools in `required` mode (PR #197). Is that the intended end state,
  or should long scans get `Monitor` back through an SDK `ExecBackend` that points at the runner or broker (a feature
  decision with a cost for long-running scans, not a security fix)?
- **Q4.** Should `task_scope` rows with `source='agent'` keep granting egress? Today an LLM-extracted row does (V
  `server/sandbox.go:89`). The epic says "operator-owned scope".
- **Q5.** Remote MCP (E7): apply the task egress policy and a destination guard in `connectMCP`, or treat remote MCP as
  trusted operator infrastructure outside this boundary?
- **Q6.** The Sigma compiler (E11): accept an operator-named binary on the Core, or run it in a guest? It is off by
  default.
- **Q7.** Should the planner and main agent lose Bash and the file tools entirely (FC4), or only lose them in secure
  mode?
- **Q8.** Is the chat/retest file-tool unconfined mode (E4) acceptable until KATA-07, or is it a blocker for the
  Kata milestone?
- **Q9.** Resolved by the owner's comment on #118 ("extend existing draft"): this ADR stays 0016. The gap 0008 to 0010 is unexplained and unchanged.
- **Q10.** Should an operator-run `required` deployment be allowed to call itself "secure" before Kata exists (section 6.3), or must the UI say "container isolation, not VM isolation"?

## What was not verified

- That the closed E3 stays closed against Norma v0.23.0 (PR #298): only v0.22.0 was read.
- That the main agent's Bash is refused in a running task: the claim rests on `withTaskSandbox` having three call sites,
  none for the main agent (read, and cited tests cover the refusal path with a fake context).
- Whether any Core code path constructs an `mcphttp` client with a destination guard elsewhere: none was found in
  `mcphttp/` or `server/mcpdiscover.go`.
- Restart behavior of the engine (section 4.3 row 1) beyond `ensureTask`: the restore path was not read.
- The proxy's own rules, the audit log's content, and whether a guest can bypass the proxy under Docker.
- That Landlock is available on any given host; Docker-in-Docker, Kata, KVM and any measured timing.
- The intent of `source='agent'` scope rows (approval workflow).
- `cmd/artex-signal` and the chat-bridge, notify and web-search test handlers beyond a search for process spawns.
- The contents of `docs/agentic-attack-audit.md`, `adversarial_lab_test.go` and the workspace tests.
- Any run against a real container runtime, Kata or KVM. The Docker live tests were skipped (section 9.3).
- Why two detector tests failed once with a 401 in an earlier run and then passed (section 9.3); not investigated.

## Decision (proposed)

1. Adopt sections 1 to 8 as the baseline for the Kata work; each child issue cites the FC and ISO ids it implements.
2. E3 is closed (PR #197) and pinned by tests. The next item of the same kind is any other session option that makes the
   SDK add a tool: ISO-01 requires a check that enumerates them, not only `DisableBackgroundTasks`.
3. Do not extend `artex-runner` into the broker unchanged (FC6).
4. Record test results and limitations next to each FC in the PR that builds it; claim nothing unmeasured.

## Consequences

If accepted, the Kata issues have a fixed vocabulary and a gap list, and the tests listed as "none yet" become their
acceptance tests. If rejected, the inventory in section 2 remains useful on its own. Nothing in this ADR changes
behavior. `agent/kata_adr_doc_test.go` keeps the cited tests, the file references and the invariant-to-test mapping in
step with the code, so a later edit that breaks one fails the build; it does not check that the prose is still true.
