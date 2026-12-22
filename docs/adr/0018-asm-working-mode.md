# ADR 0018: ASM working mode (scheduled external attack surface management)

- **Status:** Accepted with the owner decisions of section 13 (2026-12-07); delivered in phases, see section 10.
- **Date:** 2026-12-07
- **Issue:** #220 (scheduled work, ASM working mode, prompt template).
- **Related:** [ADR 0016](0016-isolated-execution-threat-model.md) (E3 background tools, trust boundaries),
  [ADR 0015](0015-mcp-servers-in-separate-containers.md), [ADR 0013](0013-task-report-export.md),
  [ADR 0004](0004-versioned-migrations-stage-2.md), [ADR 0002](0002-data-envelope-and-code-owned-rules.md),
  [ADR 0001](0001-webfetch-destination-policy.md), [../SANDBOX.md](../SANDBOX.md),
  [../tool-isolation.md](../tool-isolation.md), [../design-analyst-accounts.md](../design-analyst-accounts.md).
- **Method:** statements about ARTEX come from files read on `main` at `9e5f2b3a`, cited by path. File and function names
  were read, not run. Anything not read is marked **(to verify)**. Numbers marked "proposed" are starting values, not
  measurements.

## Implementation status (update 2026-12, `main` at `f98992d8`)

This ADR records the decisions of 2026-12-07; the text below is kept as decided. What `main` does differently, or
did not build, is listed here; [ADR 0022](0022-deterministic-asm-core.md) and [ADR 0021](0021-asm-partial-run-baseline.md)
amend it formally. "Pending #N" means an open pull request, not shipped behaviour.

- **Run pipeline.** A run is no longer driven by the agent alone: deterministic planning, discovery and fingerprint stages
  run first, then an optional LLM stage, then finalize (`server/asm_pipeline.go`, ADR 0022 C8). Completeness depends on
  the deterministic stages, the CT check of every seed domain (`asmDiscoveryGate`) and the coverage manifest, not on
  `asm_finish_run` (section 4.5). A run without an LLM still produces inventory, coverage, diff and summary, but no new
  findings, and it resolves none (ADR 0022 C8 update).
- **Tools not built:** `asm_dataset_search` (sections 4.1, 4.3) and `asm_subdomain_probe` (question 13: passive discovery
  only). There is no passive-DNS provider: names come from CT and DNS records under the seed domains.
- **Scope and guard.** Control-plane ranges are always refused as owned CIDRs; only private ranges can be allowed, with
  confirmation (`scope_allow_private`). Owned ASNs are frozen by the runner at start (`asmFreezeAtStart`);
  `asm_whois_asn` is the fallback. The guard uses its own forbidden-address list (`isForbiddenAddr`), not
  `db.EvaluateEgress`. Active tools probe only hosts the run recorded. Evidence is cleaned by `asmClean`, not the ADR 0013
  pipeline.
- **Baseline and findings (section 5).** Removal and resolution are coverage-qualified (`MissedRuns`, ADR 0022 C1/C2), and a
  model finding resolves only after a model-driven re-check (`producer_not_run` otherwise). The inventory CSV
  reconciliation is not wired: `DiffOptions.Inventory` is never set (`server/asm_run.go`), so `shadow_it_candidates` and
  `possibly_decommissioned` are always empty. ASM findings have no exploration node and emit no per-finding
  `finding_created` event; the run summary is the notification, opt-in per channel (`on_asm_run`).
- **Artifacts (section 6).** Six files: `coverage.json` (the coverage manifest) joins the other five and the ZIP;
  `actions.log` is stored uncompressed. `asm_get_context` returns baseline counts and the page size, not a first page.
- **Prompt.** `ASMDefaultPrompt` is fixed text with no placeholders; placeholders are filled only in a schedule's own
  prompt.
- **UI (section 9).** ASM has its own page (`/system/asm`, runs at `/system/asm/run`, API inventory at
  `/system/asm/apis`); there is no Pentest/ASM mode selector, no dry-run classifier, no next-run column and no ASM badge
  in the task list. Pending #487: a last-complete-baseline vs latest-run card; pending #490: the API operation detail.
- **Added since:** the API inventory (#314; migrations 5012-5014, 5018, 5019; read routes and exports under
  `/api/asm/schedules/{id}/api-inventory`), the schedule-scoped asset, endpoint and observation tables (5015), the
  coverage manifest (5016), durable discovery work items (5017), the `api_doc_paths` scope key, stale-run recovery
  (`asmEndStaleRun`, #385), and the RoE, retention, language and out-of-window columns of `asm_schedules`. A newly enabled
  schedule sets `last_slot` to now and does not start a run at once; `roe_valid_until` also caps every run. Pending #472:
  guarded retrieval of the approved `api_doc_paths` during a run (section 4.2 "bodies not stored" then has that
  exception); pending #489: per-operation schema, claim-change and evidence read routes.
- **Migrations.** ASM shipped as 5007 and 5012-5019 (see [schema-upgrade.md](../schema-upgrade.md)); section 1 lists the
  ledger as it was at `9e5f2b3a`.

## 1. Recon: what exists today

| Area | Fact (file) | Consequence for ASM |
|---|---|---|
| Triggers | `db/triggers.go` `AgentTrigger`: `interval_sec` plus five event conditions, attached to a **custom agent** only. `server/scheduler.go` `Scheduler.step` calls `fireIntervals`, which calls `Server.StartTriggeredRun` (`server/conversations.go:642`). The only schedule is "every N seconds since `last_fire`": no cron, no time window, no timezone. | Reuse the tick loop and the per-agent queue. A cron plus window schedule is new. |
| What a fire creates | `runTriggeredRun` makes a **conversation** (`pg.CreateConversation`), not a task. Interval fires have `taskID == 0`. | Findings, assets, scope, notifications and report export are task-keyed, so an ASM run needs a task row (section 3.2). |
| Built-in agents | `db/db.go` `builtinAgents` (goals, planner, mainagent, worker, auto, pentest) are seeded with `ON CONFLICT (key) DO UPDATE`. The detector is seeded separately (`server/detection_agent.go`, advisory lock `detectorSeedLock`). | The ASM agent is seeded like the detector: own seed, editable prompt, code-owned tools. |
| Code-enforced tool policy | `agent/restricted_chat.go`: `RestrictedProfile{Tools, Allow, DefaultPrompt}`, registered by agent key with `SetRestrictedToolProfile` (`server/detection_agent.go:60`). `ChatAgent.Chat` takes an early branch (`agent/chat.go:113`), never calls `AugmentTools`, and `newSession` (`agent/session_guard.go`) refuses the session unless the tool names equal the allow list exactly and no SDK option adds a tool (`checkRestrictedOptions`: WebFetch, WebSearch, Skills, Todos, AskUser, Plan, Memory ...). The detector has six tools, none with a run, finding or task argument; the run is resolved from the conversation id (`intercept.ConvIDFromContext`). | This is the exact precedent. The ASM agent is a second restricted profile (key `asm`). Editing the prompt cannot add a tool. |
| E3 (background tasks) | ADR 0016 E3: the SDK adds `Monitor`, `TaskOutput`, `TaskStop`, `TaskList` unless `DisableBackgroundTasks` is true; `Monitor` runs `bash -c` and is not routed to the runner; PR #197 sets the option in `required` mode. The restricted chat path is one of the three reviewed places that set it. | A restricted profile already closes E3. ASM must not use a base-tools session in any mode. |
| Sandbox | `ARTEX_SANDBOX=required` (default) runs agent shells in a per-task worker behind a per-task egress proxy with domain/CIDR allow lists and DNS pinning (`docs/SANDBOX.md`). DB-only tools (`report_finding`, `insert_assets`) run in the panel. | ASM tools are Go code in the panel (no shell), so the sandbox does not wrap them. Their egress needs its own guard (section 4.4). |
| Existing network policy | `agent/webfetch_policy.go`: three checks per destination (initial URL, every redirect hop, dial hook that dials the checked addresses), control-plane denylist, `db.EvaluateEgress`. | Reuse the destination decision and pinning for HTTP probes. |
| MCP scanners | nmap, nuclei, ffuf, sqlmap, hashcat, medusa and others are MCP servers. The MCP launcher threat model lists nmap out-of-scope scans as unmitigated (`docs/threat-model-mcp-launcher.md` row E3 of that document, a different E3 from ADR 0016: "no per-task L3 control"). | None of them can be in the ASM tool set. ASM gets its own typed, narrow tools. |
| Scope data | `company_scope` (`db/schema.sql:116`) holds `domain`, `ip`, `cidr`, `icp`, `keyword` per company; `tasks.company_id` links a task to it. No ASN kind, no exclusion list. | Owned domains and CIDRs can come from here; ASNs, exclusions, wordlist and sensitive paths cannot (section 4.2). |
| Findings | `findings` rows are task-keyed (`task_id`, `asset_ids`, `severity`, `status`, `evidence`, `report`), `node_id` nullable. Notifications: `notify/event.go` `Snapshot.Kind` = `finding_created` / `finding_status_changed`; `server/notifier.go` has realtime and digest steps per channel with a severity filter **(to verify the filter fields in `db` notification channels)**. | New high/critical ASM findings notify through the existing pipeline if they are written as ordinary findings. |
| Run artifacts | No generic per-task or per-run file store in `db` or `server`. Spill files live under `<data>/spill/<kind>/<id>` (`agent/output_files.go`); report export builds a ZIP in `export-staging` (ADR 0013). | Run artifacts need their own storage (section 6). |
| UI | `web/src/components/agent-editor.tsx` `AgentTriggersTab` (custom agents only); task list and detail under `web/src/app/(main)/function/tasks`. | New schedule editor and a run history view (section 9). |
| Migrations | `db/migrations`: `0001`-`0004`, `5001`-`5006`. `5006_intercept_decision_actor.sql` is shipped. `db/schema.sql` is frozen and pinned by `db/schema_gate_test.go`. ADR 0004: fork migrations are numbered on `main` only, never reserved on a branch. | New tables go in a migration, not in `schema.sql`. |

**Migration number collision.** `docs/design-analyst-accounts.md` lines 662 and 787 plan `5006_finding_assignee.sql` as
"the next free fork number after 5005". That number is now taken on `main` by `5006_intercept_decision_actor.sql`. The
analyst-accounts design has to be renumbered by its owner. This ADR reserves nothing (ADR 0004): the ASM migration takes
the first free number at merge time, which is `5007` today, and the same rule applies to every phase below.

## 2. Decision summary

1. ASM is **a new schedule type that creates tasks**, not a custom agent with an interval trigger. The schedule is a new
   table (`asm_schedules`), evaluated by a new `Scheduler.fireASM` step next to `fireIntervals`.
2. Each run is **one task** (so findings, assets, notifications and export work) driven by **one restricted agent**,
   key `asm`, with no task engine (no goals, planner or workers).
3. Tool policy is **code**: a restricted profile with about a dozen typed tools. There is no shell, no WebFetch, no MCP,
   no custom tool, no skill. Scope, ownership, rates, user agent and stop conditions are enforced inside the tools. The
   prompt is advice; it grants nothing.
4. Everything the issue calls computed (ownership status, `changes.json`, finding `status`, inventory reconciliation,
   baseline carry-over, severity floor) is computed by **server code**, not by the model.
5. Run outputs are stored in the database (`asm_run_artifacts`); the previous complete run's `assets.json` and
   `findings.json` are the next run's baseline.

## 3. Mapping onto existing triggers and agents

### 3.1 Why not "a custom agent plus an interval trigger"

It would work only for a prompt, which the issue forbids as the enforcement mechanism. A custom agent gets the base
tools through `AugmentTools`; a restricted profile is selected by agent key and cannot be widened by bindings. Triggers
also carry no scope, no run window, no baseline and no run record. A custom agent's tool bindings are editable in the
UI; the ASM tool list must not be.

### 3.2 Why a task per run, and what a "task" is here

Findings, assets, company scope, notification events and the ZIP export all hang off `tasks`. A conversation has none
of them. So `ASMRunner.Start(schedule)` creates a task (name `ASM <schedule> <date>`, `company_id` from the schedule,
`coverage_enabled=false`) and a conversation for the `asm` agent, and records both in `asm_runs`. The task engine
(`startTaskEngine`, planner, workers, `reconcileConcurrency`) is **not** started for it. The detector does the same for
its run: tools resolve the run from the conversation id, never from an argument.

Risk, **(to verify in phase 3)**: every code path that scans tasks by status (queue admission, timeout watcher,
resume-on-restart, task-create trigger `NewTasksSince`) must skip ASM tasks. Proposed: a lookup `asm_runs.task_id`,
not a new `tasks` column, so that an older binary after rollback sees an ordinary task row (it may list it, it must not
start an engine: confirm by reading the resume path before choosing).

### 3.3 Schedule semantics

New in `asm_schedules`: `cron` (5-field), `timezone`, `window_start`, `window_end` (local time, may cross midnight),
`enabled`. `fireASM` runs each tick (the existing 5 s `tick`) and starts a run when:

- the cron slot since `last_slot` is due, **and** `now` is inside the window, **and** no run of this schedule is active
  (one at a time; a run still active at the next slot is a `skipped_overlap` row, not a queue);
- a missed slot (server down) starts at most one run when the server returns inside the window, otherwise a
  `skipped_window` row. No catch-up burst.

The window end is a hard deadline: the run context is cancelled at `window_end` and the tools refuse any active action
after it (checked per call, in code). The conversation's own cap comes from `agentRunSeconds(agentKey)`
(`server/conversations.go:582`); that is per agent, so ASM passes the remaining window as a per-run override
**(to verify: a small parameter on `runConversationSync`)**.

## 4. Tool policy enforced in code

### 4.1 Profile

Register `agent.SetRestrictedToolProfile("asm", ...)` in a new `server/asm_agent.go`, always (as the detector does), so a
conversation of this key can never run with another list. `Allow` is the list below. `checkRestrictedOptions` already
rejects every SDK-added tool. `agent/session_guard_arch_test.go` already covers that `newSession` is the only builder.

| Tool | Class | What it does (all in Go, no subprocess) |
|---|---|---|
| `asm_get_context` | read | Scope summary, limits, window end, run mode (first run or not), baseline counts. No secrets. |
| `asm_get_baseline` | read | Paged baseline (assets, findings of the previous complete run), wrapped as untrusted data (ADR 0002 envelope). |
| `asm_ct_lookup` | passive | Certificate transparency query for a seed domain (one configured provider). |
| `asm_dns_query` | passive/light | A, AAAA, CNAME, MX, NS, TXT, CAA for a name. Names must be under a seed domain. |
| `asm_whois_asn` | passive | RDAP, ASN and BGP prefix lookup. |
| `asm_dataset_search` | passive | Internet-scan dataset query with a server-held key (Shodan or ZoomEye class). Optional; off without a key. |
| `asm_subdomain_probe` | light active | DNS resolution of `label.seed` for labels from the **configured** wordlist, capped at `wordlist_max`. The model supplies no labels. |
| `asm_port_scan` | light active | TCP connect scan (no raw packets, no SYN) of one in-scope IP, ports = configured top-N plus the custom list. Port list is not a parameter. |
| `asm_service_probe` | light active | Banner read and protocol handshake on an open port found by this run. |
| `asm_tls_inspect` | light active | Handshake only: certificate chain, SANs, protocol versions, cipher suites. |
| `asm_http_fingerprint` | light active | One GET of `/` (and `/robots.txt`, `/.well-known/security.txt`), status, title, selected headers, redirect chain re-checked per hop. No body kept beyond a capped title and header set. |
| `asm_path_check` | light active | One unauthenticated GET per path of the **configured** sensitive-path list. Path is chosen by index into that list, not free text. |
| `asm_record_asset` | write | Records an observation. Ownership is computed by code (4.2); the model cannot set it. |
| `asm_record_finding` | write | Records a finding: asset, class (an enum), evidence, CVE ids, recommendation. Severity floor and `kev` come from code (4.3). |
| `asm_finish_run` | write | Supplies the narrative part of `summary.md` and ends the run. The server composes the rest. |

None of these has a run, task, schedule or target-scope parameter. Hosts and IPs are parameters, and every active tool
passes through one function, `asmGuard.Check(action, host/ip)`, before any socket is opened.

### 4.2 Allowed versus forbidden, mapped to what ARTEX has

| Forbidden in the issue | How the code makes it impossible, not just discouraged |
|---|---|
| Exploitation, payload verification | No tool sends a payload: HTTP tools send fixed GETs, the path list is configured, there is no body or method parameter. No `Bash`, no `WebFetch`, no MCP (`sqlmap_*`, `nuclei_*` are not in `Allow`; `checkToolNames` fails the session otherwise). |
| Authentication attempts | No credentials argument, no `task_credentials` access, no `hydra`, `medusa` or login tool. The HTTP client never follows a 401 flow and sends no `Authorization`. |
| Directory or parameter brute force, fuzzing, crawling | `asm_path_check` takes an index into a configured list; `asm_http_fingerprint` fetches only the three fixed paths and does not parse links. `asm_subdomain_probe` uses only the configured wordlist (`wordlist_max` entries, hard cap in code). No `ffuf_*`. |
| Load or availability impact | Token buckets per host and global (4.5), connect timeout and a per-call deadline, a ceiling on concurrent connections per host. The model cannot change them. |
| WAF/IDS evasion | One fixed user agent from the schedule (the field is not a tool parameter), no header parameters, no fragmentation (connect scan only), no proxy rotation, no retry-around-block (4.5). |
| Storing content beyond classification | Response bodies are not stored. Titles and selected headers are capped; evidence strings are capped (proposed 4 KiB each) and scrubbed with the ADR 0013 scrub pipeline. |
| Leaving scope | `asmGuard` (4.3). |

Allowed passive and light active actions in the issue map one to one to the tools above; "internet-scan datasets via
provided API keys" is `asm_dataset_search`, held server-side like LLM keys.

### 4.3 Scope enforcement and the "candidate / unverified" rule

New package `asm/` (pure Go, table-tested, no I/O except the injected resolver and dialer):

- `asm.Scope` parsed from `scope.yaml`: seed domains, owned CIDRs, owned ASNs, exclusions (domains, CIDRs, IPs),
  custom ports, wordlist, sensitive paths. Validated at save: syntax, no
  private or control-plane ranges in owned CIDRs unless the operator confirms.
- `Scope.Classify(host) -> {owned | candidate/unverified | excluded}`:
  1. exclusion list first, for the name and for every resolved IP (a later discovery does not override it);
  2. **owned** only if the name is a seed domain or a subdomain of one **and** every resolved A/AAAA address lies in an
     owned CIDR (ASNs are expanded to prefixes at run start by `asm_whois_asn` and the list frozen in the run row);
  3. an IP literal is owned if inside an owned CIDR;
  4. everything else, including a name under a seed domain that resolves outside the owned ranges (cloud, CDN, SaaS),
     is `candidate`, `ownership: unverified`.
- `asmGuard.Check(action, target)` is called by every `light active` tool. It allows an active action only on `owned`,
  resolves **once**, and dials exactly the checked address (the pinning pattern of `agent/webfetch_policy.go`), so DNS
  rebinding does not move a probe out of range. Each redirect hop is classified again; a hop to a non-owned target ends
  the fetch and logs `skipped: left scope`. It also applies the control-plane denylist (`db.EvaluateEgress`,
  `TARGET_CONTROL_PLANE`), so a name that resolves to 169.254.169.254 is refused even if an operator listed it.
- `asm_record_asset` ignores any ownership the model might state: the stored `ownership` is `Classify` of the recorded
  host at record time. A passive-only discovery that was never classified as owned is stored `candidate`.
- Every refusal returns a short machine reason to the model (`OUT_OF_SCOPE`, `EXCLUDED`, `HOST_STOPPED`,
  `RATE_WAIT_TIMEOUT`, `WINDOW_CLOSED`) and is written to `actions.log`.

Defence in depth **(open question 6)**: the tools run in the panel, so the per-task egress proxy of `ARTEX_SANDBOX` does
not apply. Option: dial through the per-task SOCKS5 proxy, which supports arbitrary TCP (the connect scan) and already
enforces a CIDR allow list with DNS pinning, with the owned CIDRs as that list. This duplicates the in-process guard on
purpose: an `asmGuard` bug then still cannot reach a foreign range. Cost: the ASM run needs a per-task proxy container
and the runner.

### 4.4 Severity and finding status are not the model's

- A code table maps finding classes to a **severity floor**: exposed RDP/SMB/DB port, exposed admin console, exposed
  `.git`/`.env`/backup path, KEV-listed CVE → critical; expired or untrusted certificate on a served host, TLS 1.0/1.1
  only, known critical/high CVE → high; and so on, following the issue's severity criteria. The model supplies class,
  evidence and recommendation; the server sets severity from the table (the model may propose a different value, which
  is logged and ignored unless the owner says otherwise, **open question 8**).
- CVE matching and the KEV flag come from a local CVE and KEV dataset, not from the model's memory
  **(open question 7: which dataset and how it is refreshed)**.
- `status` (`new`, `existing`, `resolved`) comes from the diff against the baseline, by a fingerprint
  `sha256(asset_key | class | stable_detail)`. A finding present in the baseline and absent in a complete run is
  `resolved`; in a partial run it is left as `existing` (not resolved), so a stopped run cannot close findings.

### 4.5 Rate limits, user agent, stop conditions (per-task config)

All in `asm_schedules.limits` (JSONB, validated server-side, hard ceilings in code that config cannot exceed):

```
{ "rps_per_host": 2, "rps_global": 20, "max_conns_per_host": 2,
  "user_agent": "ASM-agent/1.0 (+contact)", "wordlist_max": 200, "top_ports": 1000,
  "run_max_tool_calls": 3000, "run_max_tokens": 2000000,
  "stop": { "consecutive_5xx": 3, "latency_factor": 5, "waf_block_statuses": [403, 429], "waf_block_count": 3 } }
```

`user_agent` must be non-empty and contain a contact (validated), and is applied by the one HTTP client constructor.
`run_max_tokens` counts the input plus output tokens of the run's LLM calls; cache reads are not counted (each call counts
its input without the cache read, plus its output). The `cache_read_tokens` and `cache_write_tokens` counters still report them.
Limits are enforced by a shared limiter in `asm/` that **blocks** the tool call until a slot is free (bounded wait, then
`RATE_WAIT_TIMEOUT`), so the model cannot burst by calling tools in parallel.

Stop conditions are a per-host circuit breaker in code: after N consecutive 5xx, a latency above `latency_factor` times
the host's first-three-request median, or N WAF-like responses, the host moves to `stopped` for the rest of the run;
every later active tool call on it returns `HOST_STOPPED`, with no retry path. The breaker state and the reason go to
`actions.log` and into `summary.md` ("skipped due to stop conditions").

The `asm_` tools pass through the per-run cost limits of ADR 0012 (budget and coverage ledger) **(to verify the hook)**.

## 5. Baseline carry-over

- Source: `asm_run_artifacts` rows `assets.json` and `findings.json` of the latest run of the same schedule with
  `status='complete'` (a run is complete only if `asm_finish_run` was reached before `window_end`, no host-independent
  error occurred, and the counters show the discovery phase ran). A partial or failed run never becomes the baseline.
- First run: baseline is `{"assets":[],"findings":[]}`, `asm_get_context.first_run=true`. `changes.json` then has
  `initial: true` and lists everything as `new`; the notification rule in section 8 does not alert on assets, only on
  high/critical findings.
- Delivery to the model: `asm_get_context` carries counts and the first page; `asm_get_baseline(page)` pages the rest
  (page size proposed 200 assets). The baseline is stored data from the target (banners, titles, header values) and is
  fed to the next model as **untrusted data** through the ADR 0002 envelope, not as prompt text. Stored prompt injection
  that survives from run to run is a real risk of this design (section 11).
- `baseline.json` is therefore a **view**: built by code from the two artifacts, never stored separately and never
  writable by the model. The issue's "`baseline.json` of run N+1 = `assets.json` + `findings.json` of run N" holds by
  construction.
- `changes.json` is computed by `asm.Diff(baseline, current)` in Go: new and removed assets, opened and closed ports,
  version changes, certificate changes (fingerprint, expiry, issuer), new, existing and resolved findings. The model
  never writes it.
- `inventory_export.csv` is stored on the schedule (size cap 2 MiB, columns `host`/`ip` mapped at upload) and compared in
  the same `asm.Diff` step: `shadow_it_candidates` and `possibly_decommissioned` are lists in `changes.json`. It is
  never passed to the model.

## 6. Run artifacts and where they live

New tables (one migration, first free fork number at merge time, header `-- downgrade-safe: yes: new tables only`):

```
asm_schedules(id, name, enabled, company_id, cron, timezone, window_start, window_end,
              scope JSONB, limits JSONB, prompt TEXT, inventory BYTEA NULL, inventory_name TEXT,
              last_slot TIMESTAMPTZ, created_at, updated_at)
asm_runs(id, schedule_id, task_id, conversation_id, status, started_at, finished_at, window_end,
         complete BOOL, owned_prefixes JSONB, counters JSONB, stop_reason TEXT)
asm_run_artifacts(run_id, name, content BYTEA, sha256, size, truncated BOOL, created_at,
                  PRIMARY KEY (run_id, name))
```

`asm_run_artifacts.name` is one of `actions.log`, `assets.json`, `findings.json`, `changes.json`, `summary.md`
(plus `baseline.json` as a generated view on download). They are written by the server at run end (`actions.log` is
appended during the run through a size-capped buffer, then compressed). Why the database and not `<data>/asm/...`: backup
and restore already cover it, there is no path-handling surface for the tool user (cf. `agent/output_files.go`), and the
artifacts are small relative to ordinary activity rows. Caps (proposed): `actions.log` 16 MiB then truncated with a flag,
the JSON files 32 MiB each; retention by count per schedule (open question 5).

Findings and assets are also written to the normal tables (`findings`, `assets`, with `task_id` = the run's task and
`worker='asm'`) through the existing `db` insert paths, so the Findings and Assets pages, status workflow, ticket id and
ADR 0013 export work unchanged. `assets.json` and `findings.json` are exports of this run's rows plus carried-over
`first_seen`, `last_seen`. The automatic detection trigger (`autoDetect` in `Scheduler.step`) must skip findings with
`worker='asm'`: they are exposures, not exploited vulnerabilities **(to verify in `NewFindingsSince` and
`detection_engine.go`)**.

Download: `GET /api/asm/runs/{id}/artifacts/{name}` and a ZIP of the five files (same header-only bearer rule as the ADR
0013 route).

## 7. Run window, limits and the agent prompt

- The default system prompt is the template of #220, stored as `DefaultPrompt` for the `asm` profile
  (`agent/asm_prompt.go`), with placeholders (`[organisation]`, `[RoE-ID]`, `[scanner egress IPs]`, `[N]`, `[X]`, `[Y]`,
  user agent, window, report language) filled at run start from the schedule. The editable copy lives in `asm_schedules.prompt`; empty means the default.
- Prompt-level text that restates a hard rule (forbidden actions, scope) stays as guidance for the model; section 4 is the
  enforcement. A prompt edit that deletes a rule changes nothing the model can do.
- The untrusted-content tail of `restrictedSystem` is appended as for the detector, because every tool result is target
  data.

## 8. Notification on new high/critical

Findings written as ordinary findings already produce `finding_created` events through the existing notifier
(`server/notifier.go`), subject to each channel's severity filter and realtime or digest mode. That satisfies "notify on
new high/critical" with no change, but yields one message per finding. Proposed addition, **phase 5**: one
`asm_run_completed` event per run, emitted by code only when the run has new `high` or `critical` findings (or ended
abnormally), carrying schedule name, counts by severity, top three new findings and the run link. It needs an
extension of `notify/event.go` (`Snapshot` is finding-shaped) and `Notifier.itemFor`. Per-finding events for
`worker='asm'` can then be suppressed on channels that opt in to the summary **(open question 9)**.

**Webhook to a local address (#239 D13).** A webhook, chat or e-mail channel whose address is loopback or link-local
(`127.0.0.1`, `localhost`, `169.254.169.254`) is refused at connection time, so the summary reaches a local receiver only
when the operator sets `ARTEX_NOTIFY_ALLOW_LOCAL=1` (`docker-compose.yml` passes it through; unset means off). This is
deliberate and stays the default: the notification address is admin-configured, but a hijacked admin session could
otherwise aim it at the metadata endpoint or another local service and read the start of the answer from the delivery
history. The check runs at dial time, so a name that resolves to a local address after configuration is caught too;
private (RFC 1918) addresses are allowed, since an intranet Mattermost or relay is the usual use. The refusal message
names the variable. Under Docker `127.0.0.1` is the container itself; a receiver on the host is reached at a private
gateway address (for example `host.docker.internal`), which needs no opt-in. Nothing in the ASM path widens this: the summary uses the same channels and the same guard.

## 9. UI changes

- Task creation (`web/src/app/(main)/function/tasks`): a mode selector "Pentest / ASM". ASM shows the schedule form
  (cron, timezone, window, scope YAML editor with server-side validation and a dry-run "classify these hosts" box,
  limits, prompt with "reset to default", inventory CSV upload). It creates an `asm_schedules` row, not a task.
- A schedule list with next run, last run status, counters, enable switch, "run now" (still subject to the window
  unless the operator confirms an out-of-window run, **open question 10**).
- Run history per schedule: status, `complete` flag, counters, links to the task, the five artifacts, and a rendered
  `changes.json` (new, removed, resolved).
- ASM tasks carry a badge in the task list and open a read-only run view (no planner or worker panes).
- No change to `AgentTriggersTab`: ASM is not a custom-agent trigger.

## 10. Phased delivery (small PRs, each mergeable alone)

| # | PR | Content | Acceptance (issue checklist item) | Behaviour change alone |
|---|---|---|---|---|
| 1 | `asm/` package | `Scope` parse and `Classify`, `asmGuard`, limiter, circuit breaker, `Diff`, unit and fuzz tests. No server wiring. | Scope rules: exclusion wins, CDN-hosted name is `candidate`, rebinding and redirect-out cases refused. Backs "tool policy blocks ... regardless of prompt" and "rate limits, user agent and stop conditions configurable" (config validation). | none |
| 2 | Schema and `db` layer | Migration (three tables), CRUD, config validation, API for schedules and runs (no scheduling, no runs). | "Rate limits, fixed user agent and stop conditions configurable per task" (stored and validated). | none (new tables) |
| 3 | Passive tools and the `asm` profile | `server/asm_agent.go`, `asm_get_context`, `asm_get_baseline`, `asm_ct_lookup`, `asm_dns_query`, `asm_whois_asn`, `asm_record_asset`, `asm_record_finding`, `asm_finish_run`; seeded agent; `Allow` list test mirroring `agent/restricted_chat_test.go`; test that bindings and agent-row edits cannot add a tool. | "Tool policy blocks exploitation / auth / fuzzing tools regardless of prompt": a session with `Bash`, `WebFetch`, any MCP or custom tool bound to `asm` still gets exactly the list. | none until runnable (manual run only) |
| 4 | Active tools | `asm_subdomain_probe`, `asm_port_scan`, `asm_service_probe`, `asm_tls_inspect`, `asm_http_fingerprint`, `asm_path_check`, behind `asmGuard`; integration tests against local fixture servers (in-range, out-of-range, redirect-out, 5xx storm, slow host). | Scope and stop conditions enforced on real sockets; `actions.log` line per active action. | none (manual run only) |
| 5 | Run orchestration and artifacts | `server/asm_run.go`: create task and conversation, run, finalise; deterministic artifacts; baseline carry-over; first-run path; partial versus complete; `asm_run_artifacts` download API. | "`baseline.json` of run N+1 = `assets.json` + `findings.json` of run N"; "`actions.log`, `assets.json`, `findings.json`, `changes.json`, `summary.md` stored as run artifacts". Test: two runs against a mutable fixture, assert `changes.json`. | manual "run now" only |
| 6 | Scheduler | `Scheduler.fireASM`: cron, timezone, window, overlap and missed-slot rules; watermark in `last_slot`; hard stop at window end. | "Scheduler runs ASM tasks on a cron-like schedule within the configured run window". Tests with an injected clock: cross-midnight window, restart inside and outside the window, overlap. | scheduled runs start (feature enabled per schedule) |
| 7 | Notification | `asm_run_completed` event, suppression option, tests. | "summary notification when there are new high/critical findings". | opt-in per channel |
| 8 | UI | Mode selector, schedule editor, run history, artifact downloads, default prompt with reset. | "New task mode 'ASM' selectable ... template is the default system prompt (editable)". | UI only |
| 9 | (optional) egress hardening | Route active tools through the per-task SOCKS5 proxy (open question 6). | Out-of-range dial fails at the proxy even with the guard disabled in a test. | none |
| 10 | (proposed) operator egress proxy | ASM traffic through a proxy the operator defines, and non-HTTP traffic from an internal network through an SSH tunnel to an exit host, independent of the workers and of every other ARTEX proxy (section 14.7). | The tests listed in section 14.7. | only for a deployment or schedule that sets a proxy |

PRs 1 to 5 can land with no scheduled run anywhere. Order 8 can move up after 2 if the owner wants the form early; it
must not enable a schedule before 3 to 6 are in.

## 11. Risks

1. **A guard bug scans a third party.** The worst failure for an ASM product. Mitigation: one `Check` function used by
   every active tool, exclusion first, single resolve and pinned dial, redirect re-check, fixture tests for rebinding,
   CNAME to CDN and IPv6/IPv4-mapped forms, optional proxy layer (phase 9). `asm_record_asset` never trusts model-stated
   ownership.
2. **Stored prompt injection across runs.** Banners, titles and certificate fields reach the next run through the
   baseline. Mitigation: data envelope, no tool can change scope or limits, the tool list is fixed, the model's output
   (findings) is classified by code. Residual: a poisoned finding text shown to a human in the UI and in notifications
   (scrub and cap, as in ADR 0013).
3. **Scope and RoE data are operator input.** A wrong CIDR is an unauthorised scan. Mitigation: confirm step on save, the
   dry-run classifier, an `authorization` block (RoE id, approver, valid-until) on the schedule that the scheduler
   enforces (expired authorisation = no run, **open question 3**).
4. **Task-table side effects.** ASM tasks must not enter the pentest engine paths (3.2). A missing skip is a silent
   wrong-run bug.
5. **LLM cost and drift.** A model-driven discovery run is non-deterministic; two runs over the same surface can differ
   and generate false "removed/new" changes. Mitigation: deterministic tool coverage (the code, not the model, decides
   which ports and paths are scanned per owned host: consider a code-driven enumeration phase with the model only
   interpreting, **open question 1**), `complete` gating, and a "not observed in N consecutive complete runs" rule before
   an asset is reported removed (proposed N=2).
6. **Passive data providers.** CT, passive DNS and scan datasets have rate limits, terms of use and keys. Failure of one
   must degrade the run, not fail it.
7. **Source IP reputation.** Repeated scans from one egress IP can be blocked by the target's own WAF; the stop conditions
   make that visible instead of retrying.
8. **Legal and RoE.** The software cannot know whether an owned range really is owned. The authorisation fields are
   records, not proof.
9. **ARTEX_SANDBOX interplay.** In `required` mode the panel does not run agent shells; ASM adds panel-side network
   probes. This is a new class of panel egress and must be listed in ADR 0016's boundary table when phase 4 lands.

## 12. Open questions for the owner

1. **Who drives enumeration?** (a) The model chooses which in-scope hosts to probe with which tool (flexible, drifts run
   to run); (b) a code-driven pipeline enumerates every owned host with the fixed set of light active checks and the
   model only classifies, correlates and writes the summary (repeatable, cheaper, less "agentic"). The ADR assumes (a)
   with deterministic gating. Which do you want, or (b) for the active phase and (a) for passive discovery?
2. **Scope source of truth.** `scope.yaml` stored on the schedule (assumed), or `company_scope` extended with ASN and
   exclusion kinds so that the Assets and Findings pages share it? Should assets recorded by ASM be auto-attributed to
   the task's company?
3. **Authorisation record.** Enforce RoE id, approver and valid-until as hard gates on the schedule (assumed), or only
   store them?
4. **Run identity.** One task per run (assumed), or one long-lived task per schedule with a run per cron slot? The
   second keeps the task list short but mixes findings of different dates under one task.
5. **Retention.** How many runs of artifacts to keep per schedule, and may `actions.log` be dropped earlier than the JSON
   files?
6. **Egress hardening.** Is the second layer (dial through the per-task SOCKS5 egress proxy, phase 9) required before the
   first scheduled run, or may phase 1 to 8 ship with the in-process guard only?
7. **CVE and KEV data.** Which source (NVD feed, CISA KEV JSON, vendor, an existing MCP), where is it stored, and how is
   it refreshed in an air-gapped install? Without it, "matching CVEs" must be left to the model, which the ADR avoids.
8. **Severity authority.** Code floor with the model unable to raise or lower it (assumed), or may the model raise
   severity with a required evidence field?
9. **Notification shape.** Is one `asm_run_completed` summary enough, or do you want per-finding messages as today? Which
   channels (Signal, Telegram, webhook) should receive the ASM summary?
10. **Out-of-window "run now".** Forbidden, allowed with a confirm, or allowed only for users with a specific role (see the
    analyst-accounts design)?
11. **Permissions.** Which accounts may create or edit ASM schedules and scope? In the analyst-accounts design this is
    probably an admin-only action; confirm.
12. **Language.** `summary.md` language: a per-schedule field (assumed) or the global output language
    (`agent/output_language_test.go` suggests one exists)?
13. **Subdomain brute force.** Allowed at all in the first release (the issue allows a small wordlist), or passive-only
    first and brute force in a later PR?
14. **Migration number.** `5007` today; if the analyst-accounts design renumbers to `5007` first, ASM takes the next. Fine,
    or do you want the analyst-accounts design fixed first?
15. **Removal semantics.** Report an asset as removed after one complete run without it (the issue), or after N=2
    (this ADR's proposal, to absorb scan noise)?

## 13. Owner decisions (2026-12-07)

The owner answered the questions of section 12: **1 to 15 as the assumptions stated in this ADR, except 13.**

- Q13 (subdomain brute force): **passive discovery only in this release.** No DNS brute force and no wordlist; the tool
  `asm_subdomain_probe` and the `wordlist_max` limit are not built. Subdomains come from certificate transparency,
  passive DNS and the seed records. A later ADR may add brute force.
- Q1 to Q4, Q6 to Q12, Q14, Q15: as assumed in section 12 (model chooses probes with code gating; `scope.yaml` on the
  schedule; authorisation as a hard gate; one task per run; phases 1 to 8 may ship with the in-process guard; severity is
  a code floor; one `asm_run_completed` summary; admin-only schedules; summary language is a per-schedule field;
  migration number is the first free one at merge; an asset is reported removed after two consecutive complete runs).
- Q5 (retention) and Q10 (run now outside the window) had no stated assumption. Working defaults, open to change: keep
  the artifacts of the last 10 runs per schedule and drop `actions.log` of runs older than the last 3; "run now" outside
  the window is allowed only for an admin, after a confirmation, and is recorded in the run.
- Q7 (CVE and KEV source) was assumed to stay open. Until the owner names a source the guard sets no KEV flag from data;
  the model may only quote CVE ids found in banners, marked as unverified.

## 14. Amendments

The decisions above are unchanged. This section records how the run's execution and accounting changed with #330 and
#331 (slices S1 to S6 of tracker #333, PRs #374, #400, #415, #397, #419, #403). It was checked against `main` at
`7785c4a3`; files and symbols are cited by path. Baseline modes for partial runs are in
[ADR 0021](0021-asm-partial-run-baseline.md), and per-item coverage and the deterministic core are in
[ADR 0022](0022-deterministic-asm-core.md). Neither is restated here.

### 14.1 Interrupted calls (S1 #334, S2 #335)

- A call whose context is done while it runs (window end, operator stop or shutdown, token budget) is logged in
  `actions.log` as `interrupted <REASON>` and adds 1 to the run counter `interrupted`, on top of its own counters
  (`server/asm_agent.go`, `asmCall`). `<REASON>` is `WINDOW_CLOSED`, `TOKEN_BUDGET` or `STOPPED` (`asmInterruptReason`).
  The model still gets the call's result.
- A call cut off at the gate, before it started, is logged as `interrupted <REASON> before the call started` and adds 1
  to `interrupted` only (`asmCall`).
- The log line and the counter update use a context without the call's cancellation, bounded by `asmWriteTimeout`
  (5 s), so a call cut by the window still leaves its record (`asmLog`). Updates are skipped once the run is no longer
  running.
- A per-run call ledger (`asmLedger`, keyed by the tool use id) counts each requested call once. Before the run is
  finalised, `asmSettleCalls` (`server/asm_run.go`) does the following:
  1. stops new calls;
  2. waits for running calls up to `asmSettleGrace` (10 s);
  3. counts the calls that the harness answered with an error after the run's context was done, and that never entered
     `asmCall`, as not started.

  While the run is still running, each such call gets an `actions.log` line `interrupted <REASON> not_started` and adds
  1 to both `interrupted` and `interrupted_not_started`. If the model had already ended the run with `asm_finish_run`,
  these calls are only server log lines and the stored counters are unchanged. A call without a tool use id cannot be
  matched and is never settled.
- `summary.md` gets the line `Interrupted at window close: N tool calls (M never started)` when `interrupted` > 0
  (`asmSummary`). M is `interrupted_not_started`, so calls cut at the gate count in N but not in M. The line says
  "window close" whatever the reason was.
- Limitation: the ledger is in memory, so only runs driven by the current process are settled.

### 14.2 Filtered-host stop (S4 #336)

- `asm_port_scan` first probes the first K ports of `asmTopPorts` on their own. If every one of them timed out, the
  rest of the top ports is skipped and only the scope's custom ports not already probed are scanned
  (`server/asm_active.go`, `asmFilteredStop`, `asmCustomPortsAfter`). The stop applies only when 0 < K < the effective
  `top_ports`.
- K defaults to 16 (`asmFilteredProbeDefault`). `ARTEX_ASM_FILTERED_PROBE` overrides it; see `.env.example`.
- Such a scan returns `filtered: true`, `complete: false` and `stopped_early: "FILTERED"`. A window, rate or cancel stop
  during the custom ports wins over `FILTERED`. The scan adds 1 to the run counter `filtered_hosts`. `summary.md` gets
  the line `Filtered hosts (partial port scan): N` when that counter is > 0.
- A FILTERED scan removes a known port from the asset only on a refused connect; a full scan keeps the old rule.
- Limitation: `filtered_hosts` does not affect whether a run is complete (`server/asm_run.go`, `asmFinalize`). A
  complete run can therefore become the baseline (`db/asm_work.go`, `LatestCompleteASMRun`) while these hosts were only
  partly scanned. ADR 0021 decides how filtered items are treated, but its implementation (#340) has not started.

### 14.3 Parallel port scans and the scan slot (S3 #337)

This qualifies section 4.5 ("the model cannot burst by calling tools in parallel"):

- `asm_port_scan` is the only ASM tool marked concurrent (`server/asm_agent.go`, `asmTool`, `Concurrent`). Several
  of its calls in one model turn can run at once. Every other ASM tool is sequential.
- Per the tool description, any other tool called in the same turn waits for the scans requested before it and holds
  back the calls after it. This keeps "record before scan" and "scan before finish" in order.
- How many hosts of one run are scanned at once is bounded by the run's scan slot (`asmTakeScanSlot`, `scanSlot`). The
  size is `floor(rps_global / rps_per_host)`, clamped to [1, `asmParallelScansMax` = 10] (`asmParseParallelScans`).
  With the default limits (20 / 2) that is 10.
- Each run's slot is sized once, at its first `asm_port_scan` or `asm_get_context`. `ARTEX_ASM_PARALLEL_SCANS` is the
  kill switch: `1` scans one host at a time. See `.env.example`.
- The per-host and global rate limits, `max_conns_per_host` and the breaker still apply to every probe. The slot does
  not raise any rate.
- A scan cut while it waits for the slot is logged as interrupted with its host, and counts no `active_probes`.

### 14.4 Time and cost hints (S5 #338)

- `asm_get_context` reports the following (`server/asm_agent.go`, the `asm_get_context` tool):
  - `run.now` (RFC 3339, UTC) and `run.window_left_seconds`;
  - `limits.parallel_scans`;
  - a `port_scan` block (`asmPortScanHint`): `ports`, `workers`, `connect_timeout_seconds`, `parallel_scans`,
    `filtered_probe_ports`, `est_seconds_responsive`, `est_seconds_full_filtered`, `est_seconds_filtered` and a fixed
    `note`.
- `window_left_seconds` (`asmWindowLeft`) is a whole number of seconds to the window end. It is 0 once the end has
  passed and `null` when the run has no window end. Besides `asm_get_context`, it appears only in the result of
  `asm_port_scan`, measured after the scan.
- The estimates are formulas from the scope and limits (see the comment on `asmPortScanHint`), not measurements.
- These are hints only. Nothing is refused because of them. The only time-based refusal is still the existing
  `WINDOW_CLOSED` gate (section 7; `asmCall`, `asm.Guard`).

### 14.5 Configuration

`docker-compose.yml` and `example-deployment/docker-compose.yml` pass `ARTEX_ASM_PARALLEL_SCANS` and
`ARTEX_ASM_FILTERED_PROBE` to the artex container as `${VAR:-}`. An empty value is not a whole number, so both fall
back to the code's default: the computed slot size (`asmParseParallelScans`) and K = 16 (`asmParseFilteredProbe`).

### 14.6 Panel labels (S6 #339)

The run view labels the counters `interrupted`, `interrupted_not_started` and `filtered_hosts`
(`web/src/lib/asm.ts`, `runCounters`). Unknown counter keys are still shown.

### 14.7 Operator-defined egress proxy and SSH tunnel (proposed, not built)

This subsection is a feature proposal. Nothing in it is implemented, and the decisions of section 13 do not change.

**Goal.** The operator can define a proxy that carries the traffic of ASM runs, set apart from everything else in
ARTEX. The ASM proxy setting does not read and does not change:

- the per-task worker egress proxy of `ARTEX_SANDBOX` ([../SANDBOX.md](../SANDBOX.md)), which ASM does not use (section
  4.3, open question 6);
- the LLM proxy (`ARTEX_LLM_PROXY`, `agent/provider.go`) and the proxy of a model profile;
- the web search proxy (`WebSearchProxy`, `agent/chat.go`);
- the traffic-recording proxy;
- the process environment (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`).

The reverse also holds: setting any of these never routes ASM traffic.

**Independence from the workers.** ASM routing is separate from the normal work of ARTEX, in configuration and in
state:
- ASM never uses a route, proxy, tunnel or key that is defined for the workers or their egress proxy.
- The workers never use the ASM proxy, the ASM tunnel or the ASM SSH key.
- The ASM settings live with the ASM settings (environment `ARTEX_ASM_*` and the schedule's `egress` fields). No
  setting is shared between the two.
- If both use the same exit host, the operator sets it up twice, with separate accounts and keys there. Each side
  then has its own permissions and logs, and the ASM key never reaches a worker or egress container.
- Code may be shared, configuration may not. The dialer (SSH, optionally through a proxy, a pinned host key, no
  fallback) can live in one package with no global state. Each caller passes its own settings, and a later worker
  feature may reuse the package with its own configuration.
- How a tunnel for the workers could work is outside this ADR.

**LLM traffic is not ASM traffic.** The ASM agent talks to its model through the normal LLM settings
(`ARTEX_LLM_PROXY`, the model profile). The ASM proxy and tunnel do not carry that traffic, and the LLM settings do not
carry target traffic. "All ASM traffic" in this section means traffic to targets, to providers and to DNS. It does not
cover the model.

**Current state** (`main` at `5271f371`). Every ASM client dials directly from the panel process:

- active probes: `server/asm_active.go`, a plain `net.Dialer` for TCP and an HTTP transport with `Proxy: nil`;
- API document fetches: `server/asm_api_doc.go` ("no proxy");
- provider queries (certificate transparency, passive DNS, WHOIS/ASN): `server/asm_providers.go`, `asmNet.httpClient`,
  `Proxy: nil`;
- name resolution: the system resolver of the panel (`asm.NetResolver`, `asm/guard.go`).

**Settings.**

- Deployment default: `ARTEX_ASM_PROXY` (probes) and `ARTEX_ASM_PROVIDER_PROXY` (provider queries). Unset or empty means
  direct, as today.
- Per schedule: optional fields `egress.probe_proxy` and `egress.provider_proxy`. They are validated with the other
  schedule fields, and an admin sets them like the schedule's limits.
- Precedence: schedule field, then the deployment default, then direct. The value `direct` on a schedule overrides a
  deployment default.
- Schemes:
  - `socks5://` sends the guard's pinned IP address, not the name, so the proxy cannot resolve the name again;
  - `socks5h://` is refused, because the resolution would leave the guard's control;
  - `http://` and `https://` (CONNECT) carry only HTTP(S) probes and provider queries.
  - With an HTTP proxy and no SSH tunnel, `asm_port_scan`, `asm_service_probe` and `asm_tls_inspect` are refused with
    the reason `PROXY_UNSUPPORTED`. They are never sent direct. With a tunnel they take the tunnel (see below).
- Credentials in the proxy URL are stored as a secret. They are never written to `actions.log`, artifacts, events, the
  API or the panel. These show the scheme, host and port only.

**Rules.**

1. **The guard is unchanged and runs first.** Scope check, exclusion, single resolve and pinning, redirect re-check,
   rate limits, the breaker, the scan slot and the run window all apply before the dial to the proxy. A proxy never
   widens the scope.
2. **No silent fallback.** When a proxy is configured and cannot be reached, or refuses the connection, the probe fails
   with the reason `PROXY_UNAVAILABLE`. It is never retried direct.
3. **Proxy failures are not target results.**
   - A proxy error does not mark the host filtered, closed or down.
   - It does not count toward the host's breaker or the filtered-host stop (section 14.2).
   - Coverage records the item as failed with the proxy reason, not as checked.
   - After N consecutive proxy errors in one run (proposed N = 5), the run stops as partial with
     `stop_reason=proxy_unavailable`.
4. **Name resolution.** Without an SSH tunnel, DNS stays on the resolver the panel is configured with, because SOCKS5
   UDP is not assumed. With a tunnel, DNS goes through it (see the SSH tunnel below). The run records which resolver
   was used.
5. **Record of the route.** Each run records the probe route and the provider route (`direct`, or the scheme, host and
   port) in the run and in `actions.log`. A result seen from another egress address is not compared blindly with the
   baseline. `changes.json` marks a run whose route differs from the baseline run's route.
6. **Timeouts.** The existing per-probe timeouts include the time through the proxy. The time hints of section 14.4 say
   when a proxy is in use, and the estimates are not adjusted.
7. **Relation to phase 9.** Phase 9 is a security layer: a per-run SOCKS5 proxy whose allow list is the owned CIDRs.
   This setting is a routing choice of the operator. If both exist, the phase 9 proxy comes first, with the operator
   proxy as its upstream. How the two are chained is decided with phase 9.
8. **Enforcement today, and an optional next step.** ASM runs in the panel process, next to the rest of ARTEX, so "never
   direct" is enforced by code.
   - The next step is a separate ASM process or container whose only network path is the configured route: the SSH
     exit host, the `via` proxy or the HTTP proxy, and nothing else.
   - In that container a direct dial would fail at the network even with a bug in the code, and an ASM fault could not
     affect the panel.
   - Like phase 9, this is optional and does not block the settings above. It is decided together with phase 9.

**SSH tunnel for non-HTTP traffic from an internal network (proposed requirement).**

Deployment this serves:
- ARTEX, with ASM, runs inside an internal network. Its host has no direct route to the internet, or its address must not
  be the one that targets see.
- HTTP(S) may leave through the organisation's HTTP proxy. Raw TCP (port scans, banners, TLS handshakes) and DNS to
  outside resolvers cannot.
- The operator has an exit host, for example in a DMZ or in the cloud. It accepts SSH from the internal network, has
  outbound internet access, and sees the target from the outside.
- ASM tunnels its non-HTTP traffic through SSH to that host. The targets see the exit host's address, so the result is
  the external view of the attack surface, not the internal one.

Routes by class of traffic when a tunnel is set:

| Class | Tools and code | Route |
|---|---|---|
| TCP connect scan, service banner | `asm_port_scan`, `asm_service_probe` | SSH tunnel, always |
| TLS handshake and certificate | `asm_tls_inspect` | SSH tunnel, always |
| DNS of the guard and of `asm_dns_query` | `asm.Resolver`, `asmNet.DNS` | SSH tunnel, DNS over TCP to the resolver given with the tunnel |
| HTTP(S) probes of targets | `asm_http_fingerprint`, `asm_path_check`, API document fetches | `egress.http_route`: `ssh` (default) or `proxy` (`probe_proxy`) |
| Provider queries (CT, RDAP, BGP) | `asmNet.httpClient` | `provider_proxy` if set, otherwise the SSH tunnel |

- Non-HTTP traffic and DNS have exactly one route: the tunnel. They are never sent direct and never through an HTTP
  proxy. If the tunnel is down they fail (rules 2 and 3).
- `http_route=ssh` is the default, so every probe of a target leaves from the same exit address. `http_route=proxy`
  sends target HTTP(S) probes through `probe_proxy`. That may be another address, and the run then records two
  vantage points (see "Record" below).
- Provider queries do not touch targets. The organisation's HTTP proxy (`provider_proxy`) is enough for them, and it
  keeps the tunnel for target traffic.

Setting:
- deployment default `ARTEX_ASM_SSH_TUNNEL`, or per schedule `egress.ssh_tunnel`;
- value: `ssh://user@host:port`, a private key (stored as a secret), the pinned host key fingerprint (`SHA256:...`)
  and a DNS resolver address `IP:port` reachable from the exit host;
- `egress.http_route` (`ssh` or `proxy`); `proxy` without a `probe_proxy` is refused when the setting is saved;
- `via` (optional): a proxy that carries the SSH connection itself, for an internal network where even SSH leaves only
  through the organisation's proxy.
  - Schemes: `http://` or `https://` (CONNECT to the exit host's SSH port), or `socks5://` (the exit host as an IP
    address, or a name resolved by the panel).
  - It belongs to the ASM tunnel only. It is unrelated to `probe_proxy` and `provider_proxy`, and the value may be the
    same or different.
  - The SSH session runs end to end over the proxy connection, so the host key check is unchanged. The proxy sees only
    an encrypted SSH stream to the exit host.
  - Its credentials are stored as a secret.
  - The run records the tunnel route as `ssh://host:port via scheme://proxyhost:port`.
  - Proxies that allow CONNECT only to port 443 need `sshd` on the exit host to listen on 443. A proxy that intercepts
    TLS breaks the tunnel; this is reported as `PROXY_UNAVAILABLE`, never answered with a direct dial.

Mechanism:
- One SSH connection per run, made in the panel process with `golang.org/x/crypto/ssh`. The module is already a
  dependency; the `ssh` package is not used yet.
- Every dial opens a `direct-tcpip` channel to the guard's pinned IP and port. HTTP(S) over the tunnel uses the same
  channels as the transport's dialer, so Host and SNI stay the name.
- There is no local listening port (unlike `ssh -D`), no remote forward, no shell, no exec and no agent forwarding.

Authentication and identity:
- Key only. Password and keyboard-interactive methods are refused when the setting is saved.
- The host key must match the pinned fingerprint. If it is unknown or has changed, the run does not start (reason
  `TUNNEL_HOSTKEY_MISMATCH`).
- The private key never appears in logs, artifacts, events, the API or the panel.

Name resolution:
- SSH carries no UDP. Names are resolved with DNS over TCP to the configured resolver, through the tunnel.
- The guard's single resolve and pinning (section 4.3) uses this resolver. The address it pins is the one the outside
  world gets, not a split-horizon internal answer. The internal resolver is not asked about target names.
- A tunnel without a resolver is refused when the setting is saved.

Port scan results:
- A channel that opens means the port is open.
- A refusal whose reason says the connection was refused means closed.
- Any other refusal, and a timeout, means filtered.
- The exit host decides these answers, so the closed/filtered split is weaker than a direct connect scan. The result
  records `via=ssh`.
- The filtered-host stop (section 14.2) uses the timeouts measured in the panel.

Load and failures:
- One run keeps at most a fixed number of open channels (proposed 64). The scan slot, the rate limits and the breaker
  still apply before a channel is opened.
- Keepalive every 15 s (proposed), and one reconnect with the same host key check. After that, rules 2 and 3 apply:
  `PROXY_UNAVAILABLE`, never direct, and the run ends partial.

Record:
- The run and `actions.log` record the route of each class: the tunnel as `ssh://host:port` with the host key
  fingerprint, and the HTTP proxy as scheme, host and port. The key and passwords are never recorded.
- A run with `http_route=proxy` has two vantage points. Its HTTP(S) results are marked with the proxy route and its
  port and TLS results with the tunnel route.
- `changes.json` marks a run whose routes differ from those of the baseline run (rule 5).

Exit host:
- Needs `AllowTcpForwarding` and outbound access to the targets' ports and to the DNS resolver.
- Should use a dedicated account restricted to port forwarding (`restrict,port-forwarding` in `authorized_keys`, no
  TTY, no command).
- Preparing it is the operator's job; a runbook section describes it. Its address is the one the scan authorisation
  must cover (open point 6).

Without the built-in tunnel, an operator can run `ssh -D` outside ARTEX and point `probe_proxy` at it as `socks5://`.
That gives non-HTTP probes a route, but it lacks:
- host key pinning in ARTEX;
- DNS through the exit host (rule 4 keeps DNS on the panel's resolver);
- the per-class routing above;
- supervision of the extra process.

**No tunnel and no proxy: direct traffic (the default).**

When neither `ssh_tunnel` nor any proxy is set, for the deployment or for the schedule, ASM works as it does today.

- Every class of traffic leaves directly from the panel process, through the host's own network and routing:
  - TCP scans, banners and TLS;
  - HTTP(S) probes and API document fetches;
  - provider queries;
  - DNS.
- DNS uses the panel's resolver (`asm.NetResolver`, `asmNet.DNS`).
- The guard, the limits, the breaker, the scan slot and the run window apply unchanged (rule 1).
- The vantage point is the panel host's outbound address. On a host inside an internal network, the results are that
  network's view: what is reachable from inside, and DNS answers that may be internal (split-horizon). That is not
  the external attack surface.
- Each class of traffic is recorded as `direct` in the run and in `actions.log` (rule 5). A change between `direct`
  and a tunnel or proxy route is marked in `changes.json`.
- Not setting a route is a valid configuration, not an error. It needs no new field, and an existing schedule keeps
  its behaviour after an upgrade.
- Optional guard against an unintended direct run: `ARTEX_ASM_REQUIRE_ROUTE=1` for the deployment, or
  `egress.require_route: true` on a schedule.
  - A run with no tunnel and no proxy then does not start (reason `EGRESS_ROUTE_MISSING`, the run is recorded as not
    started).
  - Without it, `direct` is allowed.
  - A schedule's explicit `direct` value counts as no route. With `require_route` on, such a schedule is refused when
    it is saved.
  - Use it on a panel inside an internal network, where a direct run would scan the internal view under an external
    schedule.

The three configurations side by side:

| Configuration | Non-HTTP (TCP, TLS) | DNS | HTTP(S) to targets | Providers | Vantage point |
|---|---|---|---|---|---|
| Nothing set (direct) | direct | panel resolver | direct | direct | panel host |
| HTTP proxy only | refused (`PROXY_UNSUPPORTED`); with `socks5://` through the proxy | panel resolver | `probe_proxy` | `provider_proxy` or direct | proxy egress |
| SSH tunnel (with or without HTTP proxy) | tunnel | tunnel, DNS over TCP | tunnel, or `probe_proxy` with `http_route=proxy` | `provider_proxy` or tunnel | exit host (and proxy egress) |

**Tests (proposed).**

- With a local SOCKS5 fixture as `probe_proxy`:
  - port, service, TLS and HTTP probes of an in-scope fixture arrive at the proxy with the pinned IP;
  - no connection reaches the target directly (the fixture refuses direct dials).
- With an HTTP proxy and no tunnel, `asm_port_scan`, `asm_service_probe` and `asm_tls_inspect` are refused with
  `PROXY_UNSUPPORTED` and nothing is dialled.
- An unreachable proxy:
  - gives `PROXY_UNAVAILABLE`;
  - leaves the host's state and breaker unchanged;
  - after N errors, ends the run partial with `stop_reason=proxy_unavailable`.
- Setting `ARTEX_LLM_PROXY`, `HTTP(S)_PROXY` or a model profile's proxy does not change the ASM route, and setting
  `ARTEX_ASM_PROXY` does not change the routes of the LLM, web search or workers.
- An out-of-scope target is refused by the guard before any dial to the proxy.
- The proxy password does not appear in `actions.log`, the artifacts, the run API or the server log.
- Independence:
  - with worker egress settings changed, ASM routes are the same;
  - with ASM settings changed, worker egress and LLM routes are the same;
  - an ASM run's model calls follow the LLM settings, not the tunnel;
  - the ASM SSH key is not readable from a worker or egress container.
- Tunnel through `via`:
  - against an HTTP CONNECT fixture and a SOCKS5 fixture, the SSH connection arrives through the proxy and the host key
    check still applies;
  - an unreachable `via` gives `PROXY_UNAVAILABLE` with no direct SSH dial;
  - the `via` password does not appear in any log or artifact.
- Direct traffic, with no tunnel and no proxy set:
  - probes, provider queries and DNS reach the fixtures directly, and no proxy or SSH fixture is contacted;
  - the run and `actions.log` record `direct` for every class;
  - an existing schedule without `egress` fields runs as before the change (regression of today's behaviour);
  - with `ARTEX_ASM_REQUIRE_ROUTE=1` or `egress.require_route: true`, the run does not start
    (`EGRESS_ROUTE_MISSING`) and nothing is dialled;
  - a route change between a direct baseline run and a tunnelled run is marked in `changes.json`.
- SSH tunnel, against an in-process SSH fixture server whose target fixtures refuse direct dials:
  - port, service and TLS probes arrive as `direct-tcpip` channels to the pinned IP, with and without a `probe_proxy`;
  - with `http_route=ssh`, HTTP(S) probes and API document fetches arrive through the tunnel; with `http_route=proxy`,
    they arrive at the HTTP proxy fixture and nothing of them passes the tunnel;
  - provider queries go to `provider_proxy` when it is set, and otherwise through the tunnel;
  - DNS queries arrive as TCP to the configured resolver through the tunnel, and the panel's own resolver is not
    called for a target name (a split-horizon fixture gives a different internal answer, and the pinned address is the
    external one);
  - a wrong host key stops the run before any channel (`TUNNEL_HOSTKEY_MISMATCH`);
  - a password-only setting, or a tunnel without a resolver, is refused when saved;
  - `http_route=proxy` without a `probe_proxy` is refused when saved;
  - with an HTTP proxy and no tunnel, port, service and TLS probes are refused with `PROXY_UNSUPPORTED`;
  - after the connection is dropped, there is one reconnect, then `PROXY_UNAVAILABLE` with no direct dial;
  - the private key does not appear in `actions.log`, the artifacts, the run API or the server log;
  - no more than the channel cap is open at once.

**Open points for the owner.**

1. Probe and provider proxies as two settings (proposed), or one for both?
2. Per-schedule fields, or the deployment default only?
3. Support for HTTP CONNECT proxies (probes limited to HTTP(S)), or SOCKS5 only?
4. Whether DNS over the proxy (DNS over TCP via SOCKS5, or DoH) is needed later.
5. The built-in SSH tunnel (proposed), or only the documented `ssh -D` plus `socks5://` route?
   Should `http_route` default to `ssh` (one vantage point, proposed) or to `proxy`?
7. Direct traffic stays the default when nothing is set (proposed, today's behaviour). Should `require_route` be
   available per deployment, per schedule or both, and should a new deployment enable it by default?
8. Is the separate ASM container (rule 8) wanted, and before or after phase 9?
6. Should the schedule's authorisation record name the egress address (the exit host), since targets see that address
   and not the panel's?
