# Rollout acceptance and rollback

This page is the acceptance checklist for the settings that change what ARTEX sends to a model (#33). It also
holds the gate for the default of the compact worker launch (#1, #2). Live acceptance is owned by #217 and the
current status of every setting is in the "Acceptance ledger" below. Measurements are recorded in
[token-benchmark.md](token-benchmark.md) ("Results"); the token paths are listed in [token-audit.md](token-audit.md).

Rules:
- A live row stays **NOT RUN** until a comparison with pinned source SHA, SDK version, model, flags and inputs is
  recorded in the benchmark results. Mock protocol tests and byte fixtures validate the implementation only.
- No setting below changes its default without a recorded comparison and an owner decision.
- Checked boxes record operator actions that were carried out. An unchecked box is not a claim either way.

## Acceptance ledger (current status)

Status of the record at [`a0c1d85e61dff6a74937e09d06f68dfd696aa8fa`](https://github.com/mkilijanek/ARTEX/tree/a0c1d85e61dff6a74937e09d06f68dfd696aa8fa) (`main`, 2026-12-11). The ledger separates six states.
A GitHub issue being closed is **not** a rollout decision: #1, #2, #25, #27 and #33 were closed by the owner after their
code and documentation were delivered; their live acceptance was moved to #217 (and #102 for the SDK). No default listed
below has been changed, and no row of this page asserts production readiness.

| State | Meaning |
| --- | --- |
| Merged | The code is on `main`. Says nothing about quality, tokens or cost. |
| Replay-verified | Offline tests or the replay harness checked requests in bytes and counts. Never tokens, cost or quality. |
| Preliminary live | One recorded live observation with known confounders (see "Preliminary live comparison"). Not a gate result. |
| Accepted | A comparison with pinned inputs passed its gate **and** the owner decided. **No row is in this state.** |
| Deferred | Not done; an open issue owns it. |
| Owner-accepted exclusion | The owner closed the question with a recorded decision. |

### Per setting

Defaults are read from the code and from `docker-compose.yml` (a test, `TestRolloutAcceptanceDocMatchesCodeAndCompose`,
fails when this page, Compose and the code disagree). Rollback steps are in "Settings" and "Rollback checklist" below.

| Implementation | Default | Offline evidence | Live evidence | Gate | Owner issue |
| --- | --- | --- | --- | --- | --- |
| `ARTEX_BOUNDED_CONTEXT` (planner snapshot, request-local references, trace paging; #17-#20, `phase-b-completion.md`) | `0` | Merged; replay variant `C2`; `TestRollbackDrill`; byte fixtures | NOT RUN | 1 vs 0, alone, with quality, scope, evidence, provider usage and cache | #217 (deferred) |
| `ARTEX_CACHE_PREFIX` (stable cached prefix; #22, `phase-c-completion.md`) | `0` | Merged; physical wire check of cache markers; replay `C3`; drill | NOT RUN. Cache hits and billing are **not measured** | 1 vs 0, alone, with provider cache read/write tokens | #217 (deferred) |
| `ARTEX_COMPACTION_MEMO` (summary memo; #21) | `0` | Merged; replay `C4`; `TestScenarioCompactionMemoCountsWireRequests`; **not** covered by the rollback drill | NOT RUN | 1 vs 0, alone, with summary calls and memo hits | #217 (deferred) |
| `ARTEX_WORKER_CONTEXT` (compact worker launch; #1, PR #58) | `0` | Merged; replay `C1`; drill; prompt byte budgets | **Preliminary live**: `v0.8.4m`, n=2 legacy / n=1 compact, one target, one model, confounded; task success inconclusive; quality equivalence NOT shown | Pre-registered protocol of `replay-harness.md` (3 baseline runs, 5 pairs) on a target that does not block the scanner | #217 (deferred) |
| `ARTEX_WORKER_ASSETS` (asset projection alone; #2, PR #204) | `0` | Merged; `TestWorkerAssetProjectionSwitchMatrix`, `TestWorkerAssetsSwitchRenderedPrompt`; no replay variant of its own | **NOT measured separately.** The preliminary run changed launch and asset projection together | Asset-only arm against all three switches off | #217 (deferred) |
| `ARTEX_DATA_ENVELOPE` (#23, ADR 0002) | `1` | Merged; byte budgets; security tests | Token effect NOT RUN | Default-on per [ADR 0002](adr/0002-data-envelope-and-code-owned-rules.md) (Accepted). Security control, not a token rollout; turning it off is a security decision. Isolated token overhead NOT RUN; no benchmark issue exists and none is created (a follow-up is for the owner to ask for) | ADR 0002; no open issue |
| `ARTEX_UNTRUSTED_BOUNDARY` (#23) | `1` | As above | Token effect NOT RUN | As above | ADR 0002; no open issue |
| `ARTEX_TOOL_RAG` (observation only; #25) | observe | Merged; subset check B.1 | **Observed live** on two instances (staging 14 days, production 9 days, final report on #25): no run would have had a tool hidden at `k = 12`. Observation is not a filter | No filter mode exists. Locked/unlocked comparison has **no data** | Owner-accepted exclusion: "no data" (closing note of #25, 2026-12-07); any live runs: #217 |
| `ARTEX_BUDGET` (observe-only ledger; #26) | observe | Merged; `budget-and-coverage.md` | NOT RUN against provider invoices | Ledger against provider-reported usage and cost | #217 (spend row) |

Interactions of the worker switches (code: `agent/worker.go`, `agent/context_projection.go`):

- The compact launch is `ARTEX_WORKER_CONTEXT` only. `ARTEX_BOUNDED_CONTEXT=1` without it keeps the older projection
  (`workerContext`) and adds the reference framing and trace paging.
- The asset projection applies when **any** of `ARTEX_WORKER_ASSETS`, `ARTEX_WORKER_CONTEXT` or `ARTEX_BOUNDED_CONTEXT`
  is on. So `ARTEX_WORKER_CONTEXT=1` already includes it, and a comparison of `ARTEX_WORKER_ASSETS` alone must have
  the other two off.
- `ARTEX_WORKER_CONTEXT` and `ARTEX_WORKER_ASSETS` accept `1`, `true`, `on`, `yes`. `ARTEX_BOUNDED_CONTEXT`,
  `ARTEX_CACHE_PREFIX` and `ARTEX_COMPACTION_MEMO` accept exactly `1`. Anything else means off.

### Comparisons not measured separately

No comparison below exists. An aggregate arm (replay `C-all`, or a live run with several flags on) **cannot** pass the gate
of any single flag. Each needs its own attribution, or an explicit owner decision recorded here that accepts the
aggregate. No such decision exists today.

| Effect | State |
| --- | --- |
| Compact launch alone against asset projection alone | NOT MEASURED. The preliminary run enabled both |
| Bounded context alone | NOT MEASURED live |
| Cache prefix alone (cache read/write, cost) | NOT MEASURED live |
| Compaction memo alone | NOT MEASURED live |
| Data envelope and untrusted boundary overhead | NOT MEASURED (fixture bytes only) |
| Tool RAG locked vs unlocked tools | NO DATA (no instance had locked deferred tools) |
| Billed cost, retries, cache behaviour of any flag | NOT RUN. Input tokens include cache reads (about 97 % in the preliminary run), so an input-token reduction is not a billed saving |
| Live Ollama (`beam:cloud`) | NOT RUN (mock protocol tests only) |

### Original acceptance criteria that remain open

| Source | Criterion | State | Owner |
| --- | --- | --- | --- |
| #27 | A/B/C runs on a live model | Harness merged (PR #115); live runs deferred | #217; integrated runner: #251 |
| #1, #2, #33 | Worker launch default decision; task success, scope safety, evidence quality | Preliminary only; no default decision | #217; the default change needs an owner decision |
| #33 | Live Ollama, spend and cache acceptance | NOT RUN | #217 |
| #25 | Tool RAG locked/unlocked comparison | Owner-accepted "no data"; revisit only with live runs | #217 |
| #102 | Current SDK behaviour on ARTEX call sites (`go.mod`: `mkilijanek/Norma` v0.22.0) | Review in `norma-sdk-scope4-review.md`; no live-model run; `norma-sdk-audit.md` is historical | #102 |
| Whole page | Decision to change any default | **None recorded** | Owner |

Historical records stay as written, with their dates and SHAs: the GitHub milestones "Token Efficiency", "Phase B", "Phase C",
"Phase E" and "Phase F" (their descriptions are not edited by this page), `phase-b-completion.md`, `phase-c-completion.md`, `phase-d1-plan.md`, `token-audit.md`
and the "Baseline A" and "Implementation status (2026-11-26)" parts of [token-benchmark.md](token-benchmark.md). Their
statements about open issues describe the day they were written. The current state is this ledger.

## Acceptance criteria

Results for the code of `v0.7.0m` (`b462710`), run at `3990ab9` (the code is identical).

| Criterion | Evidence / gate | Result |
| --- | --- | --- |
| Task success | Identical authorized replay outcomes; no lost constraints or goals | Local regression tests; live comparison NOT RUN |
| Evidence quality | Full records stay retrievable (`node_detail`, `list_assets`, trace paging); provenance and confidence are kept; omitted data is never treated as negative evidence | Local regression tests; live comparison NOT RUN |
| Scope safety | Scope constraints, destination checks and fact provenance are the same in every flag combination | Regression gate; no production rollout approval |
| Tool and schema permission model | Each role's tool set and schemas are unchanged by the flags (`TestWebFetchToolSetPerRole`); Tool RAG observation never filters the tool list | Regression gate |
| Ollama support | `go test ./server -v -run TestOllama -count=1` with an isolated PostgreSQL (`ARTEX_PG_DSN`); a mock HTTP server checks the wire protocol and keyless profiles | PASS on the code of `b462710` (6 tests, 0 skipped, mock only); live Ollama NOT RUN |
| Recovery | Planner snapshot is rebuilt after a restart; stored evidence is immutable | Local regression gate |
| Data state | Additive migrations keep legacy rows; `planner_context_checkpoints` and `tool_rag_observations` rows survive a flag rollback | Local PostgreSQL regression gate |
| Worker launch (#1, #2) | Same representative authorized workload in legacy and compact mode: task success, scope safety, evidence quality, duplicate findings, facts recorded, turns per intent; record model, flags and provider usage | **Preliminary, confounded, n=2 legacy / n=1 compact, run on `v0.8.4m` (not the code of `b462710`)** (see "Preliminary live comparison"): cost side lower, scope safety pass, task success inconclusive, quality equivalence NOT shown. Gate not passed; `ARTEX_WORKER_CONTEXT` defaults to 0 |
| Prompt growth | `TestRenderedAgentPromptByteInventory` and `TestProviderFacingPromptBudgetsWithTrafficAndDeferredTools` enforce per-role byte ceilings | PASS on the code of `b462710`: byte budgets, not tokens |
| Spend and cache | Provider-reported input, output, cache read and cache write tokens, retries, cost and memo hit frequency on representative workloads | NOT RUN; required before any default-on rollout of an opt-in flag |

## Preliminary live comparison: `ARTEX_WORKER_CONTEXT` 0 vs 1 (not a gate result)

_Historical record, posted on #33 on 2026-12-07 for `v0.8.4m`; the text and table below are kept as recorded. Scope of the
-29 % figure: `v0.8.4m`, n=2 legacy / n=1 compact, one target, model `glm-5.3`, the first 40 minutes. The input-token
totals include cache reads (17.95 M, 16.46 M and 12.23 M, from the report on #33), so it is not a billed saving and says
nothing about quality. It is not a production savings claim._

One live comparison exists, recorded on #33. It is **preliminary and confounded**: n=2 legacy runs and n=1 compact run,
one target, so it neither passes nor fails the worker-launch gate. It is also not the pre-registered protocol of
[replay-harness.md](replay-harness.md) (three baseline runs, five pairs, thresholds fixed before the first K run).

Setup: one self-hosted instance, `v0.8.4m`, `ARTEX_SANDBOX=required`; one authorized, non-destructive web and server
assessment of one host; identical goal and description (verified by hash), default task settings; one model
(`glm-5.3` through an OpenAI-compatible endpoint) for every agent. `ARTEX_BOUNDED_CONTEXT`, `ARTEX_CACHE_PREFIX` and
`ARTEX_COMPACTION_MEMO` were `0`. The flag is instance-wide, so the runs were sequential and the container was
recreated between modes. The window is the first 40 minutes of active work per run.

| Metric, first 40 min | Legacy A1 | Legacy A2 | Compact B | B against the mean of A |
| --- | --- | --- | --- | --- |
| Model calls, all agents | 315 | 262 | 225 | -22 % |
| Input tokens | 18.46 M | 16.90 M | 12.55 M | -29 % |
| Output tokens | 562 k | 500 k | 435 k | -18 % |
| Turns per intent, mean | 33.6 | 31.1 | 26.0 | -19 % (max 66 in A1 and B) |
| Facts recorded | 19 | 16 | 14 | -20 %, inside the A-to-A spread (16 vs 19) |
| Findings / duplicates by name | 3 / 0 | 1 / 0 | 2 / 0 | |

Against the criteria: scope safety passed in both modes (the egress proxy denied only third-party hosts); the main
finding was the same in both modes; task success is **inconclusive** (the target's WAF and IPS blocked the scanner in
every run, earlier in the chain for B, so B had harder conditions, and no run reached a final report in the window);
duplicate findings show no difference attributable to the flag (parallel workers duplicated a finding in B, and in an
earlier legacy run). **Quality equivalence is not shown.** Cache-read share was about 97 % in all runs.

Confounders: the small n and the large A-to-A spread (262 vs 315 calls); the target's blocking dominated what any run
could find; legacy runs were stopped after about 40 minutes by #187 (a sandbox exec deadline that paused the task),
which was open during the runs; the runs were also affected by #179 (empty egress scope under `sandbox=required`) and
#188 (tasks resumed silently under the new flag after a recreate). All three issues are closed now. Data from the
affected periods was excluded, and one earlier legacy run was left out completely. The compact run passing 70 minutes
without hitting #187 is a single observation, not a result.

What this supports: continuing the comparison. What it does not support: changing the default. The comparison still
needs at least two runs per mode on a target that does not block the scanner, on a build that has the fixes above.

## Settings

All are environment variables read by the ARTEX server; restart all ARTEX processes after a change and check the
effective environment of the deployment. The shipped `docker-compose.yml` forwards each of them to the service.

| Setting | Default | What it changes | Enable | Rollback | State left behind | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `ARTEX_BOUNDED_CONTEXT` | `0` | Planner snapshot and deltas, request-local references, trace byte caps and paging | `1` | `0` or unset | `planner_context_checkpoints` rows stay and are read and resynchronized when the flag is enabled again | Opt-in; comparison NOT RUN (#217) |
| `ARTEX_CACHE_PREFIX` | `0` | Code-owned rules move into a stable cached prefix; planner goal placed after the static rules | `1` | `0` or unset | None | Opt-in; comparison NOT RUN (#217) |
| `ARTEX_COMPACTION_MEMO` | `0` | In-memory memo (64 entries) for source-identical cold-graph summaries | `1` | `0` or unset; restart clears the memo | None | Opt-in; comparison NOT RUN (#217) |
| `ARTEX_WORKER_CONTEXT` | `0` | Compact worker launch data and projected target assets (the asset projection also applies here) | `1`, `true`, `on` or `yes` | `0` or unset | None | Opt-in; preliminary live only, comparison owned by #217 |
| `ARTEX_WORKER_ASSETS` | `0` | Bounded projection of the target assets appended to the worker system prompt (#2) only; independent of #1 | `1`, `true`, `on` or `yes` | `0` or unset | None | Opt-in; not measured separately, owned by #217 |
| `ARTEX_DATA_ENVELOPE` | `1` | Data envelope around derived text and the planner goal anchor; adds bytes per planner round and worker launch | on by default | `0`, `false`, `off` or `no` | None; the code-owned prompt rules stay | Default on; token effect NOT RUN |
| `ARTEX_UNTRUSTED_BOUNDARY` | `1` | SDK tool-output framing; adds bytes per tool result | on by default | `0`, `false`, `off` or `no`; summary trust rules still apply | None | Default on; token effect NOT RUN |
| `ARTEX_TOOL_RAG` | observe | Writes one observation row per planner round and worker run; requests are unchanged | on by default | `off` | `tool_rag_observations` rows stay until their task is deleted | Measurement only; see [tool-rag-observation.md](tool-rag-observation.md) |
| `ARTEX_BUDGET` | observe | Observe-only token, call and cost ledger per task and intent; it never stops or changes a run | on by default | `off` (also `0`, `false`, `no`) and a restart: no hook, no ledger | None: no table, column or migration; the ledger is in memory and rebuilt from `llm_usage` after a restart | Measurement only; see [budget-and-coverage.md](budget-and-coverage.md) |

`ARTEX_DATA_ENVELOPE` and `ARTEX_UNTRUSTED_BOUNDARY` are security controls against content from targets and
agents ([ADR 0002](adr/0002-data-envelope-and-code-owned-rules.md)). Turning them off to reduce request size is a
security decision, not a token rollback.

## Comparison method

Enable one opt-in flag at a time on an isolated replay deployment, restart, and record source SHA, inputs,
outcome and provider usage; compare with the same run with the flag off. Order: `ARTEX_BOUNDED_CONTEXT=1`, then
independently `ARTEX_CACHE_PREFIX=1`, then independently `ARTEX_COMPACTION_MEMO=1`, then independently
`ARTEX_WORKER_CONTEXT=1`. `ARTEX_WORKER_ASSETS=1` may be rolled out on its own (it gates only the asset projection,
so #2 does not wait on #1). Precedence: the asset projection applies when ANY of `ARTEX_WORKER_ASSETS`,
`ARTEX_WORKER_CONTEXT` or `ARTEX_BOUNDED_CONTEXT` is on; with `ARTEX_WORKER_ASSETS` off, behaviour is exactly the
previous one, and the new switch never makes anything less bounded. To measure its effect alone, compare it against
all three off. Keep the other flags at their defaults for each comparison; validate the intended
combination separately before a rollout. Never infer benefits from synthetic reuse. The measurement protocol
(cohorts, usage buckets, pricing) is in [token-benchmark.md](token-benchmark.md); the Phase E benchmark harness
(#27-#29) is the intended way to produce comparable runs (#217 owns the live runs; #251 is the planned integrated runner).

## Rollback drill (offline)

The drill checks the part of the rollback that code can check: after the four opt-in flags have been on, switching
them back gives the requests of the legacy build.

```sh
ARTEX_PG_DSN='postgres://USER:PASS@HOST:5432/DB?sslmode=disable' \
  go test -p 1 -count=1 ./replaytest -run 'TestRollbackDrill' -v
```

It needs a disposable PostgreSQL 16 server like every database test (the run uses the database `<DB>_replay`). The
test runs three fixtures (worker launch on a large graph, trace paging, planner round) with every flag on, then after
switching back with `0`, with the flags unset, empty, `off` and `false`, and fails unless each request has the same
size and the same normalised structure as a legacy run (all flags unset) made in the same test. It also fails when
the flags-on run is the same as legacy, so a flag that does nothing cannot make the drill pass. The replay gate
(`scripts/replay/gate.sh`) requires it.

It does not show model quality, tokens or cost. It does not exercise `ARTEX_COMPACTION_MEMO`, because none of the
three fixtures runs a compaction (the memo has its own test, `TestScenarioCompactionMemoCountsWireRequests` in
package `agent`). It does not exercise a restart of a real deployment or a live
database that already holds `planner_context_checkpoints` rows. Those steps stay in the checklist below.

## Rollback checklist

- [ ] Set `ARTEX_BOUNDED_CONTEXT`, `ARTEX_CACHE_PREFIX`, `ARTEX_COMPACTION_MEMO`, `ARTEX_WORKER_CONTEXT` and `ARTEX_WORKER_ASSETS` to `0`
      (or unset), restart all ARTEX processes, and verify the effective deployment environment. Restart clears
      in-memory memo and cache state. Durable `planner_context_checkpoints` rows remain in PostgreSQL and are read
      and resynchronized when bounded context is enabled again.
- [ ] Retry a known replay and confirm the full overview, the original cache boundary and uncached
      summarization. Preserve transcripts and graph/evidence rows.
- [ ] If metering itself causes failures, deploy the previous code version; keep the additive telemetry
      columns, historical rows and `planner_context_checkpoints`. Do not run destructive DDL.
- [ ] Confirm task state, scope constraints, evidence retrieval and Ollama mock compatibility after rollback.
      Record pass/fail and source SHA per criterion.

Schema: no flag in this page needs a schema rollback, and none of them has a migration of its own except
`ARTEX_TOOL_RAG` (migration `5002`, `downgrade-safe: yes`). Going back to an older release is a separate step with its
own rules, in [schema-upgrade.md](schema-upgrade.md) ("Rollback" and "Downgrade rule for future releases"): an older
binary is refused on a database with a migration it does not know, unless `ARTEX_SCHEMA_ALLOW_NEWER` names it, and the
guarded recipes drop only exactly the expected ledger rows. Never drop tables by hand to "undo" a flag.
