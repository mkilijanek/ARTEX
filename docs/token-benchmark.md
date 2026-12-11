# Token benchmark and verification record

## Baseline A (test suite, not a token baseline)

These are test-suite event counts recorded on 2026-11-14. They are not provider token counts; no token
baseline exists yet (see "Results" below).

Source: `fc35dddee8286d584f71ba751a02c48bc60835a3` (untouched `git archive`
snapshot). Go 1.26.10 on linux/amd64, PostgreSQL 16 Alpine in a disposable
container bound to a random localhost port. No live targets or model calls.

| Run | Result |
| --- | --- |
| Unconfigured PostgreSQL, `go test -json -p 1 ./...` | 600 passing test events, 244 skips, 34 failing test events, all failures in server. This is an environment limitation, not a passing baseline. |
| Isolated PostgreSQL, same command against untouched snapshot | 926 passing test events, 5 skips, no failures; 14 packages pass and 2 have no tests. |

Counts include parent tests and subtests emitted by Go's JSON test output.
Five pre-existing skips are not acceptance evidence. No frontend changes are
included; frontend checks require Node 22 (host initially supplies Node 18).

Reproduce in a `golang:1.26` container next to a disposable `postgres:16-alpine` container whose user is
`artex` (the CI database user):

```sh
export ARTEX_PG_DSN='postgres://artex:PASSWORD@PGHOST:5432/isolated_baseline?sslmode=disable'
go test -json -count=1 -p 1 -timeout 3m ./... > baseline.json
go build ./...
go vet ./...
```

The package test harness suffixes database names. Never point this command at
production. Tests can delete fixture rows and create databases. Use separate
root database names for baseline, changed code and race runs.

## Comparison protocol for Phases A–F

A = fork before changes; B = dependency-reviewed upstream ports; C = ports plus
context optimizations. B/C live-run results are **not available**. Pin source SHA,
SDK version, prompt version, provider/model (planned model: Ollama `beam:cloud`),
profile configuration, prices/currency, task seed, evidence fixtures, tool catalog,
context window, concurrency and retry policy for every cohort. Do not record
keys, prompts containing credentials, or private endpoint URLs in reports.

Use identical replay inputs for deterministic bounds and failure scenarios,
then compare multiple real runs where permitted. Separate cold/warm cache runs
and adapters that do not report caching. Retain failed/cancelled attempts and
zero-usage calls; all-zero provider counters may indicate absent usage metadata.
A byte measurement is neither a provider token count nor billable usage.

Report input/output/cache read/cache creation separately. The installed SDK's
Anthropic adapter folds cache read and creation into total input; OpenAI's cache
reads are also a subset of input. Price fresh input as
`max(0, input - cache_read - cache_write)`, then price each cache bucket once.
Profile reports use current configured prices, not immutable historical tariffs.
A model round can contain multiple physical provider attempts; do not count
returned usage a second time after the recorder has already persisted it.

Compare calls/retries, request/schema/result bytes, latency, provider usage,
configured-rate cost and outcome quality together. Validate task success,
negative evidence, scope safety, full-evidence retrieval, tool permissions,
restart/resync and Ollama behavior. No savings estimate is justified until these
comparisons exist. See [token-audit.md](token-audit.md) for attribution exclusions
and [upstream-port-matrix.md](upstream-port-matrix.md) for candidate dependencies.

## Benchmark harness (#27): what it delivers and what needs a live run

The harness exists and is merged (PR #115; runbook [replay-harness.md](replay-harness.md), design
[ADR 0014](adr/0014-replay-harness.md)). It has two instruments that are never presented as each other.
**Replay** runs real ARTEX code against scripted provider answers, with no model. **Live comparison** uses a real model
on the owner's instance. The requirements of #27 map as follows.

| Requirement of #27 | Replay (offline) | Live comparison |
| --- | --- | --- |
| Same recorded inputs, config, models, prompt version | Delivered: fixtures in `llmreplay/testdata/fixtures`, flags and commit stamped on every row. Fixtures are synthetic; no recorder ships, so no fixture is a recording of a real run | Delivered as a protocol: `scripts/replay/manifest.sh` records the effective setup; one run per `scripts/benchmark/run_bench.py` |
| Provider tokens separate from local estimates | Delivered in the row: `provider_usage.*` is empty (`absent`) in replay; `estimate.tokens_bytes_div_4` is tagged `local_estimate`; fixture usage is tagged fixture and is not provider data | Provider-reported cells come from `compare.sql` and only when at least one call reported usage |
| Cache hit and miss | Simulated only (`cache.*` from the cache simulator and the markers in the request); it is not a provider cache hit | Provider cache read and write tokens, when the provider reports them |
| Cost | Not available: `cost.basis` is `unknown` in replay | At the prices configured in the profile, not an invoice |
| Quality and coverage | Not measured: replay has scripted answers | Judge gate points and findings from `run_bench.py`; a judge model other than the subject model |
| Test model `beam:cloud` (Ollama) | Not used | NOT RUN |

**The variant names do not mean the issue's cohorts.** In the replay report, variant `B` is one commit with its
defaults, `C1` to `C4` are `B` plus one opt-in flag and `C-all` is `B` plus all four. The issue's cohorts are different:
A is the fork before the changes (`fc35ddd`), B the dependency-reviewed upstream ports and C the ports plus context
optimisations. Cohort A cannot be replayed, because the harness does not exist in that tree, and no cohort of the
issue has been run live (table "Results").

What replay shows: request bytes per section, wire calls and retries, trace and tool-result bounds, cache markers,
safety refusals, in bytes and counts. It never shows tokens, cost or quality.

### Run the replay offline from a clean checkout

Needs Go (the version of `go.mod`), Docker and `jq`. Nothing leaves the machine: the replay server binds loopback and the
tests make no outbound connection.

```sh
# 1. A disposable PostgreSQL 16 (own name and port; removed at the end)
docker run -d --name artex-replay-pg -e POSTGRES_USER=artex -e POSTGRES_PASSWORD=pw -e POSTGRES_DB=artextest \
  -p 127.0.0.1:55432:5432 postgres:16
until docker exec artex-replay-pg pg_isready -U artex -d artextest; do sleep 1; done; sleep 4
export ARTEX_PG_DSN='postgres://artex:pw@127.0.0.1:55432/artextest?sslmode=disable'

# 2. The replay gate: all replay tests, fails on any skip, missing test or slow run (about 1 to 5 minutes)
scripts/replay/gate.sh

# 3. The report rows of the variant table, in a directory outside the checkout
OUT="$(mktemp -d)"
ARTEX_REPLAY_COMMIT="$(git rev-parse HEAD)" ARTEX_REPLAY_REPORT="$OUT/rows.jsonl" \
  go test -p 1 -count=1 ./replaytest -run '^TestVariantTable$'

# 4. Compare two rows (here the worker launch fixture, whole run: B against C1)
row() { jq -c --arg v "$1" 'select(.variant==$v and .fixture_id=="variant-large-graph" and .lane=="*")' "$OUT/rows.jsonl"; }
row B > "$OUT/b.json"; row C1 > "$OUT/c1.json"
go run ./llmreplay/cmd/llmreplay compare "$OUT/b.json" "$OUT/c1.json"

# 5. Clean up
docker rm -f artex-replay-pg; rm -rf "$OUT"
```

`ARTEX_REPLAY_REPORT` must be an absolute path outside the repository and outside `benchmark-results`, in an existing
directory. Step 4 prints one JSON cell per field with both raw values and their source (`counted`, `measured_bytes`,
`local_estimate`, `absent`); it prints absolute differences only. The `provider_usage` cells read `no_number`; the
`fixture_usage` and `cache.*` cells are scripted or simulated values; cost is `unknown` in the row (`cost.basis`) and is not
compared: this is the replay, not a live result. Steps 3 and 4 were run against a disposable database on
a clean checkout of `main` (`4f82f41d`); step 2 was run on `main` plus PR #205 (237 tests passed, none skipped). The gate's 300 s cap depends on disk speed:
on a slow disk the database tests can exceed it, and a database on tmpfs with `fsync=off` is the quick way to test the
command (never for data you keep).

### What needs a live run

Everything in the table "Results" below. The protocol for a live comparison (fixed inputs, thresholds fixed after
three baseline runs, five alternating pairs, wording of the verdict) is section 2 to 6 of
[replay-harness.md](replay-harness.md). Its dry run proves the tools against a replay server before any model time is
paid for. Until a live run is recorded in "Results", every row there stays NOT RUN.

## Acceptance and rollback of the usage telemetry (Phase A)

This section covers the Phase A usage telemetry only. That implementation was
additive instrumentation; it enabled no context reduction and no live execution
change. Old usage rows must survive repeated schema
initialization. Unknown historical request sizes stay explicitly unknown.
Disable deployment/revert code if metering blocks model calls, changes tool
permissions, loses evidence, double counts attempts or changes task outcomes.
Leave additive columns in place on rollback; do not drop usage rows. Historical
pre-fix echoed-token rows cannot be reconstructed safely without provider data.

## Current status

The current acceptance state of every setting (implementation, default, offline evidence, live evidence, gate, owner
issue) is the "Acceptance ledger" in [rollout-acceptance.md](rollout-acceptance.md), checked at `main`
[`a0c1d85e61dff6a74937e09d06f68dfd696aa8fa`](https://github.com/mkilijanek/ARTEX/tree/a0c1d85e61dff6a74937e09d06f68dfd696aa8fa) (2026-12-11). In short: #1, #2, #25, #27 and #33 are closed on GitHub because
their code and documentation were delivered; their remaining live acceptance (A/B/C runs, worker comparison, live
Ollama, spend and cache, Tool RAG locked/unlocked) is **deferred to #217**, with #251 as the planned integrated runner and
#102 for the SDK. No default has been changed, no comparison is accepted, and no live token or cost saving has been
established. A closed issue is not a rollout decision.

## Implementation status (2026-11-26, historical record)

_This section is kept as written on 2026-11-26. Its statements about open issues were true on that date and are
superseded by "Current status" above._

Phases 0–C (#34–#37), translation #39, SDK integration #47, follow-ups
#56–#58 and #60, Phase C completion #61 and DB performance #63 are merged into
`main` (the last two on 2026-11-17). The current release is `v0.7.0m`. Later
changes that alter request content: the data envelope and planner goal anchor
(Phase D.1, on by default, `ARTEX_DATA_ENVELOPE`) and the code-owned untrusted
content rules. Tool RAG observation (Phase D.3) leaves requests unchanged.
Implementation and local regression evidence do not constitute live rollout
acceptance. On that date #1 and #2 were open for the worker comparison/default decision and
#33 was open for task quality, live Ollama and spend/cache acceptance.
No live token savings had been measured.

## Results

No comparable live measurement exists (the one preliminary observation is labelled as such below). The "Issue" column
names the issue that owned the row when it was written; since 2026-12-07 the live part of every row is owned by #217
(see [rollout-acceptance.md](rollout-acceptance.md)). Each row stays NOT RUN until a run with
pinned source SHA, SDK version, model, flags and inputs is recorded here with
its command and raw output location. The result fields are those of the report
row of the replay harness (`artex.replay-report/v1`, see
[replay-harness.md](replay-harness.md)). Deterministic byte fixtures
are listed in [token-audit.md](token-audit.md) ("Current byte measurements");
they are bytes, not tokens.

| Cohort / comparison | Measure | Status | Issue |
| --- | --- | --- | --- |
| A: fork before changes (`fc35ddd`) | provider tokens, calls, cost, outcome | NOT RUN (only test counts exist) | #32 (closed), now #217 |
| B: dependency-reviewed upstream ports | as A | NOT RUN | #32 (closed), now #217 |
| C: ports plus context changes | as A | NOT RUN | #32 (closed), now #217 |
| `ARTEX_BOUNDED_CONTEXT` 1 vs 0 | as A, plus planner snapshot/resync counts | NOT RUN | #17–#20 (closed), now #217 |
| `ARTEX_CACHE_PREFIX` 1 vs 0 | cache read/write tokens, cost | NOT RUN | #22 (closed), now #217 |
| `ARTEX_COMPACTION_MEMO` 1 vs 0 | summary calls, memo hits, cost | NOT RUN | #21 (closed), now #217 |
| `ARTEX_WORKER_CONTEXT` 1 vs 0 | task success, duplicate findings, facts recorded, turns per intent, tokens | PRELIMINARY, confounded, n=2 legacy / n=1 compact (v0.8.4m): input tokens -29 %, calls -22 %, turns per intent -19 %; quality equivalence NOT shown; pre-registered protocol NOT RUN. See [rollout-acceptance.md](rollout-acceptance.md) | #1, #2, #33 (closed), now #217 |
| `ARTEX_WORKER_ASSETS` 1 vs all three worker switches 0 | tokens per worker launch, asset bytes | NOT MEASURED separately (the preliminary run changed launch and asset projection together) | #2 (closed), now #217 |
| `ARTEX_TOOL_RAG` observation | would-hide count, miss rate at smaller `k`, locked/unlocked | Observed live on two instances (see [tool-rag-observation.md](tool-rag-observation.md) "Results of the observation window"): nothing would be hidden at `k = 12`; locked/unlocked: NO DATA, owner accepted | #25 (closed), live runs #217 |
| `ARTEX_DATA_ENVELOPE` 1 vs 0 | tokens per planner round and worker launch | NOT RUN (fixture bytes only); security control, no benchmark issue | ADR 0002, see ledger |
| `ARTEX_UNTRUSTED_BOUNDARY` 1 vs 0 | tokens per tool result (summary trust rules apply in both modes) | NOT RUN; security control, no benchmark issue | ADR 0002, see ledger |
| Live Ollama | protocol, usage reporting, task outcome | NOT RUN (mock protocol tests only) | #33 (closed), now #217 |
| Spend and cache | provider-reported input/output/cache read/cache write, retries, cost | NOT RUN | #33 (closed), now #217 |

## Review acceptance checklist and rollback (#33)

The acceptance criteria, the per-setting enable and rollback steps and the
rollback checklist are in [rollout-acceptance.md](rollout-acceptance.md).
