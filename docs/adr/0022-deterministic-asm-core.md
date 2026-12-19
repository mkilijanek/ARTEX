# ADR 0022: Deterministic ASM core (coverage, durable inventory, discovery and fingerprinting)

- **Status:** Accepted (2026-12-14). Owner decision D1 makes #246 steps 1–6 mandatory for ASM P0. The owner approved
  this ADR in principle on 2026-12-14 subject to ten clarifications; they are written into sections 2–6 below
  (marked **C1**–**C10**) and the ADR is accepted with them.
- **Date:** 2026-12-14
- **Amends:** [ADR 0018](0018-asm-working-mode.md) sections 2 (decision summary), 4.4 (finding status), 5 (baseline
  carry-over), 6 (run artifacts) and 10 (phases). Everything else in ADR 0018 stays in force: scope, exclusions, the
  restricted tool profile, rate limits, stop conditions, the run window and the notification rules.
- **Issues:** #246 (ASM v2), #362 (ASM P0 tracker). Slices: #376–#393. Related: #314/#328 (API inventory), #333
  (#330/#331 execution and accounting), #340 (partial-run baseline modes, [ADR 0021](0021-asm-partial-run-baseline.md)).
- **Method:** statements about ARTEX cite files read on `main` at `33ef5d03` (context) and `55cc7dff` (clarifications).
  Where a slice is already merged this is said; everything else is not implemented yet.

- **Implementation status (update 2026-12-16, `main` at `432dd9b9`):** every slice #376-#392 is merged except #386
  (open). Its PR #477 (merge `0cb21678`) added the one-time legacy import (migration 5020, `db/asm_legacy_import.go`,
  run at start by `server/asm_legacy_import.go`), but `assets.json` is still written from `asm.Diff` over the run
  buffer (`server/asm_run.go`); the projection `server/asm_projection.go` is not the producer yet, blocked by the gaps
  in `asmProjectionBlockers`. The acceptance #393 is open. Section 1 describes `main` at `33ef5d03`. Where `main`
  differs from the text below:
  - **C1/C2.** `changes.json` lists every carried-over absence in `unverified` with a reason (`no_target`,
    `not_capable`, `no_entry`, `incomplete`, `failed`, `out_of_scope`, `coverage_not_achieved`, `run_incomplete`,
    `producer_not_run`, `coverage_missing`; `asm/diff_coverage.go`), and findings with qualifying misses below the
    threshold in `pending_resolution`. An IP-literal asset is never removed by coverage. A model-produced finding (every
    finding today) counts a qualifying miss only when the check's ok/empty attempt came from a model-driven tool call in
    that run (#468); otherwise the reason is `producer_not_run`.
  - **C3.** At most `MaxCoverageAttempts` (16) attempts are kept per (check, target); later ones are counted
    (`attempts_truncated`) and merged into the outcome, not kept. A manifest holds at most `MaxCoverageEntries`
    (200,000) entries; a write the bound refuses fails the run closed (`coverage_missing`).
  - **C5.** Host port scans (`asm.PlanHostScans`) are durable `host_scan` work items, one per owned host per run,
    claimed in the database (`db.ClaimASMWorkKind`; migration 5021 adds the kind to the CHECK of 5017; PR #481, merge
    `8333bbd7`, #474); endpoint probes are durable `endpoint_probe` items. Discovery also plans a `dns_resolve`
    re-check of every baseline host (#480); the queue takes at most the run's tool-call budget of items, depth 3 by
    default (ceiling 8). The baseline re-check gets a bounded share of the queue before new discovery, the rest after
    fingerprinting, from a rotating per-schedule cursor (`server/asm_discovery.go`; PR #492, merge `39be7384`, #484).
  - **C7.** The coverage status is not on the observation row; it is in the coverage manifest (5016). Observations are
    keyed by (schedule, run, subject, kind, source) since 5023 (#542): another source's observation of the same subject
    and kind in one run is its own row; the same source with other content is refused (`ErrASMObservationConflict`).
    The projection takes the union of the sources for set values. For single values it uses newest-wins with a
    source tie-break that only makes the result deterministic; no source preference is defined.
  - **C8.** Findings come only from the model (`asm_record_finding`), so a run without the LLM produces no new findings
    and resolves none: baseline findings carry over with reason `producer_not_run`.
  - **C10.** Final allocation: 5013 #323 S3 (PR #406), 5014 #323 S4 (PR #409), 5015 #383, 5016 #377, 5017 #388,
    5018 #425 (PR #443), 5019 #442, 5020 #386 (PR #477, merge `0cb21678`), 5021 #474 (PR #481, merge `8333bbd7`),
    5022 #501 (PR #522, merge `7d689824`).
  - **Declared metadata (PR #472, merge `fe50bee9`, #463):** after the work items, a run fetches the
    scope's approved declared-metadata paths (`api_doc_paths`, at most 8, one fetch per path and origin) from the
    HTTP(S) origins it observed, through the same gate; a phase, not a work-item kind.

## 1. Context: what ADR 0018 delivered and where it stops

- **Discovery and fingerprinting are chosen by the model.** The `asm` agent decides which of the restricted tools to
  call (`server/asm_agent.go` `asmTools`; CT, DNS and RDAP lookups; `server/asm_active.go` port scan, service probe, TLS,
  HTTP fingerprint and path checks). Code enforces scope, limits and stop conditions, but **coverage** depends on the
  model's choices and on the window. With no LLM the run cannot produce an inventory (`errASMNoLLM`,
  `server/asm_run.go`).
- **Coverage is one bit per run.** `asm.Diff` (`asm/diff.go`) knows only `DiffOptions.Complete`. A complete run that did
  not observe a host because its DNS check failed counts that host as missed (`Asset.MissedRuns`, `asm/model.go`). A
  partial run removes and resolves nothing, so a scope larger than one window never gets a baseline (#330, #340).
- **Observations are not durable until finalize.** Tool results live in the in-memory `asmRunBuf`
  (`server/asm_buf.go`) and reach the database at the end of the run (`asmFlush`, `asmFinalize`). After a crash,
  `asmSalvageArtifacts` (`server/asm_salvage.go`) recovers only what was flushed.
- **Inventory is a per-run JSON artifact.** `assets.json` and `findings.json` (`db/asm.go` artifacts) are the only
  inventory; history is the chain of artifacts. There is no endpoint identity: ports hang off a host-keyed `Asset`.

## 2. Decision

### 2.1 Explicit coverage manifest (step 1)

Every gated check records its outcome per (check, target): `ok`, `empty`, `partial`, `failed`, `timeout`,
`out_of_scope`, `budget_exhausted`, `interrupted`, `not_run` (`asm/coverage.go`, merged in #401). The manifest is
persisted per run (#377) and published as `coverage.json` (#379).

**C3, attempts and aggregation.** Every attempt is retained with its outcome, detail token and evidence reference.
The **effective** outcome of a (check, target) is derived from its attempts by the fixed conservative precedence
`failed > timeout > interrupted > budget_exhausted > out_of_scope > partial > ok > empty > not_run` (an attempted
non-ok outcome wins over `ok`; `not_run` never overrides an attempted outcome). The precedence decides only what the
attempts **prove about absence**; it never discards what they **observed**:

- **Retries.** A failed attempt followed by a successful one keeps both attempts. The effective outcome is `failed`
  (the absence is not proven), and the positive observation of the successful attempt is kept and counts as observed.
- **Multi-step checks.** Each step is its own check type with its own entry (for example `port_scan`, `service`,
  `tls`, `http`, `path`). A step never inherits the outcome of an earlier step, and a fact is qualified only by the step
  that can establish it (C1).
- **Different target identities.** Entries are keyed by the exact target the check addressed (host, IP, or endpoint
  key). Outcomes are never aggregated across targets: a host-level `ok` says nothing about one of its endpoints, and an
  endpoint's outcome says nothing about the host's other ports, except through the explicit capability rules of C1.

**C1, the coverage truth table.** `ok` means the check **executed successfully**; it does not by itself prove that
anything is absent. Each check type declares which facts it can establish absent ("capability"), and that table lives in
code next to the check (#380). For one fact (an asset, an endpoint, a service, a finding) and one run:

| Effective outcome of the capable check for that target | Positive observation of the fact | Classification | Effect on the fact |
| --- | --- | --- | --- |
| any | yes (some attempt observed it) | **positive observation** | observed; resets `MissedRuns` (C2) |
| `ok` or `empty`, check **capable** of establishing this absence, required coverage achieved | no | **qualifying negative evidence** | may count one miss (C2), subject to the baseline policy (ADR 0021) |
| `ok` or `empty`, check **not capable** of this absence (for example a DNS lookup for a port, a TCP connect for HTTP or a vulnerability) | no | **successful execution, not evidence** | unchanged; reported `unverified` |
| `partial`, `interrupted`, `budget_exhausted`, `not_run` | no | **incomplete execution** | unchanged; reported `unverified` |
| `failed`, `timeout` | no | **failed execution** | unchanged; reported `unverified` |
| `out_of_scope` | no | **not authorized to check** | unchanged; reported `out_of_scope`, never removed |
| no entry for the capable check and target | no | **unverified absence** | unchanged; reported `unverified` |

A successful **unrelated** check never qualifies a removal or a resolution. `empty` qualifies only through a capable
check whose required coverage was achieved: for a port scan, the port was in the scanned set and the host was not
filtered (#336, merged in #397).

### 2.2 Evidence-qualified removal and remediation (step 2)

An asset is removed or a finding resolved only if **all** of these hold: the baseline policy allows destructive changes
for this run (ADR 0018 section 5 for mode A, ADR 0021 for modes B and C), the `MissedRuns` threshold is reached, and the
misses that reached it were all **qualifying negative evidence** (C1). Coverage is an additional precondition. It never
replaces or relaxes the existing rules.

**C2, MissedRuns.** `MissedRuns` is a per-fact counter of consecutive qualifying misses.

- It is incremented **only** by qualifying negative evidence for that fact.
- Incomplete, failed, out-of-scope, unrelated and unverified outcomes **neither increment nor reset** it: the
  accumulated count carries over unchanged.
- A positive observation resets it to zero.
- Retention expiry is not a miss and not evidence of removal or remediation.

Tests (#380) cover mixed coverage across hosts, ports, services and finding types in one run: for example host A
covered and absent, host B's DNS failed, a port of host C filtered, a service probe interrupted, and a finding whose
check ran on another endpoint.

**C4, legacy compatibility.** The legacy rule (no manifest, one completeness bit) applies **only** to historical runs
created before coverage support, identified by a per-run coverage version written at run start (absent on legacy
rows). A run created with coverage support whose mandatory manifest is missing or invalid **fails closed**: it removes
and resolves nothing, never falls back to the legacy rule, and is finalized as incomplete with the operational error
`coverage_missing`, visible in the run summary and the UI.

### 2.3 Durable observations and recovery (step 3)

Each completed unit writes its observation immediately, with the detached write context introduced for #331. A run
interrupted by a restart is finalized from durable observations as `partial` / `interrupted`, never as complete. It
never removes or resolves anything.

### 2.4 Asset / Endpoint / Observation model (step 4)

**C7.** These are schedule-scoped tables (#383) with stable keys from `asm/endpoint.go` (merged in #402): the asset key is
built from the schedule and the normalized host; the endpoint key from the asset, the normalized IP (IPv4-mapped IPv6
becomes IPv4, zones are rejected), the port, the transport and an optional scheme/vhost.

- An observation is an allow-listed, bounded record with its source, run, observation time, evidence reference and
  coverage status, and no raw values. Source-specific observations are kept side by side, never merged into one row.
- Every stored attribute is marked **observed** (seen by a check in this schedule) or **inferred** (derived, for
  example a product from a banner pattern), in separate fields.
- **`assets.json` contract: schema and semantic compatibility, not byte compatibility.** The projection keeps the
  existing field names, types and meaning for every consumer, and it is byte-stable for the same model state (sorted,
  deterministic). It may differ in byte layout from an artifact written by the legacy code. #386 tests this against
  legacy fixtures: same fields and types, same assets and values.
- **Several sources of one fact** (#542, #561). Every projected field is classified in one table in code
  (`asmProjectionFields`). Conflict-sensitive fields (`ips`, `ports[].service`, `ports[].version`, `tls.fingerprint`,
  `tls.not_after`) are compared per subject after canonicalization; missing is unknown, not disagreement. Where sources
  disagree no winner is picked: the asset carries the additive marker `conflicts` with every competing value and its
  provenance (source, observation time), a conflicting scalar is withheld, and `ips` is the union labelled as observed
  candidates, never an authoritative set and never a reason to widen scope. `asm.Diff` keeps the last verified baseline
  value of a conflicting field and treats the related facts as not qualifying evidence under C1/C2 (no removal, close,
  clear, resolution or change event; miss counters neither incremented nor reset); later consensus is compared with the
  last verified value. Display-only fields keep newest-wins, where the source in byte order only breaks an exact tie.
  The marker is omitted for a single source, so that output is unchanged; a consumer that ignores it keeps working.
- **Legacy import** (#386) runs once on upgrade. It imports history with its original timestamps and run ids, marks
  every imported row with source `legacy_import` and coverage `unverified`, and manufactures no observation, timestamp,
  coverage outcome or evidence reference that the legacy artifact does not contain.

### 2.5 Deterministic discovery engine (step 5)

Discovery is a durable, deduplicated, bounded queue of typed work items seeded from the scope (seed domains, CT names
for seed domains only, DNS resolution, RDAP for owned ASNs). The pure model is merged (#387, PR #404); durability is
#388 and execution #389.

**C5, work items.** Every deterministic work item, discovery (#388) and fingerprint (#391) alike, has: a stable
identity; schedule and run attribution; a target identity; a check type; the effective policy revision (scope and
policy at the time it was planned); an explicit lifecycle state (`planned`, `running`, `done`, `failed`, `skipped`); a
bounded retry policy (attempt count and cap); a coverage outcome; and an evidence reference where one exists.
Discovery and fingerprinting run without the LLM. Ordering is deterministic (sorted by item key within a depth level)
except where approved concurrency (the #337 scan slot) runs items in parallel; then the **recorded** results are
ordered deterministically.

### 2.6 Deterministic fingerprint queue (step 6)

Each endpoint gets a deterministic probe plan (#390, PR #408): service, TLS, HTTP and path checks (the latter only for
the scope's sensitive paths), and at most one host port scan per asset. The plan runs under the shared limiter and
breaker budgets, and parallelism goes only through the #337 scan slot.

### 2.7 One gate for code and model

**C6.** The deterministic executors run each step through **the same path as the tool**: `asmCall`, then the scope
guard (`asmActiveTarget`/`asm.Guard`), exclusions, the limiter, the breaker, the run window, cancellation, the sandbox
requirements, interrupted accounting (#334/#335), and finally the coverage outcome. No step calls a lookup or probe
function directly. This ADR therefore adds **no new network operation, no new destination class and no new
privilege**. Every request it makes is one an ASM tool can already make under the same scope.

- **Budgets are separate.** The deterministic pipeline is bounded by its own execution and network budgets (tool calls,
  per-host rate, window). The **LLM token budget** bounds only the model stage. Exhausting it never blocks authorized
  deterministic work, and a deterministic step is never charged against it.

### 2.8 The LLM is optional

**C8.** Deterministic stages run first and take precedence: discovery, fingerprinting and persistence. No execution time
is reserved for the optional LLM stage at their expense. The LLM stage uses whatever authorized window and budget
remain, for interpretation, prioritization and analysis. Any future configurable reservation for it must be explicit,
bounded and measured. With the LLM disabled or unavailable, a run still produces the inventory, coverage, diff and
summary (#246 definition of done). The LLM cannot delete deterministic observations, and coverage does not depend on it.

## 3. Out of scope

- **New vulnerability intelligence:** a CVE/CPE catalog, KEV refresh and applicability matching (#246 steps 7–10) are
  **deferred** (owner decision D2) to #361 and its children #363–#372 (P2–P7). The existing KEV marking and severity
  code (`asm/severity.go`) must not regress. Finding identity, the finding lifecycle, evidence integrity and the
  prevention of false remediation remain P0 and are covered by section 2.2.
- **Federated or external ASM providers** (#342–#359, P5). The observation model keeps a `source` attribution so that
  federation can be added later without changing keys.
- **The baseline policy for partial runs** (#340, ADR 0021). That policy builds on the truth table of C1 and the
  `MissedRuns` rule of C2.

## 4. Migrations

**C10, one allocation policy.** Migration numbers are **assigned at merge time**. The tracker (#362) keeps a
**provisional allocation table** so that concurrent PRs do not pick the same number; it is coordination, not a
reservation.

- Before merging, a PR that adds a migration is synchronized with `main` and takes the next free `50xx` above the newest
  migration on `main`. If another PR took its provisional number first, it is renumbered at that rebase: file name,
  rollback guard, drop recipe and migration tests together.
- The upgrade gate (`scripts/upgrade-gate.sh`) runs on the final synchronized revision.
- A migration is never merged with a version below one already on `main` (the runner refuses it: "migration out of
  order", `db/migrate.go`), and a migration already on `main` or released is never edited to resolve a conflict.
- Each migration follows the rollback guard and drop recipe pattern of `5012_asm_api_inventory.sql`.

Provisional table at acceptance: 5013 #406 (#323 S3), 5014 #377, 5015 #383, 5016 #409 (#323 S4).

## 5. Order

Pure slices first: coverage model #376 (merged), endpoint keys #382 (merged), discovery model #387 (merged), probe plan
#390 (merged, PR #408, merge `ba27f158`). Then persistence: #377, #383 and #388. The server slices that edit
`server/asm_agent.go` and `server/asm_active.go` (#378, #384, #389, #391) follow the #333 slices #334–#337, which
change the same files. #380 and #381 (coverage-qualified diff) implement C1, C2 and C4. Acceptance is #393 (LLM
disabled, replay determinism, crash and restart, zero out-of-scope dials, upgrade with preserved history, and the
capacity evidence of C9).

## 6. Consequences

- Coverage stops depending on model behaviour, and "not observed" stops meaning "removed".
- A crash loses at most the units still in flight.
- **C9, capacity.** The database grows with observations and attempts. This ADR does not block on speculative
  optimization, but production release requires measured evidence (#393): observation and attempt growth per run,
  index sizes, ingest cost, read latency, and a demonstrated bounded retention. Retention expiry deletes detail only; it
  is never evidence of removal or remediation (C2).
- Runs get longer because deterministic stages take part of the window. They take precedence over the LLM stage (C8).
