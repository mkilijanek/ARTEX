# ADR 0022: Deterministic ASM core (coverage, durable inventory, discovery and fingerprinting)

- **Status:** Proposed. Owner decision D1 (2026-12-14) makes #246 steps 1–6 mandatory for ASM P0; this ADR records how.
- **Date:** 2026-12-14
- **Amends:** [ADR 0018](0018-asm-working-mode.md) sections 2 (decision summary), 4.4 (finding status), 5 (baseline
  carry-over), 6 (run artifacts) and 10 (phases). Everything else in ADR 0018 stays in force: scope, exclusions, the
  restricted tool profile, rate limits, stop conditions, the run window and the notification rules.
- **Issues:** #246 (ASM v2), #362 (ASM P0 tracker). Slices: #376–#393. Related: #314/#328 (API inventory), #333
  (#330/#331 execution and accounting), #340 (partial-run baseline modes; ADR 0021 is reserved for it).
- **Method:** statements about ARTEX cite files read on `main` at `33ef5d03`. Nothing here is implemented yet.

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

1. **Explicit coverage manifest (step 1).** Every gated check records one outcome per (check, target):
   `ok`, `empty`, `partial`, `failed`, `timeout`, `out_of_scope`, `budget_exhausted`, `interrupted`, `not_run`.
   When outcomes for the same key disagree, a fixed precedence applies: any attempted non-ok outcome wins over `ok`, and
   `not_run` never overrides an attempted outcome. The manifest is persisted per run and published as `coverage.json`.
2. **Evidence-qualified removal and remediation (step 2).** An asset is removed or a finding resolved only if **all**
   of these hold: the run is complete (ADR 0018 section 5), the `MissedRuns` threshold is reached, **and** the check
   that would have observed it ended `ok`/`empty` for that target in this run. Coverage is an additional precondition.
   It never replaces or relaxes the existing rules. Without a manifest (legacy runs) behaviour is unchanged. An uncovered
   absence is reported as `unverified`, never as a change.
3. **Durable observations and recovery (step 3).** Each completed unit writes its observation immediately, with the
   detached write context introduced for #331. A run interrupted by a restart is finalized from durable observations as
   `partial` / `interrupted`, never as complete. It never removes or resolves anything.
4. **Asset / Endpoint / Observation model (step 4).** These are schedule-scoped tables. The asset key is the
   normalized host. The endpoint key is built from the asset, the normalized IP (IPv4-mapped IPv6 becomes IPv4, and
   zones are rejected), the port, the transport and an optional scheme/vhost. An observation is an allow-listed, bounded
   record with an evidence reference and no raw values. `assets.json` becomes a byte-compatible projection of this model.
   On upgrade, legacy artifacts are imported once so that `first_seen` and the baseline history survive.
5. **Deterministic discovery engine (step 5).** Discovery is a durable, deduplicated, bounded queue of typed work items
   seeded from the scope (seed domains, CT names for seed domains only, DNS resolution, RDAP for owned ASNs). Every item
   ends with a coverage outcome. Truncation is explicit.
6. **Deterministic fingerprint queue (step 6).** Each endpoint gets a deterministic probe plan: port scan, then service,
   TLS, HTTP and path checks (the latter only for the scope's sensitive paths). The plan runs under the shared limiter and
   breaker budgets, and parallelism goes only through the #337 scan slot.
7. **One gate for code and model.** The deterministic executors run each step through **the same path as the tool**:
   `asmCall`, then the scope guard (`asmActiveTarget`/`asm.Guard`), the limiter, the breaker, the window and token
   budget, interrupted accounting, and finally the coverage outcome. No step calls a lookup or probe function directly.
   This ADR therefore adds **no new network operation, no new destination class and no new privilege**. Every request
   it makes is one an ASM tool can already make under the same scope.
8. **The LLM is optional.** Deterministic stages run first and the LLM agent runs afterwards for interpretation,
   prioritization and analysis. With the LLM disabled or unavailable, a run still produces the inventory, coverage, diff
   and summary (#246 definition of done). The LLM cannot delete deterministic observations, and coverage does not depend
   on it.

## 3. Out of scope

- **New vulnerability intelligence:** a CVE/CPE catalog, KEV refresh and applicability matching (#246 steps 7–10) are
  **deferred** (owner decision D2) to #361 and its children #363–#372 (P2–P7). The existing KEV marking and severity
  code (`asm/severity.go`) must not regress. Finding identity, the finding lifecycle, evidence integrity and the
  prevention of false remediation remain P0 and are covered by decision 2.
- **Federated or external ASM providers** (#342–#359, P5). The observation model keeps a `source` attribution so that
  federation can be added later without changing keys.
- **The baseline policy for partial runs** (#340, ADR 0021). That policy builds on the coverage manifest of decision 1.

## 4. Migrations

Migration numbers are assigned at merge time, not reserved. The runner refuses a pending version below the newest
applied one ("migration out of order", `db/migrate.go`). Each slice takes the next free `50xx` number when it is last
rebased, with the rollback guard pattern of `5012_asm_api_inventory.sql`.

## 5. Order

Pure slices first: coverage model #376, endpoint keys #382, discovery model #387, probe plan #390. Then persistence:
#377, #383 and #388. The server slices that edit `server/asm_agent.go` and `server/asm_active.go` (#378, #384, #389,
#391) follow the #333 slices #334–#337, which change the same files. #380 and #381 (coverage-qualified diff) merge only
after this ADR is accepted. Acceptance is #393 (LLM disabled, replay determinism, crash and restart, zero out-of-scope
dials, upgrade with preserved history).

## 6. Consequences

- Coverage stops depending on model behaviour, and "not observed" stops meaning "removed".
- A crash loses at most the units still in flight.
- The database grows with observations. Retention and the measured growth are reported in #393, not estimated here.
- Runs get longer because deterministic stages take part of the window. How the window is split between the
  deterministic and LLM stages is an owner decision, raised in #392.
