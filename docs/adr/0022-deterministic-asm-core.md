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
  run at start by `server/asm_legacy_import.go`). The `assets.json` producer was switched later (#386, update
  2026-12-23, see "C7 producer switch" in section 2.4): `asmFinalize` (`server/asm_run.go`) writes `assets.json` and
  `changes.json` as `asm.Diff` over the projection `server/asm_projection.go`, no longer over the run buffer. The
  acceptance #393 is open. Section 1 describes `main` at `33ef5d03`. Where `main` differs from the text below:
  - **C1/C2.** `changes.json` lists every carried-over absence in `unverified` with a reason (`no_target`,
    `not_capable`, `no_entry`, `incomplete`, `failed`, `out_of_scope`, `coverage_not_achieved`, `run_incomplete`,
    `producer_not_run`, `candidate_no_credit`, `candidate_dns_empty`, `coverage_missing`; `asm/diff_coverage.go`), and findings with qualifying misses below the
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
| any | yes (some attempt observed it) | **positive observation** | observed; resets `MissedRuns` (C2); not for a candidate (C7 bounds, below) |
| `ok` or `empty`, check **capable** of establishing this absence, required coverage achieved | no | **qualifying negative evidence** | may count one miss (C2), subject to the baseline policy (ADR 0021); not for a candidate (C7 bounds, below) |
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

**Writes after a run ended (#386, owner decision 5 of 2026-12-24).** A run's durable observations, coverage attempts,
candidate record, listing (`db.ASMRunTx.RecordListed`, with its prune) and work items (planned, claimed, recovered or
retired) are written only while the run is `running`. The status check and the write are one transaction:
the write locks the run row `FOR SHARE`, which conflicts with finalize's `FOR UPDATE` and with the plain update that
fails a run. A write racing finalize therefore either commits before finalize locks the run, and is part of the run, or
waits for finalize and is then refused with `db.ErrASMRunNotRunning`. A refused write stores nothing, counts no
coverage and is reported as an error; an ended run's observations, coverage, candidates and listing never change afterwards.
Deliberate exceptions: the legacy import (#477) writes the history of ended runs, the end of a run still writes its
`actions.log`, token and LLM stage counters and salvage artifacts, a worker may still settle or skip its own claimed
work item under its fence, and an API inventory revision may name an ended run as provenance.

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

**C7 bounds and non-retained values (#386, owner decision of 2026-12-22).** These rules hold before and after the
switch of the `assets.json` producer ("C7 producer switch" below).

- **Candidates are unverified metadata only.** A host the guard classifies as a candidate (`ownership: "unverified"`)
  is stored in its own tables (`asm_candidate_assets`, `asm_candidate_observations`; migration 5025), never in
  `asm_assets` or `asm_observations`. A row holds the host, its resolved addresses, the third-party and
  external-hosting classification, the source, the run and the time, with basis `inferred` and ownership `unverified`
  fixed by CHECK. A CHECK limits each address to a short string of hex digits, `:` and `.`; address validity, and with
  it the exclusion of banners and digests, is enforced by the `netip` validation in `db.prepareASMCandidates`. No
  column is meant for a banner, issuer, certificate text, secret or digest of one. It is not qualifying evidence:
  no presence, removal, resolution, coverage entry or scope expansion follows from it, and it never plans a probe.
  Membership of an owned IP range alone is not evidence either.
- **No coverage credit (owner decision on #386 of 2026-12-23).** The positive-observation reset of C1/C2 applies to
  verified assets only. A baseline candidate the run did not record whose `dns_resolve` entry is ok or observed is
  carried unchanged: its `MissedRuns` is neither reset (the name resolving does not prove it present) nor incremented
  (it does not prove it absent either), and `changes.json` lists it in `unverified` with reason `candidate_no_credit`.
  No entry or a failed lookup carries it, as C1 does for any asset.
- **NXDOMAIN is no evidence of a candidate's removal (owner decision Q-B on #386 of 2026-12-23).** An `empty`
  `dns_resolve` entry (NXDOMAIN) for a baseline candidate the run did not record is a negative DNS result, not
  qualifying evidence: in a complete run its `MissedRuns` is neither reset nor incremented, the candidate is carried
  (a third-party one is not dropped either), and `changes.json` lists it in `unverified` with reason
  `candidate_dns_empty`. A verified asset with the same entry still counts one qualifying miss. With a coverage version
  a candidate therefore never counts a miss; the bounded candidate retention below (caps and pruning of the candidate
  tables) is the independent mechanism that removes candidate records, and it is unchanged. Under the legacy rule
  (no coverage version) there is no `dns_resolve` outcome to read, so Q-B does not apply there.
- **Never a new asset (owner decision Q-C, variant B, on #386 of 2026-12-24).** `asm.Diff` stores a candidate in
  `assets.json` but never lists it in `new_assets`, under the legacy rule and with coverage, whether it is seen for the
  first time or again after the cap below dropped it. Only an observation of a key as a verified asset with no
  baseline entry is a new asset. A baseline candidate the run observes as owned is an `ownership_changes` entry
  (`unverified` to `owned`) only, not a new asset, and keeps its `first_seen` (owner decision on #386 of 2026-12-24,
  option 1 of the PR #611 question); so is every later flip between `owned` and `unverified` while the key stays in
  the baseline. Two moments are therefore distinct: the first discovery of a key, as a candidate or as owned, is its
  `first_seen` (the start of its presence epoch, carried while it stays in the baseline); the first qualifying owned
  observation of a key first discovered as a candidate is reported only by `ownership_changes`, never by
  `new_assets`. Under the legacy rule a complete run still counts a miss for a baseline candidate it lacks
  (`pending_removal`, `removed_assets`), as before; with a coverage version a candidate never counts a miss (above).
- **Bounds.** At most 2,000 candidate records per run (`asm.MaxCandidatesPerRun`). Per schedule, at most 20,000
  candidate observations and 20,000 candidate assets: fixed counts that `retention_runs` does not change.
- **Candidates in `assets.json` (owner decision Q-C on #386).** At the end of `asm.Diff`, so on every path that diffs
  against a baseline (finalize, recovery, a diff over the projection), a run's `assets.json` keeps at most 20,000
  candidates (`asm.MaxCandidatesInAssetsArtifact`, the artifact's bound, unlike `MaxCandidateAssetsPerSchedule`, the
  tables'). The least recently seen (`last_seen`; a zero value is the oldest) are dropped first, ties by asset key
  ascending. Dropping is retention: `changes.json`, `findings.json` and `unverified` are exactly those without the cap
  (a fact listed in `unverified` stays listed), and a dropped candidate is no removal, pending removal, resolution,
  coverage or scope change. Owned assets are never dropped or counted. The run counter `candidates_dropped` and a
  `summary.md` line report a drop. No field is added to `assets.json` or `changes.json` (baselines are parsed with
  unknown fields refused) and no tombstone is kept: a dropped candidate seen again is a first-seen candidate, which
  produces no change. Without a tombstone a key that went owned, then unverified, then was dropped by the cap, and is
  later observed as owned has no baseline entry and is in `new_assets` again; the no-tombstone decision accepts this.
- **Selection.** Candidates are written once, at finalize, from the run's buffer, in the run's finalize transaction:
  all or nothing, and a cancellation rolls them back with the run. Selection is deterministic and never depends on
  arrival order: candidates the baseline references first, then the others by asset key. When the baseline's
  references alone exceed the cap, nothing is written and the record is refused, so no baseline reference is dropped.
- **Explicit notice.** Every run finalized against a readable baseline has a record in `asm_candidate_runs` (offered,
  recorded, truncated, unstorable, refused). A truncated, unstorable or refused record is also in the run's counters
  and its summary. An error of the write (`db.ASMRunTx.RecordCandidates`) fails the finalize: candidates, notice,
  artifacts and run status are one atomic persistence phase. A truncated record kept every baseline reference, but a
  candidate's absence from a truncated set must not, on its own, count a miss (owner decision Q-A on #386 of
  2026-12-23). A run with a truncated or refused record, with unstorable candidates, or with no record at all (an
  unreadable baseline, a recovered run) has unknown candidates: with `asm.DiffOptions.CandidatesUnknown`, Diff carries
  every baseline candidate it lacks unchanged, never as a miss, under the legacy rule and with coverage (reason
  `incomplete`). The projection sets it from the run's notice (`asmCandidatesUnknown`), and since the producer switch
  `asmFinalize` diffs with that value, read back from the notice it has just stored.
- **Pruning.** In the same transaction, once a bound is exceeded: the oldest candidate observations first (by
  observation time, then run, then key), never those of the run being written or of the schedule's newest complete
  run; then the candidate assets no observation links any more, least recently seen first. Verified rows
  (`asm_assets`, `asm_endpoints`, `asm_observations`) are never touched.
- **Values that are not stored.** The projection marks `ports[].version` and `tls.issuer` in the additive asset field
  `not_retained`. `asm.Diff` treats a marked field as unknown: no `version_changes` entry for the version, no issuer
  `certificate_changes` entry, and no removal or close follows from it. An unmarked omission is still a change, with
  the one exception below.
- **A TLS value the run did not observe (owner decisions Q1 and Q2 on #654, 2026-12-25).** This exception covers TLS
  only. A missing TLS observation is not evidence of a change or a disappearance. It does not authorize treating any
  other missing ASM fact as unchanged; every other omission keeps the rule above and C1.
  - *Q1, the carry.* In a partial run (also a salvaged one) and in any run with a coverage version, `asm.Diff` keeps
    the baseline value when the current asset lacks it: the whole `tls`, or an empty `fingerprint`, `issuer` or
    `not_after`. The run records no `certificate_changes` entry for it. With a coverage version the run lists it in
    `unverified` as kind `tls`, reason `not_capable`, because no check can establish a TLS value absent.
  - *What is still a change.* A certificate change is recorded only when comparable, positively observed values
    differ. `not_retained` keeps its meaning. A legacy complete run (coverage version 0) keeps the legacy rule and its
    golden fixture.
  - *Q2, when the carry ends.* The carry stops only when the asset is removed, or when, in a run with a coverage
    version, qualifying `port_scan` evidence closed every endpoint the value can belong to.
    - `assets.json` does not tie the TLS to a port, so every baseline port counts as relevant.
    - The carry continues when any of those ports is still present, carried as unverified, or lacks qualifying
      coverage.
    - It also continues when the current run observed a new port, or when the baseline has no port at all (no
      endpoint to tie it to, so no disappearance is inferred).
    - A closure is reported in `closed_ports`, never as a certificate change to an empty value.
- **`first_seen`.** `assets.json` keeps the legacy meaning, the start of the current presence epoch: the projection
  gives an asset the time of its first observation in the run, and `asm.Diff` keeps the baseline's value for an asset
  that stayed present, so a returning asset starts a new epoch. The durable rows keep the historical first sighting
  (`asm_assets.first_seen`, `db.ASMRunObservation.AssetFirstSeen`). An imported legacy run keeps the `first_seen` of
  its artifact. The approved rules are below ("Presence epoch and `first_seen`").

**Presence epoch and `first_seen` (owner decision on #386 of 2026-12-25).** The owner approved the behaviour above as
the contract. Two timestamps are distinct and neither stands in for the other:

- `first_seen` in `assets.json` (the compatibility projection) is the start of the asset's current presence epoch.
  For an asset new to the baseline it is the earliest `observed_at` of the run for it (`asmProjectRun`), or the
  artifact's value for an imported legacy run. Against a baseline entry `asm.Diff` keeps the baseline's value.
- The durable model keeps the historical observation timestamps: `asm_assets.first_seen` and `asm_endpoints.first_seen`
  only move outwards (`LEAST`, `db/asm_inventory.go`), observations keep their own `observed_at`, and an epoch restart
  in `assets.json` never rewrites them.

The rules, each pinned by tests:

1. **Only a genuine removal ends an epoch.** A genuine removal means the asset reached `RemovalAfterRuns` qualifying
   misses in complete runs (under a coverage version, misses backed by qualifying negative evidence, C2), so it is in
   `removed_assets` and leaves the inventory. When it returns, it is in `new_assets` and its `first_seen` is the
   returning run's observation. An asset present throughout keeps its epoch. Pinned by
   `TestDiffPresenceEpochRestartsAfterAGenuineRemoval` (asm), `TestASMProjectionFirstSeenRemoveAndReappear` and
   `TestUpgradeV089mFirstRunAfterUpgradeKeepsLegacyFactsAndReplays` (server).
2. **Nothing else resets it.** The following carry the asset with its baseline `first_seen`, and the asset keeps it
   when it is observed again:
   - a pending removal (fewer than N misses);
   - a partial run;
   - a listing of an owned IP literal;
   - a failed, timed-out or partial `dns_resolve`, or no coverage entry;
   - a coverage version without a manifest (fail closed);
   - an unknown candidate set.

   A run that ends partial (`projection_divergence`, `observation_missing`, `interrupted`) or failed is never a
   baseline: `db.LatestCompleteASMRun` selects only `status = complete AND complete`, so the next run diffs against the
   last complete one, which still holds the epoch. Pinned by `TestDiffPresenceEpochIsNotResetWithoutAGenuineRemoval`,
   `TestDiffAssetReappearsResetsCounter` and `TestListedLiteralIsNeitherPresenceNorMiss` (asm), and by
   `TestUpgradeV089mPartialRunAfterUpgradeRemovesAndResolvesNothing` and `TestASMListedLiteralKeepsTheBaselineUnchanged`
   (server). For the stops: `TestASMDivergencePortClosedBetweenScans` (`projection_divergence`) and
   `TestASMDivergenceRecoveryIsPartialAndNotABaseline` (`interrupted`) assert that the run is partial and that the
   baseline stays the previous complete run. `TestASMFinalizeFailsClosedOnAMissingObservation` (`observation_missing`)
   asserts that the run is partial and not complete, which `db.LatestCompleteASMRun` excludes.
   End to end through finalize, `TestASMFirstSeenSurvivesAnObservationMissingRun` (server) runs a complete run, then
   an `observation_missing` run in which every observation of the asset failed to be stored, then a complete run that
   observes it again: `assets.json` keeps the first run's `first_seen`, the asset is in neither `new_assets` nor
   `removed_assets`, and the durable first sighting is unchanged. `TestASMFirstSeenSurvivesAFailedObservation`
   (server) does the same when the middle run is complete but the asset's `dns_resolve` failed or timed out, so that
   run is the next run's baseline.
3. **Durable rows keep the original timestamps.** Pinned by `TestASMProjectionFirstSeenRemoveAndReappear` (server: the
   durable `AssetFirstSeen` of the returning asset stays the first sighting) and by
   `TestUpgradeV089mHistorySurvivesStartup` and `TestUpgradeV089mLiveWritesAfterUpgradeKeepTheEpochAndReplay` (db).
4. **Promotion keeps its approved semantics.** A baseline candidate observed as owned is an `ownership_changes` entry
   only, not `new_assets`, and keeps its `first_seen` (decision of 2026-12-24 above). Pinned by
   `TestDiffCandidateBecomingOwnedIsAnOwnershipChange`, `TestDiffOwnershipFlapIsOnlyOwnershipChanges` and
   `TestDiffPresenceEpochPromotionKeepsFirstSeen` (asm).
5. **No timestamp is fabricated.** A new epoch starts at a stored observation of the run, never at a listing time
   (`TestObservedLiteralStartsItsEpochAtTheFirstObservation`). An imported legacy run keeps its artifact's value.
   `asm.Diff` fills a zero `first_seen` with `DiffOptions.Now` only for an asset observed in the run. No history is
   rewritten to match an epoch.

Two further cases are outside rules 1 and 2. The owner approved both as they are on 2026-12-25 (second round on
#386), and the no-tombstone rule stands:

- **Candidate dropped by the cap.** A candidate dropped by the `assets.json` cap and seen again has no baseline entry,
  so its projected `first_seen` restarts at the returning run's observation. This follows the no-tombstone rule in
  "Candidates in `assets.json`" above: it is treated as a first-seen candidate. Neither the drop nor the return is a
  removal or an owned-asset discovery event. Its durable `asm_candidate_assets.first_seen` keeps the earliest
  retained sighting (`LEAST`, `db/asm_candidates.go`). Pinned by `TestDiffResightedDroppedCandidateIsNoChange` and
  `TestDiffPresenceEpochApprovedEdgeCases` (asm).
- **Third-party asset.** A third-party asset disappears quietly after a qualifying miss in a complete run and is
  never listed in `removed_assets`. Its return starts a new projected epoch and is no owned-asset event. Under a
  coverage version a failed or timed-out `dns_resolve` is no qualifying miss: the asset is carried with its epoch.
  Pinned by `TestDiffThirdPartyAssetsAreQuiet` and `TestDiffPresenceEpochApprovedEdgeCases` (asm).

**C7 `listed` record for an owned IP literal (#386, owner decisions of 2026-12-23, Q1 to Q5).** These rules hold on
the buffer path (the live view and a failed run's salvage) and on the projection path, the `assets.json` producer.

- **What a listing is.** `asm_record_asset` of an IP address the guard classifies as owned lists it: the address
  belongs to the defined scope. That is all. A listing is not evidence of presence, not coverage (it writes no coverage
  entry), not a presence and not a miss, and it has no effect on `first_seen`, `last_seen`, `missed_runs`,
  `new_assets`, asset removal or the resolution of a finding. A non-owned IP literal is a candidate, never listed.
- **Storage (Q1, Q2).** Migration 5026 adds `asm_listed_addresses`: one row per owned literal a
  run recorded, schedule-scoped and run-attributed, with the normalized address, the source and the listing time. The
  listing time is stored there, apart from every observation time; no host name, banner, text or digest column (an
  address CHECK plus `netip` validation in `db.prepareASMListed`). It is written once, at finalize, from the buffer,
  in the run's finalize transaction (`db.ASMRunTx.RecordListed`), at most 5,000 rows per run (the per-run asset cap).
  Deleting a run or a schedule deletes its rows. The per-schedule bound is R1 below.
- **Never a present asset (Q1).** An owned literal the run listed without a qualifying observation is in no
  `assets.json` of the run (the final one, the live view, a failed run's salvage) and in no `changes.json` entry.
  `asm.Diff` gets it as `DiffOptions.Listed`: a baseline entry of it is carried unchanged, `missed_runs` neither reset
  nor incremented, never pending or removed. With a coverage version this is what C1 already gives an IP literal's
  absence (nothing resolves it, so it is unverified); the field changes the legacy rule only.
- **Presence epoch (Q3).** A literal is present from the run's first stored observation of it (an open port, a service,
  a TLS handshake, an HTTP answer). Its `first_seen` in `assets.json`, when it is new to the baseline, is that
  observation's time, never its listing time; against a baseline it keeps the baseline's `first_seen` as any asset.
  Existing historical observations, the imported legacy history included, are kept as they are; no listing is made
  up for a run before the upgrade.
- **One rule on both paths (Q4).** The buffer path applies it through `asm.SplitListed` over the run's stored
  observations of owned literals (noted as they are stored; a buffer rebuilt from the database reads them back); the
  projection has no row for a literal before its first observation and reads the listing back from
  `asm_listed_addresses`. This changes the `assets.json` and `changes.json` of normal runs: a port-less owned literal
  is no longer a present or new asset there. The owner accepted this as a deliberate semantic correction (Q5), and
  `asmGapIPLiteral` left the producer-switch blockers once the parity and switch tests confirmed the contract.

**C7 `listed` record: retention, scope and the global inventory (#386, owner decisions R1, R2 and R3, accepted
2026-12-23).**

- **R1, per-schedule bound (accepted).** The finalize transaction that writes a run's listing also prunes the
  schedule's listing (`db.ASMRunTx.RecordListed` → `pruneASMListed`), atomically: a finalize that fails or is refused
  after it rolls the prune back with everything else. Kept are the rows of the run being finalized, always ranked first;
  of the newest other runs that are not skipped, queued or running, up to `retention_runs` runs in all (the window
  `PruneASMArtifacts` keeps artifacts for); and of the baseline (the schedule's newest complete run other than the
  current one) even outside that window. The current run and the baseline are never pruned. Every other row is
  deleted. So at most `retention_runs` + 1 runs keep rows, at most (`retention_runs` + 1) × 5,000 rows per schedule
  (`db.ASMListedMaxPerSchedule`); the count is checked after the delete and the finalize fails when it is over. The
  prune is idempotent and touches no other schedule. `retention_runs` is validated to [1, 1000]
  (`db.asmMaxRetentionRuns`, `ASMScheduleInput.Validate`; the column's CHECK of migration 5007 is only `>= 1`, so the
  prune clamps to the same range): the largest bound is 1,001 × 5,000 = 5,005,000 rows, the default (10) 55,000. A
  listing outside the window is gone, so a projection of an older run that is neither retained nor the baseline has no
  listed keys; a diff projects only the current run against its baseline, and both are kept.
- **R2, unverified literals (accepted as built).** `listed` applies only to an owned address, in the defined scope. A
  literal the guard does not prove owned stays on the C7 candidate path and never becomes a confirmed asset.
- **R3, global inventory (accepted).** `asmWriteRows` writes an owned IP literal into the global `assets` table only
  when the run has a stored observation of it (`asmObservedLiterals`, the same rule as `asm.SplitListed`). A literal
  the run only listed creates no row, updates no `last_seen` or `task_ids` of an existing row and affects no lifecycle.
  The stored observations decide, not the buffer: a buffer rebuilt for an ended run has no observation marks, and its
  `assets.json` carries baseline literals the run did not observe. Existing historical rows are kept: neither migration
  5026 nor this code deletes one. A literal with a qualifying observation keeps its row as before.

**C7 seed addresses (`seed_ips`, #779; the representation of the work is open for the owner's design review).** A seed
address follows the `listed` rules above.

- **Work.** It is planned as a `dns_resolve` item whose target is the address. The executor only lists it
  (`asm_record_asset`); then the run plans its `host_scan` as for any recorded address.
- **No DNS claim.** Nothing resolves an address, so a listed one has no `dns_resolve` coverage entry and no `dns_a`
  observation. Its coverage is `port_scan` and what the endpoint probes record. A refused listing keeps its
  entry with that outcome (for example `budget_exhausted`), so the gap is visible.
- **Scope.** A bare address is in scope only when it is in `seed_ips` (`asmDiscoveryInScope`), for the queues and again
  at each call with the scope as stored then. An owned address the operator did not list is refused.
- **History.** Identity is the address, as for any IP literal. It is an asset from its first observation on. A run that
  observes nothing on it carries the baseline entry unchanged, with the last known ports. Neither silence nor taking it
  out of `seed_ips` removes it. A name that points at the address is a separate asset with its own scan; the two are
  not linked.
- **Revision.** `seed_ips` is part of `APIScopeRevision` only when it is not empty, so the revision and the stored work
  of every other schedule stay as they are.

**C7 producer switch (#386, update 2026-12-23).** With no blocker left (`asmProjectionBlockers` empty), the producer of
`assets.json` and `changes.json` of a finalized run is the projection of the run's durable rows, no longer the run
buffer. `assets.json` is still `asm.Diff(baseline, current).Assets`; only the current input changed.

- **One transaction.** `asmFinalize` locks the run row, stores the run's candidates (`RecordCandidates`) and listing
  (`RecordListed`) from the buffer, then reads the projection in the same transaction (`db.ASMRunTx.RunObservations`,
  `RunCandidates`, `RunListed`): it sees what this finalize just wrote, and nothing uncommitted of another
  transaction. An observation write locks the run row `FOR SHARE` and checks its status (#612), so an observation
  write of the run either committed before the finalize's row lock was granted (and is read) or waits until the
  finalize ends and is then refused with `db.ErrASMRunNotRunning` (it is never stored for the ended run): the read is
  one consistent cut. The schedule's inventory advisory lock is not taken (a waiting writer holds
  it). The artifacts, the counters and the run status are stored in the same transaction.
- **What still comes from the buffer.** The findings (never durable, C8), `actions.log`, the scanned port sets
  (`DiffOptions.ScannedPorts`), and the input of the candidate and listing records. The coverage manifest and the
  endpoint mapping are read as before. The live view of a running run and a failed run's salvage still show the
  buffer (with the listed rule).
- **Accepted differences are real output differences now.** `assets.json` of a normal run no longer carries
  `ports[].version`, `tls.issuer` (both marked `not_retained`), `tls.subject`, `tls.sans`, `http.title`,
  `http.server`, `http.headers`, `http.redirects`, or the protocols and suites of a cut TLS sweep. Diff reads none of
  them as a change (`TestASMAcceptedOmissionsDoNotChangeDiff`), against a buffer-era baseline that has them as well
  (`TestASMProducerSwitchAfterABufferEraBaseline`). A run's candidates are the stored selection (at most 2,000), and a
  refused or unstorable candidate record, like a truncated one, makes the run's candidates unknown.
- **Fail closed.** A run whose durable rows lack what it observed is not complete, with stop reason
  `observation_missing`: an observation write failed (`observation_write_failures` > 0), or an owned asset or open port of the buffer has no
  counterpart in the projection (`asmProjectionMissing`: a write cut by the run's end). Such a run removes, closes and
  resolves nothing and is never a baseline. A projection that cannot be read rolls the finalize back: the model's
  `asm_finish_run` is refused, and the runner fails the run with stop reason `projection_unavailable`; that run gets no
  `assets.json` (neither the buffer's copy nor a partial one) and no `changes.json`. The same holds for a finalize that
  fails for another reason (a listing or candidate write, an artifact over its cap, the commit): the run is failed
  `finalize_failed`, and neither the runner's flush nor the salvage writes the buffer's `assets.json` in its place.
- **More addresses than an observation holds (owner decision D3-a on #386, 2026-12-24).** The limit stays at 32
  addresses of one family per `dns_a`/`dns_aaaa` observation, and the fields' 1,024-byte cap (fewer long IPv6
  addresses). A family that does not fit is stored truncated, with a validated `omitted` count (1..4,096; absent, as on
  every earlier observation, means complete). Addresses are deduplicated first (an IPv4-mapped IPv6 address is its IPv4
  address); the baseline's addresses of the host that are in the answer are kept first, then address order, so the
  stored set is the same for any order of the same answer and does not churn while the answer does not change. The
  guard's own cut of a resolution to its first 64 entries is counted in `omitted` as well (`asm.Decision.CutV4/CutV6`,
  never classified, dialled or stored). The truncation is not a write failure: the run stays complete, the counter
  `addresses_truncated` counts the addresses left out and `summary.md` names it; a write that fails is still
  `observation_missing`. An omitted address is not absent: the projection names the host in
  `asm.DiffOptions.TruncatedIPs`, at finalize and at recovery, and the inventory reconciliation then does not call the
  host shadow IT when no stored address matches, nor any inventory IP address possibly decommissioned while a set is
  truncated (any family, so a true decommissioning of an address is not reported in such a run: deliberately
  conservative until per-address incompleteness accounting exists, owner decision D3-a.3); a match through a stored
  address is kept. Nothing else in Diff reads IP sets, and the server passes no inventory to Diff yet, so today the
  visible effect is the counter, the summary line and the run staying complete. A v0.8.9m `assets.json` with more than
  32 addresses of a family is still a usable baseline; the legacy import rejects that one fact.
  - *The guard's cut (D3-a.1).* The guard keeps its cut of a resolution to the first 64 entries, in the resolver's
    order, and classifies only those. The address selection above is fully deterministic only within that limit: for a
    longer answer the resolver's order decides which addresses reach it. Omitted addresses grant nothing: scope
    classification, authorization and the scope are unchanged. Any reordering of deduplication, sorting and
    classification needs its own security review after the release.
  - *A family cut entirely (D3-a.2).* When the guard's cut leaves no address of a family, the observation of that family
    has an empty `addrs` with `omitted` (at least 1; an empty `addrs` without it, or with 0, is refused). It states that
    the family is incomplete, nothing else: it makes no asset present (the projection skips it except to name the host
    in `TruncatedIPs`), it is no absence (no miss, no removal), no coverage entry or credit (the resolution's
    `dns_resolve` stays the guard's) and no NXDOMAIN.
- **Projection divergence (review B1, owner decision of 2026-12-24: option B for v0.9.0m).** The durable model keeps
  one observation per run, source, subject and kind: a later probe of the same endpoint by the same tool in one run is
  a conflict and is not stored, and a port a later scan found closed leaves no row. The projection so keeps the run's
  first value: a port that closed between two scans of an address stays open in `assets.json`, and a service, TLS or
  HTTP value that changed between two probes of an endpoint keeps its first value. The run detects it **per endpoint**
  (`server/asm_divergence.go`), for owned assets:
  - *a value change*: a write refused as a conflict (`db.ASMObservationConflictError`, which carries the stored row's
    fields) is compared with the stored observation of the same endpoint, kind and tool, on the material fields only:
    the service name, the TLS fingerprint and `not_after` (and protocols and ciphers when both hold a complete sweep),
    the HTTP requested status (root with root) and final status (final with final, when both rows hold one). Like is
    compared with like, never another endpoint's, address's or scheme's value, and a final status a historical row
    lacks never diverges. A repeat that differs only in its time or evidence reference is no divergence;
  - *a port closure*: a `port_open` the run stored for an address whose last completed scan in the run found the port
    closed (by the buffer's own rule: any non-open result of a full scan, a refused dial of a filtered one). Per address
    and port: a refused dial on one address of a round-robin host says nothing about another address.
  - *conservative edges*: a value that changes and changes back within the run (X, Y, X) still counts, because the run
    observed Y and could not store it (option B cannot tell a flap from a change; #614 can). A divergence the run
    cannot record (its buffer cannot be read) counts as an observation write failure, so the run ends
    `observation_missing` instead of complete.

  A divergence makes the run partial with stop reason `projection_divergence`; the counter `projection_divergences`
  counts the keys and `summary.md` lists them (with a note when another stop reason took precedence). Like
  `observation_missing`, such a run removes, closes and resolves nothing and is never a baseline. Detection only:
  `assets.json` and `changes.json` stay Diff over the projection, evidence and provenance are untouched. Not detected,
  explicitly: the values not retained (`asmProjectionAccepted`), the protocols and ciphers of a cut sweep, `ips`
  (truncation, conflicts), candidates, owned IP literals only listed, and what the projection lacks (that is
  `observation_missing`). A recovered run has no buffer, so the run's detection state is gone; it is partial
  (interrupted) anyway. Limitation: the projected `assets.json` of such a run still lists the first value; exact parity
  needs durable ordered observations (option A), tracked as P1 in #614 with a schema design review before
  implementation.
- **`http.status` (owner decision D1 on #386, 2026-12-25: option A).** The released meaning is kept: `http.status` is
  the status of the final same-host hop after redirects (v0.8.9m `asm_active.go`, `own.Status`). The `http`
  observation gains an optional `final_status` (100..599, validated at the kind's allowlist in Go; the jsonb column is
  unchanged, no migration) beside `status` (the response to the requested URL) and `redirect_count`; no redirect URL
  and no structured hop is stored (C7). `assets.json` gains `http.requested_status`, the requested URL's status, on the
  projection and the buffer alike. An observation written before D1 has no `final_status`: with `redirect_count` 0 its
  `status` is the final hop; with a redirect its final status is unknown, so the projection omits `http.status` and
  marks it `not_retained` (`asm.NotRetainedHTTPStatus`), never taking the root's. Which endpoint's `http` an asset
  states is unchanged (the newest stored observation). `TestASMProjectionParityWithLegacyProducer` covers a same-host
  redirect with no accepted gap.
- **Parity stays a regression.** `TestASMProjectionParityWithLegacyProducer` and `TestASMSwitchGapsCurrentMismatch`
  keep comparing Diff over the buffer with Diff over the projection: the buffer is still filled by the same tools,
  and any difference outside `asmProjectionAccepted` is an undecided change of `assets.json`.
- **Downgrade.** A complete run's `assets.json` now carries `not_retained` whenever an asset has a port or TLS (and
  `conflicts` when sources disagree, #561, and `http.requested_status` when an asset has HTTP, D1). A binary that does not know these fields (v0.8.9m and every release
  before #599: its strict reader disallows unknown fields) refuses such a file as a baseline: each of its runs ends
  failed `baseline_unreadable`, so none becomes complete, for as long as the newest complete run is one written after
  this change. It fails closed (nothing is removed or resolved), but a schedule makes no progress on that binary.
  Owner decision 2 on #386 (2026-12-24): no baseline is reset automatically; the way back is the pre-upgrade backup
  (database and `data/`), verified after the restore (database, migration ledger, artifacts); a baseline rebuild
  without a backup is an explicit operator decision; observations and findings are never deleted; and a downgrade is
  not claimed as supported while no test runs the procedure (`docs/schema-upgrade.md`, "Going back below the producer
  switch").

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
