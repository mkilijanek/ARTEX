# #340 plan: baseline modes A/B/C for partial ASM runs

- **Issue:** #340. **Decision:** ADR 0021 (`docs/adr/0021-asm-partial-run-baseline.md`), owner decision D3. **Builds on:**
  ADR 0022 C1–C5, C7 and C10.
- **Base:** `origin/main` at `1689148b`. Every `file:line` below was read at that commit. Names marked *(new)* do
  not exist on main. They are proposals, not facts.
- **Status:** plan only. **No production code is changed by this document.** Implementation of anything that runs is
  gated on #333 AC13: three genuine QUA field nights. Until the owner resolves the wording in #333
  ([comment](https://github.com/mkilijanek/ARTEX/issues/333#issuecomment-8061374560)), the stricter gate of #559
  applies. Section 6 lists what may start earlier.
- **Relation to earlier plans:** this document updates the planning comment of 2026-12-16
  ([#340 comment](https://github.com/mkilijanek/ARTEX/issues/340#issuecomment-7766386673)), which was written at
  `d17ea15e`. It applies the owner's answers to that comment
  ([answers](https://github.com/mkilijanek/ARTEX/issues/340#issuecomment-7771782287),
  [release review](https://github.com/mkilijanek/ARTEX/issues/340#issuecomment-7933110770)). The plan below differs
  from that comment because:
  - migrations 5023–5026 have since landed on main, so the old "5023/5024 provisional" numbers are void;
  - the baseline rule is hard-coded in more places than the comment listed (section 0, fact 3);
  - the strict artifact parsing constrains how "stale" can be represented (section 0, fact 6).

## 0. Facts on main that shape the plan

1. **Every run is mode A today, and nothing stores a mode.**
   - `db.ASMSchedule` (`db/asm.go:85-112`) and `db.ASMRun` (`db/asm.go:455-472`) have no mode field.
   - `asmScheduleCols` (`db/asm.go:247`) and `asmRunCols` (`db/asm.go:474`) have no mode column.
   - The tables come from `db/migrations/5007_asm_schedules.sql:18` and `:53`. Run status is validated in code, not
     by a CHECK (`5007:28-30`).
   - There is no ASM schedule audit table. The only append-only audit precedent is `finding_assignment_events`
     (`db/migrations/5010_finding_assignee.sql`, written by `db.AssignFinding`, `db/finding_assignee.go:43`). It takes
     the actor from `principalOf` (`server/accounts.go:48`).
2. **A partial run never moves a counter.**
   - `coverageDiff.qualify` returns `run_incomplete` for qualifying evidence in a non-complete run
     (`asm/diff_coverage.go:159-161`). It does so before `missedAsset` (`:175-217`) or `findingAbsent` (`:293-306`)
     can increment anything.
   - Under the legacy rule a partial run carries every missed asset (`asm/diff.go:492-495`).
   - Port and service absences are decided only through `portAbsent` and `serviceAbsent`
     (`asm/diff_coverage.go:249-275`), called from `diffAsset` (`asm/diff.go:715-731`).
   - **Ports and services have no `MissedRuns` counter.** In a complete run, one qualifying miss closes a port or
     clears a service (`asm/diff.go:728`). See open question Q1.
3. **"Baseline = newest complete run" is hard-coded in six places, not two.** Any partial run that becomes a rolling
   baseline must be recognized by all of them:

   | Where | What it does |
   | --- | --- |
   | `db.LatestCompleteASMRun`, `db/asm_work.go:34-41` | baseline of a running run. Used by `asmBaseline` (`server/asm_agent.go:751-752`) and therefore by finalize (`server/asm_run.go:886`), `asm_get_baseline` (`server/asm_agent.go:791`) and the baseline re-check work `asmBaselineWork` (`server/asm_discovery.go:648-662`) with its rotation `asmBaselineRotation` (`:412-454`) |
   | `asmBaselineCTNames`, `server/asm_agent.go:969` | the CT "names went to zero" test of the discovery gate (`asmDiscoveryGate`, `:982`) |
   | `db.ASMBaselineOf`, `db/asm_work.go:287-294` | baseline download, `asmDownloadBaseline` (`server/asm_api.go:590-600`) |
   | `PruneASMArtifacts` `base` CTE, `db/asm_work.go:259-263` | artifact retention, called after each run at `server/asm_run.go:728` |
   | `pruneASMListed`, `db/asm_listed.go:142` | per-schedule listing retention (ADR 0022 R1) |
   | `pruneASMCandidates`, `db/asm_candidates.go:220` | candidate-table retention (ADR 0022 C7 "Pruning") |

   A concrete failure if only the first row is changed:
   1. Take `retention_runs = 1`.
   2. B partial run P becomes the rolling baseline.
   3. Failed run F follows.
   4. The prune after F keeps only the newest run (F) and the newest complete run, so it deletes P's `assets.json`.
   5. The next run has no readable rolling baseline and ends `baseline_unreadable`.

   Baseline choice and retention protection must use **one** selector. `asmBaselineCTNames` is the exception: it
   should stay on the newest complete run in every mode. The discovery gate compares against a complete discovery,
   which is a mode-independent rule.
4. **A run's stop reason does not say whether its record is clean.** ADR 0021 §2.3 (B1) and ADR 0022 §2.4 rule that a
   run whose durable record is incomplete or divergent never feeds a baseline. Those runs are:
   - `observation_missing`;
   - `projection_divergence`;
   - `coverage_missing`;
   - failed: `projection_unavailable`, `finalize_failed`, `baseline_unreadable` (`server/asm_run.go:886-894`).

   The stop reason cannot identify them. Finalize stores one reason, chosen by the precedence at
   `server/asm_run.go:943-966`, and these reasons rank first, above every record-quality reason:
   - `end.partial`;
   - `window_closed`;
   - `deterministic_incomplete`;
   - `no_discovery`;
   - `discovery_incomplete`.

   So a `window_closed` run with an observation write failure or a divergence is stored as `window_closed`, which is
   the very night B exists for. Some of the signals are never stored at all:
   - the projection gap `missing` is only logged (`:927-934`);
   - `covLost` lives in memory (`:896`);
   - on a partial run, Diff's `CoverageError` does not replace the stop reason (`:992-996`).

   Salvage writes no such signal either. It diffs with `DiffOptions{Complete: false}` and no coverage version
   (`server/asm_salvage.go:269`). Yet the salvaged run still has its coverage marker row (fact 5).
   **Consequence:** the eligibility of a run as a rolling or cycle baseline needs an explicit positive marker that
   only a clean finalize writes. It cannot be derived from the status, the stop reason or the coverage marker.
5. **The coverage version is a marker row.** `StartASMRun` writes `asm_run_coverage_totals` in the run's transaction
   (`db/asm_work.go:172-176`). `db.ASMRunCoverageVersion` reads it (`db/asm_coverage.go:245`). Absent means a legacy run
   (C4).
6. **Artifacts are parsed strictly, and `changes.json` is not.**
   - `asm.ParseSnapshot` reads `assets.json` and `findings.json` with `strictUnmarshal` (`asm/model.go:308-332`). An
     older binary therefore refuses a baseline that carries a field it does not know. ADR 0022 "Downgrade" (§2.4)
     describes that cost for `not_retained`.
   - `changes.json` is read with plain `json.Unmarshal` (`server/asm_notify.go:45-47`) and by the web client.
   - **So the B "stale" information should travel in `changes.json`, not in `assets.json` or `findings.json`.**
   - `asm.Finding` has no time field (`asm/model.go:190-215`), so a finding's "last positive observation" has no home
     today. See Q5.
7. **A partial run's TLS, HTTP and IPs replace the baseline's.** For an asset that the current run observed, `diffAsset`
   compares TLS unconditionally (`asm/diff.go:743-761`), and the stored asset is the current one
   (`asm/diff.go:456`, `:465`).
   - Example: a partial run resolves a host but does not reach its TLS probe. It emits a `certificate_changes`
     fingerprint `X → ""` and stores the asset without TLS.
   - In mode A that artifact is never a baseline, so the effect stays inside one `changes.json`.
   - In mode B it would be "a missing observation overwrites a fact", which ADR 0021 §2.3 forbids.
8. **Work-item identity is stable across runs; storage is per run.**
   - `asm.WorkItemID(scheduleID, rev, item)` (`asm/discovery_work.go:128-140`) does not contain the run.
     `asm.WorkRevision` is `{Scope, Policy}` (`:100-103`).
   - `asm_discovery_work` is keyed `(run_id, item_id)` (`db/migrations/5017_asm_discovery_work.sql:43`).
   - A per-schedule cross-run mechanism already exists: the baseline re-check cursor (`baseline_cursor`,
     `server/asm_discovery.go:403-454`, #484). Mode C must not conflict with it.
9. **The work revision does not cover authorization.** `asmDiscoveryRevision` (`server/asm_discovery.go:88-104`) is
   `asm.APIScopeRevision` (`asm/api_inventory_identity.go:321-353`) plus a digest of `limits`. It includes the
   exclusions and the custom ports.
   - It does not include `roe_id`, `roe_approver` or `roe_valid_until` (checked at run start by `asmAuthorization`,
     `server/asm_run.go:74-86`).
   - It does not include `scope_allow_private`, which is a schedule column, not a `Scope` field.
   - It does not include the frozen `owned_prefixes` of the run.
10. **Notification is one summary per run, sent at run end.**
    - `asmNotifyRun` (`server/asm_notify.go:36-57`) works with `db.AddASMRunNotification` (`db/asm_notification.go:23-53`),
      which deduplicates by run id.
    - Nothing alerts while a run is still running, and nothing deduplicates by finding identity across runs. ADR 0021
      rule 6 is therefore not met by any mode today.
11. **Migrations.**
    - The newest migration on main is `5026_asm_listed.sql`.
    - At `1689148b` no open PR adds a migration (all open PRs were checked).
    - Numbers are assigned at merge (ADR 0022 C10). **This plan names none**: the slices below say "next free number".
12. **Releases.** The newest tag is `v0.8.9m`. There is no `v0.9.0m` tag yet. The upgrade precedent test is
    `db/asm_upgrade_v089m_test.go`.

## 1. Contracts per mode, as decided

Sources:
- D3 recorded, with the discrepancy: [#340 comment](https://github.com/mkilijanek/ARTEX/issues/340#issuecomment-7692504081).
- **D3 approved:** [#340 comment](https://github.com/mkilijanek/ARTEX/issues/340#issuecomment-7696772418).
- **Reading 1:** [#340 comment](https://github.com/mkilijanek/ARTEX/issues/340#issuecomment-7763131858).
- Answers to the planning questions: [#340 comment](https://github.com/mkilijanek/ARTEX/issues/340#issuecomment-7771782287).
- Release review: [#340 comment](https://github.com/mkilijanek/ARTEX/issues/340#issuecomment-7933110770).
- ADR 0021 §2.

Each rule cites the source it comes from. Nothing here is new policy.

### 1.1 Common to every mode (ADR 0021 §2.2)

- **R-1. Partial runs never destroy.** A partial run never removes an asset, resolves a finding, closes a port or clears
  a service. A destructive change needs two things together:
  - a run or cycle that the mode allows to make destructive changes;
  - qualifying misses (C2).
- **R-2. Non-qualifying outcomes leave counters alone.** These outcomes neither increment nor reset `MissedRuns` (C2):
  - failed, timeout, interrupted, partial, budget_exhausted and not_run;
  - out_of_scope, not capable, no entry, filtered or stopped port scans;
  - `producer_not_run`, candidates and `coverage_missing`.

  ADR 0022 C1, `asm/diff_coverage.go:18-33`, has the full list.
- **R-3. Coverage is attributed to the exact capable check and target** (C1, C3). A successful DNS lookup is not port
  coverage. A successful TCP connect is not HTTP or vulnerability coverage.
- **R-4. Retention expiry is no evidence.** A pruned artifact or row is never a miss.
- **R-5. Immediate alerts for new high/critical findings.** They alert immediately, in partial runs too, deduplicated by
  finding identity:
  - against the baseline;
  - in C, also against the open cycle;
  - across restarts and replays.

  A finding already alerted is not alerted again on a later night. Durable dedup is required. Notification is based
  only on the existing reviewed finding identity, with no new inference (release review).
- **R-6. Resume state never bypasses the gate.** Every planned check is re-checked by the gate of ADR 0022 §2.7 when it
  runs: scope, exclusions, authorization and policy. No mode adds a network operation, destination class or privilege.
- **R-7. No reinterpretation, no silent downgrade.**
  - Each run stores its effective mode at start, and historical runs are never reinterpreted.
  - A mode change takes effect at the next run start.
  - Every mode change and every cycle reset is audited (schedule, actor, time, old, new, reason). The audit is
    append-only and readable by administrators only.
- **R-8. Destructive changes need current evidence.** A destructive transition needs qualifying evidence **in the
  current complete run**, or in the completed C cycle, for that fact. A counter that reached the threshold earlier is
  not enough on its own ([answer 2](https://github.com/mkilijanek/ARTEX/issues/340#issuecomment-7771782287)).

### 1.2 Mode A: complete-only (compatibility)

- Today's behaviour, byte for byte. The baseline is the newest complete run (`db/asm_work.go:34-41`).
- Every schedule that exists when the migration runs gets A.
- A PATCH that omits the mode keeps the stored value.
- Invariant for every slice: `asm.Diff` with mode A or the zero value is byte-identical to main. The golden files and
  the existing coverage tests prove it.

### 1.3 Mode B: coverage-qualified rolling baseline (default for new schedules)

- **Merge level.** Facts merge at their identity: asset, endpoint/port, service, finding and check. A newer partial run
  updates only what it observed. It never replaces a whole asset record. That includes TLS, HTTP and `ips` (fact 7).
- **Positives.** A positive observation adds or updates its fact and resets its `MissedRuns` to 0, in partial and
  complete runs.
- **Absence.** An unobserved fact keeps its value.
  - With qualifying negative evidence (C1/C2) it counts **one miss, in partial runs too** (Reading 1).
  - Without that evidence it is unchanged.
- **Stale, not removed.** An uncovered fact is reported "stale / unverified", with the time and run of its last
  positive observation. It is never removed for being uncovered.
- **Destructive changes.** Only a complete run may make them, once the threshold is reached, and only with qualifying
  evidence in that complete run (R-8). A partial run at or above the threshold lists the fact as pending and does
  nothing else.
- **Only an eligible B run feeds the rolling baseline.** Eligibility is the explicit marker of section 2.2
  (`asm_runs.baseline_eligible`), which only a clean finalize writes (fact 4). The following runs are never eligible:
  - a run with any fact-4 signal, whatever its stop reason says (for example `window_closed` with an observation
    write failure);
  - a failed run;
  - a salvaged run;
  - a skipped run;
  - a legacy or pre-upgrade run;
  - a run whose stamped mode is not B.

  An ineligible run contributes no fact, no positive and no miss.
- **Entering B** starts from the current baseline as it is. Nothing earlier is recomputed.
- **Leaving B** for A: the next A run uses the newest complete run again. Counters that B partial runs accumulated are
  then not used, which is conservative.

### 1.4 Mode C: resume across nights (administrator opt-in)

- **Cycle.** A cycle is a sequence of runs that together execute every **mandatory work item** of the scope under the
  cycle's revision. Mandatory items are the deterministic discovery and fingerprint items of ADR 0022 §2.5–2.6. Each
  run resumes the items that are not yet qualified.
- **Completion.** A cycle is complete only when every mandatory item has qualifying coverage: a positive observation,
  or qualifying negative evidence from a capable check.
  - An attempt alone does not count. Neither does `planned` or `running`, or `done` with outcome `partial`.
  - Filtered, failed, interrupted and timed-out items stay unresolved. They are retried within their bounded retry
    policy (C5).
  - Destructive changes happen only in the run that completes the cycle, under R-8.
- **Baseline chain inside the cycle.** The #340 body says the completed cycle "becomes the baseline", and each run
  "resumes", so the runs of one cycle must build on each other.
  - When a cycle opens, it records its starting baseline (`base_run_id`, section 2.3), which is the schedule's
    baseline at that moment. Entering C "starts from the current baseline as it is".
  - Each later run of the open cycle diffs against the newest **eligible** run of the same cycle, or against
    `base_run_id` while the cycle has none. It merges without destroying anything, exactly as B does, so an asset
    first seen in cycle run 1 is still in the `assets.json` of run 2 and of the completing run.
  - The run that completes the cycle diffs against that chain. Its destructive decisions use the cycle's qualifying
    coverage (below).
  - When a cycle ends `invalidated`, `expired` or `abandoned`, the next run starts a new cycle from the schedule's
    newest complete run. The runs of the ended cycle are not reinterpreted.
- **Counting inside a cycle.** This is a planning assumption, tested in P4 and C3. It is not an owner decision; it
  follows the ADR 0021 §2.4 text "under the same threshold rule as section 2.3".
  - Each cycle run counts its own qualifying misses as a B partial run does.
  - The completing run adds no extra miss for evidence that an earlier run of the cycle already counted, so nothing
    is counted twice.
  - The completing run removes or resolves a fact only when two things hold:
    - the counter has reached the threshold;
    - the fact's **latest** classified evidence within the cycle (by run order, and within one run by C3) is
      qualifying negative evidence.
  - A positive observation later in the cycle resets the counter, as C2 requires.
  - An item that failed in run k and was ok or empty in run k+1 is qualified by run k+1.
- **Invalidation.** A change of any of the following ends the cycle as `invalidated`:
  - scope;
  - exclusions;
  - authorization;
  - material policy.

  A new cycle then starts under the new revision, and **no item completed under the old revision counts**. Old
  observations stay in history. Revocation never restarts or expands admission automatically (answer 4).
- **Bounds.** Exceeding `max_cycle_runs` or `max_cycle_age` ends the cycle as `expired`: incomplete, with no
  destructive change.
  - Hard ceilings in code: 30 runs and 31 days, as safety limits only.
  - The defaults come from the QUA measurement (`2n` runs and `2n+1` days). There are no guessed defaults.
  - Until that measurement exists, an administrator who selects C must set both bounds explicitly.
- **Reset.** An administrator can reset the open cycle.
  - The reset is audited with the actor and a reason.
  - The cycle ends `abandoned`.
  - All history is kept.
- **Mode change.** Leaving C ends the open cycle `abandoned`. Entering C starts a new cycle from the current baseline.
- **Progress.** `summary.md`, the UI run list and `asm_get_context` show the effective mode and, for C, the progress:
  qualified items out of mandatory items, and the unresolved items by outcome.

## 2. Data model

All of this is additive. Names are proposals. Migration numbers are assigned at merge.

### 2.1 Schedule and run mode (slice R1)

```sql
-- downgrade-safe: yes: new nullable/defaulted columns and one new table; earlier releases select explicit column
-- lists (asmScheduleCols, asmRunCols) and neither read nor write them
ALTER TABLE asm_schedules ADD COLUMN baseline_mode TEXT NOT NULL DEFAULT 'A'
    CHECK (baseline_mode IN ('A','B','C'));                 -- every existing row becomes A
ALTER TABLE asm_schedules ALTER COLUMN baseline_mode SET DEFAULT 'B';   -- new rows: B (ADR 0021 §2.1)
ALTER TABLE asm_runs ADD COLUMN baseline_mode TEXT NULL
    CHECK (baseline_mode IS NULL OR baseline_mode IN ('A','B','C'));     -- NULL: pre-migration or skipped run = A + C4
ALTER TABLE asm_runs ADD COLUMN baseline_eligible BOOLEAN NOT NULL DEFAULT false; -- written true only by a clean
                                                             -- finalize (B3); every existing and older-binary run: false
CREATE TABLE asm_schedule_audit (                            -- (new) append-only
    id          BIGSERIAL PRIMARY KEY,
    schedule_id BIGINT NOT NULL,                             -- no FK: history outlives the schedule (as 5010)
    actor_id    BIGINT REFERENCES users(id) ON DELETE SET NULL,
    at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    field       TEXT NOT NULL CHECK (field IN ('baseline_mode','cycle_reset','cycle_bounds')),
    old_value   TEXT, new_value TEXT,
    reason      TEXT CHECK (reason IS NULL OR length(reason) <= 500)
);
CREATE INDEX asm_schedule_audit_schedule ON asm_schedule_audit (schedule_id, id);
```

- **Requested vs. effective** (answer 1).
  - `asm_schedules.baseline_mode` is the **requested** mode.
  - `asm_runs.baseline_mode` is the **effective** mode, stamped by `StartASMRun` from the schedule row it already holds
    `FOR UPDATE` (`db/asm_work.go:137-142`). This avoids a race with a concurrent PATCH.
  - A pure function `asm.EffectiveBaselineMode(requested)` *(new)* returns the mode this binary implements. It returns
    A for B and C until their slices flip it.
  - The API returns both values, plus whether the requested mode is available.
  - An explicit request for an unavailable B or C gets 409, never a silent downgrade.
  - A run is never stamped with a mode whose behaviour the binary lacks.
- **Explicit writes.** `CreateASMSchedule` and `UpdateASMSchedule` (`db/asm.go:295-338`) always write the mode
  explicitly. Code never relies on the column default; only rows written by an older binary get it.
- **Audit in one transaction.** `UpdateASMSchedule` becomes one transaction:
  1. read the old mode `FOR UPDATE`;
  2. update the row;
  3. insert an audit row only if the value changed, with the actor from `principalOf`, never from the body.
- **Downgrade.**
  - A binary older than the migration ignores both columns and runs everything as A, as ADR 0021 §2.1 says.
  - Known edge: a schedule created by an **older** binary after the migration gets the column default B. Run under
    that binary it is A. After re-upgrading it is requested B.

    This is acceptable only if the owner accepts it. Otherwise the default flip to B moves into the same release as
    B's activation (Q3).
  - The drop recipe follows `db/testdata/upgrade/rollback-drop-5026.sql`. It loses the audit rows, and its header must
    say so.

### 2.2 Rolling baseline (slices B2, B3; no schema)

- **The eligibility marker.** `asm_runs.baseline_eligible` (section 2.1) is written `true` by `asmFinalize` (B3), in
  its transaction, and only when all of these hold:
  - the status is complete or partial, not failed;
  - the baseline was readable;
  - the run has a coverage version and Diff returned no `CoverageError`;
  - `covLost` is false;
  - the counters `coverage_write_failures` and `observation_write_failures` are both 0;
  - the projection gap `missing` is empty;
  - the divergence list is empty.

  Every other path leaves it `false`: salvage, `FailASMRun`, skipped runs and older binaries. Fail closed.
- **No new table.** The rolling baseline of a B run is the `assets.json` and `findings.json` of the newest run of the
  same schedule that is earlier than the run, has `baseline_eligible`, and has stamped mode B. **If the newest
  complete run is newer than that run, the newest complete run is used instead.** For C, see section 1.4 "Baseline
  chain".
- **One selector.** `db.ASMRunBaseline(ctx, run)` *(new)* holds the selector. It goes beside `LatestCompleteASMRun`,
  which stays complete-only for `asmBaselineCTNames`. It replaces the other five sites of fact 3:
  - `asmBaseline`, through its call;
  - `ASMBaselineOf`;
  - the `PruneASMArtifacts` base CTE;
  - `pruneASMListed`;
  - `pruneASMCandidates`.

  The selector is the single source for baseline choice **and** for retention protection.
  - Retention protects the newest complete run, the newest rolling run and, in C, the eligible runs of the open cycle
    together with its `base_run_id`. A switch from B to A needs the complete run.
  - For B that is one run more than today's `retention_runs + 1` bound of ADR 0022 R1. For an open C cycle it is up
    to `max_cycle_runs` more (Q2).
- **Unchanged files.** The schema of `assets.json` and `findings.json` does not change, because of strict parsing
  (fact 6).
- **Stale in `changes.json`.** Each B `unverified` entry gains two optional fields:
  - `last_seen`: from `Asset.LastSeen`, which is already in the baseline;
  - `last_seen_run`: supplied by the server from `asm_observations`, the newest run with a positive observation of the
    subject.

  The status stays `unverified`. The UI label is "stale / unverified" (ADR 0021 §2.3).

### 2.3 Cycle (slice C2)

- **New tables:**
  - `asm_baseline_cycles` *(new)*:
    - `id`, `schedule_id`;
    - `scope_revision`, `policy_revision`, `auth_revision`;
    - `state CHECK IN ('open','complete','invalidated','expired','abandoned')`;
    - `base_run_id`: the baseline at cycle open, section 1.4;
    - `started_at`, `ended_at`, `runs`, `end_reason`.
    - A partial unique index allows only one `open` cycle per schedule.
  - `asm_baseline_cycle_items` *(new)*:
    - key `(cycle_id, item_id)`;
    - `kind`, `outcome`, `qualified_by_run`, `settled_at`.
- **New columns:**
  - `asm_runs.cycle_id` *(new, nullable)*;
  - `asm_schedules.max_cycle_runs INTEGER NULL CHECK (1..30)`;
  - `asm_schedules.max_cycle_age_days INTEGER NULL CHECK (1..31)`.

  Both bounds are NULL by default. There is **no code default**: bounds are required when C is selected, until the QUA
  measurement sets defaults.
- **Cycle key.** The key is `asm.CycleRevisionOf` *(new)* over:
  - `asm.APIScopeRevision`, which includes the exclusions;
  - the policy digest of `asmDiscoveryRevision`;
  - a digest of (`roe_id`, `roe_approver`, `roe_valid_until`);
  - `scope_allow_private`;
  - possibly the frozen owned prefixes (Q4).

## 3. Slices (dependency order)

- **Size.** Each slice is one PR that changes 2–5 production files. Test, fixture and doc files come on top.
- **Required in every report:**
  - SHA;
  - files;
  - exact commands;
  - PASS, FAIL, SKIP or NOT_RUN with the reason.
- **Common stop conditions, which apply to every slice:**
  - any byte of mode-A output changes;
  - a test needs a weakened assertion;
  - the design needs a new network operation or privilege;
  - an owner answer contradicts the slice;
  - the production diff exceeds 5 files, which means split it;
  - a migration number collides, which means renumber the file, guard, drop recipe and tests together at the rebase.
- **Three phases** (section 6):
  - **P1 and P4** add new files that nothing references. They may land before AC13.
  - **P2 and P3** edit `asm.Diff`, which finalize calls on every run. The B path is dormant behind the zero value of
    `DiffOptions.BaselineMode`, but the code is in the live path. Prepare them on a branch. They merge only with owner
    confirmation under the stricter #559 gate. The unmodified mode-A golden and test suite is the evidence to offer.
  - **R, B, C, N and U slices** change runtime and wait for AC13.

### P1: `asm.BaselineMode` type and availability gate (pure)

- **Objective.**
  - A `BaselineMode` type with `A`, `B` and `C`.
  - `ParseBaselineMode`, case-sensitive, which refuses `""`, `b`, `D` and anything else.
  - `EffectiveBaselineMode(requested)` and `BaselineModeAvailable(m)`, driven by build constants that are all off
    except A. This follows the repo precedent `asmSchedulerAvailable` (`server/asm_api.go:22-26`).
- **Files.** `asm/baseline_mode.go` *(new)*, plus its test.
- **Tests.**
  - Every invalid spelling is refused.
  - The effective mode is A for B and C while they are unavailable.
  - Availability reports false for B and C.
- **Done.** `go test ./asm -run BaselineMode` passes. Nothing imports the type outside `asm/` yet.
- **Stop.** Someone asks for B or C to be available in this slice.

### P2: mode-B counters in `asm.Diff` (pure; Reading 1)

- **Objective.**
  - Add `DiffOptions.BaselineMode` *(new)*. The zero value means A.
  - In B, split `coverageDiff.qualify` (`asm/diff_coverage.go:132-163`) into "is a qualifying miss" and "may act
    destructively".
  - `missedAsset` (`:175-217`) and the finding loop (`asm/diff.go:536-563`) then increment on qualifying evidence when
    the run is not complete. They list the fact in `PendingRemoval` / `PendingResolution` and stop before
    `RemovedAssets` / `ResolvedFindings`.
  - A complete B run removes or resolves only when **this** run qualifies the fact (R-8). That is already the shape at
    `asm/diff_coverage.go:210-213` and `asm/diff.go:547-549`.
  - Ports and services: no change in P2 (Q1).
- **Files.** `asm/diff.go`, `asm/diff_coverage.go`.
- **Tests** (table-driven, synthetic, documentation ranges and `*.example.test` only):
  - **Increment.** Exactly +1 on a partial B run and on a complete B run, for each of:
    - `dns_resolve` ok or empty for the asset key;
    - a finding's own capable check and target, with `ModelAttempt` true for model findings.
  - **Reset.** A positive observation resets to 0, also after a failed retry (C3), in partial and complete runs.
  - **Unchanged.** The counter stays as it is for every R-2 outcome, for candidates (`candidate_no_credit`,
    `candidate_dns_empty`) and for `CandidatesUnknown`.
  - **Boundary.**
    - With `MissedRuns = n-1`, a partial qualifying miss gives `n`, listed as pending, with no removal.
    - At `n+k` on partial runs there is still no removal.
  - **R-8.**
    - Counter ≥ n from partial runs, then a complete B run **without** qualifying evidence: nothing is removed or
      resolved, and the counter is unchanged.
    - Counter ≥ n, then a complete B run **with** qualifying evidence: the fact is removed or resolved.
  - **Consecutive.** Miss, then an uncovered run, then a miss gives 2.
  - **Mode A golden.** `TestDiffLegacyGolden` and every existing `asm` test pass **unmodified**.
- **Done.** `go test ./asm -run 'Diff|Coverage'` passes. `git diff` touches no golden file.
- **Stop.** A test would need Reading 2, or a destructive change on a partial run.

### P3: mode-B field-level merge and stale reporting (pure)

- **Objective.** In B, an asset the run observed keeps the baseline's TLS, HTTP and `ips` whenever the current run has
  no capable, covering check for them (fact 7).
  - `diffAsset` (`asm/diff.go:673-763`) uses the baseline value and emits no `certificate_changes` entry for a field
    the run did not cover.
  - For every fact carried by B, the `unverified` entries gain `last_seen` and `last_seen_run`, filled through a new
    `DiffOptions.LastPositiveRun` map *(new)* (section 2.2).
- **Files.**
  - `asm/diff.go`;
  - `asm/diff_coverage.go` (`UnverifiedAbsence`, `asm/diff_coverage.go:48-60`, gains `LastSeen` / `LastSeenRun`,
    tagged `omitempty`);
  - optionally `asm/diff_rolling.go` *(new)*, if `diff.go` grows.
- **Tests.**
  - A partial B run observes host H but no TLS: no certificate change, and the baseline TLS is kept.
  - The same input in mode A gives today's output.
  - A partial run sees only port 443 of H: H's other ports, its TLS and its services are kept.
  - `assets.json` bytes for mode A are unchanged.
  - The new `changes.json` fields are absent in A.
  - Third-party handling is unchanged.
- **Depends on.** P2, and Q1 for ports and services. A finding's last-positive information depends on Q5.
- **Stop.** The design needs a new field in `assets.json` or `findings.json` (fact 6): escalate on #340.

### P4: cycle model (pure)

- **Objective.** `asm/cycle.go` *(new)*. It has:
  - the cycle state machine, `open → complete | invalidated | expired | abandoned`, with terminal states final;
  - `CycleRevisionOf(scope, policy, auth, allowPrivate[, prefixes])`;
  - `ItemQualifies(DurableWorkItem)`: the latest settled attempt of the item within the cycle is ok or empty with its
    required coverage, per C1. This is the counting assumption of section 1.4;
  - `FactVerdict(perRun []classification)`: the latest classified evidence of a fact within the cycle, by run order.
    It decides destruction at completion, with no double count;
  - `CycleComplete(mandatory, qualified)`;
  - `ValidateCycleBounds(runs, days)`, with 1..30 and 1..31, and "unset while C is selected" refused;
  - `CycleExpired(cycle, now, runs)`.
- **Files.** `asm/cycle.go` *(new)*, plus its test.
- **Tests.**
  - Completion only when every mandatory item is qualified, across 3 synthetic runs.
  - These do not count: `planned`, `running`, `done` + `partial`, `failed`, `timeout`, `interrupted`,
    `budget_exhausted`, `skipped`, `out_of_scope`.
  - Each of these invalidates, and no old item counts afterwards:
    - a scope change;
    - an exclusion change;
    - an authorization change (each of the three fields);
    - an `allow_private` change;
    - a limits change.
  - Run count `max + 1` expires. An age over the maximum expires.
  - 31 runs or 32 days are refused.
  - A transition out of a terminal state is refused.
- **Done.** `go test ./asm -run Cycle` passes. Nothing outside `asm/` uses the model.

### R1: schema, typed mode, effective mode per run, audit log (runtime, after AC13)

- **Objective.** Section 2.1. Every run is still diffed as A; `EffectiveBaselineMode` still returns A for B and C.
- **Production files (5):**
  - the migration (*next free number*);
  - `db/asm.go`:
    - `ASMSchedule`, `ASMScheduleInput` and `Validate` (`:85-234`);
    - `asmScheduleCols`, `scanASMSchedule` (`:247-251`);
    - `CreateASMSchedule` and `UpdateASMSchedule` (`:295-338`);
    - `ASMRun`, `asmRunCols`, `scanASMRun` and `CreateASMRun` (`:455-531`);
  - `db/asm_work.go`: the `StartASMRun` stamp (`:131-178`). `RecordASMSkippedRun` (`:181-186`) leaves it NULL;
  - `db/asm_schedule_audit.go` *(new)*;
  - `server/asm_api.go`:
    - `asmScheduleRequest` (`:66-84`), `asmInputOf` (`:109-116`) and `overlay` (`:118-167`);
    - the create and update handlers (`:207`, `:255`);
    - `GET /api/asm/schedules/{id}/audit` *(new)*, behind `routeAdmin` like the routes at `:47-59`.
- **Fixtures and docs:**
  - `db/testdata/upgrade/rollback-drop-<n>.sql`;
  - `manifest.json`, `expected-changes.json` and `reference-catalog-pg16.txt`;
  - the ledger arrays in `db/migrate_test.go` and `db/migrate_pins_test.go`;
  - every `db/*_migration_test.go` that asserts the newest version;
  - `db/asm_baseline_mode_migration_test.go` *(new)*;
  - a "Migration <n>" section in `docs/schema-upgrade.md`.
- **Tests.**
  - Existing rows read A after the upgrade.
  - A PATCH without a mode keeps A. This test is first.
  - An omitted mode on create stores requested B with effective A, and the API shows both.
  - An explicit B or C gets 409 and changes no row.
  - `b`, `''`, `null` and `1` get 400, and the DB CHECK refuses the same values.
  - PATCH to the same value writes no audit row. A→B writes exactly one, with the actor from the principal.
  - Audit read: an analyst gets 403.
  - A concurrent PATCH and `StartASMRun`: the run carries the mode read under the lock.
  - Skipped runs are NULL.
  - Rows before the migration are NULL, and their artifacts are untouched.
  - The drop recipe refuses unless its migration is the newest.
  - A binary that predates the migration (via `ARTEX_SCHEMA_ALLOW_NEWER`) ignores the columns.
- **Commands.**
  ```
  ARTEX_PG_DSN=… go test ./db -run 'ASMSchedule|ASMRun|BaselineMode|Migrat|Upgrade'
  ARTEX_PG_DSN=… go test ./server -run 'TestASM.*(Schedule|Audit)'
  ARTEX_PG_DSN=… scripts/upgrade-gate.sh
  ```
- **Done.** The upgrade gate passes with no SKIP. The `changes.json` of an existing schedule is byte-identical.
- **Stop.**
  - Q3 is unanswered: whether the default B may ship before B's activation.
  - The gate reports a SKIP.

### B2: one baseline selector and its retention protection (runtime)

- **Objective.** Add `db.ASMRunBaseline(ctx, run)` *(new)*, which implements section 2.2 by the stamped mode and
  `baseline_eligible`.
  - For A and NULL it returns today's newest complete run.
  - `LatestCompleteASMRun` stays as it is (complete-only) for `asmBaselineCTNames`.
  - `ASMBaselineOf`, the `PruneASMArtifacts` base CTE, `pruneASMListed` and `pruneASMCandidates` move to the same
    selector SQL.
  - Behaviour does not change while no run is eligible and stamped B. The C chain is added in C3, and the selector
    leaves room for it.
- **Files.**
  - `db/asm_work.go` (`:259-263`, `:287-294`, plus the new selector beside `:34-41`);
  - `db/asm_listed.go` (`:130-142`);
  - `db/asm_candidates.go` (`:216-220`).
- **Tests.** With B-stamped synthetic rows:
  - A partial B run is protected from the artifact, listing and candidate prunes, at `retention_runs = 1` (fact 3).
  - None of these is ever selected:
    - a run with `baseline_eligible = false`, whatever its stop reason, for example `window_closed` with
      `observation_write_failures > 0`;
    - a failed run;
    - a salvaged run;
    - a run stamped A or NULL;
    - a skipped run.
  - The newest complete run stays protected.
  - An A schedule's selection and prune results are unchanged.
- **Depends on.** R1 and Q2.
- **Stop.** The listing bound of ADR 0022 R1 would need to change without the owner's answer to Q2.

### B3: wire mode B and flip its gate (runtime)

- **Objective.**
  - `asmBaseline` (`server/asm_agent.go:747-779`) and `asmDownloadBaseline` (`server/asm_api.go:590`) use the B2
    selector.
  - `asmFinalize` passes `DiffOptions.BaselineMode` from the run row (`server/asm_run.go:977`) and fills
    `LastPositiveRun`.
  - `asmFinalize` writes `baseline_eligible`, in its transaction, under the conditions of section 2.2. The inputs are
    all in scope there:
    - `unreadable` (`:887`);
    - `covLost` (`:896`);
    - `missing` (`:930`);
    - `diverged` (`:937`);
    - the counters `c`;
    - `r.CoverageError` (`:992`).
  - The `asm_get_baseline` description is updated (`server/asm_agent.go:791`).
  - `EffectiveBaselineMode` lets B through, and the API accepts B.
  - Explicitly unchanged:
    - `asmBaselineCTNames` (`:969`) stays on the newest **complete** run, because the discovery gate compares against
      a complete discovery;
    - salvage (`server/asm_salvage.go:269`) stays legacy and partial.
- **Files.**
  - `server/asm_agent.go`;
  - `server/asm_run.go`;
  - `server/asm_api.go`;
  - `asm/baseline_mode.go`.
- **Tests (server, synthetic):**
  - A three-night B sequence: partial, then partial, then complete with qualifying evidence. The partial runs
    increment and remove nothing; the complete run removes.
  - Night 2 reports `first_run: false` and lists only the unseen hosts as new (AC14 of the #333 plan).
  - A `window_closed` night with an observation write failure, a projection gap, a divergence or a lost coverage
    attempt is not eligible. The next night diffs against the previous eligible run.
  - Switching A→B: the first B run uses the latest complete run.
  - Switching B→A: the A run uses the latest complete run, and B partial runs are not reinterpreted.
  - A mode change mid-run: the running run keeps its stamp.
  - `asm_get_baseline` pages from the same run that finalize diffs against.
  - The baseline re-check rotation (#484) reads the rolling baseline.
- **Done.** The above pass, together with `go test ./server -run 'TestASM.*(Baseline|Finalize|CoverageDiff|Salvage)'`.
- **Stop.** P2, P3 or B2 has not merged.

### C2: cycle persistence (runtime)

- **Objective.** Section 2.3. Open, attach and record qualified items, then close, under the schedule-row lock. The
  run's work settlement (`db.SettleASMWork`, `db/asm_discovery_work.go:336`) is the fence, so a stale claim generation
  never qualifies an item.
- **Files.**
  - the migration (*next free number*);
  - `db/asm_cycle.go` *(new)*;
  - `db/asm.go` (bound fields and validation).

  Fixtures as in R1.
- **Tests.**
  - One open cycle per schedule; a concurrent open loses.
  - Idempotent item qualification on replay.
  - Terminal states are immutable.
  - A reset writes `asm_schedule_audit` `field='cycle_reset'` with a reason and keeps every row.
  - Bounds over the ceilings are refused by the CHECK and by the API.
  - Upgrade and drop recipe.
- **Depends on.** P4 and R1.

### C3: wire mode C and flip its gate (runtime)

- **Objective.**
  - **At run start in C** (`asmWorkBegin`, `server/asm_discovery.go:669`): open or attach the cycle, recompute the
    cycle key, and invalidate on mismatch.
  - **Planning** (`asmPlanWork`, `:808`): plan only the mandatory items that are not yet qualified. Every claimed item
    still passes the gate.
  - **Baseline chain:** `db.ASMRunBaseline` is extended for C, as section 1.4 describes:
    - the newest eligible run of the open cycle, else the cycle's `base_run_id`;
    - retention protection covers that chain.
  - **At finalize:** destructive changes are allowed only if this run completed the cycle. They follow the counting
    assumption of section 1.4 (`asm.FactVerdict`, with no double count).
  - **Reset:** `POST /api/asm/schedules/{id}/cycle/reset` *(new, admin, reason required)*.
  - C is accepted only with explicit bounds.
- **Files.**
  - `server/asm_discovery.go`;
  - `server/asm_run.go`;
  - `server/asm_api.go`;
  - `asm/baseline_mode.go`.
- **Tests.**
  - An item now excluded is refused by the gate even though the cycle has it.
  - A crash mid-run resumes the same cycle with no item qualified twice.
  - C→B gives `abandoned` plus an audit row.
  - B→C starts a new cycle.
  - A cycle expires at its bound with no removal.
  - The #484 cursor and the cycle do not double-plan a host.
  - Chain:
    - an asset first seen in cycle run 1 is in the `assets.json` of run 2 and of the completing run;
    - an ineligible cycle run is skipped by the chain;
    - after `invalidated`, `expired` or `abandoned`, the next cycle starts from the newest complete run.
  - No double count: a fact with a qualifying miss in run 1 and no later evidence gets +1 once in the whole cycle.
  - A fact with a qualifying miss in run 1 and a positive in run 3 is reset and not removed.
- **Stop.**
  - The AC13 measurement is missing and someone asks for default bounds.
  - Q4 is unanswered.
  - The owner rejects the counting assumption of section 1.4.
- **Split if needed.** This slice touches the selector in `db/asm_work.go` as well. If that takes the production diff
  past 5 files, move the chain extension of the selector into its own slice, C3a.

### N1: immediate high/critical alert with durable dedup (R-5)

- **Objective.**
  - A new high or critical finding, recorded by `asm_record_finding`, queues one notification as soon as it is stored.
  - Dedup is by `(schedule, finding identity)` in a durable table *(new)*. It holds across partial runs, the open C
    cycle, restarts and replays.
  - Uses the existing notification contract and its redaction (`server/asm_notify.go:17-19`).
  - Coordinate finding-ID stability with #386.
- **Files.**
  - the migration;
  - `db/asm_notification.go`;
  - `server/asm_notify.go`;
  - the finding-record path in `server/asm_agent.go`.
- **Tests.**
  - A repeated finding alerts once.
  - Distinct identities alert separately.
  - A restart between the record and the delivery.
  - A delivery failure is retried and not dropped.
  - A partial run alerts.
  - It is never based on labelling a partial run complete.
- **Can start.** The pure dedup decision (a function from new findings and the alerted set to the findings to alert)
  may land before AC13, as a P-slice.

### U1: summary, `asm_get_context`, UI (runtime)

- **Objective.**
  - Show the mode, requested and effective.
  - Show the C cycle progress (ADR 0021 §2.4 "Progress").
  - Show stale facts with their last-positive time.
  - Show the audit list and a reset button with confirmation and reason.
- **Files.**
  - `server/asm_agent.go` (`asmSummary`, `:1597`, and `toolASMContext`, `:672`);
  - `web/src/lib/asm.ts`;
  - `web/src/lib/asm-changes.ts`;
  - `web/src/app/(main)/system/asm/_components/schedule-form-dialog.tsx`;
  - `web/src/app/(main)/system/asm/_components/schedule-detail.tsx`.

  Split this into a server half and a web half if it exceeds 5 files.
- **Tests.**
  - `web/src/lib/asm.test.mjs`:
    - payload round-trip;
    - an omitted mode is not sent;
    - an invalid mode;
    - C without bounds.
  - Playwright on mock fixtures:
    - stale rows are labelled "stale / unverified", never "removed";
    - axe is clean.
- **Commands.**
  ```
  cd web && npm ci && npm test && npm run check
  cd web && npm run build:static && npm run bench:bundle
  ```
  The bundle baseline is never raised.

### A1: acceptance and upgrade (tests and docs only)

- **Objective.** Run the section 4 matrix end to end on synthetic fixtures. Update the status note of ADR 0021. Post
  the evidence on #340.

## 4. Test matrix

| Area | Case | Slice | Expected |
| --- | --- | --- | --- |
| Mixed coverage, one run | host A: dns ok and absent | P2 | B partial: +1, pending; A partial: unchanged, `run_incomplete` |
| | host B: dns failed / timeout | P2 | unchanged in every mode, `failed` |
| | host C: port 22 in a FILTERED scan | P2, Q1 | port carried, `coverage_not_achieved`, never closed |
| | host C: port 8443 outside the scanned set | P2 | carried |
| | service probe interrupted on an endpoint | P2 | service kept, `incomplete` |
| | finding whose check ran on another endpoint | P2 | `no_entry` / `not_capable`, counter unchanged |
| | model finding, check ok, no model attempt | P2 | `producer_not_run`, unchanged |
| | candidate with dns ok / NXDOMAIN | P2 | `candidate_no_credit` / `candidate_dns_empty`, never a miss |
| | IP literal, owned, listed only | P2 | carried, no miss (`DiffOptions.Listed`) |
| | conflicting `ips` source | P2 | counter carried, nothing resolved (#561) |
| | observed host without its TLS probe | P3 | B: TLS kept, no cert change; A: as today |
| Thresholds | n-1, then a partial qualifying miss | P2 | n, pending, nothing removed |
| | ≥ n, then a complete run without qualifying evidence | P2 | nothing removed or resolved (R-8) |
| | ≥ n, then a complete run with qualifying evidence | P2, B3 | removed or resolved |
| Mode changes | A→B between runs | B3 | the first B run starts from the latest complete run |
| | B→A | B3 | latest complete run; B partials not reinterpreted |
| | B→C, C→B | C3 | new cycle; `abandoned` plus audit |
| | change while a run is running | R1, B3 | the running run keeps its stamp |
| | PATCH without mode | R1 | the value is kept |
| Mode C | complete over 3 runs | P4, C3 | destructive changes only in the completing run |
| | scope, exclusion, RoE, allow_private or limits change | P4, C3 | `invalidated`; no old item counts |
| | `max_cycle_runs + 1`, age over the maximum | P4, C3 | `expired`; no destruction |
| | reset | C2 | `abandoned`; audit with actor and reason; history kept |
| | a resumed item is now excluded | C3 | refused by the gate (R-6) |
| Restart and recovery | crash mid B run, salvage | B2, B3 | the salvaged run is never a rolling baseline |
| | crash mid C run | C2, C3 | the same cycle resumes; no double qualification; a stale claim cannot settle |
| | finalize fails (`projection_unavailable`, `finalize_failed`) | B2 | never a baseline |
| Eligibility | `window_closed` plus an observation write failure, a projection gap, a divergence or a lost coverage attempt | B2, B3 | `baseline_eligible = false`; never a rolling or cycle baseline |
| C chain | an asset first seen in cycle run 1 | C3 | present in the `assets.json` of run 2 and of the completing run |
| | a qualifying miss in run 1, no later evidence; a positive in run 3 | P4, C3 | +1 once per cycle / reset, not removed |
| Retention | `retention_runs = 1`, B partial run P, then failed run F | B2 | P's artifacts, listing and candidates survive the prune |
| | artifact older than retention | P2 | not a miss (R-4) |
| Replay determinism | the same synthetic inputs, finalized twice or replayed | P2, P3, C3 | byte-identical `assets.json` and `changes.json`; no second alert (N1) |
| Alerts | a high finding on partial night 1, seen again on night 2 | N1 | exactly one alert |
| Upgrade | from v0.8.9m with history (precedent `db/asm_upgrade_v089m_test.go`) | R1, A1 | every schedule is A; history byte-identical; runs NULL |
| | from v0.9.0m once tagged; until then from main@`1689148b` (migrations through 5026) | R1, A1 | as above, plus the candidate and listing tables untouched |
| | downgrade below the mode migration | R1 | the older binary ignores the columns; the drop recipe restores the catalog |

## 5. Open questions for the owner

Settled questions are not repeated here: Reading 1, R-8, rule 6 as its own slice, authorization in the cycle key,
requested vs. effective mode, and the 409 on an unavailable mode.

- **Q1. Ports and services in B.** They have no `MissedRuns` (fact 2). One qualifying miss in a complete run closes a
  port or clears a service.
  - **Proposed:** keep this complete-run-only. A partial B run carries the port (`run_incomplete`) and accumulates
    nothing.
  - **Alternative:** a per-port or per-service counter. That changes `assets.json`, so older binaries refuse such a
    baseline (fact 6).
- **Q2. Retention protection of the rolling and cycle baselines.** The artifact, listing and candidate prunes must
  protect:
  - in B: the newest complete run and the newest rolling run;
  - in C: the eligible runs of the open cycle and its `base_run_id`.

  That raises the ADR 0022 R1 bound beyond `retention_runs + 1` runs per schedule: +1 for B, and up to
  `max_cycle_runs` for C. Accept that, or should these runs count inside `retention_runs`, with a refusal when
  `retention_runs` is too small for the selected mode?
- **Q3. Rollout.** Choose one:
  - **(a)** ship R1 alone, with requested B and effective A visible in the API and the UI;
  - **(b)** ship R1 together with B2/B3, so that no schedule is created as "B requested, A effective".

  Answer 1 asked to confirm this. Option (b) also closes the older-binary default edge of section 2.1.
- **Q4. Cycle key: frozen owned prefixes.** The prefixes come from RDAP for owned ASNs and are frozen per run. Should
  a change in them invalidate a C cycle?
  - Yes is conservative, but RDAP churn could invalidate a cycle every night.
  - `scope_allow_private` is proposed to be part of the key either way.
- **Q5. A finding's last positive observation.** `asm.Finding` has no time field, and findings are not durable (C8).
  Options:
  - **(a)** add `last_seen` to `findings.json`, with the strict-parse downgrade cost of fact 6;
  - **(b)** derive it from retained artifacts only, so it is lost after retention;
  - **(c)** show a stale finding without a time.

**Stated assumption, not an open question:** counting inside a C cycle (section 1.4). Each cycle run counts its own
qualifying misses as B does. Within a cycle, the latest evidence decides, so a later ok or empty attempt qualifies an
item that failed earlier. The completing run counts nothing twice. This follows ADR 0021 §2.4 "under the same
threshold rule as section 2.3". It is pinned by tests in P4 and C3 and should be corrected on #340 if it is wrong.

## 6. What depends on #333 AC13 and what can start now

- **Can start and land now.** These are new, unreferenced pure files: pure, offline state transitions on synthetic
  records, which the [release review](https://github.com/mkilijanek/ARTEX/issues/340#issuecomment-7933110770) allows.
  No server code path reaches them:
  - P1 (`asm/baseline_mode.go`);
  - P4 (`asm/cycle.go`);
  - the pure dedup decision of N1;
  - tests of these pure files, built on synthetic fixtures from the section 4 tables.
- **Can be prepared now; merging needs owner confirmation.** P2 and P3 edit `asm.Diff`, which every finalize calls.
  Their B path stays dormant behind the zero value of `DiffOptions.BaselineMode`, but the code is in the live path.
  Under the stricter #559 gate they merge only with the owner's go-ahead. The evidence to offer is that
  `TestDiffLegacyGolden` and every existing `asm` test pass unmodified.
- **Waits for AC13, then owner confirmation:**
  - everything that changes runtime, schema or defaults: R1, B2, B3, C2, C3, N1 (runtime part), U1 and A1;
  - the stricter #559 wording applies until the owner resolves it.
- **Needs the AC13 measurement itself (mode C bounds, ADR 0021 §2.4).** Per night, redacted:
  - release SHA or digest;
  - authorized window and elapsed time;
  - final status and stop reason;
  - `deterministic_done` / `deterministic_incomplete` (`server/asm_pipeline.go:44-46`);
  - the number of mandatory work items planned and settled by outcome (`asm_discovery_work`, with
    `asm_discovery_work_totals.items` / `truncated`);
  - the time the deterministic stage spent;
  - `baseline_cursor`;
  - the #333 AC13 fields: overlap, interruptions and ledger settlement, throughput against 121 scans in 386 minutes,
    and whether a complete baseline exists
    ([#333 comment](https://github.com/mkilijanek/ARTEX/issues/333#issuecomment-7933111793)).

  From that: `n` = ⌈mandatory-item time ÷ usable window⌉, then `max_cycle_runs = 2n` and `max_cycle_age = 2n+1` days.
  These are recorded on #340. Without the measurement, C requires explicit bounds and gets no default.
- **If AC13 shows nights completing,** B and C are still decided (D3). Only their urgency for #330 changes. That is for
  the owner to weigh, not this plan.
