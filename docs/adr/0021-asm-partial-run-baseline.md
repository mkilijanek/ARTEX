# ADR 0021: Baseline modes for partial ASM runs (complete-only, coverage-qualified rolling, resume across nights)

- **Status:** Accepted (2026-12-14). Owner decision D3 on #340.
- **Date:** 2026-12-14
- **Amends:** [ADR 0018](0018-asm-working-mode.md) section 5 (baseline carry-over). Builds on
  [ADR 0022](0022-deterministic-asm-core.md): the coverage truth table (C1), the `MissedRuns` rule (C2) and the legacy
  rule (C4) apply unchanged in every mode.
- **Issues:** #340 (this decision), #330/#331 and tracker #333 (execution slices S1–S6), #380/#381 (coverage-qualified
  diff), #362 (ASM P0 tracker).
- **Sequencing:** implementation follows #333 S1–S6 and the agreed operational validation on QUA (S1–S5 for three
  nights). Design and test preparation may start earlier.

- **Implementation status (update 2026-12, `main` at `f98992d8`):** not implemented. There is no `baseline_mode` column,
  no per-run mode, no cycle and no schedule audit log; every run follows the complete-only rule (mode A) with the
  coverage-qualified removal and resolution of ADR 0022 C1, C2 and C4, and notification is one summary per run. The
  prerequisites #376/#377, #380/#381, #388 and #391 are merged; the modes still wait for #333 and the QUA validation.
  Rule 5 below (coverage status on every observation): an observation row (`asm_observations`, migration 5015) carries
  source, time, run and evidence reference; the coverage status is in the run's coverage manifest (5016), keyed by run,
  check and target.

## 1. Context

A run that does not reach `asm_finish_run` inside its window is partial (`window_closed`). ADR 0018 section 5 lets only
a complete run become the baseline, so a scope larger than one window never gets one: every night is a "first run",
and the same high/critical findings alert again (#330, #340).

#340 as first written defined mode B as "the newest observation per asset key and finding fingerprint wins", qualified
by run completeness only. That would let a newer partial observation replace a whole asset record and would count a
host as missed because an unrelated check failed. The owner rejected that reading: **mode B is qualified per target and
per check**.

## 2. Decision

### 2.1 Modes and configuration

| Mode | Name | Who gets it |
| --- | --- | --- |
| `A` | complete-only baseline (ADR 0018 section 5, unchanged) | every schedule that exists when the migration runs; selectable later for compatibility |
| `B` | coverage-qualified rolling baseline | default for schedules created after the migration |
| `C` | resume across nights | only when an administrator selects it |

- **Typed column.** `asm_schedules.baseline_mode` is a dedicated column, `TEXT NOT NULL` with `CHECK (baseline_mode IN
  ('A','B','C'))`, not a key in a JSON configuration. The migration adds it with existing rows set to `A`, then sets the
  column default to `B` for new rows. The API validates the value against the same enumeration and refuses anything
  else; the UI offers the three modes with their meaning.
- **Downgrade.** A binary that predates the column ignores it and behaves as mode A. The migration follows the rollback
  guard pattern of ADR 0022 section 4; its number is assigned at merge time.
- **Effective mode per run.** Every run stores the mode it ran under (`baseline_mode` on the run row), fixed at run
  start. Runs created before the migration have no stored mode and are read as mode A with the legacy rule of ADR 0022
  C4. **Historical runs are never reinterpreted**: their stored changes, removals and resolutions stand as written.
- **Audit.** Every change of `baseline_mode`, and every cycle reset (section 2.4), writes an append-only audit record
  (schedule, actor, time, old value, new value, reason). There is no ASM schedule audit log on `main` today
  (checked at `55cc7dff`); the #340 implementation adds one, readable by administrators only.
- **Changing modes between runs.** A change takes effect at the next run start; a running run keeps its effective mode.
  Leaving mode C ends the open cycle as `abandoned` (it never becomes complete). Entering B or C starts from the current
  baseline as it is; nothing earlier is recomputed.

### 2.2 Rules common to every mode

1. Partial runs never remove an asset and never resolve a finding. Removal and resolution need a run or cycle that the
   mode lets make destructive changes (section 2.3, 2.4) **and** the qualifying misses of ADR 0022 C2.
2. Failed, interrupted, filtered, timed-out, budget-exhausted and out-of-scope checks neither increment nor reset
   `MissedRuns` (ADR 0022 C2).
3. Coverage is attributed to the exact target and check that could establish the fact (ADR 0022 C1). A successful DNS
   lookup does not establish port coverage; a successful TCP connection does not establish HTTP or vulnerability
   coverage.
4. Retention expiry is not evidence of removal or remediation.
5. Every stored observation keeps its source, observation time, run id, evidence reference and coverage status.
6. Newly observed high/critical findings alert as soon as they are observed, in a partial run too, deduplicated by
   finding identity against the baseline (and, in mode C, against the open cycle). A finding already alerted is not
   alerted again because a later night observes it again.
7. Resume or baseline state never bypasses the current scope, exclusions, authorization or policy: every planned check
   is re-checked by the gate of ADR 0022 section 2.7 when it runs.

### 2.3 Mode B: coverage-qualified rolling baseline

Mode B accumulates reliable knowledge across nights. It does not manufacture completeness.

- **Merge level.** Observations merge into the baseline at the identity of the fact: asset, endpoint, service, finding
  and check (ADR 0022 section 2.4 keys). A newer partial observation updates only the facts it observed; it never
  replaces a whole asset record.
- **Positive observations enrich.** A newer positive observation adds or updates its fact and resets its `MissedRuns`.
- **Absence does not overwrite.** A fact not observed in this run keeps its previous value. With qualifying negative
  evidence it counts one miss (ADR 0022 C2); without it, it is unchanged.
- **Stale, not removed.** A fact previously observed and not covered by the current run is shown as **stale /
  unverified** with the time and run of its last positive observation. It is never removed for being uncovered.
- **Destructive changes.** As in mode A, only a complete run may remove an asset or resolve a finding, and only once the
  threshold is reached by qualifying misses. Qualifying misses recorded by partial runs count towards that threshold;
  a partial run itself never performs the removal or resolution.
- **Runs that never feed the rolling baseline (constraint carried from ADR 0022, review B1; no new decision).** A
  run that ends `observation_missing` (its durable rows lack an observation it made) or `projection_divergence` (its
  projection keeps a value the run later observed otherwise) contributes nothing to the rolling baseline: no fact,
  no positive observation, no miss. ADR 0022 section 2.4 states that such a run is never a baseline; mode B must not
  merge its projection either. The same holds for any other outcome that the ADR 0022 truth table (C1) and its
  section 2.4 treat as having no usable durable record (a failed run, `projection_unavailable`, `finalize_failed`):
  mode B merges only what a run's coverage qualifies, never the facts of a run whose durable record is known to be
  incomplete or divergent.

### 2.4 Mode C: resume across nights

- **Cycle.** A cycle is a sequence of runs that together execute every **mandatory work item** of the scope: the
  deterministic discovery and fingerprint items of ADR 0022 sections 2.5–2.6 for the scope at the start of the cycle.
  Each run resumes the items not yet qualified.
- **Completion.** A cycle is complete only when every mandatory item has **qualifying coverage**: a positive
  observation, or qualifying negative evidence from a capable check (ADR 0022 C1). An attempt alone does not count.
  Filtered, failed, interrupted and timed-out items stay explicitly unresolved and are retried within their bounded
  retry policy (ADR 0022 C5). Only a complete cycle may make destructive changes, under the same threshold rule as
  section 2.3.
- **Invalidation.** The cycle records the scope revision (`asm.APIScopeRevision`-style typed canonical key) and the
  policy revision it started under. A change of scope, exclusions, authorization or material policy invalidates the
  cycle: it ends as `invalidated`, a new cycle starts under the new revisions, and **no item completed under the old
  revision counts towards the new cycle**. Observations made under the old revision stay in history.
- **Bounds.** A cycle ends as `expired` (incomplete, no destructive changes) when it exceeds its maximum age or its
  maximum number of runs. Both are per-schedule settings with hard ceilings in code (30 runs, 31 days) that exist only
  as safety limits.
- **Defaults from measurement, not guesses.** The default bounds are set from the QUA operational validation: the
  measured time to execute the scope's mandatory items divided by the usable window gives the expected number of
  nights `n`; the defaults are then `max_cycle_runs = 2n` and `max_cycle_age = 2n` days plus one, recorded with the
  measurement in #340. Until that measurement exists, mode C is not offered as a default anywhere and an administrator
  who selects it must set both bounds explicitly.
- **Reset.** An administrator can reset the open cycle. The reset is audited (section 2.1), ends the cycle as
  `abandoned`, and keeps every historical observation, run and audit record.
- **Progress.** `summary.md`, the run list in the UI and `asm_get_context` show the effective mode and, for C, the cycle
  progress (qualified items / mandatory items, and the unresolved items by outcome).

## 3. Consequences

- Large scopes get a useful baseline (B) or eventually a true full baseline (C) without any partial run removing or
  resolving anything.
- Mode B can leave facts stale for a long time when part of the scope is never covered; the UI shows that explicitly
  instead of guessing.
- Mode C carries cross-run state; its invalidation rule trades repeated work for never resuming under outdated
  authorization.
- Implementation needs the coverage manifest (#376/#377), the coverage-qualified diff (#380/#381), and for C the durable
  work items (#388, #391). It is sequenced after #333 S1–S6 and the QUA validation.
