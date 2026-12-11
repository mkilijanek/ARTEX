# ADR 0019: Benchmark Center, runner boundary and measurement contract

- **Status:** Accepted for stage 1 (the pure contract, package `benchmark`). Not built yet: the durable job store and
  API, the offline runner, the Settings UI, the live provider adapter and the end-to-end suites (issue #251, stages 2-8).
- **Date:** 2026-12-11
- **Reference:** issue #251; [../replay-harness.md](../replay-harness.md); [../token-benchmark.md](../token-benchmark.md)

## Context

Issue #251 asks for an administrator-only Benchmark section in System Settings that runs reproducible measurements,
keeps raw samples and compares runs. ARTEX already has a developer replay harness (`llmreplay`, `replaytest`) that is
deliberately kept out of the shipped binaries, and external suites (Cybench, CyberGym) that are postponed by the owner
until benchmark infrastructure exists.

## Decisions

1. **The shipped code never imports the harness.** `benchmark` imports only the standard library (a test enforces it).
   The provenance names of `artex.replay-report/v1` are repeated as strings so that reports read alike; the type is
   not shared. A later runner either uses reviewed pure contracts extracted from the harness or runs isolated; this ADR
   does not authorise linking the test-only replay server into a production binary.
2. **One quantile algorithm: nearest rank.** The p-quantile of n values is the value at 1-based rank `ceil(p*n)` of
   the sorted values. p99 is reported only from 100 usable samples; the sample standard deviation only from 2.
3. **Missing is not zero.** A sample has a status and an optional number with a provenance. Absent, unknown and
   reported-zero values carry no number and count as `n_missing`. Warmups are counted and excluded. Failed, timed-out
   and canceled samples stay in the outcome denominator (skipped ones do not); latency statistics are success-only and
   labelled so.
4. **TTFT is the first visible text.** A thinking delta is recorded separately and never counts; a stream with no
   visible text has no TTFT (null).
5. **Verdict is not execution status.** Per case: pass, fail, inconclusive, not_run, incompatible. Order: not_run,
   incompatible (identity fields that must match differ: suite, case, fixture digest, oracle revision, measurement
   algorithm, workload, settings not named as allowed), mandatory oracle failure (fail; no speedup overrides it),
   then metrics. A metric is inconclusive for fewer usable samples than the policy minimum, a missing or zero baseline,
   or a regression over the threshold whose fixed-seed bootstrap interval of the difference of medians includes no
   change.
6. **Thresholds are frozen.** The regression policy is versioned; its sha256 is recorded before the candidate runs and
   `Compare` refuses a policy that no longer matches. There is no default threshold: a gating metric without one makes
   the policy invalid. Informational metrics never gate.
7. **No composite score, no ratio across unrelated metrics.** Deltas are per metric of like-for-like cases: absolute
   (candidate minus baseline), relative only for a nonzero baseline, speedup (baseline over candidate) only for timing.
8. **Offline first.** Benchmark Center must work with no model configured, on local fixtures and replay data. Live
   provider cases are an explicit, separately confirmed opt-in with hard limits and are not part of stage 1. Cybench
   and CyberGym adapters stay described and disabled extension points (all Cybench tasks keep `approved: false`).
   Mocks never count as a live acceptance pass; that remains issue #217.

## Consequences

Later stages add storage, API (all `routeAdmin`), runner and UI on top of this contract without changing its
semantics. A change to a definition above changes the report version.
