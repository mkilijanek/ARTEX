# UX performance and usability benchmark (issue #288, UX-025)

Status: slice 1 (harness and bundle baseline). Source SHA: a0c1d85e (`origin/main` when recorded).
Measured on: Node v22.23.5, Next 16.4.6, linux, Intel Xeon E5-1650 v2, 12 threads, 94 GB RAM.

## What is real, what is NOT_RUN

The repo has no headless browser, so nothing that needs a rendered page was measured. No number below is invented;
unknown measurements are `null` in the data model.

| Item | State |
| --- | --- |
| Bundle budget from `build:static` (gzip bytes per route, totals) | MEASURED, committed, enforced in CI |
| Deterministic seeded fixtures: 10k findings, 100k traffic, small and large graph/tasks/assets | DONE, fingerprint pinned |
| Journey list and oracles (find known finding, triage 20, exact export, task not started) | DONE for 4 data-checkable journeys; the other 6 have no oracle yet and always judge as failed |
| Raw sample schema, nearest-rank p50/p95, null for unknown, failed samples counted, warmup separate | DONE, tested |
| Comparable-environment check, report recomputation from raw samples | DONE, tested |
| Journey timings, request count/payload, heap, long tasks, route/filter latency, render counters | NOT_RUN: need a browser (or DOM) runner |
| Human usability test with consented analysts | NOT_RUN: separate study, not automation |
| Thresholds for journeys | NOT SET: freeze only after a real baseline and owner review |
| Integration with #251 | None. #251 is the backend token/LLM benchmark; no compatible frontend metric exists, so no parallel runner was built |

## Bundle baseline

`web/scripts/bundle-size.mjs` reads `web/out` (after `npm run build:static`), gzips (level 9) every JS and CSS file
referenced by each route's HTML and sums the unique files per route, plus the total JS and CSS under
`_next/static`. File names carry content hashes, so results are keyed by route. A clean rebuild reproduced the
baseline exactly on the recording machine.

Baseline (`web/bench/bundle-baseline.json`): total JS 1,585,996 B, CSS 45,269 B gzip, 34 routes; heaviest route
`/function/tasks/detail` 680,948 B, lightest `/` 171,549 B.

- Local: `npm run build:static && npm run bench:bundle`. Accept an intended change: `node scripts/bundle-size.mjs --write`, review the diff.
- CI: a step after `build:static` in the `web` job. It cannot live in `npm test` because `web/out` does not exist then.
- Tolerance: 5 percent growth per route and per total, to absorb dependency-resolution and OS drift. It is
  provisional and is recorded in the baseline file; the owner freezes it. A different Node or Next version changes
  the numbers legitimately: regenerate and review.
- It measures transferred code size, not user-perceived speed.

## Fixtures and oracle

`web/src/lib/ux-bench/fixtures.mjs`: `makeDataset(seed, "small" | "full")`, version `ux-bench-fixtures/1`, PRNG
mulberry32, synthetic `.invalid` hosts only, no clock or production data. `fingerprint()` is a SHA-256 over all rows and
is pinned in the test for seed 42, so any generator change is visible. The dataset carries the oracle: the known
finding id and the correct decision for each of the 20 triage findings.

## Raw data and report

`ux-bench-raw/1`: a manifest (source SHA, node, os, cpu, ram, browser, viewport, role, fixture version, seed, size;
`null` when unknown, key required) and samples (journey, run, `warmup`|`measure`, ok, durationMs, interactions,
requests, payloadBytes, heapBytes, longTasks). Aggregates use nearest-rank p50 over successful measured samples and
p95 only from n >= 20; failed samples count as failures and add no values. `verifyReport` recomputes a report from the
raw samples. `incompatibilities` lists the environment keys that differ between baseline and candidate; a comparison
across different CPU, browser, viewport, role or fixture is refused by the caller.

## Next slices (blocked on a browser runner)

A runner (e.g. Playwright against `NEXT_PUBLIC_MOCK=1` static export) needs a reviewed devDependency and a CI browser
download. It would drive the journeys, judge them with `judge()`, write `ux-bench-raw/1` JSON, and record warmups
separately and repeated runs in one environment. The 10k/100k fixtures would need a mock-mode data hook (not added
here). Render counters need React Profiler inside that runner. Keep one-run results as evidence, not as a speed target or
rollout approval.
