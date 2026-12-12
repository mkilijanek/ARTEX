# UX performance and usability benchmark (issue #288, UX-025)

Status: slice 1 (harness and bundle baseline) plus slice 2 (browser runner and first measured baseline, see "Measured baseline"). Source SHA: a0c1d85e (`origin/main` when recorded).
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
| Journey timings, request count/payload, heap, long tasks, route and filter latency, render commits for 5 journeys | MEASURED on Chromium (22 rounds, 20 measured, p95 available) and Firefox (9 rounds, 8 measured, no p95); see "Measured baseline" |
| The other 8 listed journeys (finding-to-evidence, triage-20, find-blocked-reason, reconstruct-event-history, create-task-review-scope-no-start, keyboard-only, reconnect, export-exact) | NOT_RUN: no scripted browser flow yet; export-exact would be circular against a fake API and needs the real backend |
| Human usability test with consented analysts | NOT_RUN: separate study, not automation |
| Thresholds for journeys | NOT SET: the baseline exists now; thresholds are frozen only after owner review. CI compares nothing against it |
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

## Measured baseline (slice 2)

Owner-approved devDependency: `@playwright/test` 1.66.0 (exact, lockfile). Chromium 160.0.8195.19 is the primary
browser, Firefox 162.0 the compatibility profile. Data: `web/bench/ux-baseline.<browser>.raw.json` (`ux-bench-raw/1`,
one sample per journey and run, warmups kept apart) and `.report.json` (recomputed by `verifyReport` in
`src/lib/ux-bench-baseline.test.mjs`, part of `npm test`). Recorded from source SHA 329f5d31 on Linux 6.8 x64, Node
v22.23.5, Intel Xeon E5-1650 v2, 94 GB RAM, viewport 1280x720, role admin, fixtures `ux-bench-fixtures/1` seed 42 size
`full` (10,000 findings, 100,000 traffic rows).

How to reproduce: `npm ci && npx playwright install chromium firefox && npm run build:fixture` then
`node e2e/perf/run.mjs --browser chromium --size full --runs 20 --warmup 2 --out bench/ux-baseline.chromium` (Firefox:
`--runs 8 --warmup 1`). Rounds interleave the journeys so drift hits all of them alike; every sample uses a fresh
browser context (cold cache).

What it runs against: `build:fixture` is the NON-mock static export; the runner answers `/api/**` with
`e2e/perf/fake-api.mjs` through `page.route`, built from the #302 fixtures. The UI is unchanged (no mock-mode data
hook was added). The fake API pages server-side exactly like the real one, so the numbers describe the client and the
transfer of ONE page of 20 findings or 50 traffic rows out of 10,000 or 100,000, not a database. A real backend can
change every number. `GET /stats` is the only endpoint answered with an empty object.

Journeys (all judged by an oracle; a wrong outcome is a failed sample): `findings-cold-load`, `find-known-finding`
(search by id, judged by #302 `judge()`), `filter-scroll` (Critical filter then wheel scroll; local oracle: all 20 rows
are Critical, because #302 has no data oracle for it), `route-nav-findings-to-traffic` (sidebar click),
`traffic-cold-load`. The last three are not in #302's list and are named by the runner.

Chromium medians (p95 of duration in brackets), all 20 measured samples passed their oracle:

| Journey | ms p50 (p95) | requests | payload B | heap B after GC | long tasks | long task ms | React commits |
| --- | --- | --- | --- | --- | --- | --- | --- |
| findings-cold-load | 491.2 (519) | 40 | 2,372,827 | 12,623,564 | 2 | 251.5 | 17 |
| find-known-finding | 472.5 (509.9) | 17 | 333,308 | 9,538,188 | 1 | 72.5 | 11 |
| filter-scroll | 424.5 (462.2) | 17 | 339,128 | 12,795,388 | 2 | 152.0 | 11 |
| route-nav-findings-to-traffic | 220.2 (234.8) | 25 | 502,729 | 10,252,372 | 1 | 64.0 | 10 |
| traffic-cold-load | 368 (400.6) | 39 | 2,207,721 | 8,589,032 | 1 | 87.0 | 14 |

Firefox (8 measured samples, no p95): durations 423.8 to 782.2 ms; heap and long tasks are `null` (not supported there);
see the report file.

Definitions and limits, so the numbers are not over-read:

- `durationMs` is Node-side wall time around the interaction until a DOM condition holds (polling per animation frame,
  about 16 ms resolution); `find-known-finding` includes the app's own search debounce and `filter-scroll` includes two
  animation frames after the wheel. It is not an INP/LCP measurement.
- `requests` and `payloadBytes` count responses seen after the measured segment starts, with the decoded body size
  (the test server does not compress; transferred size on a real deployment differs). Fake-API responses are counted.
- `heapBytes` is `JSHeapUsedSize` after a forced GC (Chromium only); `longTasks` are PerformanceObserver `longtask`
  entries of the segment (Chromium only; includes load-time tasks for cold loads); both are `null` on Firefox.
- Render commits come from an injected React DevTools hook counting `onCommitFiberRoot` on the production build; the
  runner records `null` if a page never reports one. `longTaskMs` and `renderCommits` are extra fields of the raw
  samples and are not aggregated by `metrics.mjs` (the table above is a median computed from the raw file).
- One machine, one run configuration; the sample variance observed was small (p95 within 10 percent of p50), but this is
  a baseline for comparison on the same environment (`incompatibilities` refuses other CPUs), not a speed target.
- Human usability study with consented analysts: still NOT_RUN.

CI (`.github/workflows/web-perf-e2e.yml`, path-filtered to `web/**`) builds the fixture export and runs the SMALL
fixtures for 3 measured runs on Chromium (`--smoke`). It fails only when an oracle fails and compares no timing with
the committed baseline: the CI machine differs and thresholds are not frozen.

## Remaining slices

Scripted flows and oracles for the 8 NOT_RUN journeys (triage-20 needs the status-change flow; export-exact needs the
real backend), a longer-lived heap check, and owner-reviewed thresholds. Keep one-run results as evidence, not as a
speed target or rollout approval.
