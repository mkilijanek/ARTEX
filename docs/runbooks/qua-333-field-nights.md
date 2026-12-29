# Runbook: #333 AC13, three QUA field nights on v0.8.9m

Status: prepared 2026-12-26; the three nights were approved by the owner on 2026-12-29 (below). **Not run.** Nobody
starts a night until the owner confirms the QUA host is available. Coding agents never start field runs: the owner
runs every night, and the scripts in `scripts/qua/` only check and collect.

## Decisions this runbook follows

| Decision | Source |
|---|---|
| Three real field nights on the released **v0.8.9m**. No compression, no substitution, no shortened observation. | Owner, #333, 2026-12-26 |
| If night 1 has not started by **2026-12-29**, the #340 scope decision is taken on 2026-12-29. | Owner, #333, 2026-12-26 |
| QUA evidence and synthetic CI evidence are kept separate. A night that did not complete is reported as such, never as a pass. | #559 Gate 0 |
| A night passes only if all four AC13 checks hold. | #333, AC13 checklist (2026-12-25) |
| The three nights are **29/30.12, 30/31.12 and 31.12/01.01**, on the conditions quoted below. | Owner, #333, 2026-12-29 |
| **Variant A:** one aggregate AC13 verdict for all runs of the selected schedule within one night window, on the conditions quoted below. | Owner, 2026-12-29 |

Owner decision of 2026-12-29 (#333), quoted verbatim:

> Approved: three full nights following runbook #713, on 29/30.12, 30/31.12 and 31.12/01.01.
>
> **Conditions**
> - The existing QUA host, once the owner has confirmed it is available.
> - v0.8.9m, with the same image digest on all three nights.
> - Only the already-authorised QUA scope, with the existing exclusions and limits.
> - The full windows of the existing schedule.
> - Isolation enforced.
> - A backup before the first night.
> - No configuration changes between nights.
> - No interruption of active tasks or of the #426 measurements.
>
> **AC13 evidence per night**
> 1. Scan times confirmed to overlap.
> 2. Throughput meets the AC13 threshold.
> 3. Zero `counters: context deadline exceeded` errors.
> 4. The interrupted counter matches the stored results.
>
> Results are posted here without environment or target data.
>
> **Who does what.** The coordinator prepares the preflight and the evidence collection (scripts in #713). The owner
> runs the actual nights, as the runbook says. A night counts only once the run has actually finished and all four
> checks are PASS. NOT_RUN or missing data is not PASS.

Owner decision of 2026-12-29 on the evaluation (variant A), quoted verbatim except that the schedule's name is
replaced by "the selected schedule" (no environment data in this repository):

> 1. Approved, variant A: one aggregate AC13 assessment for all runs of the selected schedule within one night window.
>
> Conditions:
> - Collect all expected runs, with no selective exclusion of failed ones.
> - Judge scan overlap only within individual runs.
> - Compute throughput from the actual working time, without double counting overlapping intervals. Also report the
>   result for the full night window.
> - Keep the AC13 threshold and describe clearly how it is compared with the historical measurement.
> - Check the interrupted accounting separately for each run.
> - Missing runs or incomplete evidence cannot give PASS.
> - Report the individual results and the night's aggregate verdict.
> - Freeze the methodology before the first observation, and add synthetic tests and an independent review.
>
> 2. Check the scope of the selected schedule read-only. Do not add networks, ASNs or targets yourself. If there is no
> previously authorised active scope, report a blocker. A passive scope is not AC13 evidence.

How the scripts enforce the conditions:

| Condition | Where |
|---|---|
| Existing QUA host, owner confirmed | Owner, before step 1 of the checklist. The scripts do not choose or contact a host. |
| v0.8.9m, same digest all nights | `preflight-333.sh` (running image vs the pinned digest `sha256:9f061db6…1ff1f`; if it differs, a read-only look at the pinned manifest list tells whether it is that list's platform image, and nothing is pulled, updated or restarted; every service's image vs night 1); `collect-333.sh` (image after the night, container not restarted during the run) |
| Authorised scope, exclusions and limits | `preflight-333.sh` and `collect-333.sh`: the hash of the scope and of the schedule (window, limits, cron, prompt length, inventory size) equals night 1's. The scope itself is never exported. |
| Full windows of the schedule | `preflight-333.sh` reads the schedule (read-only, `scripts/qua/preflight_checks.py`): its time zone, and for each of the nights 29/30, 30/31 and 31.12/01.01 at least one cron slot inside that night's window, and an authorization (`roe_id`, `roe_approver`, `roe_valid_until` at or after window_end); otherwise FAIL, and nothing is changed. It prints the first slot and the run span slot → window_end, with an informational WARN under 6 h. `collect-333.sh` collects every finished run of the schedule that started inside tonight's window; `ac13.py` expects one run per cron slot inside the window (see "Expected runs" below). The night fails if a run was `stopped` (operator or shutdown) or `failed`, and cannot pass if an expected run is missing, skipped or started by the scheduler more than 30 s after its slot. Nobody starts or stops a run by hand. |
| Authorised scope is active | `preflight-333.sh`: the schedule's scope must own something (`owned_cidrs`, or `owned_asns` whose prefixes each run freezes in `owned_prefixes`); otherwise FAIL "schedule has no owned active scope: port_scan/http/tls will be OUT_OF_SCOPE, AC13 cannot be evidenced". Counts only, never prefixes; a WARN if the scope owns only ASNs and the latest run froze none |
| Isolation enforced | `preflight-333.sh`: `/api/stats` `tool_isolation.status` must be `enforced` (`degraded` fails) |
| Backup before night 1 | `preflight-333.sh --night 1`: mandatory. The whole archive is read once (`preflight_checks.py backup`; no reader closes a pipe early, which under `pipefail` gave exit 141 on a large dump). FAIL if it is missing, not valid gzip, truncated, not a pg_dump or lacks the pg_dump completion line, or was not taken before the window start; WARN if more than 24 h before (a fresh copy is preferred). Its sha256 is kept |
| No configuration change between nights | `preflight-333.sh`: fingerprint of the compose files, `.env` and the artex container environment (values hashed per key) equals night 1's |
| Retention (owner: `retention_runs=60`, `actions_log_runs=60`, before the freeze) | `preflight-333.sh`: each must be at least one night's expected runs + 2, and equal night 1's values; FAIL otherwise. A WARN if the cron fires so often that the 500-row run list could be cut before the window start by the morning. Numbers only |
| No interruption of tasks or #426 | `preflight-333.sh` warns (never stops anything) on an active task, a queued or running run, the host being a320 or a running `c1-426-*` / `cap426-*` container |

**Only field runs on the QUA host count.** CI jobs, GitHub-hosted runners, synthetic or replayed runs, local test
runs and runs on any other host never substitute for a night, whatever their result.

## Verdicts

Each check and each night gets exactly one of these:

| Verdict | Meaning |
|---|---|
| PASS | The check was computed from this night's evidence and holds. A night is PASS only if all four checks are PASS. |
| FAIL | The check was computed and does not hold. A night with any FAIL is FAIL. |
| INCONCLUSIVE | The check could not be determined from the evidence (a missing file, a value the artifacts do not carry). **INCONCLUSIVE is not PASS**: a night with an INCONCLUSIVE check and no FAIL is INCONCLUSIVE and does not pass. |
| NOT_RUN | No run was expected (the schedule has no cron slot in the window), or an expected run is still `queued` or `running` (collect again after it ends). The night does not count. |

A run that ended `partial` executed: it is judged by its four checks like any other night (PASS only if all four
hold). `partial` alone is neither a pass nor a failure.

### Expected runs and their outcomes (variant A)

Every cron slot of the selected schedule inside the night's window (the schedule's own zone and cron rules, as
`asm/cron.go`) is an **expected run**, R1..Rn in slot order. The scheduler checks every 5 s (server/scheduler.go line
37) and starts the run of the latest slot, or records a `skipped_*` row for it (server/asm_run.go). A `skipped_*` row
of the schedule at or after the slot and less than 5 min after it (and before the next slot) makes the slot skipped,
whatever else started there. Otherwise the slot takes the run that the scheduler's own line
`[asm] schedule=<id> slot <time>: run started` in `server.log` reports (server/scheduler_asm.go line 68;
`start failed:`, line 73, for a run with status `failed`). The server writes it after the start has returned
(server/asm_run.go StartASMRun) and a schedule has one active run at a time, so it is the newest run of the schedule
that is not `skipped_*` and started at or before the line's time (the stamp `docker compose logs --timestamps` puts in
front; a stamp without a fraction with a run starting inside its second is ambiguous and binds nothing). That run must
have started at or after the slot, less than 5 min after it and before the next slot. The scheduler starts due
schedules one after another, so this is no punctuality rule. Only where `server.log` does not cover the slot (check 3
is then not PASS) is a run taken without the line: the earliest that started at most 30 s after the slot. A
hand-started run therefore does not stand in for a scheduled one. Nothing is excluded selectively; a failed run is
judged with the others.

| Case | Outcome |
|---|---|
| The window given to the collector is not the schedule's own window occurrence (zone, `window_start`, `window_end`) | night INCONCLUSIVE (a narrower window could hide a missing run) |
| The schedule has no cron slot in the window | night NOT_RUN (no run was expected) |
| An expected run is still `queued` or `running` | night NOT_RUN for now; collect again after it ends |
| A slot has no run row that the scheduler started (no scheduler line for it in `server.log`, or no run that the line can be bound to, as above) | that slot is `missing`: night INCONCLUSIVE at best |
| A slot's row is `skipped_overlap` or `skipped_window` | that slot is `skipped`: night INCONCLUSIVE at best |
| A slot's run record cannot be read | that slot is `unreadable`: night INCONCLUSIVE at best |
| The run list (`runs.json`) and the run record (`run-full.json`) of a slot's run differ in `schedule_id`, `status`, `started_at`, `finished_at` (as instants), `stop_reason`, `out_of_window` or `conversation_id` | that slot is `inconsistent`: night INCONCLUSIVE at best (owner decision 2026-12-29: run status cross-check between the two API answers) |
| A run ended `failed` | it is included in all four checks, and the night is FAIL |
| A run was `stopped` (operator or server shutdown) | it is included in all four checks, and the night is FAIL |
| A run in the window that matches no slot (an admin run-now, or a late start) | excluded from slot matching and throughput, whatever its status, and counted in the summary by status (the owner sees an excluded `failed` or `running` run there); an admin run-now outside the window (`out_of_window`) is never in it |
| Such a run ran at the same time as a measured run (its `[started_at, finished_at]` meets a measured run's; no or an unreadable end counts as still going) | check 2 INCONCLUSIVE: the manual run disturbs the measurement (owner decision 2026-12-29). v0.8.9m refuses a run-now while a run of the schedule is active, so this guards the arithmetic; a run-now that makes a slot refused already shows as `skipped` |
| Such a run in a gap between measured runs, causing no skipped slot | no effect on throughput (owner decision M2); every manual run is listed in the summary (M1..Mn, times relative to the window start, overlap yes/no, its check 4) |
| A manual run's `interrupted` counter differs from its stored results | check 4 FAIL (owner decision M1: stability, checks 3 and 4, covers manual runs); its deadline errors are in check 3 already |
| A manual run ended `failed` or `stopped`, is still going, or its record is missing or differs from the run list | no FAIL by itself; check 4 INCONCLUSIVE at best (M1: an unexplained failure relevant to stability) |
| A run of another schedule ran at the same time as a measured run (no or an unreadable end counts as still going) | check 2 INCONCLUSIVE (owner decision M3) |
| The other schedules' runs cannot be read (`other-runs.json` missing or not complete, or a run list cut at 500 rows after the window start) | check 2 INCONCLUSIVE: concurrency is not verified (M3) |
| The run list was cut at its 500-row limit before the window start | night INCONCLUSIVE (runs may be missing) |

"INCONCLUSIVE at best": a FAIL elsewhere still makes the night FAIL. With a slot `missing`, `skipped`,
`unreadable` or `inconsistent`, checks 1, 2 and 4 are not PASS either (a FAIL stays FAIL); check 3 is judged on its own. In v0.8.9m a schedule never has two active runs
(a slot that fires while a run is active is recorded `skipped_overlap`), so if the cron fires more often than a run
lasts, the night has skipped slots and cannot pass. The schedule keeps `actions.log` only for its last
`actions_log_runs` executed runs, and artifacts for its last `retention_runs` (defaults 3 and 10; db/asm_work.go
PruneASMArtifacts): with more runs than that in one night, the oldest runs lose them and checks 1 and 2 become
INCONCLUSIVE. The owner approved `retention_runs=60` and `actions_log_runs=60`, set before the configuration freeze;
the preflight checks both (below).

### Which night a window and a slot belong to

As v0.8.9m builds them (asm/window.go `WindowAt`, asm/cron.go `LatestSlot`, server/asm_run.go `StartASMRun`):
- A window occurrence starts on a local date at `window_start` in the schedule's zone and ends at `window_end` the
  same day, or the next day when `window_end` ≤ `window_start` (equal times are refused).
- A slot is a local date, hour and minute of the cron in that zone, built with Go's `time.Date`. A slot belongs to the
  occurrence that contains its instant; a slot outside every occurrence is recorded `skipped_window`.
- A run ends at the occurrence's end, clipped to `roe_valid_until`. The preflight FAILs a night whose authorization
  ends before its `window_end`.
- **Night D/D+1** (29/30, 30/31, 31.12/01.01) is the occurrence that contains the midnight between D and D+1 when the
  window crosses midnight, so it starts on D (for example 10:00 → 05:00 is 29.12 10:00 to 30.12 05:00; 23:00 → 08:30
  is 29.12 23:00 to 30.12 08:30). A window that does not cross midnight belongs to the night if it opens before noon
  on D+1 (01:00 → 07:30 on 30.12), otherwise it opens on D.
- The preflight prints each night's window, in the zone and in UTC, and its slots; pass exactly those times to the
  collector. `ac13.py` checks that the window it is given is the schedule's occurrence on that date.
- Daylight saving time: Europe/Warsaw has no transition between 29.12 and 01.01 (UTC+1 throughout). In general, a local
  time in the spring gap moves forward and is no cron slot; an ambiguous autumn time is the later (standard-time)
  instant, and the slot fires once. The preflight reproduces Go's rule; `ac13.py` uses Python's earlier instant there,
  which only matters on an autumn transition night, not on the approved nights.

## Candidate

- Release v0.8.9m: https://github.com/mkilijanek/ARTEX/releases/tag/v0.8.9m. Tag commit
  `5f515ca41af5c6020ef0a7cb663b8b66b3e56e95`.
- Image: `ghcr.io/mkilijanek/artex:v0.8.9m`, **pinned by digest** for all three nights. The release notes publish
  `sha256:9f061db61601b4cef713c27e59f0e592dcee7f26cde358440336a4f6fb37ff1f`; both scripts use it by default
  (`--pinned` overrides). If the host already runs another digest of v0.8.9m, stop and ask the owner: do not repull.
  All three nights must run the same digest. A digest change restarts the count.

## Prerequisites (owner)

1. A QUA host, with a deployment from `example-deployment/` of the v0.8.9m tag. Pin it by digest:
   `.env` has `ARTEX_VERSION=v0.8.9m` and `ARTEX_IMAGE_DIGEST=sha256:...`, plus
   `COMPOSE_FILE=docker-compose.yml:docker-compose.digest.yml`.
2. The **authorized scope**: the ASM schedule with its targets, exclusions and window. Its targets, domains and
   addresses never go into GitHub.
3. Tool isolation reads `enforced`. The preflight checks it through `/api/stats` (`tool_isolation.status`, the
   value the UI banner shows); the start-up log line is printed as a secondary signal only:
   ```sh
   docker compose logs artex | grep "\[isolation\] status="
   ```
4. A backup before the first night (owner condition). The preflight warns if it is more than 24 h older than the
   night-1 window. The database runs inside the compose stack.
   The password goes to the container as an environment variable named on the command line, never as a value on it:
   ```sh
   umask 077
   set -a; . ./.env; set +a
   set -o pipefail
   PGPASSWORD="$POSTGRES_PASSWORD" docker compose exec -T -e PGPASSWORD postgres \
     pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" | gzip > qua-pre-night1-$(date -u +%Y%m%dT%H%MZ).sql.gz
   ```
5. The settings stay fixed for all three nights:
   - `ARTEX_ASM_PARALLEL_SCANS` and `ARTEX_ASM_FILTERED_PROBE` (unset means the default; the summary prints a value
     only if it is empty or a plain number, any other text reads `other`);
   - the schedule's `limits` (`rps_global`, `rps_per_host`, `max_conns_per_host`).

   Changing any of them restarts the count. The preflight fingerprints them with the rest of `.env`, the compose
   files and the container environment, so any change between nights is a FAIL.
6. Nothing of #426 runs on the host during a night, and no active task is interrupted. The preflight warns; it never
   stops anything.

## Scripts

All three are in `scripts/qua/` and run on the QUA host, in the deployment directory (the one with `.env` and the
compose files), from a checkout or a copy of this branch. They need `docker` (compose v2), `jq`, `curl`,
`gzip`, `sha256sum` and `python3` (standard library only, run as `python3 -I`). `unzip` is not needed: the collector
unpacks each run's `artifacts.zip` with Python's `zipfile`, checks every member's CRC, and rejects the whole archive
through any of three independent layers: a member that is not one of the six run files v0.8.9m writes (`actions.log`,
`assets.json`, `findings.json`, `changes.json`, `summary.md`, `coverage.json`); a member name that is absolute, has a
`..` component, a backslash or a drive letter, or is a link; a member that would land outside the target directory.
It also rejects a duplicate member, an archive that unpacks to more than 2 GiB, and an existing target directory.

| Script | When | What it does | Writes |
|---|---|---|---|
| `preflight-333.sh` | before each night's window | read-only checks, PASS / FAIL / WARN per item, exit 1 on any FAIL | `qua-333-state/` (0700): the night-1 baseline (hashes only) and one report per run |
| `collect-333.sh` | the morning after each night | gathers the evidence of every run of the schedule in tonight's window (GET API, compose logs, artifacts, SELECT on each run's conversation and observations) and computes the four checks over all of them (variant A) | `qua-night-N/` (0700): the private evidence, `ac13.json`, `summary-333.md` |
| `preflight_checks.py` | called by `preflight-333.sh` | schedule windows, cron and authorization for the three nights; owned active scope. Preflight only: it changes no verdict | nothing |
| `selftest-333.sh` | any time, anywhere | runs the evaluation on synthetic fixtures (`testdata/gen_fixtures.py`); no Docker, database or network | a temporary directory, removed |

Neither script starts or stops a run, a task or a container, changes configuration or contacts a scan target. The
evidence directory and the state directory stay on the QUA host. Only `summary-333.md` is posted, after the owner has
read it; the evaluation refuses to write it if it would contain an address, a domain, a `host=` field, a path or a
token.

## Per night: checklist

Use the same shell on the QUA host. Use a token from an **admin** login, and never paste the token anywhere. No
secret goes on a command line: the password is read from the terminal, the token reaches `curl` through a mode-0600
header file (`-H @file`), and the database password through the environment.

```sh
umask 077
N=1                                   # night number 1..3
SID=<schedule id>
WS="<RFC3339 start>"                  # tonight's window start and end exactly as the preflight prints them (RFC3339)
WE="<RFC3339 end>"
read -rsp 'admin password: ' PW; echo
TOKEN=$(curl -fsS -X POST http://127.0.0.1:8787/api/auth/login -H 'Content-Type: application/json' \
  --data-binary @- <<<"{\"username\":\"admin\",\"password\":\"$PW\"}" | jq -r .token); unset PW
mkdir -p qua-333-state && printf 'Authorization: Bearer %s\n' "$TOKEN" > qua-333-state/.auth; unset TOKEN
```

1. **Owner:** confirm the host is available and nothing of #426 runs on it tonight.
2. **Night 1 only, before the window:** take the backup (prerequisite 4), then
   `scripts/qua/preflight-333.sh --night 1 --schedule $SID --auth qua-333-state/.auth --window-start $WS --backup qua-pre-night1-<stamp>.sql.gz`.
   Nights 2 and 3: `scripts/qua/preflight-333.sh --night $N --schedule $SID --auth qua-333-state/.auth`.
3. **Any FAIL:** do not let the night count. Fix nothing on the fly (a change of image, configuration or schedule
   restarts the series); post the failing item names on #333 and ask the owner. A WARN needs the owner's look, not a
   change.
4. **Owner:** the scheduled run starts by itself in the window. Do not start it by hand, do not stop it, do not
   touch the stack during the night.
5. **The morning after** (the schedule keeps `actions.log` only for its last `actions_log_runs` runs):
   `scripts/qua/collect-333.sh --night $N --schedule $SID --auth qua-333-state/.auth --window-start $WS --window-end $WE`.
   `$WS`/`$WE` must be exactly the night's window occurrence of the schedule, as the preflight printed it; any other
   window makes the night INCONCLUSIVE. It collects every finished run of the schedule that started in the window. If an expected run is still `queued`
   or `running`, the result is NOT_RUN for now: collect again after it ends.
   A second collection into the same directory replaces the first: every collected file is removed before anything is
   fetched, so a command that fails leaves its file absent (INCONCLUSIVE), never the earlier one. The server may have
   pruned an older run's `actions.log` or artifacts since (`actions_log_runs`, `retention_runs`), so keep a copy of the
   directory first, or collect with `--out <new dir>`.
6. **Read** `qua-night-$N/summary-333.md`, then post it on #333 as that night's comment. Keep `qua-night-$N/` on
   the host.
7. `rm -f qua-333-state/.auth`.

Between nights, do not touch the schedule at all: enabling, disabling or saving it (even unchanged, or only to extend
the authorization) changes its `updated_at` and so its hash, and the series restarts.

## The four AC13 checks

**Frozen.** The verdict logic (`scripts/qua/ac13.py`) was frozen on 2026-12-29, before any night was run, at the
owner's instruction that the acceptance criteria do not change after night results are seen. The owner's variant-A
decision (2026-12-29, before the first observation) changed it once, to judge all runs of the selected schedule in the
window together. Two fixes found in independent review followed before any night result existed, both stricter:
check 3 missed the `timeout:` and `context already done` forms of a counters deadline, and check 1 treated a run whose
scan-end rows were dropped for missing data as "fewer than 2 usable scans" instead of unknown. The frozen hash is
**sha256 `<sha256 of ac13.py at the re-freeze commit>`**, which every summary prints. The logic changed after the
2026-12-29 independent review, before any night was observed, and must be re-frozen by the owner. A later change needs a new owner decision and is never applied to a night already
evaluated. The thresholds, the overlap proof and the interrupted query are unchanged by variant A; what changed is
which runs are judged and how the four checks combine them (below).

For the re-freeze: these evidence-completeness guards are new since the last frozen version (sha256 `35a9f5da…`).
Each can only withhold a PASS; none changes a threshold or a criterion.

- The night number must match its window in the preflight's `schedule-window` lines (condition `night_window`).
- A slot's run is bound to the scheduler's line for that slot (above).
- An executed run's `actions.log` must be complete: present, not empty, every line readable, no size-cap marker, ending
  with a newline.
- Check 4 is INCONCLUSIVE when any reported counter is not a number.
- Check 3 needs at least one `server.log` line stamped inside the window.
- Check 3 needs a complete log collection period in `meta.json` (window start to 5 min past the last end).
- Check 1 treats a run without collected context hints and without usable scan ends as unknown, not `n/a`.
- Check 2 is INCONCLUSIVE when a run's `finished_at` is not after its `started_at`.
- With a slot `missing`, `skipped`, `unreadable` or `inconsistent`, checks 1, 2 and 4 are not shown as PASS.
- A slot's run whose two API answers (the run list and the run record) differ is `inconsistent`.

`collect-333.sh` computes them in `scripts/qua/ac13.py`; the method is part of the evidence and is printed in the
summary. Code facts are from the v0.8.9m tag `5f515ca4`.

1. **Overlap.** Owner Q1 (#333, 2026-12-29): the end-time rule was accepted only on conditions, which the v0.8.9m code
   (tag `5f515ca4`; line numbers below are at that tag) was checked against.
   - **(a) Minimum duration of a FILTERED scan: confirmed.** A dial counts as a timeout only when the dial itself timed
     out while the scan context was alive (server/asm_active.go lines 148-162); a refused, unreachable (ICMP) or other
     fast failure, and any cut by the scan or run context, is not a timeout and keeps the scan from ending FILTERED
     (`asmFilteredStop`, `:165-176`). The dial is one `net.Dialer{Timeout: 3 s}` per port to a literal address, with no
     retry (`:208-217`, `:555`); `asmConnectTimeout = 3 s` (`:70`) is overridable only by a test field
     (`asmRuntime.connectTimeout`, server/asm_agent.go line 178). So every FILTERED scan dialled for at least 3 s
     (a kernel `ETIMEDOUT` also counts as a timeout, but it comes only after SYN retransmissions: about 127 s by
     default, about 3 s at the minimum `net.ipv4.tcp_syn_retries` of 1). The proof below does not rely on this floor.
   - **(b) Delay from a scan's end to its `actions.log` time: not bounded.** The scan ends at asm_active.go line 599; then
     the asset buffer, the observations (database, 5 s budget, `:634`) and the scan-slot release (`:498`); then
     `asmCall` → `asmLog`, which waits for the run's ledger lock (asm_agent.go line 428), writes coverage to the database
     (`:444`, 5 s budget `asmWriteTimeout`, `:139`) and only then reads the clock for the line (`:454`). Calls waiting on
     the lock during a database stall are released together, so **serial scans can be logged in the same second**.
     End times from `actions.log` are therefore **indirect evidence only and never a PASS**.
   - **The proof the collector uses instead** needs no bound on the log delay. The exact end of a scan with open ports
     is `asm_observations.observed_at` of its `port_open` rows: the clock read at asm_active.go line 599, before the
     scan slot is released, joined to the call by `evidence_ref`. For a model call that is its tool use id, and the
     `scanned` count comes from its own `tool_result`. For a scan of the deterministic pipeline (the default, which
     starts the host scans together under the scan slot; server/asm_fingerprint.go) it is the work evidence, and the
     count is the run's whole port list when the call's `port_scan` coverage attempt with that evidence is `ok` or
     `empty` (every port completed a dial; the list length is the one `N` of the `scanned=x/N` lines). Each completed dial takes one token of the per-address bucket (`asm/limiter.go`: rate
     `rps_per_host` r, burst b = max(1, ceil(r))), so a scan that completed y dials dialled for at least
     D = (y − 2b) / r seconds (2b allows one reset of the run's limiter). Two scans whose intervals [E − D, E] intersect
     dialled at the same time. In serial mode the next scan starts only after the previous one returned, so
     E_j − E_i ≥ D_j and no pair can qualify, however the lines are logged (self-test
     `negative_serial_logged_same_second`). Only a hash of the call id, two instants and a count leave the database.
   - Limits: only scans with at least one open port have an exact end; a pipeline scan whose coverage is not `ok`
     or `empty` (FILTERED, cut) has no exact count and is left out; the QUA host's clock must not be stepped backwards
     during the night (a step back could fake an intersection).
   - Per run (scans of different runs are never paired):
   - PASS: at least one such pair.
   - FAIL: `parallel_scans` is 1 (from `asm_get_context`) or `ARTEX_ASM_PARALLEL_SCANS=1`: the scans ran serially.
   - INCONCLUSIVE: otherwise: no scan with open ports and an exact end, `rps_per_host` unknown, end times that do not
     prove overlap, or exact end times that show overlap while the run reports serial scans. Same-second FILTERED lines
     of `actions.log` are reported beside it as indirect evidence.
   - No other source gives a start time: `conversation_activities.created_at` of a `tool_use` is the request, not the
     start (calls wait for the scan slot); `tool_usage.ts` is taken at call entry, also before the slot; coverage rows,
     `assets.json` `last_seen` (rewritten at finalize) and the server log carry no per-scan start. The collector reads
     only existing rows; there are no extra scans and no change to the v0.8.9m binary.
   **Night rule (variant A):** FAIL if any run scanned serially. PASS only if at least one run proves overlap and every
   run with 2 or more usable scans (exact end and a positive duration floor) proves it. A run with fewer than 2 usable
   scans can neither prove nor disprove overlap and is shown as `n/a`; a run whose end times or `rps_per_host` are
   missing, any of whose scan-end rows was dropped (no scanned count, inconsistent instants, conflicting values), or
   whose context hints were not collected, blocks a PASS unless that run itself proves overlap. Otherwise INCONCLUSIVE.
   The summary shows, per run, up to three scans of the largest proven group, as S1..Sn with exact end times relative
   to the run start and their duration floor.
2. **Throughput.** The **executed scans** of all expected runs (`tool=asm_port_scan` lines with `scanned=x/y`:
   complete, FILTERED and cut scans; failed runs included) divided by the run time: the **union** of the runs'
   [`started_at`, `finished_at`] intervals, so time covered by two runs counts once and gaps between runs do not count.
   The raw `grep -c 'tool=asm_port_scan'`, which also counts refusals and calls that never started, the sum of the run
   lengths and the rate over the full night window are reported beside it, for information only.
   Target: **≥ 5 × 121 / 386 min × 60 = 94.04 scans per hour of run time**. Comparison with the historical
   measurement: the baseline is 121 port scans in 386 min of one run (#333), a rate per unit of run time; the night's
   rate is likewise per unit of run time, summed over its runs. INCONCLUSIVE if, for any run, the start or end is
   missing, `finished_at` is not after `started_at`, or `actions.log` is incomplete (missing, empty, with a line that
   cannot be read, ending in the server's size-cap marker, or ending inside a line: the server ends every line with a
   newline); also if there is no run time at all.
3. **Server log.** `docker compose logs --timestamps` of `artex` from the window start to 15 min after the later of
   the window end and the last run's end. Counters deadline errors must be **0** in the whole window; any line is
   FAIL. v0.8.9m logs a failed counters write as `[asm] run=N counters: <error>` (server/asm_agent.go line 474; also
   `pipeline counters`, `settle coverage counters`, `token counters`), and pgx v5 words a deadline as
   `context deadline exceeded`, `timeout: context deadline exceeded` (hit during a lock wait or a slow query) or
   `... context already done: ...`; all three count. Any other counters error in the window makes the check
   INCONCLUSIVE, never PASS. The count per run (`run=<id>`) and the number of `late tool result after` lines are reported. Zero
   only counts if the oldest retained line is no later than the window start (and the first run's start), the log was
   collected after the window end and the last run's end (Docker drops the oldest lines first, and a recreated
   container loses all of them), `server.log` itself has at least one line stamped inside the window, and the log
   collection period is complete (owner decision 2026-12-29): the collector records the period it asked Docker for in
   `meta.json` (`log_since`, `log_until`), and it must start no later than the window start (and the first run's
   start) and reach at least 5 min (`LOG_TAIL` = 300 s, owner decision M4) past the later of the window end and the
   last run's end, measured and manual runs alike (a manual run whose end is missing or unreadable leaves the period
   incomplete; G2 C1 on #811, owner decisions M1 and M4); the collection itself must be made at or after that point too, so a collector run too early never
   shortens the margin (late counters writes and the 10 s settle log after `finished_at`; the collector asks for 15 min). A
   period that is missing, unreadable or shorter makes the check INCONCLUSIVE, as does any other condition above not met. **Limit:** this does not show that the log reaches the end of the last run. A night whose slots all
   ran has the scheduler's line of every slot, so the log is shown up to the last slot's line; a log that ends after
   that line but before the last run ends is not detected, and neither is a gap inside it. v0.8.9m writes no line at
   the end of every run (`finishASMRun` and `asmAfterRun` log only errors), so none can be required.
   **Concurrency (owner decision M3).** The collector also reads, GET only, the run lists of the other schedules and
   keeps each run's id, status, start and end only (`other-runs.json`; no names, scope or schedule ids). A run of
   another schedule at the same time as a measured run, or a list that cannot be read in full, makes check 2
   INCONCLUSIVE. The summary carries only counts.
4. **Interrupted accounting, per run.** Each run's `counters.interrupted` (absent means 0) must equal the number of
   interrupted `tool_result` activities in that run's conversation; the night is FAIL if any run fails, and
   INCONCLUSIVE if any run lacks either number or has a reported counter that is not a number:
   ```sql
   SELECT count(*) FROM conversation_activities
    WHERE conversation_id = :cid AND kind = 'tool_result' AND is_error AND detail = 'tool execution interrupted';
   ```
   When the tool context ends, the agent harness answers every call that had not returned with a synthetic
   `tool_result` with `is_error` and the text `tool execution interrupted` (Norma `harness/streaming.go`), and ARTEX
   stores each one in `conversation_activities` (`agent/capture.go`). Checked against the v0.8.9m schema on a
   throwaway database with synthetic rows; it has not run on a QUA database. If `conversation_id` is null or the query
   fails: INCONCLUSIVE. Cross-check, not the second number: the `interrupted` lines of `actions.log`.

**The night's verdict** is PASS only when all four checks are PASS and none of these conditions is violated or
unknown: every expected run executed (table above); every executed run's `actions.log` is complete; no run `failed` or was `stopped`; the image after the night
carries the pinned digest; the artex container was not started after the night's first run began; this night's
preflight passed; the evaluated window is the one that report lists for this night number (`night N` = the Nth date of
the preflight's `--nights`, so a moved night needs all three dates there, in night order; a mismatch or a report
without the windows is unknown); the schedule and scope hashes equal night 1's. A violated condition makes the
night FAIL (the series restarts); an unknown one makes it INCONCLUSIVE. Missing data is never PASS.

## What gets posted on #333: one comment per night

`summary-333.md` covers the per-night checklist of #333 (comment of 2026-12-25 19:21), per run R1..Rn and for the
night: the night, the image digest, the number of expected runs and their slot offsets from the window start, each
run's state, end status, stop reason (only the values v0.8.9m writes; anything else reads `other`), the number of
unmatched runs per status, length and executed scans, the settings, the four checks with their numbers,
the counters (`interrupted`, `interrupted_not_started`, `filtered_hosts`, `active_probes`,
`tool_calls`), the `summary.md` lines, whether the ledger settled (`not_started` lines = `interrupted_not_started`),
the conditions and the sha256 of the evidence files.

It carries no target name, domain, address, host name, path or token, and no schedule id, run id, cron, window time
or zone: counts, durations, relative times, image digests, the code SHA, the logic sha256 and a hash of the scope.
The absolute times and ids stay in the private `ac13.json`. The raw evidence directory stays on the QUA host, or with the owner.
Not in the summary, to add by hand: whether a complete baseline exists; and, if the night did not end `complete`, the
number of hosts scanned out of the total in scope (mode C's `n`).

## Failure handling

- **No run started, or the host was down:** the expected runs are missing, so the night is INCONCLUSIVE and does not
  count. Post the reason; the owner decides whether the next night is still night N.
- **The run ended `partial`:** the night executed. It passes only if all four checks hold, like any other night; a
  `partial` end is neither a pass nor a failure by itself. Record the stop reason and the checks. It is input to #330
  and #340.
- **A check cannot be determined:** INCONCLUSIVE, with the reason. The night does not pass. The owner decides whether
  it counts toward the series.
- **Any check fails** (overlap absent, throughput under 94.04/h, a non-zero `context deadline exceeded`, or a counter
  mismatch): record it as FAIL with the numbers. Do not re-run the same night and do not change settings mid-series.
  The owner decides whether the series continues.
- **Image, configuration, schedule or scope changed** (a FAIL of `digest-series`, `config` or `schedule` in the
  preflight, or a violated condition in the summary): the series restarts at night 1 (`preflight-333.sh --night 1
  --new-series`).

## Cleanup

- Delete `qua-333-state/.auth` after each collection, and by hand if a night is aborted.
- Delete copies of `artifacts.zip` outside the QUA host once their sha256 is posted.
- Keep `qua-333-state/` until night 3 is posted: nights 2 and 3 compare with its baseline. Keep the backup from
  prerequisite 4 until the owner releases it. Nothing else is created on the host.

## After night 3

Post a summary on #333 with one row per night: PASS, FAIL, INCONCLUSIVE or NOT_RUN, with the reason for anything but
PASS. The series is complete only with three executed nights on the same digest and settings; NOT_RUN nights are not
counted. Never report the series, or a night, as passed unless every night it relies on is PASS. Then:
- **#330:** an operational resolution, either demonstrated nightly completion or the #340 baseline.
- **#340:** this is the AC13 input for the scope decision.
