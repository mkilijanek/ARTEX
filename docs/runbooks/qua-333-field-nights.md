# Runbook: #333 AC13, three QUA field nights on v0.8.9m

Status: prepared 2026-12-26, **not run**. Nobody starts this until the owner confirms the QUA host, the window and
the authorized scope. Coding agents never start field runs.

## Decisions this runbook follows

| Decision | Source |
|---|---|
| Three real field nights on the released **v0.8.9m**. No compression, no substitution, no shortened observation. | Owner, #333, 2026-12-26 |
| If night 1 has not started by **2026-12-29**, the #340 scope decision is taken on 2026-12-29. | Owner, #333, 2026-12-26 |
| QUA evidence and synthetic CI evidence are kept separate. A night that did not complete is reported as such, never as a pass. | #559 Gate 0 |
| A night passes only if all four AC13 checks hold. | #333, AC13 checklist (2026-12-25) |

**Only field runs on the QUA host count.** CI jobs, GitHub-hosted runners, synthetic or replayed runs, local test
runs and runs on any other host never substitute for a night, whatever their result.

## Verdicts

Each check and each night gets exactly one of these:

| Verdict | Meaning |
|---|---|
| PASS | The check was computed from this night's evidence and holds. A night is PASS only if all four checks are PASS. |
| FAIL | The check was computed and does not hold. A night with any FAIL is FAIL. |
| INCONCLUSIVE | The check could not be determined from the evidence (a missing file, a value the artifacts do not carry). **INCONCLUSIVE is not PASS**: a night with an INCONCLUSIVE check and no FAIL is INCONCLUSIVE and does not pass. |
| NOT_RUN | The run did not execute in the window (not started, host down, run aborted before its window). The night does not count. |

A run that ended `partial` executed: it is judged by its four checks like any other night (PASS only if all four
hold). `partial` alone is neither a pass nor a failure.

## Candidate

- Release v0.8.9m: https://github.com/mkilijanek/ARTEX/releases/tag/v0.8.9m. Tag commit
  `5f515ca41af5c6020ef0a7cb663b8b66b3e56e95`.
- Image: `ghcr.io/mkilijanek/artex:v0.8.9m`, **pinned by digest** for all three nights. Record the digest once:
  ```sh
  docker buildx imagetools inspect ghcr.io/mkilijanek/artex:v0.8.9m | grep -m1 Digest
  ```
  All three nights must run the same digest. A digest change restarts the count.

## Prerequisites (owner)

1. A QUA host, with a deployment from `example-deployment/` of the v0.8.9m tag. Pin it by digest:
   `.env` has `ARTEX_VERSION=v0.8.9m` and `ARTEX_IMAGE_DIGEST=sha256:...`, plus
   `COMPOSE_FILE=docker-compose.yml:docker-compose.digest.yml`.
2. The **authorized scope**: the ASM schedule with its targets, exclusions and window. Its targets, domains and
   addresses never go into GitHub.
3. Tool isolation reads `enforced`:
   ```sh
   docker compose logs artex | grep "\[isolation\] status="
   ```
4. A backup before the first night, if this is an existing installation. The database runs inside the compose stack.
   The password goes to the container as an environment variable named on the command line, never as a value on it:
   ```sh
   umask 077
   set -a; . ./.env; set +a
   set -o pipefail
   PGPASSWORD="$POSTGRES_PASSWORD" docker compose exec -T -e PGPASSWORD postgres \
     pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" | gzip > qua-pre-night1-$(date -u +%Y%m%dT%H%MZ).sql.gz
   ```
5. The settings stay fixed for all three nights:
   - `ARTEX_ASM_PARALLEL_SCANS` and `ARTEX_ASM_FILTERED_PROBE` (unset means the default);
   - the schedule's `limits` (`rps_global`, `rps_per_host`, `max_conns_per_host`).

   Changing any of them restarts the count.

## Per night: commands

Use the same shell on the QUA host. Use a token from an **admin** login, and never paste the token anywhere. No
secret goes on a command line: the password is read from the terminal, the token reaches `curl` through a mode-0600
header file (`-H @file`), and the database password through the environment.

```sh
umask 077
N=1                                   # night number 1..3
E=qua-night-$N; mkdir -p $E
PINNED=sha256:...                     # the digest recorded once under "Candidate"
read -rsp 'admin password: ' PW; echo
TOKEN=$(curl -fsS -X POST http://127.0.0.1:8787/api/auth/login -H 'Content-Type: application/json' \
  --data-binary @- <<<"{\"username\":\"admin\",\"password\":\"$PW\"}" | jq -r .token); unset PW
printf 'Authorization: Bearer %s\n' "$TOKEN" > $E/.auth; unset TOKEN     # printf is a shell builtin: no argv
A=(-fsS -H @$E/.auth)
SID=<schedule id>
# before the window
( date -u; docker compose ps; docker compose images; uptime; free -g ) > $E/env-before.txt
# prove the image of the running artex container: its repo digest must be the pinned one
IMG=$(docker inspect --format '{{.Image}}' "$(docker compose ps -q artex)")
docker image inspect --format '{{join .RepoDigests "\n"}}' "$IMG" | tee $E/image-digest-before.txt
grep -q "@$PINNED\$" $E/image-digest-before.txt && echo 'digest ok' || echo 'DIGEST MISMATCH: the series restarts'
curl "${A[@]}" http://127.0.0.1:8787/api/asm/schedules/$SID | jq '{window_start,window_end,timezone,limits,retention_runs,enabled}' > $E/schedule.json   # scope deliberately not exported
docker compose exec artex env | grep -E '^ARTEX_ASM_(PARALLEL_SCANS|FILTERED_PROBE)=' > $E/asm-env.txt || true
# after the window has closed and the run has finished
curl "${A[@]}" http://127.0.0.1:8787/api/asm/schedules/$SID/runs | jq 'max_by(.id)' > $E/run.json   # newest run; check its start lies in tonight's window
RID=$(jq -r .id $E/run.json)
curl "${A[@]}" http://127.0.0.1:8787/api/asm/runs/$RID > $E/run-full.json   # {"run": {...}, "artifacts": [...]}
jq '.run | {id, status, stop_reason, started_at, finished_at, conversation_id, counters}' $E/run-full.json > $E/run-summary.json
curl "${A[@]}" -o $E/artifacts.zip http://127.0.0.1:8787/api/asm/runs/$RID/artifacts.zip
unzip -o -q $E/artifacts.zip -d $E/artifacts
docker compose logs --since <window start, RFC3339> --until <run end + 15 min> artex > $E/server.log
# the image after the run: the same digest must have run the whole night
IMG=$(docker inspect --format '{{.Image}}' "$(docker compose ps -q artex)")
docker image inspect --format '{{join .RepoDigests "\n"}}' "$IMG" > $E/image-digest-after.txt
docker compose ps --format '{{.Name}} {{.Status}}' artex >> $E/image-digest-after.txt   # a restart during the night shows here
grep -q "@$PINNED\$" $E/image-digest-after.txt && echo 'digest ok' || echo 'DIGEST MISMATCH: the series restarts'
# check 4, second number: interrupted tool results in the run's conversation (see "The four AC13 checks")
CID=$(jq -r '.run.conversation_id // empty' $E/run-full.json)
set -a; . ./.env; set +a
[ -n "$CID" ] && PGPASSWORD="$POSTGRES_PASSWORD" docker compose exec -T -e PGPASSWORD postgres \
  psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v cid="$CID" > $E/interrupted-results.txt <<'SQL'
SELECT tool, count(*) AS interrupted_results
  FROM conversation_activities
 WHERE conversation_id = :cid AND kind = 'tool_result' AND is_error
   AND detail = 'tool execution interrupted'
 GROUP BY ROLLUP (tool) ORDER BY tool NULLS LAST;
SQL
sha256sum $E/artifacts.zip $E/server.log $E/run-full.json $E/image-digest-*.txt $E/interrupted-results.txt > $E/SHA256SUMS
rm -f $E/.auth
```

## The four AC13 checks

Each is computed from the files above. The method is part of the evidence.

1. **Overlap.** Show `tool=asm_port_scan` lines in `artifacts/actions.log` that overlap in time. An `actions.log` line
   is `<RFC3339 end time> tool=<name> <outcome>`. Use the duration the outcome reports to derive each scan's start. If
   the outcome carries no duration, report "overlap not determinable from actions.log". Then give `parallel_scans` (from
   `asm_get_context` in the run's conversation) and the throughput. Do not infer overlap from throughput alone: a
   night whose overlap is not determinable gets **INCONCLUSIVE** for check 1, not PASS.
2. **Throughput.**
   ```sh
   grep -c 'tool=asm_port_scan' $E/artifacts/actions.log
   ```
   Divide by the minutes between the first and last port-scan line. Count every scan, including those that ended
   `stopped=FILTERED`. Target: **≥ 5 × 121 / 386 min ≈ 94 scans per hour**.
3. **Server log.** Both counts must be reported; the first must be **0**:
   ```sh
   grep -c 'counters: context deadline exceeded' $E/server.log
   grep -c 'late tool result after' $E/server.log
   ```
4. **Interrupted accounting.** The `interrupted` counter must equal the number of interrupted `tool_result`
   activities in the run's conversation. Give both numbers.
   - First number: `jq '.run.counters.interrupted // 0' $E/run-full.json`.
   - Second number: the total row (empty `tool`) of `$E/interrupted-results.txt`. When the tool context ends, the
     agent harness answers every call that had not returned with a synthetic `tool_result` with `is_error` and the
     text `tool execution interrupted` (Norma `harness/streaming.go`), and ARTEX stores each one in
     `conversation_activities` (`kind = 'tool_result'`, `is_error`, `detail` = that text; `agent/capture.go`). The
     query counts exactly those rows of the run's conversation (`conversation_id` from `run-full.json`), per tool and
     in total. Checked against the v0.8.9m schema (`db/schema.sql`, `conversation_activities`) on a throwaway
     database with synthetic rows; it has not run on a QUA database.
   - If `conversation_id` is null or the query fails, check 4 is **INCONCLUSIVE**.
   - Cross-check only, not the second number: `grep -c ' interrupted ' $E/artifacts/actions.log`.

## What gets posted on #333: one comment per night

Use the per-night checklist in #333 (comment of 2026-12-25 19:21). It needs:
- the night number, the run id, the image digest, the window, and the actual start and end;
- the settings;
- the four checks with their numbers;
- the end status (`complete`, or `partial` with its reason);
- the interrupted and never-started counts;
- whether the baseline is consistent;
- the sha256 of the evidence files.

Redact target names, domains and addresses. Counts, timestamps and run ids are enough. The raw evidence directory
stays on the QUA host, or with the owner.

## Failure handling

- **The run did not start, or the host was down:** NOT_RUN; the night does not count. Post the reason, and the next
  night is still night N.
- **The run ended `partial`:** the night executed. It passes only if all four checks hold, like any other night; a
  `partial` end is neither a pass nor a failure by itself. Record the stop reason and the checks. It is input to #330
  and #340.
- **A check cannot be determined:** INCONCLUSIVE, with the reason. The night does not pass. The owner decides whether
  it counts toward the series.
- **Any check fails** (overlap absent, throughput under 94/h, a non-zero `context deadline exceeded`, or a counter
  mismatch): record it as FAIL with the numbers. Do not re-run the same night and do not change settings mid-series.
  The owner decides whether the series continues.
- **Image or settings changed** (`DIGEST MISMATCH`, a different `asm-env.txt` or `schedule.json` `limits`): the
  series restarts at night 1.

## Cleanup

- Delete `$E/artifacts.zip` copies outside the QUA host once their sha256 is posted.
- The script deletes the header file `$E/.auth` and keeps the token in a shell variable only until it is written there
  (`curl -H @file` needs curl 7.55 or later). If a night is aborted, delete
  `$E/.auth` by hand. Nothing else is created on the host. The backup from prerequisite 4 is kept until
  the owner releases it.

## After night 3

Post a summary on #333 with one row per night: PASS, FAIL, INCONCLUSIVE or NOT_RUN, with the reason for anything but
PASS. The series is complete only with three executed nights on the same digest and settings; NOT_RUN nights are not
counted. Never report the series, or a night, as passed unless every night it relies on is PASS. Then:
- **#330:** an operational resolution, either demonstrated nightly completion or the #340 baseline.
- **#340:** this is the AC13 input for the scope decision.
