# Runbook: #333 AC13, three QUA field nights on v0.8.9m

Status: prepared 2026-12-26, **not run**. Nobody starts this until the owner confirms the QUA host, the window and
the authorized scope. Coding agents never start field runs.

## Decisions this runbook follows

| Decision | Source |
|---|---|
| Three real field nights on the released **v0.8.9m**. No compression, no substitution, no shortened observation. | Owner, #333, 2026-12-26 |
| If night 1 has not started by **2026-12-29**, the #340 scope decision is taken on 2026-12-29. | Owner, #333, 2026-12-26 |
| QUA evidence and synthetic CI evidence are kept separate. A night that did not complete is reported as such, never as a pass. | #559 Gate 0 |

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
4. A backup before the first night, if this is an existing installation. The database runs inside the compose stack:
   ```sh
   set -a; . ./.env; set +a
   docker compose exec -T -e PGPASSWORD="$POSTGRES_PASSWORD" postgres \
     pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" | gzip > qua-pre-night1-$(date -u +%Y%m%dT%H%MZ).sql.gz
   ```
5. The settings stay fixed for all three nights:
   - `ARTEX_ASM_PARALLEL_SCANS` and `ARTEX_ASM_FILTERED_PROBE` (unset means the default);
   - the schedule's `limits` (`rps_global`, `rps_per_host`, `max_conns_per_host`).

   Changing any of them restarts the count.

## Per night: commands

Use the same shell on the QUA host. Use a token from an **admin** login, and never paste the token anywhere.

```sh
N=1                                   # night number 1..3
E=qua-night-$N; mkdir -p $E
read -rsp 'admin password: ' PW; echo
TOKEN=$(curl -fsS -X POST http://127.0.0.1:8787/api/auth/login -H 'Content-Type: application/json' \
  --data-binary @- <<<"{\"username\":\"admin\",\"password\":\"$PW\"}" | jq -r .token); unset PW
A=(-fsS -H "Authorization: Bearer $TOKEN")
SID=<schedule id>
# before the window
( date -u; docker compose ps; docker compose images; uptime; free -g ) > $E/env-before.txt
curl "${A[@]}" http://127.0.0.1:8787/api/asm/schedules/$SID | jq '{window_start,window_end,timezone,limits,retention_runs,enabled}' > $E/schedule.json   # scope deliberately not exported
docker compose exec artex env | grep -E '^ARTEX_ASM_(PARALLEL_SCANS|FILTERED_PROBE)=' > $E/asm-env.txt || true
# after the window has closed and the run has finished
curl "${A[@]}" http://127.0.0.1:8787/api/asm/schedules/$SID/runs | jq 'max_by(.id)' > $E/run.json   # newest run; check its start lies in tonight's window
RID=$(jq -r .id $E/run.json)
curl "${A[@]}" http://127.0.0.1:8787/api/asm/runs/$RID > $E/run-full.json
curl "${A[@]}" -o $E/artifacts.zip http://127.0.0.1:8787/api/asm/runs/$RID/artifacts.zip
unzip -o -q $E/artifacts.zip -d $E/artifacts
docker compose logs --since <window start, RFC3339> --until <run end + 15 min> artex > $E/server.log
sha256sum $E/artifacts.zip $E/server.log > $E/SHA256SUMS
unset TOKEN
```

## The four AC13 checks

Each is computed from the files above. The method is part of the evidence.

1. **Overlap.** Show `tool=asm_port_scan` lines in `artifacts/actions.log` that overlap in time. An `actions.log` line
   is `<RFC3339 end time> tool=<name> <outcome>`. Use the duration the outcome reports to derive each scan's start. If
   the outcome carries no duration, report "overlap not determinable from actions.log". Then give `parallel_scans` (from
   `asm_get_context` in the run's conversation) and the throughput. Do not infer overlap from throughput alone.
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
4. **Interrupted accounting.** The `interrupted` counter in `run-full.json` must equal the number of interrupted
   `tool_result` activities in the run's conversation. Give both numbers.
   ```sh
   grep -c ' interrupted ' $E/artifacts/actions.log
   ```
   This line count is a cross-check, not the second number.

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

- **The run did not start, or the host was down:** the night does not count. Post the reason, and the next night is
  still night N.
- **The run ended `partial`:** this is **not** a failure of the night. Record the reason and the checks. It is input to
  #330 and #340.
- **Any check fails** (overlap absent, throughput under 94/h, a non-zero `context deadline exceeded`, or a counter
  mismatch): record it as FAIL with the numbers. Do not re-run the same night and do not change settings mid-series.
  The owner decides whether the series continues.
- **Image or settings changed:** the series restarts at night 1.

## Cleanup

- Delete `$E/artifacts.zip` copies outside the QUA host once their sha256 is posted.
- Unset `TOKEN` (the script does). Nothing else is created on the host. The backup from prerequisite 4 is kept until
  the owner releases it.

## After night 3

Post a summary on #333 with a PASS/FAIL table per night. Then:
- **#330:** an operational resolution, either demonstrated nightly completion or the #340 baseline.
- **#340:** this is the AC13 input for the scope decision.
