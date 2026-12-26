# Runbook: #426 maximum-size import capacity on a320/B550

Status: prepared 2026-12-26, **not run**. It starts only after the owner confirms the window and access. This runbook
completes the #426 comment "quiet-host capacity runbook" (2026-12-25) for the a320 host. It does not change it.

## Fixed parameters (owner)

| Parameter | Value |
|---|---|
| Threshold | `asmImportTimeout` = **10 s**, unchanged (`server/asm_api_import.go`). |
| Measure | p95 **end to end** (normalize + map + ingest + commit), at 50 % and 100 % occupancy. Every timed-out sample is kept, and n is stated. |
| Verdict | PASS = p95 ≤ 10 s **and** zero timeouts. Anything else is FAIL with the measured gap, and goes to the owner as options (a)–(d) in #426. No alternative deadline, no lower cap, no tuning made only to fit the number. |
| Host | a320 (AMD Ryzen 5 5500, 12 threads, 31 GiB, NVMe, 79 GB free on `/` at the 2026-12-26 pre-check). |
| Unrelated workloads | **Not interrupted** (owner, 2026-12-26). The two `llama-server` processes and the `ioc-local-ci-postgres` and `freebsd-rag-qdrant-1` containers stay up. Their CPU and IO are sampled for the whole run and reported. |
| Window | 4–6 h that avoid the host's cron jobs (00/06/12/18:00, 04:30, 04:40, 05:00). For example 06:15–11:45 or 12:15–17:45 host time. The owner confirms the exact window. |

## Candidate SHA

Measure the code that ships:
- If the v0.9.0m RC is frozen when the window opens, use the **RC freeze SHA** from #559.
- Otherwise use the current `origin/main` SHA, and repeat on the RC SHA if any later merge touches `db/asm_api*`,
  `server/asm_api_import*` or migrations.

Record the SHA in every file. Results from one SHA are never evidence for another.

## Prerequisites (checked at the start, recorded in `env.txt`)

- SSH alias `a320`.
- Docker present. **No Go toolchain is installed on the host:** tests are compiled in a `golang` container and run
  there too.
- About 15 GB free disk.
- Pin cores with `lscpu -e`: PostgreSQL and the test binary on **distinct physical cores** (not hyperthread siblings),
  and both away from the cores the `llama-server` processes use, if they are pinned.

## Commands (on a320)

```sh
SHA=<candidate SHA>; W=$HOME/cap426-$SHA; mkdir -p $W && cd $W
git clone -q https://github.com/mkilijanek/ARTEX src && git -C src checkout -q $SHA
GOV=$(sed -n 's/^go //p' src/go.mod)       # 1.26.12 at the time of writing
( echo "sha=$SHA"; date -u; uname -a; lscpu; lscpu -e; free -g; df -h /; docker version --format '{{.Server.Version}}';
  uptime; docker ps --format '{{.Names}} {{.Status}}'; ps -eo pid,pcpu,pmem,comm --sort=-pcpu | head -15 ) > env.txt
# background-load sampler for the whole run (stopped in cleanup)
( while :; do date -u +%T; docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.BlockIO}}';
    ps -C llama-server -o pid,pcpu,rss --no-headers; cat /proc/loadavg; sleep 30; done ) > bg-load.txt 2>&1 &
echo $! > sampler.pid
docker network create cap426-net
docker run -d --name cap426-pg --network cap426-net --cpuset-cpus <PG_CORES> -e POSTGRES_PASSWORD=bench \
  -e POSTGRES_DB=cap426 postgres:16-alpine \
  -c shared_preload_libraries=pg_stat_statements -c pg_stat_statements.track=all -c track_io_timing=on
until docker exec cap426-pg pg_isready -U postgres -q; do sleep 1; done
docker exec cap426-pg psql -U postgres -c 'select version()' -c 'show all' > pg.txt
# build the two test binaries in a container, against the exact SHA
docker run --rm -v $W/src:/src -v $W:/out -w /src golang:$GOV \
  sh -c 'go test -c -o /out/db.test ./db/ && go test -c -o /out/server.test ./server/'
T() { uptime >> load.txt
      docker run --rm --network cap426-net --cpuset-cpus <TEST_CORES> -v $W:/w -w /w \
        -e ARTEX_PG_DSN='postgres://postgres:bench@cap426-pg:5432/cap426?sslmode=disable' -e ARTEX_API_CAPACITY=1 "$@"
      uptime >> load.txt; }
for sh in observation_424 specification_import; do for lv in 50 100; do
  T -e ARTEX_API_CAPACITY_SHAPE=$sh -e ARTEX_API_CAPACITY_LEVEL=$lv -e ARTEX_API_CAPACITY_PHASES_OUT=/w/phases-$sh-$lv.json \
    golang:$GOV ./db.test -test.run 'TestAPIInventoryCapacityIngestPhases$' -test.v -test.count=1 -test.timeout 180m 2>&1 | tee db-$sh-$lv.log
done; done
for lv in 50 100; do
  T -e ARTEX_API_CAPACITY_LEVEL=$lv -e ARTEX_API_CAPACITY_IMPORT_OUT=/w/import-e2e-$lv.json \
    golang:$GOV ./server.test -test.run 'TestOfflineImportCapacityMaxSize$' -test.v -test.count=1 -test.timeout 180m 2>&1 | tee e2e-$lv.log
done
docker exec cap426-pg psql -U postgres -d cap426 -c 'select query, calls, mean_exec_time, total_exec_time from pg_stat_statements order by total_exec_time desc limit 20' > pgss.txt
sha256sum *.json *.log *.txt > SHA256SUMS
```

The binaries run in a `golang:$GOV` container because the host has no Go. The test binary needs no Go toolchain at
run time; the image only gives it a libc and the network to PostgreSQL. Check the shape names `observation_424` and
`specification_import` against `apiCapShapes` at the candidate SHA before starting.

## Evidence to post on #426

- `env.txt`, `pg.txt`, the core assignment, `load.txt`, and a summary of `bg-load.txt` (max and mean CPU of each
  background service during each test).
- Each run's `--- PASS` / `FAIL` / `SKIP` line and its wall time. **A SKIP means `ARTEX_API_CAPACITY` was not seen. It
  is not a pass; rerun the cell.**
- From `import-e2e-{50,100}.json`, for first insert, re-observation and replay:
  - n;
  - p50, p95 and max;
  - **timeouts / n**;
  - normalize and mapping times.
- From `phases-*.json`: p50 and p95 per phase, WAL per ingest, checkpoint deltas, and the first two fill times (the
  5022 spike check).
- The SHA256SUMS. Attach the JSON files, or give their hashes if they are too large.
- The verdict against 10 s.

## Failure handling

- **A test FAILs or hits its 180 m timeout:** keep it and report it as is. **Do not selectively re-run cells.**
- **A background service goes busy** (sustained > 1 core, or IO spikes visible in `bg-load.txt`): mark the affected
  cells "contended" with the timestamps. They are reported, not discarded. The owner decides on a repeat window.
- **The host becomes unavailable mid-run:** stop, clean up, report a partial result as NOT_RUN for the missing cells.
- **The window ends before all six cells are done:** stop at the end of the current cell. The rest are NOT_RUN.

## Cleanup (always, including after a failure)

```sh
kill $(cat $W/sampler.pid)
docker rm -f cap426-pg; docker network rm cap426-net
docker image rm golang:$GOV postgres:16-alpine 2>/dev/null   # only if they were not present before (see env.txt)
# copy the evidence off the host, verify SHA256SUMS, then:
rm -rf $W
```

Nothing else on the host is touched. Cron, services and other containers stay as they were.
