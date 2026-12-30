# Runbook: #426 maximum-size import capacity on a320/B550

Status: prepared 2026-12-26. **Run once on 2026-12-28 on main `4dfe3405`: FAIL at 50 % and at 100 %** (#426
issuecomment-8162280395). The 10 s deadline censors the tail, so the true latency above 10 s was not measured.
**Owner decision of 2026-12-29, variant (a), merged as #801 (`da70e860`):** an import whose mapped revision has at
least 15,500 rows gets a 30 s deadline, every other import keeps 10 s, for offline and discovery imports alike; network
timeouts and the ASM run budget are unchanged. The 15,500-row threshold is confirmed by owner decision after window A
(2026-12-29); window B (50 %) is done (#426 issuecomment-8207937144): on `da70e860`, a320, per-class C4 PASS at 100 % and at 50 %, 0 timeouts. 100 %: large (62,000 rows) p95 end-to-end 18.6 s, max over all imports of the set 21.5 s; standard boundary (15,469 rows) p95 end-to-end 4.1 s; 50 %: large p95 end-to-end 16.1 s, max over all imports of the set 18.6 s; standard p95 end-to-end 3.6 s. Thinnest margin: one shrink import at 50 % took 8.98 s against the 10 s deadline. NOT_RUN: the 15,500-row large-class minimum on its own, and discovery as a separate entry point. Atomic rollback was not exercised in this run. The gate on main measures the largest import of each class against its class
deadline (`docs/perf/api-inventory-ingest-426.md`); before the next run, check the commands below against that gate
(retention fill, `ARTEX_API_CAPACITY_REOBS`, the owner's >= 300 worst-case samples). The start condition below is
unchanged: nothing runs until the owner confirms host availability and access. The cleanup below now also removes the PostgreSQL data volume
(review finding C1: `docker rm -f` alone leaves the anonymous volume behind). This runbook completes the #426 comment "quiet-host capacity runbook"
(2026-12-25) for the a320 host. It does not change it.

## Start condition (owner, all three, recorded on #426 before anything runs)

1. **Host availability and window:** a320/B550 is available for the stated 4–6 h window.
2. **Access:** how the host is reached (the SSH alias `a320` and user), or that the owner runs the runbook and posts the
   output.
3. **Permission to change the host for the run:** create and remove the network `cap426-net`, the containers
   `cap426-pg` and the test containers, pull `postgres:16-alpine` and `golang:<version>` if they are not present, and
   let the build container download the Go modules of the SHA from the network (the Go module proxy) into `$W/.gomod`.

Without all three, nothing on a320 is started, pulled or created.

**No fallback.** If a320 is unavailable or not confirmed, the measurement is **NOT_RUN** and #426 stays a release
blocker. A run on GitHub-hosted runners, this development host, another shared host or any other machine is not
equivalent to the dedicated host and is never #426 evidence; at most it is diagnostic and labelled as such.

## Fixed parameters (owner, except where marked)

| Parameter | Value |
|---|---|
| Threshold | Since #801: `asmImportTimeout` = **10 s** below `asmImportLargeRows` = 15,500 mapped rows, `asmImportLargeTimeout` = **30 s** from 15,500 rows (`server/asm_api_import.go`). The run of 2026-12-28 measured against 10 s only. |
| Measure | p95 **end to end** (normalize + map + ingest + commit), at 50 % and 100 % occupancy. Every timed-out sample is kept, and n is stated. |
| Verdict | **Per import class (owner decision of 2026-12-29, #426), whatever the document's source:** standard (< 15,500 mapped rows) p95 ≤ 10 s and 0 timed-out samples; large (≥ 15,500 mapped rows) p95 ≤ 30 s and 0 timed-out samples; both must hold at 50 % and at 100 % occupancy. Before that, **owner decision C4, option 1 (2026-12-28, #426):** PASS requires **both** p95 ≤ the deadline (10 s at the time; since #801 the class deadline) **and** zero timed-out samples, applied **independently at 50 % and at 100 % occupancy**. Each occupancy level gets its own verdict; both must PASS. A timed-out sample is any sample over the deadline: the end-to-end timeouts (`end_to_end_timeouts`) and the timed-out phase runs (`phase_run_timeouts`) of first insert, re-observation and replay. Slow samples are never excluded, and the import deadline is not raised. Anything that is not PASS is FAIL with the measured gap, and goes to the owner as options (a)–(d) in #426. No alternative deadline, no lower cap, no tuning made only to fit the number. |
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

- The three owner confirmations of the start condition, linked in `env.txt`.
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
# images and networks present before the run: cleanup removes only what this run added
docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | sort > images-before.txt
docker network ls --format '{{.Name}}' | sort > networks-before.txt
docker volume ls -q | sort > volumes-before.txt
# the throwaway database password stays off every command line: an env file, mode 0600
umask 077
PGPW=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
printf 'POSTGRES_PASSWORD=%s\n' "$PGPW" > pg.env
printf 'ARTEX_PG_DSN=postgres://postgres:%s@cap426-pg:5432/cap426?sslmode=disable\n' "$PGPW" > test.env; unset PGPW
# background-load sampler for the whole run (stopped in cleanup)
( while :; do date -u +%T; docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.BlockIO}}';
    ps -C llama-server -o pid,pcpu,rss --no-headers; cat /proc/loadavg; sleep 30; done ) > bg-load.txt 2>&1 &
echo $! > sampler.pid
docker network create cap426-net
docker run -d --name cap426-pg --network cap426-net --cpuset-cpus <PG_CORES> --env-file pg.env \
  -e POSTGRES_DB=cap426 postgres:16-alpine \
  -c shared_preload_libraries=pg_stat_statements -c pg_stat_statements.track=all -c track_io_timing=on
until docker exec cap426-pg pg_isready -U postgres -q; do sleep 1; done
docker exec cap426-pg psql -U postgres -d cap426 -c 'CREATE EXTENSION IF NOT EXISTS pg_stat_statements'
docker exec cap426-pg psql -U postgres -c 'select version()' -c 'show all' > pg.txt
# build the two test binaries in a container, against the exact SHA, as the invoking user so that cleanup can remove
# every file ($W is not root-owned); -modcacherw keeps the module cache removable with rm -rf
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/out -e GOCACHE=/out/.gocache -e GOMODCACHE=/out/.gomod \
  -e GOFLAGS=-modcacherw -v $W/src:/src -v $W:/out -w /src golang:$GOV \
  sh -c 'go test -c -o /out/db.test ./db/ && go test -c -o /out/server.test ./server/'
T() { uptime >> load.txt
      docker run --rm --user "$(id -u):$(id -g)" -e HOME=/w --network cap426-net --cpuset-cpus <TEST_CORES> -v $W:/w -w /w \
        --env-file $W/test.env -e ARTEX_API_CAPACITY=1 "$@"
      uptime >> load.txt; }
for sh in observation_424 specification_import; do for lv in 50 100; do
  T -e ARTEX_API_CAPACITY_SHAPE=$sh -e ARTEX_API_CAPACITY_LEVEL=$lv -e ARTEX_API_CAPACITY_PHASES_OUT=/w/phases-$sh-$lv.json \
    golang:$GOV ./db.test -test.run 'TestAPIInventoryCapacityIngestPhases$' -test.v -test.count=1 -test.timeout 180m 2>&1 | tee db-$sh-$lv.log
done; done
for lv in 50 100; do
  T -e ARTEX_API_CAPACITY_LEVEL=$lv -e ARTEX_API_CAPACITY_IMPORT_OUT=/w/import-e2e-$lv.json \
    golang:$GOV ./server.test -test.run 'TestOfflineImportCapacityMaxSize$' -test.v -test.count=1 -test.timeout 180m 2>&1 | tee e2e-$lv.log
done
# pg_stat_statements is cluster-wide: the tests run in their own databases, so name the database of every row
docker exec cap426-pg psql -U postgres -d cap426 -c 'select d.datname, s.dbid, s.query, s.calls, s.mean_exec_time, s.total_exec_time from pg_stat_statements s join pg_database d on d.oid = s.dbid order by s.total_exec_time desc limit 20' > pgss.txt
sha256sum *.json *.log *.txt > SHA256SUMS                      # pg.env and test.env are not evidence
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
- **Per occupancy level (50 % and 100 %), separately:** sample counts (n per sample set), p95, every timed-out
  sample (which set, its duration and its index), other errors, and the verdict: PASS only if p95 ≤ the class deadline (10 s or 30 s, see Threshold) **and** the
  timed-out count is 0.
- **Atomic-failure behaviour** for every timed-out or failed import: a refused import must leave no partial state (no
  import source, operation or parameter rows of that import). The capacity tests at `a5d302c5` count timeouts but do
  not check this themselves; if any sample times out or fails, record the rows of that import before cleanup, or
  report the atomicity as **NOT_VERIFIED** for that sample. It is never assumed from the transaction code.
- **Host contention:** `bg-load.txt` per cell (max and mean CPU and IO of each background service), and every cell
  marked "contended" with its timestamps.
- The overall verdict: PASS only if both occupancy levels PASS.

## Failure handling

- **A test FAILs or hits its 180 m timeout:** keep it and report it as is. **Do not selectively re-run cells.**
- **A background service goes busy** (sustained > 1 core, or IO spikes visible in `bg-load.txt`): mark the affected
  cells "contended" with the timestamps. They are reported, not discarded, and their samples count toward the verdict. The owner decides on a repeat window.
- **The host becomes unavailable mid-run:** stop, clean up, report a partial result as NOT_RUN for the missing cells.
- **a320 is not available or not confirmed:** NOT_RUN, blocker on #426. No substitute host (see "No fallback").
- **The window ends before all six cells are done:** stop at the end of the current cell. The rest are NOT_RUN.

## Cleanup (always, including after a failure)

```sh
kill $(cat $W/sampler.pid)
# -v also removes cap426-pg's anonymous data volume (the postgres image declares VOLUME /var/lib/postgresql/data);
# without it, `docker rm -f` leaves that volume behind
docker rm -f -v cap426-pg; docker network rm cap426-net
rm -f $W/pg.env $W/test.env
# remove only the images this run pulled: compare with images-before.txt
docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | sort > $W/images-after.txt
comm -13 $W/images-before.txt $W/images-after.txt | cut -d' ' -f1 | xargs -r docker image rm
docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | sort | diff $W/images-before.txt - && echo "images as before"
docker network ls --format '{{.Name}}' | sort | diff $W/networks-before.txt - && echo "networks as before"
# any volume left that was not there before was created by this run (remove only those, then check again)
docker volume ls -q | sort > $W/volumes-after.txt
comm -13 $W/volumes-before.txt $W/volumes-after.txt | xargs -r docker volume rm
docker volume ls -q | sort | diff $W/volumes-before.txt - && echo "volumes as before"
# copy the evidence off the host, verify SHA256SUMS, then:
rm -rf $W
```

Nothing else on the host is touched. Cron, services and other containers stay as they were.
