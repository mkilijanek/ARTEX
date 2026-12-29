# API inventory storage: measured capacity at 1/10/50/100 % of its limits

Scope: the schedule-scoped API inventory and revision ledger (migration 5012, `db/asm_api_inventory.go`, issues #320/#328),
measured against the ceilings of #314. Measurements only. Nothing in production code was changed.

- Benchmark: `db/asm_api_inventory_capacity_test.go`, with `TestAPIInventoryCapacity` and `TestAPIInventoryCapacityPruneSteadyState`. It is opt-in (`ARTEX_API_CAPACITY=1`) and skips in the default run.
- Raw results: `docs/perf/api-inventory-capacity.json` and `docs/perf/api-inventory-capacity-prune.json`, written by the tests.

Every number in the tables is **MEASURED** unless it is marked *estimate* or *inference*.

## Environment

| item | value |
|---|---|
| host | Intel Xeon E5-1650 v2 @ 3.50GHz, 1 socket, `nproc` = 12 (6 cores x 2 threads), 94 GiB RAM, docker data on a local 900 GB volume (`/opt/data`) |
| PostgreSQL | 16.16 (Debian), `postgres:16` container `artex-agentB-pg`, throwaway; no container memory/CPU limits (`Memory=0`, `NanoCpus=0`), shm 64 MiB |
| PG settings | defaults: `shared_buffers` 128MB, `work_mem` 4MB, `effective_cache_size` 4GB, `max_wal_size` 1GB, `fsync` on, `synchronous_commit` on; plus `shared_preload_libraries=pg_stat_statements`, `pg_stat_statements.track=all` |
| Go | go1.26.11, test binary built with `go test -c`, base commit `1cddb84e` (origin/main) |
| shared machine | **Other agents' workloads ran on the same host during the whole run**, including other PostgreSQL 16 containers (`artex-agentA-pg`, `artex-agentC-pg`, `artex-coord-pg`, ...). Load average (1/5/15 min): **4.14/4.28/4.63 at start, 6.07/5.81/5.68 at end**. The table under Memory gives the load per level. Latency tails (p95/max) are inflated by this contention to an unknown degree. |
| vacuum | No manual VACUUM/ANALYZE. Autovacuum ran normally. `pg_stat_user_tables` per level is in the raw JSON. |

Exact commands. `$S` is the agent's scratch directory; the uptime files recorded the load before and after.

```sh
docker run -d --name artex-agentB-pg -e POSTGRES_PASSWORD=bench -e POSTGRES_DB=artexb_db -p 127.0.0.1:55492:5432 postgres:16 \
  -c shared_preload_libraries=pg_stat_statements -c pg_stat_statements.track=all
cd db && go test -c -o $S/db.test .
uptime > $S/agentB-uptime-before.txt
ARTEX_PG_DSN='postgres://postgres:bench@127.0.0.1:55492/artexb_db?sslmode=disable' ARTEX_API_CAPACITY=1 \
  ARTEX_API_CAPACITY_OUT=$S/agentB-api-capacity.json \
  /usr/bin/time -v $S/db.test -test.run 'TestAPIInventoryCapacity$' -test.v -test.count=1 -test.timeout 120m > $S/agentB-capacity-run.log 2>&1
uptime > $S/agentB-uptime-after.txt
# second, shorter run (steady-state retention, see below)
uptime > $S/agentB-prune-uptime-before.txt
ARTEX_PG_DSN='postgres://postgres:bench@127.0.0.1:55492/artexb_db?sslmode=disable' ARTEX_API_CAPACITY=1 \
  ARTEX_API_CAPACITY_PRUNE_OUT=$S/agentB-api-capacity-prune.json \
  /usr/bin/time -v $S/db.test -test.run 'TestAPIInventoryCapacityPruneSteadyState$' -test.v -test.count=1 -test.timeout 60m > $S/agentB-prune-run.log 2>&1
uptime > $S/agentB-prune-uptime-after.txt
docker rm -f artex-agentB-pg
```

Result: `--- PASS: TestAPIInventoryCapacity (2754.99s)`. Wall time 45:55, user 78.5 s, sys 26.7 s.

## Method

The run measures two occupancy axes, each in its own temporary database. The fixture is the existing
`apiShapeRevision` generator: synthetic `/v1/o<i>` GET operations with query parameters `p<j>`, one origin, no secrets.

**Schedule axis.** One schedule is filled to 1/10/50/100 % of its limits: 500/5,000, 5,000/50,000, 25,000/250,000 and
50,000/500,000 operations/parameters.
- Fill revisions have at most 2,000 operations x 10 parameters, which is exactly the per-revision maximum of 2,000/20,000. They use partial coverage, the default retention of 100, and source `scan`.
- "Members" are operations + parameters. "Rows written" counts each member twice (one upsert plus one observation) plus one ledger row.
- At each level the "one more ingest" probe runs 20 times. A probe re-observes known members under a new revision id, with complete coverage, so the baseline is loaded and diffed. Re-observation is used because at 100 % any new member is refused. There are two probe shapes, each on its own source:
  - small: 100 operations x 10 parameters = 1,100 members;
  - max: 2,000 x 10 = 22,000 members, the #314 per-import ceiling. At 1 % only 500 operations exist, so the max probe does not apply there.
- The statement breakdown comes from `pg_stat_statements`, reset before each batch and filtered to the temporary database.

**Ledger axis.** One source is filled with 100/1,000/5,000/10,000 revisions, i.e. 1/10/50/100 % of
`APILedgerMaxRevisions` = 10,000.
- Each revision has 1 operation + 1 parameter, partial coverage and the default retention of 100.
- The last 20 revisions before each level are the timed "next ingest" probes.

**Prune.** Retention to `keep=1` runs as `pruneAPIDetails` inside a transaction that is **rolled back**, so the measurement does not change the occupancy. It takes the same locks as `PruneAPISourceRevisions`.

**Replay.** A replay re-ingests an already stored revision (a no-op) 20 times. The time includes the Go-side `prepareAPIRevision`, i.e. key recomputation and the digest.

**Pagination.** `ListAPIOperations` (page size 100) is timed 50 times on the first page and 50 times on a page whose cursor is
at rank floor(0.99 x n) of the operation order. On the ledger axis, `ListAPISourceRevisions` uses a cursor of `seq < n/100 + 1`, i.e. the oldest 1 %.

All latencies are client-side wall times through `database/sql` on loopback, using nearest-rank percentiles.

## Results: schedule axis

### Fill throughput (insert path: new operations and parameters)

| level | ops / params | fill revisions | wall s | revisions/s | members/s | rows written/s | full-size (2000x10) revision p50 / p95 ms | count check share of statement time |
|---|---|---|---|---|---|---|---|---|
| 1% | 500 / 5,000 | 1 | 1.1 | 0.91 | 4,995 | 9,991 | n/a | 0.1% |
| 10% | 5,000 / 50,000 | 3 | 12.8 | 0.24 | 3,869 | 7,739 | 5,257 / 6,178 (n=2) | 0.2% |
| 50% | 25,000 / 250,000 | 10 | 57.1 | 0.18 | 3,856 | 7,711 | 5,486 / 6,846 (n=10) | 1.1% |
| 100% | 50,000 / 500,000 | 13 | 111.1 | 0.12 | 2,476 | 4,952 | 7,977 / 13,860 (n=12) | 1.2% |

The revisions/s column mixes revision sizes, because the last fill revision of a level is smaller. members/s is the comparable column.
Filling the schedule from 0 to 100 % took 182 s in total, across 27 revisions.

### One more ingest at that occupancy (re-observation, 20 ingests each)

| level | 100x10 p50 / p95 ms | count share of stmt / wall time (100x10) | 2000x10 p50 / p95 / max (mean) ms | count share of stmt / wall time (2000x10) | count check mean ms inside ingest (100x10 / 2000x10) | count check standalone p50 / p95 ms |
|---|---|---|---|---|---|---|
| 1% | 273 / 368 | 0.6% / 0.4% | n/a | n/a | 1.0 / - | 1.8 / 2.6 |
| 10% | 269 / 354 | 4.5% / 2.9% | 4,804 / 5,671 / 6,670 (4,920) | 0.3% / 0.3% | 8.1 / 14.5 | 12.3 / 19.0 |
| 50% | 489 / 691 | 22.3% / 13.3% | 6,515 / **15,217** / 15,738 (8,157) | 1.3% / 1.3% | 63.7 / 105.2 | 47.0 / 61.2 |
| 100% | 571 / 781 | 23.9% / 11.1% | 8,318 / **20,385** / 23,015 (**10,783**) | 2.0% / 1.9% | 65.7 / 200.0 | 56.8 / 66.1 |

The 2000x10 p50 corresponds to about 5,300 rows written/s at 100 %: 44,001 rows / 8.3 s. "Count share" is the schedule-wide `count(*)` limit check's `total_exec_time` divided by
the sum of `total_exec_time` over all statements of the batch, from `pg_stat_statements`. The wall-time share is the count check's mean execution time inside the ingest divided by the mean client-side wall time of an ingest. Wall time also includes Go-side preparation, round trips and commit.

Where the statement time goes, for the 2000x10 probes at 100 % (20 ingests, 203 s of statement time in total):

| statement | total ms | share |
|---|---|---|
| `INSERT INTO asm_api_parameters ... ON CONFLICT DO UPDATE` (20,000-row upsert) | 103,863 | 51% |
| `INSERT INTO asm_api_parameter_observations ...` | 61,409 | 30% |
| FK check `SELECT 1 FROM asm_api_parameters` (400,000 calls) | 11,224 | 6% |
| `INSERT INTO asm_api_operations ... ON CONFLICT` | 8,725 | 4% |
| FK check `SELECT 1 FROM asm_api_operation_observations` (400,000 calls) | 5,769 | 3% |
| `count(*)` limit check | ~4,100 | 2.0% |

The statement-time share of the two parameter writes, MEASURED: 10 % → 78 %, 50 % → 81 %, 100 % → 81 %.

At 100 %, one new operation is refused (`ErrAPIInventoryLimit`, nothing written) in p50 64 / p95 94 ms.

### Reads, replay, prune

| level | operations first page p50/p95 ms | deep page (p99 rank) p50/p95 ms | parameters of 1 op p50/p95 ms | replay 500x10 p50/p95 ms | replay 2000x10 p50/p95 ms |
|---|---|---|---|---|---|
| 1% | 0.52 / 0.96 | 0.23 / 0.27 | 0.35 / 0.58 | 63 / 102 | n/a |
| 10% | 0.44 / 0.54 | 0.37 / 0.53 | 0.21 / 0.34 | 142 / 244 | 209 / 305 |
| 50% | 0.54 / 0.75 | 0.67 / 0.84 | 0.28 / 0.32 | 186 / 239 | 291 / 377 |
| 100% | 0.42 / 0.53 | 0.57 / 0.85 | 0.23 / 0.31 | 240 / 432 | 254 / 458 |

Prune of details to `keep=1`, rolled back (the steady-state in-ingest case is in "Retention inside the ingest" below):

| level | source | revisions pruned | op + param observations deleted | time |
|---|---|---|---|---|
| 1% | probe-small (100x10) | 19 | 1,900 + 19,000 | 0.8 s |
| 10% | scan (fill) | 3 | 4,500 + 45,000 | 19.9 s |
| 10% | probe-max (2000x10) | 19 | 38,000 + 380,000 | 191.5 s |
| 50% | scan | 13 | 23,000 + 230,000 | 107.4 s |
| 50% | probe-max | 39 | 78,000 + 780,000 | 391.2 s |
| 100% | scan | 26 | 49,000 + 490,000 | 250.2 s |
| 100% | probe-small | 79 | 7,900 + 79,000 | 3.3 s |
| 100% | probe-max | 59 | 118,000 + 1,180,000 | 590.4 s |

The prune time is proportional to (operations x parameters) per pruned revision, not to the rows deleted:
- 2000x10 revision: about 10 s each (191 s / 19, 391 s / 39, 590 s / 59);
- 100x10 revision: about 0.04 s each;
- `scan` revisions of 2000x10: about 7-10 s each.

The mechanism is visible in the plan of the `ON DELETE CASCADE` lookup from `asm_api_operation_observations` to
`asm_api_parameter_observations`. The plan below is a plain `EXPLAIN` (not ANALYZE) of a hand-written query equivalent to that lookup (`SELECT 1 ... WHERE schedule_id, source_id, revision_id, operation_id = ...`), run on the live benchmark database during the 100 % prune. It is not the trigger's own plan:

```
Index Scan using asm_api_parameter_observations_pkey on asm_api_parameter_observations  (cost=0.55..11188.23 rows=1 width=4)
  Index Cond: ((schedule_id = 1) AND (source_id = 'scan'::text) AND (revision_id = 'f1'::text))
  Filter: (operation_id = 'x'::text)
```

Each deleted operation observation scans all parameter observations of its revision. For a 2000x10 revision that is 2,000 lookups x 20,000
index entries.

### Retention inside the ingest (steady state, MEASURED)

`TestAPIInventoryCapacityPruneSteadyState` uses a fresh database filled to 10 % (5,000 / 50,000). It runs 11 ingests of 2000x10, each a re-observation with complete coverage and a new revision id.
- Control source: default retention, so nothing is pruned.
- Second source: `Retain=1`, so from the 2nd ingest on each ingest prunes exactly one 2000x10 revision. The test asserts that exactly one revision was pruned per ingest.

The load average was 6.34 at the start and 6.97 at the end.

| source | first ingest ms | ingests 2..11 p50 / p95 / max ms | revisions pruned |
|---|---|---|---|
| default retention (control) | 5,284 | 4,961 / 5,488 / 5,488 | 0 |
| Retain=1 (one max-size revision pruned per ingest) | 4,821 | **14,648 / 16,585 / 16,585** | 10 |

Raw results: `docs/perf/api-inventory-capacity-prune.json`. Peak RSS (`VmHWM`): 129.9 MiB.

### Sizes at the end of each level (MiB total including indexes, index part in parentheses)

| table | 1% rows | 1% MiB | 10% rows | 10% MiB | 50% rows | 50% MiB | 100% rows | 100% MiB |
|---|---|---|---|---|---|---|---|---|
| asm_api_operations | 500 | 0.5 (0.1) | 5,000 | 6.8 (1.1) | 25,000 | 13.2 (4.0) | 50,000 | 23.1 (7.5) |
| asm_api_parameters | 5,000 | 8.1 (3.7) | 50,000 | 95.7 (36.3) | 250,000 | 277.5 (155.4) | 500,000 | 494.9 (305.6) |
| asm_api_operation_observations | 2,500 | 1.0 (0.6) | 49,000 | 17.6 (11.0) | 111,000 | 40.8 (25.9) | 178,000 | 67.5 (43.8) |
| asm_api_parameter_observations | 25,000 | 10.8 (5.9) | 490,000 | 205.0 (109.4) | 1,110,000 | 473.2 (257.6) | 1,780,000 | 781.1 (435.7) |
| asm_api_source_revisions (ledger) | 21 | 0.1 | 64 | 0.1 | 114 | 0.2 | 167 | 0.2 |
| asm_api_sources / origins | 2 / 1 | <0.1 | 3 / 1 | <0.1 | 3 / 1 | <0.1 | 3 / 1 | <0.1 |
| revision_changes, schema_claims, claim_changes | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **all 10 tables** | | **20.6** | | **325.4** | | **805.1** | | **1,367.0** |

Update (2026-12): migration 5019 (#442) later added two operation-claim tables (`asm_api_operation_claims`,
`asm_api_operation_claim_changes`); they are not part of this measurement.

About 1.0 KiB per stored parameter, including indexes (494.9 MiB / 500,000). About 460 B per parameter observation (781.1 MiB / 1.78 M).
The observation tables depend on retention. No source exceeded the retention of 100 revisions (the largest, `probe-small`, held 80), so all details were still kept.
The probe sources contributed 1.28 M of the 1.78 M parameter observations at 100 %, and the fill 0.5 M.
`revision_changes` stayed empty because the probes were identical re-observations and the fill used partial coverage. The diff-writing path is therefore not measured.

## Results: ledger axis (one source, 1 op + 1 param per revision, default retention 100)

| level | revisions | fill rev/s | next ingest p50/p95 ms | replay first revision p50/p95 ms (details pruned?) | replay newest p50/p95 ms | ledger first page p50/p95 ms | deep page (oldest 1 %) p50/p95 ms | prune keep=1 (rolled back) | ledger B/revision avg / marginal |
|---|---|---|---|---|---|---|---|---|---|
| 1% | 100 | 19 | 34.9 / 62.1 | 26.4 / 60.5 (no) | 27.3 / 55.3 | 1.58 / 3.25 | 0.61 / 0.65 | 99 rev, 36.6 ms | 1,393 / - |
| 10% | 1,000 | 22 | 47.6 / 153.5 | 24.6 / 36.8 (yes) | 17.5 / 42.9 | 0.63 / 1.09 | 0.20 / 0.30 | 99 rev, 12.5 ms | 590 / 501 |
| 50% | 5,000 | 24 | 26.1 / 26.9 | 17.5 / 25.8 (yes) | 15.1 / 25.6 | 0.68 / 2.09 | 0.44 / 0.64 | 99 rev, 14.8 ms | 469 / 438 |
| 100% | 10,000 | 23 | 27.2 / 56.9 | 34.1 / 87.4 (yes) | 26.3 / 60.9 | 1.82 / 2.54 | 1.78 / 2.42 | 99 rev, 28.0 ms | 456 / 444 |

- At 10,000 revisions the next new revision is refused (`ErrAPILedgerFull`) in p50 1.24 / p95 2.69 ms.
- A full ledger of 10,000 revisions takes 4.3 MiB, about 444 B per revision marginally, including indexes.
- A no-op replay of a tiny revision costs about as much as an ingest (15-35 ms). This suggests a fixed per-transaction cost (an *inference*, not separately measured).
- Each in-ingest retention `UPDATE` re-reads all already pruned ledger rows of the source. At 10,000 revisions: `Rows Removed by Filter: 9900`, 3.5 ms.

### EXPLAIN (ANALYZE, BUFFERS) excerpts

Schedule-wide limit check at 100 % (standalone, literal schedule id):
```
Result  (actual time=62.050..65.805 rows=1 loops=1)
  Buffers: shared hit=16166 read=10183 written=3
  InitPlan 1 -> Aggregate -> Seq Scan on asm_api_operations (actual time=0.007..6.097 rows=50000) Filter: (schedule_id = 1)  Buffers: shared hit=2139
  InitPlan 2 -> Finalize Aggregate -> Gather (Workers Launched: 2)
       -> Parallel Seq Scan on asm_api_parameters (actual time=0.138..42.573 rows=166667 loops=3) Filter: (schedule_id = 1)
          Buffers: shared hit=14027 read=10183 written=3
Execution Time: 65.841 ms
```
(At 1 %: two seq scans, 602 buffers, 1.6 ms.) The test database holds a single schedule, so a seq scan is the cheapest plan here.
With many schedules per database the plan may differ. That case was not measured.

Operations deep page (rank 49,500 of 50,000):
```
Limit (actual time=0.017..0.079 rows=101)  Buffers: shared hit=104
  -> Index Scan using asm_api_operations_pkey on asm_api_operations
       Index Cond: ((schedule_id = 1) AND (operation_id > 'fd5e42...'::text))
Execution Time: 0.097 ms
```

Ledger deep page at 10,000 revisions:
```
Limit (actual time=0.053..0.198 rows=100)  Buffers: shared hit=16
  -> Index Scan Backward using asm_api_source_revisions_seq_uq on asm_api_source_revisions
       Index Cond: ((schedule_id = 1) AND (source_id = 'ledger'::text) AND (seq < 101))
Execution Time: 0.267 ms
```

The raw JSON has all plans for every level: count check, first and deep pages, and the ledger retention `UPDATE`.

## Memory (test process) and load per level

| point | VmHWM (peak RSS) | Go heap in use | load before → after (1/5/15 min) |
|---|---|---|---|
| after 1 % | 41 MiB | 7 MiB | 5.41 4.54 4.72 → 5.12 4.50 4.70 |
| after 10 % | 119 MiB | 11 MiB | 5.12 4.50 4.70 → 4.11 4.57 4.68 |
| after 50 % | 122 MiB | 7 MiB | 4.11 4.57 4.68 → 4.80 4.74 4.73 |
| after 100 % | 123 MiB | 7 MiB | 4.80 4.74 4.73 → 6.19 5.89 5.68 |
| whole run (`/usr/bin/time -v`) | **126,364 KiB (123 MiB) max RSS** | total allocated 17.2 GiB | 4.14 4.28 4.63 → 6.07 5.81 5.68 |

Peak RSS is reached with the first 2000x10 revisions and does not grow with occupancy.

## Demonstrated bottleneck?

The targets in #314 are the per-import ceilings (2,000 operations / 20,000 parameter entries), list pages of 100/200 rows,
and the **10 s import deadline** (proposed when this was measured; now `asmImportTimeout` of the offline import,
`server/asm_api_import.go`; since #426 variant (a) an import of at least 15,500 rows gets 30 s, see
`api-inventory-ingest-426.md`). Against those targets:

1. **Yes, in the tail: a max-size revision against the 10 s import deadline.**
   - Storing one revision at the per-import ceiling (2,000 x 10) takes p50 4.8 / 6.5 / 8.3 s at 10 / 50 / 100 % occupancy.
   - Its p95 is 5.7 / **15.2** / **20.4** s (max 23.0 s). A full-size fill revision at 100 % has p95 13.9 s.
   - The p50 stays under 10 s at every level. On this shared host (load 4-6 on 12 threads), the p95 of the database stage alone exceeds 10 s from 50 % occupancy on, and the mean exceeds it at 100 % (10.8 s). p95 is the 19th of 20 values.
   - Checkpoints: `pg_stat_bgwriter` counted 12 requested and 5 timed checkpoints over the container's life (`max_wal_size` 1GB). Whether they overlapped the probe batches was not determined, because the container log has no checkpoint lines.
   - The cost is in the two parameter writes, 78-81 % of statement time: the `asm_api_parameters` upsert and the `asm_api_parameter_observations` insert. The schedule-wide `count(*)` is 0.3-2 % of it.
2. **Yes: a max-size ingest that also prunes one max-size revision, against the 10 s import deadline.**
   - Measured directly in `TestAPIInventoryCapacityPruneSteadyState`, at 10 % occupancy (5,000 / 50,000).
   - Each 2000x10 ingest that pruned exactly one 2000x10 revision took **p50 14.6 / p95 16.6 s** (n=10), against p50 5.0 / p95 5.5 s without pruning.
   - That is the per-ingest work of a source of max-size revisions once it holds more than the default retention of 100 revisions.
   - The extra 9-10 s matches the rolled-back prune of about 10 s per max-size revision. That cost was flat across 10/50/100 % occupancy, which is why 10 % stands in for the other levels.
   - The cost is in the per-row `ON DELETE CASCADE` lookup shown above.
   - **Update (2026-12): fixed by migration 5018** (`asm_api_parameter_observations_opobs_idx`, #425, PR #443). Re-measured
     with this benchmark at about 310,000 parameter observations: the prune DELETE of one 2000x10 revision fell from about
     10.4 s to about 0.85 s, and an ingest that prunes one revision from p50 18.27 s to 8.57 s (control 7.8 s). The index
     takes 7.96 MB, about 25.7 B per parameter observation. The plan and the timings above are those before 5018.

Not demonstrated as a bottleneck:
- The schedule-wide `count(*)` limit check: 57-66 ms at 50-100 %. It is about 23 % of a small (100x10) ingest's statement time, and 11-13 % of its wall time, but that ingest stays under 0.8 s at p95.
- Keyset pagination: under 1 ms p95 at every level, first page and deep page.
- The revision ledger up to its 10,000 limit: next ingest p95 at most 153 ms, pages under 3 ms, about 444 B per revision.
- No-op replays: under 0.5 s.
- Memory: 123 MiB peak RSS.
