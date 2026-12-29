# Maximum-size import ingest against the 10 s import deadline (#426): re-measurement

> **Update: owner decision, variant (a) (2026-12-29).** A large import gets **30 s**
> (`asmImportLargeTimeout`), every other import keeps **10 s** (`asmImportTimeout`), both counted from the start of the
> normalization (`asmIngestSpec`, `server/asm_api_import.go`). The rule applies to every caller of `asmIngestSpec`:
> the offline import and the OpenAPI documents fetched by discovery.
>
> - **Class:** an import is large when its mapped revision has at least `asmImportLargeRows` = **15,500 rows**
>   (`asmImportRows`: operations + parameters + operation and parameter claims + declared responses). It is a constant,
>   not configurable, computed before any database access from the document alone.
> - **Threshold derivation:** C1's diagnostic on 4dfe3405 (baseline B1, shipped PostgreSQL defaults, retention steady
>   state, 100 % occupancy, #426 comment 8171112640) measured the largest admissible revision, 62,000 rows, at worst
>   16,359 ms (n=100), i.e. 0.264 ms a row. At that rate the 10 s class stays at half its deadline up to 18,950 rows. The
>   threshold is a quarter of the largest revision (15,500 rows, predicted worst 4.1 s). It assumes cost linear in rows.
> - **Unchanged:** one transaction, all or nothing; no fsync / `synchronous_commit` change; no migration. An ingest that
>   overruns its deadline rolls back fully (`TestAPIInventoryIngestDeadlineOverrunLeavesNothing`).
> - **Gate:** `TestOfflineImportCapacityMaxSize` (ARTEX_API_CAPACITY=1) measures the largest import of each class
>   (2,000 and 499 operations x 10 parameters) through `asmImportOfflineOpenAPI` and the phase-by-phase path with the
>   class deadlines, after filling the probe sources to retention steady state (`ARTEX_API_CAPACITY_RETENTION`,
>   default on). Verdict per level (50 / 100 %) and set: PASS = p95 <= the class deadline and zero timeouts. The sample
>   count is `ARTEX_API_CAPACITY_REOBS` (default 20); the owner's final acceptance needs >= 300 worst-case samples.
> - **Shrinking API:** the gate's `reobservation_shrink` set (last measured level) imports the 499-operation shape into
>   the source whose retained revisions are 2,000-operation ones, so each import diffs against and prunes a large
>   revision. It has at most 50 samples per run (two imports a sample, half the 100 retained revisions); more need a
>   refilled source. Whether that is enough for the >= 300-sample acceptance is C1's call; it is recorded, not hidden.
> - **Discovery:** discovered documents follow the same rule (owner decision on #801), switched in one place
>   (`asmAPIDocLargeClass`, `server/asm_api_doc.go`). The run's context (window, stop) still bounds the ingest.
> - **Post-release** (not in 0.9.0): retention prune outside the import transaction, skipping unchanged imports, fewer
>   FK checks, fewer indexes on the write path, `fillfactor` (migration).
>
> The measurements below are the earlier #426 re-measurement, kept as history; the threshold uses C1's later diagnostic above.

Scope: where the time of a maximum-size ingest (2,000 operations x 10 parameters) goes, at 50 % and 100 % of the
schedule limits, and whether batched writes would bring a maximum-size offline import under `asmImportTimeout` (10 s).
Measurements only. **No production code was changed.** Follows `api-inventory-capacity.md` (#424) and #425 (index 5018).

Every number is **MEASURED** unless it is marked *estimate* or *inference*.

## Result in short

1. **The gap is confirmed, and it is larger than #424 reported.**
   - #424 shape (observation, no claims), re-observation p50 / p95: **11.6 / 16.6 s** at 50 % and **10.3 / 26.2 s** at 100 %.
   - The real import shape costs about twice as much: documented, partial, 40,000 schema claims. Its re-observation p50 / p95 is **22.6 / 36.5 s** at 50 % and **25.3 / 41.8 s** at 100 %, measured on the database layer without a deadline.
   - End to end through `asmImportOfflineOpenAPI` at 50 %, **30 of 30 maximum-size imports timed out** at 10 s: 10 first inserts and 20 re-observations.
2. **Batched writes do not apply. The ingest is already batched.** Every table is written by one set-based `INSERT ... SELECT FROM jsonb_to_recordset($n::jsonb)` per ingest, not row by row. On a 20,000-row payload, decoding takes 59–61 ms. That decode is the only work a multi-row VALUES or COPY path would replace (see Evidence). The rest of the cost is per-row write work that any batching keeps: a new tuple version, index entries, WAL with full-page images, and foreign key triggers.
3. **Worst case found: the first maximum-size imports into a fresh schedule take 149–193 s.** It was reproduced 3 times: the import-shape fill of run 1, the end-to-end fill of run 3, and a dedicated run with `auto_explain`. The cause is a plan choice, not write volume; see "First imports into an empty schedule".
4. **No fix is included. A decision is needed** between the measured alternatives at the end: a deadline policy, migration candidates, or deployment configuration.

## Environment

| item | value |
|---|---|
| host | Intel Xeon E5-1650 v2 @ 3.50 GHz, 6 cores x 2 threads (`nproc` 12), 94 GiB RAM. **Shared with other agents' workloads.** Load average was 4.7–12.3 during the runs (per-level values are in the JSON). |
| CPU pinning | PostgreSQL container `--cpuset-cpus 6-9`, test binary `taskset -c 10,11`. Per `lscpu -e`, CPUs 6–11 are the hyperthread siblings of cores 0–5, which other workloads use. **The pinning therefore does not isolate the measurement.** The host is not quiet. |
| PostgreSQL | 16.13 (`postgres:16-alpine`, musl). #424 used `postgres:16` (Debian, 16.16). Throwaway container `artex-agentB-pg`, no memory limit, shm 64 MiB, data on a docker volume under `/opt/data` (overlay2 host, local disk). |
| PG settings | Defaults: `shared_buffers` 128MB, `work_mem` 4MB, `effective_cache_size` 4GB, `max_wal_size` 1GB, `fsync` on, `synchronous_commit` on. Plus `shared_preload_libraries=pg_stat_statements`, `pg_stat_statements.track=all` and `track_io_timing=on`. |
| collation | The databases report `en_US.utf8` with the libc provider. On musl, `SELECT 'a' < 'B'` returns false (byte order), so text comparisons are cheaper here than on a glibc image. A collation effect cannot be tested on this container. |
| Go / base | go1.26.11; origin/main `c43ff1b2`. |

Commands. `$S` is the scratch directory; `uptime` was recorded before and after each run.

```sh
docker run -d --name artex-agentB-pg --cpuset-cpus 6-9 -e POSTGRES_PASSWORD=bench -e POSTGRES_DB=artexb_db -p 127.0.0.1:55426:5432 \
  postgres:16-alpine -c shared_preload_libraries=pg_stat_statements -c pg_stat_statements.track=all -c track_io_timing=on
DSN='postgres://postgres:bench@127.0.0.1:55426/artexb_db?sslmode=disable'
go test -c -o $S/db.test ./db/ && go test -c -o $S/server.test ./server/
# 1. both shapes, 50 % and 100 % (hit the 60 min test timeout during the import shape at 100 %, see below)
ARTEX_PG_DSN=$DSN ARTEX_API_CAPACITY=1 ARTEX_API_CAPACITY_PHASES_OUT=$S/phases-before.json \
  taskset -c 10,11 $S/db.test -test.run 'TestAPIInventoryCapacityIngestPhases$' -test.v -test.count=1 -test.timeout 60m
# 2. the missing cell alone
ARTEX_PG_DSN=$DSN ARTEX_API_CAPACITY=1 ARTEX_API_CAPACITY_SHAPE=specification_import ARTEX_API_CAPACITY_LEVEL=100 \
  ARTEX_API_CAPACITY_PHASES_OUT=$S/phases-spec100.json taskset -c 10,11 $S/db.test -test.run 'TestAPIInventoryCapacityIngestPhases$' -test.v -test.count=1 -test.timeout 60m
# 3. end to end, 50 % (the level that fits in 60 min)
ARTEX_PG_DSN=$DSN ARTEX_API_CAPACITY=1 ARTEX_API_CAPACITY_LEVEL=50 ARTEX_API_CAPACITY_IMPORT_OUT=$S/import-e2e-50.json \
  taskset -c 10,11 $S/server.test -test.run 'TestOfflineImportCapacityMaxSize$' -test.v -test.count=1 -test.timeout 60m
docker rm -f artex-agentB-pg
```

Results:
- Run 1: `FAIL` (test timeout at 60:00). The #424 shape completed both levels and the import shape completed 50 %. The import shape at 100 % was cut off and was re-run alone as run 2.
- Run 2: `--- PASS` (2079 s).
- Run 3: `--- PASS` (1990 s).
- Peak RSS of the test process: 206 MiB (db), 225 MiB (server).

Raw results:
- `api-inventory-ingest-phases.json` (run 1);
- `api-inventory-ingest-phases-import100.json` (run 2);
- `api-import-capacity-e2e.json` (run 3, with per-sample `raw_ms`).

Runs 1 and 2 were made before the per-sample arrays were added to the benchmark, so for them only the summaries (n, p50, p95, max) and the per-batch checkpoint counters are recorded. The current benchmark code also emits `raw_total_ms`, `raw_wal_bytes` and `raw_checkpoints_req_delta`.

## Method

**Database layer:** `TestAPIInventoryCapacityIngestPhases` in `db/asm_api_inventory_ingest_capacity_test.go`, gated by `ARTEX_API_CAPACITY=1`. It uses one temporary database per shape.

The two shapes:
- `observation_424`: the #424 fixture, `apiShapeRevision`.
- `specification_import`: the offline import shape. Its operations are documented, declared GET templates of one origin. Its revisions have partial coverage. Every parameter has two claims, `type` (string or integer) and `requiredness`, both with confidence `high`. That is 40,000 claims per maximum revision, the repository's limit.
  - Its re-observation is a new revision of a probe source with the same members and other type claims. Its baseline is the previous revision of that source, as for a second import (#323 G2), so each sample also writes claim changes.

Per level:
- **First insert:** 2,000 new operations under a new source, n=10.
  - At 100 % there is no room for a new operation, so these samples run at 48,000 operations and bring the schedule to exactly 100 %.
  - After each sample the source, its operations and its parameters are deleted again, so the occupancy does not drift.
- **Re-observation:** n=20.
- **Exact replay** of the last re-observation: n=20.

Phases:
- The phases are timed through the existing fault hook of `ingestAPIRevision`. The hook only takes timestamps and returns nil, so the ingest runs as in production.
- `begin_to_after_inventory` covers locks, digest, ledger lookup, baseline load and diff, the origin, operation and parameter upserts, and the limit count.
- `inventory_to_after_claims` covers the ledger row, the operation and parameter observations, the changes, the schema claim diff and the claims.
- `before_commit_to_end` covers the retention, which is a no-op here, and COMMIT. COMMIT runs the deferred foreign key checks.
- `prepare_go` is `prepareAPIRevision` timed on its own. It is also inside the total.

Other recorded data: WAL bytes per sample (`pg_current_wal_lsn` delta), `pg_stat_bgwriter` checkpoints before and after each batch, and `pg_stat_statements` with I/O and WAL columns. The benchmark's own cleanup `DELETE`s are excluded from the statement tables only from run 2 on. Run 1's first-insert tables still contain them, for example `DELETE FROM asm_api_sources` at 10.6 s.

**End to end:** `TestOfflineImportCapacityMaxSize` in `server/asm_api_import_capacity_test.go`, same gate.

The document is the largest one the default limits admit with ten parameters per operation:
- 2,000 GET operations, each with ten `$ref`'d required query parameters.
- 824,116 bytes, 2,000 operations, 20,000 parameters, 40,000 claims.
- Inline parameters would exceed the 50,000-node JSON limit.

The schedule is filled with imports of other origins, without a deadline, since that is setup. Each sample is a new document and is timed twice:
- **Phase by phase:** the steps of `asmImportOfflineOpenAPI` under one 10 s deadline.
- **End to end:** through `asmImportOfflineOpenAPI` itself.

A sample over the deadline is counted as a timeout and kept. **Its time is therefore capped at about 10 s, so for this test the timeout rate is the result, not the percentiles.** Percentiles use the nearest rank, so with n=10, p95 is the maximum.

## Results: database layer (no deadline)

p50 / p95 / max in ms. "Over 10 s" counts samples whose ingest alone exceeded 10 s.

| shape | level | case | n | total | over 10 s | begin→after inventory | →after claims | commit | WAL / ingest |
|---|---|---|---|---|---|---|---|---|---|
| #424 observation | 50 % | first insert | 10 | 11,768 / 14,421 / 14,421 | 9 | 4,544 / 7,559 | 4,592 / 5,776 | 2,377 / 3,167 | 50 MiB |
| #424 observation | 50 % | re-observation | 20 | **11,600 / 16,573 / 18,829** | 16 | 4,958 / 9,079 | 4,559 / 7,209 | 1,539 / 2,051 | 51 MiB |
| #424 observation | 50 % | replay | 20 | 286 / 389 / 397 | 0 | – | – | – | 0 |
| #424 observation | 100 % | first insert (at 96 %) | 10 | 10,905 / 18,563 / 18,563 | 10 | 4,732 / 9,875 | 3,817 / 6,344 | 2,277 / 2,362 | 69 MiB |
| #424 observation | 100 % | re-observation | 20 | **10,255 / 26,189 / 29,871** | 11 | 4,775 / 14,967 | 3,747 / 9,593 | 1,503 / 1,841 (max 12,206) | 69 MiB |
| #424 observation | 100 % | replay | 20 | 275 / 388 / 402 | 0 | – | – | – | 0 |
| import | 50 % | first insert | 10 | 23,073 / 27,452 / 27,452 | 10 | 4,287 / 7,763 | 12,664 / 16,435 | 4,264 / 5,023 | 97 MiB |
| import | 50 % | re-observation | 20 | **22,554 / 36,471 / 38,771** | 20 | 3,844 / 8,282 | 13,346 / 19,417 | 3,726 / 6,235 | 91 MiB |
| import | 50 % | replay | 20 | 508 / 822 / 4,772 | 0 | – | – | – | 0 |
| import | 100 % | first insert (at 96 %) | 10 | 31,460 / 60,273 / 60,273 | 10 | 7,503 / 30,969 | 14,931 / 24,421 | 4,881 / 10,296 | 165 MiB |
| import | 100 % | re-observation | 20 | **25,343 / 41,761 / 41,971** | 20 | 5,793 / 14,346 | 15,687 / 23,323 | 3,876 / 4,432 | 143 MiB |
| import | 100 % | replay | 20 | 410 / 522 / 750 | 0 | – | – | – | 0 |

Other figures:
- `prepare_go`, the Go-side key recomputation and digest input, was 147–322 ms p50 in every case.
- The operation-claims phase cost 0–0.7 s.
- For comparison, #424 measured the #424-shape re-observation at 6.5 / 15.2 s (50 %) and 8.3 / 20.4 s (100 %). The p50 is about 1.8x higher here, on a host that is at least as loaded. *Inference:* host contention and disk explain the difference better than the code does, since the hot statements are unchanged apart from the cheap 5018 index insert.

Checkpoints:
- Requested checkpoints (`checkpoints_req`) rose during every probe batch, for example 2→4 over 20 #424-shape re-observations at 50 % and 38→44 over 20 import-shape re-observations at 100 %.
- Each maximum ingest writes 50–165 MiB of WAL against `max_wal_size` 1 GB, so a forced checkpoint falls every 6–20 ingests. *Inference:* this is a likely source of the p95/max tail, for example the 12.2 s commit maximum. The per-sample attribution was not recorded in these runs.

## Results: end to end through `asmImportOfflineOpenAPI` (50 %, 25,000 operations)

| case | n | normalize p50 / p95 ms | mapping p50 / p95 ms | ingest (phase run) p50 / p95 ms | end to end p50 / p95 / max ms | **timeouts (end to end)** |
|---|---|---|---|---|---|---|
| first insert | 10 + 10 | 224 / 438 | 408 / 469 | 9,341 / 9,432 (all cut by the deadline) | 10,004 / 10,010 / 10,010 | **10 / 10** |
| re-observation | 20 + 20 | 222 / 283 | 427 / 456 | 9,345 / 9,403 (all cut by the deadline) | 10,022 / 10,127 / 10,575 | **20 / 20** |
| exact replay | 20 | – | – | – | 1,091 / 1,302 / 1,565 | 0 / 20 |

- Without a database, normalization takes p50 212 / p95 238 ms and mapping p50 416 / p95 485 ms (n=20).
- Normalization plus mapping therefore take about 0.65 s of the 10 s. The ingest gets about 9.35 s, and at 50 % it needs 22.6 s at p50 (table above).
- Every failed import returned `DeadlineExceeded` as its cause, and no other error occurred. This benchmark does **not** check that a timed-out import left no rows. That is covered by the existing #394/#407 tests (`TestOfflineImportFaultMidIngestRollsBack`, `TestAPIInventoryOfflineImportFaultLeavesNothing`).
- The fill imports, untimed setup without a deadline, took 19.9–44.0 s each, except the first two: **180 s and 187 s**, into the empty schedule. See the next section.

## First imports into an empty schedule (149–193 s)

The first two maximum-size revisions of the import shape into a new database took:
- run 1, DB layer: fill maximum **192.7 s** (`fill_full_size_revisions`, specification shape at 50 %);
- run 3, end to end: **180 s and 187 s**;
- a dedicated reproduction on a fresh container with `auto_explain` (`log_min_duration` 3 s, `log_analyze`, `log_triggers`, `log_nested_statements`): **149 s and 165 s**.

The #424 shape, which has no claims, shows no such spike (fill maximum 17.8 s).

In the reproduction, nearly all of that time is one foreign key trigger of the claims insert:

```
INSERT INTO asm_api_schema_claims ... (40,000 rows)                     duration: 149,215 ms   (2nd revision: 165,397 ms)
  Insert on asm_api_schema_claims (actual time=2535 ms)
  Trigger for constraint asm_api_schema_claims_..._fa_fkey: time=2095 ms calls=40000
  Trigger for constraint asm_api_schema_claims_..._pa_fkey: time=144569 ms calls=40000   (2nd: 160030 ms)
```

The `pa` foreign key references `asm_api_parameter_observations (schedule_id, source_id, revision_id, parameter_id)`. Its check is a cached generic plan.

On a table that was never analyzed, the planner chooses the 5018 index `asm_api_parameter_observations_opobs_idx (schedule_id, source_id, revision_id, operation_id)` for that check and filters on `parameter_id`. Every call then reads the whole revision. Measured on a copy of the table (`LIKE ... INCLUDING ALL`, 40,000 rows, not analyzed): one check took 16.7 ms with `Rows Removed by Filter: 20000`. After `ANALYZE`, the same generic plan uses `(schedule_id, parameter_id)` instead.

The spike ends once autoanalyze has run, which replans the check. Later revisions took 20–50 s, as above.

*Inference:* 5018 (#425) introduced this, because before it no index had the `(schedule_id, source_id, revision_id)` prefix without `parameter_id`. It hits the first maximum-size imports of every new deployment, and of any schedule whose tables were not yet analyzed. Candidates, none implemented:
- `ANALYZE` of the observation table in the ingest path;
- a migration that serves the cascade lookup without becoming the preferred plan for the parameter check;
- an `asm_api_schema_claims` foreign key that matches an index exactly.

Each needs its own measured PR.

## Evidence that batching would not help

On the import-shape database at 96 % (480,000 parameters, 1.8 M schema claims), each statement below ran in a rolled-back transaction:

| experiment | time |
|---|---|
| decode only: `count(*) FROM jsonb_to_recordset(<20,000-row payload>)` | 59 / 61 ms |
| production parameter upsert from a temp table (the insert-select half of a COPY path), random key order | 4,719 / 5,333 ms |
| same, key order | 4,918 ms |
| same rows, `ON CONFLICT DO NOTHING` (key probes, no tuple written) | 1,355 ms |
| plain `UPDATE ... FROM` of the same 20,000 rows (no upsert) | 4,815 ms |
| `EXPLAIN (ANALYZE, BUFFERS, WAL)` of the production upsert, the **first, cold run** of the session | 22,391 ms, I/O read 1.0 s + write 0.9 s, WAL 265 MB with 40,144 FPI. Its I/O lines explain only about 2 s; the 40k FPI are consistent with a run right after a checkpoint. The cause of the rest is not established, and the warm runs above are the comparable figures. |
| `EXPLAIN (ANALYZE, BUFFERS, WAL)` of a 40,000-row `asm_api_schema_claims` insert | 10,617 ms; the immediate FK to `asm_api_source_revisions` takes 994 ms over 40,000 calls and the FK to `asm_api_parameter_observations` 1,976 ms over 40,000 calls; WAL 132 MB |

Conclusions:
- In production the parameter upsert takes 4.2–5.0 s per ingest (`pg_stat_statements`: 83 s and 99 s over 20 calls). That equals the upsert fed from a temp table, so a COPY path would save only the 60 ms decode.
- The cost is writing the row versions: 3.4 s more than DO NOTHING for the same probes. **HOT updates are 0.28 %** of updates of `asm_api_parameters` (1,512 of 540,000; `pg_stat_user_tables`). Every re-observation therefore writes a new heap tuple and an entry in each of the three indexes.
- No foreign key trigger is an outlier. They cost about 25–50 µs per call, with no #425-style range scan, so there is no single missing index.
- Read I/O time is 1–6 % of each hot statement's time, and the backends' own block write time is 2–9 %. Backends wrote 10–22k blocks per ingest themselves, because `shared_buffers` (128 MB) is smaller than `asm_api_parameters` alone (357 MiB at 50 %, 583 MiB at 100 %, indexes included) plus the claims (530–847 MiB).

## Alternatives that need a decision (none implemented)

1. **Deadline policy for maximum-size imports.**
   - The measured database-layer p50 of a maximum import is 22.6 s at 50 % and 25.3 s at 100 % (p95 36.5 / 41.8 s).
   - A first insert at 96 % reached 60.3 s (p95 = max, n=10).
   - The first imports into an empty schedule took 149–193 s (n=6), and that cause is separate (see above).
   - So on this host no plain deadline covers the worst case, and the plan regression should be fixed before a policy is chosen.
   - Alternatively, a size-dependent deadline or an import that runs as a job instead of within the request. Either one needs an explicit owner decision under #314. **The deadline was not raised.**
2. **Migration candidates. They need a migration, so they were not implemented. Each needs its own measured PR.**
   - `fillfactor` below 100 on `asm_api_parameters` and `asm_api_operations`, to allow HOT updates of the first/last timestamps, which are not indexed. *Estimate:* it removes most of the three index inserts per re-observed parameter, at the cost of a larger heap.
   - Fewer indexes on the write path: `asm_api_parameters` keeps both the primary key and the `(schedule_id, parameter_id, operation_id)` unique constraint, which only serves as the FK target of the observations. Not measured.
3. **Deployment PostgreSQL configuration (not measured here):** `shared_buffers` sized to the inventory working set, and `max_wal_size` above the WAL of a few maximum ingests (50–165 MiB each). Per the handoff, this was not changed merely to improve the measurement.
4. **Smaller maximum import.** The per-revision ceilings (2,000 / 20,000, 40,000 claims) are a #314 contract. The cost scales with the rows written (*inference* from the per-row breakdown above).

## Not done

- **No batched write path,** for the reasons above. The equivalence test (batched against row by row) and the mid-batch failure test were therefore **NOT_RUN**, because no batched or row-by-row alternative exists to compare.
- No measurement on a quiet or CPU-isolated host. None was available.
- No pruning variant. #425 / 5018 measured it, and the prune overhead after 5018 is about 0.75 s.
- End to end at 100 %: **NOT_RUN** (time budget). At 50 % every sample already timed out.
- The focused db and server test suites ran on the tree before the last edits to the two gated benchmark files. Those edits only change which level is filled when a level is selected. Re-run on the final tree: see the PR.
