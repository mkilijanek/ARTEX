package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// Capacity measurement of the API inventory storage (migration 5012, issues #320/#328, targets of #314). It is a
// measurement, not a correctness test: it never runs in the default test run (ARTEX_API_CAPACITY=1 enables it; a skip is
// not a pass) and it asserts only that the fixture ingests succeed. Raw results are written as JSON to
// ARTEX_API_CAPACITY_OUT (default api-inventory-capacity.json in the working directory). The report is
// docs/perf/api-inventory-capacity.md.
//
// Two occupancy axes, each in its own temporary database:
//   - schedule axis: operations/parameters of one schedule (limits 50000/500000) at 1, 10, 50 and 100 %;
//   - ledger axis: revisions of one source (limit APILedgerMaxRevisions = 10000) at 1, 10, 50 and 100 %.
//
// The fixture is apiShapeRevision (synthetic paths /v1/o<i> with query parameters p<j>; no secrets). The server must load
// pg_stat_statements (shared_preload_libraries); the test creates the extension in its temporary database.

var apiCapLevels = []int{1, 10, 50, 100}

const apiCapProbes = 20

type apiCapDur []time.Duration

func (s apiCapDur) ms(p float64) float64 {
	if len(s) == 0 {
		return 0
	}
	c := append(apiCapDur(nil), s...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	k := int(math.Ceil(p/100*float64(len(c)))) - 1 // nearest rank
	if k < 0 {
		k = 0
	}
	return float64(c[k].Microseconds()) / 1000
}

func (s apiCapDur) summary() map[string]any {
	var sum time.Duration
	for _, d := range s {
		sum += d
	}
	mean := 0.0
	if len(s) > 0 {
		mean = float64(sum.Microseconds()) / 1000 / float64(len(s))
	}
	return map[string]any{"n": len(s), "p50_ms": s.ms(50), "p95_ms": s.ms(95), "max_ms": s.ms(100), "mean_ms": mean,
		"total_ms": float64(sum.Microseconds()) / 1000}
}

func apiCapLoad() string {
	b, _ := os.ReadFile("/proc/loadavg")
	return strings.TrimSpace(string(b))
}

func apiCapMem() map[string]any {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	out := map[string]any{"heap_alloc_mib": m.HeapAlloc >> 20, "heap_sys_mib": m.HeapSys >> 20, "sys_mib": m.Sys >> 20, "total_alloc_mib": m.TotalAlloc >> 20}
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "VmHWM:") || strings.HasPrefix(l, "VmRSS:") {
				f := strings.Fields(l)
				out[strings.TrimSuffix(f[0], ":")+"_kib"] = f[1]
			}
		}
	}
	return out
}

var apiCapTables = append(append([]string{}, apiInventoryTables...), "asm_api_schema_claims", "asm_api_claim_changes")

func apiCapSizes(t *testing.T, d *DB) map[string]any {
	t.Helper()
	out := map[string]any{}
	var total int64
	for _, tbl := range apiCapTables {
		var rows, all, idx, heap int64
		if err := d.QueryRow(`SELECT (SELECT count(*) FROM `+tbl+`), pg_total_relation_size($1::regclass), pg_indexes_size($1::regclass), pg_relation_size($1::regclass)`, tbl).
			Scan(&rows, &all, &idx, &heap); err != nil {
			t.Fatal(err)
		}
		total += all
		out[tbl] = map[string]int64{"rows": rows, "total_bytes": all, "index_bytes": idx, "heap_bytes": heap}
	}
	out["all_tables_total_bytes"] = total
	return out
}

func apiCapVacuumStats(t *testing.T, d *DB) map[string]any {
	t.Helper()
	out := map[string]any{}
	r, err := d.Query(`SELECT relname, COALESCE(last_autovacuum::text, ''), COALESCE(last_autoanalyze::text, ''), n_live_tup, n_dead_tup
FROM pg_stat_user_tables WHERE relname LIKE 'asm_api_%' ORDER BY relname`)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for r.Next() {
		var name, vac, an string
		var live, dead int64
		if err := r.Scan(&name, &vac, &an, &live, &dead); err != nil {
			t.Fatal(err)
		}
		out[name] = map[string]any{"last_autovacuum": vac, "last_autoanalyze": an, "n_live_tup": live, "n_dead_tup": dead}
	}
	return out
}

func apiCapExplain(t *testing.T, d *DB, q string) []string {
	t.Helper()
	r, err := d.Query(`EXPLAIN (ANALYZE, BUFFERS) ` + q)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var out []string
	for r.Next() {
		var l string
		if err := r.Scan(&l); err != nil {
			t.Fatal(err)
		}
		out = append(out, l)
	}
	return out
}

func apiCapStatReset(t *testing.T, d *DB) {
	t.Helper()
	if _, err := d.Exec(`SELECT pg_stat_statements_reset()`); err != nil {
		t.Fatal(err)
	}
}

// apiCapStatements reads the statements of this database since the last reset: the share of the schedule-wide count and
// the top statements by total execution time.
func apiCapStatements(t *testing.T, d *DB) map[string]any {
	t.Helper()
	r, err := d.Query(`SELECT calls, total_exec_time, mean_exec_time, shared_blks_hit, shared_blks_read, regexp_replace(query, '\s+', ' ', 'g')
FROM pg_stat_statements WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
  AND query NOT LIKE '%pg_stat_statements%' ORDER BY total_exec_time DESC`)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var all, count float64
	var countCalls int64
	var top []map[string]any
	for r.Next() {
		var calls, hit, read int64
		var total, mean float64
		var q string
		if err := r.Scan(&calls, &total, &mean, &hit, &read, &q); err != nil {
			t.Fatal(err)
		}
		all += total
		if strings.Contains(q, "count(*) FROM asm_api_operations WHERE schedule_id") && strings.Contains(q, "count(*) FROM asm_api_parameters") {
			count += total
			countCalls += calls
		}
		if len(top) < 12 {
			if len(q) > 160 {
				q = q[:160]
			}
			top = append(top, map[string]any{"calls": calls, "total_ms": total, "mean_ms": mean, "blks_hit": hit, "blks_read": read, "query": q})
		}
	}
	share := 0.0
	if all > 0 {
		share = count / all
	}
	return map[string]any{"statements_total_exec_ms": all, "count_check_total_exec_ms": count, "count_check_calls": countCalls,
		"count_check_share_of_statement_time": share, "top": top}
}

// apiCapPruneRolledBack times the retention of the details of a source down to keep in a transaction that is rolled back,
// so the occupancy is not changed by the measurement.
func apiCapPruneRolledBack(t *testing.T, d *DB, sid int64, source string, keep int) map[string]any {
	t.Helper()
	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var opObs, parObs int64
	if err := tx.QueryRow(`SELECT (SELECT count(*) FROM asm_api_operation_observations WHERE schedule_id = $1 AND source_id = $2),
(SELECT count(*) FROM asm_api_parameter_observations WHERE schedule_id = $1 AND source_id = $2)`, sid, source).Scan(&opObs, &parObs); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1, $2)`, int32(apiLockClass), int32(sid)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`SELECT 1 FROM asm_api_sources WHERE schedule_id = $1 AND source_id = $2 FOR UPDATE`, sid, source); err != nil {
		t.Fatal(err)
	}
	n, err := pruneAPIDetails(ctx, tx, sid, source, keep)
	if err != nil {
		t.Fatal(err)
	}
	el := time.Since(start)
	var opAfter, parAfter int64
	if err := tx.QueryRow(`SELECT (SELECT count(*) FROM asm_api_operation_observations WHERE schedule_id = $1 AND source_id = $2),
(SELECT count(*) FROM asm_api_parameter_observations WHERE schedule_id = $1 AND source_id = $2)`, sid, source).Scan(&opAfter, &parAfter); err != nil {
		t.Fatal(err)
	}
	return map[string]any{"source": source, "keep": keep, "revisions_pruned": n, "op_observations_deleted": opObs - opAfter,
		"param_observations_deleted": parObs - parAfter, "ms": float64(el.Microseconds()) / 1000, "rolled_back": true}
}

func apiCapIngestN(t *testing.T, d *DB, n int, mk func(i int) APIRevisionInput, want func(APIIngestResult, error) bool) apiCapDur {
	t.Helper()
	ctx := context.Background()
	var out apiCapDur
	for i := 0; i < n; i++ {
		in := mk(i)
		start := time.Now()
		res, err := d.IngestAPIRevision(ctx, in)
		el := time.Since(start)
		if !want(res, err) {
			t.Fatalf("ingest %s: unexpected result %+v, %v", in.RevisionID, res, err)
		}
		out = append(out, el)
	}
	return out
}

func apiCapOK(res APIIngestResult, err error) bool     { return err == nil && !res.Replay }
func apiCapReplay(res APIIngestResult, err error) bool { return err == nil && res.Replay }

func TestAPIInventoryCapacity(t *testing.T) {
	if os.Getenv("ARTEX_API_CAPACITY") != "1" {
		t.Skip("capacity measurement (tens of minutes on PostgreSQL 16) runs only with ARTEX_API_CAPACITY=1")
	}
	out := os.Getenv("ARTEX_API_CAPACITY_OUT")
	if out == "" {
		out = "api-inventory-capacity.json"
	}
	results := map[string]any{"started_at": time.Now().UTC().Format(time.RFC3339), "load_start": apiCapLoad(), "gomaxprocs": runtime.GOMAXPROCS(0),
		"limits": map[string]int{"operations_per_schedule": apiMaxOperationsPerSchedule, "parameters_per_schedule": apiMaxParametersPerSchedule,
			"ledger_revisions_per_source": APILedgerMaxRevisions, "operations_per_revision": apiMaxOperationsPerRevision,
			"parameters_per_revision": apiMaxParamsPerRevision, "retain_revisions_default": APIRetainRevisions}}
	write := func() {
		b, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	defer write()
	results["schedule_axis"] = apiCapScheduleAxis(t, write)
	write()
	results["ledger_axis"] = apiCapLedgerAxis(t)
	results["load_end"] = apiCapLoad()
	results["memory_end"] = apiCapMem()
	results["finished_at"] = time.Now().UTC().Format(time.RFC3339)
}

func apiCapPGInfo(t *testing.T, d *DB) map[string]string {
	t.Helper()
	info := map[string]string{}
	for _, s := range []string{"server_version", "shared_buffers", "work_mem", "effective_cache_size", "max_wal_size", "synchronous_commit", "fsync"} {
		var v string
		if err := d.QueryRow(`SELECT current_setting($1)`, s).Scan(&v); err != nil {
			t.Fatal(err)
		}
		info[s] = v
	}
	return info
}

// apiCapScheduleAxis fills one schedule to 1, 10, 50 and 100 % of its operation/parameter limits with revisions of at most
// 2000 operations x 10 parameters (the per-revision maximum, 2000/20000) and measures at every level.
func apiCapScheduleAxis(t *testing.T, flush func()) []map[string]any {
	d := apiTestDB(t, "apicapsched")
	ctx := context.Background()
	if _, err := d.Exec(`CREATE EXTENSION IF NOT EXISTS pg_stat_statements`); err != nil {
		t.Fatal(err)
	}
	sid := apiTestSchedule(t, d, "capsched")
	const paramsPerOp = 10
	var levels []map[string]any
	filled, rev := 0, 0
	lastFullRev, lastFullFrom := -1, 0
	for li, pct := range apiCapLevels {
		target := apiMaxOperationsPerSchedule * pct / 100
		lv := map[string]any{"level_pct": pct, "load_before": apiCapLoad(), "pg": apiCapPGInfo(t, d)}
		// Fill: new operations and parameters (the insert path), default retention.
		var fill apiCapDur
		var fillFull apiCapDur // revisions of exactly 2000 operations x 20000 parameters
		var members, rowsWritten int
		apiCapStatReset(t, d)
		fillStart := time.Now()
		for filled < target {
			n := min(apiMaxOperationsPerRevision, target-filled)
			in := apiShapeRevision(sid, "scan", fmt.Sprintf("f%d", rev), filled, n, 0, paramsPerOp)
			start := time.Now()
			if _, err := d.IngestAPIRevision(ctx, in); err != nil {
				t.Fatalf("fill revision %d: %v", rev, err)
			}
			el := time.Since(start)
			fill = append(fill, el)
			if n == apiMaxOperationsPerRevision {
				fillFull = append(fillFull, el)
				lastFullRev, lastFullFrom = rev, filled
			}
			m := n * (1 + paramsPerOp)
			members += m
			rowsWritten += 2*m + 1 // inventory upsert + observation per member, one ledger row
			filled += n
			rev++
		}
		fillWall := time.Since(fillStart)
		lv["fill"] = map[string]any{"revisions": len(fill), "operations_added": members / (1 + paramsPerOp), "members_added": members,
			"rows_written": rowsWritten, "wall_ms": fillWall.Milliseconds(),
			"revisions_per_s": float64(len(fill)) / fillWall.Seconds(), "members_per_s": float64(members) / fillWall.Seconds(),
			"rows_per_s": float64(rowsWritten) / fillWall.Seconds(), "latency": fill.summary(), "latency_full_size_revision": fillFull.summary(),
			"statements": apiCapStatements(t, d)}
		lv["operations"], lv["parameters"] = filled, filled*paramsPerOp
		lv["sizes_after_fill"] = apiCapSizes(t, d)
		t.Logf("level %d%%: filled to %d operations in %v (%d revisions)", pct, filled, fillWall.Round(time.Millisecond), len(fill))

		// Probe: one more ingest at this occupancy. It re-observes known members (at 100 % a new member is refused), with a
		// new revision id, complete coverage (so the baseline is loaded and diffed), on its own source.
		obs := apiT0.Add(time.Duration(li+1) * time.Hour)
		probe := func(source string, ops int) func(i int) APIRevisionInput {
			return func(i int) APIRevisionInput {
				in := apiShapeRevision(sid, source, fmt.Sprintf("l%d-%d", pct, i), 0, ops, 0, paramsPerOp)
				in.Coverage = "complete"
				in.ObservedAt = obs.Add(time.Duration(i) * time.Second)
				return in
			}
		}
		apiCapStatReset(t, d)
		small := apiCapIngestN(t, d, apiCapProbes, probe("probe-small", 100), apiCapOK)
		lv["probe_small_100x10"] = map[string]any{"latency": small.summary(), "members": 100 * (1 + paramsPerOp), "statements": apiCapStatements(t, d)}
		if filled >= apiMaxOperationsPerRevision {
			apiCapStatReset(t, d)
			large := apiCapIngestN(t, d, apiCapProbes, probe("probe-max", apiMaxOperationsPerRevision), apiCapOK)
			lv["probe_max_2000x10"] = map[string]any{"latency": large.summary(), "members": apiMaxOperationsPerRevision * (1 + paramsPerOp),
				"rows_per_s_p50": float64(2*apiMaxOperationsPerRevision*(1+paramsPerOp)+1) / (large.ms(50) / 1000), "statements": apiCapStatements(t, d)}
		} else {
			lv["probe_max_2000x10"] = "not applicable: fewer than 2000 operations stored at this level"
		}

		// At 100 %: the next new operation and the next new parameter are refused.
		if pct == 100 {
			var refuse apiCapDur
			for i := 0; i < apiCapProbes; i++ {
				in := apiShapeRevision(sid, "scan", fmt.Sprintf("over%d", i), apiMaxOperationsPerSchedule+i, 1, 0, 0)
				start := time.Now()
				if _, err := d.IngestAPIRevision(ctx, in); !errors.Is(err, ErrAPIInventoryLimit) {
					t.Fatalf("operation over the limit: %v, want ErrAPIInventoryLimit", err)
				}
				refuse = append(refuse, time.Since(start))
			}
			lv["refusal_over_limit_1op"] = refuse.summary()
		}

		// The schedule-wide limit check, standalone, with the literal schedule id.
		countSQL := fmt.Sprintf(`SELECT (SELECT count(*) FROM asm_api_operations WHERE schedule_id = %d), (SELECT count(*) FROM asm_api_parameters WHERE schedule_id = %d)`, sid, sid)
		var countDur apiCapDur
		for i := 0; i < apiCapProbes; i++ {
			var a, b int
			start := time.Now()
			if err := d.QueryRow(countSQL).Scan(&a, &b); err != nil {
				t.Fatal(err)
			}
			countDur = append(countDur, time.Since(start))
		}
		lv["count_check_standalone"] = map[string]any{"latency": countDur.summary(), "explain": apiCapExplain(t, d, countSQL)}

		// Keyset pagination of the operations: first page and a page in the last 1 % of the order, default page size.
		var deep string
		if err := d.QueryRow(`SELECT operation_id FROM asm_api_operations WHERE schedule_id = $1 ORDER BY operation_id OFFSET $2 LIMIT 1`,
			sid, int(math.Floor(0.99*float64(filled)))).Scan(&deep); err != nil {
			t.Fatal(err)
		}
		page := func(after string) apiCapDur {
			var ds apiCapDur
			for i := 0; i < 50; i++ {
				start := time.Now()
				rows, _, err := d.ListAPIOperations(ctx, sid, after, APIListDefault)
				if err != nil || len(rows) == 0 {
					t.Fatalf("list after %q: %d rows, %v", after, len(rows), err)
				}
				ds = append(ds, time.Since(start))
			}
			return ds
		}
		listSQL := func(after string) string {
			return fmt.Sprintf(`SELECT operation_id, service_id, COALESCE(origin_id, ''), method, kind, safe_path, documented_first_at, documented_last_at, observed_first_at, observed_last_at
FROM asm_api_operations WHERE schedule_id = %d AND operation_id > '%s' ORDER BY operation_id LIMIT %d`, sid, after, APIListDefault+1)
		}
		lv["list_operations_first_page"] = map[string]any{"latency": page("").summary(), "explain": apiCapExplain(t, d, listSQL(""))}
		lv["list_operations_deep_page_p99"] = map[string]any{"cursor_rank": int(math.Floor(0.99 * float64(filled))), "latency": page(deep).summary(), "explain": apiCapExplain(t, d, listSQL(deep))}

		// Parameters of one operation (10 rows).
		var opID string
		if err := d.QueryRow(`SELECT operation_id FROM asm_api_operations WHERE schedule_id = $1 ORDER BY operation_id LIMIT 1`, sid).Scan(&opID); err != nil {
			t.Fatal(err)
		}
		var pds apiCapDur
		for i := 0; i < 50; i++ {
			start := time.Now()
			if _, _, err := d.ListAPIParameters(ctx, sid, opID, "", APIListDefault); err != nil {
				t.Fatal(err)
			}
			pds = append(pds, time.Since(start))
		}
		lv["list_parameters_of_one_operation"] = pds.summary()

		// Replay of a stored revision: the 1 % revision (500 x 10), and the newest full-size fill revision (2000 x 10).
		f0 := apiShapeRevision(sid, "scan", "f0", 0, apiMaxOperationsPerSchedule/100, 0, paramsPerOp)
		lv["replay_f0_500x10"] = apiCapIngestN(t, d, apiCapProbes, func(int) APIRevisionInput { return f0 }, apiCapReplay).summary()
		if lastFullRev >= 0 {
			in := apiShapeRevision(sid, "scan", fmt.Sprintf("f%d", lastFullRev), lastFullFrom, apiMaxOperationsPerRevision, 0, paramsPerOp)
			lv["replay_full_size_2000x10"] = apiCapIngestN(t, d, apiCapProbes, func(int) APIRevisionInput { return in }, apiCapReplay).summary()
		}

		// Retention of details down to one revision, rolled back (the fill source and the max probe source).
		prunes := []map[string]any{apiCapPruneRolledBack(t, d, sid, "scan", 1), apiCapPruneRolledBack(t, d, sid, "probe-small", 1)}
		if filled >= apiMaxOperationsPerRevision {
			prunes = append(prunes, apiCapPruneRolledBack(t, d, sid, "probe-max", 1))
		}
		lv["prune_keep1_rolled_back"] = prunes

		sizes := apiCapSizes(t, d)
		lv["sizes"] = sizes
		var ledgerRows, ledgerBytes int64
		if m, ok := sizes["asm_api_source_revisions"].(map[string]int64); ok {
			ledgerRows, ledgerBytes = m["rows"], m["total_bytes"]
		}
		if ledgerRows > 0 {
			lv["ledger_bytes_per_revision"] = float64(ledgerBytes) / float64(ledgerRows)
		}
		lv["vacuum_stats"] = apiCapVacuumStats(t, d)
		lv["memory"] = apiCapMem()
		lv["load_after"] = apiCapLoad()
		levels = append(levels, lv)
		t.Logf("level %d%% done: small probe p50 %.1f ms, load %s", pct, small.ms(50), apiCapLoad())
		flush()
	}
	return levels
}

// apiCapLedgerAxis fills the ledger of one source to 1, 10, 50 and 100 % of APILedgerMaxRevisions with tiny revisions
// (1 operation, 1 parameter, partial coverage, default retention) and measures at every level.
func apiCapLedgerAxis(t *testing.T) []map[string]any {
	d := apiTestDB(t, "apicapledger")
	ctx := context.Background()
	if _, err := d.Exec(`CREATE EXTENSION IF NOT EXISTS pg_stat_statements`); err != nil {
		t.Fatal(err)
	}
	sid := apiTestSchedule(t, d, "capledger")
	mk := func(i int) APIRevisionInput {
		return apiShapeRevision(sid, "ledger", fmt.Sprintf("l%d", i), 0, 1, 0, 1)
	}
	var levels []map[string]any
	seq := 0
	var prevBytes, prevRows int64
	for _, pct := range apiCapLevels {
		target := APILedgerMaxRevisions * pct / 100
		lv := map[string]any{"level_pct": pct, "revisions": target, "load_before": apiCapLoad()}
		// Fill up to target-probes untimed per revision (wall only), then the last probes are the timed "one more ingest".
		fillStart := time.Now()
		fillTo := target - apiCapProbes
		n0 := seq
		for seq < fillTo {
			if _, err := d.IngestAPIRevision(ctx, mk(seq)); err != nil {
				t.Fatalf("ledger fill %d: %v", seq, err)
			}
			seq++
		}
		fw := time.Since(fillStart)
		if seq > n0 {
			lv["fill"] = map[string]any{"revisions": seq - n0, "wall_ms": fw.Milliseconds(), "revisions_per_s": float64(seq-n0) / fw.Seconds()}
		}
		apiCapStatReset(t, d)
		base := seq
		probes := apiCapIngestN(t, d, apiCapProbes, func(i int) APIRevisionInput { return mk(base + i) }, apiCapOK)
		seq += apiCapProbes
		lv["probe_ingest_1x1"] = map[string]any{"latency": probes.summary(), "statements": apiCapStatements(t, d)}

		if pct == 100 {
			var refuse apiCapDur
			for i := 0; i < apiCapProbes; i++ {
				start := time.Now()
				if _, err := d.IngestAPIRevision(ctx, mk(seq+i)); !errors.Is(err, ErrAPILedgerFull) {
					t.Fatalf("revision over the ledger limit: %v, want ErrAPILedgerFull", err)
				}
				refuse = append(refuse, time.Since(start))
			}
			lv["refusal_ledger_full"] = refuse.summary()
		}
		// Replay of a pruned revision (the first one) and of a kept one (the newest).
		pruned := apiCapIngestN(t, d, apiCapProbes, func(int) APIRevisionInput { return mk(0) }, apiCapReplay)
		lv["replay_first_revision"] = pruned.summary()
		lv["replay_newest_revision"] = apiCapIngestN(t, d, apiCapProbes, func(int) APIRevisionInput { return mk(seq - 1) }, apiCapReplay).summary()
		var prunedFlag bool
		if err := d.QueryRow(`SELECT details_pruned_at IS NOT NULL FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = 'ledger' AND revision_id = 'l0'`, sid).Scan(&prunedFlag); err != nil {
			t.Fatal(err)
		}
		lv["first_revision_details_pruned"] = prunedFlag

		// Keyset pagination of the ledger, newest first: first page and a page in the last 1 % (oldest revisions).
		deepBefore := int64(target/100) + 1
		ledgerPage := func(before int64) apiCapDur {
			var ds apiCapDur
			for i := 0; i < 50; i++ {
				start := time.Now()
				rows, _, err := d.ListAPISourceRevisions(ctx, sid, "ledger", before, APIListDefault)
				if err != nil || len(rows) == 0 {
					t.Fatalf("ledger page before %d: %d rows, %v", before, len(rows), err)
				}
				ds = append(ds, time.Since(start))
			}
			return ds
		}
		ledgerSQL := func(before int64) string {
			return fmt.Sprintf(`SELECT source_id, revision_id, seq, source_kind, fact_kind, scope_revision, parser_revision, policy_revision, coverage,
operation_count, parameter_count, comparison, COALESCE(baseline_revision_id, ''), run_id, observed_at, details_pruned_at IS NOT NULL
FROM asm_api_source_revisions WHERE schedule_id = %d AND source_id = 'ledger' AND seq < %d ORDER BY seq DESC LIMIT %d`, sid, before, APIListDefault+1)
		}
		lv["list_ledger_first_page"] = map[string]any{"latency": ledgerPage(0).summary(), "explain": apiCapExplain(t, d, ledgerSQL(1<<62-1))}
		lv["list_ledger_deep_page_p99"] = map[string]any{"before_seq": deepBefore, "latency": ledgerPage(deepBefore).summary(), "explain": apiCapExplain(t, d, ledgerSQL(deepBefore))}
		lv["prune_keep1_rolled_back"] = apiCapPruneRolledBack(t, d, sid, "ledger", 1)
		// The UPDATE of the in-ingest retention as a plan (it is a no-op here because the ingest already pruned).
		lv["prune_update_explain"] = apiCapExplainRolledBack(t, d, fmt.Sprintf(`UPDATE asm_api_source_revisions r SET details_pruned_at = now()
WHERE r.schedule_id = %[1]d AND r.source_id = 'ledger' AND r.details_pruned_at IS NULL
  AND r.seq <= (SELECT last_seq FROM asm_api_sources WHERE schedule_id = %[1]d AND source_id = 'ledger') - %[2]d
  AND r.seq <> COALESCE((SELECT max(c.seq) FROM asm_api_source_revisions c WHERE c.schedule_id = %[1]d AND c.source_id = 'ledger' AND c.coverage = 'complete'), 0)
RETURNING r.revision_id`, sid, APIRetainRevisions))

		sizes := apiCapSizes(t, d)
		lv["sizes"] = sizes
		if m, ok := sizes["asm_api_source_revisions"].(map[string]int64); ok {
			lv["ledger_bytes_per_revision_avg"] = float64(m["total_bytes"]) / float64(m["rows"])
			if prevRows > 0 && m["rows"] > prevRows {
				lv["ledger_bytes_per_revision_marginal"] = float64(m["total_bytes"]-prevBytes) / float64(m["rows"]-prevRows)
			}
			prevBytes, prevRows = m["total_bytes"], m["rows"]
		}
		lv["vacuum_stats"] = apiCapVacuumStats(t, d)
		lv["memory"] = apiCapMem()
		lv["load_after"] = apiCapLoad()
		levels = append(levels, lv)
		t.Logf("ledger %d%% (%d revisions) done: probe p50 %.2f ms", pct, target, probes.ms(50))
	}
	return levels
}

func apiCapExplainRolledBack(t *testing.T, d *DB, q string) []string {
	t.Helper()
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	r, err := tx.Query(`EXPLAIN (ANALYZE, BUFFERS) ` + q)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var out []string
	for r.Next() {
		var l string
		if err := r.Scan(&l); err != nil {
			t.Fatal(err)
		}
		out = append(out, l)
	}
	return out
}

// TestAPIInventoryCapacityPruneSteadyState measures the ingest of a max-size revision (2000 x 10, re-observation, complete
// coverage) when the in-ingest retention prunes exactly one max-size revision per ingest: the per-ingest work of a source of
// max-size revisions past its retention (default 100). Retain=1 reaches that state from the second ingest on. The same
// shape with the default retention (nothing pruned) is the control. Same gate as TestAPIInventoryCapacity; results go to
// ARTEX_API_CAPACITY_PRUNE_OUT (default api-inventory-capacity-prune.json).
func TestAPIInventoryCapacityPruneSteadyState(t *testing.T) {
	if os.Getenv("ARTEX_API_CAPACITY") != "1" {
		t.Skip("capacity measurement runs only with ARTEX_API_CAPACITY=1")
	}
	out := os.Getenv("ARTEX_API_CAPACITY_PRUNE_OUT")
	if out == "" {
		out = "api-inventory-capacity-prune.json"
	}
	d := apiTestDB(t, "apicapprune")
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "capprune")
	const paramsPerOp, fillOps, n = 10, 5000, 11
	for from, i := 0, 0; from < fillOps; i++ {
		k := min(apiMaxOperationsPerRevision, fillOps-from)
		if _, err := d.IngestAPIRevision(ctx, apiShapeRevision(sid, "scan", fmt.Sprintf("f%d", i), from, k, 0, paramsPerOp)); err != nil {
			t.Fatal(err)
		}
		from += k
	}
	results := map[string]any{"operations": fillOps, "parameters": fillOps * paramsPerOp, "load_start": apiCapLoad()}
	run := func(source string, retain int) map[string]any {
		var withPrune, first apiCapDur
		var prunedTotal int
		for i := 0; i < n; i++ {
			in := apiShapeRevision(sid, source, fmt.Sprintf("r%d", i), 0, apiMaxOperationsPerRevision, 0, paramsPerOp)
			in.Coverage = "complete"
			in.ObservedAt = apiT0.Add(time.Duration(i) * time.Minute)
			in.Retain = retain
			var before int
			if err := d.QueryRow(`SELECT count(*) FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = $2 AND details_pruned_at IS NOT NULL`, sid, source).Scan(&before); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			if _, err := d.IngestAPIRevision(ctx, in); err != nil {
				t.Fatal(err)
			}
			el := time.Since(start)
			var after int
			if err := d.QueryRow(`SELECT count(*) FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = $2 AND details_pruned_at IS NOT NULL`, sid, source).Scan(&after); err != nil {
				t.Fatal(err)
			}
			pruned := after - before
			prunedTotal += pruned
			if i == 0 {
				first = append(first, el)
				continue
			}
			if retain == 1 && pruned != 1 {
				t.Fatalf("ingest %d of %s pruned %d revisions, want exactly 1", i, source, pruned)
			}
			withPrune = append(withPrune, el)
		}
		return map[string]any{"source": source, "retain": retain, "first_ingest": first.summary(), "ingests_2_to_n": withPrune.summary(), "revisions_pruned": prunedTotal}
	}
	results["control_default_retention"] = run("max-default", 0)
	results["prune_one_per_ingest_retain1"] = run("max-retain1", 1)
	results["load_end"] = apiCapLoad()
	results["memory"] = apiCapMem()
	b, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, b, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s", b)
}
