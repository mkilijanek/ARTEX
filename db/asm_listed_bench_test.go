package db

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Measurement harness of issue #610: the cost of the listed-address retention of #606 (owner decision R1 on #386) at
// retention_runs 10, 100, 300 and 1000. It is not a conformance test: it is skipped unless ARTEX_BENCH_LISTED=1, and it
// logs its results (t.Logf) instead of asserting them. Run it with -v.
//
// The history of a level is seeded with SQL (N complete runs of 5,000 listed rows each, the same addresses in every run,
// as a nightly listing of one owned estate is), then the measured finalizes go through the real code path:
// CreateASMRun (running) -> WithASMRun -> RecordListed (advisory lock, INSERT, prune DELETE, count) -> Finish -> commit.
// The per-statement split comes from pg_stat_statements, so the server must preload it:
//
//	docker run -d --name artex-bench610 --memory 4g -p 127.0.0.1:55621:5432 -e POSTGRES_USER=artex \
//	  -e POSTGRES_PASSWORD=benchpass -e POSTGRES_DB=artexbench postgres:16-alpine \
//	  -c shared_preload_libraries=pg_stat_statements -c track_io_timing=on
//	ARTEX_BENCH_LISTED=1 ARTEX_PG_DSN='postgres://artex:benchpass@127.0.0.1:55621/artexbench?sslmode=disable' \
//	  go test ./db -run TestASMListedBench -count=1 -v -timeout 90m
//
// Knobs (all optional):
//
//	ARTEX_BENCH_LISTED_LEVELS   retention_runs levels, comma separated (default 10,100)
//	ARTEX_BENCH_LISTED_K        measured finalizes per level (default 20)
//	ARTEX_BENCH_LISTED_FAMILY   ipv4 or ipv6 addresses (default ipv4)
//	ARTEX_BENCH_LISTED_PARTS    levels,bloat,contention (default all three)
//	ARTEX_BENCH_LISTED_BLOAT    retention_runs and cycles of the bloat part (default 100,60)
//
// Scope: the timed transaction is the db-level part of the finalize (run lock, RecordListed, Finish, commit). The rest
// of the server's asmFinalize (candidates, artifacts, inventory) is not in it.

const benchListedSource = "asm_record_asset"

func benchEnvInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

func benchFamily() string {
	if os.Getenv("ARTEX_BENCH_LISTED_FAMILY") == "ipv6" {
		return "ipv6"
	}
	return "ipv4"
}

// benchAddr is address i of the listing, in the canonical form prepareASMListed stores; benchAddrSQL is the same in SQL.
func benchAddr(family string, i int) string {
	if family == "ipv6" {
		return fmt.Sprintf("2001:db8:610::%x", i+1)
	}
	return fmt.Sprintf("10.6.%d.%d", i/256, i%256)
}

func benchAddrSQL(family string) string {
	if family == "ipv6" {
		return `'2001:db8:610::' || to_hex(i + 1)`
	}
	return `'10.6.' || (i / 256) || '.' || (i % 256)`
}

func benchListing(family string) []ASMListedInput {
	at := time.Now().UTC()
	out := make([]ASMListedInput, ASMListedMaxPerRun)
	for i := range out {
		out[i] = ASMListedInput{Address: benchAddr(family, i), ListedAt: at}
	}
	return out
}

type benchListedDB struct {
	t      *testing.T
	d      *DB
	family string
}

func newBenchListedDB(t *testing.T, label string) *benchListedDB {
	t.Helper()
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), label).DSN)
	for _, ext := range []string{"pg_stat_statements", "pgstattuple"} {
		if _, err := d.Exec(`CREATE EXTENSION IF NOT EXISTS ` + ext); err != nil {
			t.Fatalf("extension %s (preload pg_stat_statements on the server): %v", ext, err)
		}
	}
	return &benchListedDB{t: t, d: d, family: benchFamily()}
}

func (b *benchListedDB) exec(q string, args ...any) {
	b.t.Helper()
	if _, err := b.d.Exec(q, args...); err != nil {
		b.t.Fatalf("%s: %v", strings.SplitN(q, "\n", 2)[0], err)
	}
}

func (b *benchListedDB) one(q string, args ...any) float64 {
	b.t.Helper()
	var v sql.NullFloat64
	if err := b.d.QueryRow(q, args...).Scan(&v); err != nil {
		b.t.Fatalf("%s: %v", strings.SplitN(q, "\n", 2)[0], err)
	}
	return v.Float64
}

// schedule creates a schedule with retention_runs n and seeds n complete runs of ASMListedMaxPerRun listed rows each.
func (b *benchListedDB) schedule(name string, n int) int64 {
	b.t.Helper()
	sid := apiTestSchedule(b.t, b.d, name)
	b.exec(`UPDATE asm_schedules SET retention_runs = $2 WHERE id = $1`, sid, n)
	b.exec(`INSERT INTO asm_runs (schedule_id, status, complete, finished_at) SELECT $1, $2, true, NOW() FROM generate_series(1, $3)`,
		sid, ASMRunComplete, n)
	b.exec(`INSERT INTO asm_listed_addresses (schedule_id, run_id, address, source, listed_at)
SELECT $1, r.id, `+benchAddrSQL(b.family)+`, $2, NOW() FROM asm_runs r CROSS JOIN generate_series(0, $3 - 1) AS i WHERE r.schedule_id = $1`,
		sid, benchListedSource, ASMListedMaxPerRun)
	return sid
}

type benchFinalize struct {
	total, record, commit time.Duration
	wal                   float64
	deleted               int64
}

func (b *benchListedDB) walLSN() string {
	var lsn string
	if err := b.d.QueryRow(`SELECT pg_current_wal_insert_lsn()::text`).Scan(&lsn); err != nil {
		b.t.Fatal(err)
	}
	return lsn
}

// finalize is one real finalize of a new run of schedule sid: the run is created running, its listing recorded (and the
// schedule pruned) and the run finished complete in one WithASMRun transaction.
func (b *benchListedDB) finalize(sid int64, listing []ASMListedInput, wal bool) benchFinalize {
	b.t.Helper()
	ctx := context.Background()
	run, err := b.d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: ASMRunRunning})
	if err != nil {
		b.t.Fatal(err)
	}
	before := int(b.one(`SELECT count(*) FROM asm_listed_addresses WHERE schedule_id = $1`, sid))
	var lsn0 string
	if wal {
		lsn0 = b.walLSN()
	}
	var f benchFinalize
	var fnEnd time.Time
	t0 := time.Now()
	err = b.d.WithASMRun(ctx, run.ID, func(tx *ASMRunTx) error {
		r0 := time.Now()
		if _, err := tx.RecordListed(benchListedSource, listing); err != nil {
			return err
		}
		f.record = time.Since(r0)
		err := tx.Finish(ASMRunComplete, true, "")
		fnEnd = time.Now()
		return err
	})
	f.total = time.Since(t0)
	if err != nil {
		b.t.Fatalf("finalize run %d: %v", run.ID, err)
	}
	f.commit = time.Since(fnEnd)
	if wal {
		f.wal = b.one(`SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(), $1::pg_lsn)`, lsn0)
	}
	after := int(b.one(`SELECT count(*) FROM asm_listed_addresses WHERE schedule_id = $1`, sid))
	f.deleted = int64(before + len(listing) - after)
	return f
}

type benchSizes struct{ table, indexes, total, pkey, addrIdx float64 }

func (b *benchListedDB) sizes() benchSizes {
	b.t.Helper()
	var s benchSizes
	if err := b.d.QueryRow(`SELECT pg_table_size('asm_listed_addresses'), pg_indexes_size('asm_listed_addresses'),
pg_total_relation_size('asm_listed_addresses'), pg_relation_size('asm_listed_addresses_pkey'),
pg_relation_size('asm_listed_addresses_address_idx')`).Scan(&s.table, &s.indexes, &s.total, &s.pkey, &s.addrIdx); err != nil {
		b.t.Fatal(err)
	}
	return s
}

func (b *benchListedDB) vacuumAnalyze() {
	b.exec(`VACUUM (ANALYZE, PARALLEL 0) asm_listed_addresses`) // no parallel index vacuum: its DSM outgrows Docker's 64 MB /dev/shm at level 1000
	b.exec(`VACUUM ANALYZE asm_runs`)
}

func mib(v float64) string { return fmt.Sprintf("%.2f MiB", v/(1<<20)) }

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func meanP95(v []float64) (float64, float64, float64) {
	if len(v) == 0 {
		return 0, 0, 0
	}
	s := slices.Clone(v)
	slices.Sort(s)
	var sum float64
	for _, x := range s {
		sum += x
	}
	p95 := s[min(len(s)-1, (len(s)*95+99)/100-1)]
	return sum / float64(len(s)), p95, s[len(s)-1]
}

// statements returns the pg_stat_statements mean execution time (ms) and calls of the listing statements of this
// database since the last reset.
func (b *benchListedDB) statements() map[string][2]float64 {
	b.t.Helper()
	rows, err := b.d.Query(`SELECT CASE
  WHEN query LIKE 'WITH ranked AS%' THEN 'prune_delete'
  WHEN query LIKE 'INSERT INTO asm_listed_addresses%' THEN 'insert'
  WHEN query LIKE 'SELECT count(*) FROM asm_listed_addresses%' THEN 'prune_count'
  WHEN query LIKE 'SELECT retention_runs FROM asm_schedules%' THEN 'prune_retention'
  WHEN query LIKE 'SELECT pg_advisory_xact_lock%' THEN 'advisory_lock'
  WHEN query LIKE 'UPDATE asm_runs SET status=$2, complete=$3%' THEN 'finish'
  WHEN query LIKE 'SELECT %FROM asm_runs WHERE id=$1 FOR UPDATE' THEN 'run_lock'
  ELSE '' END AS k, sum(total_exec_time) / sum(calls), sum(calls)
FROM pg_stat_statements WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) GROUP BY 1`)
	if err != nil {
		b.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string][2]float64{}
	for rows.Next() {
		var k string
		var mean, calls float64
		if err := rows.Scan(&k, &mean, &calls); err != nil {
			b.t.Fatal(err)
		}
		if k != "" {
			out[k] = [2]float64{mean, calls}
		}
	}
	return out
}

func benchParts() map[string]bool {
	v := os.Getenv("ARTEX_BENCH_LISTED_PARTS")
	if v == "" {
		v = "levels,bloat,contention"
	}
	out := map[string]bool{}
	for _, p := range strings.Split(v, ",") {
		out[strings.TrimSpace(p)] = true
	}
	return out
}

func TestASMListedBench(t *testing.T) {
	if os.Getenv("ARTEX_BENCH_LISTED") != "1" {
		t.Skip("measurement harness of #610: set ARTEX_BENCH_LISTED=1 (and ARTEX_PG_DSN) to run it")
	}
	parts := benchParts()
	t.Logf("family %s, %d listed addresses per run (the same addresses in every run)", benchFamily(), ASMListedMaxPerRun)
	if parts["levels"] {
		levels := os.Getenv("ARTEX_BENCH_LISTED_LEVELS")
		if levels == "" {
			levels = "10,100"
		}
		for _, l := range strings.Split(levels, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(l))
			if err != nil || n < 1 || n > asmMaxRetentionRuns {
				t.Fatalf("level %q", l)
			}
			t.Run(fmt.Sprintf("level_%d", n), func(t *testing.T) { benchListedLevel(t, n) })
		}
	}
	if parts["bloat"] {
		cfg := strings.Split(os.Getenv("ARTEX_BENCH_LISTED_BLOAT"), ",")
		n, cycles := 100, 60
		if len(cfg) == 2 {
			n, _ = strconv.Atoi(cfg[0])
			cycles, _ = strconv.Atoi(cfg[1])
		}
		for _, v := range []string{"autovacuum_off", "autovacuum_default", "autovacuum_tuned"} {
			t.Run("bloat_"+v, func(t *testing.T) { benchListedBloat(t, v, n, cycles) })
		}
	}
	if parts["contention"] {
		t.Run("contention", benchListedContention)
	}
}

func benchListedLevel(t *testing.T, n int) {
	b := newBenchListedDB(t, fmt.Sprintf("listedbench%d", n))
	k := benchEnvInt("ARTEX_BENCH_LISTED_K", 20)
	seed0 := time.Now()
	sid := b.schedule("bench", n)
	b.vacuumAnalyze()
	seeded := b.sizes()
	rows := int(b.one(`SELECT count(*) FROM asm_listed_addresses WHERE schedule_id = $1`, sid))
	t.Logf("level %d: seeded %d rows in %s; after VACUUM ANALYZE table %s, indexes %s (pkey %s, address_idx %s), total %s",
		n, rows, time.Since(seed0).Round(time.Millisecond), mib(seeded.table), mib(seeded.indexes), mib(seeded.pkey), mib(seeded.addrIdx), mib(seeded.total))

	listing := benchListing(b.family)
	b.finalize(sid, listing, false) // warm-up, not counted
	b.exec(`SELECT pg_stat_statements_reset()`)
	var total, record, commit, wal []float64
	var deleted int64
	for range k {
		f := b.finalize(sid, listing, true)
		total = append(total, ms(f.total))
		record = append(record, ms(f.record))
		commit = append(commit, ms(f.commit))
		wal = append(wal, f.wal)
		deleted += f.deleted
	}
	st := b.statements()
	tm, tp, tx := meanP95(total)
	rm, rp, _ := meanP95(record)
	cm, cp, _ := meanP95(commit)
	wm, wp, _ := meanP95(wal)
	prune := st["prune_delete"][0] + st["prune_count"][0] + st["prune_retention"][0]
	t.Logf("level %d: %d finalizes, %d rows deleted in all (%.0f per finalize)", n, k, deleted, float64(deleted)/float64(k))
	t.Logf("level %d: finalize tx mean %.1f ms p95 %.1f max %.1f; RecordListed mean %.1f p95 %.1f; commit mean %.1f p95 %.1f",
		n, tm, tp, tx, rm, rp, cm, cp)
	t.Logf("level %d: statements mean ms: insert %.1f, prune delete %.1f, prune count %.1f, retention read %.2f, advisory lock %.2f, finish %.2f, run lock %.2f",
		n, st["insert"][0], st["prune_delete"][0], st["prune_count"][0], st["prune_retention"][0], st["advisory_lock"][0], st["finish"][0], st["run_lock"][0])
	t.Logf("level %d: prune (delete+count+retention read) mean %.1f ms = %.1f%% of the finalize tx mean", n, prune, 100*prune/tm)
	t.Logf("level %d: WAL per finalize mean %s p95 %s (pg_current_wal_insert_lsn diff around the tx)", n, mib(wm), mib(wp))
	churned := b.sizes()
	b.vacuumAnalyze()
	vac := b.sizes()
	t.Logf("level %d: after %d finalizes as is: table %s, indexes %s (pkey %s, address_idx %s), total %s; after VACUUM ANALYZE total %s",
		n, k+1, mib(churned.table), mib(churned.indexes), mib(churned.pkey), mib(churned.addrIdx), mib(churned.total), mib(vac.total))
	t.Logf("RESULT level=%d rows=%d total_mib=%.2f table_mib=%.2f idx_mib=%.2f tx_ms=%.1f tx_p95=%.1f prune_ms=%.1f delete_ms=%.1f count_ms=%.1f insert_ms=%.1f commit_ms=%.1f prune_share=%.1f%% wal_mib=%.2f wal_p95_mib=%.2f",
		n, rows, seeded.total/(1<<20), seeded.table/(1<<20), seeded.indexes/(1<<20), tm, tp, prune, st["prune_delete"][0], st["prune_count"][0], st["insert"][0], cm, 100*prune/tm, wm/(1<<20), wp/(1<<20))
}

// benchListedBloat runs cycles finalizes at retention_runs n with autovacuum off for the table, at the server default,
// or tuned for the table, and reports the size and the index leaf density as is (no manual VACUUM). Autovacuum checks
// every autovacuum_naptime (1 min by default); a nightly schedule leaves it a day between runs, so this part sets the
// naptime to 1 s for its duration (ALTER SYSTEM, reset at the end) and waits 2 s between cycles.
func benchListedBloat(t *testing.T, variant string, n, cycles int) {
	b := newBenchListedDB(t, "listedbloat"+strings.TrimPrefix(variant, "autovacuum_"))
	sid := b.schedule("bloat", n)
	b.vacuumAnalyze()
	start := b.sizes()
	switch variant {
	case "autovacuum_off":
		b.exec(`ALTER TABLE asm_listed_addresses SET (autovacuum_enabled = false)`)
	case "autovacuum_tuned":
		b.exec(`ALTER TABLE asm_listed_addresses SET (autovacuum_vacuum_scale_factor = 0, autovacuum_vacuum_threshold = 5000,
autovacuum_vacuum_insert_scale_factor = 0, autovacuum_vacuum_insert_threshold = 5000, autovacuum_analyze_scale_factor = 0,
autovacuum_analyze_threshold = 5000)`)
	}
	b.exec(`ALTER SYSTEM SET autovacuum_naptime = '1s'`)
	b.exec(`SELECT pg_reload_conf()`)
	t.Cleanup(func() {
		b.d.Exec(`ALTER SYSTEM RESET autovacuum_naptime`) //nolint:errcheck
		b.d.Exec(`SELECT pg_reload_conf()`)               //nolint:errcheck
	})
	listing := benchListing(b.family)
	var total []float64
	for range cycles {
		f := b.finalize(sid, listing, false)
		total = append(total, ms(f.total))
		time.Sleep(2 * time.Second)
	}
	end := b.sizes()
	var avc, dead float64
	if err := b.d.QueryRow(`SELECT autovacuum_count, n_dead_tup FROM pg_stat_user_tables WHERE relname = 'asm_listed_addresses'`).Scan(&avc, &dead); err != nil {
		t.Fatal(err)
	}
	var pkDensity, addrDensity, deadPct, freePct float64
	if err := b.d.QueryRow(`SELECT (SELECT avg_leaf_density FROM pgstatindex('asm_listed_addresses_pkey')),
(SELECT avg_leaf_density FROM pgstatindex('asm_listed_addresses_address_idx')),
(SELECT dead_tuple_percent FROM pgstattuple('asm_listed_addresses')), (SELECT free_percent FROM pgstattuple('asm_listed_addresses'))`).
		Scan(&pkDensity, &addrDensity, &deadPct, &freePct); err != nil {
		t.Fatal(err)
	}
	tm, tp, _ := meanP95(total)
	t.Logf("bloat %s n=%d cycles=%d: total %s -> %s (table %s -> %s, pkey %s -> %s, address_idx %s -> %s); autovacuum runs %.0f, dead tuples %.0f, heap dead %.1f%% free %.1f%%, leaf density pkey %.1f%% address_idx %.1f%%; finalize tx mean %.1f ms p95 %.1f",
		variant, n, cycles, mib(start.total), mib(end.total), mib(start.table), mib(end.table), mib(start.pkey), mib(end.pkey),
		mib(start.addrIdx), mib(end.addrIdx), avc, dead, deadPct, freePct, pkDensity, addrDensity, tm, tp)
	t.Logf("RESULT bloat=%s n=%d cycles=%d start_mib=%.2f end_mib=%.2f growth=%.1f%% autovacuums=%.0f pkey_density=%.1f addr_density=%.1f tx_ms=%.1f",
		variant, n, cycles, start.total/(1<<20), end.total/(1<<20), 100*(end.total/start.total-1), avc, pkDensity, addrDensity, tm)
}

// benchListedContention runs finalizes of c schedules concurrently (one goroutine per schedule) and samples the
// ungranted advisory locks; the control runs two goroutines on one schedule, whose finalizes do share the lock key.
func benchListedContention(t *testing.T) {
	n := benchEnvInt("ARTEX_BENCH_LISTED_CONTENTION_N", 100)
	m := benchEnvInt("ARTEX_BENCH_LISTED_CONTENTION_M", 10)
	b := newBenchListedDB(t, "listedcontention")
	var sids []int64
	for i := range 4 {
		sids = append(sids, b.schedule(fmt.Sprintf("contention%d", i), n))
	}
	b.vacuumAnalyze()
	listing := benchListing(b.family)
	for _, sid := range sids {
		b.finalize(sid, listing, false) // warm-up
	}
	run := func(name string, schedules []int64) {
		var mu sync.Mutex
		var lat []float64
		stop := make(chan struct{})
		var waits, samples, maxWait int
		var sampler sync.WaitGroup
		sampler.Add(1)
		go func() {
			defer sampler.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				var w int
				if err := b.d.QueryRow(`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted`).Scan(&w); err == nil {
					samples++
					if w > 0 {
						waits++
					}
					maxWait = max(maxWait, w)
				}
				time.Sleep(2 * time.Millisecond)
			}
		}()
		t0 := time.Now()
		var wg sync.WaitGroup
		for _, sid := range schedules {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range m {
					f := b.finalize(sid, listing, false)
					mu.Lock()
					lat = append(lat, ms(f.total))
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		wall := time.Since(t0)
		close(stop)
		sampler.Wait()
		lm, lp, lx := meanP95(lat)
		t.Logf("contention %s: %d finalizes in %s; finalize tx mean %.1f ms p95 %.1f max %.1f; advisory waits seen in %d of %d samples (max %d waiting)",
			name, len(lat), wall.Round(time.Millisecond), lm, lp, lx, waits, samples, maxWait)
		t.Logf("RESULT contention=%s finalizes=%d wall_ms=%.0f tx_ms=%.1f tx_p95=%.1f advisory_wait_samples=%d/%d max_waiting=%d",
			name, len(lat), ms(wall), lm, lp, waits, samples, maxWait)
	}
	run("1_schedule", sids[:1])
	run("2_schedules", sids[:2])
	run("3_schedules", sids[:3])
	run("4_schedules", sids[:4])
	run("control_2_writers_1_schedule", []int64{sids[0], sids[0]})
}
