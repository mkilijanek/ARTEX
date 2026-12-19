package db

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db/dbtest"
)

// Issue #386 (C7 parity, gap 1): what unverified candidate rows would cost in the durable inventory, so that a finite
// per-run and retained-per-schedule bound can be chosen from measurements. Measurement only: no production code reads
// this file, and it asserts nothing but that the fixture writes and reads succeed.
//
// Gate: ARTEX_BENCH_ASM_CANDIDATES=1. Without it the test skips; with it, a missing or refused ARTEX_PG_DSN fails
// (dbtest.RequireServer), never skips. CI sets neither variable. Results go to ARTEX_BENCH_ASM_CANDIDATES_OUT (default
// asm-candidate-capacity.json). ARTEX_BENCH_ASM_CANDIDATES_CELLS overrides the matrix ("NxR[:mode],..."), and
// ARTEX_BENCH_ASM_CANDIDATES_REPS the repetitions (default 3).
//
// Shape (closest equivalent; no table fits exactly): the observation kind CHECK of migration 5015 has no candidate kind,
// so one candidate is stored as what #384 writes for a resolved host: an asm_assets row (ownership 'unverified', the
// classification the guard gives a candidate) plus one dns_a observation with one address. Synthetic data only:
// c<run>-<i>.example.test resolving into 192.0.2.128/25.
//
// Modes: "churn" gives every run N distinct hosts (worst case for asm_assets, which grows N x R); "stable" gives every run
// the same N hosts (asm_assets stays N, only asm_observations grows). Nothing prunes either table today
// (PruneASMArtifacts deletes run artifacts only), so R runs retain R x N observations.
//
// Per cell (a fresh temporary database each repetition): runs 1..R-1 are seeded with set-based INSERTs of the same row
// shape (untimed apart from seed_ms); run R is written through the real write path (prepareASMObservation, the schedule
// lock and recordASMObservationTx for every row) in ONE transaction, which is timed. A "percommit" cell instead writes
// every row in its own transaction through RecordASMObservation, which is what asmRecordObservations does today. Then:
// table and index size (pg_total_relation_size, pg_indexes_size) before and after run R, the read of run R
// (ListASMRunObservations), the assets.json-equivalent build (rows to asm.Asset, asm.Diff against run R-1 as baseline,
// asm.MarshalAssets) with its bytes, and the peak Go heap (HeapInuse sampled every millisecond after a GC) during the read
// and build. The in-memory fold of server/asmProject is not run (package db cannot import server); its input and output
// are the same rows and assets. EXPLAIN (ANALYZE, BUFFERS) of the read runs for the largest cell.

const asmCandSource = "asm_record_asset"

type asmCandCell struct {
	N, R int
	Mode string // churn|stable|percommit
}

func (c asmCandCell) String() string { return fmt.Sprintf("%dx%d:%s", c.N, c.R, c.Mode) }

func asmCandCells(t *testing.T) []asmCandCell {
	t.Helper()
	spec := os.Getenv("ARTEX_BENCH_ASM_CANDIDATES_CELLS")
	if spec == "" {
		spec = "100x1,1000x1,10000x1,50000x1,100x30,1000x30,10000x30,50000x30,10000x30:stable,50000x30:stable,1000x1:percommit"
	}
	var out []asmCandCell
	for _, f := range strings.Split(spec, ",") {
		f = strings.TrimSpace(f)
		mode := "churn"
		if a, b, ok := strings.Cut(f, ":"); ok {
			f, mode = a, b
		}
		ns, rs, ok := strings.Cut(f, "x")
		n, err1 := strconv.Atoi(ns)
		r, err2 := strconv.Atoi(rs)
		if !ok || err1 != nil || err2 != nil || n < 1 || r < 1 || (mode != "churn" && mode != "stable" && mode != "percommit") {
			t.Fatalf("bad cell %q", f)
		}
		out = append(out, asmCandCell{N: n, R: r, Mode: mode})
	}
	return out
}

func asmCandHost(c asmCandCell, run, i int) string {
	if c.Mode == "stable" {
		return fmt.Sprintf("c%d.example.test", i)
	}
	return fmt.Sprintf("c%d-%d.example.test", run, i)
}

func asmCandAddr(i int) string { return fmt.Sprintf("192.0.2.%d", 128+i%127) }

func asmCandRun(t *testing.T, d *DB, sid int64) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`INSERT INTO asm_runs(schedule_id, status) VALUES ($1, 'complete') RETURNING id`, sid).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// asmCandSeed writes run's N candidates with two set-based statements (same columns and values as the write path).
func asmCandSeed(t *testing.T, d *DB, c asmCandCell, sid, runID int64, run int, at time.Time) {
	t.Helper()
	keys, hosts, fields := make([]string, c.N), make([]string, c.N), make([]string, c.N)
	for i := 0; i < c.N; i++ {
		h := asmCandHost(c, run, i)
		k, err := asm.AssetKey(sid, h)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(map[string]any{"addrs": []string{asmCandAddr(i)}})
		keys[i], hosts[i], fields[i] = k, h, string(b)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`INSERT INTO asm_assets AS a (schedule_id, asset_key, host, ownership, first_seen, last_seen)
SELECT $1, k, h, 'unverified', $4, $4 FROM unnest($2::text[], $3::text[]) AS u(k, h)
ON CONFLICT (schedule_id, asset_key) DO UPDATE SET first_seen = LEAST(a.first_seen, EXCLUDED.first_seen), last_seen = GREATEST(a.last_seen, EXCLUDED.last_seen)`,
		sid, keys, hosts, at); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO asm_observations (schedule_id, run_id, subject_kind, subject_key, kind, asset_key, basis, source, fields, evidence_ref, observed_at)
SELECT $1, $2, 'asset', k, 'dns_a', k, 'observed', $3, f::jsonb, 'ev' || ord, $6 FROM unnest($4::text[], $5::text[]) WITH ORDINALITY AS u(k, f, ord)`,
		sid, runID, asmCandSource, keys, fields, at); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func asmCandInputs(t *testing.T, c asmCandCell, sid, runID int64, run int, at time.Time) []*asmPrepared {
	t.Helper()
	out := make([]*asmPrepared, c.N)
	for i := 0; i < c.N; i++ {
		p, err := prepareASMObservation(ASMObservationInput{ScheduleID: sid, RunID: runID,
			Asset: ASMAssetInput{Host: asmCandHost(c, run, i), Ownership: asm.OwnershipUnverified},
			Kind:  "dns_a", Source: asmCandSource, Fields: map[string]any{"addrs": []string{asmCandAddr(i)}},
			EvidenceRef: fmt.Sprintf("ev%d", i+1), ObservedAt: at})
		if err != nil {
			t.Fatal(err)
		}
		out[i] = p
	}
	return out
}

// asmCandWriteRun writes run R through the real write path and returns the wall time of the database part.
func asmCandWriteRun(t *testing.T, d *DB, c asmCandCell, sid, runID int64, run int, at time.Time) time.Duration {
	t.Helper()
	ctx := context.Background()
	if c.Mode == "percommit" {
		ins := make([]ASMObservationInput, c.N)
		for i := range ins {
			ins[i] = ASMObservationInput{ScheduleID: sid, RunID: runID,
				Asset: ASMAssetInput{Host: asmCandHost(c, run, i), Ownership: asm.OwnershipUnverified},
				Kind:  "dns_a", Source: asmCandSource, Fields: map[string]any{"addrs": []string{asmCandAddr(i)}},
				EvidenceRef: fmt.Sprintf("ev%d", i+1), ObservedAt: at}
		}
		start := time.Now()
		for _, in := range ins {
			if _, err := d.RecordASMObservation(ctx, in); err != nil {
				t.Fatal(err)
			}
		}
		return time.Since(start)
	}
	ps := asmCandInputs(t, c, sid, runID, run, at)
	start := time.Now()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockASMInventory(ctx, tx, sid); err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		if _, err := recordASMObservationTx(ctx, tx, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return time.Since(start)
}

type asmCandSize struct {
	Rows, Total, Indexes int64
}

func asmCandSizes(t *testing.T, d *DB) map[string]asmCandSize {
	t.Helper()
	out := map[string]asmCandSize{}
	for _, tbl := range []string{"asm_assets", "asm_observations"} {
		var s asmCandSize
		if err := d.QueryRow(`SELECT (SELECT count(*) FROM `+tbl+`), pg_total_relation_size($1::regclass), pg_indexes_size($1::regclass)`, tbl).
			Scan(&s.Rows, &s.Total, &s.Indexes); err != nil {
			t.Fatal(err)
		}
		out[tbl] = s
	}
	return out
}

// asmCandAssets is the assets.json-equivalent of rows: one asm.Asset per host, its addresses from dns_a.
func asmCandAssets(rows []ASMRunObservation) []asm.Asset {
	byHost := map[string]*asm.Asset{}
	var order []string
	for _, o := range rows {
		a := byHost[o.Host]
		if a == nil {
			a = &asm.Asset{Host: o.Host, Ownership: o.Ownership, ThirdParty: o.ThirdParty, ExternalHosting: o.ExternalHosting,
				FirstSeen: o.AssetFirstSeen, Ports: []asm.Port{}}
			byHost[o.Host] = a
			order = append(order, o.Host)
		}
		if o.ObservedAt.After(a.LastSeen) {
			a.LastSeen = o.ObservedAt
		}
		if o.Kind == "dns_a" {
			if in, ok := o.Fields["addrs"].([]any); ok {
				for _, e := range in {
					if s, ok := e.(string); ok {
						a.IPs = append(a.IPs, s)
					}
				}
			}
		}
	}
	out := make([]asm.Asset, 0, len(order))
	for _, h := range order {
		out = append(out, *byHost[h])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}

// asmCandPeakHeap samples HeapInuse every millisecond until stop is called and returns the peak above the start value.
func asmCandPeakHeap() (stop func() (peak, base uint64)) {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	base := m.HeapInuse
	var peak atomic.Uint64
	peak.Store(base)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tk := time.NewTicker(time.Millisecond)
		defer tk.Stop()
		var ms runtime.MemStats
		for {
			select {
			case <-done:
				return
			case <-tk.C:
				runtime.ReadMemStats(&ms)
				if ms.HeapInuse > peak.Load() {
					peak.Store(ms.HeapInuse)
				}
			}
		}
	}()
	return func() (uint64, uint64) {
		close(done)
		wg.Wait()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		if ms.HeapInuse > peak.Load() {
			peak.Store(ms.HeapInuse)
		}
		return peak.Load(), base
	}
}

const asmCandReadSQL = `SELECT a.host, a.ownership, a.third_party, a.external_hosting, a.first_seen, a.last_seen,
  COALESCE(o.endpoint_key, ''), COALESCE(host(e.ip), ''), COALESCE(e.port, 0), COALESCE(e.transport, ''), COALESCE(e.scheme, ''),
  COALESCE(e.vhost, ''), o.kind, o.basis, o.source, o.fields::text, o.evidence_ref, o.observed_at
FROM asm_observations o
JOIN asm_assets a ON a.schedule_id = o.schedule_id AND a.asset_key = o.asset_key
LEFT JOIN asm_endpoints e ON e.schedule_id = o.schedule_id AND e.endpoint_key = o.endpoint_key
WHERE o.schedule_id = $1 AND o.run_id = $2
ORDER BY a.host, o.kind, COALESCE(o.endpoint_key, ''), o.source COLLATE "C"`

func asmCandOne(t *testing.T, srv *dbtest.Server, c asmCandCell, rep int, explain bool) map[string]any {
	t.Helper()
	ctx := context.Background()
	label := fmt.Sprintf("asmcand_%d_%d_%s_%d", c.N, c.R, c.Mode, rep)
	d := startup(t, dbtest.TempDatabase(t, srv, label).DSN)
	sid := apiTestSchedule(t, d, "cand")
	t0 := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	res := map[string]any{"cell": c.String(), "rep": rep, "load_before": apiCapLoad()}
	seedStart := time.Now()
	var prevRun int64
	for run := 1; run < c.R; run++ {
		id := asmCandRun(t, d, sid)
		asmCandSeed(t, d, c, sid, id, run, t0.Add(time.Duration(run)*24*time.Hour))
		prevRun = id
	}
	res["seed_ms"] = time.Since(seedStart).Milliseconds()
	if _, err := d.Exec(`ANALYZE asm_assets; ANALYZE asm_observations`); err != nil {
		t.Fatal(err)
	}
	before := asmCandSizes(t, d)
	runID := asmCandRun(t, d, sid)
	ins := asmCandWriteRun(t, d, c, sid, runID, c.R, t0.Add(time.Duration(c.R)*24*time.Hour))
	if _, err := d.Exec(`ANALYZE asm_assets; ANALYZE asm_observations`); err != nil {
		t.Fatal(err)
	}
	after := asmCandSizes(t, d)
	res["insert_run_ms"] = float64(ins.Microseconds()) / 1000
	res["insert_rows_per_s"] = float64(c.N) / ins.Seconds()
	res["sizes_before_last_run"], res["sizes_after"] = before, after
	growth := map[string]any{}
	for tbl, a := range after {
		b := before[tbl]
		growth[tbl] = map[string]int64{"rows": a.Rows - b.Rows, "total_bytes": a.Total - b.Total, "index_bytes": a.Indexes - b.Indexes}
	}
	res["last_run_growth"] = growth
	var allBytes, allRows int64
	for _, a := range after {
		allBytes += a.Total
	}
	allRows = after["asm_observations"].Rows
	res["total_bytes_per_retained_observation"] = float64(allBytes) / float64(max(1, allRows))

	var base []asm.Asset
	if prevRun != 0 {
		rows, err := d.ListASMRunObservations(ctx, sid, prevRun)
		if err != nil {
			t.Fatal(err)
		}
		base = asmCandAssets(rows)
	}
	stop := asmCandPeakHeap()
	var ms0 runtime.MemStats
	runtime.ReadMemStats(&ms0)
	r0 := time.Now()
	rows, err := d.ListASMRunObservations(ctx, sid, runID)
	if err != nil {
		t.Fatal(err)
	}
	readDur := time.Since(r0)
	p0 := time.Now()
	cur := asmCandAssets(rows)
	out := asm.Diff(asm.Snapshot{Assets: base}, asm.Snapshot{Assets: cur}, asm.DiffOptions{Complete: true, Now: t0.Add(time.Duration(c.R) * 24 * time.Hour)})
	b, err := asm.MarshalAssets(out.Assets)
	if err != nil {
		t.Fatal(err)
	}
	projDur := time.Since(p0)
	peak, hbase := stop()
	var ms1 runtime.MemStats
	runtime.ReadMemStats(&ms1)
	if len(rows) != c.N || len(cur) != c.N {
		t.Fatalf("read %d rows, %d assets; want %d", len(rows), len(cur), c.N)
	}
	res["read_ms"] = float64(readDur.Microseconds()) / 1000
	res["build_diff_marshal_ms"] = float64(projDur.Microseconds()) / 1000
	res["assets_json_bytes"] = len(b)
	res["assets_json_assets"] = len(out.Assets)
	res["assets_json_bytes_per_asset"] = float64(len(b)) / float64(max(1, len(out.Assets)))
	res["peak_heap_inuse_above_base_bytes"] = peak - hbase
	res["total_alloc_bytes"] = ms1.TotalAlloc - ms0.TotalAlloc
	res["pg"] = apiCapPGInfo(t, d)
	if explain {
		er, err := d.Query(`EXPLAIN (ANALYZE, BUFFERS) `+asmCandReadSQL, sid, runID)
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for er.Next() {
			var l string
			if err := er.Scan(&l); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, l)
		}
		er.Close()
		res["explain"] = plan
	}
	res["load_after"] = apiCapLoad()
	return res
}

func TestASMCandidateCapacity(t *testing.T) {
	if os.Getenv("ARTEX_BENCH_ASM_CANDIDATES") != "1" {
		t.Skip("candidate capacity measurement (#386) runs only with ARTEX_BENCH_ASM_CANDIDATES=1")
	}
	srv := dbtest.RequireServer(t)
	out := os.Getenv("ARTEX_BENCH_ASM_CANDIDATES_OUT")
	if out == "" {
		out = "asm-candidate-capacity.json"
	}
	reps := 3
	if s := os.Getenv("ARTEX_BENCH_ASM_CANDIDATES_REPS"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			t.Fatalf("bad ARTEX_BENCH_ASM_CANDIDATES_REPS %q", s)
		}
		reps = n
	}
	cells := asmCandCells(t)
	largest := 0
	for i, c := range cells {
		if c.N*c.R > cells[largest].N*cells[largest].R {
			largest = i
		}
	}
	results := map[string]any{"started_at": time.Now().UTC().Format(time.RFC3339), "load_start": apiCapLoad(),
		"gomaxprocs": runtime.GOMAXPROCS(0), "label": "diagnostic, shared host", "reps": reps}
	var samples []map[string]any
	write := func() {
		results["samples"] = samples
		b, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	defer write()
	for rep := 1; rep <= reps; rep++ {
		for i, c := range cells {
			// A subtest per sample, so its temporary database is dropped before the next one is filled.
			t.Run(fmt.Sprintf("%s/rep%d", c, rep), func(t *testing.T) {
				s := asmCandOne(t, srv, c, rep, i == largest && rep == reps)
				t.Logf("insert %.0f ms, read %.1f ms, build %.1f ms, assets.json %d B", s["insert_run_ms"], s["read_ms"], s["build_diff_marshal_ms"], s["assets_json_bytes"])
				samples = append(samples, s)
			})
			write()
		}
	}
	results["finished_at"] = time.Now().UTC().Format(time.RFC3339)
	results["memory_end"] = apiCapMem()
}
