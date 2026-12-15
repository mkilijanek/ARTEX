package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Issue #426: the end-to-end cost of a maximum-size offline OpenAPI import, at 50 % and 100 % of the schedule's
// operation limit. A measurement, not a correctness test: it runs only with ARTEX_API_CAPACITY=1 (a skip is not a pass)
// and asserts only that the fixture is admissible and that the expected imports succeed or time out. Results go to
// ARTEX_API_CAPACITY_IMPORT_OUT (default api-import-capacity.json).
//
// The document is the largest the default limits admit with ten parameters per operation: 2,000 GET operations, each
// with ten $ref'd required query parameters (20,000 parameters, 40,000 claims, the repository's claim limit). Inline
// parameters would not fit the 50,000-node JSON limit. Variant bits choose string or integer per parameter, so documents
// with the same members and other claims have other revision ids.
//
// Phases are timed separately on the same document (normalization, mapping, then the ingest under what is left of the
// 10 s deadline, exactly as asmImportOfflineOpenAPI does), and the real entry point is timed end to end on every sample.
// A sample over the deadline is counted as a timeout, never discarded.

func asmImportCapDoc(nOps, nParams, opFrom, variant int) []byte {
	var b strings.Builder
	b.WriteString(`{"openapi":"3.1.0","info":{"title":"t","version":"1"},"components":{"parameters":{`)
	for j := 0; j < nParams; j++ {
		typ := "string"
		if variant>>j&1 == 1 {
			typ = "integer"
		}
		if j > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"q%d":{"name":"q%s","in":"query","required":true,"schema":{"type":"%s"}}`, j, asmImportLetters(j), typ)
	}
	b.WriteString(`}},"paths":{`)
	refs := make([]string, nParams)
	for j := range refs {
		refs[j] = fmt.Sprintf(`{"$ref":"#/components/parameters/q%d"}`, j)
	}
	params := strings.Join(refs, ",")
	for i := 0; i < nOps; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"/%s":{"get":{"parameters":[%s]}}`, asmImportLetters(opFrom+i), params)
	}
	b.WriteString(`}}`)
	return []byte(b.String())
}

type asmImportCapDur []time.Duration

func (s asmImportCapDur) ms(p float64) float64 {
	if len(s) == 0 {
		return 0
	}
	c := append(asmImportCapDur(nil), s...)
	sort.Slice(c, func(i, j int) bool { return c[i] < c[j] })
	k := int(math.Ceil(p/100*float64(len(c)))) - 1 // nearest rank
	if k < 0 {
		k = 0
	}
	return float64(c[k].Microseconds()) / 1000
}

func (s asmImportCapDur) summary() map[string]any {
	raw := make([]float64, len(s))
	for i, d := range s {
		raw[i] = float64(d.Microseconds()) / 1000
	}
	return map[string]any{"n": len(s), "p50_ms": s.ms(50), "p95_ms": s.ms(95), "max_ms": s.ms(100), "raw_ms": raw}
}

func asmImportCapLoad() string {
	b, _ := os.ReadFile("/proc/loadavg")
	return strings.TrimSpace(string(b))
}

type asmImportCapPhases struct {
	normalize, mapping, ingest, phasesTotal, endToEnd asmImportCapDur
	timeouts, phaseTimeouts                           int
	errs                                              []string
}

func (p *asmImportCapPhases) summary() map[string]any {
	return map[string]any{"normalize": p.normalize.summary(), "mapping": p.mapping.summary(), "ingest": p.ingest.summary(),
		"normalize_map_ingest_sum": p.phasesTotal.summary(), "end_to_end_asmImportOfflineOpenAPI": p.endToEnd.summary(),
		"end_to_end_timeouts": p.timeouts, "end_to_end_timeout_rate": float64(p.timeouts) / float64(max(1, len(p.endToEnd))),
		"phase_run_timeouts": p.phaseTimeouts, "other_errors": p.errs}
}

// asmImportCapPhaseRun times one document: phase by phase: the steps of asmImportOfflineOpenAPI under one 10 s deadline, committed.
// It stores the revision, so an end-to-end run of the same document would be a replay; the caller passes another
// document (or origin) to asmImportCapEndToEnd.
func asmImportCapPhaseRun(t *testing.T, f *asmFixture, doc []byte, mapping asm.APIOriginIdentity, ph *asmImportCapPhases) (db.APIRevisionInput, bool) {
	t.Helper()
	sched, err := f.s.m.pg.GetASMSchedule(context.Background(), f.sched.ID)
	if err != nil {
		t.Fatal(err)
	}
	base, _, err := sched.Parse()
	if err != nil {
		t.Fatal(err)
	}
	scopeRev, err := asm.APIScopeRevision(base)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), asmImportTimeout)
	defer cancel()
	res, err := asm.NormalizeOfflineOpenAPI(ctx, doc, asm.DefaultOfflineOpenAPILimits(), mapping,
		asm.OfflineOpenAPIPolicy{ApprovePath: asmImportPathPolicy, ApproveName: asmAPIFieldPolicy})
	t1 := time.Now()
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	in, err := asmImportRevision(res, mapping, scopeRev, f.s.asmRT().clock.Now().UTC())
	t2 := time.Now()
	if err != nil {
		t.Fatalf("mapping: %v", err)
	}
	_, err = f.s.m.pg.IngestAPIRevision(ctx, in)
	t3 := time.Now()
	ph.normalize = append(ph.normalize, t1.Sub(start))
	ph.mapping = append(ph.mapping, t2.Sub(t1))
	ph.ingest = append(ph.ingest, t3.Sub(t2))
	ph.phasesTotal = append(ph.phasesTotal, t3.Sub(start))
	switch {
	case err == nil:
		return in, true
	case errors.Is(err, context.DeadlineExceeded):
		ph.phaseTimeouts++
		return in, false
	default:
		ph.errs = append(ph.errs, err.Error())
		return in, false
	}
}

func asmImportCapEndToEnd(t *testing.T, f *asmFixture, doc []byte, mapping asm.APIOriginIdentity, ph *asmImportCapPhases) bool {
	t.Helper()
	start := time.Now()
	_, err := f.s.asmImportOfflineOpenAPI(context.Background(), f.sched.ID, doc, mapping)
	ph.endToEnd = append(ph.endToEnd, time.Since(start))
	switch {
	case err == nil:
		return true
	case errors.Is(err, context.DeadlineExceeded):
		ph.timeouts++
	default:
		ph.errs = append(ph.errs, err.Error())
	}
	return false
}

// asmImportCapForget deletes an import source and its operations and parameters again (first-insert samples), so the
// occupancy does not drift.
func asmImportCapForget(t *testing.T, pg *db.DB, sid int64, mapping asm.APIOriginIdentity) {
	t.Helper()
	org, err := asm.NewAPIOrigin(mapping)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DELETE FROM asm_api_sources WHERE schedule_id = $1 AND source_id = 'import-' || $2`,
		`DELETE FROM asm_api_parameters WHERE schedule_id = $1 AND operation_id IN (SELECT operation_id FROM asm_api_operations WHERE schedule_id = $1 AND origin_id = $2)`,
		`DELETE FROM asm_api_operations WHERE schedule_id = $1 AND origin_id = $2`,
		`DELETE FROM asm_api_origins WHERE schedule_id = $1 AND origin_id = $2`,
	} {
		if _, err := pg.Exec(q, sid, org.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOfflineImportCapacityMaxSize(t *testing.T) {
	if os.Getenv("ARTEX_API_CAPACITY") != "1" {
		t.Skip("capacity measurement runs only with ARTEX_API_CAPACITY=1")
	}
	out := os.Getenv("ARTEX_API_CAPACITY_IMPORT_OUT")
	if out == "" {
		out = "api-import-capacity.json"
	}
	const ops, params = 2000, 10
	f := newASMFixtureWith(t, "", nil)
	pg, sid := f.s.m.pg, f.sched.ID
	mapping := func(name string) asm.APIOriginIdentity {
		return asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "www.asm-t.example", BasePath: "/" + name}
	}
	results := map[string]any{"load_start": asmImportCapLoad(), "deadline_ms": asmImportTimeout.Milliseconds()}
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

	// Admissibility of the maximum document, and normalization plus mapping alone (no database).
	doc := asmImportCapDoc(ops, params, 0, 0)
	res, err := asm.NormalizeOfflineOpenAPI(context.Background(), doc, asm.DefaultOfflineOpenAPILimits(), mapping("probe"),
		asm.OfflineOpenAPIPolicy{ApprovePath: asmImportPathPolicy, ApproveName: asmAPIFieldPolicy})
	if err != nil {
		t.Fatalf("the maximum document is not admissible: %v", err)
	}
	in, err := asmImportRevision(res, mapping("probe"), "scope", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	claims := 0
	for _, p := range in.Parameters {
		claims += len(p.Claims)
	}
	if len(in.Operations) != ops || len(in.Parameters) != ops*params || claims != 2*ops*params {
		t.Fatalf("document maps to %d operations, %d parameters, %d claims", len(in.Operations), len(in.Parameters), claims)
	}
	results["document"] = map[string]any{"bytes": len(doc), "operations": len(in.Operations), "parameters": len(in.Parameters), "claims": claims}
	var norm, mp asmImportCapDur
	for i := 0; i < 20; i++ {
		s := time.Now()
		r, err := asm.NormalizeOfflineOpenAPI(context.Background(), doc, asm.DefaultOfflineOpenAPILimits(), mapping("probe"),
			asm.OfflineOpenAPIPolicy{ApprovePath: asmImportPathPolicy, ApproveName: asmAPIFieldPolicy})
		norm = append(norm, time.Since(s))
		if err != nil {
			t.Fatal(err)
		}
		s = time.Now()
		if _, err := asmImportRevision(r, mapping("probe"), "scope", time.Now()); err != nil {
			t.Fatal(err)
		}
		mp = append(mp, time.Since(s))
	}
	results["no_database"] = map[string]any{"normalize": norm.summary(), "mapping": mp.summary()}
	write()

	// Fill with imports of other origins (no deadline: the fill is setup), 2,000 operations each.
	filled, fills := 0, 0
	var fillDur asmImportCapDur
	sched, err := pg.GetASMSchedule(context.Background(), sid)
	if err != nil {
		t.Fatal(err)
	}
	scheduleScope, _, err := sched.Parse()
	if err != nil {
		t.Fatal(err)
	}
	scopeRev, err := asm.APIScopeRevision(scheduleScope)
	if err != nil {
		t.Fatal(err)
	}
	// store imports a document without the deadline (setup, not measured), with the schedule's scope revision, so it is
	// the revision the entry point would store.
	store := func(doc []byte, m asm.APIOriginIdentity) {
		r, err := asm.NormalizeOfflineOpenAPI(context.Background(), doc, asm.DefaultOfflineOpenAPILimits(), m,
			asm.OfflineOpenAPIPolicy{ApprovePath: asmImportPathPolicy, ApproveName: asmAPIFieldPolicy})
		if err != nil {
			t.Fatal(err)
		}
		in, err := asmImportRevision(r, m, scopeRev, f.s.asmRT().clock.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pg.IngestAPIRevision(context.Background(), in); err != nil {
			t.Fatalf("store: %v", err)
		}
	}
	fillTo := func(target int) {
		for filled < target {
			n := min(ops, target-filled)
			s := time.Now()
			store(asmImportCapDoc(n, params, 0, 0), mapping("fill"+asmImportLetters(fills)))
			if n == ops {
				fillDur = append(fillDur, time.Since(s))
			}
			filled += n
			fills++
		}
	}
	onlyLevel := os.Getenv("ARTEX_API_CAPACITY_LEVEL") // measure one level only (the fill still runs)
	var levels []map[string]any
	for _, pct := range []int{50, 100} {
		target := 50000 * pct / 100
		lv := map[string]any{"level_pct": pct, "load_before": asmImportCapLoad()}
		firstAt := target
		if pct == 100 {
			firstAt = target - ops
		}
		if pct == 50 {
			// The probe origin's first document counts towards the occupancy.
			fillTo(firstAt - ops)
			store(asmImportCapDoc(ops, params, 0, 1), mapping("probe"))
			filled += ops
		} else {
			fillTo(firstAt)
		}
		if onlyLevel == "50" && pct == 100 {
			break // nothing left to measure: do not fill a level that is not measured
		}
		if onlyLevel != "" && onlyLevel != fmt.Sprint(pct) {
			fillTo(target)
			continue
		}
		// First insert: a new origin per sample, deleted again afterwards. The phase run and the end-to-end run use two
		// origins, so both are first inserts.
		first := &asmImportCapPhases{}
		for k := 0; k < 10; k++ {
			ma, mb := mapping(fmt.Sprintf("new%sa", asmImportLetters(pct*100+k))), mapping(fmt.Sprintf("new%sb", asmImportLetters(pct*100+k)))
			asmImportCapPhaseRun(t, f, asmImportCapDoc(ops, params, 0, 0), ma, first)
			asmImportCapForget(t, pg, sid, ma)
			asmImportCapEndToEnd(t, f, asmImportCapDoc(ops, params, 0, 0), mb, first)
			asmImportCapForget(t, pg, sid, mb)
		}
		lv["first_insert"] = first.summary()
		lv["first_insert_occupancy_operations"] = firstAt
		fillTo(target)
		// Re-observation: a new document of the probe origin with the same members (other claim values): the phase run
		// takes variant 2k, the end-to-end run variant 2k+1, each a new revision against its predecessor.
		reobs := &asmImportCapPhases{}
		var lastDoc []byte
		for k := 0; k < 20; k++ {
			v := 2 + pct*64 + 2*k
			asmImportCapPhaseRun(t, f, asmImportCapDoc(ops, params, 0, v), mapping("probe"), reobs)
			lastDoc = asmImportCapDoc(ops, params, 0, v+1)
			asmImportCapEndToEnd(t, f, lastDoc, mapping("probe"), reobs)
		}
		lv["reobservation"] = reobs.summary()
		// Exact replay of the last document, end to end. The last sample may have timed out, so it is stored first
		// without the deadline (a no-op when it is already stored).
		store(lastDoc, mapping("probe"))
		replay := &asmImportCapPhases{}
		for k := 0; k < 20; k++ {
			asmImportCapEndToEnd(t, f, lastDoc, mapping("probe"), replay)
		}
		lv["replay"] = replay.summary()
		lv["operations"] = filled
		lv["load_after"] = asmImportCapLoad()
		levels = append(levels, lv)
		results["levels"] = levels
		write()
		t.Logf("%d%%: first e2e p50/p95 %.0f/%.0f ms (%d timeouts), re-observation e2e p50/p95 %.0f/%.0f ms (%d timeouts), replay p50 %.0f ms",
			pct, first.endToEnd.ms(50), first.endToEnd.ms(95), first.timeouts, reobs.endToEnd.ms(50), reobs.endToEnd.ms(95), reobs.timeouts, replay.endToEnd.ms(50))
	}
	results["fill"] = fillDur.summary()
	results["load_end"] = asmImportCapLoad()
}
