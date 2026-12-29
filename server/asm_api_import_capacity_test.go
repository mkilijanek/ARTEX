package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Issue #426: the capacity gate of the offline OpenAPI import, at 50 % and 100 % of the schedule's operation limit, through
// the production path with the deadlines of variant (a) (asmImportDeadline: 30 s for a large import, 10 s otherwise). It
// runs only with ARTEX_API_CAPACITY=1 (a skip is not a pass). Results go to ARTEX_API_CAPACITY_IMPORT_OUT (default
// api-import-capacity.json).
//
// Two shapes, each the largest of its deadline class, with ten $ref'd required query parameters per GET operation (31 rows
// an operation): "large", 2,000 operations (20,000 parameters, 40,000 claims: the largest the default limits admit; inline
// parameters would not fit the 50,000-node JSON limit), and "normal", 499 operations (15,469 rows, just under
// asmImportLargeRows). Each parameter's type is chosen by a base-4 digit of the variant (string, integer, number,
// boolean), so documents with the same members and other claims have other revision ids; every measured document is
// checked to be new for its source before it is timed (a replay would be a fast, meaningless sample).
//
// Verdict per level, shape and set (the owner's #426 criteria): p95 at or below the class deadline and zero timeouts, end
// to end and in the phase runs, and no other error. A failing set fails the test. A sample over its deadline is counted,
// never discarded; timeouts are counted against every sample of the set.
//
// Environment:
//   - ARTEX_API_CAPACITY_REOBS: re-observation samples per level and shape (default 20; each is one phase run and one end
//     to end run). The ≥300 worst-case measurement of the owner's decision sets it.
//   - ARTEX_API_CAPACITY_RETENTION: 1 (default) fills every probe source to db.APIRetainRevisions revisions before its
//     re-observations, so each measured re-import also prunes the oldest revision inside its transaction (retention steady
//     state, #426 comment 8171112640). The fill is setup, untimed: about 100 large and 100 normal stores per run. 0 skips
//     it; the JSON then says the samples are not at steady state.
//   - ARTEX_API_CAPACITY_LEVEL: measure one level only (the fill still runs).
//
// Shrinking API (#801 review): after the other sets of the last measured level, "reobservation_shrink" imports normal
// (499-operation) documents into the large probe source, whose retained revisions are all 2,000-operation ones at
// steady state, so each measured import diffs against a large predecessor and prunes a large revision. It has at most
// db.APIRetainRevisions/2 samples of two imports each (after that the oldest retained revision is a small one) and the
// normal deadline.

// asmImportCapTypes are the parameter types of the documents; parameter j takes the j-th base-4 digit of the variant
// (variants 0 and 1 are the documents of the earlier measurements).
var asmImportCapTypes = [4]string{"string", "integer", "number", "boolean"}

func asmImportCapDoc(nOps, nParams, opFrom, variant int) []byte {
	var b strings.Builder
	b.WriteString(`{"openapi":"3.1.0","info":{"title":"t","version":"1"},"components":{"parameters":{`)
	for j, v := 0, variant; j < nParams; j, v = j+1, v/4 {
		typ := asmImportCapTypes[v%4]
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
	limit                                             time.Duration // the class deadline of the set's documents
}

// verdict is the owner's #426 criterion for one set: p95 at or below the deadline and zero timeouts, end to end and in
// the phase runs (when the set has them), and no other error.
func (p *asmImportCapPhases) verdict() (string, []string) {
	var why []string
	lim := float64(p.limit.Milliseconds())
	if p.limit <= 0 {
		why = append(why, "no deadline recorded")
	}
	if len(p.endToEnd) == 0 {
		why = append(why, "no end-to-end sample")
	}
	if v := p.endToEnd.ms(95); v > lim {
		why = append(why, fmt.Sprintf("end-to-end p95 %.0f ms > %.0f ms", v, lim))
	}
	if v := p.phasesTotal.ms(95); len(p.phasesTotal) > 0 && v > lim {
		why = append(why, fmt.Sprintf("phase-run p95 %.0f ms > %.0f ms", v, lim))
	}
	if p.timeouts > 0 || p.phaseTimeouts > 0 {
		why = append(why, fmt.Sprintf("timeouts: %d/%d end to end, %d/%d phase runs", p.timeouts, len(p.endToEnd), p.phaseTimeouts, len(p.phasesTotal)))
	}
	if len(p.errs) > 0 {
		why = append(why, fmt.Sprintf("%d other errors", len(p.errs)))
	}
	if len(why) > 0 {
		return "FAIL", why
	}
	return "PASS", nil
}

func (p *asmImportCapPhases) summary() map[string]any {
	v, why := p.verdict()
	return map[string]any{"normalize": p.normalize.summary(), "mapping": p.mapping.summary(), "ingest": p.ingest.summary(),
		"normalize_map_ingest_sum": p.phasesTotal.summary(), "end_to_end_asmImportOfflineOpenAPI": p.endToEnd.summary(),
		"end_to_end_timeouts": p.timeouts, "end_to_end_timeout_rate": float64(p.timeouts) / float64(max(1, len(p.endToEnd))),
		"phase_run_timeouts": p.phaseTimeouts, "other_errors": p.errs, "deadline_ms": p.limit.Milliseconds(),
		"verdict": v, "verdict_reasons": why}
}

// asmImportCapPhaseRun times one document phase by phase: the steps of asmImportOfflineOpenAPI (asmIngestSpec) under its
// deadlines, committed: normalization under asmImportTimeout, then the ingest under the class deadline of the mapped
// revision (asmImportDeadline), both from the same start.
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
	nctx, ncancel := context.WithDeadline(context.Background(), asmImportNormalizeBy(start))
	defer ncancel()
	res, err := asm.NormalizeOfflineOpenAPI(nctx, doc, asm.DefaultOfflineOpenAPILimits(), mapping,
		asmImportPolicy())
	t1 := time.Now()
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	in, err := asmImportRevision(res, mapping, scopeRev, f.s.asmRT().clock.Now().UTC())
	t2 := time.Now()
	if err != nil {
		t.Fatalf("mapping: %v", err)
	}
	if lim := asmImportDeadline(in, asmImportSource); ph.limit != lim {
		t.Fatalf("the document's deadline class is %v, the set's %v", lim, ph.limit)
	}
	ctx, cancel := context.WithDeadline(context.Background(), asmImportIngestBy(start, in, asmImportSource))
	defer cancel()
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
	reobsN := 20
	if v := os.Getenv("ARTEX_API_CAPACITY_REOBS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("ARTEX_API_CAPACITY_REOBS=%q is not a positive number", v)
		}
		reobsN = n
	}
	steady := os.Getenv("ARTEX_API_CAPACITY_RETENTION") != "0"
	const ops, smallOps, params = 2000, 499, 10
	f := newASMFixtureWith(t, "", nil)
	pg, sid := f.s.m.pg, f.sched.ID
	mapping := func(name string) asm.APIOriginIdentity {
		return asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "www.asm-t.example", BasePath: "/" + name}
	}
	results := map[string]any{"load_start": asmImportCapLoad(),
		"deadlines": map[string]any{"normal_ms": asmImportTimeout.Milliseconds(), "large_ms": asmImportLargeTimeout.Milliseconds(),
			"large_rows_threshold": asmImportLargeRows},
		"reobservation_samples": reobsN, "retention_steady_state": steady, "retain_revisions": db.APIRetainRevisions}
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

	// Admissibility and class of both shapes, and normalization plus mapping alone (no database).
	shapeOf := func(n int) (db.APIRevisionInput, map[string]any) {
		doc := asmImportCapDoc(n, params, 0, 0)
		res, err := asm.NormalizeOfflineOpenAPI(context.Background(), doc, asm.DefaultOfflineOpenAPILimits(), mapping("probe"),
			asmImportPolicy())
		if err != nil {
			t.Fatalf("the %d-operation document is not admissible: %v", n, err)
		}
		in, err := asmImportRevision(res, mapping("probe"), "scope", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		claims := 0
		for _, p := range in.Parameters {
			claims += len(p.Claims)
		}
		if len(in.Operations) != n || len(in.Parameters) != n*params || claims != 2*n*params {
			t.Fatalf("document maps to %d operations, %d parameters, %d claims", len(in.Operations), len(in.Parameters), claims)
		}
		return in, map[string]any{"bytes": len(doc), "operations": len(in.Operations), "parameters": len(in.Parameters), "claims": claims,
			"rows": asmImportRows(in), "deadline_ms": asmImportDeadline(in, asmImportSource).Milliseconds()}
	}
	largeIn, largeShape := shapeOf(ops)
	smallIn, smallShape := shapeOf(smallOps)
	largeLim, smallLim := asmImportDeadline(largeIn, asmImportSource), asmImportDeadline(smallIn, asmImportSource)
	if largeLim != asmImportLargeTimeout || smallLim != asmImportTimeout {
		t.Fatalf("classes: %d operations -> %v, %d operations -> %v; want the large and the normal deadline", ops, largeLim, smallOps, smallLim)
	}
	results["document"] = largeShape
	results["document_normal"] = smallShape
	var norm, mp asmImportCapDur
	doc := asmImportCapDoc(ops, params, 0, 0)
	for i := 0; i < 20; i++ {
		s := time.Now()
		r, err := asm.NormalizeOfflineOpenAPI(context.Background(), doc, asm.DefaultOfflineOpenAPILimits(), mapping("probe"),
			asmImportPolicy())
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
	// revisionOf maps a document as the entry point would (the schedule's scope revision).
	revisionOf := func(doc []byte, m asm.APIOriginIdentity) db.APIRevisionInput {
		r, err := asm.NormalizeOfflineOpenAPI(context.Background(), doc, asm.DefaultOfflineOpenAPILimits(), m,
			asmImportPolicy())
		if err != nil {
			t.Fatal(err)
		}
		in, err := asmImportRevision(r, m, scopeRev, f.s.asmRT().clock.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return in
	}
	// store imports a document without the deadline (setup, not measured), with the schedule's scope revision, so it is
	// the revision the entry point would store.
	store := func(doc []byte, m asm.APIOriginIdentity) {
		if _, err := pg.IngestAPIRevision(context.Background(), revisionOf(doc, m)); err != nil {
			t.Fatalf("store: %v", err)
		}
	}
	// fresh returns the next probe document of n operations (a new variant) after checking that its revision is new for
	// the source and has the shape's rows: a measured re-observation is never a replay.
	variant := 1
	fresh := func(n int, m asm.APIOriginIdentity) []byte {
		t.Helper()
		variant++
		doc := asmImportCapDoc(n, params, 0, variant)
		in := revisionOf(doc, m)
		if asmImportRows(in) != 31*n {
			t.Fatalf("variant %d of %d operations maps to %d rows, want %d", variant, n, asmImportRows(in), 31*n)
		}
		var k int
		if err := pg.QueryRow(`SELECT count(*) FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = $2 AND revision_id = $3`,
			sid, in.SourceID, in.RevisionID).Scan(&k); err != nil {
			t.Fatal(err)
		}
		if k != 0 {
			t.Fatalf("variant %d of %d operations is already stored for its source: it would be a replay", variant, n)
		}
		return doc
	}
	revisions := func(m asm.APIOriginIdentity) int {
		in := revisionOf(asmImportCapDoc(1, params, 0, 0), m)
		var k int
		if err := pg.QueryRow(`SELECT count(*) FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = $2`, sid, in.SourceID).Scan(&k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	// toSteady fills the source of m to db.APIRetainRevisions revisions (setup), so the next import prunes.
	toSteady := func(n int, m asm.APIOriginIdentity) int {
		for steady && revisions(m) < db.APIRetainRevisions {
			store(fresh(n, m), m)
		}
		return revisions(m)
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
	// reobserve measures n re-observations of the source of m: per sample a phase run and an end-to-end run, each a new
	// revision against its predecessor.
	reobserve := func(nOps int, m asm.APIOriginIdentity, lim time.Duration) (*asmImportCapPhases, []byte) {
		ph := &asmImportCapPhases{limit: lim}
		var last []byte
		for k := 0; k < reobsN; k++ {
			asmImportCapPhaseRun(t, f, fresh(nOps, m), m, ph)
			last = fresh(nOps, m)
			asmImportCapEndToEnd(t, f, last, m, ph)
		}
		return ph, last
	}
	onlyLevel := os.Getenv("ARTEX_API_CAPACITY_LEVEL") // measure one level only (the fill still runs)
	lastLevel := 100
	if onlyLevel == "50" {
		lastLevel = 50
	}
	var levels []map[string]any
	verdicts := map[string]string{}
	for _, pct := range []int{50, 100} {
		target := 50000 * pct / 100
		lv := map[string]any{"level_pct": pct, "load_before": asmImportCapLoad()}
		firstAt := target
		if pct == 100 {
			firstAt = target - ops
		}
		if onlyLevel == "50" && pct == 100 {
			break // nothing left to measure: do not fill a level that is not measured
		}
		if pct == 50 {
			// The probe origins' first documents count towards the occupancy.
			store(asmImportCapDoc(smallOps, params, 0, 1), mapping("probe10"))
			filled += smallOps
			fillTo(firstAt - ops)
			store(asmImportCapDoc(ops, params, 0, 1), mapping("probe"))
			filled += ops
		} else {
			fillTo(firstAt)
		}
		if onlyLevel != "" && onlyLevel != fmt.Sprint(pct) {
			fillTo(target)
			continue
		}
		// First insert (large): a new origin per sample, deleted again afterwards. The phase run and the end-to-end run
		// use two origins, so both are first inserts.
		first := &asmImportCapPhases{limit: largeLim}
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
		// Re-observation of both shapes, after their sources reached retention steady state (unless disabled).
		lv["revisions_before_reobservation"] = map[string]int{"large": toSteady(ops, mapping("probe")), "normal": toSteady(smallOps, mapping("probe10"))}
		reobs, lastDoc := reobserve(ops, mapping("probe"), largeLim)
		lv["reobservation"] = reobs.summary()
		reobsSmall, _ := reobserve(smallOps, mapping("probe10"), smallLim)
		lv["reobservation_normal"] = reobsSmall.summary()
		// Exact replay of the last large document, end to end. The last sample may have timed out, so it is stored first
		// without the deadline (a no-op when it is already stored).
		store(lastDoc, mapping("probe"))
		replay := &asmImportCapPhases{limit: largeLim}
		for k := 0; k < 20; k++ {
			asmImportCapEndToEnd(t, f, lastDoc, mapping("probe"), replay)
		}
		lv["replay"] = replay.summary()
		sets := map[string]*asmImportCapPhases{"first_insert": first, "reobservation": reobs, "reobservation_normal": reobsSmall, "replay": replay}
		if pct == lastLevel {
			// Shrinking API: normal documents into the source of large revisions (last level only: the large source is
			// not measured again afterwards).
			shrink := &asmImportCapPhases{limit: smallLim}
			n := min(reobsN, db.APIRetainRevisions/2) // two imports a sample
			for k := 0; k < n; k++ {
				asmImportCapPhaseRun(t, f, fresh(smallOps, mapping("probe")), mapping("probe"), shrink)
				asmImportCapEndToEnd(t, f, fresh(smallOps, mapping("probe")), mapping("probe"), shrink)
			}
			lv["reobservation_shrink"] = shrink.summary()
			lv["reobservation_shrink_note"] = fmt.Sprintf("%d-operation imports into the source of %d-operation revisions; %d samples of two imports (capped at half the retained revisions, %d)",
				smallOps, ops, n, db.APIRetainRevisions)
			sets["reobservation_shrink"] = shrink
		}
		lv["operations"] = filled
		lv["load_after"] = asmImportCapLoad()
		levels = append(levels, lv)
		results["levels"] = levels
		for name, set := range sets {
			v, why := set.verdict()
			verdicts[fmt.Sprintf("%d%%/%s", pct, name)] = v
			if v != "PASS" {
				t.Errorf("%d%% %s (deadline %v): FAIL: %s", pct, name, set.limit, strings.Join(why, "; "))
			}
		}
		results["verdicts"] = verdicts
		write()
		t.Logf("%d%%: first e2e p50/p95 %.0f/%.0f ms (%d timeouts), re-observation e2e p50/p95 %.0f/%.0f ms (%d timeouts), normal-class re-observation e2e p50/p95 %.0f/%.0f ms (%d timeouts), replay p50 %.0f ms",
			pct, first.endToEnd.ms(50), first.endToEnd.ms(95), first.timeouts, reobs.endToEnd.ms(50), reobs.endToEnd.ms(95), reobs.timeouts,
			reobsSmall.endToEnd.ms(50), reobsSmall.endToEnd.ms(95), reobsSmall.timeouts, replay.endToEnd.ms(50))
	}
	if !steady {
		results["note"] = "ARTEX_API_CAPACITY_RETENTION=0: the re-observations are not at retention steady state"
	}
	results["fill"] = fillDur.summary()
	results["load_end"] = asmImportCapLoad()
}
