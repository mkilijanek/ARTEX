package server

// Tests of guarded declared-metadata retrieval (asm_api_doc.go, #463). A synthetic local fixture serves the approved
// paths of api.asm-t.example (203.0.113.30, in the owned CIDR) and keeps a request log; the denied destination is the
// fixture CDN (cdn.asm-t.example, 198.51.100.7, outside the scope) with its own hit counter. No LLM is involved: the
// origin is observed with a direct asm_http_fingerprint call and discovery runs through asmRunAPIDocDiscovery or the
// deterministic executor. Synthetic data only.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/asm"
)

const asmDocSentinel = "SENTINEL-DOC-7731"

// asmDocSpec is a valid OpenAPI 3.0 document. It declares /users and /users/{id} (a DELETE), names a declared server
// outside the scope and an external $ref, and carries the sentinel in a title, a description and an example.
const asmDocSpec = `{"openapi":"3.0.3","info":{"title":"Fixture ` + asmDocSentinel + `","version":"1"},
"servers":[{"url":"http://cdn.asm-t.example/api"}],
"paths":{
 "/users":{"get":{"parameters":[{"name":"limit","in":"query","schema":{"type":"integer"},"example":"` + asmDocSentinel + `"}],
  "responses":{"200":{"description":"` + asmDocSentinel + `","content":{"application/json":{"schema":{"type":"object","properties":{"name":{"type":"string"}}}}}},
   "404":{"description":"x","content":{"application/json":{"schema":{"$ref":"http://cdn.asm-t.example/ext.json"}}}}}}},
 "/users/{id}":{"delete":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"204":{"description":"gone"}}}}}}`

// asmDocWeb is the fixture of the documentation host: a handler per path (404 otherwise) and the log of every request.
type asmDocWeb struct {
	mu     sync.Mutex
	log    []string
	routes map[string]http.HandlerFunc
}

func (w *asmDocWeb) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	w.log = append(w.log, r.Method+" "+r.URL.RequestURI())
	h := w.routes[r.URL.Path]
	w.mu.Unlock()
	if r.URL.Path == "/" { // the page the fingerprint observes: HTML, never an API observation
		_, _ = fmt.Fprint(rw, "<title>Docs host</title>")
		return
	}
	if h == nil {
		http.NotFound(rw, r)
		return
	}
	h(rw, r)
}

func (w *asmDocWeb) set(path string, h http.HandlerFunc) {
	w.mu.Lock()
	w.routes[path] = h
	w.mu.Unlock()
}

func (w *asmDocWeb) requests() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.log)
}

func asmDocJSON(body string) http.HandlerFunc {
	return func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(rw, body)
	}
}

type asmDocFix struct {
	*asmActive
	doc *asmDocWeb
}

// newASMDocFix is the active fixture plus the documentation host api.asm-t.example (203.0.113.30:80).
func newASMDocFix(t *testing.T) *asmDocFix {
	t.Helper()
	a := newASMActive(t, "")
	x := &asmDocFix{asmActive: a, doc: &asmDocWeb{routes: map[string]http.HandlerFunc{}}}
	srv := httptest.NewServer(x.doc)
	t.Cleanup(srv.Close)
	a.res.mu.Lock()
	a.res.names["api.asm-t.example"] = []string{"203.0.113.30"}
	a.res.mu.Unlock()
	a.nf.route("203.0.113.30:80", srv)
	return x
}

// observe records the documentation host and observes its HTTP origin in the current run (no LLM: a direct tool call).
func (x *asmDocFix) observe(ctx context.Context) {
	x.t.Helper()
	x.mustOK(ctx, "asm_record_asset", `{"host":"api.asm-t.example"}`)
	x.mustOK(ctx, "asm_http_fingerprint", `{"host":"api.asm-t.example","scheme":"http"}`)
}

func (x *asmDocFix) session(runID int64) *asmSession {
	x.t.Helper()
	run, err := x.s.m.pg.GetASMRun(context.Background(), runID)
	if err != nil {
		x.t.Fatal(err)
	}
	ses, err := x.s.asmSessionForRun(context.Background(), run)
	if err != nil {
		x.t.Fatal(err)
	}
	return ses
}

// discover runs declared-metadata discovery for the run with no LLM and no driver.
func (x *asmDocFix) discover(runID int64) asmAPIDocSummary {
	x.t.Helper()
	sum, err := x.s.asmRunAPIDocDiscovery(context.Background(), x.session(runID))
	if err != nil {
		x.t.Fatal(err)
	}
	return sum
}

// endpoint is the endpoint key of the observed origin http://api.asm-t.example:80.
func (x *asmDocFix) endpoint() string {
	x.t.Helper()
	k := asmEndpointTarget(x.sched.ID, "api.asm-t.example", netip.MustParseAddr("203.0.113.30"), 80, "http")
	if k == "" {
		x.t.Fatal("no endpoint key")
	}
	return k
}

// chk is the coverage check of the default approved path at index i.
func chk(i int) string { return asmAPIDocCheckName(asm.DefaultAPIDocPaths()[i]) }

// docCov is the coverage of every api_doc check of the run, "api_doc.<index of the default path> outcome/detail", in
// the order of the default paths.
func (x *asmDocFix) docCov(runID int64) []string {
	x.t.Helper()
	byCheck := map[string]string{}
	for _, e := range x.coverage(runID).Entries {
		if strings.HasPrefix(e.Check, asmAPIDocCheck+".") {
			if e.Target != x.endpoint() {
				x.t.Fatalf("api_doc coverage under target %q", e.Target)
			}
			byCheck[e.Check] = fmt.Sprintf("%s/%s", e.Outcome, e.Detail)
		}
	}
	var out []string
	for i := range asm.DefaultAPIDocPaths() {
		if v, ok := byCheck[chk(i)]; ok {
			out = append(out, fmt.Sprintf("api_doc.%d %s", i, v))
			delete(byCheck, chk(i))
		}
	}
	if len(byCheck) != 0 {
		x.t.Fatalf("unexpected api_doc checks %v", byCheck)
	}
	return out
}

// sources is the schedule's API sources, "source_id source_kind revisions".
func (x *asmDocFix) sources() []string {
	x.t.Helper()
	rows, err := x.s.m.pg.Query(`SELECT s.source_id, s.source_kind, (SELECT count(*) FROM asm_api_source_revisions r
WHERE r.schedule_id = s.schedule_id AND r.source_id = s.source_id) FROM asm_api_sources s WHERE s.schedule_id=$1 ORDER BY 1`, x.sched.ID)
	if err != nil {
		x.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id, kind string
		var n int
		if err := rows.Scan(&id, &kind, &n); err != nil {
			x.t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s %s %d", id, kind, n))
	}
	return out
}

func (x *asmDocFix) count(q string) int {
	x.t.Helper()
	var n int
	if err := x.s.m.pg.QueryRow(q, x.sched.ID).Scan(&n); err != nil {
		x.t.Fatal(err)
	}
	return n
}

// assertOnlyApproved checks that every request after the first skip ones names an approved path, that no declared
// operation was ever requested and that the denied destination got nothing.
func (x *asmDocFix) assertOnlyApproved(skip int) {
	x.t.Helper()
	approved := asm.DefaultAPIDocPaths()
	reqs := x.doc.requests()
	for i, r := range reqs {
		p := strings.TrimPrefix(r, "GET ")
		if strings.HasPrefix(p, "/users") || p == "/api" || strings.HasPrefix(p, "/api/") || strings.Contains(p, "ext.json") {
			x.t.Fatalf("a declared operation or reference was requested: %v", reqs)
		}
		if i < skip {
			continue
		}
		if !slices.Contains(approved, strings.TrimPrefix(r, "GET ")) {
			x.t.Fatalf("request %q is not an approved GET of a documentation path: %v", r, reqs)
		}
	}
	if h := x.cdn.hits.Load(); h != 0 {
		x.t.Fatalf("the denied destination got %d requests", h)
	}
	for _, d := range x.nf.addrs() {
		if strings.HasPrefix(d, "198.51.100.") {
			x.t.Fatalf("dialled the denied destination %s", d)
		}
	}
}

// A valid document on the first approved path is ingested as one documented-discovered revision with its provenance;
// the other paths answer 404 and are recorded NOT_FOUND. Nothing of the document's values reaches the inventory or
// actions.log, and no declared operation is requested.
func TestASMAPIDocIngestsAValidSpecWithProvenance(t *testing.T) {
	x := newASMDocFix(t)
	x.doc.set("/openapi.json", asmDocJSON(asmDocSpec))
	x.observe(x.ctx)
	before := len(x.doc.requests())
	sum := x.discover(x.run)
	if sum.Ingested != 1 || sum.Attempted != 4 || sum.Replayed != 0 {
		t.Fatalf("summary %+v", sum)
	}
	x.assertOnlyApproved(before)
	if got := x.doc.requests()[before:]; len(got) != 4 {
		t.Fatalf("requests %v, want one per approved path", got)
	}
	want := []string{"api_doc.0 ok/INGESTED", "api_doc.1 partial/NOT_FOUND", "api_doc.2 partial/NOT_FOUND", "api_doc.3 partial/NOT_FOUND"}
	if got := x.docCov(x.run); !slices.Equal(got, want) {
		t.Fatalf("coverage %v, want %v", got, want)
	}
	if e := x.covEntry(x.run, chk(0), x.endpoint()); !strings.HasPrefix(e.Evidence, "apidoc-") {
		t.Fatalf("coverage evidence %+v", e)
	}
	// Provenance: a documented (specification) revision of the documented-discovered source of this origin and path.
	srcs := x.sources()
	if len(srcs) != 1 || !strings.HasPrefix(srcs[0], "disc-") || !strings.HasSuffix(srcs[0], " specification 1") {
		t.Fatalf("sources %v", srcs)
	}
	org, err := asm.NewAPIOrigin(asm.APIOriginIdentity{ScheduleID: x.sched.ID, Scheme: "http", Host: "api.asm-t.example", Port: 80, BasePath: "/"})
	if err != nil {
		t.Fatal(err)
	}
	wantSrc := asmAPIDocSource("/openapi.json", x.run).SourceID(org.ID)
	var rid, policy, fact, coverage string
	var runID *int64
	if err := x.s.m.pg.QueryRow(`SELECT revision_id, policy_revision, fact_kind, coverage, run_id FROM asm_api_source_revisions
WHERE schedule_id=$1 AND source_id=$2`, x.sched.ID, wantSrc).Scan(&rid, &policy, &fact, &coverage, &runID); err != nil {
		t.Fatalf("revision of %s: %v", wantSrc, err)
	}
	if !strings.HasPrefix(rid, "dsc-") || policy != asmAPIDocPolicyRevision || fact != "documented" || coverage != "partial" || runID == nil || *runID != x.run {
		t.Fatalf("revision %s %s %s %s %v", rid, policy, fact, coverage, runID)
	}
	var ops []string
	rows, err := x.s.m.pg.Query(`SELECT o.method, o.safe_path, oo.evidence_ref, COALESCE(o.origin_id, '') FROM asm_api_operations o
JOIN asm_api_operation_observations oo ON oo.schedule_id = o.schedule_id AND oo.operation_id = o.operation_id
WHERE o.schedule_id=$1 AND oo.source_id=$2 ORDER BY 2, 1`, x.sched.ID, wantSrc)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var m, p, ev, oid string
		if err := rows.Scan(&m, &p, &ev, &oid); err != nil {
			t.Fatal(err)
		}
		if ev != rid || oid != org.ID {
			t.Fatalf("operation %s %s: evidence %q origin %q", m, p, ev, oid)
		}
		ops = append(ops, m+" "+p)
	}
	rows.Close()
	if !slices.Equal(ops, []string{"GET /users", "DELETE /users/{id}"}) {
		t.Fatalf("operations %v", ops)
	}
	// The declared server is not an origin: only the observed one is.
	if n := x.count(`SELECT count(*) FROM asm_api_origins WHERE schedule_id=$1 AND host <> 'api.asm-t.example'`); n != 0 {
		t.Fatalf("%d origins other than the observed one", n)
	}
	// No document value anywhere: the inventory rows of the schedule and actions.log.
	var dump string
	if err := x.s.m.pg.QueryRow(`SELECT concat_ws('|', (SELECT string_agg(t::text, '|') FROM asm_api_operations t WHERE schedule_id=$1),
  (SELECT string_agg(t::text, '|') FROM asm_api_parameters t WHERE schedule_id=$1),
  (SELECT string_agg(t::text, '|') FROM asm_api_source_revisions t WHERE schedule_id=$1),
  (SELECT string_agg(t::text, '|') FROM asm_api_origins t WHERE schedule_id=$1))`, x.sched.ID).Scan(&dump); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dump, asmDocSentinel) || strings.Contains(dump, "cdn.asm-t.example") {
		t.Fatal("a document value reached the inventory")
	}
	log := x.log()
	if strings.Contains(log, asmDocSentinel) || !strings.Contains(log, "tool="+asmAPIDocTool) || !strings.Contains(log, "INGESTED") {
		t.Fatalf("actions.log:\n%s", log)
	}
	c := x.counters()
	if c["api_doc_revisions"] != 1 || c["api_doc_fetches"] != 4 {
		t.Fatalf("counters %v", c)
	}
	// The same run again: every pair is recorded, nothing is fetched.
	n := len(x.doc.requests())
	if sum := x.discover(x.run); sum.Attempted != 0 || len(x.doc.requests()) != n {
		t.Fatalf("a second pass fetched again: %+v", sum)
	}
}

// A malformed and an oversized document are rejected atomically: nothing is persisted, and each is an explicit
// coverage limitation. A YAML document is not parsed.
func TestASMAPIDocRejectsMalformedAndOversized(t *testing.T) {
	x := newASMDocFix(t)
	x.doc.set("/openapi.json", asmDocJSON(`{"openapi":"3.0.3","info":{"title":"`+asmDocSentinel+`"},"paths":{"/users":`))
	big := `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{},"x-pad":"` + strings.Repeat("a", 2<<20) + `"}`
	x.doc.set("/swagger.json", asmDocJSON(big))
	x.doc.set("/v3/api-docs", asmDocJSON(`{"swagger":"2.0","paths":{"/users":{"get":{}}}}`)) // valid JSON, not OpenAPI 3
	x.doc.set("/openapi.yaml", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/yaml")
		_, _ = fmt.Fprint(rw, "openapi: 3.0.3\n")
	})
	x.observe(x.ctx)
	before := len(x.doc.requests())
	sum := x.discover(x.run)
	if sum.Ingested != 0 || sum.Attempted != 4 {
		t.Fatalf("summary %+v", sum)
	}
	x.assertOnlyApproved(before)
	want := []string{"api_doc.0 failed/INVALID_DOCUMENT", "api_doc.1 failed/TOO_LARGE", "api_doc.2 failed/INVALID_DOCUMENT", "api_doc.3 failed/UNSUPPORTED_FORMAT"}
	if got := x.docCov(x.run); !slices.Equal(got, want) {
		t.Fatalf("coverage %v, want %v", got, want)
	}
	if srcs := x.sources(); len(srcs) != 0 {
		t.Fatalf("a rejected document persisted %v", srcs)
	}
	for _, q := range []string{`SELECT count(*) FROM asm_api_operations WHERE schedule_id=$1`, `SELECT count(*) FROM asm_api_origins WHERE schedule_id=$1`} {
		if n := x.count(q); n != 0 {
			t.Fatalf("%s: %d", q, n)
		}
	}
	if strings.Contains(x.log(), asmDocSentinel) {
		t.Fatal("document content reached actions.log")
	}
}

// Redirects are decided before any dial: a redirect to a denied destination is refused (out_of_scope) and nothing
// is dialled there; a same-origin redirect to an unapproved path is not followed; a same-origin redirect to an
// approved path is followed and ingested.
func TestASMAPIDocRedirectsAreAuthorizedPerHop(t *testing.T) {
	x := newASMDocFix(t)
	x.doc.set("/openapi.json", func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, "http://cdn.asm-t.example/openapi.json", http.StatusFound)
	})
	x.doc.set("/swagger.json", func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, "/users", http.StatusFound) // same origin, not an approved path: a declared operation
	})
	x.doc.set("/v3/api-docs", func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, "/openapi.yaml", http.StatusMovedPermanently) // same origin, approved
	})
	x.doc.set("/openapi.yaml", asmDocJSON(asmDocSpec))
	x.observe(x.ctx)
	before := len(x.doc.requests())
	dials := len(x.nf.addrs())
	sum := x.discover(x.run)
	x.assertOnlyApproved(before)
	want := []string{"api_doc.0 out_of_scope/" + asm.ReasonOutOfScope, "api_doc.1 partial/" + asmDocRedirectPath,
		"api_doc.2 ok/" + asmDocIngested, "api_doc.3 ok/" + asmDocIngested}
	if got := x.docCov(x.run); !slices.Equal(got, want) {
		t.Fatalf("coverage %v, want %v (%+v)", got, want, sum)
	}
	// The source is the requested (origin, approved path): the redirected /v3/api-docs and the direct /openapi.yaml are
	// two documented-discovered sources.
	if srcs := x.sources(); len(srcs) != 2 {
		t.Fatalf("sources %v", srcs)
	}
	for _, d := range x.nf.addrs()[dials:] {
		if d != "203.0.113.30:80" {
			t.Fatalf("dialled %s", d)
		}
	}
	if !strings.Contains(x.log(), "redirect refused "+asm.ReasonOutOfScope) {
		t.Fatalf("no refusal line:\n%s", x.log())
	}
}

// A 404 everywhere in a later run records NOT_FOUND and removes nothing that an earlier run ingested; a second run
// that fetches the same document is a replay and changes nothing.
func TestASMAPIDocNotFoundRemovesNothingAndReplayIsANoOp(t *testing.T) {
	x := newASMDocFix(t)
	x.doc.set("/openapi.json", asmDocJSON(asmDocSpec))
	x.observe(x.ctx)
	if sum := x.discover(x.run); sum.Ingested != 1 {
		t.Fatalf("first run %+v", sum)
	}
	srcs := x.sources()
	ops := x.count(`SELECT count(*) FROM asm_api_operations WHERE schedule_id=$1 AND documented_first_at IS NOT NULL`)
	if ops != 2 {
		t.Fatalf("operations %d", ops)
	}
	next := func() int64 {
		if _, err := x.s.m.pg.FailASMRun(context.Background(), x.run, "test"); err != nil { // one active run per schedule
			t.Fatal(err)
		}
		ctx, run := x.asmFixture.run()
		x.ctx, x.run = ctx, run.ID
		x.observe(ctx)
		return run.ID
	}
	// Second run, same document: a replay.
	r2 := next()
	if sum := x.discover(r2); sum.Replayed != 1 || sum.Ingested != 0 {
		t.Fatalf("second run %+v", sum)
	}
	if got := x.sources(); !slices.Equal(got, srcs) {
		t.Fatalf("a replay changed the sources: %v -> %v", srcs, got)
	}
	if e := x.covEntry(r2, chk(0), x.endpoint()); e.Outcome != asm.CoverageOK || e.Detail != asmDocReplay {
		t.Fatalf("replay coverage %+v", e)
	}
	// Third run, the document is gone: NOT_FOUND, and the documented operations stay.
	x.doc.set("/openapi.json", nil)
	r3 := next()
	if sum := x.discover(r3); sum.Ingested != 0 || sum.Replayed != 0 {
		t.Fatalf("third run %+v", sum)
	}
	if e := x.covEntry(r3, chk(0), x.endpoint()); e.Outcome != asm.CoveragePartial || e.Detail != asmDocNotFound {
		t.Fatalf("404 coverage %+v", e)
	}
	if got := x.sources(); !slices.Equal(got, srcs) {
		t.Fatalf("a 404 changed the sources: %v -> %v", srcs, got)
	}
	if n := x.count(`SELECT count(*) FROM asm_api_operations WHERE schedule_id=$1 AND documented_first_at IS NOT NULL`); n != ops {
		t.Fatalf("a 404 removed operations: %d -> %d", ops, n)
	}
	// The check qualifies nothing: it is not in the capability table.
	for _, k := range []asm.FactKind{asm.FactAsset, asm.FactPort, asm.FactService, asm.FactFinding} {
		if asm.CoverageCapable(chk(0), k, "") {
			t.Fatalf("api_doc qualifies the removal of %s", k)
		}
	}
}

// The per-run budget holds: with two fetches allowed, two requests are made and the other pairs are recorded
// budget_exhausted without a request.
func TestASMAPIDocBudgetHolds(t *testing.T) {
	x := newASMDocFix(t)
	b := asm.DefaultAPIDocBudget()
	b.FetchesPerRun = 2
	x.s.asmRT().apiDoc = &b
	x.observe(x.ctx)
	before := len(x.doc.requests())
	sum := x.discover(x.run)
	if got := len(x.doc.requests()) - before; got != 2 {
		t.Fatalf("%d requests, want 2 (%+v)", got, sum)
	}
	want := []string{"api_doc.0 partial/NOT_FOUND", "api_doc.1 partial/NOT_FOUND", "api_doc.2 budget_exhausted/" + asmDocBudget, "api_doc.3 budget_exhausted/" + asmDocBudget}
	if got := x.docCov(x.run); !slices.Equal(got, want) {
		t.Fatalf("coverage %v, want %v", got, want)
	}
	// A redirect hop is a fetch too: a chain longer than the budget stops at the budget.
	x2 := newASMDocFix(t)
	b2 := asm.DefaultAPIDocBudget()
	b2.FetchesPerRun = 1
	x2.s.asmRT().apiDoc = &b2
	x2.doc.set("/openapi.json", func(rw http.ResponseWriter, r *http.Request) { http.Redirect(rw, r, "/swagger.json", http.StatusFound) })
	x2.doc.set("/swagger.json", asmDocJSON(asmDocSpec))
	x2.observe(x2.ctx)
	before = len(x2.doc.requests())
	x2.discover(x2.run)
	if got := x2.doc.requests()[before:]; !slices.Equal(got, []string{"GET /openapi.json"}) {
		t.Fatalf("requests %v", got)
	}
	if e := x2.covEntry(x2.run, chk(0), x2.endpoint()); e.Outcome != asm.CoverageBudgetExhausted || e.Detail != asmDocBudget {
		t.Fatalf("hop over the budget %+v", e)
	}
	if srcs := x2.sources(); len(srcs) != 0 {
		t.Fatalf("sources %v", srcs)
	}
}

// With the LLM disabled and its token budget spent, the deterministic executor still discovers the declared metadata
// after its work items, through the same gate.
func TestASMAPIDocRunsInTheExecutorWithoutTheLLM(t *testing.T) {
	x := newASMDocFix(t)
	x.doc.set("/openapi.json", asmDocJSON(asmDocSpec))
	x.observe(x.ctx)
	before := len(x.doc.requests())
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errASMTokenBudget)
	if err := x.s.asmRunDiscovery(ctx, x.session(x.run)); err != nil {
		t.Fatal(err)
	}
	x.assertOnlyApproved(before)
	if e := x.covEntry(x.run, chk(0), x.endpoint()); e.Outcome != asm.CoverageOK || e.Detail != asmDocIngested {
		t.Fatalf("coverage %+v", e)
	}
	if srcs := x.sources(); len(srcs) != 1 || !strings.HasPrefix(srcs[0], "disc-") {
		t.Fatalf("sources %v", srcs)
	}
}

// The offline import keeps its revision ids and its source: the factoring changed nothing for it, and a discovered
// document of the same content is another source with another revision id.
func TestASMAPIDocImportIdentityUnchanged(t *testing.T) {
	members := []string{strings.Repeat("a", 64)}
	got, err := asmImportRevisionID(strings.Repeat("b", 64), strings.Repeat("c", 64), "offline-openapi-2", members, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The import's id before the factoring: the "offline_import" domain with the import policy keyed.
	ops := append([]string{"origin", strings.Repeat("b", 64), "scope", strings.Repeat("c", 64), "parser", asmImportToken("offline-openapi-2"),
		"policy", asmImportToken(asmImportPolicyRevision), "ops"}, members...)
	k, err := asm.APIRevisionContentKey("offline_import", append(ops, "params")...)
	if err != nil {
		t.Fatal(err)
	}
	if got != "imp-"+k[:40] {
		t.Fatalf("import revision id changed: %s", got)
	}
	disc, err := asmSpecRevisionID(asmAPIDocSource("/openapi.json", 1), strings.Repeat("b", 64), strings.Repeat("c", 64), "offline-openapi-2", members, nil, nil, nil)
	if err != nil || disc == got || !strings.HasPrefix(disc, "dsc-") {
		t.Fatalf("discovered id %q %v", disc, err)
	}
	if a, b := asmAPIDocSource("/openapi.json", 1).SourceID("o"), asmImportSource.SourceID("o"); a == b || !strings.HasPrefix(a, "disc-o-") {
		t.Fatalf("source ids %q %q", a, b)
	}
	if a, b := asmAPIDocSource("/openapi.json", 1).SourceID("o"), asmAPIDocSource("/openapi.json", 2).SourceID("o"); a != b {
		t.Fatal("the source id depends on the run")
	}
}

// A fetch is bound to the observed endpoint: when the observed name resolves elsewhere at fetch time, nothing is
// dialled and every pair is recorded not_run ENDPOINT_CHANGED.
func TestASMAPIDocBindsToTheObservedEndpoint(t *testing.T) {
	x := newASMDocFix(t)
	x.doc.set("/openapi.json", asmDocJSON(asmDocSpec))
	x.observe(x.ctx)
	x.res.mu.Lock()
	x.res.names["api.asm-t.example"] = []string{"203.0.113.31"} // still owned, never observed
	x.res.mu.Unlock()
	before, dials := len(x.doc.requests()), len(x.nf.addrs())
	x.discover(x.run)
	if len(x.doc.requests()) != before || len(x.nf.addrs()) != dials {
		t.Fatalf("fetched after the endpoint changed: %v", x.nf.addrs()[dials:])
	}
	for i, got := range x.docCov(x.run) {
		if want := fmt.Sprintf("api_doc.%d not_run/%s", i, asmDocEndpointChanged); got != want {
			t.Fatalf("coverage %q, want %q", got, want)
		}
	}
	if srcs := x.sources(); len(srcs) != 0 {
		t.Fatalf("sources %v", srcs)
	}
}

// A window that closed before the executor started records every declared-metadata pair not_run WINDOW_CLOSED and
// fetches nothing.
func TestASMAPIDocWindowClosedRecordsNotRun(t *testing.T) {
	x := newASMDocFix(t)
	x.doc.set("/openapi.json", asmDocJSON(asmDocSpec))
	x.observe(x.ctx)
	before := len(x.doc.requests())
	x.clock.set(x.window)
	if err := x.s.asmRunDiscovery(context.Background(), x.session(x.run)); err != nil {
		t.Fatal(err)
	}
	if len(x.doc.requests()) != before {
		t.Fatal("fetched after the window")
	}
	got := x.docCov(x.run)
	if len(got) != 4 {
		t.Fatalf("coverage %v", got)
	}
	for i, g := range got {
		if want := fmt.Sprintf("api_doc.%d not_run/%s", i, asm.ReasonWindowClosed); g != want {
			t.Fatalf("coverage %q, want %q", g, want)
		}
	}
}
