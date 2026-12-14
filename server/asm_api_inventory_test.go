package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Tests of the API inventory read routes (issue #324 slice 1). They need PostgreSQL (ARTEX_PG_DSN).

// apiInvSentinel stands for a secret: it is stored where a leak would come from (the schedule's prompt and inventory CSV,
// and the inventory of another schedule) and must never appear in an answer of these routes.
const apiInvSentinel = "SENTINEL-c0ffee-9d1e"

type apiInvFixture struct {
	s       *Server
	request func(method, path, body string) *httptest.ResponseRecorder
	a, b, e int64 // schedule with data, other schedule with data, empty schedule
	aOps    []string
	bOp     string
	noOrig  string // operation of a without an origin
}

func apiInvCreateSchedule(t *testing.T, f *apiInvFixture, name string) int64 {
	t.Helper()
	body := strings.Replace(asmAPICreateBody(name), `"cron"`, `"prompt":"keep `+apiInvSentinel+` secret","cron"`, 1)
	w := f.request(http.MethodPost, "/api/asm/schedules", body)
	if w.Code != 201 {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	var sched db.ASMSchedule
	if err := json.Unmarshal(w.Body.Bytes(), &sched); err != nil {
		t.Fatal(err)
	}
	csv := `{"name":"inv.csv","csv":"host\n` + apiInvSentinel + `.asm-api.example\n"}`
	if w := f.request(http.MethodPut, "/api/asm/schedules/"+strconv.FormatInt(sched.ID, 10)+"/inventory", csv); w.Code != 200 {
		t.Fatalf("inventory = %d %s", w.Code, w.Body)
	}
	return sched.ID
}

// apiInvRevision builds a revision of n operations on one origin with a query parameter and a response body tree each.
func apiInvRevision(t *testing.T, sid int64, source, kind, revision, coverage, service, name string, idx []int, origin bool) (db.APIRevisionInput, []string) {
	t.Helper()
	in := db.APIRevisionInput{ScheduleID: sid, SourceID: source, SourceKind: kind, RevisionID: revision, ScopeRevision: "scope1",
		ParserRevision: "parser1", PolicyRevision: "policy1", Coverage: coverage, ObservedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	opKind := asm.APIDeclaredTemplate
	if kind == "observation" {
		opKind = asm.APIObservedSafePath
	}
	org := &asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "api.asm-api.example", Port: 8443, BasePath: "/v1"}
	if !origin {
		org = nil
	}
	var ids []string
	for _, i := range idx {
		ident := asm.APIOperationIdentity{ScheduleID: sid, ServiceID: service, Method: "GET", Kind: opKind, SafePath: fmt.Sprintf("/v1/items%d", i)}
		key, err := asm.APIOperationKey(ident)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, key)
		in.Operations = append(in.Operations, db.APIIngestOperation{Identity: ident, Origin: org, EvidenceRef: fmt.Sprintf("ev-op-%d", i)})
		root := asm.APIParameterIdentity{ScheduleID: sid, OperationID: key, Direction: "response", ResponseSelector: "200", Location: "body", MediaType: "application/json"}
		child := root
		child.BodyPath = []asm.APIPathSegment{{Kind: "property", Name: "items"}}
		in.Parameters = append(in.Parameters,
			db.APIIngestParameter{Identity: asm.APIParameterIdentity{ScheduleID: sid, OperationID: key, Direction: "request", Location: "query", Name: name}, EvidenceRef: "ev-q"},
			db.APIIngestParameter{Identity: root, EvidenceRef: "ev-body"},
			db.APIIngestParameter{Identity: child, EvidenceRef: "ev-body"})
	}
	return in, ids
}

func newAPIInvFixture(t *testing.T) *apiInvFixture {
	t.Helper()
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE name LIKE 'asm-apiinv-%'`) })
	_, _ = pg.Exec(`DELETE FROM asm_schedules WHERE name LIKE 'asm-apiinv-%'`)
	f := &apiInvFixture{s: s, request: request}
	f.a = apiInvCreateSchedule(t, f, "asm-apiinv-a")
	f.b = apiInvCreateSchedule(t, f, "asm-apiinv-b")
	f.e = apiInvCreateSchedule(t, f, "asm-apiinv-e")
	ctx := context.Background()
	idx := []int{1, 2, 3, 4, 5, 6, 7}
	in, ids := apiInvRevision(t, f.a, "spec1", "specification", "r1", "complete", "svc1", "q", idx, true)
	if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	f.aOps = ids
	// A later complete revision without operation 7: a documented_removed change, the operation stays.
	in2, _ := apiInvRevision(t, f.a, "spec1", "specification", "r2", "complete", "svc1", "q", idx[:6], true)
	if _, err := pg.IngestAPIRevision(ctx, in2); err != nil {
		t.Fatal(err)
	}
	// A partial observation of an operation whose origin is unknown: the export must name it, not guess an origin.
	obs, oids := apiInvRevision(t, f.a, "obs1", "observation", "o1", "partial", "svc2", "q", []int{9}, false)
	if _, err := pg.IngestAPIRevision(ctx, obs); err != nil {
		t.Fatal(err)
	}
	f.noOrig = oids[0]
	f.aOps = append(f.aOps, oids...)
	// The other schedule carries the sentinel in a parameter name.
	bin, bids := apiInvRevision(t, f.b, "specB", "specification", "rb", "complete", "svcB", apiInvSentinel, []int{1}, true)
	if _, err := pg.IngestAPIRevision(ctx, bin); err != nil {
		t.Fatal(err)
	}
	f.bOp = bids[0]
	return f
}

func (f *apiInvFixture) base(id int64) string {
	return "/api/asm/schedules/" + strconv.FormatInt(id, 10) + "/api-inventory"
}

// get answers a GET and checks the sentinel is absent from it whatever the status.
func (f *apiInvFixture) get(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	w := f.request(http.MethodGet, path, "")
	if strings.Contains(w.Body.String(), apiInvSentinel) || strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("GET %s leaked the sentinel: %s", path, w.Body)
	}
	return w
}

type apiInvTestPage struct {
	Items      []json.RawMessage `json:"items"`
	Limit      int               `json:"limit"`
	NextCursor string            `json:"next_cursor"`
	Truncated  bool              `json:"truncated"`
	Partial    bool              `json:"partial"`
	Coverage   struct {
		Status     string `json:"status"`
		Operations int    `json:"operations"`
	} `json:"coverage"`
	ChangesStatus string `json:"changes_status"`
}

func decodePage(t *testing.T, w *httptest.ResponseRecorder) apiInvTestPage {
	t.Helper()
	if w.Code != 200 {
		t.Fatalf("status = %d %s", w.Code, w.Body)
	}
	var p apiInvTestPage
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Items == nil {
		t.Fatalf("items is not a list: %s", w.Body)
	}
	return p
}

func (f *apiInvFixture) routes(id int64, op, source, revision string) []string {
	b := f.base(id)
	return []string{b + "/origins", b + "/services", b + "/operations", b + "/operations/" + op, b + "/operations/" + op + "/parameters",
		b + "/sources", b + "/sources/" + source + "/revisions", b + "/sources/" + source + "/revisions/" + revision + "/changes", b + "/graph.json"}
}

func TestASMAPIInventoryRoutesAreAdminOnly(t *testing.T) {
	f := newAPIInvFixture(t)
	restoreTestAdmin(t, f.s.m.pg)
	_, tok := makeTestAnalyst(t, f.s, "apiinv-analyst")
	for _, path := range f.routes(f.a, f.aOps[0], "spec1", "r1") {
		for name, auth := range map[string]string{"analyst": "Bearer " + tok, "none": ""} {
			r := httptest.NewRequest(http.MethodGet, path, nil)
			if auth != "" {
				r.Header.Set("Authorization", auth)
			}
			w := httptest.NewRecorder()
			f.s.Handler().ServeHTTP(w, r)
			if (name == "analyst" && w.Code != http.StatusForbidden) || (name == "none" && w.Code != http.StatusUnauthorized) {
				t.Errorf("%s GET %s = %d, want refusal", name, path, w.Code)
			}
			if strings.Contains(w.Body.String(), f.aOps[0]) || strings.Contains(w.Body.String(), "api.asm-api.example") {
				t.Errorf("%s GET %s answered data: %s", name, path, w.Body)
			}
		}
	}
	// The administrator reaches every route.
	for _, path := range f.routes(f.a, f.aOps[0], "spec1", "r1") {
		if w := f.get(t, path); w.Code != 200 {
			t.Errorf("admin GET %s = %d %s", path, w.Code, w.Body)
		}
	}
}

func TestASMAPIInventoryCrossScheduleIsNotFound(t *testing.T) {
	f := newAPIInvFixture(t)
	for _, path := range []string{
		f.base(f.a) + "/operations/" + f.bOp,
		f.base(f.a) + "/operations/" + f.bOp + "/parameters",
		f.base(f.a) + "/sources/specB/revisions",
		f.base(f.a) + "/sources/specB/revisions/rb/changes",
		f.base(f.a) + "/graph.json?operation=" + f.bOp,
		f.base(f.a) + "/graph.json?service=svcB",
		f.base(f.b) + "/operations/" + f.aOps[0],
		f.base(f.b) + "/sources/spec1/revisions/r1/changes",
		f.base(f.a) + "/operations/not-a-digest",
		f.base(f.a) + "/sources/bad%2Fsource/revisions",
		"/api/asm/schedules/999999999/api-inventory/operations",
		"/api/asm/schedules/abc/api-inventory/origins",
	} {
		w := f.get(t, path)
		if w.Code != 404 || strings.TrimSpace(w.Body.String()) != `{"error":"not found"}` {
			t.Errorf("GET %s = %d %s, want a bare 404", path, w.Code, w.Body)
		}
	}
	// A list of one schedule never holds another's rows.
	for _, path := range []string{f.base(f.a) + "/operations?limit=200", f.base(f.a) + "/services", f.base(f.a) + "/sources", f.base(f.a) + "/graph.json"} {
		if body := f.get(t, path).Body.String(); strings.Contains(body, f.bOp) || strings.Contains(body, "svcB") || strings.Contains(body, "specB") {
			t.Errorf("GET %s shows the other schedule: %s", path, body)
		}
	}
}

func TestASMAPIInventoryEmptyInventory(t *testing.T) {
	f := newAPIInvFixture(t)
	for _, list := range []string{"/origins", "/services", "/operations", "/sources"} {
		p := decodePage(t, f.get(t, f.base(f.e)+list))
		if len(p.Items) != 0 || p.Truncated || p.NextCursor != "" || !p.Partial || p.Coverage.Status != "unknown" || p.Limit != db.APIListDefault {
			t.Errorf("empty %s = %+v", list, p)
		}
	}
	var g apiGraphExport
	w := f.get(t, f.base(f.e)+"/graph.json")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &g) != nil || len(g.Graph.Nodes) != 0 || len(g.Graph.Edges) != 0 || !g.Partial || g.Truncated || g.Omitted == nil {
		t.Fatalf("empty graph = %d %s", w.Code, w.Body)
	}
}

func TestASMAPIInventoryLimitAndCursor(t *testing.T) {
	f := newAPIInvFixture(t)
	ops := f.base(f.a) + "/operations"
	for q, want := range map[string]int{"": db.APIListDefault, "?limit=0": db.APIListDefault, "?limit=-5": db.APIListDefault,
		"?limit=1000": db.APIListMax, "?limit=200": db.APIListMax, "?limit=3": 3} {
		if p := decodePage(t, f.get(t, ops+q)); p.Limit != want {
			t.Errorf("limit %q = %d, want %d", q, p.Limit, want)
		}
	}
	if w := f.get(t, ops+"?limit=abc"); w.Code != 400 {
		t.Errorf("limit=abc = %d", w.Code)
	}

	// Pagination: walking pages of 3 gives every operation once, in order, and twice the same.
	full := decodePage(t, f.get(t, ops+"?limit=200"))
	if len(full.Items) != len(f.aOps) || full.Truncated {
		t.Fatalf("full = %d items, want %d", len(full.Items), len(f.aOps))
	}
	walk := func() ([]string, string) {
		var ids []string
		var cursors []string
		cursor := ""
		for i := 0; i < 20; i++ {
			p := decodePage(t, f.get(t, ops+"?limit=3&cursor="+cursor))
			for _, it := range p.Items {
				var o db.APIOperationRow
				_ = json.Unmarshal(it, &o)
				ids = append(ids, o.ID)
			}
			if p.Truncated != (p.NextCursor != "") {
				t.Fatalf("truncated %v with cursor %q", p.Truncated, p.NextCursor)
			}
			if p.NextCursor == "" {
				break
			}
			cursor = p.NextCursor
			cursors = append(cursors, cursor)
		}
		return ids, strings.Join(cursors, ",")
	}
	ids1, c1 := walk()
	ids2, c2 := walk()
	if len(ids1) != len(full.Items) || strings.Join(ids1, ",") != strings.Join(ids2, ",") || c1 != c2 {
		t.Fatalf("unstable pagination: %v / %v", ids1, ids2)
	}
	for i, it := range full.Items {
		var o db.APIOperationRow
		_ = json.Unmarshal(it, &o)
		if ids1[i] != o.ID {
			t.Fatalf("page walk differs at %d", i)
		}
	}
	firstCursor := strings.Split(c1, ",")[0]

	// Malformed and foreign cursors are refused without data.
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for name, path := range map[string]string{
		"not base64":           ops + "?cursor=!!!",
		"garbage":              ops + "?cursor=" + enc("hello"),
		"bad position":         ops + "?cursor=" + enc("v1\x1foperations\x1f"+strconv.FormatInt(f.a, 10)+"\x1f\x1f' OR 1=1"),
		"wrong version":        ops + "?cursor=" + enc("v0\x1foperations\x1f"+strconv.FormatInt(f.a, 10)+"\x1f\x1f"+f.aOps[0]),
		"other schedule":       f.base(f.b) + "/operations?cursor=" + firstCursor,
		"other list":           f.base(f.a) + "/origins?cursor=" + firstCursor,
		"other parent":         f.base(f.a) + "/operations/" + f.aOps[1] + "/parameters?cursor=" + enc("v1\x1fparameters\x1f"+strconv.FormatInt(f.a, 10)+"\x1f"+f.aOps[0]+"\x1f"+f.aOps[0]),
		"too long":             ops + "?cursor=" + strings.Repeat("A", 2000),
		"bad revision cursor":  f.base(f.a) + "/sources/spec1/revisions?cursor=" + enc("v1\x1frevisions\x1f"+strconv.FormatInt(f.a, 10)+"\x1fspec1\x1f-1"),
		"bad change cursor":    f.base(f.a) + "/sources/spec1/revisions/r2/changes?cursor=" + enc("v1\x1fchanges\x1f"+strconv.FormatInt(f.a, 10)+"\x1fspec1\x1er2\x1fadded\x1eoperation\x1e"+f.aOps[0]),
		"bad observation curs": f.base(f.a) + "/operations/" + f.aOps[0] + "?cursor=" + enc("v1\x1fobservations\x1f"+strconv.FormatInt(f.a, 10)+"\x1f"+f.aOps[0]+"\x1fnoseparator"),
	} {
		w := f.get(t, path)
		if w.Code != 400 || strings.TrimSpace(w.Body.String()) != `{"error":"invalid cursor"}` {
			t.Errorf("%s = %d %s, want 400 invalid cursor", name, w.Code, w.Body)
		}
	}
}

func TestASMAPIInventoryDetailParametersAndChanges(t *testing.T) {
	f := newAPIInvFixture(t)
	// Detail: the operation and its evidence references, nothing else.
	w := f.get(t, f.base(f.a)+"/operations/"+f.aOps[0])
	var detail struct {
		Operation db.APIOperationRow     `json:"operation"`
		Items     []db.APIObservationRow `json:"items"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &detail) != nil || detail.Operation.ID != f.aOps[0] || len(detail.Items) != 2 ||
		detail.Items[0].EvidenceRef != "ev-op-1" || detail.Items[0].SourceID != "spec1" {
		t.Fatalf("detail = %d %s", w.Code, w.Body)
	}
	p := decodePage(t, f.get(t, f.base(f.a)+"/operations/"+f.aOps[0]+"/parameters?limit=2"))
	if len(p.Items) != 2 || !p.Truncated {
		t.Fatalf("parameters page 1 = %+v", p)
	}
	p2 := decodePage(t, f.get(t, f.base(f.a)+"/operations/"+f.aOps[0]+"/parameters?limit=2&cursor="+p.NextCursor))
	if len(p2.Items) != 1 || p2.Truncated {
		t.Fatalf("parameters page 2 = %+v", p2)
	}
	src := decodePage(t, f.get(t, f.base(f.a)+"/sources"))
	if len(src.Items) != 2 || src.Coverage.Status != "partial" || !src.Partial {
		t.Fatalf("sources = %+v", src)
	}
	revs := decodePage(t, f.get(t, f.base(f.a)+"/sources/spec1/revisions?limit=1"))
	var rev db.APISourceRevisionRow
	if len(revs.Items) != 1 || json.Unmarshal(revs.Items[0], &rev) != nil || rev.RevisionID != "r2" || !revs.Truncated {
		t.Fatalf("revisions = %+v", revs)
	}
	older := decodePage(t, f.get(t, f.base(f.a)+"/sources/spec1/revisions?limit=1&cursor="+revs.NextCursor))
	if len(older.Items) != 1 || json.Unmarshal(older.Items[0], &rev) != nil || rev.RevisionID != "r1" || older.Truncated {
		t.Fatalf("older revisions = %+v", older)
	}
	ch := decodePage(t, f.get(t, f.base(f.a)+"/sources/spec1/revisions/r2/changes"))
	var c asm.APIRevisionChange
	if ch.ChangesStatus != "recorded" || len(ch.Items) == 0 {
		t.Fatalf("changes = %+v", ch)
	}
	removed := false
	for _, it := range ch.Items {
		_ = json.Unmarshal(it, &c)
		removed = removed || (c.Kind == "documented_removed" && c.ID == f.aOps[6])
	}
	if !removed {
		t.Fatalf("documented_removed of operation 7 missing: %+v", ch.Items)
	}
	// A revision whose details were pruned says its changes are unknown instead of listing none.
	if _, err := f.s.m.pg.PruneAPISourceRevisions(context.Background(), f.a, "spec1", 1); err != nil {
		t.Fatal(err)
	}
	if pr := decodePage(t, f.get(t, f.base(f.a)+"/sources/spec1/revisions/r1/changes")); pr.ChangesStatus != "unknown_details_pruned" || len(pr.Items) != 0 {
		t.Fatalf("pruned changes = %+v", pr)
	}
}

func TestASMAPIInventoryGraphExport(t *testing.T) {
	f := newAPIInvFixture(t)
	path := f.base(f.a) + "/graph.json"
	w1, w2 := f.get(t, path), f.get(t, path)
	if w1.Code != 200 || w1.Body.String() != w2.Body.String() {
		t.Fatalf("graph = %d, deterministic %v", w1.Code, w1.Body.String() == w2.Body.String())
	}
	if cd := w1.Header().Get("Content-Disposition"); !strings.Contains(cd, "api_graph.json") || w1.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers = %v", w1.Header())
	}
	var g apiGraphExport
	if err := json.Unmarshal(w1.Body.Bytes(), &g); err != nil {
		t.Fatal(err)
	}
	if !g.Partial || g.Truncated || g.ScheduleID != f.a || g.Bounds.MaxOperations != apiGraphMaxOperations {
		t.Fatalf("export = %+v", g)
	}
	// The operation without an origin is named in the manifest with its three parameters, not drawn on a guessed origin.
	reasons := map[string]string{}
	for _, o := range g.Omitted {
		reasons[o.Entity+":"+o.ID] = o.Reason
	}
	if reasons["operation:"+f.noOrig] != "origin_unknown" || len(g.Omitted) != 4 {
		t.Fatalf("omitted = %+v", g.Omitted)
	}
	kinds := map[string]int{}
	ids := map[string]bool{}
	for _, n := range g.Graph.Nodes {
		kinds[n.Kind]++
		ids[n.ID] = true
	}
	if kinds["origin"] != 1 || kinds["operation"] != 7 || kinds["parameter"] != 21 {
		t.Fatalf("node kinds = %v", kinds)
	}
	for _, e := range g.Graph.Edges {
		if !ids[e.From] || !ids[e.To] {
			t.Fatalf("dangling edge %+v", e)
		}
	}

	// One operation: its origin and all its parameters (the body tree with its contains edge), nothing else.
	sel := f.get(t, path+"?operation="+f.aOps[0])
	var one apiGraphExport
	if sel.Code != 200 || json.Unmarshal(sel.Body.Bytes(), &one) != nil {
		t.Fatalf("selected = %d %s", sel.Code, sel.Body)
	}
	if len(one.Graph.Nodes) != 5 || len(one.Graph.Edges) != 5 || one.Selection["operation"] != f.aOps[0] || len(one.Omitted) != 0 {
		t.Fatalf("selected graph = %s", sel.Body)
	}
	contains := false
	for _, e := range one.Graph.Edges {
		contains = contains || e.Kind == "contains"
	}
	if !contains {
		t.Fatal("the body tree lost its contains edge")
	}
	if again := f.get(t, path+"?operation="+f.aOps[0]); again.Body.String() != sel.Body.String() {
		t.Fatal("nondeterministic selected export")
	}
	// A service; both selections at once are refused.
	if svc := f.get(t, path+"?service=svc1"); svc.Code != 200 || strings.Contains(svc.Body.String(), f.noOrig) {
		t.Fatalf("service export = %d %s", svc.Code, svc.Body)
	}
	if w := f.get(t, path+"?service=svc1&operation="+f.aOps[0]); w.Code != 400 {
		t.Fatalf("two selections = %d", w.Code)
	}
}
