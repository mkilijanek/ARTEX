package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Lifecycle acceptance of the API inventory across runs (issue 325, rows of issue 314 named per test), on what main
// stores: native scans (#341), schema claims storage (#406), the atomic offline import (#407) and the read routes with the
// graph JSON (#396). The fixture is asm_fixture_test.go; nothing here uses a real network.

// asmLCImportSentinel marks every inert value of the offline document; it carries the fixture prefix, so asmFXSweep
// covers it as well.
const asmLCImportSentinel = "FXSENT-IMPORT-5a7c1e"

// asmLCImportDoc declares two operations on the api origin: GET /v1/items (also observed by the scan) and a template
// the scan never sees. The sentinel sits only in inert places (description, servers, example, default).
const asmLCImportDoc = `{"openapi":"3.1.0",
 "info":{"title":"fx","version":"1","description":"` + asmLCImportSentinel + `"},
 "servers":[{"url":"http://api.asm-fx.example.test/?k=` + asmLCImportSentinel + `"}],
 "paths":{
  "/v1/items":{"get":{"description":"` + asmLCImportSentinel + `",
   "parameters":[{"name":"page","in":"query","schema":{"type":"integer","example":"` + asmLCImportSentinel + `"}}],
   "responses":{"200":{"description":"` + asmLCImportSentinel + `","content":{"application/json":{"schema":{"type":"object","properties":{
    "items":{"type":"array","items":{"type":"object","properties":{"id":{"type":"integer","default":"` + asmLCImportSentinel + `"}}}}}}}}}}}},
  "/v1/orders/{orderId}":{"get":{"parameters":[{"name":"orderId","in":"path","required":true,"schema":{"type":"string","example":"` + asmLCImportSentinel + `"}}],
   "responses":{"200":{"description":"ok"}}}}}}`

// asmLCOp is a stored operation keyed with its kind, so a declared and an observed operation of the same path never
// overwrite each other.
type asmLCOp struct {
	db.APIOperationRow
	Origin string
}

// asmLCInventory returns the operations of a schedule keyed "scheme://host:port KIND METHOD path".
func asmLCInventory(t *testing.T, pg *db.DB, sid int64) map[string]asmLCOp {
	t.Helper()
	orgs, next, err := pg.ListAPIOrigins(context.Background(), sid, "", db.APIListMax)
	if err != nil || next != "" {
		t.Fatalf("origins: %v (next %q)", err, next)
	}
	byID := map[string]string{}
	for _, o := range orgs {
		byID[o.ID] = fmt.Sprintf("%s://%s:%d", o.Scheme, o.Host, o.Port)
	}
	ops, next, err := pg.ListAPIOperations(context.Background(), sid, "", db.APIListMax)
	if err != nil || next != "" {
		t.Fatalf("operations: %v (next %q)", err, next)
	}
	out := map[string]asmLCOp{}
	for _, o := range ops {
		org, ok := byID[o.OriginID]
		if !ok {
			t.Fatalf("operation %s has no stored origin", o.ID)
		}
		k := org + " " + o.Kind + " " + o.Method + " " + o.SafePath
		if _, dup := out[k]; dup {
			t.Fatalf("two operations share the key %s", k)
		}
		out[k] = asmLCOp{APIOperationRow: o, Origin: org}
	}
	return out
}

// asmLCParams returns the parameters of an operation keyed "direction selector location name media body_path".
func asmLCParams(t *testing.T, pg *db.DB, sid int64, opID string) map[string]db.APIParameterRow {
	t.Helper()
	ps, next, err := pg.ListAPIParameters(context.Background(), sid, opID, "", db.APIListMax)
	if err != nil || next != "" {
		t.Fatalf("parameters: %v (next %q)", err, next)
	}
	out := map[string]db.APIParameterRow{}
	for _, p := range ps {
		out[strings.Join([]string{p.Direction, p.ResponseSelector, p.Location, p.Name, p.MediaType, string(p.BodyPath)}, " ")] = p
	}
	return out
}

// asmLCRevisions returns the whole ledger of one source, newest first.
func asmLCRevisions(t *testing.T, pg *db.DB, sid int64, source string) []db.APISourceRevisionRow {
	t.Helper()
	revs, next, err := pg.ListAPISourceRevisions(context.Background(), sid, source, 0, db.APIListMax)
	if err != nil || next != 0 {
		t.Fatalf("revisions of %s: %v (next %d)", source, err, next)
	}
	return revs
}

func asmLCSameTime(a, b *time.Time) bool { return a != nil && b != nil && a.Equal(*b) }

// asmLCWindow is the fake-clock span of one run (the limiter advances the clock while the run probes).
type asmLCWindow struct{ from, to time.Time }

func (w asmLCWindow) has(ts *time.Time) bool {
	return ts != nil && !ts.Before(w.from) && !ts.After(w.to)
}

// asmLCScan runs one complete scan and returns it with its fake-clock window.
func asmLCScan(t *testing.T, x *asmFXFixture, calls ...[2]string) (*db.ASMRun, asmLCWindow) {
	t.Helper()
	from := x.clock.Now()
	run, res := x.scan(calls...)
	asmFXNoRefusal(t, res)
	return run, asmLCWindow{from: from, to: x.clock.Now()}
}

// asmLCAPIOrigin is the origin the scanner records for http://api.<fixture>/ (default port, base path "/").
func asmLCAPIOrigin(t *testing.T, sid int64) asm.APIOrigin {
	t.Helper()
	o, err := asm.NewAPIOrigin(asm.APIOriginIdentity{ScheduleID: sid, Scheme: "http", Host: asmFXHost("api"), BasePath: "/"})
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// asmLCAdmin seeds the administrator the fixture's legacy token stands for. TestMain seeds it only when the package
// database already exists, so on a fresh database the first route test of the package would otherwise get 401.
func asmLCAdmin(t *testing.T, pg *db.DB) {
	t.Helper()
	if err := seedTestAdmin(pg); err != nil {
		t.Fatal(err)
	}
}

// asmLCRoutes walks every read route of one schedule over what it stores: the lists, every operation (detail and
// parameters), every source (revisions) and revision (changes), and the graph JSON of the schedule, of every operation
// and of every service. It returns each path with its body; every answer must be 200.
func asmLCRoutes(t *testing.T, x *asmFXFixture, sid int64) map[string]string {
	t.Helper()
	base := "/api/asm/schedules/" + strconv.FormatInt(sid, 10) + "/api-inventory"
	out := map[string]string{}
	get := func(path string) []byte {
		w := x.request(http.MethodGet, path, "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, w.Code, w.Body)
		}
		out[path] = w.Body.String()
		return w.Body.Bytes()
	}
	var ops struct {
		Items []db.APIOperationRow `json:"items"`
	}
	var srcs struct {
		Items []db.APISourceRow `json:"items"`
	}
	var svcs struct {
		Items []db.APIServiceRow `json:"items"`
	}
	get(base + "/origins?limit=200")
	_ = json.Unmarshal(get(base+"/operations?limit=200"), &ops)
	_ = json.Unmarshal(get(base+"/sources?limit=200"), &srcs)
	_ = json.Unmarshal(get(base+"/services?limit=200"), &svcs)
	get(base + "/graph.json")
	for _, o := range ops.Items {
		get(base + "/operations/" + o.ID + "?limit=200")
		get(base + "/operations/" + o.ID + "/parameters?limit=200")
		get(base + "/graph.json?operation=" + o.ID)
	}
	for _, s := range svcs.Items {
		get(base + "/graph.json?service=" + url.QueryEscape(s.ID))
	}
	for _, s := range srcs.Items {
		var revs struct {
			Items []db.APISourceRevisionRow `json:"items"`
		}
		_ = json.Unmarshal(get(base+"/sources/"+s.ID+"/revisions?limit=200"), &revs)
		for _, r := range revs.Items {
			get(base + "/sources/" + s.ID + "/revisions/" + r.RevisionID + "/changes?limit=200")
		}
	}
	return out
}

// asmLCItems returns the raw items of a page answer, compacted, and fails when the page is truncated.
func asmLCItems(t *testing.T, path, body string) []string {
	t.Helper()
	var p struct {
		Items     []json.RawMessage `json:"items"`
		Truncated bool              `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(body), &p); err != nil || p.Items == nil {
		t.Fatalf("GET %s: not a page: %v %s", path, err, body)
	}
	if p.Truncated {
		t.Fatalf("GET %s is truncated", path)
	}
	out := make([]string, 0, len(p.Items))
	for _, it := range p.Items {
		var b bytes.Buffer
		if err := json.Compact(&b, it); err != nil {
			t.Fatal(err)
		}
		out = append(out, b.String())
	}
	return out
}

// asmLCMarshal is each stored row as the routes encode it.
func asmLCMarshal[T any](t *testing.T, rows []T) []string {
	t.Helper()
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(b))
	}
	return out
}

// asmLCScenario is the shared lifecycle: run 1 against version 1 of the application, an offline import mapped to the
// api origin, then run 2 against version 2 (root field added, /v1/items gone, /v1/orders new).
type asmLCScenario struct {
	x          *asmFXFixture
	run1, run2 *db.ASMRun
	importRev  string
	origin     asm.APIOrigin
	calls      [][2]string
}

func newASMLCScenario(t *testing.T) *asmLCScenario {
	t.Helper()
	x := newASMFXFixture(t)
	sc := &asmLCScenario{x: x, origin: asmLCAPIOrigin(t, x.sched.ID)}
	asmLCAdmin(t, x.s.m.pg)
	sc.calls = [][2]string{asmFXRecord("api"), asmFXFingerprint("api", "http", 0),
		x.pathCheck("api", "/v1/items"), x.pathCheck("api", "/v1/private"), x.pathCheck("api", "/v1/orders")}
	var res []asmFXResult
	sc.run1, res = x.scan(sc.calls...)
	asmFXNoRefusal(t, res)
	x.advance(5 * time.Minute)
	rid, err := x.s.asmImportOfflineOpenAPI(context.Background(), x.sched.ID, []byte(asmLCImportDoc),
		asm.APIOriginIdentity{ScheduleID: x.sched.ID, Scheme: "http", Host: asmFXHost("api")})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	sc.importRev = rid
	x.advance(5 * time.Minute)
	x.app.setV2(true)
	sc.run2, res = x.scan(sc.calls...)
	asmFXNoRefusal(t, res)
	if sc.run1.Status != db.ASMRunComplete || sc.run2.Status != db.ASMRunComplete {
		t.Fatalf("runs %s %s", sc.run1.Status, sc.run2.Status)
	}
	return sc
}

// A28 / A09 / A11 / A21 (lifecycle, no imported specification): two native runs. What did not change between them is
// replayed as a no-op on the inventory (same ids, same parameters, first_seen kept, last_seen advanced); what changed
// (a new endpoint, a new response field) appears as a new revision of the scan source with new rows first seen at run 2;
// an endpoint that stopped answering is a missing observation that removes nothing; the history of run 1 is kept.
func TestASMAcceptanceLifecycleTwoNativeRuns(t *testing.T) {
	x := newASMFXFixture(t)
	pg, sid := x.s.m.pg, x.sched.ID
	org := asmLCAPIOrigin(t, sid)
	src := "scan-" + org.ID
	asmLCAdmin(t, pg)
	api := "http://" + asmFXHost("api") + ":80 " + asm.APIObservedSafePath + " GET "
	calls := [][2]string{asmFXRecord("api"), asmFXFingerprint("api", "http", 0),
		x.pathCheck("api", "/v1/items"), x.pathCheck("api", "/v1/private"), x.pathCheck("api", "/v1/orders")}

	run1, w1 := asmLCScan(t, x, calls...)
	inv1 := asmLCInventory(t, pg, sid)
	want1 := []string{api + "/", api + "/v1/items", api + "/v1/private"} // /v1/orders answers 404: no operation
	if got := asmFXKeys(inv1); !slices.Equal(got, want1) || run1.Status != db.ASMRunComplete {
		t.Fatalf("run 1 %s operations %v, want %v", run1.Status, got, want1)
	}
	params1 := map[string]map[string]db.APIParameterRow{}
	for k, o := range inv1 {
		params1[k] = asmLCParams(t, pg, sid, o.ID)
		if !w1.has(o.ObservedFirstAt) || !asmLCSameTime(o.ObservedLastAt, o.ObservedFirstAt) {
			t.Errorf("%s: run 1 times %v %v, want one time in %v", k, o.ObservedFirstAt, o.ObservedLastAt, w1)
		}
	}
	revs1 := asmLCRevisions(t, pg, sid, src)
	if len(revs1) != 3 {
		t.Fatalf("run 1 ledger has %d revisions, want one per observed operation (3)", len(revs1))
	}

	x.advance(10 * time.Minute)
	x.app.setV2(true)
	run2, w2 := asmLCScan(t, x, calls...)
	if run2.Status != db.ASMRunComplete {
		t.Fatalf("run 2 %+v", run2)
	}
	inv2 := asmLCInventory(t, pg, sid)
	want2 := append(slices.Clone(want1), api+"/v1/orders")
	slices.Sort(want2)
	if got := asmFXKeys(inv2); !slices.Equal(got, want2) {
		t.Fatalf("run 2 operations %v, want %v", got, want2)
	}

	// Unchanged (/v1/private): the same operation and parameters; only last_seen moves.
	for _, k := range []string{api + "/v1/private"} {
		o, p := inv2[k], inv1[k]
		if o.ID != p.ID || o.OriginID != p.OriginID || !asmLCSameTime(o.ObservedFirstAt, p.ObservedFirstAt) || !w2.has(o.ObservedLastAt) {
			t.Errorf("%s: %+v -> %+v", k, p.APIOperationRow, o.APIOperationRow)
		}
		ps := asmLCParams(t, pg, sid, o.ID)
		if got, was := asmFXKeys(ps), asmFXKeys(params1[k]); !slices.Equal(got, was) {
			t.Errorf("%s: parameters changed on an unchanged answer: %v -> %v", k, was, got)
		}
		for pk, pr := range ps {
			if pr.ID != params1[k][pk].ID || !asmLCSameTime(pr.ObservedFirstAt, params1[k][pk].ObservedFirstAt) || !w2.has(pr.ObservedLastAt) {
				t.Errorf("%s %s: %+v -> %+v", k, pk, params1[k][pk], pr)
			}
		}
	}
	// Missing observation (/v1/items now 404): kept, untouched.
	if o, p := inv2[api+"/v1/items"], inv1[api+"/v1/items"]; o.ID != p.ID || !asmLCSameTime(o.ObservedFirstAt, p.ObservedFirstAt) || !asmLCSameTime(o.ObservedLastAt, p.ObservedLastAt) {
		t.Errorf("a missing observation changed /v1/items: %+v", o.APIOperationRow)
	}
	if got := asmFXKeys(asmLCParams(t, pg, sid, inv2[api+"/v1/items"].ID)); !slices.Equal(got, asmFXKeys(params1[api+"/v1/items"])) {
		t.Errorf("a missing observation changed the parameters of /v1/items: %v", got)
	}
	// New endpoint (/v1/orders): first and last seen at run 2, on the same origin, with the evidence of run 2.
	orders := inv2[api+"/v1/orders"]
	if orders.OriginID != org.ID || !w2.has(orders.ObservedFirstAt) || !asmLCSameTime(orders.ObservedLastAt, orders.ObservedFirstAt) || orders.DocumentedFirstAt != nil {
		t.Errorf("new endpoint %+v", orders.APIOperationRow)
	}
	if len(asmLCParams(t, pg, sid, orders.ID)) == 0 {
		t.Error("the new endpoint has no parameters")
	}
	// Changed response (root gains "region"): old parameters keep first_seen, the new field is first seen at run 2.
	root := inv2[api+"/"]
	if root.ID != inv1[api+"/"].ID || !asmLCSameTime(root.ObservedFirstAt, inv1[api+"/"].ObservedFirstAt) || !w2.has(root.ObservedLastAt) {
		t.Errorf("root %+v", root.APIOperationRow)
	}
	rootPs := asmLCParams(t, pg, sid, root.ID)
	var added []string
	for pk, pr := range rootPs {
		was, existed := params1[api+"/"][pk]
		switch {
		case existed && (was.ID != pr.ID || !asmLCSameTime(pr.ObservedFirstAt, was.ObservedFirstAt) || !w2.has(pr.ObservedLastAt)):
			t.Errorf("root %s: %+v -> %+v", pk, was, pr)
		case !existed:
			added = append(added, pk)
			if !w2.has(pr.ObservedFirstAt) {
				t.Errorf("new root parameter %s first seen %v, want in %v", pk, pr.ObservedFirstAt, w2)
			}
		}
	}
	for pk := range params1[api+"/"] {
		if _, ok := rootPs[pk]; !ok {
			t.Errorf("root parameter %s was removed", pk)
		}
	}
	if len(added) != 1 || !strings.Contains(added[0], `"region"`) {
		t.Errorf("run 2 added root parameters %v, want only the region field", added)
	}

	// History: the ledger of the scan source keeps every run-1 revision unchanged and appends one revision per operation
	// observed by run 2 (the missing /v1/items observation makes none); seq is monotonic and every revision is partial.
	revs2 := asmLCRevisions(t, pg, sid, src)
	if len(revs2) != len(revs1)+3 {
		t.Fatalf("ledger %d -> %d revisions, want 3 more (/, /v1/private, /v1/orders)", len(revs1), len(revs2))
	}
	byRun := map[int64][]db.APISourceRevisionRow{}
	for i, r := range revs2 {
		if i > 0 && r.Seq >= revs2[i-1].Seq {
			t.Errorf("ledger order is not by descending seq: %d after %d", r.Seq, revs2[i-1].Seq)
		}
		if r.RunID == nil || r.Coverage != "partial" || r.FactKind != "observed" || r.SourceKind != "observation" {
			t.Fatalf("revision %+v", r)
		}
		byRun[*r.RunID] = append(byRun[*r.RunID], r)
	}
	for _, r := range revs1 {
		got, err := pg.GetAPISourceRevision(context.Background(), sid, src, r.RevisionID)
		if err != nil || got.Seq != r.Seq || got.Parameters != r.Parameters || got.Operations != r.Operations || !got.ObservedAt.Equal(r.ObservedAt) {
			t.Errorf("run 1 revision %s changed: %+v -> %+v %v", r.RevisionID, r, got, err)
		}
	}
	if len(byRun[run1.ID]) != 3 || len(byRun[run2.ID]) != 3 {
		t.Errorf("revisions by run: run 1 %d, run 2 %d", len(byRun[run1.ID]), len(byRun[run2.ID]))
	}
	// The changed root is a revision with more parameters than run 1's; the new endpoint is a revision of its own.
	maxParams := func(rs []db.APISourceRevisionRow) int {
		m := 0
		for _, r := range rs {
			m = max(m, r.Parameters)
		}
		return m
	}
	if maxParams(byRun[run2.ID]) != len(rootPs) || maxParams(byRun[run1.ID]) != len(params1[api+"/"]) {
		t.Errorf("root revisions carry %d -> %d parameters, want %d -> %d", maxParams(byRun[run1.ID]), maxParams(byRun[run2.ID]), len(params1[api+"/"]), len(rootPs))
	}
	// The recorded change list of every revision, as the changes route answers it (#422, gap G1). Run 1 is the baseline:
	// each of its revisions is no_baseline with no change. In run 2 each revision is compared with what the scan source
	// observed in earlier runs: the root records exactly the new "region" field, the unchanged /v1/private nothing, the new
	// /v1/orders its operation and every parameter; the missing /v1/items has no revision and nothing records a removal.
	for _, r := range byRun[run1.ID] {
		if status, _, items := asmLCChanges(t, x, sid, src, r.RevisionID); status != "no_baseline" || len(items) != 0 {
			t.Errorf("run 1 revision %s: %q %+v, want no_baseline and no change", r.RevisionID, status, items)
		}
	}
	want := map[string][]asm.APIRevisionChange{
		root.ID:                    {{Kind: "added_to_source", Entity: "parameter", ID: rootPs[added[0]].ID, ParentID: root.ID}},
		inv2[api+"/v1/private"].ID: nil,
		orders.ID:                  {{Kind: "added_to_source", Entity: "operation", ID: orders.ID}},
	}
	for _, p := range asmLCParams(t, pg, sid, orders.ID) {
		want[orders.ID] = append(want[orders.ID], asm.APIRevisionChange{Kind: "added_to_source", Entity: "parameter", ID: p.ID, ParentID: orders.ID})
	}
	ops2 := asmLCRevisionOps(t, pg, sid, src, run2.ID)
	if len(ops2) != 3 {
		t.Fatalf("run 2 revisions observed %d operations, want 3", len(ops2))
	}
	for rev, op := range ops2 {
		w, ok := want[op]
		if !ok {
			t.Errorf("run 2 revision %s observed an unexpected operation %s", rev, op)
			continue
		}
		status, row, got := asmLCChanges(t, x, sid, src, rev)
		asmLCSortChanges(got)
		asmLCSortChanges(w)
		if status != "recorded" || row.Comparison != "compared" || row.BaselineID == "" || row.BaselineCoverage != "partial" ||
			fmt.Sprint(got) != fmt.Sprint(w) {
			t.Errorf("run 2 revision %s (%s): %q %+v changes %+v, want recorded %+v", rev, op, status, row, got, w)
		}
	}

	// An identical third run records nothing.
	x.advance(10 * time.Minute)
	run3, _ := asmLCScan(t, x, calls...)
	ops3 := asmLCRevisionOps(t, pg, sid, src, run3.ID)
	if len(ops3) != 3 {
		t.Fatalf("run 3 wrote %d revisions, want 3", len(ops3))
	}
	for rev := range ops3 {
		if status, _, items := asmLCChanges(t, x, sid, src, rev); status != "recorded" || len(items) != 0 {
			t.Errorf("identical run 3 revision %s: %q %+v", rev, status, items)
		}
	}
	asmFXNoRemoval(t, x)
	if hits := asmFXSweep(t, x.asmFixture, asmFXSentinel, asmFXMapKeyPfx); len(hits) != 0 {
		t.Fatalf("secret sentinels were stored:\n%s", strings.Join(hits, "\n"))
	}
	x.assertOnlyInScope(t)
}

// A14 / A20 (graph JSON only): after both runs and the import, every read route answers exactly the stored rows (lists,
// detail, parameters, revisions, changes) and the graph JSON holds every stored operation and parameter with no
// omission. A second schedule with its own data sees none of the first's rows and gets a bare 404 for every id of it
// (and the other way round); an analyst gets 403 and an anonymous caller 401 on every route, with no data.
func TestASMAcceptanceLifecycleReadRoutesMatchStore(t *testing.T) {
	sc := newASMLCScenario(t)
	x := sc.x
	pg, sid, ctx := x.s.m.pg, x.sched.ID, context.Background()
	base := "/api/asm/schedules/" + strconv.FormatInt(sid, 10) + "/api-inventory"
	bodies := asmLCRoutes(t, x, sid)

	eq := func(path string, want []string) {
		t.Helper()
		if got := asmLCItems(t, path, bodies[path]); !slices.Equal(got, want) {
			t.Errorf("GET %s\n got %v\nwant %v", path, got, want)
		}
	}
	origins, _, err := pg.ListAPIOrigins(ctx, sid, "", db.APIListMax)
	if err != nil || len(origins) != 1 || origins[0].ID != sc.origin.ID {
		t.Fatalf("origins %v %+v", err, origins)
	}
	eq(base+"/origins?limit=200", asmLCMarshal(t, origins))
	ops, _, err := pg.ListAPIOperations(ctx, sid, "", db.APIListMax)
	if err != nil || len(ops) != 6 { // observed /, /v1/items, /v1/private, /v1/orders; declared /v1/items, /v1/orders/{orderId}
		t.Fatalf("operations %v %d", err, len(ops))
	}
	eq(base+"/operations?limit=200", asmLCMarshal(t, ops))
	svcs, _, _ := pg.ListAPIServices(ctx, sid, "", db.APIListMax)
	eq(base+"/services?limit=200", asmLCMarshal(t, svcs))
	srcs, _, _ := pg.ListAPISources(ctx, sid, "", db.APIListMax)
	if len(srcs) != 2 {
		t.Fatalf("sources %+v", srcs)
	}
	eq(base+"/sources?limit=200", asmLCMarshal(t, srcs))
	nParams := 0
	for _, o := range ops {
		ps, _, err := pg.ListAPIParameters(ctx, sid, o.ID, "", db.APIListMax)
		if err != nil {
			t.Fatal(err)
		}
		nParams += len(ps)
		eq(base+"/operations/"+o.ID+"/parameters?limit=200", asmLCMarshal(t, ps))
		obs, _, err := pg.ListAPIOperationObservations(ctx, sid, o.ID, db.APIObservationCursor{}, db.APIListMax)
		if err != nil || len(obs) == 0 {
			t.Fatalf("observations of %s: %v %d", o.ID, err, len(obs))
		}
		p := base + "/operations/" + o.ID + "?limit=200"
		eq(p, asmLCMarshal(t, obs))
		var detail struct {
			Operation db.APIOperationRow `json:"operation"`
		}
		if err := json.Unmarshal([]byte(bodies[p]), &detail); err != nil {
			t.Fatal(err)
		}
		if a, b := asmLCMarshal(t, []db.APIOperationRow{detail.Operation}), asmLCMarshal(t, []db.APIOperationRow{o}); !slices.Equal(a, b) {
			t.Errorf("GET %s operation %v, stored %v", p, a, b)
		}
	}
	nRevs := 0
	for _, s := range srcs {
		revs := asmLCRevisions(t, pg, sid, s.ID)
		nRevs += len(revs)
		eq(base+"/sources/"+s.ID+"/revisions?limit=200", asmLCMarshal(t, revs))
		for _, r := range revs {
			ch, _, err := pg.ListAPIRevisionChanges(ctx, sid, s.ID, r.RevisionID, db.APIChangeCursor{}, db.APIListMax)
			if err != nil {
				t.Fatal(err)
			}
			eq(base+"/sources/"+s.ID+"/revisions/"+r.RevisionID+"/changes?limit=200", asmLCMarshal(t, ch))
		}
	}
	// The coverage of every page is what the sources reported: partial, with the stored counts.
	var page struct {
		Partial  bool                    `json:"partial"`
		Coverage db.APIInventoryCoverage `json:"coverage"`
	}
	_ = json.Unmarshal([]byte(bodies[base+"/operations?limit=200"]), &page)
	if !page.Partial || page.Coverage.Status != "partial" || page.Coverage.Operations != len(ops) || page.Coverage.Parameters != nParams {
		t.Errorf("coverage %+v (operations %d, parameters %d)", page, len(ops), nParams)
	}

	// Graph JSON of the whole schedule: every stored operation and parameter, nothing omitted, nothing else.
	var g apiGraphExport
	if err := json.Unmarshal([]byte(bodies[base+"/graph.json"]), &g); err != nil {
		t.Fatal(err)
	}
	if len(g.Omitted) != 0 || g.Truncated || g.ScheduleID != sid {
		t.Errorf("graph omitted %+v truncated %v schedule %d", g.Omitted, g.Truncated, g.ScheduleID)
	}
	gOps, gParams := map[string]bool{}, 0
	for _, n := range g.Graph.Nodes {
		switch {
		case n.Operation != nil:
			k, err := asm.APIOperationKey(n.Operation.Identity)
			if err != nil {
				t.Fatal(err)
			}
			gOps[k] = true
		case n.Parameter != nil:
			gParams++
		}
	}
	for _, o := range ops {
		if !gOps[o.ID] {
			t.Errorf("graph lacks operation %s %s %s", o.Kind, o.Method, o.SafePath)
		}
	}
	if len(gOps) != len(ops) || gParams != nParams {
		t.Errorf("graph has %d operations and %d parameters, stored %d and %d", len(gOps), gParams, len(ops), nParams)
	}
	// Determinism (A20): the same stored state is the same bytes.
	if again := x.request(http.MethodGet, base+"/graph.json", "").Body.String(); again != bodies[base+"/graph.json"] {
		t.Error("graph.json is not stable over the same stored state")
	}

	// A second schedule with its own data (an import of another origin): fully isolated, both ways.
	other, err := pg.CreateASMSchedule(ctx, db.ASMScheduleInput{Name: fmt.Sprintf("asm-t-lc-%d", time.Now().UnixNano()), Cron: "0 2 * * 1", Timezone: "UTC",
		WindowStart: "01:00", WindowEnd: "05:00", Scope: json.RawMessage(asmTestScope), Limits: json.RawMessage(`{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)"}`)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE id=$1`, other.ID) })
	ob := "/api/asm/schedules/" + strconv.FormatInt(other.ID, 10) + "/api-inventory"
	for _, path := range []string{ob + "/operations", ob + "/origins", ob + "/sources", ob + "/services"} {
		if items := asmLCItems(t, path, x.request(http.MethodGet, path, "").Body.String()); len(items) != 0 {
			t.Errorf("GET %s of an empty schedule: %v", path, items)
		}
	}
	if _, err := x.s.asmImportOfflineOpenAPI(ctx, other.ID, []byte(asmImportDoc), asmImportMapping(other.ID)); err != nil {
		t.Fatalf("import into the other schedule: %v", err)
	}
	otherBodies := asmLCRoutes(t, x, other.ID)
	oOps, _, _ := pg.ListAPIOperations(ctx, other.ID, "", db.APIListMax)
	oSrcs, _, _ := pg.ListAPISources(ctx, other.ID, "", db.APIListMax)
	if len(oOps) == 0 || len(oSrcs) != 1 {
		t.Fatalf("other schedule: %d operations, %d sources", len(oOps), len(oSrcs))
	}
	oRevs := asmLCRevisions(t, pg, other.ID, oSrcs[0].ID)
	var leaks []string
	for _, o := range ops {
		leaks = append(leaks, o.ID)
	}
	leaks = append(leaks, sc.origin.ID, sc.importRev, asmFXHost("api"))
	for path, body := range otherBodies {
		for _, l := range leaks {
			if strings.Contains(body, l) {
				t.Errorf("GET %s of the other schedule shows %q", path, l)
			}
		}
	}
	for path, body := range bodies {
		for _, l := range []string{oOps[0].ID, oSrcs[0].ID, oRevs[0].RevisionID, "www.asm-t.example"} {
			if strings.Contains(body, l) {
				t.Errorf("GET %s shows %q of the other schedule", path, l)
			}
		}
	}
	scanSrc, scanRev := "scan-"+sc.origin.ID, asmLCRevisions(t, pg, sid, "scan-"+sc.origin.ID)[0].RevisionID
	cross := []string{
		ob + "/operations/" + ops[0].ID, ob + "/operations/" + ops[0].ID + "/parameters", ob + "/graph.json?operation=" + ops[0].ID,
		ob + "/graph.json?service=" + sc.origin.ID, ob + "/sources/" + scanSrc + "/revisions", ob + "/sources/" + scanSrc + "/revisions/" + scanRev + "/changes",
		ob + "/sources/import-" + sc.origin.ID + "/revisions/" + sc.importRev + "/changes",
		base + "/operations/" + oOps[0].ID, base + "/operations/" + oOps[0].ID + "/parameters", base + "/graph.json?operation=" + oOps[0].ID,
		base + "/graph.json?service=" + oOps[0].ServiceID, base + "/sources/" + oSrcs[0].ID + "/revisions",
		base + "/sources/" + oSrcs[0].ID + "/revisions/" + oRevs[0].RevisionID + "/changes",
		// A revision of this schedule asked under the source of the other one, and the other way round.
		base + "/sources/" + scanSrc + "/revisions/" + oRevs[0].RevisionID + "/changes",
	}
	for _, path := range cross {
		w := x.request(http.MethodGet, path, "")
		if w.Code != http.StatusNotFound || strings.TrimSpace(w.Body.String()) != `{"error":"not found"}` {
			t.Errorf("GET %s = %d %s, want a bare 404", path, w.Code, w.Body)
		}
	}

	// Roles: an analyst is refused (403), an anonymous caller is unauthenticated (401); neither sees any data.
	restoreTestAdmin(t, pg)
	_, tok := makeTestAnalyst(t, x.s, "asm-lc-analyst")
	paths := make([]string, 0, len(bodies))
	for p := range bodies {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for _, path := range paths {
		for who, auth := range map[string]string{"analyst": "Bearer " + tok, "anonymous": ""} {
			r := httptest.NewRequest(http.MethodGet, path, nil)
			if auth != "" {
				r.Header.Set("Authorization", auth)
			}
			w := httptest.NewRecorder()
			x.s.Handler().ServeHTTP(w, r)
			if (who == "analyst" && w.Code != http.StatusForbidden) || (who == "anonymous" && w.Code != http.StatusUnauthorized) {
				t.Errorf("%s GET %s = %d", who, path, w.Code)
			}
			for _, l := range append(slices.Clone(leaks), "scan-", "import-") {
				if strings.Contains(w.Body.String(), l) {
					t.Errorf("%s GET %s answered data (%q): %s", who, path, l, w.Body)
				}
			}
		}
	}
}

// A28, and in part A08 (facts kept apart, no conflicting claims), A15 (store failure, not concurrency) and A22 (the
// declared operations get the scanned origin and their own source; no request to a declared route): an offline import
// and native scans of the same origin coexist. They share the
// origin and keep separate sources and facts: the import is a documented specification revision, the scans are observed
// revisions of their runs; neither side writes the other's timestamps, a scan after the import changes no documented
// fact and the import changed no observed fact. A rejected import (bad document, foreign, excluded or cross-schedule
// mapping, or a store failure in the middle of its transaction) leaves the native data byte for byte as it was.
func TestASMAcceptanceLifecycleImportAndScanCoexist(t *testing.T) {
	x := newASMFXFixture(t)
	pg, sid, ctx := x.s.m.pg, x.sched.ID, context.Background()
	org := asmLCAPIOrigin(t, sid)
	docKey := "http://" + asmFXHost("api") + ":80 " + asm.APIDeclaredTemplate + " GET "
	calls := [][2]string{asmFXRecord("api"), asmFXFingerprint("api", "http", 0), x.pathCheck("api", "/v1/items"), x.pathCheck("api", "/v1/private")}

	run1, _ := asmLCScan(t, x, calls...)
	inv1 := asmLCInventory(t, pg, sid)
	params1 := map[string]map[string]db.APIParameterRow{}
	for k, o := range inv1 {
		params1[k] = asmLCParams(t, pg, sid, o.ID)
	}

	// The import, mapped to the scanned origin itself.
	x.advance(5 * time.Minute)
	tImport := x.clock.Now().UTC()
	mapping := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "http", Host: asmFXHost("api")}
	rid, err := x.s.asmImportOfflineOpenAPI(ctx, sid, []byte(asmLCImportDoc), mapping)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	inv2 := asmLCInventory(t, pg, sid)
	if origins, _, _ := pg.ListAPIOrigins(ctx, sid, "", db.APIListMax); len(origins) != 1 || origins[0].ID != org.ID {
		t.Fatalf("the import and the scan do not share one origin: %+v", origins)
	}
	wantKeys := append(asmFXKeys(inv1), docKey+"/v1/items", docKey+"/v1/orders/{orderId}")
	slices.Sort(wantKeys)
	if got := asmFXKeys(inv2); !slices.Equal(got, wantKeys) {
		t.Fatalf("operations after the import %v, want %v", got, wantKeys)
	}
	// The observed side is untouched by the import, row for row.
	for k, o := range inv1 {
		if a, b := asmLCMarshal(t, []db.APIOperationRow{inv2[k].APIOperationRow}), asmLCMarshal(t, []db.APIOperationRow{o.APIOperationRow}); !slices.Equal(a, b) {
			t.Errorf("the import changed the observed operation %s: %v -> %v", k, b, a)
		}
		if got := asmLCParams(t, pg, sid, o.ID); fmt.Sprint(asmLCMarshal(t, asmLCValues(got))) != fmt.Sprint(asmLCMarshal(t, asmLCValues(params1[k]))) {
			t.Errorf("the import changed the observed parameters of %s", k)
		}
	}
	// The declared side is documented only, attributed to the import.
	for _, k := range []string{docKey + "/v1/items", docKey + "/v1/orders/{orderId}"} {
		o := inv2[k]
		if o.OriginID != org.ID || o.ServiceID != org.ID || !asmLCSameTime(o.DocumentedFirstAt, &tImport) || o.ObservedFirstAt != nil || o.ObservedLastAt != nil {
			t.Errorf("declared %s: %+v", k, o.APIOperationRow)
		}
		for pk, p := range asmLCParams(t, pg, sid, o.ID) {
			if p.DocumentedFirstAt == nil || p.ObservedFirstAt != nil || p.ObservedLastAt != nil {
				t.Errorf("declared %s parameter %s: %+v", k, pk, p)
			}
		}
		obs, _, err := pg.ListAPIOperationObservations(ctx, sid, o.ID, db.APIObservationCursor{}, db.APIListMax)
		if err != nil || len(obs) != 1 || obs[0].SourceID != "import-"+org.ID || obs[0].RevisionID != rid || obs[0].FactKind != "documented" {
			t.Errorf("declared %s observations %v %+v", k, err, obs)
		}
	}

	// Run 2 after the import: the observed side advances, the documented side does not move.
	x.advance(5 * time.Minute)
	run2, w2 := asmLCScan(t, x, calls...)
	inv3 := asmLCInventory(t, pg, sid)
	if got := asmFXKeys(inv3); !slices.Equal(got, wantKeys) {
		t.Fatalf("operations after run 2 %v, want %v", got, wantKeys)
	}
	for k, o := range inv3 {
		switch o.Kind {
		case asm.APIObservedSafePath:
			if o.DocumentedFirstAt != nil || o.DocumentedLastAt != nil || !w2.has(o.ObservedLastAt) || !asmLCSameTime(o.ObservedFirstAt, inv1[k].ObservedFirstAt) {
				t.Errorf("observed %s after run 2: %+v", k, o.APIOperationRow)
			}
			obs, _, err := pg.ListAPIOperationObservations(ctx, sid, o.ID, db.APIObservationCursor{}, db.APIListMax)
			if err != nil || len(obs) != 2 {
				t.Fatalf("observed %s observations %v %+v", k, err, obs)
			}
			for _, ob := range obs {
				if ob.SourceID != "scan-"+org.ID || ob.FactKind != "observed" || !strings.HasPrefix(ob.EvidenceRef, "run-") {
					t.Errorf("observed %s observation %+v", k, ob)
				}
			}
		case asm.APIDeclaredTemplate:
			if a, b := asmLCMarshal(t, []db.APIOperationRow{o.APIOperationRow}), asmLCMarshal(t, []db.APIOperationRow{inv2[k].APIOperationRow}); !slices.Equal(a, b) {
				t.Errorf("run 2 changed the declared operation %s: %v -> %v", k, b, a)
			}
		default:
			t.Errorf("%s: kind %q", k, o.Kind)
		}
	}
	srcs, _, _ := pg.ListAPISources(ctx, sid, "", db.APIListMax)
	kinds := map[string]string{}
	for _, s := range srcs {
		kinds[s.ID] = s.Kind
	}
	if len(kinds) != 2 || kinds["scan-"+org.ID] != "observation" || kinds["import-"+org.ID] != "specification" {
		t.Fatalf("sources %+v", srcs)
	}
	for _, r := range asmLCRevisions(t, pg, sid, "scan-"+org.ID) {
		if r.FactKind != "observed" || r.RunID == nil || (*r.RunID != run1.ID && *r.RunID != run2.ID) {
			t.Errorf("scan revision %+v", r)
		}
	}
	if revs := asmLCRevisions(t, pg, sid, "import-"+org.ID); len(revs) != 1 || revs[0].RevisionID != rid || revs[0].FactKind != "documented" ||
		revs[0].RunID != nil || revs[0].Coverage != "partial" {
		t.Errorf("import ledger %+v", revs)
	}

	// Rejected imports leave everything as it was: the native rows, the import's rows and the ledger.
	other := newASMFixtureWith(t, "", nil)
	before := asmFXTableDump(t, x.asmFixture)
	otherBefore := asmImportSweep(t, other.s.m.pg, other.sched.ID)
	rejected := map[string]struct {
		doc string
		m   asm.APIOriginIdentity
	}{
		"invalid_json":   {`{"openapi":"3.1.0","paths":{"/v1/items":` + asmLCImportSentinel, mapping},
		"duplicate_key":  {`{"openapi":"3.1.0","openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{}}`, mapping},
		"swagger_2":      {`{"swagger":"2.0","info":{"title":"t","version":"1"},"paths":{}}`, mapping},
		"excluded_host":  {asmLCImportDoc, asm.APIOriginIdentity{ScheduleID: sid, Scheme: "http", Host: asmFXHost("excluded")}},
		"excluded_ip":    {asmLCImportDoc, asm.APIOriginIdentity{ScheduleID: sid, Scheme: "http", Host: "192.0.2.99"}},
		"foreign_host":   {asmLCImportDoc, asm.APIOriginIdentity{ScheduleID: sid, Scheme: "http", Host: "other.example"}},
		"cross_schedule": {asmLCImportDoc, asm.APIOriginIdentity{ScheduleID: other.sched.ID, Scheme: "http", Host: asmFXHost("api")}},
	}
	for name, c := range rejected {
		x.advance(time.Minute)
		if got, err := x.s.asmImportOfflineOpenAPI(ctx, sid, []byte(c.doc), c.m); err == nil || got != "" {
			t.Errorf("%s: accepted (%q)", name, got)
		} else if strings.Contains(err.Error(), asmLCImportSentinel) {
			t.Errorf("%s: the error echoes the document: %v", name, err)
		}
		if after := asmFXTableDump(t, x.asmFixture); after != before {
			t.Fatalf("%s: a rejected import changed the inventory\nbefore:\n%s\nafter:\n%s", name, before, after)
		}
	}
	if asmImportSweep(t, other.s.m.pg, other.sched.ID) != otherBefore {
		t.Error("a cross-schedule import reached the other schedule")
	}
	// A store failure in the middle of the import transaction (a fault on the ledger insert of this schedule's
	// specification revisions, after source, origin, operations and parameters were written), with another document.
	fn := fmt.Sprintf("asm_lc_fault_%d", sid)
	if _, err := pg.Exec(`CREATE FUNCTION ` + fn + `() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.schedule_id = ` + strconv.FormatInt(sid, 10) + ` AND NEW.source_kind = 'specification' THEN RAISE EXCEPTION 'injected import fault'; END IF;
  RETURN NEW;
END $$`); err != nil {
		t.Fatal(err)
	}
	drop := func() {
		_, _ = pg.Exec(`DROP TRIGGER IF EXISTS ` + fn + ` ON asm_api_source_revisions`)
		_, _ = pg.Exec(`DROP FUNCTION IF EXISTS ` + fn + `()`)
	}
	t.Cleanup(drop)
	if _, err := pg.Exec(`CREATE TRIGGER ` + fn + ` BEFORE INSERT ON asm_api_source_revisions FOR EACH ROW EXECUTE FUNCTION ` + fn + `()`); err != nil {
		t.Fatal(err)
	}
	doc2 := strings.Replace(asmLCImportDoc, `"/v1/orders/{orderId}"`, `"/v1/invoices/{invoiceId}"`, 1)
	doc2 = strings.Replace(doc2, `"name":"orderId"`, `"name":"invoiceId"`, 1)
	if got, err := x.s.asmImportOfflineOpenAPI(ctx, sid, []byte(doc2), mapping); err == nil || got != "" || strings.Contains(err.Error(), "injected") {
		t.Errorf("import with a store fault: %q %v", got, err)
	}
	if after := asmFXTableDump(t, x.asmFixture); after != before {
		t.Fatalf("a failed import changed the inventory\nbefore:\n%s\nafter:\n%s", before, after)
	}
	drop()
	// The fault was real: the same document is accepted once it is gone.
	if _, err := x.s.asmImportOfflineOpenAPI(ctx, sid, []byte(doc2), mapping); err != nil {
		t.Fatalf("the healthy import of the second document: %v", err)
	}
	if _, ok := asmLCInventory(t, pg, sid)[docKey+"/v1/invoices/{invoiceId}"]; !ok {
		t.Error("the second document was not stored once the fault was removed")
	}
	if hits := asmFXSweep(t, x.asmFixture, asmFXSentinel); len(hits) != 0 {
		t.Fatalf("secret sentinels were stored:\n%s", strings.Join(hits, "\n"))
	}
	x.assertOnlyInScope(t)
}

func asmLCValues[K comparable, V any](m map[K]V) []V {
	keys := make([]string, 0, len(m))
	byKey := map[string]V{}
	for k, v := range m {
		s := fmt.Sprint(k)
		keys = append(keys, s)
		byKey[s] = v
	}
	slices.Sort(keys)
	out := make([]V, 0, len(m))
	for _, k := range keys {
		out = append(out, byKey[k])
	}
	return out
}

// A13 (whole lifecycle): after both runs, the import and rejected imports carrying the sentinel, no fixture secret
// (header value, cookie, auth challenge, body value, redirect query, map key, import example/default/description/server)
// is in any table of the database, in any run artifact, in any tool result, or in any answer of any read route.
func TestASMAcceptanceLifecycleSecretSweep(t *testing.T) {
	sc := newASMLCScenario(t)
	x := sc.x
	if _, err := x.s.asmImportOfflineOpenAPI(context.Background(), x.sched.ID, []byte(`{"openapi":"3.1.0","info":{"title":"`+asmLCImportSentinel+`"},"paths":{"/a":`+asmLCImportSentinel),
		asm.APIOriginIdentity{ScheduleID: x.sched.ID, Scheme: "http", Host: asmFXHost("api")}); err == nil {
		t.Fatal("an invalid document was accepted")
	}
	needles := []string{asmFXSentinel, asmFXMapKeyPfx, asmLCImportSentinel, asmFXHdrSecret, asmFXCookie, asmFXAuthRealm}
	if hits := asmFXSweep(t, x.asmFixture, needles...); len(hits) != 0 {
		t.Fatalf("secret sentinels were stored:\n%s", strings.Join(hits, "\n"))
	}
	bodies := asmLCRoutes(t, x, x.sched.ID)
	if len(bodies) < 20 {
		t.Fatalf("only %d route answers were swept", len(bodies))
	}
	seen := strings.ToLower(strings.Join(asmLCValues(bodies), "\n"))
	// The sweep saw the inventory: the observed and declared paths and a body field of both runs are there.
	for _, w := range []string{"/v1/private", "/v1/orders", "/v1/orders/{orderid}", `"region"`, `"page"`, sc.importRev} {
		if !strings.Contains(seen, strings.ToLower(w)) {
			t.Errorf("the route answers lack %q: the sweep did not see the inventory", w)
		}
	}
	for path, body := range bodies {
		lb := strings.ToLower(body)
		for _, n := range needles {
			if strings.Contains(lb, strings.ToLower(n)) {
				t.Errorf("GET %s carries %q", path, n)
			}
		}
		for _, bad := range []string{"access_token", "password", "x-api-token", "set-cookie", "fxsentkey"} {
			if strings.Contains(lb, bad) {
				t.Errorf("GET %s carries the secret-looking name %q", path, bad)
			}
		}
	}
	x.assertOnlyInScope(t)
}

// asmLCChanges answers the changes route of one revision: its changes_status, the revision row and every change.
func asmLCChanges(t *testing.T, x *asmFXFixture, sid int64, src, rev string) (string, db.APISourceRevisionRow, []asm.APIRevisionChange) {
	t.Helper()
	path := "/api/asm/schedules/" + strconv.FormatInt(sid, 10) + "/api-inventory/sources/" + src + "/revisions/" + rev + "/changes?limit=" + strconv.Itoa(db.APIListMax)
	w := x.request(http.MethodGet, path, "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, w.Code, w.Body.String())
	}
	var p struct {
		Items         []asm.APIRevisionChange `json:"items"`
		Truncated     bool                    `json:"truncated"`
		ChangesStatus string                  `json:"changes_status"`
		Revision      db.APISourceRevisionRow `json:"revision"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || p.Truncated {
		t.Fatalf("GET %s: %v truncated=%v", path, err, p.Truncated)
	}
	return p.ChangesStatus, p.Revision, p.Items
}

func asmLCSortChanges(c []asm.APIRevisionChange) {
	slices.SortFunc(c, func(a, b asm.APIRevisionChange) int {
		if a.Entity != b.Entity {
			return strings.Compare(a.Entity, b.Entity)
		}
		return strings.Compare(a.ID, b.ID)
	})
}

// asmLCRevisionOps maps each revision a run wrote for the source to the single operation it observed (a scan writes one
// revision per observed operation).
func asmLCRevisionOps(t *testing.T, pg *db.DB, sid int64, src string, run int64) map[string]string {
	t.Helper()
	rows, err := pg.Query(`SELECT r.revision_id, o.operation_id FROM asm_api_source_revisions r
JOIN asm_api_operation_observations o ON o.schedule_id = r.schedule_id AND o.source_id = r.source_id AND o.revision_id = r.revision_id
WHERE r.schedule_id = $1 AND r.source_id = $2 AND r.run_id = $3`, sid, src, run)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var rev, op string
		if err := rows.Scan(&rev, &op); err != nil {
			t.Fatal(err)
		}
		if _, dup := out[rev]; dup {
			t.Fatalf("revision %s observed more than one operation", rev)
		}
		out[rev] = op
	}
	return out
}
