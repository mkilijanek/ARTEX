package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// #314 A01, A04, A05, A06, A07, A10, A25 and A26 at the server level (issue 328). Until now these rows had spec-only or
// DB-only evidence. Here a synthetic OpenAPI 3.1 and 3.0.3 document is imported, and every criterion is checked on what
// the authorized HTTP routes answer:
//   - the read API: operations, parameters, the per-operation schema, parameter evidence, sources, revisions, changes and
//     claim changes;
//   - the canonical export (api_inventory.json), with a graph.json probe;
//   - the OpenAPI export (openapi.json). Every OpenAPI document is validated against the vendored OAS 3.1 schema
//     (#325 M1 helpers apiOAS31Schema and apiOAS31Check).
//
// The import goes through the server's offline import entry point, asmImportOfflineOpenAPI. main has no HTTP route for
// it: every POST and PUT under /api/asm creates or edits schedules and their inventory, or starts runs. The existing
// import acceptance tests (asm_acceptance_lifecycle_test.go) call the same entry point. The schedule is created through
// POST /api/asm/schedules.
//
// Synthetic data only (example.test, 192.0.2.0/24). The runtime refuses every dial and records every resolution, and
// the test asserts that none happened. Needs PostgreSQL (ARTEX_PG_DSN).

const asmADScope = `{"seed_domains":["example.test"],"owned_cidrs":["192.0.2.0/24"]}`

// asmAD31Doc is the OpenAPI 3.1 document of the api.example.test origin. Each path serves one criterion:
//   - /items: A01. GET and POST on the same path; POST declares bearer security.
//   - /p/{id}: A04 and A06. Path-level parameters overridden on GET, case-insensitively for the header; q in query,
//     cookie, request body, response header and response body; body required false, property required lists, and a
//     ghost entry in a required list.
//   - /k: A05. Literal keys a.b next to nested a→b, a-b, _, a property named items next to an array item, and keys the
//     server's name policy refuses (a/b, ~, *, 0) next to an approved sibling.
//   - /c: A07. One property with conflicting types under two media types.
//   - /t: A25. Nested arrays of objects, a shared $ref expanded twice, a cyclic local $ref, and the 200, 400 and default
//     responses through a shared response $ref.
//   - /u: A26. A parameter with no schema, one with an empty schema, a string one with a default, enum and example
//     (values that must never be exported), and no responses or security.
const asmAD31Doc = `{"openapi":"3.1.0","info":{"title":"t","version":"1"},
 "servers":[{"url":"https://api.example.test/v1"}],
 "components":{
  "securitySchemes":{"bearer":{"type":"http","scheme":"bearer"}},
  "schemas":{
   "Tree":{"type":"object","required":["leaf"],"properties":{"left":{"$ref":"#/components/schemas/Tree"},"leaf":{"$ref":"#/components/schemas/Leaf"},"leaf2":{"$ref":"#/components/schemas/Leaf"}}},
   "Leaf":{"type":"string"},
   "Err":{"type":"object","properties":{"msg":{"type":"string"}}}},
  "responses":{"Err":{"description":"e","content":{"application/json":{"schema":{"$ref":"#/components/schemas/Err"}}}}}},
 "paths":{
  "/items":{
   "get":{"responses":{"200":{"description":"ok"}}},
   "post":{"security":[{"bearer":[]}],"responses":{"201":{"description":"ok"}}}},
  "/p/{id}":{
   "parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}},
    {"name":"X-Trace","in":"header","schema":{"type":"string"}},
    {"name":"q","in":"query","required":false,"schema":{"type":"string"}},
    {"name":"q","in":"cookie","schema":{"type":"string"}}],
   "get":{"parameters":[{"name":"x-trace","in":"header","required":true,"schema":{"type":"integer"}},
     {"name":"q","in":"query","required":true,"schema":{"type":"integer"}}],
    "responses":{"200":{"description":"ok","headers":{"q":{"schema":{"type":"string"}}},
     "content":{"application/json":{"schema":{"type":"object","properties":{"q":{"type":"string"}}}}}}}},
   "post":{"requestBody":{"required":false,"content":{"application/json":{"schema":{"type":"object","required":["a","ghost"],"properties":{
     "q":{"type":"string"},
     "a":{"type":"object","required":["x"],"properties":{"x":{"type":"string"},"y":{"type":"string"}}},
     "b":{"type":"array","items":{"type":"object","required":["z"],"properties":{"z":{"type":["integer","null"]}}}}}}}}},
    "responses":{"204":{"description":"done"}}}},
  "/k":{"put":{"requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","properties":{
     "a.b":{"type":"string"},
     "a":{"type":"object","properties":{"b":{"type":"integer"}}},
     "a-b":{"type":"boolean"},"_":{"type":"number"},
     "items":{"type":"array","items":{"type":"string"}},
     "odd":{"type":"object","properties":{"a/b":{"type":"string"},"~":{"type":"string"},"*":{"type":"string"},"0":{"type":"string"},"kept":{"type":"string"}}}}}}}},
   "responses":{"204":{"description":"done"}}}},
  "/c":{"post":{"requestBody":{"content":{
     "application/json":{"schema":{"type":"object","properties":{"v":{"type":"string"}}}},
     "application/xml":{"schema":{"type":"object","properties":{"v":{"type":"integer"}}}}}},
   "responses":{"204":{"description":"d"}}}},
  "/t":{"get":{"responses":{
     "200":{"description":"d","content":{"application/json":{"schema":{"type":"object","properties":{
       "tree":{"$ref":"#/components/schemas/Tree"},
       "list":{"type":"array","items":{"type":"object","properties":{"meta":{"type":"object","properties":{"deep":{"type":["boolean","null"]}}}}}}}}}}},
     "400":{"$ref":"#/components/responses/Err"},
     "default":{"$ref":"#/components/responses/Err"}}}},
  "/u":{"get":{"parameters":[{"name":"p","in":"query"},{"name":"r","in":"query","required":false,"schema":{}},
     {"name":"s","in":"query","schema":{"type":"string","default":"dflt-value-example","enum":["enum-value-example"],"example":"example-value-example"}}]}}}}`

// asmAD30Doc is the OpenAPI 3.0.3 document of the http://192.0.2.10 origin: A01 and an A04 override, with 3.0 nullable.
const asmAD30Doc = `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{"/p/{id}":{
 "parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}},{"name":"q","in":"query","schema":{"type":"string"}}],
 "get":{"parameters":[{"name":"q","in":"query","required":true,"schema":{"type":"integer","nullable":true}}],"responses":{"200":{"description":"ok"}}},
 "post":{"responses":{"204":{"description":"d"}}}}}}`

// asmADDeclaredRequired lists the parameters the 3.1 document declares required: (method path, location, lowercase name).
// The path parameter id is required by the OpenAPI representation rule.
var asmADDeclaredRequired = map[string]bool{"GET /p/{id} query q": true, "GET /p/{id} header x-trace": true,
	"GET /p/{id} path id": true, "POST /p/{id} path id": true}

type asmADFixture struct {
	t       *testing.T
	s       *Server
	request func(string, string, string) *httptest.ResponseRecorder
	sid     int64
	res     *asmFakeResolver
	dials   *asmDialLog
}

func newASMADFixture(t *testing.T) *asmADFixture {
	t.Helper()
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	name := fmt.Sprintf("asm-ad-import-%d", time.Now().UnixNano())
	body := `{"name":"` + name + `","cron":"0 2 * * 1","timezone":"UTC","window_start":"01:00","window_end":"05:00","scope":` + asmADScope +
		`,"limits":{"user_agent":"ASM-agent/1.0 (+mailto:soc@example.test)"}}`
	w := request(http.MethodPost, "/api/asm/schedules", body)
	if w.Code != http.StatusCreated {
		t.Fatalf("create schedule = %d %s", w.Code, w.Body)
	}
	var sched db.ASMSchedule
	if err := json.Unmarshal(w.Body.Bytes(), &sched); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE id=$1`, sched.ID) })
	f := &asmADFixture{t: t, s: s, request: request, sid: sched.ID, res: &asmFakeResolver{names: map[string][]string{}}, dials: &asmDialLog{}}
	s.asmMu.Lock()
	s.asmRuntime = &asmRuntime{lookups: &asmFakeLookups{dns: map[string][]string{}}, resolver: f.res,
		clock: &asmFakeClock{now: time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)}, dial: f.dials.refuse}
	s.asmMu.Unlock()
	return f
}

func (f *asmADFixture) base() string {
	return "/api/asm/schedules/" + strconv.FormatInt(f.sid, 10) + "/api-inventory"
}

func (f *asmADFixture) importDoc(doc string, m asm.APIOriginIdentity) string {
	f.t.Helper()
	rid, err := f.s.asmImportOfflineOpenAPI(context.Background(), f.sid, []byte(doc), m)
	if err != nil {
		f.t.Fatalf("import %s://%s: %v", m.Scheme, m.Host, err)
	}
	return rid
}

func (f *asmADFixture) get(t *testing.T, path string) []byte {
	t.Helper()
	w := f.request(http.MethodGet, f.base()+path, "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", path, w.Code, w.Body)
	}
	return w.Body.Bytes()
}

// page answers one list route and decodes its items; a truncated page fails, so every assertion sees the whole list.
func (f *asmADFixture) page(t *testing.T, path string, v any) map[string]json.RawMessage {
	t.Helper()
	var p map[string]json.RawMessage
	if err := json.Unmarshal(f.get(t, path), &p); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	if string(p["truncated"]) != "false" {
		t.Fatalf("GET %s is truncated", path)
	}
	if err := json.Unmarshal(p["items"], v); err != nil {
		t.Fatalf("GET %s items: %v", path, err)
	}
	return p
}

// asmADView is what the read API and the exports answer for the schedule.
type asmADView struct {
	all    []db.APIOperationRow
	ops    map[string]db.APIOperationRow // operations of the origin by "METHOD path"
	params map[string][]db.APIParameterRow
	canon  apiCanonicalExport
	cp     map[string]apiCanonParameter // canonical parameters by id
}

func (f *asmADFixture) view(t *testing.T, origin string) asmADView {
	t.Helper()
	v := asmADView{ops: map[string]db.APIOperationRow{}, params: map[string][]db.APIParameterRow{}, cp: map[string]apiCanonParameter{}}
	var ops []db.APIOperationRow
	f.page(t, "/operations?limit=200", &ops)
	v.all = ops
	for _, o := range ops {
		if o.OriginID == origin {
			v.ops[o.Method+" "+o.SafePath] = o
		}
		var ps []db.APIParameterRow
		f.page(t, "/operations/"+o.ID+"/parameters?limit=200", &ps)
		v.params[o.ID] = ps
	}
	if err := json.Unmarshal(f.get(t, "/api_inventory.json"), &v.canon); err != nil {
		t.Fatal(err)
	}
	for _, p := range v.canon.Parameters {
		v.cp[p.ID] = p
	}
	return v
}

func (v asmADView) op(t *testing.T, key string) db.APIOperationRow {
	t.Helper()
	o, ok := v.ops[key]
	if !ok {
		t.Fatalf("operation %s is not in the read API (%d operations)", key, len(v.ops))
	}
	return o
}

func asmADPath(t *testing.T, p db.APIParameterRow) []asm.APIPathSegment {
	t.Helper()
	var segs []asm.APIPathSegment
	if len(p.BodyPath) > 0 && string(p.BodyPath) != "null" {
		if err := json.Unmarshal(p.BodyPath, &segs); err != nil {
			t.Fatalf("body path %s: %v", p.BodyPath, err)
		}
	}
	return segs
}

// asmADBody finds the body record at path of the given direction, selector and media type; names spell the path, "[]"
// for an array item.
func asmADBody(t *testing.T, ps []db.APIParameterRow, dir, sel, media string, names ...string) (db.APIParameterRow, bool) {
	t.Helper()
	for _, p := range ps {
		if p.Location != "body" || p.Direction != dir || p.ResponseSelector != sel || p.MediaType != media {
			continue
		}
		segs := asmADPath(t, p)
		if len(segs) != len(names) {
			continue
		}
		match := true
		for i, s := range segs {
			want := asm.APIPathSegment{Kind: "property", Name: names[i]}
			if names[i] == "[]" {
				want = asm.APIPathSegment{Kind: "array_item"}
			}
			match = match && s == want
		}
		if match {
			return p, true
		}
	}
	return db.APIParameterRow{}, false
}

func asmADMustBody(t *testing.T, ps []db.APIParameterRow, dir, sel, media string, names ...string) db.APIParameterRow {
	t.Helper()
	p, ok := asmADBody(t, ps, dir, sel, media, names...)
	if !ok {
		t.Fatalf("no %s %s %s body record at %v", dir, sel, media, names)
	}
	return p
}

func asmADNamed(ps []db.APIParameterRow, dir, loc, name string) []db.APIParameterRow {
	var out []db.APIParameterRow
	for _, p := range ps {
		if p.Direction == dir && p.Location == loc && strings.EqualFold(p.Name, name) {
			out = append(out, p)
		}
	}
	return out
}

func asmADClaimValues(c apiCanonClaimSet) []string {
	var out []string
	for _, x := range c.Claims {
		out = append(out, x.Value)
	}
	sort.Strings(out)
	return out
}

// asmADOAS answers one OpenAPI export, validates it against OAS 3.1 and decodes it.
func (f *asmADFixture) oas(t *testing.T, query string) (map[string]any, []byte) {
	t.Helper()
	body := f.get(t, "/openapi.json?"+query)
	if locs, err := apiOAS31Check(t, apiOAS31Schema(t), body); err != nil {
		t.Fatalf("openapi.json?%s is not valid OpenAPI 3.1 (locations %v): %v\n%s", query, locs, err, body)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	return doc, body
}

// asmADAt walks a decoded JSON document by keys; it fails when a key is missing.
func asmADAt(t *testing.T, v any, keys ...string) map[string]any {
	t.Helper()
	cur := v
	for i, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			t.Fatalf("%v: not an object at %q", keys[:i], k)
		}
		if cur, ok = m[k]; !ok {
			t.Fatalf("%v: no key %q (have %v)", keys[:i], k, slices.Sorted(maps.Keys(m)))
		}
	}
	m, ok := cur.(map[string]any)
	if !ok {
		t.Fatalf("%v: not an object", keys)
	}
	return m
}

func asmADParamObj(t *testing.T, op map[string]any, in, name string) map[string]any {
	t.Helper()
	ps, _ := op["parameters"].([]any)
	var found []map[string]any
	for _, p := range ps {
		m := p.(map[string]any)
		if m["in"] == in && strings.EqualFold(m["name"].(string), name) {
			found = append(found, m)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d OpenAPI parameters %s %s, want 1: %v", len(found), in, name, ps)
	}
	return found[0]
}

func asmADJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestASMAcceptanceImportRouteCriteria(t *testing.T) {
	f := newASMADFixture(t)
	api := asm.APIOriginIdentity{ScheduleID: f.sid, Scheme: "https", Host: "api.example.test", BasePath: "/v1"}
	legacy := asm.APIOriginIdentity{ScheduleID: f.sid, Scheme: "http", Host: "192.0.2.10", BasePath: "/"}
	rid := f.importDoc(asmAD31Doc, api)
	f.importDoc(asmAD30Doc, legacy)
	apiOrg, err := asm.NewAPIOrigin(api)
	if err != nil {
		t.Fatal(err)
	}
	legacyOrg, err := asm.NewAPIOrigin(legacy)
	if err != nil {
		t.Fatal(err)
	}
	v := f.view(t, apiOrg.ID)
	doc, docBody := f.oas(t, "origin="+apiOrg.ID)
	doc30, _ := f.oas(t, "origin="+legacyOrg.ID)
	paths := asmADAt(t, doc, "paths")

	// The selected operation and service exports are valid OpenAPI 3.1 as well.
	for _, o := range v.all {
		f.oas(t, "operation="+o.ID)
	}
	for _, s := range v.canon.Services {
		f.oas(t, "service="+url.QueryEscape(s.ID))
	}

	t.Run("A01 same path, GET and POST are two operations", func(t *testing.T) {
		byOrigin := map[string]map[string]db.APIOperationRow{}
		for _, o := range v.all {
			if byOrigin[o.OriginID] == nil {
				byOrigin[o.OriginID] = map[string]db.APIOperationRow{}
			}
			byOrigin[o.OriginID][o.Method+" "+o.SafePath] = o
		}
		for _, c := range []struct {
			origin, path string
			oas          map[string]any
		}{{apiOrg.ID, "/items", doc}, {legacyOrg.ID, "/p/{id}", doc30}} {
			g, p := byOrigin[c.origin]["GET "+c.path], byOrigin[c.origin]["POST "+c.path]
			if g.ID == "" || p.ID == "" || g.ID == p.ID {
				t.Fatalf("operations %+v and %+v", g, p)
			}
			item := asmADAt(t, c.oas, "paths", c.path)
			if asmADAt(t, item, "get")["x-artex-id"] != g.ID || asmADAt(t, item, "post")["x-artex-id"] != p.ID {
				t.Errorf("OpenAPI path item %s: %v", c.path, asmADJSON(item))
			}
		}
		// The same template on two origins is two pairs of operations, never merged.
		if a, l := byOrigin[apiOrg.ID]["GET /p/{id}"], byOrigin[legacyOrg.ID]["GET /p/{id}"]; a.ID == "" || l.ID == "" || a.ID == l.ID {
			t.Errorf("GET /p/{id} on the two origins: %s and %s", a.ID, l.ID)
		}
		svc := map[string]int{}
		for _, s := range v.canon.Services {
			for _, id := range s.Operations {
				svc[id]++
			}
		}
		if svc[v.op(t, "GET /items").ID] != 1 || svc[v.op(t, "POST /items").ID] != 1 || len(svc) != len(v.all) {
			t.Errorf("canonical services %v", v.canon.Services)
		}
	})

	t.Run("A04 parameter override and distinct identities by location and direction", func(t *testing.T) {
		get, post := v.op(t, "GET /p/{id}"), v.op(t, "POST /p/{id}")
		gp, pp := v.params[get.ID], v.params[post.ID]
		// X-Trace (path level) and x-trace (operation level) are the same header: one record per operation.
		for _, ps := range [][]db.APIParameterRow{gp, pp} {
			if n := len(asmADNamed(ps, "request", "header", "x-trace")); n != 1 {
				t.Errorf("%d request headers x-trace, want 1", n)
			}
		}
		// q in query, cookie, request body, response header and response body: distinct ids, none shared.
		ids := map[string]string{}
		add := func(what string, p db.APIParameterRow) {
			if p.ID == "" {
				t.Errorf("%s: no record", what)
				return
			}
			if prev, dup := ids[p.ID]; dup {
				t.Errorf("%s and %s share id %s", what, prev, p.ID)
			}
			ids[p.ID] = what
		}
		for _, c := range []struct {
			what string
			ps   []db.APIParameterRow
			dir  string
			loc  string
		}{{"GET query q", gp, "request", "query"}, {"GET cookie q", gp, "request", "cookie"}, {"GET response header q", gp, "response", "header"},
			{"POST query q", pp, "request", "query"}, {"POST cookie q", pp, "request", "cookie"}} {
			rows := asmADNamed(c.ps, c.dir, c.loc, "q")
			if len(rows) != 1 {
				t.Fatalf("%s: %d records", c.what, len(rows))
			}
			add(c.what, rows[0])
		}
		add("GET response body q", asmADMustBody(t, gp, "response", "200", "application/json", "q"))
		add("POST request body q", asmADMustBody(t, pp, "request", "", "application/json", "q"))

		// The operation-level declaration overrides the path-level one on GET; POST inherits the path level unchanged.
		type want struct {
			op, loc, name, typ, req string
			required                bool
		}
		for _, w := range []want{
			{"GET /p/{id}", "query", "q", "integer", "required", true},
			{"GET /p/{id}", "header", "x-trace", "integer", "required", true},
			{"POST /p/{id}", "query", "q", "string", "not_exported", false},
			{"POST /p/{id}", "header", "x-trace", "string", "not_exported", false},
		} {
			o := v.op(t, w.op)
			rows := asmADNamed(v.params[o.ID], "request", w.loc, w.name)
			if len(rows) != 1 {
				t.Fatalf("%s %s %s: %d records", w.op, w.loc, w.name, len(rows))
			}
			c := v.cp[rows[0].ID].Schema
			if got := asmADClaimValues(c.Type); !slices.Equal(got, []string{w.typ}) || c.Requiredness != w.req {
				t.Errorf("%s %s %s canonical type %v requiredness %s, want %s %s", w.op, w.loc, w.name, got, c.Requiredness, w.typ, w.req)
			}
			m := asmADParamObj(t, asmADAt(t, paths, "/p/{id}", strings.ToLower(strings.Fields(w.op)[0])), w.loc, w.name)
			if asmADAt(t, m, "schema")["type"] != w.typ || (m["required"] == true) != w.required || m["x-artex-id"] != rows[0].ID {
				t.Errorf("%s OpenAPI parameter %s", w.op, asmADJSON(m))
			}
		}
		// The same on the 3.0.3 origin, where nullable spells the null type.
		item := asmADAt(t, doc30, "paths", "/p/{id}")
		gq := asmADParamObj(t, asmADAt(t, item, "get"), "query", "q")
		pq := asmADParamObj(t, asmADAt(t, item, "post"), "query", "q")
		if asmADJSON(asmADAt(t, gq, "schema")["type"]) != `["integer","null"]` || gq["required"] != true ||
			asmADAt(t, pq, "schema")["type"] != "string" || pq["required"] != nil {
			t.Errorf("3.0.3 override: GET %s, POST %s", asmADJSON(gq), asmADJSON(pq))
		}
	})

	t.Run("A05 literal keys have unambiguous paths", func(t *testing.T) {
		k := v.op(t, "PUT /k")
		ps := v.params[k.ID]
		recs := map[string]db.APIParameterRow{}
		for _, c := range []struct {
			key   string
			names []string
			typ   string
		}{
			{"a.b", []string{"a.b"}, "string"}, {"a/b nested", []string{"a", "b"}, "integer"}, {"a-b", []string{"a-b"}, "boolean"},
			{"_", []string{"_"}, "number"}, {"items prop", []string{"items"}, "array"}, {"items[]", []string{"items", "[]"}, "string"},
			{"odd.kept", []string{"odd", "kept"}, "string"},
		} {
			p := asmADMustBody(t, ps, "request", "", "application/json", c.names...)
			if got := asmADClaimValues(v.cp[p.ID].Schema.Type); !slices.Equal(got, []string{c.typ}) {
				t.Errorf("%s: canonical type %v, want %s", c.key, got, c.typ)
			}
			for other, q := range recs {
				if q.ID == p.ID {
					t.Errorf("%s and %s share id %s", c.key, other, p.ID)
				}
			}
			recs[c.key] = p
		}
		// The server's name policy (asmAPIFieldPolicy) refuses the keys a/b, ~, * and 0: they are not stored, read or
		// exported, and the approved sibling stays.
		hostile := []string{"a/b", "~", "*", "0"}
		for _, p := range ps {
			for _, s := range asmADPath(t, p) {
				if slices.Contains(hostile, s.Name) {
					t.Errorf("a refused key is stored: %s", p.BodyPath)
				}
			}
		}
		// The schema read route answers the same records and nests a.b under the body root, b under a.
		var items []apiCanonParameter
		sp := f.page(t, "/operations/"+k.ID+"/schema?limit=200", &items)
		var rels []asm.APIGraphEdge
		if err := json.Unmarshal(sp["relationships"], &rels); err != nil {
			t.Fatal(err)
		}
		parent := map[string]string{}
		for _, e := range rels {
			if e.Kind == "contains" {
				parent[e.To] = e.From
			}
		}
		root := asmADMustBody(t, ps, "request", "", "application/json")
		if len(items) != len(ps) || parent[recs["a.b"].ID] != root.ID || parent[recs["a/b nested"].ID] != asmADMustBody(t, ps, "request", "", "application/json", "a").ID ||
			parent[recs["items[]"].ID] != recs["items prop"].ID {
			t.Errorf("schema route: %d items for %d parameters, parents %v", len(items), len(ps), parent)
		}
		schema := asmADAt(t, paths, "/k", "put", "requestBody", "content", "application/json", "schema")
		props := asmADAt(t, schema, "properties")
		for key, rec := range map[string]string{"a.b": "a.b", "a-b": "a-b", "_": "_", "items": "items prop"} {
			if asmADAt(t, props, key)["x-artex-id"] != recs[rec].ID {
				t.Errorf("OpenAPI property %q: %v", key, props[key])
			}
		}
		if asmADAt(t, props, "a", "properties", "b")["x-artex-id"] != recs["a/b nested"].ID || asmADAt(t, props, "items", "items")["x-artex-id"] != recs["items[]"].ID {
			t.Errorf("OpenAPI nested a.b or items[]: %s", asmADJSON(props))
		}
		odd := asmADAt(t, props, "odd", "properties")
		if len(odd) != 1 || asmADAt(t, odd, "kept")["x-artex-id"] != recs["odd.kept"].ID {
			t.Errorf("OpenAPI odd properties %v", asmADJSON(odd))
		}
	})

	t.Run("A06 body and property requiredness", func(t *testing.T) {
		post, put := v.op(t, "POST /p/{id}"), v.op(t, "PUT /k")
		pp := v.params[post.ID]
		for _, c := range []struct {
			names []string
			req   string
		}{
			{nil, "not_exported"}, // requestBody required:false is not proof of optional: no claim
			{[]string{"a"}, "required"}, {[]string{"q"}, "optional"}, {[]string{"b"}, "optional"},
			{[]string{"a", "x"}, "required"}, {[]string{"a", "y"}, "optional"},
			{[]string{"b", "[]"}, "not_exported"}, // an array item has no requiredness of its own
			{[]string{"b", "[]", "z"}, "required"},
		} {
			p := asmADMustBody(t, pp, "request", "", "application/json", c.names...)
			if got := v.cp[p.ID].Schema.Requiredness; got != c.req {
				t.Errorf("POST body %v: canonical requiredness %s, want %s", c.names, got, c.req)
			}
		}
		if _, ok := asmADBody(t, pp, "request", "", "application/json", "ghost"); ok {
			t.Error("a required-list name without a property made a record")
		}
		if root := asmADMustBody(t, v.params[put.ID], "request", "", "application/json"); v.cp[root.ID].Schema.Requiredness != "required" {
			t.Errorf("PUT /k body root requiredness %s", v.cp[root.ID].Schema.Requiredness)
		}
		rb := asmADAt(t, paths, "/p/{id}", "post", "requestBody")
		if _, ok := rb["required"]; ok || rb["x-artex-requiredness"] != "unknown" {
			t.Errorf("POST requestBody %v", asmADJSON(rb))
		}
		s := asmADAt(t, rb, "content", "application/json", "schema")
		if asmADJSON(s["required"]) != `["a"]` || asmADJSON(asmADAt(t, s, "properties", "a")["required"]) != `["x"]` ||
			asmADJSON(asmADAt(t, s, "properties", "b", "items")["required"]) != `["z"]` {
			t.Errorf("required lists: %s", asmADJSON(s))
		}
		if strings.Contains(string(docBody), "ghost") {
			t.Error("the ghost required name reached the export")
		}
		if putRB := asmADAt(t, paths, "/k", "put", "requestBody"); putRB["required"] != true || putRB["x-artex-requiredness"] != "required" {
			t.Errorf("PUT requestBody %v", putRB["required"])
		}
	})

	t.Run("A07 declared only, no observation and no consensus", func(t *testing.T) {
		for _, o := range v.all {
			k := o.Method + " " + o.SafePath
			if o.Kind != asm.APIDeclaredTemplate || o.DocumentedFirstAt == nil || o.ObservedFirstAt != nil || o.ObservedLastAt != nil {
				t.Errorf("%s: %+v", k, o)
			}
		}
		for id, p := range v.cp {
			if p.ObservedFirstAt != nil || p.ObservedLastAt != nil {
				t.Errorf("parameter %s has observed times", id)
			}
			for _, set := range []apiCanonClaimSet{p.Schema.Type, p.Schema.RequirednessClaim, p.Schema.MediaType, p.Schema.Nullable, p.Schema.Format} {
				for _, c := range set.Claims {
					if c.Provenance != "documented" || c.ProvenanceKind != "documented-imported" {
						t.Errorf("parameter %s claim %+v", id, c)
					}
				}
			}
		}
		if v.canon.Coverage.Status != "partial" || !v.canon.Partial || len(v.canon.Sources) != 2 {
			t.Errorf("canonical coverage %+v partial %v sources %d", v.canon.Coverage, v.canon.Partial, len(v.canon.Sources))
		}
		for _, s := range v.canon.Sources {
			if s.Kind != "specification" || s.ProvenanceKind != "documented-imported" || s.LatestCoverage != "partial" || s.Revisions != 1 {
				t.Errorf("source %+v", s)
			}
		}
		if inv := asmADAt(t, doc, "x-artex-inventory"); inv["partial"] != true || inv["reconstructed"] != true {
			t.Errorf("x-artex-inventory %v", inv)
		}
		if strings.Contains(string(docBody), `"x-artex-observed-types":`) {
			t.Error("an observed type was exported for a declared-only inventory")
		}
		// One evidence row per parameter: the import revision, documented.
		c := v.op(t, "POST /c")
		var ev []db.APIParameterEvidenceRow
		for _, p := range v.params[c.ID] {
			f.page(t, "/operations/"+c.ID+"/parameters/"+p.ID+"/evidence?limit=200", &ev)
			if len(ev) != 1 || ev[0].FactKind != "documented" || ev[0].RevisionID != rid || ev[0].SourceKind != "specification" || ev[0].RunID != nil {
				t.Errorf("evidence of %s: %+v", p.ID, ev)
			}
		}
		// v is string under JSON and integer under XML: both kept, under distinct ids, each without a merged value.
		j := asmADMustBody(t, v.params[c.ID], "request", "", "application/json", "v")
		x := asmADMustBody(t, v.params[c.ID], "request", "", "application/xml", "v")
		jt, xt := v.cp[j.ID].Schema.Type, v.cp[x.ID].Schema.Type
		if j.ID == x.ID || !slices.Equal(asmADClaimValues(jt), []string{"string"}) || !slices.Equal(asmADClaimValues(xt), []string{"integer"}) || jt.Conflict || xt.Conflict {
			t.Errorf("JSON v %+v, XML v %+v", jt, xt)
		}
		content := asmADAt(t, paths, "/c", "post", "requestBody", "content")
		if asmADAt(t, content, "application/json", "schema", "properties", "v")["type"] != "string" || asmADAt(t, content, "application/xml", "schema", "properties", "v")["type"] != "integer" {
			t.Errorf("OpenAPI /c content %s", asmADJSON(content))
		}
	})

	t.Run("A25 nested, shared and cyclic schemas, distinct response keys", func(t *testing.T) {
		tg := v.op(t, "GET /t")
		ps := v.params[tg.ID]
		ids := map[string]bool{}
		for _, p := range ps {
			if ids[p.ID] {
				t.Errorf("duplicate id %s", p.ID)
			}
			ids[p.ID] = true
		}
		m200, ok200 := asmADBody(t, ps, "response", "200", "application/json", "tree", "leaf")
		m400 := asmADMustBody(t, ps, "response", "400", "application/json", "msg")
		mdef := asmADMustBody(t, ps, "response", "default", "application/json", "msg")
		if !ok200 || m400.ID == mdef.ID {
			t.Errorf("response keys: 400 %s, default %s", m400.ID, mdef.ID)
		}
		deep := asmADMustBody(t, ps, "response", "200", "application/json", "list", "[]", "meta", "deep")
		if s := v.cp[deep.ID].Schema; !slices.Equal(asmADClaimValues(s.Type), []string{"boolean"}) || !slices.Equal(asmADClaimValues(s.Nullable), []string{"nullable"}) {
			t.Errorf("deep %+v", s)
		}
		// The shared Leaf is expanded twice; the cyclic Tree.left stops as an untyped record, never expanded again.
		leaf2 := asmADMustBody(t, ps, "response", "200", "application/json", "tree", "leaf2")
		left := asmADMustBody(t, ps, "response", "200", "application/json", "tree", "left")
		if !slices.Equal(asmADClaimValues(v.cp[m200.ID].Schema.Type), []string{"string"}) || !slices.Equal(asmADClaimValues(v.cp[leaf2.ID].Schema.Type), []string{"string"}) {
			t.Error("the shared $ref is not expanded at both places")
		}
		if s := v.cp[left.ID].Schema; s.Type.Status != "not_exported" || len(s.Type.Claims) != 0 {
			t.Errorf("cyclic left %+v", s)
		}
		for _, p := range ps {
			if segs := asmADPath(t, p); len(segs) > 2 && segs[0].Name == "tree" && segs[1].Name == "left" {
				t.Errorf("the cycle was expanded: %s", p.BodyPath)
			}
		}
		// The schema read route draws the nesting: tree contains left, list[] contains meta.
		var items []apiCanonParameter
		sp := f.page(t, "/operations/"+tg.ID+"/schema?limit=200", &items)
		var rels []asm.APIGraphEdge
		_ = json.Unmarshal(sp["relationships"], &rels)
		tree := asmADMustBody(t, ps, "response", "200", "application/json", "tree")
		meta := asmADMustBody(t, ps, "response", "200", "application/json", "list", "[]", "meta")
		item := asmADMustBody(t, ps, "response", "200", "application/json", "list", "[]")
		if len(items) != len(ps) || !slices.Contains(rels, asm.APIGraphEdge{From: tree.ID, To: left.ID, Kind: "contains"}) ||
			!slices.Contains(rels, asm.APIGraphEdge{From: item.ID, To: meta.ID, Kind: "contains"}) {
			t.Errorf("schema route: %d items, %d relationships", len(items), len(rels))
		}
		// graph.json of the operation: not truncated, one node per record, and the cycle is a finite contains edge.
		var g apiGraphExport
		if err := json.Unmarshal(f.get(t, "/graph.json?operation="+tg.ID), &g); err != nil || g.Truncated {
			t.Fatalf("graph.json: %v truncated %v", err, g.Truncated)
		}
		nodes := map[string]bool{}
		for _, n := range g.Graph.Nodes {
			nodes[n.ID] = true
		}
		if !nodes[left.ID] || !nodes[deep.ID] || !slices.Contains(g.Graph.Edges, asm.APIGraphEdge{From: tree.ID, To: left.ID, Kind: "contains"}) {
			t.Errorf("graph.json: %d nodes, %d edges, left %v", len(g.Graph.Nodes), len(g.Graph.Edges), nodes[left.ID])
		}
		// OpenAPI: the nested tree is inlined without $ref; the cyclic record is a placeholder named in the omissions.
		resp := asmADAt(t, paths, "/t", "get", "responses")
		for _, sel := range []string{"200", "400", "default"} {
			asmADAt(t, resp, sel, "content", "application/json", "schema")
		}
		tr := asmADAt(t, resp, "200", "content", "application/json", "schema", "properties", "tree")
		l := asmADAt(t, tr, "properties", "left")
		if l["x-artex-placeholder"] != true || l["type"] != nil || l["properties"] != nil || asmADJSON(tr["required"]) != `["leaf"]` {
			t.Errorf("OpenAPI tree %s", asmADJSON(tr))
		}
		if asmADJSON(asmADAt(t, resp, "200", "content", "application/json", "schema", "properties", "list", "items", "properties", "meta", "properties", "deep")["type"]) != `["boolean","null"]` {
			t.Error("OpenAPI deep type")
		}
		omitted := false
		for _, o := range asmADAt(t, doc, "x-artex-inventory")["omissions"].([]any) {
			m := o.(map[string]any)
			omitted = omitted || (m["id"] == left.ID && m["reason"] == "nested_schema_type_unknown")
		}
		if !omitted || strings.Contains(string(docBody), `"$ref"`) {
			t.Errorf("omissions %v, $ref present %v", asmADAt(t, doc, "x-artex-inventory")["omissions"], strings.Contains(string(docBody), `"$ref"`))
		}
	})

	t.Run("A26 no invented type, requiredness, status, security or value", func(t *testing.T) {
		u := v.op(t, "GET /u")
		ou := asmADAt(t, paths, "/u", "get")
		for _, name := range []string{"p", "r"} {
			rows := asmADNamed(v.params[u.ID], "request", "query", name)
			if len(rows) != 1 {
				t.Fatalf("query %s: %d records", name, len(rows))
			}
			s := v.cp[rows[0].ID].Schema
			if s.Requiredness != "not_exported" || s.Type.Status != "not_exported" || s.Format.Status != "not_exported" {
				t.Errorf("canonical %s: %+v", name, s)
			}
			m := asmADParamObj(t, ou, "query", name)
			if asmADJSON(m["schema"]) != `{}` || m["required"] != nil || m["x-artex-requiredness"] != "unknown" {
				t.Errorf("OpenAPI %s: %s", name, asmADJSON(m))
			}
		}
		sm := asmADParamObj(t, ou, "query", "s")
		if asmADJSON(asmADAt(t, sm, "schema")) != `{"type":"string","x-artex-documented-constraints":["has_default","has_enum"]}` {
			t.Errorf("OpenAPI s: %s", asmADJSON(sm))
		}
		for _, value := range []string{"dflt-value-example", "enum-value-example", "example-value-example"} {
			for what, body := range map[string][]byte{"openapi.json": docBody, "api_inventory.json": f.get(t, "/api_inventory.json")} {
				if bytes.Contains(body, []byte(value)) {
					t.Errorf("%s carries the declared value %s", what, value)
				}
			}
		}
		if ou["security"] != nil || ou["x-artex-authentication"] != "unknown" || ou["requestBody"] != nil {
			t.Errorf("OpenAPI /u get %s", asmADJSON(ou))
		}
		if r := asmADAt(t, ou, "responses"); len(r) != 1 || asmADAt(t, r, "default")["x-artex-placeholder"] != true {
			t.Errorf("OpenAPI /u responses %s", asmADJSON(r))
		}
		for _, o := range v.canon.Operations {
			want := "unknown"
			if o.ID == v.op(t, "POST /items").ID {
				want = "documented"
			}
			if o.Authentication != want {
				t.Errorf("canonical %s %s authentication %s, want %s", o.Method, o.SafePath, o.Authentication, want)
			}
		}

		// The sweep: across the whole document, security appears on POST /items only; every parameter marked required
		// is declared required; every nested required name is a documented required property; every typed parameter
		// schema has exactly its documented types.
		for p, item := range paths {
			for method, o := range item.(map[string]any) {
				op := o.(map[string]any)
				key := strings.ToUpper(method) + " " + p
				if _, has := op["security"]; has != (key == "POST /items") {
					t.Errorf("%s security %v", key, op["security"])
				}
				ps, _ := op["parameters"].([]any)
				for _, x := range ps {
					m := x.(map[string]any)
					declared := asmADDeclaredRequired[key+" "+m["in"].(string)+" "+strings.ToLower(m["name"].(string))]
					if (m["required"] == true) != declared {
						t.Errorf("%s %s %s required %v, declared %v", key, m["in"], m["name"], m["required"], declared)
					}
					asmADCheckTypes(t, v, m["x-artex-id"], asmADAt(t, m, "schema"))
				}
			}
		}
		var walk func(any)
		walk = func(n any) {
			switch x := n.(type) {
			case map[string]any:
				if props, ok := x["properties"].(map[string]any); ok {
					req, _ := x["required"].([]any)
					for name, child := range props {
						c := child.(map[string]any)
						id, _ := c["x-artex-id"].(string)
						if slices.Contains(req, any(name)) != (v.cp[id].Schema.Requiredness == "required") {
							t.Errorf("nested %s (%s): in required %v, canonical %s", name, id, req, v.cp[id].Schema.Requiredness)
						}
						asmADCheckTypes(t, v, c["x-artex-id"], c)
					}
				}
				for _, c := range x {
					walk(c)
				}
			case []any:
				for _, c := range x {
					walk(c)
				}
			}
		}
		walk(paths)
		schemes := asmADAt(t, doc, "components", "securitySchemes")
		if len(schemes) != 1 || asmADAt(t, schemes, "artex_http_bearer")["scheme"] != "bearer" {
			t.Errorf("security schemes %s", asmADJSON(schemes))
		}
		if _, ok := doc30["components"]; ok {
			t.Errorf("the 3.0.3 origin documents no security, yet its export has components %v", doc30["components"])
		}
	})

	// No connection and no name resolution: the import and every read and export worked from the store.
	t.Run("no network", func(t *testing.T) {
		f.res.mu.Lock()
		calls := len(f.res.calls) + len(f.res.cnameCalls)
		f.res.mu.Unlock()
		f.dials.mu.Lock()
		dials := len(f.dials.addrs)
		f.dials.mu.Unlock()
		if calls != 0 || dials != 0 {
			t.Errorf("%d resolutions and %d dials", calls, dials)
		}
	})
}

// asmADCheckTypes checks one exported schema against the canonical documented type claims of its record: no type unless
// documented, and then exactly the documented types (null added only for a documented nullable).
func asmADCheckTypes(t *testing.T, v asmADView, rawID any, schema map[string]any) {
	t.Helper()
	id, _ := rawID.(string)
	p, ok := v.cp[id]
	if !ok {
		t.Errorf("exported schema without a canonical record: %v", rawID)
		return
	}
	want := asmADClaimValues(p.Schema.Type)
	if len(want) > 0 && len(asmADClaimValues(p.Schema.Nullable)) > 0 {
		want = append(want, "null")
		sort.Strings(want)
	}
	var got []string
	switch x := schema["type"].(type) {
	case nil:
	case string:
		got = []string{x}
	case []any:
		for _, s := range x {
			got = append(got, s.(string))
		}
	}
	sort.Strings(got)
	if !slices.Equal(got, want) {
		t.Errorf("record %s: exported type %v, documented %v", id, got, want)
	}
}

// TestASMAcceptanceImportRouteA10UnchangedSpec: #314 A10 on the server routes. Re-importing an unchanged document is a
// replay: the same revision, no new revision, no change and no claim change, and byte-identical reads and exports. Then a
// document that adds one field and drops another records the added field as a documented claim change. It records no
// removal: an offline import is partial by design (asm_api_import.go, "never produces a documented removal"), so the
// "complete comparable spec ... documented_removed" half of A10 cannot come from an import. That half keeps its DB-level
// evidence (TestAPICompleteSpecificationDiffIsUnchanged).
func TestASMAcceptanceImportRouteA10UnchangedSpec(t *testing.T) {
	f := newASMADFixture(t)
	api := asm.APIOriginIdentity{ScheduleID: f.sid, Scheme: "https", Host: "api.example.test", BasePath: "/v1"}
	rid := f.importDoc(asmAD31Doc, api)
	org, err := asm.NewAPIOrigin(api)
	if err != nil {
		t.Fatal(err)
	}
	var srcs []db.APISourceRow
	f.page(t, "/sources?limit=200", &srcs)
	if len(srcs) != 1 {
		t.Fatalf("sources %+v", srcs)
	}
	src := "/sources/" + srcs[0].ID + "/revisions"
	routes := []string{"/operations?limit=200", "/sources?limit=200", src + "?limit=200", src + "/" + rid + "/changes?limit=200",
		src + "/" + rid + "/claim-changes?limit=200", "/api_inventory.json", "/graph.json", "/openapi.json?origin=" + org.ID}
	var ops []db.APIOperationRow
	f.page(t, "/operations?limit=200", &ops)
	for _, o := range ops {
		routes = append(routes, "/operations/"+o.ID+"/parameters?limit=200", "/operations/"+o.ID+"/schema?limit=200", "/operations/"+o.ID+"/claim-changes?limit=200")
	}
	snap := func() map[string][]byte {
		out := map[string][]byte{}
		for _, r := range routes {
			out[r] = f.get(t, r)
		}
		return out
	}
	before := snap()
	f.oas(t, "origin="+org.ID)

	if again := f.importDoc(asmAD31Doc, api); again != rid {
		t.Fatalf("re-import revision %s, want %s", again, rid)
	}
	after := snap()
	for _, r := range routes {
		if !bytes.Equal(before[r], after[r]) {
			t.Errorf("GET %s changed after re-importing the unchanged document", r)
		}
	}
	var revs []db.APISourceRevisionRow
	f.page(t, src+"?limit=200", &revs)
	var changes, claimChanges []json.RawMessage
	f.page(t, src+"/"+rid+"/changes?limit=200", &changes)
	f.page(t, src+"/"+rid+"/claim-changes?limit=200", &claimChanges)
	if len(revs) != 1 || revs[0].RevisionID != rid || revs[0].Coverage != "partial" || len(changes) != 0 || len(claimChanges) != 0 {
		t.Errorf("revisions %+v, %d changes, %d claim changes", revs, len(changes), len(claimChanges))
	}

	// One field added (added) and one dropped (msg in Err) in a second document of the same source.
	doc2 := strings.Replace(asmAD31Doc, `"q":{"type":"string"},`, `"q":{"type":"string"},"added":{"type":"string"},`, 1)
	doc2 = strings.Replace(doc2, `"Err":{"type":"object","properties":{"msg":{"type":"string"}}}`, `"Err":{"type":"object","properties":{}}`, 1)
	rid2 := f.importDoc(doc2, api)
	if rid2 == rid {
		t.Fatal("a changed document replayed the first revision")
	}
	var rows []map[string]any
	p := f.page(t, src+"/"+rid2+"/changes?limit=200", &rows)
	if string(p["changes_status"]) != `"incomparable"` || len(rows) != 0 {
		t.Errorf("revision changes of a partial import: status %s, %d rows", p["changes_status"], len(rows))
	}
	var cc []map[string]any
	f.page(t, src+"/"+rid2+"/claim-changes?limit=200", &cc)
	var canon apiCanonicalExport
	if err := json.Unmarshal(f.get(t, "/api_inventory.json"), &canon); err != nil {
		t.Fatal(err)
	}
	var addedID string
	msg := 0
	for _, p := range canon.Parameters {
		var segs []asm.APIPathSegment
		_ = json.Unmarshal(p.BodyPath, &segs)
		if len(segs) == 1 && segs[0].Name == "added" {
			addedID = p.ID
		}
		if len(segs) == 1 && segs[0].Name == "msg" {
			msg++
		}
	}
	// The dropped msg records (400 and default) are still known.
	if msg != 2 {
		t.Errorf("%d msg records after the second import, want 2", msg)
	}
	if addedID == "" {
		t.Fatal("the added field is not in the canonical export")
	}
	kinds := map[string]bool{}
	for _, c := range cc {
		k, _ := c["kind"].(string)
		kinds[k] = true
		if c["parameter_id"] != addedID || k != "documented_changed" || len(c["removed"].([]any)) != 0 ||
			c["revision_id"] != rid2 || c["source_id"] != srcs[0].ID || c["provenance_kind"] != "documented-imported" || c["fact_kind"] != "documented" {
			t.Errorf("claim change %v", c)
		}
	}
	if !kinds["documented_changed"] || kinds["documented_removed"] {
		t.Errorf("claim change kinds %v", kinds)
	}
	// The dropped field is not removed: the partial document does not prove its absence (A11).
	var ops2 []db.APIOperationRow
	f.page(t, "/operations?limit=200", &ops2)
	if len(ops2) != len(ops) {
		t.Errorf("%d operations after the second import, %d before", len(ops2), len(ops))
	}
	f.oas(t, "origin="+org.ID)
}
