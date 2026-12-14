package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Tests of the API inventory exports (issue #324 slice 2). The Test*APIInventory* unit tests run without a database; the
// TestASMAPIInventory* ones use the fixture of slice 1 and need PostgreSQL (ARTEX_PG_DSN).

// Hostile spellings the SVG must carry as inert text.
var apiHostile = []string{`<script>alert(1)</script>`, `"><svg onload=alert(1)>`, `javascript:alert(1)`}

// assertInertSVG parses the drawing token by token: only the fixed elements, no event or link attribute, no reference out
// of the document, and well-formed XML (a stray "<" from unescaped text fails the parse).
func assertInertSVG(t *testing.T, body []byte) {
	t.Helper()
	allowed := map[string]bool{"svg": true, "title": true, "desc": true, "g": true, "rect": true, "line": true, "text": true}
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = true
	elements := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("the SVG is not well-formed XML: %v", err)
		}
		switch v := tok.(type) {
		case xml.StartElement:
			elements++
			if !allowed[v.Name.Local] {
				t.Fatalf("element %q in the SVG", v.Name.Local)
			}
			if elements == 1 && (v.Name.Local != "svg" || v.Name.Space != "http://www.w3.org/2000/svg") {
				t.Fatalf("root element %+v", v.Name)
			}
			for _, a := range v.Attr {
				name := strings.ToLower(a.Name.Local)
				if a.Name.Local == "xmlns" && a.Name.Space == "" {
					if a.Value != "http://www.w3.org/2000/svg" {
						t.Fatalf("namespace %q", a.Value)
					}
					continue
				}
				if strings.HasPrefix(name, "on") || name == "href" || name == "style" || name == "id" || a.Name.Space != "" {
					t.Fatalf("attribute %+v on %s", a.Name, v.Name.Local)
				}
				if lv := strings.ToLower(a.Value); strings.Contains(lv, "javascript") || strings.Contains(lv, "url(") || strings.Contains(lv, "<") || strings.Contains(lv, "http") {
					t.Fatalf("attribute value %q on %s", a.Value, v.Name.Local)
				}
			}
		case xml.ProcInst:
			if v.Target != "xml" {
				t.Fatalf("processing instruction %q", v.Target)
			}
		case xml.Directive:
			t.Fatalf("directive %q in the SVG", v)
		}
	}
	lower := strings.ToLower(string(body))
	for _, bad := range []string{"<script", "<foreignobject", "<a ", "<use", "<image", "<iframe", "<style", "<!entity", "<!doctype"} {
		if strings.Contains(lower, bad) {
			t.Fatalf("the SVG holds %q", bad)
		}
	}
}

func TestAPIInventorySVGIsInertWithHostileLabels(t *testing.T) {
	// The graph is built by hand so that hostile text reaches every label, including spellings the identity checks refuse.
	op := strings.Repeat("a", 64)
	g := asm.APIInventoryGraph{Nodes: []asm.APIGraphNode{
		{ID: "o1", Kind: "origin", Origin: &asm.APIOrigin{URL: `javascript:alert(1)//"><svg onload=alert(1)>`, VHost: `<foreignObject>`}},
		{ID: op, Kind: "operation", Operation: &asm.APIProjectionOperation{Identity: asm.APIOperationIdentity{Method: "GET", Kind: "x", SafePath: "/<script>alert(1)</script>"}}},
		{ID: "p1", Kind: "parameter", Parameter: &asm.APIProjectionParameter{Identity: asm.APIParameterIdentity{OperationID: op, Direction: "request", Location: "query", Name: `"><svg onload=alert(1)>`}}},
		{ID: "p2", Kind: "parameter", Parameter: &asm.APIProjectionParameter{Identity: asm.APIParameterIdentity{OperationID: op, Direction: "response", ResponseSelector: "200",
			Location: "body", MediaType: `text/html"><a href="http://evil.example/">`, BodyPath: []asm.APIPathSegment{{Kind: "property", Name: "<use href='#x'/>\x00 &amp;"}}}}},
	}, Edges: []asm.APIGraphEdge{{From: "o1", To: op, Kind: "exposes"}, {From: op, To: "p1", Kind: "has_parameter"}, {From: "p1", To: "p2", Kind: "contains"}, {From: "p2", To: "nowhere", Kind: "contains"}}}
	body, err := apiGraphSVG(7, g, 3)
	if err != nil {
		t.Fatal(err)
	}
	assertInertSVG(t, body)
	for _, want := range []string{"&lt;script&gt;alert(1)&lt;/script&gt;", "&#34;&gt;&lt;svg onload=alert(1)&gt;", "javascript:alert(1)//", "&lt;foreignObject&gt;", "&amp;amp;", "3 records omitted"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("the SVG lacks the escaped text %q", want)
		}
	}
	again, _ := apiGraphSVG(7, g, 3)
	if !bytes.Equal(body, again) {
		t.Fatal("the SVG is not deterministic")
	}
	// Over the node bound the drawing is refused, not cut.
	big := asm.APIInventoryGraph{}
	for i := 0; i <= apiSVGMaxNodes; i++ {
		big.Nodes = append(big.Nodes, asm.APIGraphNode{ID: strings.Repeat("b", 10), Kind: "origin", Origin: &asm.APIOrigin{}})
	}
	if _, err := apiGraphSVG(7, big, 0); !errors.Is(err, errAPIExportTooLarge) {
		t.Fatalf("oversized SVG = %v", err)
	}
}

func TestAPIInventoryExportsRefuseACutSnapshot(t *testing.T) {
	for name, snap := range map[string]db.APIProjectionSnapshot{"operations": {OperationsTruncated: true}, "parameters": {ParametersTruncated: true}} {
		x := apiInvSelected{schedule: 1, snap: snap}
		if _, err := apiCanonicalDocument(x, nil); !errors.Is(err, errAPIExportTooLarge) {
			t.Errorf("%s: canonical = %v", name, err)
		}
		if _, err := apiOpenAPIDocument(x, strings.Repeat("a", 64)); !errors.Is(err, errAPIExportTooLarge) {
			t.Errorf("%s: openapi = %v", name, err)
		}
	}
	w := httptest.NewRecorder()
	apiExportFailure(w, errAPIExportTooLarge)
	if w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), "exceeds the bounds") {
		t.Fatalf("too large = %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	apiExportFailure(w, context.DeadlineExceeded)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("deadline = %d %s", w.Code, w.Body)
	}
}

// apiExportPaths are the three export routes of a schedule.
func (f *apiInvFixture) exportPaths(id int64) []string {
	b := f.base(id)
	return []string{b + "/api_inventory.json", b + "/openapi.json", b + "/graph.svg"}
}

// originOf is the stored origin id of the fixture's operations of a schedule.
func apiInvFixtureOrigin(t *testing.T, sid int64) string {
	t.Helper()
	o, err := asm.NewAPIOrigin(asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "api.asm-api.example", Port: 8443, BasePath: "/v1"})
	if err != nil {
		t.Fatal(err)
	}
	return o.ID
}

func TestASMAPIInventoryExportsAuthorization(t *testing.T) {
	f := newAPIInvFixture(t)
	restoreTestAdmin(t, f.s.m.pg)
	_, tok := makeTestAnalyst(t, f.s, "apiinv-export-analyst")
	for _, path := range f.exportPaths(f.a) {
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
		if w := f.get(t, path); w.Code != 200 {
			t.Errorf("admin GET %s = %d %s", path, w.Code, w.Body)
		}
	}
	// Another schedule's operation, service or origin is a bare 404 on every export, as are malformed ids.
	var cross []string
	for _, p := range f.exportPaths(f.a) {
		cross = append(cross, p+"?operation="+f.bOp, p+"?service=svcB", p+"?operation=not-a-digest", p+"?service=bad%2Fservice")
	}
	cross = append(cross,
		f.base(f.a)+"/openapi.json?origin="+apiInvFixtureOrigin(t, f.b),
		f.base(f.a)+"/openapi.json?origin=nothex",
		f.base(f.b)+"/openapi.json?origin="+apiInvFixtureOrigin(t, f.a),
		f.base(f.b)+"/api_inventory.json?operation="+f.aOps[0],
		f.base(f.e)+"/openapi.json",
		"/api/asm/schedules/999999999/api-inventory/api_inventory.json",
		"/api/asm/schedules/999999999/api-inventory/graph.svg")
	for _, path := range cross {
		w := f.get(t, path)
		if w.Code != 404 || strings.TrimSpace(w.Body.String()) != `{"error":"not found"}` {
			t.Errorf("GET %s = %d %s, want a bare 404", path, w.Code, w.Body)
		}
	}
	// A whole-schedule export of one schedule never names another's records.
	for _, path := range f.exportPaths(f.a) {
		if body := f.get(t, path).Body.String(); strings.Contains(body, f.bOp) || strings.Contains(body, "svcB") || strings.Contains(body, "specB") {
			t.Errorf("GET %s shows the other schedule", path)
		}
	}
}

type apiCanonTest struct {
	Schema        string            `json:"schema"`
	SchemaVersion int               `json:"schema_version"`
	ScheduleID    int64             `json:"schedule_id"`
	Selection     map[string]string `json:"selection"`
	Partial       bool              `json:"partial"`
	Sources       []db.APISourceRow `json:"sources"`
	Origins       []struct {
		ID       string `json:"id"`
		URL      string `json:"url"`
		Identity string `json:"identity"`
	} `json:"origins"`
	Services []struct {
		ID         string   `json:"id"`
		Operations []string `json:"operation_ids"`
	} `json:"services"`
	Operations []struct {
		ID             string `json:"id"`
		OriginStatus   string `json:"origin_status"`
		Identity       string `json:"identity"`
		Authentication string `json:"authentication"`
		Evidence       *struct {
			SourceID    string `json:"source_id"`
			EvidenceRef string `json:"evidence_ref"`
		} `json:"latest_evidence"`
	} `json:"operations"`
	Parameters []struct {
		ID           string `json:"id"`
		OperationID  string `json:"operation_id"`
		Identity     string `json:"identity"`
		Requiredness string `json:"requiredness"`
		Type         string `json:"type"`
	} `json:"parameters"`
	Relationships       []asm.APIGraphEdge `json:"relationships"`
	ProjectionOmissions []apiOmission      `json:"projection_omissions"`
	Limitations         []string           `json:"limitations"`
}

func TestASMAPIInventoryCanonicalExport(t *testing.T) {
	f := newAPIInvFixture(t)
	path := f.base(f.a) + "/api_inventory.json"
	w1, w2 := f.get(t, path), f.get(t, path)
	if w1.Code != 200 || w1.Body.String() != w2.Body.String() {
		t.Fatalf("canonical = %d, deterministic %v", w1.Code, w1.Body.String() == w2.Body.String())
	}
	h := w1.Header()
	if h.Get("Content-Type") != "application/json" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cache-Control") != "no-store" ||
		h.Get("Content-Disposition") != `attachment; filename="api_inventory.json"` {
		t.Errorf("headers = %v", h)
	}
	var c apiCanonTest
	if err := json.Unmarshal(w1.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	if c.Schema != apiCanonicalSchema || c.SchemaVersion != 1 || c.ScheduleID != f.a || len(c.Selection) != 0 || !c.Partial || len(c.Limitations) == 0 {
		t.Fatalf("envelope = %+v", c)
	}
	// Lossless: every stored record, the operation without an origin included (unknown, not guessed).
	if len(c.Origins) != 1 || c.Origins[0].Identity != "verified" || c.Origins[0].URL != "https://api.asm-api.example:8443/v1" ||
		len(c.Operations) != len(f.aOps) || len(c.Parameters) != 3*len(f.aOps) || len(c.Services) != 2 || len(c.Sources) != 2 {
		t.Fatalf("records: %d origins, %d operations, %d parameters, %d services, %d sources", len(c.Origins), len(c.Operations), len(c.Parameters), len(c.Services), len(c.Sources))
	}
	ids := map[string]bool{c.Origins[0].ID: true}
	opIDs := []string{}
	for _, o := range c.Operations {
		ids[o.ID] = true
		opIDs = append(opIDs, o.ID)
		want := "known"
		if o.ID == f.noOrig {
			want = "unknown"
		}
		if o.OriginStatus != want || o.Identity != "verified" || o.Authentication != "unknown" || o.Evidence == nil || o.Evidence.EvidenceRef == "" {
			t.Errorf("operation %+v", o)
		}
	}
	if !sort.StringsAreSorted(opIDs) {
		t.Error("operations are not in id order")
	}
	for _, p := range c.Parameters {
		ids[p.ID] = true
		if p.Identity != "verified" || p.Requiredness != "not_exported" || p.Type != "not_exported" {
			t.Errorf("parameter %+v", p)
		}
	}
	kinds := map[string]int{}
	for i, e := range c.Relationships {
		kinds[e.Kind]++
		if !ids[e.From] || !ids[e.To] {
			t.Fatalf("dangling relationship %+v", e)
		}
		if i > 0 && (c.Relationships[i-1].From > e.From || c.Relationships[i-1].From == e.From && c.Relationships[i-1].To > e.To) {
			t.Fatal("relationships are not ordered")
		}
	}
	if kinds["exposes"] != 7 || kinds["has_parameter"] != 24 || kinds["contains"] != 8 {
		t.Fatalf("relationship kinds = %v", kinds)
	}
	if len(c.ProjectionOmissions) != 4 {
		t.Fatalf("projection omissions = %+v", c.ProjectionOmissions)
	}

	// One operation: its origin and all its parameters, deterministic.
	sel := f.get(t, path+"?operation="+f.aOps[0])
	var one apiCanonTest
	if sel.Code != 200 || json.Unmarshal(sel.Body.Bytes(), &one) != nil || one.Selection["operation"] != f.aOps[0] ||
		len(one.Operations) != 1 || len(one.Parameters) != 3 || len(one.Origins) != 1 || len(one.Relationships) != 5 {
		t.Fatalf("selected = %d %s", sel.Code, sel.Body)
	}
	if again := f.get(t, path+"?operation="+f.aOps[0]); again.Body.String() != sel.Body.String() {
		t.Fatal("nondeterministic selected export")
	}
	// An old schedule without API metadata exports an empty, valid document (A16).
	var empty apiCanonTest
	if w := f.get(t, f.base(f.e)+"/api_inventory.json"); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &empty) != nil ||
		empty.Operations == nil || len(empty.Operations) != 0 || !empty.Partial {
		t.Fatalf("empty = %d %s", w.Code, w.Body)
	}
}

// apiOpenAPIWalk fails on any member that would carry an example or default value or a reference out of the document.
func apiOpenAPIWalk(t *testing.T, v any, path string) {
	t.Helper()
	switch n := v.(type) {
	case map[string]any:
		for k, child := range n {
			switch k {
			case "example", "examples", "$ref", "externalDocs", "externalValue", "callbacks", "links", "webhooks", "enum", "const", "security", "securitySchemes":
				t.Fatalf("%s holds %q", path, k)
			case "default":
				if !strings.HasSuffix(path, ".responses") {
					t.Fatalf("%s holds a default value", path)
				}
			}
			apiOpenAPIWalk(t, child, path+"."+k)
		}
	case []any:
		for _, child := range n {
			apiOpenAPIWalk(t, child, path+"[]")
		}
	}
}

func TestASMAPIInventoryOpenAPIExport(t *testing.T) {
	f := newAPIInvFixture(t)
	path := f.base(f.a) + "/openapi.json"
	w1, w2 := f.get(t, path), f.get(t, path+"?origin="+apiInvFixtureOrigin(t, f.a))
	if w1.Code != 200 || w1.Body.String() != w2.Body.String() {
		t.Fatalf("openapi = %d %s; same with origin %v", w1.Code, w1.Body, w1.Body.String() == w2.Body.String())
	}
	if h := w1.Header(); h.Get("Content-Type") != "application/json" || h.Get("X-Content-Type-Options") != "nosniff" ||
		!strings.HasPrefix(h.Get("Content-Disposition"), `attachment; filename="openapi-`) {
		t.Errorf("headers = %v", h)
	}
	var doc map[string]any
	if err := json.Unmarshal(w1.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	apiOpenAPIWalk(t, doc, "$")
	info, _ := doc["info"].(map[string]any)
	servers, _ := doc["servers"].([]any)
	paths, _ := doc["paths"].(map[string]any)
	inv, _ := doc["x-artex-inventory"].(map[string]any)
	if doc["openapi"] != "3.1.0" || info["title"] == "" || info["version"] == "" || len(servers) != 1 || len(paths) != 7 || inv["reconstructed"] != true ||
		inv["partial"] != true || inv["schedule_id"] != float64(f.a) || inv["canonical_export"] != "api_inventory.json" {
		t.Fatalf("document = %s", w1.Body)
	}
	if exp, _ := inv["export_omissions"].([]any); len(exp) != 4 {
		t.Fatalf("export omissions = %v", inv["export_omissions"])
	}
	if srv, _ := servers[0].(map[string]any); srv["url"] != "https://api.asm-api.example:8443/v1" {
		t.Fatalf("server = %v", servers[0])
	}
	for p, item := range paths {
		if !strings.HasPrefix(p, "/items") {
			t.Errorf("path %q (base path duplicated or missing)", p)
		}
		for method, op := range item.(map[string]any) {
			o := op.(map[string]any)
			responses, _ := o["responses"].(map[string]any)
			if method != "get" || len(responses) == 0 {
				t.Errorf("%s %s = %v", method, p, o)
			}
			for _, r := range responses {
				if d, _ := r.(map[string]any)["description"].(string); d == "" {
					t.Errorf("%s %s: response without description", method, p)
				}
			}
		}
	}
	// Round trip through the offline importer: the same operations on the same origin, nothing guessed back.
	res, err := asm.NormalizeOfflineOpenAPI(context.Background(), w1.Body.Bytes(), asm.DefaultOfflineOpenAPILimits(),
		asm.APIOriginIdentity{ScheduleID: f.a, Scheme: "https", Host: "api.asm-api.example", Port: 8443, BasePath: "/v1"},
		asm.OfflineOpenAPIPolicy{ApprovePath: func(string) bool { return true }, ApproveName: func([]asm.APIPathSegment, string) bool { return true }})
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	got := []string{}
	for _, o := range res.Operations {
		got = append(got, o.Method+" "+o.Path)
		for _, p := range o.Parameters {
			if p.Required || p.Name != "q" || p.Location != "query" {
				t.Errorf("round trip parameter %+v", p)
			}
		}
	}
	sort.Strings(got)
	if len(got) != 7 || !strings.HasSuffix(got[0], "/items1") {
		t.Fatalf("round trip operations = %v", got)
	}
	// A selected operation has its document; its parameters are the operation's.
	if w := f.get(t, path+"?operation="+f.aOps[0]); w.Code != 200 || strings.Count(w.Body.String(), `"operationId"`) != 1 {
		t.Fatalf("selected = %d %s", w.Code, w.Body)
	}
	// The operation without an origin has no OpenAPI document.
	if w := f.get(t, path+"?operation="+f.noOrig); w.Code != 404 {
		t.Fatalf("no origin = %d %s", w.Code, w.Body)
	}
}

// apiInvHostileRevision stores, in schedule sid, operations on two origins whose paths and parameter names carry hostile
// spellings the identity checks accept.
func apiInvHostileRevision(t *testing.T, f *apiInvFixture, sid int64) {
	t.Helper()
	in := db.APIRevisionInput{ScheduleID: sid, SourceID: "obsH", SourceKind: "observation", RevisionID: "h1", ScopeRevision: "scope1",
		ParserRevision: "parser1", PolicyRevision: "policy1", Coverage: "partial", ObservedAt: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)}
	origins := []*asm.APIOriginIdentity{
		{ScheduleID: sid, Scheme: "https", Host: "api.asm-api.example", Port: 8443, BasePath: "/v1"},
		{ScheduleID: sid, Scheme: "http", Host: "api.asm-api.example", Port: 8080},
	}
	for i, p := range []string{`/v1/<script>alert(1)</script>`, `/v1/"><svg/onload=alert(1)>`, `/javascript:alert(1)`} {
		ident := asm.APIOperationIdentity{ScheduleID: sid, ServiceID: "svcH", Method: "GET", Kind: asm.APIObservedSafePath, SafePath: p}
		key, err := asm.APIOperationKey(ident)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		in.Operations = append(in.Operations, db.APIIngestOperation{Identity: ident, Origin: origins[min(i, 1)], EvidenceRef: "ev-h"})
		for _, name := range apiHostile {
			in.Parameters = append(in.Parameters, db.APIIngestParameter{Identity: asm.APIParameterIdentity{ScheduleID: sid, OperationID: key,
				Direction: "request", Location: "query", Name: name}, EvidenceRef: "ev-hq"})
		}
	}
	if _, err := f.s.m.pg.IngestAPIRevision(context.Background(), in); err != nil {
		t.Fatal(err)
	}
}

func TestASMAPIInventorySVGExportIsInert(t *testing.T) {
	f := newAPIInvFixture(t)
	apiInvHostileRevision(t, f, f.e)
	path := f.base(f.e) + "/graph.svg"
	w1, w2 := f.get(t, path), f.get(t, path)
	if w1.Code != 200 || w1.Body.String() != w2.Body.String() {
		t.Fatalf("svg = %d %s, deterministic %v", w1.Code, w1.Body, w1.Body.String() == w2.Body.String())
	}
	h := w1.Header()
	if h.Get("Content-Type") != "image/svg+xml" || h.Get("Content-Security-Policy") != "default-src 'none'; style-src 'unsafe-inline'" ||
		h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Content-Disposition") != `attachment; filename="api_graph.svg"` || h.Get("Cache-Control") != "no-store" {
		t.Errorf("headers = %v", h)
	}
	assertInertSVG(t, w1.Body.Bytes())
	for _, want := range []string{"&lt;script&gt;alert(1)&lt;/script&gt;", "&#34;&gt;&lt;svg/onload=alert(1)&gt;", "&#34;&gt;&lt;svg onload=alert(1)&gt;", "/javascript:alert(1)"} {
		if !strings.Contains(w1.Body.String(), want) {
			t.Errorf("the SVG lacks %q", want)
		}
	}
	// The JSON exports carry the same text JSON-escaped, never as markup.
	for _, p := range []string{f.base(f.e) + "/api_inventory.json", f.base(f.e) + "/openapi.json?origin=" + apiInvFixtureOrigin(t, f.e)} {
		w := f.get(t, p)
		if w.Code != 200 || strings.Contains(w.Body.String(), "<") || strings.Contains(w.Body.String(), ">") || !json.Valid(w.Body.Bytes()) {
			t.Fatalf("GET %s = %d %s", p, w.Code, w.Body)
		}
	}
	// Two origins: an OpenAPI document never mixes them, the origin must be chosen.
	if w := f.get(t, f.base(f.e)+"/openapi.json"); w.Code != 400 || !strings.Contains(w.Body.String(), "several origins") {
		t.Fatalf("two origins = %d %s", w.Code, w.Body)
	}
	// The fixture's SVG of schedule a is inert too, and its selected operation draws its five nodes.
	if w := f.get(t, f.base(f.a)+"/graph.svg?operation="+f.aOps[0]); w.Code != 200 || strings.Count(w.Body.String(), "<rect") != 6 {
		t.Fatalf("selected svg = %d %s", w.Code, w.Body)
	}
}

func TestASMAPIInventoryExportBoundsAndDeadline(t *testing.T) {
	f := newAPIInvFixture(t)
	maxOps, timeout := apiExportMaxOperations, apiExportTimeout
	t.Cleanup(func() { apiExportMaxOperations, apiExportTimeout = maxOps, timeout })
	apiExportMaxOperations = 2
	for _, path := range f.exportPaths(f.a) {
		w := f.get(t, path)
		if w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), "exceeds the bounds of this export (2 operations") {
			t.Errorf("GET %s over the bound = %d %s", path, w.Code, w.Body)
		}
		for _, op := range f.aOps {
			if strings.Contains(w.Body.String(), op) {
				t.Fatalf("GET %s over the bound answered data", path)
			}
		}
		// A selection within the bound is still exported whole.
		if w := f.get(t, path+"?operation="+f.aOps[0]); w.Code != 200 {
			t.Errorf("GET %s selected = %d %s", path, w.Code, w.Body)
		}
	}
	// The graph JSON of slice 1 keeps its own bound and explicit truncation.
	if w := f.get(t, f.base(f.a)+"/graph.json"); w.Code != 200 {
		t.Errorf("graph.json = %d", w.Code)
	}
	apiExportMaxOperations = maxOps
	apiExportTimeout = time.Nanosecond
	for _, path := range f.exportPaths(f.a) {
		if w := f.get(t, path); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "time limit") {
			t.Errorf("GET %s past the deadline = %d %s", path, w.Code, w.Body)
		}
	}
}
