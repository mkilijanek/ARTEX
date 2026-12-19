package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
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
		if _, err := apiCanonicalDocument(x, nil, apiExportClaims{}); !errors.Is(err, errAPIExportTooLarge) {
			t.Errorf("%s: canonical = %v", name, err)
		}
		if _, err := apiOpenAPIDocument(x, strings.Repeat("a", 64), apiExportClaims{}); !errors.Is(err, errAPIExportTooLarge) {
			t.Errorf("%s: openapi = %v", name, err)
		}
		if _, err := apiExportLoadClaims(context.Background(), &x); !errors.Is(err, errAPIExportTooLarge) {
			t.Errorf("%s: claims = %v", name, err)
		}
		if _, err := apiOperationsCSV(x); !errors.Is(err, errAPIExportTooLarge) {
			t.Errorf("%s: operations csv = %v", name, err)
		}
		if _, err := apiParametersCSV(x, apiExportClaims{}); !errors.Is(err, errAPIExportTooLarge) {
			t.Errorf("%s: parameters csv = %v", name, err)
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

// apiExportPaths are the export routes of a schedule.
func (f *apiInvFixture) exportPaths(id int64) []string {
	b := f.base(id)
	return []string{b + "/api_inventory.json", b + "/openapi.json", b + "/graph.svg", b + "/api_operations.csv", b + "/api_parameters.csv"}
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
		ID          string         `json:"id"`
		OperationID string         `json:"operation_id"`
		Identity    string         `json:"identity"`
		Schema      apiCanonSchema `json:"schema"`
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
	if c.Schema != apiCanonicalSchema || c.SchemaVersion != 4 || c.ScheduleID != f.a || len(c.Selection) != 0 || !c.Partial || len(c.Limitations) == 0 {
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
		// The fixture stores no schema claim: every kind is not_exported, nothing is guessed.
		sc := p.Schema
		if p.Identity != "verified" || sc.Requiredness != "not_exported" || sc.Type.Status != "not_exported" || sc.RequirednessClaim.Status != "not_exported" ||
			sc.MediaType.Status != "not_exported" || sc.Nullable.Status != "not_exported" || len(sc.Type.Claims) != 0 {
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
// Since #442 an operation may carry security and the components securitySchemes, but only under the synthetic artex_
// scheme names (apiOpenAPISecurityOK); a document scheme name never reaches the export.
func apiOpenAPIWalk(t *testing.T, v any, path string) {
	t.Helper()
	switch n := v.(type) {
	case map[string]any:
		for k, child := range n {
			switch k {
			case "security", "securitySchemes":
				if !apiOpenAPISecurityOK(child) {
					t.Fatalf("%s holds %q with a name that is not synthetic: %v", path, k, child)
				}
				continue
			case "example", "examples", "$ref", "externalDocs", "externalValue", "callbacks", "links", "webhooks", "enum", "const":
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

// apiOpenAPISecurityOK reports whether a security list or securitySchemes map names only synthetic artex_ schemes.
func apiOpenAPISecurityOK(v any) bool {
	names := func(m map[string]any) bool {
		for name := range m {
			if !strings.HasPrefix(name, "artex_") {
				return false
			}
		}
		return true
	}
	switch n := v.(type) {
	case map[string]any:
		return names(n)
	case []any:
		for _, r := range n {
			m, ok := r.(map[string]any)
			if !ok || !names(m) {
				return false
			}
		}
		return true
	}
	return false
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
	// Four records left out, then the documented origin's no-content response notice (#324).
	if exp, _ := inv["export_omissions"].([]any); len(exp) != 5 || exp[4].(map[string]any)["reason"] != apiNoContentResponseReason {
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

// The canonical schema of a parameter from stored claims (#323/#324), without a database: documented and observed claims
// side by side with provenance, confidence and source; a documented conflict is flagged and leaves requiredness unknown;
// a kind without a claim is not_exported; observations never set requiredness.
func TestAPIInventoryCanonicalClaims(t *testing.T) {
	p, q, r := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	doc := func(param, source, rev, kind, value string) asm.APISchemaClaim {
		return asm.APISchemaClaim{ParameterID: param, Fact: asm.APISchemaFactDocumented, Kind: kind, Value: value, Confidence: "high",
			SourceID: source, RevisionID: rev, ObservedAt: at}
	}
	obs := func(param, source, kind, value, conf string) asm.APISchemaClaim {
		return asm.APISchemaClaim{ParameterID: param, Fact: asm.APISchemaFactObserved, Kind: kind, Value: value, Confidence: conf,
			SourceID: source, RevisionID: "o1", ObservedAt: at}
	}
	rows := []asm.APISchemaClaim{
		doc(p, "import-x", "d2", "type", "integer"), doc(p, "import-x", "d2", "requiredness", "required"),
		doc(p, "import-x", "d2", "constraint", "nullable"), doc(p, "import-x", "d2", "media_type", "application/json"),
		doc(p, "import-x", "d2", "format", "int64"), doc(p, "import-x", "d2", "constraint", "read_only"),
		doc(p, "import-x", "d2", "constraint", "has_pattern"), doc(p, "import-x", "d2", "constraint", "min_length=3"),
		obs(p, "scan-b", "type", "number", "medium"), obs(p, "scan-a", "type", "number", "high"), obs(p, "scan-a", "media_type", "application/json", "high"),
		doc(q, "spec-a", "a1", "type", "string"), doc(q, "spec-b", "b1", "type", "integer"),
		doc(q, "spec-a", "a1", "requiredness", "required"), doc(q, "spec-b", "b1", "requiredness", "optional"),
	}
	c, err := apiExportClaimsOf(rows)
	if err != nil {
		t.Fatal(err)
	}
	got := func(id string) string {
		b, err := json.Marshal(c.canonical(id))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	none := `{"status":"not_exported","conflict":false,"claims":[]}`
	// The format, the presence flags and the integer bounds (schema version 3): every bound name has a slot, by name.
	flag := func(v string) string {
		return `{"status":"claimed","conflict":false,"claims":[{"value":"` + v + `","provenance":"documented","confidence":"high","source_id":"import-x","provenance_kind":"documented-imported","revision_id":"d2"}]}`
	}
	noFlags := `,"deprecated":` + none + `,"read_only":` + none + `,"write_only":` + none + `,"unique_items":` + none + `,"has_pattern":` + none +
		`,"has_enum":` + none + `,"has_default":` + none
	bounds := func(claimed map[string]string) string {
		names := []string{"exclusive_maximum", "exclusive_minimum", "max_items", "max_length", "max_properties", "maximum", "min_items",
			"min_length", "min_properties", "minimum", "multiple_of"}
		var parts []string
		for _, n := range names {
			v := none
			if c, ok := claimed[n]; ok {
				v = flag(c)
			}
			parts = append(parts, `"`+n+`":`+v)
		}
		return `,"bounds":{` + strings.Join(parts, ",") + `}`
	}
	want := map[string]string{
		p: `{"requiredness":"required",` +
			`"type":{"status":"claimed","conflict":false,"claims":[{"value":"integer","provenance":"documented","confidence":"high","source_id":"import-x","provenance_kind":"documented-imported","revision_id":"d2"},` +
			`{"value":"number","provenance":"observed","confidence":"high","source_id":"scan-a","provenance_kind":"observed"},{"value":"number","provenance":"observed","confidence":"medium","source_id":"scan-b","provenance_kind":"observed"}]},` +
			`"requiredness_claims":{"status":"claimed","conflict":false,"claims":[{"value":"required","provenance":"documented","confidence":"high","source_id":"import-x","provenance_kind":"documented-imported","revision_id":"d2"}]},` +
			`"media_type":{"status":"claimed","conflict":false,"claims":[{"value":"application/json","provenance":"documented","confidence":"high","source_id":"import-x","provenance_kind":"documented-imported","revision_id":"d2"},` +
			`{"value":"application/json","provenance":"observed","confidence":"high","source_id":"scan-a","provenance_kind":"observed"}]},` +
			`"nullable":{"status":"claimed","conflict":false,"claims":[{"value":"nullable","provenance":"documented","confidence":"high","source_id":"import-x","provenance_kind":"documented-imported","revision_id":"d2"}]},` +
			`"format":` + flag("int64") + `,"deprecated":` + none + `,"read_only":` + flag("read_only") + `,"write_only":` + none +
			`,"unique_items":` + none + `,"has_pattern":` + flag("has_pattern") + `,"has_enum":` + none + `,"has_default":` + none +
			bounds(map[string]string{"min_length": "min_length=3"}) + `}`,
		q: `{"requiredness":"unknown",` +
			`"type":{"status":"claimed","conflict":true,"claims":[{"value":"string","provenance":"documented","confidence":"high","source_id":"spec-a","provenance_kind":"unknown","revision_id":"a1"},` +
			`{"value":"integer","provenance":"documented","confidence":"high","source_id":"spec-b","provenance_kind":"unknown","revision_id":"b1"}]},` +
			`"requiredness_claims":{"status":"claimed","conflict":true,"claims":[{"value":"required","provenance":"documented","confidence":"high","source_id":"spec-a","provenance_kind":"unknown","revision_id":"a1"},` +
			`{"value":"optional","provenance":"documented","confidence":"high","source_id":"spec-b","provenance_kind":"unknown","revision_id":"b1"}]},` +
			`"media_type":` + none + `,"nullable":` + none + `,"format":` + none + noFlags + bounds(nil) + `}`,
		r: `{"requiredness":"not_exported","type":` + none + `,"requiredness_claims":` + none + `,"media_type":` + none + `,"nullable":` + none +
			`,"format":` + none + noFlags + bounds(nil) + `}`,
	}
	for id, w := range want {
		if g := got(id); g != w {
			t.Errorf("%s:\n got %s\nwant %s", id[:1], g, w)
		}
	}
	// The same rows in another order give the same bytes.
	rev := append([]asm.APISchemaClaim{}, rows...)
	sort.Slice(rev, func(i, j int) bool { return i > j })
	c2, err := apiExportClaimsOf(rev)
	if err != nil {
		t.Fatal(err)
	}
	for id := range want {
		a, _ := json.Marshal(c2.canonical(id))
		if string(a) != got(id) {
			t.Errorf("%s: order-dependent canonical schema", id[:1])
		}
	}
}

// apiSchemaOf is the schema object of an OpenAPI parameter, header or media type object.
func apiSchemaOf(v any) map[string]any {
	m, _ := v.(map[string]any)
	s, _ := m["schema"].(map[string]any)
	return s
}

// The exports carry the stored claims (#323/#324): an import's documented types, requiredness, formats and presence flags
// (of its latest revision), a scan's observed types as observed only, never a bound or document value; the canonical JSON is deterministic;
// the OpenAPI document round-trips through the offline importer with the documented types and requiredness; the SVG has
// no claim.
func TestASMAPIInventoryExportsCarryClaims(t *testing.T) {
	f := newAPIInvFixture(t)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.e
	// Two imports of one source: the second retypes "id" (the export shows the latest document only). The origin has the
	// root base path; a non-root base path is TestASMAPIInventoryOpenAPIBasePath's (#431).
	mapping := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "www.asm-t.example", BasePath: "/"}
	importInput := func(doc string) db.APIRevisionInput {
		t.Helper()
		res, err := asm.NormalizeOfflineOpenAPI(ctx, []byte(doc), asm.DefaultOfflineOpenAPILimits(), mapping,
			asm.OfflineOpenAPIPolicy{ApprovePath: asmImportPathPolicy, ApproveName: asmAPIFieldPolicy})
		if err != nil {
			t.Fatal(err)
		}
		in, err := asmImportRevision(res, mapping, strings.Repeat("d", 64), time.Unix(1700000000, 0).UTC())
		if err != nil {
			t.Fatal(err)
		}
		return in
	}
	first := importInput(asmClaimsDoc)
	if _, err := pg.IngestAPIRevision(ctx, first); err != nil {
		t.Fatal(err)
	}
	latest := importInput(asmClaimsDocRetyped)
	latest.ObservedAt = first.ObservedAt.Add(time.Hour)
	res, err := pg.IngestAPIRevision(ctx, latest)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.SchemaDiff.Changes) != 2 {
		t.Fatalf("the second import recorded %+v", res.SchemaDiff)
	}
	// A specification with a bound, a format and a type on its query parameter, and a scan with an observed type.
	spec, specOps := apiInvRevision(t, sid, "specX", "specification", "x1", "partial", "svcX", "q", []int{1}, true)
	spec.Parameters[0].Claims = []db.APIIngestClaim{{Kind: "type", Value: "string", Confidence: "medium"},
		{Kind: "constraint", Value: "max_length=77", Confidence: "medium"}, {Kind: "format", Value: "uuid", Confidence: "medium"}}
	if _, err := pg.IngestAPIRevision(ctx, spec); err != nil {
		t.Fatal(err)
	}
	scan, _ := apiInvRevision(t, sid, "obsX", "observation", "y1", "partial", "svcY", "q", []int{2}, true)
	scan.Parameters[0].Claims = []db.APIIngestClaim{{Kind: "type", Value: "boolean", Confidence: "low"}}
	if _, err := pg.IngestAPIRevision(ctx, scan); err != nil {
		t.Fatal(err)
	}
	specQ, _ := asm.APIParameterKey(spec.Parameters[0].Identity)
	scanQ, _ := asm.APIParameterKey(scan.Parameters[0].Identity)
	names := map[string]string{specQ: "specX q", scanQ: "obsX q"}
	for _, p := range latest.Parameters {
		id, _ := asm.APIParameterKey(p.Identity)
		names[id] = asmClaimsParamKey(p.Identity)
	}

	base := f.base(sid)
	importOrigin, _ := asm.NewAPIOrigin(mapping)
	paths := []string{base + "/api_inventory.json", base + "/openapi.json?origin=" + importOrigin.ID,
		base + "/openapi.json?origin=" + apiInvFixtureOrigin(t, sid), base + "/graph.svg", base + "/api_parameters.csv", base + "/api_operations.csv"}
	bodies := map[string]string{}
	for _, p := range paths {
		w1, w2 := f.get(t, p), f.get(t, p)
		if w1.Code != 200 || w1.Body.String() != w2.Body.String() {
			t.Fatalf("GET %s = %d, deterministic %v: %s", p, w1.Code, w1.Body.String() == w2.Body.String(), w1.Body)
		}
		low := strings.ToLower(w1.Body.String())
		// Since schema version 3 an allowlisted format (uuid), the presence flags and the integer bounds are exported; no
		// document value is.
		for _, bad := range []string{strings.ToLower(asmImportSentinel), strings.ToLower(apiInvSentinel), "=4499", ":4499"} {
			if strings.Contains(low, bad) {
				t.Errorf("GET %s holds %q", p, bad)
			}
		}
		bodies[p] = w1.Body.String()
	}

	// Canonical: the claims by parameter.
	var c apiCanonTest
	if err := json.Unmarshal([]byte(bodies[paths[0]]), &c); err != nil {
		t.Fatal(err)
	}
	byName := map[string]apiCanonSchema{}
	for _, p := range c.Parameters {
		if n, ok := names[p.ID]; ok {
			byName[n] = p.Schema
		}
	}
	vals := func(s apiCanonClaimSet) string {
		var out []string
		for _, x := range s.Claims {
			out = append(out, x.Provenance+":"+x.Value+":"+x.Confidence)
		}
		return s.Status + "[" + strings.Join(out, ",") + "]"
	}
	reqID := "request||body||" + asmClaimsJSON + "|id"
	for name, want := range map[string]string{
		reqID + " type":               "claimed[documented:string:high]",
		reqID + " media":              "claimed[documented:application/json:high]",
		reqID + " required":           "required",
		"request||path|itemId|| type": "claimed[documented:string:high]",
		"response|200|body||" + asmClaimsJSON + "|note nullable": "claimed[documented:nullable:high]",
		"response|200|body||" + asmClaimsJSON + "|bad type":      "not_exported[]",
		"specX q type":       "claimed[documented:string:medium]",
		"specX q format":     "claimed[documented:uuid:medium]",
		"specX q max_length": "claimed[documented:max_length=77:medium]",
		"response|200|body||" + asmClaimsJSON + "|note max_length": "claimed[documented:max_length=77:high]",
		"obsX q format":                                             "not_exported[]",
		"request||query|limit|| has_default":                        "claimed[documented:has_default:high]",
		"request||query|limit|| has_pattern":                        "not_exported[]",
		"response|200|body||" + asmClaimsJSON + "|note has_pattern": "claimed[documented:has_pattern:high]",
		reqID + " has_enum":                                         "claimed[documented:has_enum:high]",
		"specX q required":                                          "not_exported",
		"obsX q type":                                               "claimed[observed:boolean:low]",
		"obsX q required":                                           "not_exported",
	} {
		i := strings.LastIndex(name, " ")
		key, kind := name[:i], name[i+1:]
		s, ok := byName[key]
		if !ok {
			t.Errorf("%s: not exported", key)
			continue
		}
		got := map[string]string{"type": vals(s.Type), "media": vals(s.MediaType), "nullable": vals(s.Nullable), "required": s.Requiredness,
			"format": vals(s.Format), "has_default": vals(s.HasDefault), "has_pattern": vals(s.HasPattern), "has_enum": vals(s.HasEnum),
			"max_length": vals(s.Bounds["max_length"])}[kind]
		if got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	for _, x := range byName[reqID].Type.Claims {
		if x.RevisionID != latest.RevisionID || x.SourceID != latest.SourceID {
			t.Errorf("documented claim provenance %+v, want the latest import %s", x, latest.RevisionID)
		}
	}

	// OpenAPI of the scan/spec origin: the documented type is normative, the observed one is an extension only.
	var other map[string]any
	if err := json.Unmarshal([]byte(bodies[paths[2]]), &other); err != nil {
		t.Fatal(err)
	}
	apiOpenAPIWalk(t, other, "$")
	for p, item := range other["paths"].(map[string]any) {
		get := item.(map[string]any)["get"].(map[string]any)
		s := apiSchemaOf(get["parameters"].([]any)[0])
		switch get["x-artex-id"] {
		case specOps[0]:
			if s["type"] != "string" || s["format"] != "uuid" || s["maxLength"] != float64(77) || s["x-artex-observed-types"] != nil {
				t.Errorf("%s spec parameter schema %v", p, s)
			}
		default:
			if _, typed := s["type"]; typed || s["format"] != nil || fmt.Sprint(s["x-artex-observed-types"]) != "[boolean]" {
				t.Errorf("%s observed parameter schema %v", p, s)
			}
		}
	}

	// OpenAPI of the import origin round-trips through the offline importer with the documented facts of the latest
	// document (nested nodes are not projected, so only parameters, headers and body roots are compared).
	var imp map[string]any
	if err := json.Unmarshal([]byte(bodies[paths[1]]), &imp); err != nil {
		t.Fatal(err)
	}
	apiOpenAPIWalk(t, imp, "$")
	if !strings.Contains(bodies[paths[1]], `"x-artex-documented-constraints":["has_default"]`) {
		t.Errorf("the documented presence flag of the limit parameter is not in the OpenAPI document: %s", bodies[paths[1]])
	}
	rt, err := asm.NormalizeOfflineOpenAPI(ctx, []byte(bodies[paths[1]]), asm.DefaultOfflineOpenAPILimits(), mapping,
		asm.OfflineOpenAPIPolicy{ApprovePath: asmImportPathPolicy, ApproveName: asmAPIFieldPolicy})
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	got := map[string]string{}
	node := func(n asm.OfflineOpenAPISchemaNode, required bool) string {
		return fmt.Sprintf("%s %v nullable=%v required=%v format=%q flags=%v", n.Status, n.Types, n.Nullable, required, n.Format, n.Constraints)
	}
	for _, op := range rt.Operations {
		for _, p := range op.Parameters {
			got[op.Method+" "+p.Location+" "+p.Name] = node(p.Schema, p.Required)
		}
		if rb := op.RequestBody; rb != nil {
			for _, b := range rb.Bodies {
				for _, n := range b.Nodes {
					if len(n.Path) == 0 {
						got[op.Method+" request body "+b.MediaType] = node(n, rb.Required)
					}
				}
			}
		}
		for _, r := range op.Responses {
			for _, h := range r.Headers {
				got[op.Method+" "+r.Selector+" header "+h.Name] = node(h.Schema, h.Required)
			}
			for _, b := range r.Bodies {
				for _, n := range b.Nodes {
					if len(n.Path) == 0 {
						got[op.Method+" "+r.Selector+" body "+b.MediaType] = node(n, false)
					}
				}
			}
		}
	}
	complete := asm.OfflineOpenAPIComplete
	for k, want := range map[string]string{
		"GET path itemId":  complete + ` [string] nullable=false required=true format="" flags=[]`,
		"POST path itemId": complete + ` [string] nullable=false required=true format="" flags=[]`,
		// has_default is exported as x-artex-documented-constraints only (the value is never stored), so it is lost by
		// design on the way back: an extension is inert to the importer.
		"GET query limit":                    complete + ` [integer] nullable=false required=false format="" flags=[]`,
		"GET 200 header x-rate-limit":        complete + ` [integer] nullable=false required=true format="" flags=[]`,
		"GET 200 body " + asmClaimsJSON:      complete + ` [object] nullable=false required=false format="" flags=[]`,
		"POST request body " + asmClaimsJSON: complete + ` [object] nullable=false required=true format="" flags=[]`,
	} {
		if got[k] != want {
			t.Errorf("round trip %s: %q, want %q", k, got[k], want)
		}
	}
	// The cursor parameter (declared through content, no claim) stays unknown: nothing is guessed back.
	if g := got["GET query cursor"]; strings.Contains(g, complete) {
		t.Errorf("round trip cursor: %s", g)
	}
	// The parameters CSV is the same projection: per parameter, the canonical requiredness and type claims.
	header, rows := apiCSVParse(t, bodies[paths[4]], apiCSVParameterColumns)
	col := apiCSVIndex(header)
	csvRows := map[string][]string{}
	for _, r := range rows {
		csvRows[r[col["parameter_id"]]] = r
	}
	if len(csvRows) != len(c.Parameters) {
		t.Fatalf("parameters csv has %d rows, canonical %d", len(csvRows), len(c.Parameters))
	}
	for _, p := range c.Parameters {
		r, ok := csvRows[p.ID]
		if !ok {
			t.Fatalf("parameter %s missing from the csv", p.ID)
		}
		doc, obs := apiCSVTypes(p.Schema.Type)
		if r[col["requiredness"]] != p.Schema.Requiredness || r[col["type_documented"]] != doc || r[col["type_observed"]] != obs ||
			r[col["type_conflict"]] != fmt.Sprint(p.Schema.Type.Conflict) || r[col["operation_id"]] != p.OperationID {
			t.Errorf("csv row %v differs from canonical %+v", r, p)
		}
	}
	if r := csvRows[specQ]; r == nil || r[col["type_documented"]] != "string" || r[col["requiredness"]] != "not_exported" {
		t.Errorf("spec q csv row %v", r)
	}
	if r := csvRows[scanQ]; r == nil || r[col["type_observed"]] != "boolean" || r[col["type_documented"]] != "" {
		t.Errorf("scan q csv row %v", r)
	}

	// The SVG draws identities only.
	assertInertSVG(t, []byte(bodies[paths[3]]))
	for _, bad := range []string{"integer", "boolean", "x-artex", "documented"} {
		if strings.Contains(bodies[paths[3]], bad) {
			t.Errorf("the SVG holds %q", bad)
		}
	}
}

// ---- CSV exports (#314 A18) ----

// apiCSVFormulaSentinels are spreadsheet formula spellings a stored name can carry (apiSafeText accepts them).
var apiCSVFormulaSentinels = []string{`=HYPERLINK("http://evil.example/?x=1","click")`, `+cmd|' /C calc'!A0`, `@SUM(1+1)`, `-2+3+cmd|' /C calc'!A0`}

// apiCSVParse reads a CSV export back with encoding/csv (RFC 4180): the header must be want, every row as wide, and no cell
// may start with a formula trigger.
func apiCSVParse(t *testing.T, body string, want []string) ([]string, [][]string) {
	t.Helper()
	if !strings.HasSuffix(body, "\r\n") || strings.HasPrefix(body, "\ufeff") {
		t.Fatalf("not a CRLF-terminated CSV without BOM: %q", body)
	}
	rd := csv.NewReader(strings.NewReader(body))
	rd.FieldsPerRecord = len(want)
	all, err := rd.ReadAll()
	if err != nil {
		t.Fatalf("csv: %v\n%s", err, body)
	}
	if len(all) == 0 || strings.Join(all[0], ",") != strings.Join(want, ",") {
		t.Fatalf("csv header %v, want %v", all, want)
	}
	for _, r := range all {
		for _, c := range r {
			if c != "" && strings.ContainsRune("=+-@\t\r", rune(c[0])) {
				t.Fatalf("csv cell %q starts with a formula trigger", c)
			}
		}
	}
	return all[0], all[1:]
}

func apiCSVIndex(header []string) map[string]int {
	m := map[string]int{}
	for i, h := range header {
		m[h] = i
	}
	return m
}

func TestAPIInventoryCSVCellIsInert(t *testing.T) {
	for in, want := range map[string]string{
		"=1+1": "'=1+1", "+cmd": "'+cmd", "-2": "'-2", "@SUM(A1)": "'@SUM(A1)", "\t=x": "'\t=x", "\r=x": "'\r=x",
		"": "", "/v1/items": "/v1/items", "a=b": "a=b", "'=x": "'=x", " =x": " =x", "2026-12-01T10:00:00Z": "2026-12-01T10:00:00Z",
	} {
		if got := apiCSVCell(in); got != want {
			t.Errorf("apiCSVCell(%q) = %q, want %q", in, got, want)
		}
	}
	// encoding/csv quotes what RFC 4180 requires; the guard is applied before, so the quoted cell is still inert.
	body, err := apiCSVEncode([]string{"a", "b"}, [][]string{{"\t=x", "say \"hi\",\nthere"}})
	if err != nil {
		t.Fatal(err)
	}
	// UseCRLF also writes a line break inside a quoted cell as CRLF (RFC 4180).
	if string(body) != "a,b\r\n'\t=x,\"say \"\"hi\"\",\r\nthere\"\r\n" {
		t.Fatalf("encoded %q", body)
	}
	if _, err := apiCSVEncode([]string{"a"}, [][]string{{"x", "y"}}); err == nil {
		t.Fatal("a row wider than the header was written")
	}
}

// Without a database: hostile names reach every text column of both tables; the output parses, every hostile cell is the
// guarded original, and the same rows in another order give the same bytes.
func TestAPIInventoryCSVIsFormulaSafeAndDeterministic(t *testing.T) {
	const sid = 9
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	svc := "-svc"
	var snap db.APIProjectionSnapshot
	var opIDs []string
	for i, path := range []string{"/v1/a", "/v1/b", "/v1/c"} {
		ident := asm.APIOperationIdentity{ScheduleID: sid, ServiceID: svc, Method: "GET", Kind: asm.APIDeclaredTemplate, SafePath: path}
		key, err := asm.APIOperationKey(ident)
		if err != nil {
			t.Fatal(err)
		}
		opIDs = append(opIDs, key)
		row := db.APIProjectionOperationRow{APIOperationRow: db.APIOperationRow{ID: key, ServiceID: svc, Method: "GET", Kind: ident.Kind, SafePath: path,
			DocumentedFirstAt: &at, DocumentedLastAt: &at}, SourceID: "spec", EvidenceRef: "ev-" + apiInvSentinel}
		snap.Operations = append(snap.Operations, row)
		for _, name := range apiCSVFormulaSentinels {
			p := asm.APIParameterIdentity{ScheduleID: sid, OperationID: key, Direction: "request", Location: "query", Name: name}
			pk, err := asm.APIParameterKey(p)
			if err != nil {
				t.Fatalf("%q: %v", name, err)
			}
			snap.Parameters = append(snap.Parameters, db.APIProjectionParameterRow{APIParameterRow: db.APIParameterRow{ID: pk, OperationID: key,
				Direction: "request", Location: "query", Name: name, BodyPath: json.RawMessage("[]"), ObservedFirstAt: &at, ObservedLastAt: &at},
				SourceID: "scan", EvidenceRef: fmt.Sprintf("ev-%d-%s", i, apiInvSentinel)})
		}
	}
	claims, err := apiExportClaimsOf([]asm.APISchemaClaim{{ParameterID: snap.Parameters[0].ID, Fact: asm.APISchemaFactObserved, Kind: asm.APISchemaKindType,
		Value: "string", Confidence: "high", SourceID: "scan", RevisionID: "o1", ObservedAt: at}})
	if err != nil {
		t.Fatal(err)
	}
	x := apiInvSelected{schedule: sid, snap: snap}
	ops, err := apiOperationsCSV(x)
	if err != nil {
		t.Fatal(err)
	}
	params, err := apiParametersCSV(x, claims)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{string(ops), string(params)} {
		for _, bad := range []string{apiInvSentinel, "ev-", "scan", "spec"} {
			if strings.Contains(body, bad) {
				t.Fatalf("the csv holds %q:\n%s", bad, body)
			}
		}
	}
	h, orows := apiCSVParse(t, string(ops), apiCSVOperationColumns)
	oc := apiCSVIndex(h)
	sort.Strings(opIDs)
	for i, r := range orows {
		if r[oc["operation_id"]] != opIDs[i] || r[oc["service_id"]] != "'"+svc || r[oc["parameter_count"]] != "4" || r[oc["identity"]] != "verified" ||
			r[oc["origin_status"]] != "unknown" || r[oc["documented_first_at"]] != "2026-12-01T10:00:00Z" || r[oc["observed_first_at"]] != "" {
			t.Errorf("operation row %v", r)
		}
	}
	h, prows := apiCSVParse(t, string(params), apiCSVParameterColumns)
	pc := apiCSVIndex(h)
	if len(prows) != 12 {
		t.Fatalf("%d parameter rows", len(prows))
	}
	seen := map[string]int{}
	var ids []string
	for _, r := range prows {
		ids = append(ids, r[pc["parameter_id"]])
		seen[r[pc["name"]]]++
		if r[pc["identity"]] != "verified" || r[pc["body_path"]] != "" || r[pc["requiredness"]] != "not_exported" || r[pc["type_conflict"]] != "false" {
			t.Errorf("parameter row %v", r)
		}
	}
	for _, name := range apiCSVFormulaSentinels {
		if seen["'"+name] != 3 {
			t.Errorf("sentinel %q: %v", name, seen)
		}
	}
	if !sort.StringsAreSorted(ids) {
		t.Error("parameter rows are not in id order")
	}
	if prows0 := prows[slices.Index(ids, snap.Parameters[0].ID)]; prows0[pc["type_observed"]] != "string" || prows0[pc["type_documented"]] != "" {
		t.Errorf("claimed row %v", prows0)
	}
	// Shuffled input, same bytes.
	rev := x
	rev.snap.Operations = slices.Clone(snap.Operations)
	rev.snap.Parameters = slices.Clone(snap.Parameters)
	slices.Reverse(rev.snap.Operations)
	slices.Reverse(rev.snap.Parameters)
	ops2, _ := apiOperationsCSV(rev)
	params2, _ := apiParametersCSV(rev, claims)
	if !bytes.Equal(ops, ops2) || !bytes.Equal(params, params2) {
		t.Fatal("the csv depends on the row order of the store")
	}
	// Over the byte bound: refused, never cut.
	big := [][]string{}
	for i := 0; i*1024 <= apiExportMaxBytes; i++ {
		big = append(big, []string{strings.Repeat("x", 1024)})
	}
	if _, err := apiCSVEncode([]string{"a"}, big); !errors.Is(err, errAPIExportTooLarge) {
		t.Fatalf("oversized csv = %v", err)
	}
}

// With PostgreSQL: names carrying formula spellings are stored through the ingest and exported inert, the two tables
// match the stored selection, and repeated exports are byte-identical. Authorization, cross-schedule 404 and the 413/503
// bounds of both routes are in TestASMAPIInventoryExportsAuthorization and TestASMAPIInventoryExportBoundsAndDeadline
// (exportPaths), the secret sweep in apiInvFixture.get and TestASMAPIInventoryExportsCarryClaims.
func TestASMAPIInventoryCSVExports(t *testing.T) {
	f := newAPIInvFixture(t)
	sid := f.e
	in := db.APIRevisionInput{ScheduleID: sid, SourceID: "obsF", SourceKind: "observation", RevisionID: "f1", ScopeRevision: "scope1",
		ParserRevision: "parser1", PolicyRevision: "policy1", Coverage: "partial", ObservedAt: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)}
	ident := asm.APIOperationIdentity{ScheduleID: sid, ServiceID: "-svc", Method: "GET", Kind: asm.APIObservedSafePath, SafePath: "/v1/=HYPERLINK(%22x%22)"}
	opID, err := asm.APIOperationKey(ident)
	if err != nil {
		t.Fatal(err)
	}
	in.Operations = []db.APIIngestOperation{{Identity: ident, Origin: &asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "api.asm-api.example"},
		EvidenceRef: "ev-f-" + apiInvSentinel[:8]}}
	for _, name := range apiCSVFormulaSentinels {
		in.Parameters = append(in.Parameters, db.APIIngestParameter{Identity: asm.APIParameterIdentity{ScheduleID: sid, OperationID: opID,
			Direction: "request", Location: "query", Name: name}, EvidenceRef: "ev-fq"})
	}
	if _, err := f.s.m.pg.IngestAPIRevision(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	base := f.base(sid)
	for file, cols := range map[string][]string{"api_operations.csv": apiCSVOperationColumns, "api_parameters.csv": apiCSVParameterColumns} {
		w1, w2 := f.get(t, base+"/"+file), f.get(t, base+"/"+file)
		if w1.Code != 200 || w1.Body.String() != w2.Body.String() {
			t.Fatalf("%s = %d, deterministic %v: %s", file, w1.Code, w1.Body.String() == w2.Body.String(), w1.Body)
		}
		h := w1.Header()
		if h.Get("Content-Type") != "text/csv; charset=utf-8" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cache-Control") != "no-store" ||
			h.Get("Content-Disposition") != `attachment; filename="`+file+`"` {
			t.Errorf("%s headers = %v", file, h)
		}
		body := w1.Body.String()
		for _, bad := range []string{"ev-f", "ev-fq", "obsF", "scope1", "parser1"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s holds %q", file, bad)
			}
		}
		header, rows := apiCSVParse(t, body, cols)
		col := apiCSVIndex(header)
		switch file {
		case "api_operations.csv":
			if len(rows) != 1 || rows[0][col["operation_id"]] != opID || rows[0][col["service_id"]] != "'-svc" || rows[0][col["safe_path"]] != ident.SafePath ||
				rows[0][col["parameter_count"]] != "4" || rows[0][col["origin_status"]] != "known" || rows[0][col["observed_first_at"]] != "2026-12-03T10:00:00Z" {
				t.Errorf("operations %v", rows)
			}
		default:
			got := []string{}
			for _, r := range rows {
				got = append(got, r[col["name"]])
			}
			want := []string{}
			for _, n := range apiCSVFormulaSentinels {
				want = append(want, "'"+n)
			}
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("parameter names %q, want %q", got, want)
			}
		}
	}
	// The fixture schedule: every stored record, ordered by id; a selected operation has one row and its three parameters.
	_, ops := apiCSVParse(t, f.get(t, f.base(f.a)+"/api_operations.csv").Body.String(), apiCSVOperationColumns)
	_, params := apiCSVParse(t, f.get(t, f.base(f.a)+"/api_parameters.csv").Body.String(), apiCSVParameterColumns)
	if len(ops) != len(f.aOps) || len(params) != 3*len(f.aOps) {
		t.Fatalf("schedule a: %d operations, %d parameters", len(ops), len(params))
	}
	ids := []string{}
	for _, r := range ops {
		ids = append(ids, r[0])
	}
	if !sort.StringsAreSorted(ids) {
		t.Error("operation rows are not in id order")
	}
	_, one := apiCSVParse(t, f.get(t, f.base(f.a)+"/api_operations.csv?operation="+f.aOps[0]).Body.String(), apiCSVOperationColumns)
	_, oneP := apiCSVParse(t, f.get(t, f.base(f.a)+"/api_parameters.csv?operation="+f.aOps[0]).Body.String(), apiCSVParameterColumns)
	if len(one) != 1 || one[0][0] != f.aOps[0] || len(oneP) != 3 {
		t.Fatalf("selected: %v %v", one, oneP)
	}
	for _, r := range oneP {
		if r[1] != f.aOps[0] {
			t.Errorf("selected parameter of another operation: %v", r)
		}
	}
	_, svc := apiCSVParse(t, f.get(t, f.base(f.a)+"/api_operations.csv?service=svc2").Body.String(), apiCSVOperationColumns)
	if len(svc) != 1 || svc[0][0] != f.noOrig || svc[0][3] != "unknown" {
		t.Fatalf("service svc2: %v", svc)
	}
	// A service the schedule does not have is a bare 404, as on every export.
	if w := f.get(t, f.base(f.b)+"/api_operations.csv?service=nothing"); w.Code != 404 {
		t.Fatalf("unknown service = %d %s", w.Code, w.Body)
	}
}

// Issue 431: an import mapped to a /api/v2 origin and a native scan of the same host. The import's OpenAPI document has
// the base path in its server URL and the import's relative paths, once each, and round-trips through the offline importer
// to the same operation identities with the documented types and requiredness; the scan's observation is in the root
// origin's document at its absolute path, once, and not in the import's.
func TestASMAPIInventoryOpenAPIBasePath(t *testing.T) {
	f := newAPIInvFixture(t)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.e
	mapping := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "www.asm-t.example", BasePath: "/api/v2"}
	policy := asm.OfflineOpenAPIPolicy{ApprovePath: asmImportPathPolicy, ApproveName: asmAPIFieldPolicy}
	res, err := asm.NormalizeOfflineOpenAPI(ctx, []byte(asmClaimsDoc), asm.DefaultOfflineOpenAPILimits(), mapping, policy)
	if err != nil {
		t.Fatal(err)
	}
	imp, err := asmImportRevision(res, mapping, strings.Repeat("d", 64), time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.IngestAPIRevision(ctx, imp); err != nil {
		t.Fatal(err)
	}
	// The scanner's shape: the root base path and the absolute request path of an observed operation.
	scanOrigin := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "www.asm-t.example", BasePath: "/"}
	root, err := asm.NewAPIOrigin(scanOrigin)
	if err != nil {
		t.Fatal(err)
	}
	scanOp := asm.APIOperationIdentity{ScheduleID: sid, ServiceID: root.ID, Method: http.MethodGet, Kind: asm.APIObservedSafePath, SafePath: "/api/v2/items/42"}
	scanID, err := asm.APIOperationKey(scanOp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.IngestAPIRevision(ctx, db.APIRevisionInput{ScheduleID: sid, SourceID: "scan-" + root.ID, SourceKind: "observation",
		RevisionID: strings.Repeat("e", 64), ScopeRevision: "scope1", ParserRevision: "parser1", PolicyRevision: "policy1", Coverage: "partial",
		ObservedAt: time.Unix(1700000100, 0).UTC(), Operations: []db.APIIngestOperation{{Identity: scanOp, Origin: &scanOrigin, EvidenceRef: "ev-scan"}}}); err != nil {
		t.Fatal(err)
	}

	type opRef struct{ method, path, id string }
	document := func(origin string) (map[string]any, []opRef) {
		t.Helper()
		w := f.get(t, f.base(sid)+"/openapi.json?origin="+origin)
		if w.Code != 200 {
			t.Fatalf("GET openapi %s = %d %s", origin[:8], w.Code, w.Body)
		}
		var doc map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		apiOpenAPIWalk(t, doc, "$")
		var ops []opRef
		for p, item := range doc["paths"].(map[string]any) {
			for m, op := range item.(map[string]any) {
				ops = append(ops, opRef{m, p, op.(map[string]any)["x-artex-id"].(string)})
			}
		}
		sort.Slice(ops, func(i, j int) bool { return ops[i].method+ops[i].path < ops[j].method+ops[j].path })
		return doc, ops
	}

	doc, ops := document(res.Origin.ID)
	if u := doc["servers"].([]any)[0].(map[string]any)["url"]; u != "https://www.asm-t.example/api/v2" {
		t.Fatalf("server url %v", u)
	}
	want := []opRef{{"get", "/items/{itemId}", res.Operations[0].ID}, {"post", "/items/{itemId}", res.Operations[1].ID}}
	if res.Operations[0].Method != "GET" || fmt.Sprint(ops) != fmt.Sprint(want) {
		t.Fatalf("import origin operations %v, want %v", ops, want)
	}
	inv := doc["x-artex-inventory"].(map[string]any)
	for _, o := range inv["omissions"].([]any) {
		if r := o.(map[string]any)["reason"]; r == "unrepresentable_path_or_base" || r == "conflicting_base_path" {
			t.Errorf("import origin omission %v", o)
		}
	}
	body := f.get(t, f.base(sid)+"/openapi.json?origin="+res.Origin.ID).Body.Bytes()
	rt, err := asm.NormalizeOfflineOpenAPI(ctx, body, asm.DefaultOfflineOpenAPILimits(), mapping, policy)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	got := map[string]string{}
	for _, op := range rt.Operations {
		got[op.Method+" "+op.Path] = op.ID
		for _, p := range op.Parameters {
			got[op.Method+" "+p.Location+" "+p.Name] = fmt.Sprintf("%v nullable=%v required=%v", p.Schema.Types, p.Schema.Nullable, p.Required)
		}
		for _, r := range op.Responses {
			for _, h := range r.Headers {
				got[op.Method+" "+r.Selector+" header "+h.Name] = fmt.Sprintf("%v required=%v", h.Schema.Types, h.Required)
			}
		}
		if rb := op.RequestBody; rb != nil {
			for _, b := range rb.Bodies {
				for _, n := range b.Nodes {
					if len(n.Path) == 0 {
						got[op.Method+" request body"] = fmt.Sprintf("%v required=%v", n.Types, rb.Required)
					}
				}
			}
		}
	}
	for k, w := range map[string]string{
		"GET /items/{itemId}":         res.Operations[0].ID,
		"POST /items/{itemId}":        res.Operations[1].ID,
		"GET path itemId":             "[string] nullable=false required=true",
		"GET query limit":             "[integer] nullable=false required=false",
		"GET 200 header x-rate-limit": "[integer] required=true",
		"POST request body":           "[object] required=true",
	} {
		if got[k] != w {
			t.Errorf("round trip %s: %q, want %q", k, got[k], w)
		}
	}
	if len(rt.Operations) != 2 {
		t.Errorf("round trip has %d operations", len(rt.Operations))
	}

	_, ops = document(root.ID)
	if fmt.Sprint(ops) != fmt.Sprint([]opRef{{"get", "/api/v2/items/42", scanID}}) {
		t.Fatalf("root origin operations %v", ops)
	}
}
