package asm

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// Issue 511: nested request and response body schemas in the OpenAPI projection. Synthetic data only.

type apiNestedFixture struct {
	t      *testing.T
	in     APIProjectionInput
	claims []APISchemaClaim
}

// body adds a body record of operation op and returns its key.
func (f *apiNestedFixture) body(op, dir, sel string, path ...APIPathSegment) string {
	f.t.Helper()
	p := APIParameterIdentity{ScheduleID: 1, OperationID: op, Direction: dir, ResponseSelector: sel, Location: "body", MediaType: "application/json", BodyPath: path}
	k, err := APIParameterKey(p)
	if err != nil {
		f.t.Fatal(err)
	}
	f.in.Parameters = append(f.in.Parameters, APIProjectionParameter{Identity: p, SourceID: "src-1", EvidenceID: "ev-1"})
	return k
}

func (f *apiNestedFixture) doc(id string, kv ...string) {
	for i := 0; i < len(kv); i += 2 {
		f.claims = append(f.claims, docClaim(id, kv[i], kv[i+1], "spec-a", "a1", 0))
	}
}

func (f *apiNestedFixture) project(bounds apiOpenAPINestedBounds) (APIOpenAPIProjection, map[string]any) {
	f.t.Helper()
	agg, err := AggregateAPISchemaClaims(f.claims)
	if err != nil {
		f.t.Fatal(err)
	}
	got, err := buildAPIOpenAPI31(f.in, f.in.Origins[0].ID, agg.Fields, nil, bounds)
	if err != nil {
		f.t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(got.Document, &doc); err != nil {
		f.t.Fatal(err)
	}
	return got, doc
}

// apiNestedSchemaOf spells a body schema without the record provenance (the ids are checked separately).
func apiNestedSchemaOf(t *testing.T, doc map[string]any, path, method string, where ...string) string {
	t.Helper()
	var cur any = doc["paths"].(map[string]any)[path].(map[string]any)[method]
	for _, k := range where {
		cur = cur.(map[string]any)[k]
	}
	var strip func(any) any
	strip = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			out := map[string]any{}
			for k, e := range x {
				switch k {
				case "x-artex-id", "x-artex-source", "x-artex-source-kind", "x-artex-evidence":
					continue
				case "properties":
					props := map[string]any{}
					for n, s := range e.(map[string]any) {
						props[n] = strip(s)
					}
					out[k] = props
					continue
				}
				out[k] = strip(e)
			}
			return out
		default:
			return v
		}
	}
	b, err := json.Marshal(strip(cur))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func newAPINestedFixture(t *testing.T) (*apiNestedFixture, string, string) {
	in, get := apiGraphFixture(t)
	post, err := APIOperationKey(in.Operations[1].Identity)
	if err != nil {
		t.Fatal(err)
	}
	in.Parameters = nil
	return &apiNestedFixture{t: t, in: in}, get, post
}

// A nested object and array of a request and of a response body are inlined as properties and items, each schema
// holding only its own record's documented claims; requiredness is the parent's required list, documented only.
func TestAPIOpenAPI31NestedProjection(t *testing.T) {
	f, get, post := newAPINestedFixture(t)
	req := f.body(post, "request", "")
	name := f.body(post, "request", "", prop("name"))
	tags := f.body(post, "request", "", prop("tags"))
	tag := f.body(post, "request", "", prop("tags"), item())
	opt := f.body(post, "request", "", prop("opt"))
	f.doc(req, APISchemaKindType, "object", APISchemaKindRequiredness, APISchemaRequired)
	f.doc(name, APISchemaKindType, "string", APISchemaKindRequiredness, APISchemaRequired, APISchemaKindFormat, "email")
	f.doc(tags, APISchemaKindType, "array", APISchemaKindConstraint, "max_items=5")
	f.doc(tag, APISchemaKindType, "string")
	f.doc(opt, APISchemaKindType, "integer", APISchemaKindRequiredness, APISchemaOptional, APISchemaKindConstraint, "nullable")
	resp := f.body(get, "response", "200")
	items := f.body(get, "response", "200", prop("items"))
	elem := f.body(get, "response", "200", prop("items"), item())
	id := f.body(get, "response", "200", prop("items"), item(), prop("id"))
	f.doc(resp, APISchemaKindType, "object")
	f.doc(items, APISchemaKindType, "array", APISchemaKindRequiredness, APISchemaRequired)
	f.doc(elem, APISchemaKindType, "object")
	f.doc(id, APISchemaKindType, "integer", APISchemaKindRequiredness, APISchemaRequired)
	f.claims = append(f.claims, obsClaim(id, APISchemaKindType, "number", "o1", 0))

	got, doc := f.project(apiOpenAPIDefaultNestedBounds())
	if len(got.Omissions) != 0 {
		t.Fatalf("omissions %+v", got.Omissions)
	}
	if s := apiNestedSchemaOf(t, doc, "/items", "post", "requestBody"); s != `{"content":{"application/json":{"schema":{"properties":{"name":{"format":"email","type":"string","x-artex-requiredness":"required"},"opt":{"type":["integer","null"],"x-artex-requiredness":"optional"},"tags":{"items":{"type":"string","x-artex-requiredness":"unknown"},"maxItems":5,"type":"array","x-artex-requiredness":"unknown"}},"required":["name"],"type":"object"}}},"required":true,"x-artex-requiredness":"required"}` {
		t.Errorf("request body %s", s)
	}
	if s := apiNestedSchemaOf(t, doc, "/items", "get", "responses", "200", "content", "application/json", "schema"); s != `{"properties":{"items":{"items":{"properties":{"id":{"type":"integer","x-artex-observed-types":["number"],"x-artex-requiredness":"required"}},"required":["id"],"type":"object","x-artex-requiredness":"unknown"},"type":"array","x-artex-requiredness":"required"}},"required":["items"],"type":"object"}` {
		t.Errorf("response body %s", s)
	}
	// Each nested schema names its record; the root's provenance stays on the media type entry.
	media := doc["paths"].(map[string]any)["/items"].(map[string]any)["get"].(map[string]any)["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	if media["x-artex-id"] != resp {
		t.Errorf("root provenance %v", media)
	}
	leaf := media["schema"].(map[string]any)["properties"].(map[string]any)["items"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)["id"].(map[string]any)
	if leaf["x-artex-id"] != id || leaf["x-artex-source"] != "src-1" || leaf["x-artex-evidence"] != "ev-1" {
		t.Errorf("nested provenance %v", leaf)
	}
	if strings.Contains(string(got.Document), `"$ref"`) {
		t.Errorf("a reference in the document: %s", got.Document)
	}
}

// Determinism (A20): the same records in any order give the same bytes, equal to the golden digest.
func TestAPIOpenAPI31NestedDeterministic(t *testing.T) {
	f, get, post := newAPINestedFixture(t)
	for _, p := range [][]APIPathSegment{{}, {prop("b")}, {prop("a")}, {prop("a"), item()}, {prop("a"), item(), prop("z")}, {prop("a"), item(), prop("y")}} {
		k := f.body(post, "request", "", p...)
		f.doc(k, APISchemaKindType, "object")
		k = f.body(get, "response", "default", p...)
		f.doc(k, APISchemaKindType, "string", APISchemaKindRequiredness, APISchemaRequired)
	}
	// The node bound is shared by the operations of the document: a cut half-way must not depend on the input order either.
	cutBounds := apiOpenAPINestedBounds{depth: 64, nodes: 7}
	first, doc := f.project(apiOpenAPIDefaultNestedBounds())
	firstCut, _ := f.project(cutBounds)
	if len(firstCut.Omissions) != 3 {
		t.Fatalf("cut omissions %+v", firstCut.Omissions)
	}
	for i := 0; i < len(f.in.Parameters); i++ {
		f.in.Parameters = append(f.in.Parameters[1:], f.in.Parameters[0])
		apiSchemaPermute(f.claims, i)
		again, _ := f.project(apiOpenAPIDefaultNestedBounds())
		if string(again.Document) != string(first.Document) {
			t.Fatalf("nondeterministic document at rotation %d", i)
		}
		cut, _ := f.project(cutBounds)
		if string(cut.Document) != string(firstCut.Document) || fmt.Sprint(cut.Omissions) != fmt.Sprint(firstCut.Omissions) {
			t.Fatalf("nondeterministic cut at rotation %d", i)
		}
	}
	if s := apiNestedSchemaOf(t, doc, "/items", "post", "requestBody", "content", "application/json", "schema"); s != `{"properties":{"a":{"items":{"properties":{"y":{"type":"object","x-artex-requiredness":"unknown"},"z":{"type":"object","x-artex-requiredness":"unknown"}},"type":"object","x-artex-requiredness":"unknown"},"type":"object","x-artex-requiredness":"unknown"},"b":{"type":"object","x-artex-requiredness":"unknown"}},"type":"object"}` {
		t.Errorf("golden %s", s)
	}
}

// An unknown nested leaf is a placeholder schema with an omission, never a guessed type; a record whose parent is not
// stored hangs under a not-stored placeholder and is listed; a documented type conflict is unknown too.
func TestAPIOpenAPI31NestedUnknown(t *testing.T) {
	f, get, _ := newAPINestedFixture(t)
	root := f.body(get, "response", "200")
	leaf := f.body(get, "response", "200", prop("leaf"))
	clash := f.body(get, "response", "200", prop("clash"))
	orphan := f.body(get, "response", "200", prop("gone"), item())
	f.doc(root, APISchemaKindType, "object")
	f.doc(orphan, APISchemaKindType, "string")
	f.claims = append(f.claims, obsClaim(leaf, APISchemaKindType, "string", "o1", 0),
		docClaim(clash, APISchemaKindType, "string", "spec-a", "a1", 0), docClaim(clash, APISchemaKindType, "integer", "spec-b", "b1", 0))
	got, doc := f.project(apiOpenAPIDefaultNestedBounds())
	want := []APIProjectionOmission{{ID: clash, Reason: "nested_schema_type_unknown"}, {ID: leaf, Reason: "nested_schema_type_unknown"}, {ID: orphan, Reason: "nested_schema_parent_not_stored"}}
	sort.Slice(want, func(i, j int) bool { return want[i].ID < want[j].ID })
	if fmt.Sprint(got.Omissions) != fmt.Sprint(want) {
		t.Fatalf("omissions %+v, want %+v", got.Omissions, want)
	}
	if s := apiNestedSchemaOf(t, doc, "/items", "get", "responses", "200", "content", "application/json", "schema"); s != `{"properties":{"clash":{"x-artex-documented-type-conflict":true,"x-artex-placeholder":true,"x-artex-requiredness":"unknown"},"gone":{"items":{"type":"string","x-artex-requiredness":"unknown"},"x-artex-placeholder":true,"x-artex-record":"not_stored"},"leaf":{"x-artex-observed-types":["string"],"x-artex-placeholder":true,"x-artex-requiredness":"unknown"}},"type":"object"}` {
		t.Errorf("schema %s", s)
	}
	// A media type with nested records but no root record still has its entry, as a placeholder that is not required.
	f, _, post := newAPINestedFixture(t)
	child := f.body(post, "request", "", prop("x"))
	f.doc(child, APISchemaKindType, "string", APISchemaKindRequiredness, APISchemaRequired)
	got, doc = f.project(apiOpenAPIDefaultNestedBounds())
	if fmt.Sprint(got.Omissions) != fmt.Sprint([]APIProjectionOmission{{ID: child, Reason: "nested_schema_parent_not_stored"}}) {
		t.Fatalf("omissions %+v", got.Omissions)
	}
	if s := apiNestedSchemaOf(t, doc, "/items", "post", "requestBody"); s != `{"content":{"application/json":{"schema":{"properties":{"x":{"type":"string","x-artex-requiredness":"required"}},"required":["x"],"x-artex-placeholder":true,"x-artex-record":"not_stored"},"x-artex-placeholder":true}},"x-artex-requiredness":"unknown"}` {
		t.Errorf("request body %s", s)
	}
}

// The depth and node bounds cut in sorted depth-first order; every stored record that is not rendered is listed, and the
// parent names the cut.
func TestAPIOpenAPI31NestedBounds(t *testing.T) {
	f, get, _ := newAPINestedFixture(t)
	root := f.body(get, "response", "200")
	a := f.body(get, "response", "200", prop("a"))
	ab := f.body(get, "response", "200", prop("a"), prop("b"))
	abc := f.body(get, "response", "200", prop("a"), prop("b"), item())
	z := f.body(get, "response", "200", prop("z"))
	for _, k := range []string{root, a, ab, abc, z} {
		f.doc(k, APISchemaKindType, "object")
	}
	got, doc := f.project(apiOpenAPINestedBounds{depth: 1, nodes: 100})
	want := []APIProjectionOmission{{ID: ab, Reason: "nested_schema_depth_bound"}, {ID: abc, Reason: "nested_schema_depth_bound"}}
	sort.Slice(want, func(i, j int) bool { return want[i].ID < want[j].ID })
	if fmt.Sprint(got.Omissions) != fmt.Sprint(want) {
		t.Fatalf("depth omissions %+v, want %+v", got.Omissions, want)
	}
	if s := apiNestedSchemaOf(t, doc, "/items", "get", "responses", "200", "content", "application/json", "schema"); s != `{"properties":{"a":{"type":"object","x-artex-nested-cut":["nested_schema_depth_bound"],"x-artex-requiredness":"unknown"},"z":{"type":"object","x-artex-requiredness":"unknown"}},"type":"object"}` {
		t.Errorf("depth cut %s", s)
	}
	got, doc = f.project(apiOpenAPINestedBounds{depth: 64, nodes: 2})
	want = []APIProjectionOmission{{ID: abc, Reason: "nested_schema_node_bound"}, {ID: z, Reason: "nested_schema_node_bound"}}
	sort.Slice(want, func(i, j int) bool { return want[i].ID < want[j].ID })
	if fmt.Sprint(got.Omissions) != fmt.Sprint(want) {
		t.Fatalf("node omissions %+v, want %+v", got.Omissions, want)
	}
	if s := apiNestedSchemaOf(t, doc, "/items", "get", "responses", "200", "content", "application/json", "schema"); s != `{"properties":{"a":{"properties":{"b":{"type":"object","x-artex-nested-cut":["nested_schema_node_bound"],"x-artex-requiredness":"unknown"}},"type":"object","x-artex-requiredness":"unknown"}},"type":"object","x-artex-nested-cut":["nested_schema_node_bound"]}` {
		t.Errorf("node cut %s", s)
	}
}

// The default depth bound keeps the document within the offline importer's JSON depth: the deepest rendered path
// normalizes again with the default limits, and one segment more is cut and listed.
func TestAPIOpenAPI31NestedDefaultDepth(t *testing.T) {
	bound := apiOpenAPIDefaultNestedBounds().depth
	for _, extra := range []int{0, 1} {
		f, get, _ := newAPINestedFixture(t)
		path := []APIPathSegment{}
		var last string
		for i := 0; i <= bound+extra; i++ {
			last = f.body(get, "response", "200", path...)
			f.doc(last, APISchemaKindType, "object", APISchemaKindRequiredness, APISchemaRequired)
			path = append(path, prop(fmt.Sprintf("p%d", i)))
		}
		// The deepest rendered schema holds arrays (a type with null, observed types).
		f.doc(last, APISchemaKindConstraint, "nullable")
		f.claims = append(f.claims, obsClaim(last, APISchemaKindType, "string", "o1", 0))
		got, _ := f.project(apiOpenAPIDefaultNestedBounds())
		if extra == 0 && len(got.Omissions) != 0 {
			t.Fatalf("omissions at the bound %+v", got.Omissions)
		}
		if extra == 1 && fmt.Sprint(got.Omissions) != fmt.Sprint([]APIProjectionOmission{{ID: last, Reason: "nested_schema_depth_bound"}}) {
			t.Fatalf("omissions past the bound %+v", got.Omissions)
		}
		mapping := APIOriginIdentity{ScheduleID: 1, Scheme: "https", Host: "api.example.test", Port: 8443, BasePath: "/api"}
		back, err := NormalizeOfflineOpenAPI(context.Background(), got.Document, DefaultOfflineOpenAPILimits(), mapping, oaPolicy())
		if err != nil {
			t.Fatalf("normalize at bound+%d: %v", extra, err)
		}
		deepest := 0
		for _, op := range back.Operations {
			for _, r := range op.Responses {
				for _, b := range r.Bodies {
					for _, n := range b.Nodes {
						deepest = max(deepest, len(n.Path))
					}
				}
			}
		}
		if deepest != bound {
			t.Fatalf("re-normalized depth %d, want %d", deepest, bound)
		}
	}
}

// Hostile property names stay member names: JSON-escaped text under properties, never a keyword or markup.
func TestAPIOpenAPI31NestedHostileNames(t *testing.T) {
	f, get, _ := newAPINestedFixture(t)
	root := f.body(get, "response", "200")
	f.doc(root, APISchemaKindType, "object")
	names := []string{"$ref", "__proto__", "<script>alert(1)</script>", "x-artex-id", "type", "", "a\"b", "required"}
	for _, n := range names {
		f.doc(f.body(get, "response", "200", prop(n)), APISchemaKindType, "string")
	}
	got, doc := f.project(apiOpenAPIDefaultNestedBounds())
	if len(got.Omissions) != 0 {
		t.Fatalf("omissions %+v", got.Omissions)
	}
	if strings.Contains(string(got.Document), "<script>") {
		t.Fatalf("markup reached the document unescaped")
	}
	s := doc["paths"].(map[string]any)["/items"].(map[string]any)["get"].(map[string]any)["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if s["type"] != "object" || len(s) != 2 {
		t.Fatalf("a name leaked into the schema keywords: %v", s)
	}
	props := s["properties"].(map[string]any)
	for _, n := range names {
		if p, ok := props[n].(map[string]any); !ok || p["type"] != "string" {
			t.Errorf("property %q: %v", n, props[n])
		}
	}
}

const apiNestedSpec = `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"servers":[{"url":"https://api.example.test/api/v2"}],
 "paths":{"/items":{
  "post":{"requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","required":["name","$ref"],
    "properties":{"name":{"type":"string"},"$ref":{"type":"integer"},"<b>":{"type":["string","null"]},
     "tags":{"type":"array","items":{"type":"object","required":["k"],"properties":{"k":{"type":"string"},"v":{"type":"number"}}}}}}}}},
   "responses":{"201":{"description":"made","content":{"application/json":{"schema":{"type":"array","items":{"type":"object",
    "properties":{"id":{"type":"integer"},"meta":{"type":"object","properties":{"__proto__":{"type":"boolean"}}}}}}}}}}}}}}`

// apiNestedImport adds the body records of a normalized result to an import's projection input, with the claims the
// server import stores: types, nullable and requiredness (a property's from its parent's required list, the root's
// from the request body).
func apiNestedImport(t *testing.T, res OfflineOpenAPIResult, in *APIProjectionInput, claims *[]APISchemaClaim) {
	t.Helper()
	add := func(base APIParameterIdentity, bodies []OfflineOpenAPIBody, rootRequired bool) {
		for _, b := range bodies {
			for _, n := range b.Nodes {
				p := base
				p.Location, p.MediaType, p.BodyPath = "body", b.MediaType, n.Path
				if k, err := APIParameterKey(p); err != nil || k != n.ID {
					t.Fatalf("body identity %v", err)
				}
				in.Parameters = append(in.Parameters, APIProjectionParameter{Identity: p, SourceID: "import-1", EvidenceID: "ev-1"})
				for _, ty := range n.Types {
					*claims = append(*claims, docClaim(n.ID, APISchemaKindType, ty, "import-1", "r1", 0))
				}
				if n.Nullable {
					*claims = append(*claims, docClaim(n.ID, APISchemaKindConstraint, "nullable", "import-1", "r1", 0))
				}
				if (len(n.Path) == 0 && rootRequired) || (len(n.Path) > 0 && n.Required) {
					*claims = append(*claims, docClaim(n.ID, APISchemaKindRequiredness, APISchemaRequired, "import-1", "r1", 0))
				}
			}
		}
	}
	for _, op := range res.Operations {
		base := APIParameterIdentity{ScheduleID: res.Origin.ScheduleID, OperationID: op.ID}
		if op.RequestBody != nil {
			b := base
			b.Direction = "request"
			add(b, op.RequestBody.Bodies, op.RequestBody.Required)
		}
		for _, r := range op.Responses {
			b := base
			b.Direction, b.ResponseSelector = "response", r.Selector
			add(b, r.Bodies, false)
		}
	}
}

// apiNestedFacts spells every body node of a normalized result with its documented facts.
func apiNestedFacts(res OfflineOpenAPIResult) []string {
	var out []string
	spell := func(op OfflineOpenAPIOperation, where string, bodies []OfflineOpenAPIBody) {
		for _, b := range bodies {
			for _, n := range b.Nodes {
				p, _ := json.Marshal(n.Path)
				out = append(out, fmt.Sprintf("%s %s %s %s %s %v nullable=%v required=%v status=%s", op.Method, op.Path, where, b.MediaType, p, n.Types, n.Nullable, n.Required, n.Status))
			}
		}
	}
	for _, op := range res.Operations {
		if op.RequestBody != nil {
			spell(op, fmt.Sprintf("request(required=%v)", op.RequestBody.Required), op.RequestBody.Bodies)
		}
		for _, r := range op.Responses {
			spell(op, r.Selector, r.Bodies)
		}
	}
	sort.Strings(out)
	return out
}

// A nested import round-trips through the offline normalizer: the projected document normalizes to the same body
// paths, types, nullability and requiredness, hostile names included.
func TestAPIOpenAPI31NestedRoundTrip(t *testing.T) {
	mapping := APIOriginIdentity{ScheduleID: 7, Scheme: "https", Host: "api.example.test", BasePath: "/api/v2"}
	res, err := NormalizeOfflineOpenAPI(context.Background(), []byte(apiNestedSpec), DefaultOfflineOpenAPILimits(), mapping, oaPolicy())
	if err != nil {
		t.Fatal(err)
	}
	in, claims := apiBaseImport(t, res)
	apiNestedImport(t, res, &in, &claims)
	got, _ := apiBaseProject(t, in, res.Origin.ID, claims)
	if len(got.Omissions) != 0 {
		t.Fatalf("omissions %+v", got.Omissions)
	}
	back, err := NormalizeOfflineOpenAPI(context.Background(), got.Document, DefaultOfflineOpenAPILimits(), mapping, oaPolicy())
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	want, have := apiNestedFacts(res), apiNestedFacts(back)
	if len(want) != 13 {
		t.Fatalf("normalized %d body nodes:\n%s", len(want), strings.Join(want, "\n"))
	}
	if strings.Join(want, "\n") != strings.Join(have, "\n") {
		t.Fatalf("round trip differs:\n got %s\nwant %s", strings.Join(have, "\n"), strings.Join(want, "\n"))
	}
}
