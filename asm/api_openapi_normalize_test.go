package asm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const oaSentinel = "SENTINEL-s3cr3t-9f2a"

var oaOrigin = APIOriginIdentity{ScheduleID: 7, Scheme: "https", Host: "approved.example.test"}

func oaPolicy() OfflineOpenAPIPolicy {
	return OfflineOpenAPIPolicy{
		ApprovePath: func(p string) bool { return !strings.Contains(strings.ToLower(p), "secret") },
		ApproveName: func(_ []APIPathSegment, name string) bool {
			return !strings.Contains(strings.ToLower(name), "secret")
		},
	}
}

func oaNorm(t *testing.T, spec string) OfflineOpenAPIResult {
	t.Helper()
	res, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec), DefaultOfflineOpenAPILimits(), oaOrigin, oaPolicy())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return res
}

// oaLaxLimits is the explicit truncate-with-coverage opt-out. Tests of the
// truncation and partial-coverage reporting use it; the default rejects (#314 MVP).
func oaLaxLimits() OfflineOpenAPILimits {
	l := DefaultOfflineOpenAPILimits()
	l.RejectOnBudget = false
	return l
}

func oaNormLax(t *testing.T, spec string) OfflineOpenAPIResult {
	t.Helper()
	res, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec), oaLaxLimits(), oaOrigin, oaPolicy())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return res
}

func oaOp(t *testing.T, r OfflineOpenAPIResult, method, path string) OfflineOpenAPIOperation {
	t.Helper()
	for _, op := range r.Operations {
		if op.Method == method && op.Path == path {
			return op
		}
	}
	t.Fatalf("operation %s %s not found", method, path)
	return OfflineOpenAPIOperation{}
}

func oaOmitted(r OfflineOpenAPIResult, code string) int {
	for _, o := range r.Coverage.Omissions {
		if o.Code == code {
			return o.Count
		}
	}
	return 0
}

func oaNode(nodes []OfflineOpenAPISchemaNode, path ...APIPathSegment) (OfflineOpenAPISchemaNode, bool) {
	want, _ := json.Marshal(append([]APIPathSegment{}, path...))
	for _, n := range nodes {
		got, _ := json.Marshal(n.Path)
		if string(got) == string(want) {
			return n, true
		}
	}
	return OfflineOpenAPISchemaNode{}, false
}

func prop(name string) APIPathSegment { return APIPathSegment{Kind: "property", Name: name} }
func item() APIPathSegment            { return APIPathSegment{Kind: "array_item"} }

func oaBody(t *testing.T, op OfflineOpenAPIOperation, media string) OfflineOpenAPIBody {
	t.Helper()
	if op.RequestBody == nil {
		t.Fatal("missing request body")
	}
	for _, b := range op.RequestBody.Bodies {
		if b.MediaType == media {
			return b
		}
	}
	t.Fatalf("media type %s not found", media)
	return OfflineOpenAPIBody{}
}

func oaContains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// A01, A02: methods and exact path spelling are identity.
func TestOpenAPIA01A02DistinctOperations(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.1.0","paths":{
		"/api/v1/items":{"get":{},"post":{}},
		"/Items":{"get":{}},"/items":{"get":{}},"/items/":{"get":{}},"/items%2Fdetail":{"get":{}}}}`)
	if len(r.Operations) != 6 {
		t.Fatalf("want 6 operations, got %d", len(r.Operations))
	}
	seen := map[string]bool{}
	for _, op := range r.Operations {
		if seen[op.ID] {
			t.Fatal("operation identity collision")
		}
		seen[op.ID] = true
		want, err := APIOperationKey(APIOperationIdentity{ScheduleID: 7, ServiceID: r.Origin.ID,
			Method: op.Method, Kind: APIDeclaredTemplate, SafePath: op.Path})
		if err != nil || want != op.ID {
			t.Fatal("operation ID must use APIOperationKey")
		}
	}
	if r.Basis != "declared" || r.Version != "3.1" {
		t.Fatalf("unexpected basis/version %q %q", r.Basis, r.Version)
	}
}

// A04, A06: parameters are keyed per location; operation level overrides path level.
func TestOpenAPIA04A06ParameterOverride(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.0.3","paths":{"/p/{id}":{
		"parameters":[
			{"name":"id","in":"path","required":true,"schema":{"type":"string"}},
			{"name":"X-Trace","in":"header","schema":{"type":"string"}},
			{"name":"q","in":"query","required":false,"schema":{"type":"string"}},
			{"name":"q","in":"cookie","schema":{"type":"string"}}],
		"get":{"parameters":[
			{"name":"x-trace","in":"header","required":true,"schema":{"type":"integer"}},
			{"name":"q","in":"query","required":true,"schema":{"type":"integer"}}]},
		"post":{}}}}`)
	get := oaOp(t, r, "GET", "/p/{id}")
	if len(get.Parameters) != 4 {
		t.Fatalf("want 4 merged parameters, got %d", len(get.Parameters))
	}
	byKey := map[string]OfflineOpenAPIParameter{}
	for _, p := range get.Parameters {
		byKey[p.Location+"/"+p.Name] = p
	}
	h := byKey["header/x-trace"]
	if !h.Required || h.Schema.Types[0] != "integer" {
		t.Fatal("operation-level header must override path-level (case-insensitive)")
	}
	q := byKey["query/q"]
	if !q.Required || q.Schema.Types[0] != "integer" {
		t.Fatal("operation-level query must override path-level")
	}
	if byKey["cookie/q"].ID == q.ID || byKey["cookie/q"].ID == "" {
		t.Fatal("same name in different locations must have distinct IDs")
	}
	want, _ := APIParameterKey(APIParameterIdentity{ScheduleID: 7, OperationID: get.ID, Direction: "request", Location: "header", Name: "X-Trace"})
	if h.ID != want {
		t.Fatal("parameter ID must use APIParameterKey")
	}
	post := oaOp(t, r, "POST", "/p/{id}")
	pq := map[string]OfflineOpenAPIParameter{}
	for _, p := range post.Parameters {
		pq[p.Location+"/"+p.Name] = p
	}
	if pq["query/q"].Required || pq["query/q"].Schema.Types[0] != "string" || len(post.Parameters) != 4 {
		t.Fatal("path-level parameters must be inherited unchanged")
	}
}

// A06: requestBody.required is independent of property requiredness; nested required lists.
func TestOpenAPIA06BodyAndPropertyRequiredness(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.1.0","paths":{"/u":{"post":{"requestBody":{"required":false,"content":{
		"application/json; charset=utf-8":{"schema":{"type":"object","required":["a","ghost"],"properties":{
			"a":{"type":"object","required":["x"],"properties":{"x":{"type":"string"},"y":{"type":"string"}}},
			"b":{"type":"array","items":{"type":"object","required":["z"],"properties":{"z":{"type":["integer","null"]}}}}}}}}}}}}}`)
	op := oaOp(t, r, "POST", "/u")
	if op.RequestBody.Required {
		t.Fatal("body required must stay false")
	}
	b := oaBody(t, op, "application/json")
	cases := []struct {
		path []APIPathSegment
		req  bool
	}{
		{nil, false}, {[]APIPathSegment{prop("a")}, true}, {[]APIPathSegment{prop("b")}, false},
		{[]APIPathSegment{prop("a"), prop("x")}, true}, {[]APIPathSegment{prop("a"), prop("y")}, false},
		{[]APIPathSegment{prop("b"), item()}, false}, {[]APIPathSegment{prop("b"), item(), prop("z")}, true},
	}
	for _, c := range cases {
		n, ok := oaNode(b.Nodes, c.path...)
		if !ok || n.Required != c.req || n.ID == "" {
			t.Fatalf("path %v: found=%v node=%+v", c.path, ok, n)
		}
	}
	if _, ok := oaNode(b.Nodes, prop("ghost")); ok {
		t.Fatal("required name without property must not create a node")
	}
	z, _ := oaNode(b.Nodes, prop("b"), item(), prop("z"))
	if !z.Nullable || len(z.Types) != 1 || z.Types[0] != "integer" {
		t.Fatalf("3.1 type array: %+v", z)
	}
	root, _ := oaNode(b.Nodes)
	want, _ := APIParameterKey(APIParameterIdentity{ScheduleID: 7, OperationID: op.ID, Direction: "request", Location: "body", MediaType: "application/json"})
	if root.ID != want {
		t.Fatal("root body node must use APIParameterKey")
	}
}

// A05: literal keys never collide with wildcards or array items.
func TestOpenAPIA05LiteralKeys(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.1.0","paths":{"/k":{"put":{"requestBody":{"content":{"application/json":{"schema":{
		"type":"object","properties":{"a/b":{"type":"string"},"~":{"type":"string"},"*":{"type":"string"},"0":{"type":"string"},"":{"type":"string"},
		"arr":{"type":"array","items":{"type":"string"}}}}}}}}}}}`)
	b := oaBody(t, oaOp(t, r, "PUT", "/k"), "application/json")
	ids := map[string]bool{}
	for _, n := range b.Nodes {
		if ids[n.ID] {
			t.Fatal("schema path ID collision")
		}
		ids[n.ID] = true
	}
	for _, name := range []string{"a/b", "~", "*", "0", ""} {
		if _, ok := oaNode(b.Nodes, prop(name)); !ok {
			t.Fatalf("missing literal property %q", name)
		}
	}
	if _, ok := oaNode(b.Nodes, prop("arr"), item()); !ok {
		t.Fatal("missing array item node")
	}
	if len(b.Nodes) != 8 {
		t.Fatalf("want 8 nodes, got %d", len(b.Nodes))
	}
}

// A07, A08: only declared facts; conflicting declarations retained, nothing inferred.
func TestOpenAPIA07A08DeclaredOnlyNoConsensus(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.1.0","paths":{"/c":{"post":{"requestBody":{"content":{
		"application/json":{"schema":{"type":"object","properties":{"v":{"type":"string"}}}},
		"application/xml":{"schema":{"type":"object","properties":{"v":{"type":"integer"}}}}}}}}}}`)
	op := oaOp(t, r, "POST", "/c")
	j, _ := oaNode(oaBody(t, op, "application/json").Nodes, prop("v"))
	x, _ := oaNode(oaBody(t, op, "application/xml").Nodes, prop("v"))
	if j.Types[0] != "string" || x.Types[0] != "integer" || j.ID == x.ID {
		t.Fatal("conflicting claims must both be retained under distinct IDs")
	}
	if r.Basis != "declared" || !r.Coverage.Partial {
		t.Fatal("declared import is never a complete API claim")
	}
	raw, _ := json.Marshal(r)
	for _, bad := range []string{"observed_types", "observed", "inferred"} {
		if strings.Contains(string(raw), bad) {
			t.Fatalf("declared result contains %q", bad)
		}
	}
}

func TestOpenAPICompositionIsPartialNotInvented(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.1.0","paths":{"/m":{"post":{"requestBody":{"content":{"application/json":{"schema":{
		"type":"object","properties":{
			"all":{"allOf":[{"type":"object","properties":{"hidden":{"type":"string"}}}]},
			"one":{"oneOf":[{"type":"string"},{"type":"integer"}]},
			"any":{"anyOf":[{"type":"string"}]},
			"not":{"not":{"type":"string"}},
			"mixed":{"type":"string","anyOf":[{"minLength":1}]}},
		"allOf":[{"properties":{"inherited":{"type":"string"}}}]}}}}}}}}`)
	b := oaBody(t, oaOp(t, r, "POST", "/m"), "application/json")
	for _, name := range []string{"all", "one", "any", "not"} {
		n, ok := oaNode(b.Nodes, prop(name))
		if !ok || n.Status != OfflineOpenAPIUnknown || len(n.Types) != 0 || len(n.Reasons) == 0 {
			t.Fatalf("%s: %+v", name, n)
		}
	}
	m, _ := oaNode(b.Nodes, prop("mixed"))
	if m.Status != OfflineOpenAPIPartial || m.Types[0] != "string" {
		t.Fatalf("mixed: %+v", m)
	}
	root, _ := oaNode(b.Nodes)
	if root.Status != OfflineOpenAPIPartial {
		t.Fatalf("root: %+v", root)
	}
	if _, ok := oaNode(b.Nodes, prop("hidden")); ok {
		t.Fatal("composition members must not be flattened into facts")
	}
	if _, ok := oaNode(b.Nodes, prop("inherited")); ok {
		t.Fatal("allOf members must not be flattened into facts")
	}
	if !r.Coverage.Partial {
		t.Fatal("coverage must be partial")
	}
}

// A12, A25: local refs, shared and cyclic.
func TestOpenAPILocalRefs(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.1.0","paths":{"/t":{"get":{"responses":{
		"200":{"description":"d","content":{"application/json":{"schema":{"$ref":"#/components/schemas/Tree"}}}},
		"400":{"$ref":"#/components/responses/Err"},
		"default":{"$ref":"#/components/responses/Err"}}}}},
	"components":{"schemas":{
		"Tree":{"type":"object","properties":{"left":{"$ref":"#/components/schemas/Tree"},"leaf":{"$ref":"#/components/schemas/Leaf"},"leaf2":{"$ref":"#/components/schemas/Leaf"}}},
		"Leaf":{"type":"string"},
		"Err":{"type":"object","properties":{"msg":{"type":"string"}}}},
	"responses":{"Err":{"description":"e","content":{"application/json":{"schema":{"$ref":"#/components/schemas/Err"}}}}}}}`)
	op := oaOp(t, r, "GET", "/t")
	if len(op.Responses) != 3 {
		t.Fatalf("want 3 responses, got %d", len(op.Responses))
	}
	ids := map[string]bool{}
	for _, resp := range op.Responses {
		for _, b := range resp.Bodies {
			for _, n := range b.Nodes {
				if ids[n.ID] {
					t.Fatal("A25: ids collide across status selectors")
				}
				ids[n.ID] = true
			}
		}
	}
	var ok200 OfflineOpenAPIBody
	for _, resp := range op.Responses {
		if resp.Selector == "200" {
			ok200 = resp.Bodies[0]
		}
	}
	left, found := oaNode(ok200.Nodes, prop("left"))
	if !found || left.Status != OfflineOpenAPIUnknown || !oaContains(left.Reasons, "ref_cycle") {
		t.Fatalf("cycle must terminate as unknown: %+v", left)
	}
	if l, ok := oaNode(ok200.Nodes, prop("leaf")); !ok || l.Types[0] != "string" {
		t.Fatal("shared non-cyclic ref must expand")
	}
	if l, ok := oaNode(ok200.Nodes, prop("leaf2")); !ok || l.Types[0] != "string" {
		t.Fatal("shared non-cyclic ref must expand twice")
	}
	if oaOmitted(r, "ref_cycle") != 1 {
		t.Fatalf("cycle omission count: %d", oaOmitted(r, "ref_cycle"))
	}
	wantID, _ := APIParameterKey(APIParameterIdentity{ScheduleID: 7, OperationID: op.ID, Direction: "response",
		ResponseSelector: "400", Location: "body", MediaType: "application/json", BodyPath: []APIPathSegment{prop("msg")}})
	found400 := false
	for _, resp := range op.Responses {
		if resp.Selector == "400" {
			n, ok := oaNode(resp.Bodies[0].Nodes, prop("msg"))
			found400 = ok && n.ID == wantID
		}
	}
	if !found400 {
		t.Fatal("response body node ID must use APIParameterKey with selector")
	}
}

func TestOpenAPISelfRefTerminates(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.1.0","paths":{"/s":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Self"}}}}}}},
		"components":{"schemas":{"Self":{"$ref":"#/components/schemas/Self"},"A":{"$ref":"#/components/schemas/B"},"B":{"$ref":"#/components/schemas/A"}}}}`)
	n, ok := oaNode(oaBody(t, oaOp(t, r, "POST", "/s"), "application/json").Nodes)
	if !ok || n.Status != OfflineOpenAPIUnknown || !oaContains(n.Reasons, "ref_cycle") {
		t.Fatalf("self ref: %+v", n)
	}
}

func TestOpenAPIRefPolicy(t *testing.T) {
	schema := func(ref string) string {
		return fmt.Sprintf(`{"openapi":"3.0.3","paths":{"/r":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"f":{"$ref":%q}}}}}}}}},
			"components":{"schemas":{"A":{"type":"string"}}}}`, ref)
	}
	for ref, code := range map[string]string{
		"https://evil.example.test/s.json#/A": "ref_external",
		"other.json#/A":                       "ref_external",
		"file:///etc/passwd":                  "ref_external",
		"#/paths":                             "ref_unsupported",
		"#/components/schemas/A/properties":   "ref_unsupported",
		"#/components/schemas/Nope":           "ref_missing",
		"#/components/schemas/%41":            "ref_unsupported",
		"#":                                   "ref_unsupported",
	} {
		r := oaNorm(t, schema(ref))
		b := oaBody(t, oaOp(t, r, "POST", "/r"), "application/json")
		n, _ := oaNode(b.Nodes, prop("f"))
		if n.Status != OfflineOpenAPIUnknown || !oaContains(n.Reasons, code) || oaOmitted(r, code) != 1 {
			t.Fatalf("%s: want %s, got %+v", ref, code, n)
		}
	}
	r := oaNorm(t, schema("#/components/schemas/A"))
	if n, _ := oaNode(oaBody(t, oaOp(t, r, "POST", "/r"), "application/json").Nodes, prop("f")); n.Status != OfflineOpenAPIComplete {
		t.Fatalf("valid ref: %+v", n)
	}
}

func TestOpenAPIRefBudgets(t *testing.T) {
	var comps strings.Builder
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&comps, `"S%d":{"$ref":"#/components/schemas/S%d"},`, i, i+1)
	}
	comps.WriteString(`"S40":{"type":"string"}`)
	spec := `{"openapi":"3.1.0","paths":{"/d":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/S0"}}}}}}},"components":{"schemas":{` + comps.String() + `}}}`
	if _, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec), DefaultOfflineOpenAPILimits(), oaOrigin, oaPolicy()); err == nil {
		t.Fatal("default limits must reject a reference chain over 32 hops atomically (#314 MVP)")
	}
	r := oaNormLax(t, spec)
	n, _ := oaNode(oaBody(t, oaOp(t, r, "POST", "/d"), "application/json").Nodes)
	if n.Status != OfflineOpenAPIUnknown || !oaContains(n.Reasons, "ref_depth_limit") {
		t.Fatalf("depth: %+v", n)
	}
	lim := oaLaxLimits()
	lim.MaxRefs = 3
	spec2 := `{"openapi":"3.1.0","paths":{"/d":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{
		"a":{"$ref":"#/components/schemas/A"},"b":{"$ref":"#/components/schemas/A"},"c":{"$ref":"#/components/schemas/A"},"d":{"$ref":"#/components/schemas/A"},"e":{"$ref":"#/components/schemas/A"}}}}}}}}},
		"components":{"schemas":{"A":{"type":"string"}}}}`
	res, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec2), lim, oaOrigin, oaPolicy())
	if err != nil || !res.Coverage.Truncated || oaOmitted(res, "ref_limit") != 2 {
		t.Fatalf("ref budget: err=%v truncated=%v omitted=%d", err, res.Coverage.Truncated, oaOmitted(res, "ref_limit"))
	}
}

func TestOpenAPIResourceLimits(t *testing.T) {
	var paths strings.Builder
	for i := 0; i < 5; i++ {
		if i > 0 {
			paths.WriteString(",")
		}
		fmt.Fprintf(&paths, `"/p%d":{"get":{"parameters":[{"name":"a","in":"query","schema":{"type":"string"}},{"name":"b","in":"query","schema":{"type":"string"}}]}}`, i)
	}
	spec := `{"openapi":"3.1.0","paths":{` + paths.String() + `}}`
	lim := oaLaxLimits()
	lim.MaxOperations = 2
	r, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec), lim, oaOrigin, oaPolicy())
	if err != nil || len(r.Operations) != 2 || !r.Coverage.Truncated || oaOmitted(r, "operation_limit") != 3 ||
		r.Coverage.OperationsOmitted != 3 {
		t.Fatalf("ops: err=%v n=%d cov=%+v", err, len(r.Operations), r.Coverage)
	}
	lim = oaLaxLimits()
	lim.MaxParameters = 3
	r, err = NormalizeOfflineOpenAPI(context.Background(), []byte(spec), lim, oaOrigin, oaPolicy())
	total := 0
	for _, op := range r.Operations {
		total += len(op.Parameters)
	}
	if err != nil || total != 3 || !r.Coverage.Truncated || oaOmitted(r, "parameter_limit") != 7 {
		t.Fatalf("params: err=%v total=%d omitted=%d", err, total, oaOmitted(r, "parameter_limit"))
	}
	lim = oaLaxLimits()
	lim.MaxSchemaNodes = 2
	r, err = NormalizeOfflineOpenAPI(context.Background(), []byte(spec), lim, oaOrigin, oaPolicy())
	if err != nil || !r.Coverage.Truncated || oaOmitted(r, "schema_node_limit") == 0 {
		t.Fatalf("nodes: err=%v cov=%+v", err, r.Coverage)
	}
	// Structural limits are hard errors.
	lim = oaLaxLimits()
	lim.JSON.MaxBytes = len(spec) - 1
	if _, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec), lim, oaOrigin, oaPolicy()); err == nil {
		t.Fatal("byte limit accepted cap+1")
	}
	lim = oaLaxLimits()
	lim.JSON.MaxDepth = 4
	if _, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec), lim, oaOrigin, oaPolicy()); err == nil {
		t.Fatal("depth limit accepted")
	}
	lim = oaLaxLimits()
	lim.JSON.MaxNodes = 10
	if _, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec), lim, oaOrigin, oaPolicy()); err == nil {
		t.Fatal("node limit accepted")
	}
	// Limits above the documented ceilings are rejected.
	lim = oaLaxLimits()
	lim.MaxOperations = 2001
	if _, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec), lim, oaOrigin, oaPolicy()); err == nil {
		t.Fatal("limit above ceiling accepted")
	}
	// JSON ceilings follow #314 and cannot be raised by callers.
	for name, mut := range map[string]func(*OfflineOpenAPILimits){
		"bytes": func(l *OfflineOpenAPILimits) { l.JSON.MaxBytes = 2<<20 + 1 },
		"depth": func(l *OfflineOpenAPILimits) { l.JSON.MaxDepth = 65 },
		"nodes": func(l *OfflineOpenAPILimits) { l.JSON.MaxNodes = 50001 },
	} {
		lim = oaLaxLimits()
		mut(&lim)
		if _, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec), lim, oaOrigin, oaPolicy()); err == nil {
			t.Fatalf("%s ceiling raised", name)
		}
	}
}

// A schema path deeper than the 64-segment identity ceiling, reached through a
// chain of local refs within JSON depth 64 and 32 hops, is cut with a reason.
func TestOpenAPIPathDepthCeiling(t *testing.T) {
	var comps strings.Builder
	const hops = 25
	for i := 0; i < hops; i++ {
		fmt.Fprintf(&comps, `"S%d":{"type":"array","items":{"type":"array","items":{"type":"array","items":{"$ref":"#/components/schemas/S%d"}}}},`, i, i+1)
	}
	comps.WriteString(`"S25":{"type":"string"}`)
	spec := `{"openapi":"3.1.0","paths":{"/x":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/S0"}}}}}}},"components":{"schemas":{` + comps.String() + `}}}`
	r := oaNormLax(t, spec)
	b := oaBody(t, oaOp(t, r, "POST", "/x"), "application/json")
	if len(b.Nodes) != 65 {
		t.Fatalf("want 65 nodes (path lengths 0..64), got %d", len(b.Nodes))
	}
	last := b.Nodes[len(b.Nodes)-1]
	if len(last.Path) != 64 || !oaContains(last.Reasons, "depth_limit") || last.Status != OfflineOpenAPIPartial || oaOmitted(r, "depth_limit") != 1 {
		t.Fatalf("depth cut not explicit: %+v", last)
	}
}

// Suppressed names and shared refs must not amplify work beyond the budget.
func TestOpenAPIWorkAmplificationBounded(t *testing.T) {
	var bad strings.Builder
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&bad, `"secret%d":{"type":"string"},`, i)
	}
	bad.WriteString(`"ok":{"type":"string"}`)
	var refs strings.Builder
	for i := 0; i < 500; i++ {
		fmt.Fprintf(&refs, `"r%d":{"$ref":"#/components/schemas/B"},`, i)
	}
	refs.WriteString(`"last":{"type":"string"}`)
	spec := `{"openapi":"3.1.0","paths":{"/x":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{` + refs.String() + `}}}}}}}},
		"components":{"schemas":{"B":{"type":"object","properties":{` + bad.String() + `}}}}}`
	lim := oaLaxLimits()
	lim.MaxSchemaNodes = 1000
	var calls int
	pol := oaPolicy()
	allow := pol.ApproveName
	pol.ApproveName = func(p []APIPathSegment, name string) bool { calls++; return allow(p, name) }
	r, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec), lim, oaOrigin, pol)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Coverage.Truncated || oaOmitted(r, "schema_node_limit") == 0 {
		t.Fatalf("budget not reported: %+v", r.Coverage)
	}
	if calls > 4*lim.MaxSchemaNodes {
		t.Fatalf("policy called %d times, budget %d", calls, 4*lim.MaxSchemaNodes)
	}
	// The cancelled-context check follows; the
	// walk itself also honours cancellation.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NormalizeOfflineOpenAPI(ctx, []byte(spec), lim, oaOrigin, pol); err == nil {
		t.Fatal("cancelled context accepted")
	}
}

func TestOpenAPIMalformedRejected(t *testing.T) {
	for name, data := range map[string]string{
		"empty":          ``,
		"truncated":      `{"openapi":"3.1.0","paths":{`,
		"duplicate":      `{"openapi":"3.1.0","paths":{},"paths":{}}`,
		"nested dup":     `{"openapi":"3.1.0","paths":{"/a":{"get":{},"get":{}}}}`,
		"trailing":       `{"openapi":"3.1.0","paths":{}} []`,
		"array":          `[]`,
		"bad utf8":       "{\"openapi\":\"3.1.0\",\"paths\":{\"/\xff\":{}}}",
		"swagger2":       `{"swagger":"2.0","paths":{}}`,
		"future version": `{"openapi":"3.2.0","paths":{}}`,
		"version type":   `{"openapi":3.1,"paths":{}}`,
		"no paths":       `{"openapi":"3.1.0"}`,
		"paths array":    `{"openapi":"3.1.0","paths":[]}`,
		"sentinel":       `{"openapi":"3.1.0","paths":{},"` + oaSentinel + `":1,"` + oaSentinel + `":2}`,
	} {
		_, err := NormalizeOfflineOpenAPI(context.Background(), []byte(data), DefaultOfflineOpenAPILimits(), oaOrigin, oaPolicy())
		if err == nil {
			t.Fatalf("%s accepted", name)
		}
		if strings.Contains(err.Error(), oaSentinel) {
			t.Fatalf("%s: error leaks untrusted value", name)
		}
	}
	if _, err := NormalizeOfflineOpenAPI(context.Background(), []byte(`{"openapi":"3.1.0","paths":{}}`), DefaultOfflineOpenAPILimits(), APIOriginIdentity{}, oaPolicy()); err == nil {
		t.Fatal("missing origin accepted")
	}
	if _, err := NormalizeOfflineOpenAPI(context.Background(), []byte(`{"openapi":"3.1.0","paths":{}}`), DefaultOfflineOpenAPILimits(), oaOrigin, OfflineOpenAPIPolicy{}); err == nil {
		t.Fatal("missing policy accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NormalizeOfflineOpenAPI(ctx, []byte(`{"openapi":"3.1.0","paths":{"/a":{"get":{}}}}`), DefaultOfflineOpenAPILimits(), oaOrigin, oaPolicy()); err == nil {
		t.Fatal("cancelled context accepted")
	}
}

// A13: sentinels in inert/forbidden places never reach the result.
func TestOpenAPIA13NoSentinelLeak(t *testing.T) {
	s := oaSentinel
	spec := fmt.Sprintf(`{"openapi":"3.1.0","info":{"title":%[1]q,"description":%[1]q},
	"servers":[{"url":"https://%[1]s.example.test"}],"externalDocs":{"url":"https://%[1]s.example.test"},
	"x-vendor":%[1]q,"security":[{"k":[%[1]q]}],"webhooks":{"w":{"post":{}}},
	"paths":{"/ok":{"get":{"operationId":%[1]q,"description":%[1]q,"x-exec":%[1]q,"callbacks":{"cb":{}},"security":[{"k":[]}],
		"parameters":[
			{"name":"q","in":"query","description":%[1]q,"example":%[1]q,"examples":{"e":{"value":%[1]q}},"schema":{"type":"string","default":%[1]q,"example":%[1]q,"enum":[%[1]q],"pattern":%[1]q,"externalDocs":{"url":%[1]q}}},
			{"name":"x_secret_%[1]s","in":"header","schema":{"type":"string"}},
			{"name":"Authorization","in":"header","schema":{"type":"string","default":%[1]q}},
			{"name":"sid","in":"cookie","schema":{"type":"string","default":%[1]q}}],
		"requestBody":{"description":%[1]q,"content":{"application/json":{"example":%[1]q,"schema":{"type":"object","properties":{
			"password_secret":{"type":"string","default":%[1]q},"ok":{"type":"string","example":%[1]q,"default":%[1]q,"format":%[1]q}}}}}},
		"responses":{"200":{"description":%[1]q,"headers":{"Set-Cookie":{"schema":{"type":"string"}},"X-Secret-H":{"schema":{"type":"string"}}},
			"links":{"l":{"operationId":%[1]q}},"content":{"application/json":{"examples":{"a":{"externalValue":"https://%[1]s.example.test/x"}},"schema":{"type":"string","default":%[1]q}}}}}}},
		"/secret/%[1]s":{"get":{}},"/x/%[1]s":{"servers":[{"url":"https://a.test"}],"get":{}}},
	"components":{"securitySchemes":{"k":{"type":"apiKey","in":"header","name":%[1]q}}}}`, s)
	r := oaNorm(t, spec)
	raw, err := r.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), s) || strings.Contains(string(raw), "secret") {
		t.Fatalf("sentinel/secret name leaked: %s", raw)
	}
	if len(r.Operations) != 1 || !r.Coverage.Partial || !r.Coverage.Redacted {
		t.Fatalf("unexpected coverage: %+v", r.Coverage)
	}
	for _, code := range []string{"servers_ignored", "webhooks_ignored", "callbacks_ignored", "path_unapproved", "name_unapproved", "parameter_ignored"} {
		if oaOmitted(r, code) == 0 {
			t.Fatalf("missing explicit omission %s: %+v", code, r.Coverage.Omissions)
		}
	}
	// #442: security is no longer an omission (security_not_extracted); the operation's requirement is reduced to the
	// kind of its scheme, and the scheme's name (the sentinel) and the root requirement's scope (the sentinel) are not.
	op := oaOp(t, r, "GET", "/ok")
	if op.Auth == nil || op.Auth.Status != OfflineOpenAPIComplete || fmt.Sprint(op.Auth.Tokens) != "[apiKey-header]" {
		t.Fatalf("auth %+v, want complete [apiKey-header]", op.Auth)
	}
	// Declared header params: Authorization and Set-Cookie must not be recorded.
	for _, p := range op.Parameters {
		if strings.EqualFold(p.Name, "authorization") {
			t.Fatal("Authorization parameter recorded")
		}
	}
	if oaOmitted(r, "server_override") != 1 {
		t.Fatalf("server override must be omitted explicitly")
	}
}

type oaRoundTrip func(*http.Request) (*http.Response, error)

func (f oaRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A12, A19: no network is touched even when the document points at a live server.
func TestOpenAPIA12A19ZeroNetwork(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	defer srv.Close()
	oldT, oldC := http.DefaultTransport, http.DefaultClient
	var rt int32
	http.DefaultTransport = oaRoundTrip(func(*http.Request) (*http.Response, error) {
		atomic.AddInt32(&rt, 1)
		return nil, fmt.Errorf("network forbidden")
	})
	http.DefaultClient = &http.Client{Transport: http.DefaultTransport}
	defer func() { http.DefaultTransport, http.DefaultClient = oldT, oldC }()
	u := srv.URL
	spec := fmt.Sprintf(`{"openapi":"3.1.0","servers":[{"url":%[1]q}],"externalDocs":{"url":%[1]q},
	"paths":{"/a":{"$ref":%[1]q},"/b":{"get":{"callbacks":{"c":{%[1]q:{}}},"requestBody":{"content":{"application/json":{"schema":{"$ref":%[1]q}}}},
		"responses":{"200":{"$ref":%[1]q},"201":{"description":"x","links":{"l":{"operationRef":%[1]q}},"content":{"application/json":{"examples":{"e":{"externalValue":%[1]q}},"schema":{"$ref":%[1]q}}}}}}}}}`, u)
	r := oaNorm(t, spec)
	if atomic.LoadInt32(&hits) != 0 || atomic.LoadInt32(&rt) != 0 {
		t.Fatal("network access attempted")
	}
	if oaOmitted(r, "ref_external") < 3 || oaOmitted(r, "path_ref") != 1 {
		t.Fatalf("external refs must be explicit omissions: %+v", r.Coverage.Omissions)
	}
}

func TestOpenAPIVersionSpecificTypes(t *testing.T) {
	r30 := oaNorm(t, `{"openapi":"3.0.3","paths":{"/v":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{
		"n":{"type":"string","nullable":true},"bad":{"type":["string","null"]},"weird":{"type":"datetime"}}}}}}}}}}`)
	b := oaBody(t, oaOp(t, r30, "POST", "/v"), "application/json")
	if n, _ := oaNode(b.Nodes, prop("n")); !n.Nullable || n.Types[0] != "string" || n.Status != OfflineOpenAPIComplete {
		t.Fatalf("nullable: %+v", n)
	}
	if n, _ := oaNode(b.Nodes, prop("bad")); n.Status == OfflineOpenAPIComplete || len(n.Types) != 0 {
		t.Fatalf("3.0 array type must not be accepted as fact: %+v", n)
	}
	if n, _ := oaNode(b.Nodes, prop("weird")); n.Status == OfflineOpenAPIComplete || len(n.Types) != 0 {
		t.Fatalf("unknown type must not be recorded: %+v", n)
	}
	if r30.Version != "3.0" {
		t.Fatal("version")
	}
}

func TestOpenAPIParametersEdgeCases(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.0.0","paths":{"/e":{"get":{"parameters":[
		{"name":"dup","in":"query","schema":{"type":"string"}},{"name":"dup","in":"query","schema":{"type":"string"}},
		{"name":"ok","in":"query","schema":{"type":"string"}},
		{"name":"c","in":"query","content":{"application/json":{"schema":{"type":"object"}}}},
		{"name":"ns","in":"query"},
		{"name":"Accept","in":"header","schema":{"type":"string"}},
		{"name":"b d","in":"header","schema":{"type":"string"}},
		{"name":"z","in":"body"},
		{"in":"query"},
		"str"]}}}}`)
	op := oaOp(t, r, "GET", "/e")
	got := map[string]OfflineOpenAPIParameter{}
	for _, p := range op.Parameters {
		got[p.Name] = p
	}
	if _, ok := got["dup"]; ok {
		t.Fatal("ambiguous duplicate must be dropped")
	}
	if oaOmitted(r, "parameter_ambiguous") != 1 || oaOmitted(r, "parameter_ignored") != 1 || oaOmitted(r, "parameter_invalid") < 3 {
		t.Fatalf("omissions: %+v", r.Coverage.Omissions)
	}
	if got["ok"].Schema.Status != OfflineOpenAPIComplete || got["c"].Schema.Status != OfflineOpenAPIUnknown || got["ns"].Schema.Status != OfflineOpenAPIUnknown {
		t.Fatalf("schema status: %+v", got)
	}
	for i := 1; i < len(op.Parameters); i++ {
		a, b := op.Parameters[i-1], op.Parameters[i]
		if a.Location > b.Location || (a.Location == b.Location && a.Name > b.Name) {
			t.Fatal("parameters not sorted")
		}
	}
}

func TestOpenAPIResponsesAndMedia(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.1.0","paths":{"/r":{"get":{"responses":{
		"200":{"description":"o","headers":{"X-Rate":{"required":true,"schema":{"type":"integer"}},"Content-Type":{"schema":{"type":"string"}}},"content":{
			"application/json":{"schema":{"type":"string"}},"application/JSON; charset=utf-8":{"schema":{"type":"integer"}},"*/*":{"schema":{"type":"string"}},"text/*":{},"bad":{},"text/plain":{}}},
		"2XX":{"description":"r"},"default":{"description":"d"},"2xx":{"description":"x"},"99":{"description":"x"},"600":{"description":"x"},"20":{"description":"x"}}}}}}`)
	op := oaOp(t, r, "GET", "/r")
	sel := []string{}
	for _, resp := range op.Responses {
		sel = append(sel, resp.Selector)
	}
	if strings.Join(sel, ",") != "200,2XX,default" {
		t.Fatalf("selectors: %v", sel)
	}
	if oaOmitted(r, "response_selector_invalid") != 4 {
		t.Fatalf("invalid selectors: %+v", r.Coverage.Omissions)
	}
	r200 := op.Responses[0]
	if len(r200.Headers) != 1 || r200.Headers[0].Name != "x-rate" || !r200.Headers[0].Required {
		t.Fatalf("headers: %+v", r200.Headers)
	}
	want, _ := APIParameterKey(APIParameterIdentity{ScheduleID: 7, OperationID: op.ID, Direction: "response", ResponseSelector: "200", Location: "header", Name: "X-Rate"})
	if r200.Headers[0].ID != want {
		t.Fatal("response header ID")
	}
	media := []string{}
	for _, b := range r200.Bodies {
		media = append(media, b.MediaType)
	}
	if strings.Join(media, ",") != "text/plain" {
		t.Fatalf("media types: %v", media)
	}
	if oaOmitted(r, "media_type_wildcard") != 2 || oaOmitted(r, "media_type_invalid") != 1 || oaOmitted(r, "media_type_duplicate") != 1 {
		t.Fatalf("media omissions: %+v", r.Coverage.Omissions)
	}
	var plain OfflineOpenAPIBody
	for _, b := range r200.Bodies {
		if b.MediaType == "text/plain" {
			plain = b
		}
	}
	if plain.SchemaDeclared || len(plain.Nodes) != 0 {
		t.Fatal("media type without schema must not invent nodes")
	}
}

// A26: partial operation with unknowns has no invented status, type or requiredness.
func TestOpenAPIA26NoInventedFacts(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.1.0","paths":{"/u":{"get":{"parameters":[{"name":"p","in":"query"}],"responses":{"default":{"description":"x"}}}}}}`)
	op := oaOp(t, r, "GET", "/u")
	if op.RequestBody != nil || len(op.Responses) != 1 || op.Responses[0].Selector != "default" {
		t.Fatalf("invented facts: %+v", op)
	}
	p := op.Parameters[0]
	if p.Required || len(p.Schema.Types) != 0 || p.Schema.Status != OfflineOpenAPIUnknown {
		t.Fatalf("parameter: %+v", p)
	}
	if op.Status == OfflineOpenAPIComplete {
		t.Fatal("operation with unknown parts must not be complete")
	}
}

func TestOpenAPIPathItemPolicy(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.1.0","paths":{
		"/ok":{"get":{}},"/bad path":{"get":{}},"/a?x=1":{"get":{}},"relative":{"get":{}},"/{open":{"get":{}},"/{}":{"get":{}},"/x":"str","/y":{"query":{},"get":{},"x-ext":{}},
		"/ref":{"$ref":"#/components/pathItems/P"},"/ov":{"get":{"servers":[{"url":"https://o.test"}]}},"/trace":{"trace":{},"head":{},"options":{},"delete":{},"patch":{},"put":{}}}}`)
	if oaOmitted(r, "path_invalid") != 5 || oaOmitted(r, "path_item_invalid") != 1 || oaOmitted(r, "path_ref") != 1 ||
		oaOmitted(r, "server_override") != 1 || oaOmitted(r, "path_item_key_ignored") != 1 {
		t.Fatalf("omissions: %+v", r.Coverage.Omissions)
	}
	if len(r.Operations) != 8 {
		t.Fatalf("want 8 operations, got %d", len(r.Operations))
	}
	for i := 1; i < len(r.Operations); i++ {
		a, b := r.Operations[i-1], r.Operations[i]
		if a.Path > b.Path || (a.Path == b.Path && a.Method > b.Method) {
			t.Fatal("operations not sorted")
		}
	}
}

func TestOpenAPICanonicalDeterminism(t *testing.T) {
	a := `{"openapi":"3.1.0","paths":{"/b":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{"x":{"type":"string"},"y":{"type":"integer"}},"required":["y","x"]}}}}},"get":{}},"/a":{"get":{}}}}`
	b := `{"paths":{"/a":{"get":{}},"/b":{"get":{},"post":{"requestBody":{"content":{"application/json":{"schema":{"required":["x","y"],"properties":{"y":{"type":"integer"},"x":{"type":"string"}},"type":"object"}}}}}}},"openapi":"3.1.0"}`
	var first []byte
	for i := 0; i < 20; i++ {
		for _, s := range []string{a, b} {
			raw, err := oaNorm(t, s).CanonicalJSON()
			if err != nil {
				t.Fatal(err)
			}
			if first == nil {
				first = raw
			} else if string(first) != string(raw) {
				t.Fatal("canonical output not deterministic")
			}
		}
	}
}

func TestOpenAPIPropertyPolicyRedactsSubtree(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.1.0","paths":{"/s":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{
		"user_secret":{"type":"object","properties":{"inner":{"type":"string"}}},"fine":{"type":"string"}}}}}}}}}}`)
	b := oaBody(t, oaOp(t, r, "POST", "/s"), "application/json")
	if len(b.Nodes) != 2 || !r.Coverage.Redacted || oaOmitted(r, "name_unapproved") != 1 {
		t.Fatalf("redaction: %d %+v", len(b.Nodes), r.Coverage)
	}
	if root, _ := oaNode(b.Nodes); root.Status != OfflineOpenAPIPartial || !oaContains(root.Reasons, "properties_redacted") {
		t.Fatalf("root must be partial: %+v", root)
	}
}

func FuzzNormalizeOfflineOpenAPI(f *testing.F) {
	f.Add(`{"openapi":"3.1.0","paths":{"/a":{"get":{"responses":{"200":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/A"}}}}}}}},"components":{"schemas":{"A":{"$ref":"#/components/schemas/A"}}}}`)
	f.Add(`{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"content":{"a/b":{"schema":{"allOf":[{}]}}}}}}}}`)
	f.Add(`{"openapi":"3.1.0","paths":{"/a":{"parameters":[{"name":"x","in":"query"}],"get":{"parameters":[{"$ref":"#/components/parameters/p"}]}}}}`)
	f.Add(`{"openapi":"3.0.3","security":[{"k":[]},{}],"components":{"securitySchemes":{"k":{"type":"http","scheme":"basic"},"m":{"type":"mutualTLS"}}},"paths":{"/a":{"get":{"security":[{"m":[]}]},"put":{}}}}`)
	lim := DefaultOfflineOpenAPILimits()
	lim.JSON.MaxBytes = 1 << 16
	f.Fuzz(func(t *testing.T, data string) {
		r, err := NormalizeOfflineOpenAPI(context.Background(), []byte(data), lim, oaOrigin, oaPolicy())
		if err != nil {
			return
		}
		if _, err := r.CanonicalJSON(); err != nil {
			t.Fatal(err)
		}
		for _, op := range r.Operations {
			if len(op.ID) != 64 {
				t.Fatal("bad operation id")
			}
			// #442: a documented auth token is always one of the closed set.
			if op.Auth != nil {
				for _, tok := range op.Auth.Tokens {
					if !ValidAPIAuthToken(tok) {
						t.Fatalf("auth token outside the closed set: %q", tok)
					}
				}
			}
		}
	})
}

// Provenance: the result names its source family and parser revision so a
// later comparison can refuse to reconcile across parser changes. It carries
// no document text, hash or caller-supplied string.
func TestOpenAPIProvenance(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.0.3","info":{"title":"`+oaSentinel+`","version":"`+oaSentinel+`"},"paths":{}}`)
	if r.Source != OfflineOpenAPISource || r.ParserVersion != OfflineOpenAPIParserVersion || r.Source == "" || r.ParserVersion == "" {
		t.Fatalf("missing provenance: %q %q", r.Source, r.ParserVersion)
	}
	raw, _ := r.CanonicalJSON()
	if strings.Contains(string(raw), oaSentinel) {
		t.Fatal("document text leaked into provenance")
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m["source"] != "offline_openapi" || m["parser_version"] == nil {
		t.Fatalf("canonical JSON lacks provenance: %v %s", err, raw)
	}
	// Provenance does not depend on the document.
	r2 := oaNorm(t, `{"openapi":"3.1.0","paths":{"/a":{"get":{}}}}`)
	if r2.Source != r.Source || r2.ParserVersion != r.ParserVersion {
		t.Fatal("provenance varies with document")
	}
}
