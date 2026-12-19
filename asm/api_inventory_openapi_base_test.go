package asm

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// Issue 431: the OpenAPI projection of an origin with a non-root base path. Synthetic data only.

const apiBaseSpec = `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"servers":[{"url":"https://api.example.test/api/v2"}],
 "paths":{"/items/{itemId}":{
  "parameters":[{"name":"itemId","in":"path","required":true,"schema":{"type":"string"}}],
  "get":{"parameters":[{"name":"limit","in":"query","schema":{"type":"integer"}},{"name":"mode","in":"query","required":true,"schema":{"type":["string","null"]}}],
   "responses":{"200":{"description":"ok","headers":{"X-Rate":{"required":true,"schema":{"type":"integer"}}}}}},
  "delete":{"responses":{"204":{"description":"gone"}}}},
 "/":{"get":{"responses":{"200":{"description":"root"}}}}}}`

// apiBaseImport is the projection input and documented claims of a normalized document, in the import's shape: the
// operations are keyed by the mapped origin and keep the document's path keys.
func apiBaseImport(t *testing.T, res OfflineOpenAPIResult) (APIProjectionInput, []APISchemaClaim) {
	t.Helper()
	o := res.Origin
	in := APIProjectionInput{ScheduleID: o.ScheduleID, Origins: []APIOrigin{o}}
	var claims []APISchemaClaim
	add := func(p APIParameterIdentity, id string, n OfflineOpenAPISchemaNode, required bool) {
		if k, err := APIParameterKey(p); err != nil || k != id {
			t.Fatalf("parameter identity %v %s", err, id)
		}
		in.Parameters = append(in.Parameters, APIProjectionParameter{Identity: p, SourceID: "import-1", EvidenceID: "ev-1"})
		for _, ty := range n.Types {
			claims = append(claims, docClaim(id, APISchemaKindType, ty, "import-1", "r1", 0))
		}
		if n.Nullable {
			claims = append(claims, docClaim(id, APISchemaKindConstraint, "nullable", "import-1", "r1", 0))
		}
		if required {
			claims = append(claims, docClaim(id, APISchemaKindRequiredness, APISchemaRequired, "import-1", "r1", 0))
		}
	}
	for _, op := range res.Operations {
		ident := APIOperationIdentity{ScheduleID: o.ScheduleID, ServiceID: o.ID, Method: op.Method, Kind: APIDeclaredTemplate, SafePath: op.Path}
		if k, err := APIOperationKey(ident); err != nil || k != op.ID {
			t.Fatalf("operation identity %v %s", err, op.ID)
		}
		in.Operations = append(in.Operations, APIProjectionOperation{Identity: ident, OriginID: o.ID, SourceID: "import-1", EvidenceID: "ev-1"})
		for _, p := range op.Parameters {
			add(APIParameterIdentity{ScheduleID: o.ScheduleID, OperationID: op.ID, Direction: "request", Location: p.Location, Name: p.Name}, p.ID, p.Schema, p.Required)
		}
		for _, r := range op.Responses {
			for _, h := range r.Headers {
				add(APIParameterIdentity{ScheduleID: o.ScheduleID, OperationID: op.ID, Direction: "response", ResponseSelector: r.Selector,
					Location: "header", Name: h.Name}, h.ID, h.Schema, h.Required)
			}
		}
	}
	return in, claims
}

// apiBaseFacts spells the operations and parameters of a normalized result with their documented facts.
func apiBaseFacts(res OfflineOpenAPIResult) []string {
	var out []string
	for _, op := range res.Operations {
		out = append(out, fmt.Sprintf("%s %s %s %s", op.ID, op.Method, op.Path, op.Status))
		for _, p := range op.Parameters {
			out = append(out, fmt.Sprintf("%s %s %s %v nullable=%v required=%v id=%s", op.Method, p.Location, p.Name, p.Schema.Types, p.Schema.Nullable, p.Required, p.ID))
		}
		for _, r := range op.Responses {
			for _, h := range r.Headers {
				out = append(out, fmt.Sprintf("%s %s header %s %v required=%v id=%s", op.Method, r.Selector, h.Name, h.Schema.Types, h.Required, h.ID))
			}
		}
	}
	sort.Strings(out)
	return out
}

func apiBaseProject(t *testing.T, in APIProjectionInput, origin string, claims []APISchemaClaim) (APIOpenAPIProjection, map[string]any) {
	t.Helper()
	agg, err := AggregateAPISchemaClaims(claims)
	if err != nil {
		t.Fatal(err)
	}
	got, err := BuildAPIOpenAPI31WithClaims(in, origin, agg.Fields)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(got.Document, &doc); err != nil {
		t.Fatal(err)
	}
	return got, doc
}

// An import mapped to a non-root base path round-trips through the offline normalizer: the server URL carries the base,
// the paths stay relative, and the re-normalized document has the same operations, identities, types and requiredness.
func TestAPIOpenAPI31BasePathRoundTrip(t *testing.T) {
	mapping := APIOriginIdentity{ScheduleID: 7, Scheme: "https", Host: "api.example.test", BasePath: "/api/v2"}
	res, err := NormalizeOfflineOpenAPI(context.Background(), []byte(apiBaseSpec), DefaultOfflineOpenAPILimits(), mapping, oaPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Operations) != 3 {
		t.Fatalf("normalized %d operations", len(res.Operations))
	}
	in, claims := apiBaseImport(t, res)
	got, doc := apiBaseProject(t, in, res.Origin.ID, claims)
	if len(got.Omissions) != 0 {
		t.Fatalf("omissions %+v", got.Omissions)
	}
	if u := doc["servers"].([]any)[0].(map[string]any)["url"]; u != "https://api.example.test/api/v2" {
		t.Fatalf("server url %v", u)
	}
	var keys []string
	for k := range doc["paths"].(map[string]any) {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if strings.Join(keys, " ") != "/ /items/{itemId}" {
		t.Fatalf("paths %v", keys)
	}
	back, err := NormalizeOfflineOpenAPI(context.Background(), got.Document, DefaultOfflineOpenAPILimits(), mapping, oaPolicy())
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	want, have := apiBaseFacts(res), apiBaseFacts(back)
	if strings.Join(want, "\n") != strings.Join(have, "\n") {
		t.Fatalf("round trip differs:\n got %s\nwant %s", strings.Join(have, "\n"), strings.Join(want, "\n"))
	}
	for _, f := range []string{"GET query limit [integer] nullable=false required=false", "GET query mode [string] nullable=true required=true",
		"GET path itemId [string] nullable=false required=true", "header x-rate [integer] required=true"} {
		if !strings.Contains(strings.Join(have, "\n"), f) {
			t.Errorf("round trip lost %q", f)
		}
	}
}

// A native scan keys its observation under the root base path with the absolute request path; an import keys its
// operation under the mapped /api/v2 origin with the relative path. Each origin's document has its own operation once, at
// the path relative to its own server URL: neither is dropped, neither appears twice.
func TestAPIOpenAPI31ScanAndImportOfOneBase(t *testing.T) {
	scanOrigin, err := NewAPIOrigin(APIOriginIdentity{ScheduleID: 7, Scheme: "https", Host: "api.example.test", BasePath: "/"})
	if err != nil {
		t.Fatal(err)
	}
	mapping := APIOriginIdentity{ScheduleID: 7, Scheme: "https", Host: "api.example.test", BasePath: "/api/v2"}
	res, err := NormalizeOfflineOpenAPI(context.Background(), []byte(apiBaseSpec), DefaultOfflineOpenAPILimits(), mapping, oaPolicy())
	if err != nil {
		t.Fatal(err)
	}
	in, claims := apiBaseImport(t, res)
	scan := APIOperationIdentity{ScheduleID: 7, ServiceID: scanOrigin.ID, Method: "GET", Kind: APIObservedSafePath, SafePath: "/api/v2/items/42"}
	in.Origins = append(in.Origins, scanOrigin)
	in.Operations = append(in.Operations, APIProjectionOperation{Identity: scan, OriginID: scanOrigin.ID, SourceID: "scan-1", EvidenceID: "ev-2"})
	scanID, _ := APIOperationKey(scan)

	ops := func(doc map[string]any) []string {
		var out []string
		for p, item := range doc["paths"].(map[string]any) {
			for m, op := range item.(map[string]any) {
				out = append(out, m+" "+p+" "+op.(map[string]any)["x-artex-id"].(string)[:8])
			}
		}
		sort.Strings(out)
		return out
	}
	got, doc := apiBaseProject(t, in, res.Origin.ID, claims)
	want := []string{"delete /items/{itemId} " + oaOp(t, res, "DELETE", "/items/{itemId}").ID[:8], "get / " + oaOp(t, res, "GET", "/").ID[:8],
		"get /items/{itemId} " + oaOp(t, res, "GET", "/items/{itemId}").ID[:8]}
	if fmt.Sprint(ops(doc)) != fmt.Sprint(want) || len(got.Omissions) != 0 {
		t.Fatalf("import origin: %v omissions %+v, want %v", ops(doc), got.Omissions, want)
	}
	got, doc = apiBaseProject(t, in, scanOrigin.ID, nil)
	if u := doc["servers"].([]any)[0].(map[string]any)["url"]; u != "https://api.example.test" {
		t.Fatalf("scan server url %v", u)
	}
	if fmt.Sprint(ops(doc)) != fmt.Sprint([]string{"get /api/v2/items/42 " + scanID[:8]}) || len(got.Omissions) != 0 {
		t.Fatalf("scan origin: %v omissions %+v", ops(doc), got.Omissions)
	}
}

// Genuinely unrepresentable operations stay omitted with their reason: a declared template of a /api/v2 origin served by
// the root origin (conflicting base paths), a base path ending in a slash, and colliding templates.
func TestAPIOpenAPI31BasePathUnrepresentable(t *testing.T) {
	mk := func(base string) APIOrigin {
		o, err := NewAPIOrigin(APIOriginIdentity{ScheduleID: 7, Scheme: "https", Host: "api.example.test", BasePath: base})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	root, v2, slash := mk("/"), mk("/api/v2"), mk("/api/v3/")
	decl := func(svc, method, path string) APIOperationIdentity {
		return APIOperationIdentity{ScheduleID: 7, ServiceID: svc, Method: method, Kind: APIDeclaredTemplate, SafePath: path}
	}
	key := func(op APIOperationIdentity) string {
		k, err := APIOperationKey(op)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	conflicting := decl(v2.ID, "GET", "/items")   // relative to /api/v2, but stored under the root origin
	trailing := decl(slash.ID, "GET", "/items")   // /api/v3/ + /items would be /api/v3//items
	collideA := decl(v2.ID, "GET", "/things/{a}") // two templates of one shape
	collideB := decl(v2.ID, "GET", "/things/{b}")
	fine := decl(v2.ID, "PUT", "/items")
	in := APIProjectionInput{ScheduleID: 7, Origins: []APIOrigin{root, v2, slash}, Operations: []APIProjectionOperation{
		{Identity: conflicting, OriginID: root.ID, SourceID: "import-1", EvidenceID: "ev-1"},
		{Identity: trailing, OriginID: slash.ID, SourceID: "import-2", EvidenceID: "ev-1"},
		{Identity: collideA, OriginID: v2.ID, SourceID: "import-3", EvidenceID: "ev-1"},
		{Identity: collideB, OriginID: v2.ID, SourceID: "import-3", EvidenceID: "ev-1"},
		{Identity: fine, OriginID: v2.ID, SourceID: "import-3", EvidenceID: "ev-1"},
	}}
	for _, p := range []struct{ op, name string }{{key(collideA), "a"}, {key(collideB), "b"}} {
		in.Parameters = append(in.Parameters, APIProjectionParameter{Identity: APIParameterIdentity{ScheduleID: 7, OperationID: p.op,
			Direction: "request", Location: "path", Name: p.name}, SourceID: "import-3", EvidenceID: "ev-1"})
	}
	reasons := func(origin string) map[string]string {
		got, err := BuildAPIOpenAPI31(in, origin)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, o := range got.Omissions {
			out[o.ID] = o.Reason
		}
		return out
	}
	if got := reasons(root.ID); len(got) != 1 || got[key(conflicting)] != "conflicting_base_path" {
		t.Errorf("root origin omissions %v", got)
	}
	if got := reasons(slash.ID); len(got) != 1 || got[key(trailing)] != "unrepresentable_path_or_base" {
		t.Errorf("trailing slash origin omissions %v", got)
	}
	got := reasons(v2.ID)
	if len(got) != 2 || got[key(collideA)] != "conflicting_operation_or_template" || got[key(collideB)] != "conflicting_operation_or_template" {
		t.Errorf("v2 origin omissions %v", got)
	}
	proj, err := BuildAPIOpenAPI31(in, v2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(proj.Document), `"paths":{"/items":{"put":`) {
		t.Errorf("v2 document lost its representable operation: %s", proj.Document)
	}
}

// The root base path is unchanged by #431: this document was produced by the projection before the change.
func TestAPIOpenAPI31RootBaseGolden(t *testing.T) {
	root, err := NewAPIOrigin(APIOriginIdentity{ScheduleID: 7, Scheme: "https", Host: "api.example.test", BasePath: "/"})
	if err != nil {
		t.Fatal(err)
	}
	observed := APIOperationIdentity{ScheduleID: 7, ServiceID: root.ID, Method: "GET", Kind: APIObservedSafePath, SafePath: "/api/v2/items/42"}
	imported := APIOperationIdentity{ScheduleID: 7, ServiceID: root.ID, Method: "POST", Kind: APIDeclaredTemplate, SafePath: "/items/{itemId}"}
	opaque := APIOperationIdentity{ScheduleID: 7, ServiceID: "svc1", Method: "PUT", Kind: APIDeclaredTemplate, SafePath: "/other"}
	in := APIProjectionInput{ScheduleID: 7, Origins: []APIOrigin{root}}
	for i, op := range []APIOperationIdentity{observed, imported, opaque} {
		in.Operations = append(in.Operations, APIProjectionOperation{Identity: op, OriginID: root.ID, SourceID: fmt.Sprintf("src-%d", i), EvidenceID: "ev-1"})
	}
	impID, _ := APIOperationKey(imported)
	obsID, _ := APIOperationKey(observed)
	path := APIParameterIdentity{ScheduleID: 7, OperationID: impID, Direction: "request", Location: "path", Name: "itemId"}
	query := APIParameterIdentity{ScheduleID: 7, OperationID: impID, Direction: "request", Location: "query", Name: "limit"}
	hdr := APIParameterIdentity{ScheduleID: 7, OperationID: obsID, Direction: "response", ResponseSelector: "200", Location: "header", Name: "x-rate"}
	for _, p := range []APIParameterIdentity{path, query, hdr} {
		in.Parameters = append(in.Parameters, APIProjectionParameter{Identity: p, SourceID: "src-1", EvidenceID: "ev-1"})
	}
	pathID, _ := APIParameterKey(path)
	queryID, _ := APIParameterKey(query)
	hdrID, _ := APIParameterKey(hdr)
	claims := []APISchemaClaim{docClaim(pathID, "type", "string", "import-1", "r1", 0), docClaim(queryID, "type", "integer", "import-1", "r1", 0),
		docClaim(queryID, "requiredness", "required", "import-1", "r1", 0), obsClaim(hdrID, "type", "number", "o1", 0)}
	got, _ := apiBaseProject(t, in, root.ID, claims)
	if string(got.Document) != apiRootGolden {
		t.Fatalf("root base document changed:\n%s", got.Document)
	}
}

// #442 changed only the limitation string of this golden (operation security now comes from documented auth claims); no
// operation here has a claim, so every x-artex-authentication stays "unknown" and no security or components appear.
const apiRootGolden = `{"info":{"title":"ARTEX reconstructed API inventory","version":"inventory-1"},"openapi":"3.1.0","paths":{"/api/v2/items/42":{"get":{"operationId":"artex_4574f7cfc6a0eb2bb24d37cda5808479238e5152f1d8f280d9de3d422778be62","responses":{"200":{"description":"Response metadata in inventory","headers":{"x-rate":{"schema":{"x-artex-observed-types":["number"]},"x-artex-evidence":"ev-1","x-artex-id":"62e0625eb101f9f1d260af85afa4234f611ac3fbc48626d660fc1ce92350a5be","x-artex-requiredness":"unknown","x-artex-source":"src-1","x-artex-source-kind":"unknown"}}}},"x-artex-authentication":"unknown","x-artex-evidence":"ev-1","x-artex-id":"4574f7cfc6a0eb2bb24d37cda5808479238e5152f1d8f280d9de3d422778be62","x-artex-identity-kind":"observed_safe_path","x-artex-source":"src-0","x-artex-source-kind":"unknown"}},"/items/{itemId}":{"post":{"operationId":"artex_fc45025a69222f65c293fb32330c77255b5320ec3c45b8d04dc6cd303184a22a","parameters":[{"in":"path","name":"itemId","required":true,"schema":{"type":"string"},"x-artex-evidence":"ev-1","x-artex-id":"873c0fb79a0c6b6e26977f8873df119a8666828e135ef778c966e3c3b32d5063","x-artex-requiredness":"unknown","x-artex-source":"src-1","x-artex-source-kind":"unknown"},{"in":"query","name":"limit","required":true,"schema":{"type":"integer"},"x-artex-evidence":"ev-1","x-artex-id":"a982909dc574c87084221666741be935b7afea1da6eefe0545aaa4cd1525d9b8","x-artex-requiredness":"required","x-artex-source":"src-1","x-artex-source-kind":"unknown"}],"responses":{"default":{"description":"Response metadata not known","x-artex-placeholder":true}},"x-artex-authentication":"unknown","x-artex-evidence":"ev-1","x-artex-id":"fc45025a69222f65c293fb32330c77255b5320ec3c45b8d04dc6cd303184a22a","x-artex-identity-kind":"declared_template","x-artex-source":"src-1","x-artex-source-kind":"unknown"}},"/other":{"put":{"operationId":"artex_59c124e9f66d5503f8dd2811abb2f5d1d7974fb42b0351904300025657b7181d","responses":{"default":{"description":"Response metadata not known","x-artex-placeholder":true}},"x-artex-authentication":"unknown","x-artex-evidence":"ev-1","x-artex-id":"59c124e9f66d5503f8dd2811abb2f5d1d7974fb42b0351904300025657b7181d","x-artex-identity-kind":"declared_template","x-artex-source":"src-2","x-artex-source-kind":"unknown"}}},"servers":[{"url":"https://api.example.test","x-artex-origin-id":"77ad6c5703348231e273fcb19cc66480469e9c85ca4d043fcd730e50cfecd0e5"}],"x-artex-inventory":{"limitation":"Known identities; type, format, required, the integer bounds and the boolean keywords deprecated, readOnly, writeOnly and uniqueItems come only from documented schema claims (the latest revision of each specification source); a declared pattern, enum or default is named in x-artex-documented-constraints without its value; observed types only from x-artex-observed-types, never as type; operation security comes only from documented auth claims, under synthetic scheme names with no scopes, parameter names or URLs (x-artex-authentication is unknown without a claim); nested body schemas are inlined from the stored body paths as properties and items (no $ref), with no type, format or requiredness beyond the documented claims of each nested record; a nested property is in its parent's required list only when documented as required; a nested schema without a documented type, or standing for a record that is not stored, is an x-artex-placeholder; a nested record without a documented type, under a record that is not stored, or cut by the depth or node bound, is listed in omissions; declared responses (status, whether content is declared, description) come only from the latest revision of each specification source: a retained description is the source's own text, inert and untrusted (x-artex-description documented), a withheld or conflicting one is never invented and its response is listed in omissions with its status, and x-artex-declared-responses is unknown for a documented operation whose revision predates stored declarations.","omissions":[],"origin_id":"77ad6c5703348231e273fcb19cc66480469e9c85ca4d043fcd730e50cfecd0e5","partial":true,"reconstructed":true,"schema_projection":"identity_and_documented_claims"}}`
