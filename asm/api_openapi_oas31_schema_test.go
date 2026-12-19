package asm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// #325 M1: independent validation of the emitted OpenAPI 3.1 documents against the official OpenAPI Initiative JSON
// Schema (schema-base, which validates every Schema Object against the OAS 3.1 dialect), vendored in testdata/oas31 with
// its source and sha256 (README.md there). The validator is a test-only dependency. No network: every $ref resolves from
// the vendored files or the validator's embedded JSON Schema 2020-12 metaschemas, and the loader refuses any other URL
// (TestOAS31ValidatorRefusesRemoteRefs). The importer round trips elsewhere are not independent; this is. Synthetic data
// only. server/asm_api_inventory_openapi_schema_test.go validates the documents the HTTP export answers.

const oas31SchemaBaseID = "https://spec.openapis.org/oas/3.1/schema-base/2026-11-05"

// oas31Vendored are the vendored schema files, each served under its $id. The sha256 is the README's.
var oas31Vendored = []struct{ file, id, sha256 string }{
	{"schema-base-2026-11-05.json", oas31SchemaBaseID, "1256f323406523ca05f00f873c2d6425147c0e9e62905b2afd373756cd885228"},
	{"schema-2026-11-05.json", "https://spec.openapis.org/oas/3.1/schema/2026-11-05", "4751a7777357b26b09a9a61b9addd08081de2e65cf80d3ae0df2b4cd931b2d7b"},
	{"dialect-2024-11-10.json", "https://spec.openapis.org/oas/3.1/dialect/2024-11-10", "647f32dfff64949d5020a28ecd1af4ffeffb1e9c695f861a52255a8004e07460"},
	{"meta-2024-11-10.json", "https://spec.openapis.org/oas/3.1/meta/2024-11-10", "80706a9a404affedbf84ac4dc1328c9ce0d2a00804cdfc4d95c0ddd0053121dd"},
}

// oas31RefusingLoader is the only URL loader of the compiler: it records every URL asked for and refuses it. The
// vendored files are added as resources and the 2020-12 metaschemas are embedded in the validator, so neither reaches it.
type oas31RefusingLoader struct {
	mu    sync.Mutex
	asked []string
}

func (l *oas31RefusingLoader) Load(url string) (any, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.asked = append(l.asked, url)
	return nil, errors.New("offline test: remote $ref refused")
}

func (l *oas31RefusingLoader) urls() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.asked...)
}

// oas31Compiler is a compiler holding the vendored files (their sha256 checked) and the refusing loader.
func oas31Compiler(t *testing.T) (*jsonschema.Compiler, *oas31RefusingLoader) {
	t.Helper()
	c := jsonschema.NewCompiler()
	l := &oas31RefusingLoader{}
	c.UseLoader(l)
	for _, v := range oas31Vendored {
		b, err := os.ReadFile(filepath.Join("testdata", "oas31", v.file))
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != v.sha256 {
			t.Fatalf("%s: sha256 %x, want %s (the vendored schema changed)", v.file, sum, v.sha256)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource(v.id, doc); err != nil {
			t.Fatal(err)
		}
	}
	return c, l
}

// oas31Schema compiles schema-base; it must need no URL outside the vendored and embedded documents.
func oas31Schema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c, l := oas31Compiler(t)
	sch, err := c.Compile(oas31SchemaBaseID)
	if err != nil {
		t.Fatalf("compile the vendored OAS 3.1 schema: %v", err)
	}
	if asked := l.urls(); len(asked) != 0 {
		t.Fatalf("compiling the vendored schema asked the loader for %v", asked)
	}
	return sch
}

func oas31Validate(t *testing.T, sch *jsonschema.Schema, doc []byte) error {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		t.Fatalf("the document is not JSON: %v", err)
	}
	return sch.Validate(inst)
}

// oas31ErrorLocations are the JSON pointers of the instance locations of the leaf validation errors.
func oas31ErrorLocations(err error) []string {
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return nil
	}
	seen := map[string]bool{}
	var walk func(*jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			var b strings.Builder
			for _, tok := range e.InstanceLocation {
				b.WriteString("/" + strings.ReplaceAll(strings.ReplaceAll(tok, "~", "~0"), "/", "~1"))
			}
			seen[b.String()] = true
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// oas31At follows keys (object members, or decimal indexes of arrays) from the document root.
func oas31At(t *testing.T, doc map[string]any, keys ...string) any {
	t.Helper()
	var cur any = doc
	for _, k := range keys {
		switch x := cur.(type) {
		case map[string]any:
			v, ok := x[k]
			if !ok {
				t.Fatalf("no %q under %v", k, keys)
			}
			cur = v
		case []any:
			var i int
			if _, err := fmt.Sscanf(k, "%d", &i); err != nil || i < 0 || i >= len(x) {
				t.Fatalf("no index %q under %v", k, keys)
			}
			cur = x[i]
		default:
			t.Fatalf("%q under %v is not a container", k, keys)
		}
	}
	return cur
}

// oas31Omitted reports whether the projection lists id with reason.
func oas31Omitted(p APIOpenAPIProjection, id, reason string) bool {
	for _, o := range p.Omissions {
		if o.ID == id && o.Reason == reason {
			return true
		}
	}
	return false
}

type oas31Case struct {
	name string
	// build returns the emitted document; check asserts what the case is there for, so a document that lost its feature
	// cannot validate vacuously.
	build func(t *testing.T) (APIOpenAPIProjection, map[string]any)
	check func(t *testing.T, p APIOpenAPIProjection, doc map[string]any)
	// expectFail is an export defect found by this validation and not fixed here: the issue that tracks it and the
	// instance location the schema must reject. The row fails when the document validates (the defect is gone: turn it
	// into a passing row) or is rejected anywhere else.
	expectFail *oas31ExpectedFailure
}

type oas31ExpectedFailure struct {
	issue     string
	locations []string
}

func oas31NestedFixtureCase(t *testing.T, bounds apiOpenAPINestedBounds) (*apiNestedFixture, APIOpenAPIProjection, map[string]any, map[string]string) {
	f, get, post := newAPINestedFixture(t)
	ids := map[string]string{
		"req":  f.body(post, "request", ""),
		"name": f.body(post, "request", "", prop("name")),
		"tags": f.body(post, "request", "", prop("tags")),
		"tag":  f.body(post, "request", "", prop("tags"), item()),
		"opt":  f.body(post, "request", "", prop("opt")),
		"resp": f.body(get, "response", "200"),
		"list": f.body(get, "response", "200", prop("items")),
		"elem": f.body(get, "response", "200", prop("items"), item()),
		"id":   f.body(get, "response", "200", prop("items"), item(), prop("id")),
		"meta": f.body(get, "response", "200", prop("items"), item(), prop("meta")),
		"deep": f.body(get, "response", "200", prop("items"), item(), prop("meta"), prop("deep")),
	}
	f.doc(ids["req"], APISchemaKindType, "object", APISchemaKindRequiredness, APISchemaRequired)
	f.doc(ids["name"], APISchemaKindType, "string", APISchemaKindRequiredness, APISchemaRequired, APISchemaKindFormat, "email",
		APISchemaKindConstraint, "min_length=1", APISchemaKindConstraint, "max_length=64", APISchemaKindConstraint, "has_pattern")
	f.doc(ids["tags"], APISchemaKindType, "array", APISchemaKindConstraint, "max_items=5", APISchemaKindConstraint, "min_items=0",
		APISchemaKindConstraint, "unique_items")
	f.doc(ids["tag"], APISchemaKindType, "string", APISchemaKindConstraint, "has_enum")
	f.doc(ids["opt"], APISchemaKindType, "integer", APISchemaKindRequiredness, APISchemaOptional, APISchemaKindConstraint, "nullable",
		APISchemaKindConstraint, "minimum=-3", APISchemaKindConstraint, "exclusive_maximum=100", APISchemaKindConstraint, "multiple_of=3",
		APISchemaKindConstraint, "deprecated", APISchemaKindConstraint, "has_default")
	f.doc(ids["resp"], APISchemaKindType, "object")
	f.doc(ids["list"], APISchemaKindType, "array", APISchemaKindRequiredness, APISchemaRequired)
	f.doc(ids["elem"], APISchemaKindType, "object", APISchemaKindConstraint, "max_properties=10", APISchemaKindConstraint, "read_only")
	f.doc(ids["id"], APISchemaKindType, "integer", APISchemaKindRequiredness, APISchemaRequired)
	f.doc(ids["meta"], APISchemaKindType, "object", APISchemaKindConstraint, "write_only")
	f.doc(ids["deep"], APISchemaKindType, "boolean")
	f.claims = append(f.claims, obsClaim(ids["id"], APISchemaKindType, "number", "o1", 0))
	p, doc := f.project(bounds)
	return f, p, doc, ids
}

func oas31Cases() []oas31Case {
	respSchema := []string{"paths", "/items", "get", "responses", "200", "content", "application/json", "schema"}
	var nestedIDs map[string]string
	return []oas31Case{{
		name: "basic observed inventory",
		build: func(t *testing.T) (APIOpenAPIProjection, map[string]any) {
			in, _ := apiGraphFixture(t)
			p, err := BuildAPIOpenAPI31(in, in.Origins[0].ID)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(p.Document, &doc); err != nil {
				t.Fatal(err)
			}
			return p, doc
		},
		check: func(t *testing.T, _ APIOpenAPIProjection, doc map[string]any) {
			if len(oas31At(t, doc, "paths", "/items").(map[string]any)) != 2 {
				t.Errorf("paths %v", doc["paths"])
			}
			if oas31At(t, doc, "paths", "/items", "post", "x-artex-authentication") != "unknown" {
				t.Error("an operation without a claim is not unknown")
			}
		},
	}, {
		name: "basic imported inventory with a path template, query parameters and a response header",
		build: func(t *testing.T) (APIOpenAPIProjection, map[string]any) {
			mapping := APIOriginIdentity{ScheduleID: 7, Scheme: "https", Host: "api.example.test", BasePath: "/api/v2"}
			res, err := NormalizeOfflineOpenAPI(context.Background(), []byte(apiBaseSpec), DefaultOfflineOpenAPILimits(), mapping, oaPolicy())
			if err != nil {
				t.Fatal(err)
			}
			in, claims := apiBaseImport(t, res)
			return apiBaseProject(t, in, res.Origin.ID, claims)
		},
		check: func(t *testing.T, p APIOpenAPIProjection, doc map[string]any) {
			params := oas31At(t, doc, "paths", "/items/{itemId}", "get", "parameters").([]any)
			path := 0
			for _, x := range params {
				if m := x.(map[string]any); m["in"] == "path" {
					path++
					if m["required"] != true {
						t.Errorf("path parameter %v", m)
					}
				}
			}
			if path != 1 || len(params) != 3 || len(p.Omissions) != 0 {
				t.Errorf("parameters %v, omissions %v", params, p.Omissions)
			}
			if oas31At(t, doc, "paths", "/items/{itemId}", "get", "responses", "200", "headers", "x-rate", "required") != true {
				t.Error("documented response header requiredness lost")
			}
		},
	}, {
		name: "nested request and response body schemas (#511) with every claim keyword",
		build: func(t *testing.T) (APIOpenAPIProjection, map[string]any) {
			_, p, doc, ids := oas31NestedFixtureCase(t, apiOpenAPIDefaultNestedBounds())
			nestedIDs = ids
			return p, doc
		},
		check: func(t *testing.T, p APIOpenAPIProjection, doc map[string]any) {
			if len(p.Omissions) != 0 {
				t.Errorf("omissions %v", p.Omissions)
			}
			deep := oas31At(t, doc, append(respSchema, "properties", "items", "items", "properties", "meta", "properties", "deep")...).(map[string]any)
			if deep["type"] != "boolean" || deep["x-artex-id"] != nestedIDs["deep"] {
				t.Errorf("deepest nested schema %v", deep)
			}
			opt := oas31At(t, doc, "paths", "/items", "post", "requestBody", "content", "application/json", "schema", "properties", "opt").(map[string]any)
			for _, k := range []string{"minimum", "exclusiveMaximum", "multipleOf", "deprecated", "x-artex-documented-constraints"} {
				if _, ok := opt[k]; !ok {
					t.Errorf("nested schema lacks %s: %v", k, opt)
				}
			}
		},
	}, {
		name: "nested imported bodies with hostile property names",
		build: func(t *testing.T) (APIOpenAPIProjection, map[string]any) {
			mapping := APIOriginIdentity{ScheduleID: 7, Scheme: "https", Host: "api.example.test", BasePath: "/api/v2"}
			res, err := NormalizeOfflineOpenAPI(context.Background(), []byte(apiNestedSpec), DefaultOfflineOpenAPILimits(), mapping, oaPolicy())
			if err != nil {
				t.Fatal(err)
			}
			in, claims := apiBaseImport(t, res)
			apiNestedImport(t, res, &in, &claims)
			return apiBaseProject(t, in, res.Origin.ID, claims)
		},
		check: func(t *testing.T, _ APIOpenAPIProjection, doc map[string]any) {
			props := oas31At(t, doc, "paths", "/items", "post", "requestBody", "content", "application/json", "schema", "properties").(map[string]any)
			if _, ok := props["$ref"]; !ok {
				t.Errorf("property $ref lost: %v", props)
			}
		},
	}, {
		name: "nested omissions: unknown type, conflict, parent not stored (#512)",
		build: func(t *testing.T) (APIOpenAPIProjection, map[string]any) {
			f, get, post := newAPINestedFixture(t)
			root := f.body(get, "response", "200")
			leaf := f.body(get, "response", "200", prop("leaf"))
			clash := f.body(get, "response", "200", prop("clash"))
			orphan := f.body(get, "response", "200", prop("gone"), item())
			f.doc(root, APISchemaKindType, "object")
			f.doc(orphan, APISchemaKindType, "string")
			f.claims = append(f.claims, obsClaim(leaf, APISchemaKindType, "string", "o1", 0),
				docClaim(clash, APISchemaKindType, "string", "spec-a", "a1", 0), docClaim(clash, APISchemaKindType, "integer", "spec-b", "b1", 0))
			child := f.body(post, "request", "", prop("x"))
			f.doc(child, APISchemaKindType, "string", APISchemaKindRequiredness, APISchemaRequired)
			return f.project(apiOpenAPIDefaultNestedBounds())
		},
		check: func(t *testing.T, p APIOpenAPIProjection, doc map[string]any) {
			reasons := map[string]int{}
			for _, o := range p.Omissions {
				reasons[o.Reason]++
			}
			if reasons["nested_schema_type_unknown"] != 2 || reasons["nested_schema_parent_not_stored"] != 2 {
				t.Errorf("omissions %v", p.Omissions)
			}
			if oas31At(t, doc, "paths", "/items", "post", "requestBody", "content", "application/json", "schema", "x-artex-record") != "not_stored" {
				t.Error("the placeholder root is not marked")
			}
		},
	}, {
		name: "nested depth cut (#512)",
		build: func(t *testing.T) (APIOpenAPIProjection, map[string]any) {
			_, p, doc, ids := oas31NestedFixtureCase(t, apiOpenAPINestedBounds{depth: 1, nodes: 100})
			nestedIDs = ids
			return p, doc
		},
		check: func(t *testing.T, p APIOpenAPIProjection, doc map[string]any) {
			if !oas31Omitted(p, nestedIDs["elem"], "nested_schema_depth_bound") || !oas31Omitted(p, nestedIDs["deep"], "nested_schema_depth_bound") {
				t.Errorf("omissions %v", p.Omissions)
			}
			cut := oas31At(t, doc, append(respSchema, "properties", "items", "x-artex-nested-cut")...)
			if fmt.Sprint(cut) != "[nested_schema_depth_bound]" {
				t.Errorf("cut marker %v", cut)
			}
		},
	}, {
		name: "nested node cut (#512)",
		build: func(t *testing.T) (APIOpenAPIProjection, map[string]any) {
			_, p, doc, ids := oas31NestedFixtureCase(t, apiOpenAPINestedBounds{depth: 64, nodes: 3})
			nestedIDs = ids
			return p, doc
		},
		check: func(t *testing.T, p APIOpenAPIProjection, _ map[string]any) {
			n := 0
			for _, o := range p.Omissions {
				if o.Reason == "nested_schema_node_bound" {
					n++
				}
			}
			if n == 0 || !strings.Contains(string(p.Document), `"x-artex-nested-cut":["nested_schema_node_bound"]`) {
				t.Errorf("no node cut: %v", p.Omissions)
			}
		},
	}, {
		name: "nested body at the default depth bound and one past it",
		build: func(t *testing.T) (APIOpenAPIProjection, map[string]any) {
			bound := apiOpenAPIDefaultNestedBounds().depth
			f, get, _ := newAPINestedFixture(t)
			path := []APIPathSegment{}
			var last string
			for i := 0; i <= bound+1; i++ {
				last = f.body(get, "response", "200", path...)
				f.doc(last, APISchemaKindType, "object", APISchemaKindRequiredness, APISchemaRequired)
				path = append(path, prop(fmt.Sprintf("p%d", i)))
			}
			f.doc(last, APISchemaKindConstraint, "nullable")
			nestedIDs = map[string]string{"last": last}
			return f.project(apiOpenAPIDefaultNestedBounds())
		},
		check: func(t *testing.T, p APIOpenAPIProjection, _ map[string]any) {
			if fmt.Sprint(p.Omissions) != fmt.Sprint([]APIProjectionOmission{{ID: nestedIDs["last"], Reason: "nested_schema_depth_bound"}}) {
				t.Errorf("omissions %v", p.Omissions)
			}
		},
	}, {
		name: "authentication documented, none, conflict and unknown (#442)",
		build: func(t *testing.T) (APIOpenAPIProjection, map[string]any) {
			r := oaNorm(t, oaAuthDoc)
			o := r.Origin
			in := APIProjectionInput{ScheduleID: o.ScheduleID, Origins: []APIOrigin{o}}
			auth := map[string]APIOperationAuth{}
			for _, op := range r.Operations {
				ident := APIOperationIdentity{ScheduleID: o.ScheduleID, ServiceID: o.ID, Method: op.Method, Kind: APIDeclaredTemplate, SafePath: op.Path}
				in.Operations = append(in.Operations, APIProjectionOperation{Identity: ident, OriginID: o.ID, SourceID: "import-1", EvidenceID: "ev-1"})
				switch {
				case op.Path == "/combined":
					auth[op.ID] = APIOperationAuth{Conflict: true}
				case op.Auth != nil && op.Auth.Status == OfflineOpenAPIComplete:
					auth[op.ID] = APIOperationAuth{Tokens: op.Auth.Tokens}
				}
			}
			p, err := BuildAPIOpenAPI31WithAuth(in, o.ID, nil, auth)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(p.Document, &doc); err != nil {
				t.Fatal(err)
			}
			return p, doc
		},
		check: func(t *testing.T, _ APIOpenAPIProjection, doc map[string]any) {
			want := map[string]string{"/each": "documented", "/none": "documented", "/combined": "conflict", "/unknown": "unknown"}
			for path, a := range want {
				if got := oas31At(t, doc, "paths", path, "get", "x-artex-authentication"); got != a {
					t.Errorf("%s authentication %v, want %s", path, got, a)
				}
			}
			if n := len(oas31At(t, doc, "components", "securitySchemes").(map[string]any)); n != 9 {
				t.Errorf("%d security schemes, want 9", n)
			}
		},
	}, {
		// #530 (found by this validation, #325 M1): a bound outside its JSON Schema range (a negative length or count, a
		// multipleOf not above 0) is not a valid claim. The aggregation refuses it, and a reader of stored claims withholds
		// every claim of its parameter (server apiWithholdInvalidClaims, mirrored here), so the export never emits it; a
		// sibling with in-range edges (0 for a length, 1 for multipleOf) keeps its keywords.
		name: "a bound outside its JSON Schema range is withheld, its valid sibling exported",
		build: func(t *testing.T) (APIOpenAPIProjection, map[string]any) {
			f, get, _ := newAPINestedFixture(t)
			root := f.body(get, "response", "200")
			bad, good := f.body(get, "response", "200", prop("bad")), f.body(get, "response", "200", prop("good"))
			f.doc(root, APISchemaKindType, "object")
			f.doc(bad, APISchemaKindType, "string", APISchemaKindConstraint, "min_length=-1", APISchemaKindConstraint, "multiple_of=0")
			f.doc(good, APISchemaKindType, "string", APISchemaKindConstraint, "min_length=0", APISchemaKindConstraint, "max_length=0",
				APISchemaKindConstraint, "multiple_of=1", APISchemaKindConstraint, "min_items=0")
			if _, err := AggregateAPISchemaClaims(f.claims); err == nil {
				t.Fatal("the aggregation accepted out-of-range bounds")
			}
			withheld := map[string]bool{}
			for _, c := range f.claims {
				if !ValidAPISchemaClaim(c) {
					withheld[c.ParameterID] = true
				}
			}
			if len(withheld) != 1 || !withheld[bad] {
				t.Fatalf("withheld parameters %v, want only %s", withheld, bad)
			}
			kept := f.claims[:0]
			for _, c := range f.claims {
				if !withheld[c.ParameterID] {
					kept = append(kept, c)
				}
			}
			f.claims = kept
			return f.project(apiOpenAPIDefaultNestedBounds())
		},
		check: func(t *testing.T, _ APIOpenAPIProjection, doc map[string]any) {
			props := oas31At(t, doc, append(respSchema, "properties")...).(map[string]any)
			bad, good := props["bad"].(map[string]any), props["good"].(map[string]any)
			for _, k := range []string{"type", "minLength", "multipleOf"} {
				if _, has := bad[k]; has {
					t.Errorf("the withheld field kept %s: %v", k, bad)
				}
			}
			if fmt.Sprint(good["minLength"], good["maxLength"], good["multipleOf"], good["minItems"]) != "0 0 1 0" {
				t.Errorf("the valid sibling %v", good)
			}
		},
	}}
}

// Every emitted document of the cases is valid OpenAPI 3.1 by the official schema, Schema Objects included, unless the
// row records a known export defect.
func TestAPIOpenAPI31DocumentsValidateAgainstOAS31Schema(t *testing.T) {
	sch := oas31Schema(t)
	for _, c := range oas31Cases() {
		t.Run(c.name, func(t *testing.T) {
			p, doc := c.build(t)
			c.check(t, p, doc)
			err := oas31Validate(t, sch, p.Document)
			switch {
			case c.expectFail == nil && err != nil:
				t.Fatalf("the emitted document is not valid OpenAPI 3.1 (locations %v): %v\n%s", oas31ErrorLocations(err), err, p.Document)
			case c.expectFail != nil && err == nil:
				t.Fatalf("expected failure (%s) now validates: the defect is gone, make this a passing row", c.expectFail.issue)
			case c.expectFail != nil:
				if got := oas31ErrorLocations(err); !reflect.DeepEqual(got, c.expectFail.locations) {
					t.Fatalf("expected failure (%s) at %v, rejected at %v: %v", c.expectFail.issue, c.expectFail.locations, got, err)
				}
			}
		})
	}
}

// Known-invalid documents, each a real emitted document with one change, are rejected at the changed location: the
// validator rejects, and it validates the nested Schema Objects through the OAS dialect, not only the document frame.
func TestOAS31ValidatorRejectsInvalidDocuments(t *testing.T) {
	sch := oas31Schema(t)
	respSchema := []string{"paths", "/items", "get", "responses", "200", "content", "application/json", "schema"}
	for _, c := range []struct {
		name   string
		mutate func(t *testing.T, doc map[string]any)
		want   string
	}{
		{"info without title", func(t *testing.T, doc map[string]any) {
			delete(oas31At(t, doc, "info").(map[string]any), "title")
		}, "/info"},
		{"an OpenAPI 3.0 version", func(t *testing.T, doc map[string]any) { doc["openapi"] = "3.0.3" }, "/openapi"},
		{"a path parameter not required", func(t *testing.T, doc map[string]any) {
			op := oas31At(t, doc, "paths", "/items", "get").(map[string]any)
			op["parameters"] = []any{map[string]any{"name": "id", "in": "path", "schema": map[string]any{}}}
		}, "/paths/~1items/get/parameters/0"},
		{"a nested schema type that is not a JSON Schema type", func(t *testing.T, doc map[string]any) {
			oas31At(t, doc, append(respSchema, "properties", "items", "items", "properties", "id")...).(map[string]any)["type"] = "int"
		}, "/paths/~1items/get/responses/200/content/application~1json/schema/properties/items/items/properties/id/type"},
		{"nested properties that are not an object", func(t *testing.T, doc map[string]any) {
			oas31At(t, doc, append(respSchema, "properties", "items", "items")...).(map[string]any)["properties"] = []any{}
		}, "/paths/~1items/get/responses/200/content/application~1json/schema/properties/items/items/properties"},
		{"a nested required list that is not a string array", func(t *testing.T, doc map[string]any) {
			oas31At(t, doc, append(respSchema, "properties", "items", "items")...).(map[string]any)["required"] = []any{1.0}
		}, "/paths/~1items/get/responses/200/content/application~1json/schema/properties/items/items/required/0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, p, _, _ := oas31NestedFixtureCase(t, apiOpenAPIDefaultNestedBounds())
			if err := oas31Validate(t, sch, p.Document); err != nil {
				t.Fatalf("the unchanged document is invalid: %v", err)
			}
			var doc map[string]any
			if err := json.Unmarshal(p.Document, &doc); err != nil {
				t.Fatal(err)
			}
			c.mutate(t, doc)
			bad, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			err = oas31Validate(t, sch, bad)
			if err == nil {
				t.Fatal("the invalid document validated")
			}
			locs := oas31ErrorLocations(err)
			found := false
			for _, l := range locs {
				found = found || l == c.want
			}
			if !found {
				t.Fatalf("rejected at %v, want %s: %v", locs, c.want, err)
			}
		})
	}
}

// The loader refuses every URL outside the vendored and embedded documents: a $ref to an OpenAPI schema version that is
// not vendored, or to a json-schema.org document the validator does not embed, fails to compile, and the refusal is the
// only thing that happened to it (no fetch).
func TestOAS31ValidatorRefusesRemoteRefs(t *testing.T) {
	for _, ref := range []string{
		"https://spec.openapis.org/oas/3.1/schema/2022-10-07",
		"https://json-schema.org/draft/2099-01/schema",
		"http://127.0.0.1:1/schema.json",
	} {
		c, l := oas31Compiler(t)
		id := "urn:artex:test:remote"
		if err := c.AddResource(id, map[string]any{"$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": ref}); err != nil {
			t.Fatal(err)
		}
		_, err := c.Compile(id)
		var le *jsonschema.LoadURLError
		if !errors.As(err, &le) || le.URL != ref || !strings.Contains(err.Error(), "remote $ref refused") {
			t.Errorf("$ref %s: compile error %v, want the loader's refusal", ref, err)
		}
		if got := l.urls(); !reflect.DeepEqual(got, []string{ref}) {
			t.Errorf("$ref %s: the loader was asked for %v", ref, got)
		}
	}
	// The vendored schema itself needs no loader at all (oas31Schema fails otherwise).
	oas31Schema(t)
}
