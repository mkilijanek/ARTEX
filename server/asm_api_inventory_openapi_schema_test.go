package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/mkilijanek/artex/asm"
)

// #325 M1: the OpenAPI 3.1 documents the HTTP export answers (GET .../api-inventory/openapi.json, apiInvOpenAPIExport)
// validate against the official OpenAPI Initiative JSON Schema, vendored in asm/testdata/oas31 (README.md there: source,
// version, sha256). This is the export path end to end: stored revisions and claims, the withholding of invalid claims
// and the export context (export_omissions) included. The projection's own cases (nested cuts by small bounds, every auth
// token, the refusal of remote $refs) are asm/api_openapi_oas31_schema_test.go's. No network: the loader refuses every
// URL, and the vendored files and the validator's embedded 2020-12 metaschemas need none. Synthetic data only; the DB
// test needs ARTEX_PG_DSN.

const apiOAS31SchemaBaseID = "https://spec.openapis.org/oas/3.1/schema-base/2026-11-05"

var apiOAS31Vendored = []struct{ file, id, sha256 string }{
	{"schema-base-2026-11-05.json", apiOAS31SchemaBaseID, "1256f323406523ca05f00f873c2d6425147c0e9e62905b2afd373756cd885228"},
	{"schema-2026-11-05.json", "https://spec.openapis.org/oas/3.1/schema/2026-11-05", "4751a7777357b26b09a9a61b9addd08081de2e65cf80d3ae0df2b4cd931b2d7b"},
	{"dialect-2024-11-10.json", "https://spec.openapis.org/oas/3.1/dialect/2024-11-10", "647f32dfff64949d5020a28ecd1af4ffeffb1e9c695f861a52255a8004e07460"},
	{"meta-2024-11-10.json", "https://spec.openapis.org/oas/3.1/meta/2024-11-10", "80706a9a404affedbf84ac4dc1328c9ce0d2a00804cdfc4d95c0ddd0053121dd"},
}

type apiOAS31RefusingLoader struct {
	mu    sync.Mutex
	asked []string
}

func (l *apiOAS31RefusingLoader) Load(url string) (any, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.asked = append(l.asked, url)
	return nil, errors.New("offline test: remote $ref refused")
}

// apiOAS31Schema compiles the vendored schema-base (sha256 checked) with a loader that refuses every URL; compiling it
// must not ask for any.
func apiOAS31Schema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	l := &apiOAS31RefusingLoader{}
	c.UseLoader(l)
	for _, v := range apiOAS31Vendored {
		b, err := os.ReadFile(filepath.Join("..", "asm", "testdata", "oas31", v.file))
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != v.sha256 {
			t.Fatalf("%s: sha256 %x, want %s", v.file, sum, v.sha256)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource(v.id, doc); err != nil {
			t.Fatal(err)
		}
	}
	sch, err := c.Compile(apiOAS31SchemaBaseID)
	if err != nil {
		t.Fatal(err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.asked) != 0 {
		t.Fatalf("compiling the vendored schema asked the loader for %v", l.asked)
	}
	return sch
}

// apiOAS31Check validates an export body and returns the sorted JSON pointers of the leaf error locations (nil when
// valid).
func apiOAS31Check(t *testing.T, sch *jsonschema.Schema, body []byte) ([]string, error) {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("the export is not JSON: %v", err)
	}
	err = sch.Validate(inst)
	var ve *jsonschema.ValidationError
	if err != nil && !errors.As(err, &ve) {
		t.Fatalf("validation did not run: %v", err)
	}
	if ve == nil {
		return nil, nil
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
	locs := make([]string, 0, len(seen))
	for p := range seen {
		locs = append(locs, p)
	}
	sort.Strings(locs)
	return locs, err
}

// apiOAS31Doc has a path template, query parameters, nested request and response bodies, and one operation with a
// documented security requirement next to one without.
const apiOAS31Doc = `{"openapi":"3.1.0","info":{"title":"t","version":"1"},
 "components":{"securitySchemes":{"bearer":{"type":"http","scheme":"bearer"}}},
 "paths":{"/things/{thingId}":{
  "parameters":[{"name":"thingId","in":"path","required":true,"schema":{"type":"string"}}],
  "get":{"security":[{"bearer":[]}],
   "parameters":[{"name":"q","in":"query","required":true,"schema":{"type":"string"}},{"name":"ok","in":"query","schema":{"type":"integer","minimum":1}}],
   "responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"type":"object","required":["items"],
    "properties":{"items":{"type":"array","maxItems":50,"items":{"type":"object","properties":{"id":{"type":"integer"},
     "meta":{"type":"object","properties":{"deep":{"type":["boolean","null"]}}}}}}}}}}}}},
  "put":{"requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","required":["name"],
    "properties":{"name":{"type":"string","maxLength":10},"tags":{"type":"array","items":{"type":"string"}}}}}}},
   "responses":{"204":{"description":"done"}}}}}}`

func TestASMAPIInventoryOpenAPIExportValidatesAgainstOAS31Schema(t *testing.T) {
	sch := apiOAS31Schema(t)
	f := newAPIInvFixture(t)
	pg, ctx, sid := f.s.m.pg, context.Background(), f.e

	export := func(t *testing.T, path string) (map[string]any, []byte) {
		t.Helper()
		w := f.get(t, path)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, w.Code, w.Body)
		}
		var doc map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		return doc, w.Body.Bytes()
	}
	valid := func(t *testing.T, body []byte) {
		t.Helper()
		if locs, err := apiOAS31Check(t, sch, body); err != nil {
			t.Fatalf("the export is not valid OpenAPI 3.1 (locations %v): %v\n%s", locs, err, body)
		}
	}

	// A basic inventory: specification and observation revisions, a later revision without one operation, an operation
	// without an origin left out of the document and named in export_omissions.
	t.Run("basic inventory", func(t *testing.T) {
		doc, body := export(t, f.base(f.a)+"/openapi.json")
		inv := doc["x-artex-inventory"].(map[string]any)
		if len(doc["paths"].(map[string]any)) != 7 || len(inv["export_omissions"].([]any)) != 5 { // four records left out and the #324 notice
			t.Fatalf("document %s", body)
		}
		valid(t, body)
		// A selected operation's document.
		_, body = export(t, f.base(f.a)+"/openapi.json?operation="+f.aOps[0])
		valid(t, body)
	})

	// An imported specification with a path template, nested bodies (#511), documented and unknown authentication (#442),
	// and a parameter with corrupt stored claims, withheld and listed (#512).
	mapping := asm.APIOriginIdentity{ScheduleID: sid, Scheme: "https", Host: "www.asm-t.example", BasePath: "/"}
	res, err := asm.NormalizeOfflineOpenAPI(ctx, []byte(apiOAS31Doc), asm.DefaultOfflineOpenAPILimits(), mapping,
		asm.OfflineOpenAPIPolicy{ApprovePath: asmImportPathPolicy, ApproveName: asmAPIFieldPolicy})
	if err != nil {
		t.Fatal(err)
	}
	in, err := asmImportRevision(res, mapping, strings.Repeat("d", 64), time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.IngestAPIRevision(ctx, in); err != nil {
		t.Fatal(err)
	}
	var bad, good string
	for _, p := range in.Parameters {
		id, err := asm.APIParameterKey(p.Identity)
		if err != nil {
			t.Fatal(err)
		}
		switch p.Identity.Name {
		case "q":
			bad = id
		case "ok":
			good = id
		}
	}
	if bad == "" || good == "" {
		t.Fatal("fixture parameters missing")
	}
	insertClaim := func(t *testing.T, param, kind, value string) {
		t.Helper()
		if _, err := pg.ExecContext(ctx, `INSERT INTO asm_api_schema_claims (schedule_id, source_id, revision_id, parameter_id, fact_kind,
  claim_kind, claim_value, confidence, observed_at) VALUES ($1, $2, $3, $4, 'documented', $5, $6, 'medium', $7)`,
			sid, in.SourceID, in.RevisionID, param, kind, value, in.ObservedAt); err != nil {
			t.Fatal(err)
		}
	}
	for _, kind := range []string{"type", "format"} {
		insertClaim(t, bad, kind, apiInvalidValue)
	}
	org, err := asm.NewAPIOrigin(mapping)
	if err != nil {
		t.Fatal(err)
	}
	path := f.base(sid) + "/openapi.json?origin=" + org.ID
	item := "/things/{thingId}"
	var okIndex string

	t.Run("nested bodies, authentication and a withheld corrupt claim", func(t *testing.T) {
		doc, body := export(t, path)
		if strings.Contains(string(body), apiInvalidValue) {
			t.Fatal("the corrupt value reached the export")
		}
		ops := doc["paths"].(map[string]any)[item].(map[string]any)
		get, put := ops["get"].(map[string]any), ops["put"].(map[string]any)
		if get["x-artex-authentication"] != "documented" || len(get["security"].([]any)) != 1 || put["x-artex-authentication"] != "unknown" || put["security"] != nil {
			t.Errorf("authentication get %v %v, put %v %v", get["x-artex-authentication"], get["security"], put["x-artex-authentication"], put["security"])
		}
		deep := get["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)["properties"].(map[string]any)["items"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)["meta"].(map[string]any)["properties"].(map[string]any)["deep"].(map[string]any)
		if !reflect.DeepEqual(deep["type"], []any{"boolean", "null"}) {
			t.Errorf("the nested response schema %v", deep)
		}
		if _, ok := put["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)["properties"].(map[string]any)["tags"]; !ok {
			t.Error("the nested request schema lost a property")
		}
		withheld := false
		for _, o := range doc["x-artex-inventory"].(map[string]any)["export_omissions"].([]any) {
			m := o.(map[string]any)
			withheld = withheld || (m["entity"] == "parameter_schema" && m["id"] == bad && m["reason"] == "schema_claim_invalid")
		}
		if !withheld {
			t.Errorf("export omissions %v", doc["x-artex-inventory"].(map[string]any)["export_omissions"])
		}
		for i, p := range get["parameters"].([]any) {
			m := p.(map[string]any)
			switch m["name"] {
			case "q":
				if s, _ := json.Marshal(m["schema"]); string(s) != "{}" || m["x-artex-requiredness"] != "unknown" {
					t.Errorf("the withheld parameter %v", m)
				}
			case "ok":
				okIndex = strconv.Itoa(i)
			}
		}
		valid(t, body)
	})

	// #530 (found by this validation, #325 M1 finding, #512 class): a stored bound outside its JSON Schema range (a
	// negative minLength, a multipleOf of 0) is not a valid claim (asm.ValidAPISchemaClaim, the importer's own rule), so
	// the export withholds its parameter and lists it, as for any corrupt claim (#517/#520); the siblings keep their
	// schemas and the document is valid OpenAPI 3.1.
	t.Run("a stored bound outside its JSON Schema range is withheld", func(t *testing.T) {
		if okIndex == "" {
			t.Fatal("the previous step did not find parameter ok")
		}
		insertClaim(t, good, "constraint", "min_length=-1")
		insertClaim(t, good, "constraint", "multiple_of=0")
		doc, body := export(t, path)
		withheld := map[string]bool{}
		for _, o := range doc["x-artex-inventory"].(map[string]any)["export_omissions"].([]any) {
			m := o.(map[string]any)
			if m["entity"] == "parameter_schema" && m["reason"] == "schema_claim_invalid" {
				withheld[m["id"].(string)] = true
			}
		}
		if !withheld[good] || !withheld[bad] || len(withheld) != 2 {
			t.Errorf("withheld parameters %v, want %s and %s", withheld, bad, good)
		}
		ops := doc["paths"].(map[string]any)[item].(map[string]any)
		get, put := ops["get"].(map[string]any), ops["put"].(map[string]any)
		i, _ := strconv.Atoi(okIndex)
		if s, _ := json.Marshal(get["parameters"].([]any)[i].(map[string]any)["schema"]); string(s) != "{}" {
			t.Errorf("the withheld parameter ok has schema %s", s)
		}
		sibling := false
		for _, p := range get["parameters"].([]any) {
			if m := p.(map[string]any); m["name"] == "thingId" {
				sibling = true
				if m["schema"].(map[string]any)["type"] != "string" {
					t.Errorf("the sibling path parameter %v", m)
				}
			}
		}
		if !sibling {
			t.Errorf("the sibling path parameter thingId is missing: %v", get["parameters"])
		}
		name := put["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)["properties"].(map[string]any)["name"].(map[string]any)
		if name["maxLength"] != float64(10) {
			t.Errorf("the sibling body field %v", name)
		}
		valid(t, body)
	})
}
