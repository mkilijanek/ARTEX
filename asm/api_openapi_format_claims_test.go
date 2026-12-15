package asm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// #323: the declared format (closed allowlist), the integer bounds and the presence flags of a schema node. The sentinel
// stands in every value place (a non-allowlisted format, pattern, enum member, default, example, description, scheme name
// and URL); 5517 is a numeric example that must never be carried.
const oaFmtDoc = `{"openapi":"3.1.0","info":{"title":"t","version":"1","description":"` + oaSentinel + `"},
 "security":[{"k` + oaSentinel + `":[]}],
 "components":{"securitySchemes":{
  "k` + oaSentinel + `":{"type":"apiKey","in":"header","name":"X-` + oaSentinel + `","description":"` + oaSentinel + `"},
  "b":{"type":"http","scheme":"basic"},"br":{"type":"http","scheme":"bearer","bearerFormat":"` + oaSentinel + `"},
  "o":{"type":"oauth2","flows":{"clientCredentials":{"tokenUrl":"https://` + oaSentinel + `.example.test/t","scopes":{"` + oaSentinel + `":"x"}}}},
  "oi":{"type":"openIdConnect","openIdConnectUrl":"https://` + oaSentinel + `.example.test/c"},
  "m":{"type":"mutualTLS"},"u":{"type":"` + oaSentinel + `"}}},
 "paths":{"/things":{
  "get":{"security":[],"parameters":[
   {"name":"when","in":"query","schema":{"type":"string","format":"date-time"}},
   {"name":"odd","in":"query","schema":{"type":"string","format":"` + oaSentinel + `"}},
   {"name":"upper","in":"query","schema":{"type":"string","format":"UUID"}},
   {"name":"bounded","in":"query","schema":{"type":"integer","format":"int32","minimum":4471,"maximum":4472,"multipleOf":3}},
   {"name":"rich","in":"query","schema":{"type":"string","pattern":"` + oaSentinel + `","enum":["` + oaSentinel + `"],"default":"` + oaSentinel + `",
     "example":5517,"examples":["` + oaSentinel + `"],"deprecated":true,"readOnly":true,"writeOnly":false,"maxLength":4473}},
   {"name":"excl","in":"query","schema":{"type":"integer","exclusiveMinimum":-3,"exclusiveMaximum":10,"minItems":0}},
   {"name":"frac","in":"query","schema":{"type":"number","minimum":1.5}},
   {"name":"exp","in":"query","schema":{"type":"number","maximum":1e3}},
   {"name":"huge","in":"query","schema":{"type":"string","maxLength":1234567890}},
   {"name":"neglen","in":"query","schema":{"type":"string","minLength":-1}},
   {"name":"zeromul","in":"query","schema":{"type":"integer","multipleOf":0}},
   {"name":"strbound","in":"query","schema":{"type":"integer","maximum":"5"}},
   {"name":"excbool","in":"query","schema":{"type":"integer","minimum":1,"exclusiveMinimum":true}},
   {"name":"badpattern","in":"query","schema":{"type":"string","pattern":5}},
   {"name":"badenum","in":"query","schema":{"type":"string","enum":"` + oaSentinel + `"}},
   {"name":"badflag","in":"query","schema":{"type":"string","readOnly":"yes"}},
   {"name":"badformat","in":"query","schema":{"type":"string","format":7}},
   {"name":"set","in":"query","schema":{"type":"array","uniqueItems":true}}]},
  "post":{"security":[{"b":[]},{"u":[]}],"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{
   "mail":{"type":"string","format":"email","writeOnly":true},"tags":{"type":"array","uniqueItems":true,"items":{"type":"string","format":"uuid"}}}}}}}}}}}`

func oaFmtParam(t *testing.T, op OfflineOpenAPIOperation, name string) OfflineOpenAPIParameter {
	t.Helper()
	for _, p := range op.Parameters {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("parameter %s not found", name)
	return OfflineOpenAPIParameter{}
}

func TestOfflineOpenAPIFormatAndFlags(t *testing.T) {
	r := oaNorm(t, oaFmtDoc)
	get := oaOp(t, r, "GET", "/things")
	for name, want := range map[string]string{
		"when":       `complete "date-time" []`,
		"odd":        `complete "" []`, // well-typed, outside the allowlist: not carried, not malformed
		"upper":      `complete "" []`, // the allowlist is exact
		"bounded":    `complete "int32" [maximum=4472 minimum=4471 multiple_of=3]`,
		"rich":       `complete "" [deprecated has_default has_enum has_pattern max_length=4473 read_only]`,
		"excl":       `complete "" [exclusive_maximum=10 exclusive_minimum=-3 min_items=0]`,
		"frac":       `partial "" []`,          // not an integer
		"exp":        `partial "" []`,          // not an integer literal
		"huge":       `partial "" []`,          // beyond the claim model's 9 digits
		"neglen":     `partial "" []`,          // a length is never negative
		"zeromul":    `partial "" []`,          // multipleOf is positive
		"strbound":   `partial "" []`,          // wrong JSON kind
		"excbool":    `partial "" [minimum=1]`, // a 3.0 boolean in a 3.1 document; a partial node gets no claim
		"badpattern": `partial "" []`,
		"badenum":    `partial "" []`,
		"badflag":    `partial "" []`,
		"badformat":  `partial "" []`,
		"set":        `complete "" [unique_items]`,
	} {
		s := oaFmtParam(t, get, name).Schema
		if got := fmt.Sprintf("%s %q %v", s.Status, s.Format, s.Constraints); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
	for name, reason := range map[string]string{"badpattern": "constraint_invalid", "badenum": "constraint_invalid", "frac": "constraint_invalid",
		"huge": "constraint_invalid", "strbound": "constraint_invalid",
		"badflag": "constraint_invalid", "badformat": "format_invalid"} {
		if !oaContains(oaFmtParam(t, get, name).Schema.Reasons, reason) {
			t.Errorf("%s: reasons %v, want %s", name, oaFmtParam(t, get, name).Schema.Reasons, reason)
		}
	}
	b := oaBody(t, oaOp(t, r, "POST", "/things"), "application/json")
	for path, want := range map[string]string{
		"mail": `"email" [write_only]`, "tags": `"" [unique_items]`, "tags[]": `"uuid" []`,
	} {
		segs := []APIPathSegment{prop(strings.TrimSuffix(path, "[]"))}
		if strings.HasSuffix(path, "[]") {
			segs = append(segs, item())
		}
		n, ok := oaNode(b.Nodes, segs...)
		if got := fmt.Sprintf("%q %v", n.Format, n.Constraints); !ok || got != want {
			t.Errorf("%s: %s, want %s", path, got, want)
		}
	}
	// #442 changed this expectation: security requirements were not extracted while the claim model had no
	// operation-level claim (every one was a security_not_extracted omission). They are now classified per operation:
	// GET's own `security: []` overrides the root requirement and is "none"; POST names a scheme of an unknown type, so
	// its security is partial with no token. Nothing of the schemes themselves (names, URLs, scopes) is carried.
	if a := get.Auth; a == nil || a.Status != OfflineOpenAPIComplete || fmt.Sprint(a.Tokens) != "[none]" {
		t.Errorf("GET auth %+v, want complete [none]", a)
	}
	if a := oaOp(t, r, "POST", "/things").Auth; a == nil || a.Status != OfflineOpenAPIPartial || len(a.Tokens) != 0 ||
		!oaContains(a.Reasons, "security_scheme_unsupported") {
		t.Errorf("POST auth %+v, want partial (security_scheme_unsupported) without tokens", a)
	}
	if oaOmitted(r, "security_not_extracted") != 0 || get.Status != OfflineOpenAPIPartial {
		t.Errorf("security_not_extracted %d, GET status %s (partial by its parameters)", oaOmitted(r, "security_not_extracted"), get.Status)
	}
	raw, err := r.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	// "auth" is now a field of the result (#442); the scheme kinds the document names but no operation resolves to stay out.
	for _, bad := range []string{oaSentinel, "=5517", ":5517", "UUID", "mutualTLS", "apiKey", "bearer", "oauth"} {
		if strings.Contains(string(raw), bad) {
			t.Errorf("normalized result holds %q", bad)
		}
	}
	// Every carried format and flag is a claim-model token.
	for _, op := range r.Operations {
		for _, p := range op.Parameters {
			oaFmtTokens(t, p.Schema)
		}
		if op.RequestBody != nil {
			for _, b := range op.RequestBody.Bodies {
				for _, n := range b.Nodes {
					oaFmtTokens(t, n)
				}
			}
		}
	}
}

func oaFmtTokens(t *testing.T, n OfflineOpenAPISchemaNode) {
	t.Helper()
	if n.Format != "" && !validAPISchemaValue(APISchemaFactDocumented, APISchemaKindFormat, n.Format) {
		t.Errorf("format %q is not an allowlisted token", n.Format)
	}
	for _, c := range n.Constraints {
		if !validAPISchemaConstraint(c) || c == "nullable" {
			t.Errorf("constraint %q is not a claim-model constraint", c)
		}
	}
}

// 3.0 reads the same keywords; a $ref schema carries the target's annotations.
func TestOfflineOpenAPIFormatFlags30AndRef(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.0.3","paths":{"/a":{"get":{"parameters":[
	 {"name":"r","in":"query","schema":{"$ref":"#/components/schemas/Id"}},
	 {"name":"n","in":"query","schema":{"type":"string","nullable":true,"format":"byte","deprecated":true}},
	 {"name":"x","in":"query","schema":{"type":"integer","minimum":5,"exclusiveMinimum":true,"maximum":9,"exclusiveMaximum":false}},
	 {"name":"y","in":"query","schema":{"type":"integer","exclusiveMaximum":10}}]}}},
	 "components":{"schemas":{"Id":{"type":"string","format":"uuid","readOnly":true}}}}`)
	get := oaOp(t, r, "GET", "/a")
	if s := oaFmtParam(t, get, "r").Schema; s.Status != OfflineOpenAPIComplete || s.Format != "uuid" || fmt.Sprint(s.Constraints) != "[read_only]" {
		t.Errorf("ref: %+v", s)
	}
	if s := oaFmtParam(t, get, "n").Schema; !s.Nullable || s.Format != "byte" || fmt.Sprint(s.Constraints) != "[deprecated]" {
		t.Errorf("3.0: %+v", s)
	}
	// 3.0: exclusiveMinimum true qualifies minimum (spelled as the 3.1 bound); false leaves maximum as it is.
	if s := oaFmtParam(t, get, "x").Schema; s.Status != OfflineOpenAPIComplete || fmt.Sprint(s.Constraints) != "[exclusive_minimum=5 maximum=9]" {
		t.Errorf("3.0 exclusive: %+v", s)
	}
	if s := oaFmtParam(t, get, "y").Schema; s.Status != OfflineOpenAPIPartial || len(s.Constraints) != 0 {
		t.Errorf("3.0 numeric exclusiveMaximum must be malformed: %+v", s)
	}
}

// The OpenAPI projection turns documented formats and boolean flags into their keywords, names valueless flags in an
// extension, marks a format conflict, and round-trips through the normalizer: format and boolean keywords come back,
// has_* flags are lost by design (an extension is inert on import).
func TestAPIOpenAPI31FormatAndFlags(t *testing.T) {
	in, id := apiGraphFixture(t)
	mk := func(name string) string {
		p := APIParameterIdentity{ScheduleID: 1, OperationID: id, Direction: "request", Location: "query", Name: name}
		in.Parameters = append(in.Parameters, APIProjectionParameter{Identity: p, SourceID: "src-1", EvidenceID: "ev-1"})
		k, err := APIParameterKey(p)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	when, rich, clash := mk("when"), mk("rich"), mk("clash")
	claims := []APISchemaClaim{
		docClaim(when, "type", "string", "spec-a", "a1", 0), docClaim(when, "format", "date-time", "spec-a", "a1", 0),
		docClaim(when, "constraint", "unique_items", "spec-a", "a1", 0),
		docClaim(rich, "type", "string", "spec-a", "a1", 0), docClaim(rich, "constraint", "read_only", "spec-a", "a1", 0),
		docClaim(rich, "constraint", "write_only", "spec-a", "a1", 0), docClaim(rich, "constraint", "deprecated", "spec-a", "a1", 0),
		docClaim(rich, "constraint", "has_pattern", "spec-a", "a1", 0), docClaim(rich, "constraint", "has_enum", "spec-a", "a1", 0),
		docClaim(rich, "constraint", "has_default", "spec-a", "a1", 0), docClaim(rich, "constraint", "min_length=4471", "spec-a", "a1", 0),
		docClaim(rich, "constraint", "exclusive_minimum=-3", "spec-a", "a1", 0), docClaim(rich, "constraint", "multiple_of=7", "spec-a", "a1", 0),
		docClaim(clash, "constraint", "max_length=5", "spec-a", "a1", 0), docClaim(clash, "constraint", "max_length=6", "spec-b", "b1", 0),
		docClaim(clash, "type", "string", "spec-a", "a1", 0), docClaim(clash, "format", "uuid", "spec-a", "a1", 0),
		docClaim(clash, "format", "email", "spec-b", "b1", 0),
	}
	agg, err := AggregateAPISchemaClaims(claims)
	if err != nil {
		t.Fatal(err)
	}
	got, err := BuildAPIOpenAPI31WithClaims(in, in.Origins[0].ID, agg.Fields)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(got.Document, &doc); err != nil {
		t.Fatal(err)
	}
	op := doc["paths"].(map[string]any)["/items"].(map[string]any)["get"].(map[string]any)
	schemas := map[string]string{}
	for _, p := range op["parameters"].([]any) {
		m := p.(map[string]any)
		b, _ := json.Marshal(m["schema"])
		schemas[m["name"].(string)] = string(b)
	}
	for name, want := range map[string]string{
		"when": `{"format":"date-time","type":"string","uniqueItems":true}`,
		"rich": `{"deprecated":true,"exclusiveMinimum":-3,"minLength":4471,"multipleOf":7,"readOnly":true,"type":"string","writeOnly":true,` +
			`"x-artex-documented-constraints":["has_default","has_enum","has_pattern"]}`,
		"clash": `{"type":"string","x-artex-documented-format-conflict":true}`,
	} {
		if schemas[name] != want {
			t.Errorf("%s: %s, want %s", name, schemas[name], want)
		}
	}
	// A bound is its numeric keyword, never the claim spelling; a conflicting bound (clash max_length) is not emitted.
	if strings.Contains(string(got.Document), "min_length") || strings.Contains(string(got.Document), `"maxLength"`) {
		t.Fatalf("a claim spelling or a conflicting bound reached the document: %s", got.Document)
	}
	rt, err := NormalizeOfflineOpenAPI(context.Background(), got.Document, DefaultOfflineOpenAPILimits(),
		APIOriginIdentity{ScheduleID: 1, Scheme: "https", Host: "api.example.test", Port: 8443, BasePath: "/api"}, oaPolicy())
	if err != nil {
		t.Fatal(err)
	}
	back := oaOp(t, rt, "GET", "/items")
	for name, want := range map[string]string{
		"when": `complete "date-time" [unique_items]`, "rich": `complete "" [deprecated exclusive_minimum=-3 min_length=4471 multiple_of=7 read_only write_only]`, "clash": `complete "" []`,
	} {
		s := oaFmtParam(t, back, name).Schema
		if g := fmt.Sprintf("%s %q %v", s.Status, s.Format, s.Constraints); g != want {
			t.Errorf("round trip %s: %s, want %s", name, g, want)
		}
	}
}
