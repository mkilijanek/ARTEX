package asm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// #323: the declared format (closed allowlist) and the presence flags of a schema node. The sentinel stands in every value
// place (a non-allowlisted format, pattern, enum member, default, example, description, scheme name and URL).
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
     "example":"` + oaSentinel + `","deprecated":true,"readOnly":true,"writeOnly":false,"maxLength":4473}},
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
		"bounded":    `complete "int32" []`,
		"rich":       `complete "" [deprecated has_default has_enum has_pattern read_only]`,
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
	for name, reason := range map[string]string{"badpattern": "constraint_invalid", "badenum": "constraint_invalid",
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
	// Security requirements are not extracted (the claim model has no operation-level claim): every operation that
	// states one, the root requirement and the scheme components are named as omissions, and nothing of them is carried.
	if oaOmitted(r, "security_not_extracted") != 4 || get.Status != OfflineOpenAPIPartial {
		t.Errorf("security omissions %d, GET status %s", oaOmitted(r, "security_not_extracted"), get.Status)
	}
	raw, err := r.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{oaSentinel, "4471", "4472", "4473", "UUID", "mutualTLS", "apiKey", "bearer", "oauth", "auth"} {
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
		if !apiSchemaFlagConstraints[c] || c == "nullable" {
			t.Errorf("constraint %q is not a presence flag", c)
		}
	}
}

// 3.0 reads the same keywords; a $ref schema carries the target's annotations.
func TestOfflineOpenAPIFormatFlags30AndRef(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.0.3","paths":{"/a":{"get":{"parameters":[
	 {"name":"r","in":"query","schema":{"$ref":"#/components/schemas/Id"}},
	 {"name":"n","in":"query","schema":{"type":"string","nullable":true,"format":"byte","deprecated":true}}]}}},
	 "components":{"schemas":{"Id":{"type":"string","format":"uuid","readOnly":true}}}}`)
	get := oaOp(t, r, "GET", "/a")
	if s := oaFmtParam(t, get, "r").Schema; s.Status != OfflineOpenAPIComplete || s.Format != "uuid" || fmt.Sprint(s.Constraints) != "[read_only]" {
		t.Errorf("ref: %+v", s)
	}
	if s := oaFmtParam(t, get, "n").Schema; !s.Nullable || s.Format != "byte" || fmt.Sprint(s.Constraints) != "[deprecated]" {
		t.Errorf("3.0: %+v", s)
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
		"when":  `{"format":"date-time","type":"string","uniqueItems":true}`,
		"rich":  `{"deprecated":true,"readOnly":true,"type":"string","writeOnly":true,"x-artex-documented-constraints":["has_default","has_enum","has_pattern"]}`,
		"clash": `{"type":"string","x-artex-documented-format-conflict":true}`,
	} {
		if schemas[name] != want {
			t.Errorf("%s: %s, want %s", name, schemas[name], want)
		}
	}
	if strings.Contains(string(got.Document), "4471") || strings.Contains(string(got.Document), "min_length") {
		t.Fatalf("a bound reached the document: %s", got.Document)
	}
	rt, err := NormalizeOfflineOpenAPI(context.Background(), got.Document, DefaultOfflineOpenAPILimits(),
		APIOriginIdentity{ScheduleID: 1, Scheme: "https", Host: "api.example.test", Port: 8443, BasePath: "/api"}, oaPolicy())
	if err != nil {
		t.Fatal(err)
	}
	back := oaOp(t, rt, "GET", "/items")
	for name, want := range map[string]string{
		"when": `complete "date-time" [unique_items]`, "rich": `complete "" [deprecated read_only write_only]`, "clash": `complete "" []`,
	} {
		s := oaFmtParam(t, back, name).Schema
		if g := fmt.Sprintf("%s %q %v", s.Status, s.Format, s.Constraints); g != want {
			t.Errorf("round trip %s: %s, want %s", name, g, want)
		}
	}
}
