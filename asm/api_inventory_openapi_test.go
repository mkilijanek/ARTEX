package asm

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAPIOpenAPI31Projection(t *testing.T) {
	in, id := apiGraphFixture(t)
	op := in.Operations[0].Identity
	op.Kind = APIDeclaredTemplate
	op.SafePath = "/items/{id}" // a declared template keyed by its origin is relative to the base path (#431)
	in.Operations[0].Identity = op
	newID, err := APIOperationKey(op)
	if err != nil {
		t.Fatal(err)
	}
	for i := range in.Parameters {
		if in.Parameters[i].Identity.OperationID == id {
			in.Parameters[i].Identity.OperationID = newID
		}
	}
	in.Parameters = append(in.Parameters, APIProjectionParameter{Identity: APIParameterIdentity{
		ScheduleID: 1, OperationID: newID, Direction: "request", Location: "path", Name: "id"}, SourceID: "src-1", EvidenceID: "ev-1"})
	got, err := BuildAPIOpenAPI31(in, in.Origins[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(got.Document, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["openapi"] != "3.1.0" {
		t.Fatal("wrong version")
	}
	server := doc["servers"].([]any)[0].(map[string]any)
	if server["url"] != "https://api.example.test:8443/api" {
		t.Fatal("lost origin")
	}
	paths := doc["paths"].(map[string]any)
	method := paths["/items/{id}"].(map[string]any)["get"].(map[string]any)
	param := method["parameters"].([]any)[0].(map[string]any)
	if param["required"] != true || param["x-artex-requiredness"] != "unknown" {
		t.Fatal("path requiredness misrepresented")
	}
	responses := method["responses"].(map[string]any)
	if _, ok := responses["200"]; !ok {
		t.Fatal("known response missing")
	}
	// The nested body record without claims is an unknown placeholder with its omission (#511).
	if len(got.Omissions) != 1 || got.Omissions[0].Reason != "nested_schema_type_unknown" {
		t.Fatalf("missing explicit schema omission: %+v", got.Omissions)
	}
	if strings.Contains(string(got.Document), "\"type\":\"string\"") {
		t.Fatal("invented schema type")
	}
}

func TestAPIOpenAPI31UnknownAndConflicting(t *testing.T) {
	in, _ := apiGraphFixture(t)
	in.Parameters = nil
	in.Operations[0].Identity.Method = APIUnknownMethod
	got, err := BuildAPIOpenAPI31(in, in.Origins[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Omissions) != 1 || got.Omissions[0].Reason != "unsupported_or_unknown_method" {
		t.Fatal("unknown method not omitted")
	}
	if !strings.Contains(string(got.Document), "\"x-artex-placeholder\":true") {
		t.Fatal("missing unknown response placeholder")
	}
	in.Operations[0].Identity = in.Operations[1].Identity
	in.Operations[0].Identity.Kind = APIDeclaredTemplate
	in.Operations[0].Identity.SafePath = "/items" // relative to its origin's /api base (#431): the same operation as POST /api/items
	got, err = BuildAPIOpenAPI31(in, in.Origins[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Omissions) != 2 || !strings.Contains(string(got.Document), "\"paths\":{}") {
		t.Fatal("conflicting method silently merged")
	}
}

// An operation that names its origin with OriginID (an opaque service id, the stored shape) is part of that origin's
// document, as it is part of that origin's graph.
func TestAPIOpenAPI31ExplicitOrigin(t *testing.T) {
	in, _ := apiGraphFixture(t)
	op := APIOperationIdentity{ScheduleID: 1, ServiceID: "svc1", Method: "DELETE", Kind: APIObservedSafePath, SafePath: "/api/other"}
	in.Operations = append(in.Operations, APIProjectionOperation{Identity: op, OriginID: in.Origins[0].ID, SourceID: "src-1", EvidenceID: "ev-3"})
	got, err := BuildAPIOpenAPI31(in, in.Origins[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got.Document), `"/other"`) || !strings.Contains(string(got.Document), `"delete"`) {
		t.Fatalf("the operation of the explicit origin is missing: %s", got.Document)
	}
}

// Documented claims are normative, observed ones are not (#324): a documented type and required become "type" and
// "required"; an observed type stays in x-artex-observed-types; a documented conflict emits no type; no field, no type.
func TestAPIOpenAPI31WithClaims(t *testing.T) {
	in, id := apiGraphFixture(t)
	mk := func(p APIParameterIdentity) string {
		in.Parameters = append(in.Parameters, APIProjectionParameter{Identity: p, SourceID: "src-1", EvidenceID: "ev-1"})
		k, err := APIParameterKey(p)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	limit := mk(APIParameterIdentity{ScheduleID: 1, OperationID: id, Direction: "request", Location: "query", Name: "limit"})
	seen := mk(APIParameterIdentity{ScheduleID: 1, OperationID: id, Direction: "request", Location: "query", Name: "seen"})
	clash := mk(APIParameterIdentity{ScheduleID: 1, OperationID: id, Direction: "request", Location: "query", Name: "clash"})
	mk(APIParameterIdentity{ScheduleID: 1, OperationID: id, Direction: "request", Location: "query", Name: "bare"}) // no claim at all
	hdr := mk(APIParameterIdentity{ScheduleID: 1, OperationID: id, Direction: "response", ResponseSelector: "200", Location: "header", Name: "x-rate"})
	body := mk(APIParameterIdentity{ScheduleID: 1, OperationID: id, Direction: "request", Location: "body", MediaType: "application/json"})
	root, _ := APIParameterKey(in.Parameters[0].Identity)
	claims := []APISchemaClaim{
		docClaim(limit, "type", "integer", "spec-a", "a1", 0), docClaim(limit, "constraint", "nullable", "spec-a", "a1", 0),
		docClaim(limit, "requiredness", "required", "spec-a", "a1", 0), docClaim(limit, "constraint", "max_length=77", "spec-a", "a1", 0),
		obsClaim(limit, "type", "number", "o1", 0),
		obsClaim(seen, "type", "string", "o1", 0),
		docClaim(clash, "type", "string", "spec-a", "a1", 0), docClaim(clash, "type", "integer", "spec-b", "b1", 0),
		docClaim(hdr, "type", "integer", "spec-a", "a1", 0), docClaim(hdr, "requiredness", "required", "spec-a", "a1", 0),
		docClaim(body, "type", "object", "spec-a", "a1", 0), docClaim(body, "requiredness", "required", "spec-a", "a1", 0),
		docClaim(root, "type", "array", "spec-a", "a1", 0),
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
	params := map[string]string{}
	for _, p := range op["parameters"].([]any) {
		m := p.(map[string]any)
		b, _ := json.Marshal(map[string]any{"schema": m["schema"], "required": m["required"], "req": m["x-artex-requiredness"]})
		params[m["name"].(string)] = string(b)
	}
	want := map[string]string{
		"limit": `{"req":"required","required":true,"schema":{"maxLength":77,"type":["integer","null"],"x-artex-observed-types":["number"]}}`,
		"seen":  `{"req":"unknown","required":null,"schema":{"x-artex-observed-types":["string"]}}`,
		"clash": `{"req":"unknown","required":null,"schema":{"x-artex-documented-type-conflict":true}}`,
		"bare":  `{"req":"unknown","required":null,"schema":{}}`,
	}
	for k, w := range want {
		if params[k] != w {
			t.Errorf("parameter %s: %s, want %s", k, params[k], w)
		}
	}
	rb := op["requestBody"].(map[string]any)
	if rb["required"] != true || rb["x-artex-requiredness"] != "required" {
		t.Errorf("request body %v", rb)
	}
	if s := rb["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any); s["type"] != "object" {
		t.Errorf("request body schema %v", s)
	}
	r200 := op["responses"].(map[string]any)["200"].(map[string]any)
	h := r200["headers"].(map[string]any)["x-rate"].(map[string]any)
	if h["required"] != true || h["schema"].(map[string]any)["type"] != "integer" {
		t.Errorf("header %v", h)
	}
	if s := r200["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any); s["type"] != "array" {
		t.Errorf("response body schema %v", s)
	}
	// A documented bound is its numeric keyword (maxLength 77), never the claim spelling; the same input gives the same bytes.
	if strings.Contains(string(got.Document), "=77") || strings.Contains(string(got.Document), "max_length") {
		t.Fatalf("a constraint value reached the document: %s", got.Document)
	}
	again, _ := BuildAPIOpenAPI31WithClaims(in, in.Origins[0].ID, agg.Fields)
	if string(again.Document) != string(got.Document) {
		t.Fatal("nondeterministic document")
	}
	// Without claims the projection is the identity-only one.
	plain, _ := BuildAPIOpenAPI31(in, in.Origins[0].ID)
	if strings.Contains(string(plain.Document), `"type":`) || strings.Contains(string(plain.Document), `"x-artex-observed-types":`) {
		t.Fatalf("types without claims: %s", plain.Document)
	}
	// Two fields of one parameter are refused.
	if _, err := BuildAPIOpenAPI31WithClaims(in, in.Origins[0].ID, append(agg.Fields, agg.Fields[0])); err == nil {
		t.Fatal("duplicate field accepted")
	}
}
