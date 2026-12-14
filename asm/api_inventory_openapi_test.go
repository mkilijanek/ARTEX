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
	op.SafePath = "/api/items/{id}"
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
	if len(got.Omissions) != 1 || got.Omissions[0].Reason != "nested_schema_projection_pending" {
		t.Fatal("missing explicit schema omission")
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
