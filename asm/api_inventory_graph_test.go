package asm

import (
	"encoding/json"
	"testing"
)

func apiGraphFixture(t *testing.T) (APIProjectionInput, string) {
	t.Helper()
	origin, err := NewAPIOrigin(APIOriginIdentity{ScheduleID: 1, Scheme: "https", Host: "api.example.test", Port: 8443, BasePath: "/api"})
	if err != nil {
		t.Fatal(err)
	}
	op := APIOperationIdentity{ScheduleID: 1, ServiceID: origin.ID, Method: "GET", Kind: APIObservedSafePath, SafePath: "/api/items"}
	id, err := APIOperationKey(op)
	if err != nil {
		t.Fatal(err)
	}
	other := op
	other.Method = "POST"
	root := APIParameterIdentity{ScheduleID: 1, OperationID: id, Direction: "response", ResponseSelector: "200", Location: "body", MediaType: "application/json"}
	child := root
	child.BodyPath = []APIPathSegment{{Kind: "property", Name: "items"}}
	return APIProjectionInput{ScheduleID: 1, Origins: []APIOrigin{origin},
		Operations: []APIProjectionOperation{{Identity: op, SourceID: "src-1", EvidenceID: "ev-1"}, {Identity: other, SourceID: "src-2", EvidenceID: "ev-2"}},
		Parameters: []APIProjectionParameter{{Identity: root, SourceID: "src-1", EvidenceID: "ev-1"}, {Identity: child, SourceID: "src-1", EvidenceID: "ev-1"}}}, id
}

func TestAPIInventoryGraphSelection(t *testing.T) {
	in, id := apiGraphFixture(t)
	g, err := BuildAPIInventoryGraph(in, id)
	if err != nil {
		t.Fatal(err)
	}
	if !g.Partial || len(g.Nodes) != 4 || len(g.Edges) != 4 {
		t.Fatal("missing selected operation closure")
	}
	seen := map[string]bool{}
	for _, n := range g.Nodes {
		seen[n.ID] = true
		if n.Kind == "origin" && n.Origin.URL != "https://api.example.test:8443/api" {
			t.Fatal("lost origin")
		}
		if n.Kind == "operation" && n.Operation.Identity.Method != "GET" {
			t.Fatal("unselected operation included")
		}
	}
	for _, e := range g.Edges {
		if !seen[e.From] || !seen[e.To] {
			t.Fatal("dangling graph edge")
		}
	}
	a, _ := json.Marshal(g)
	in.Operations[0], in.Operations[1] = in.Operations[1], in.Operations[0]
	in.Parameters[0], in.Parameters[1] = in.Parameters[1], in.Parameters[0]
	again, err := BuildAPIInventoryGraph(in, id)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Fatal("nondeterministic projection")
	}
}

func TestAPIInventoryGraphRejectsInvalidScopeAndReferences(t *testing.T) {
	for _, change := range []func(*APIProjectionInput){
		func(in *APIProjectionInput) { in.Origins[0].URL = "https://other.example.test/" },
		func(in *APIProjectionInput) { in.Operations[0].Identity.ScheduleID = 2 },
		func(in *APIProjectionInput) { in.Parameters[0].Identity.ScheduleID = 2 },
		func(in *APIProjectionInput) { in.Origins = nil },
		func(in *APIProjectionInput) { in.Operations = nil },
		func(in *APIProjectionInput) { in.Parameters = append(in.Parameters, in.Parameters[0]) },
		func(in *APIProjectionInput) { in.Operations[0].EvidenceID = "" },
	} {
		in, _ := apiGraphFixture(t)
		change(&in)
		if _, err := BuildAPIInventoryGraph(in, ""); err == nil {
			t.Fatal("invalid projection accepted")
		}
	}
	in, _ := apiGraphFixture(t)
	if _, err := BuildAPIInventoryGraph(in, "unknown"); err == nil {
		t.Fatal("unknown selection accepted")
	}
}
