package asm

import (
	"strings"
	"testing"
)

func apiTestOperation() APIOperationIdentity {
	return APIOperationIdentity{ScheduleID: 1, ServiceID: "service-1",
		Method: "GET", Kind: APIDeclaredTemplate, SafePath: "/api/items/{id}"}
}

func mustAPIOperationKey(t *testing.T, v APIOperationIdentity) string {
	t.Helper()
	k, err := APIOperationKey(v)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustAPIParameterKey(t *testing.T, v APIParameterIdentity) string {
	t.Helper()
	k, err := APIParameterKey(v)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestAPIOperationIdentity(t *testing.T) {
	base := apiTestOperation()
	want := mustAPIOperationKey(t, base)
	if want != mustAPIOperationKey(t, base) || len(want) != 64 {
		t.Fatal("unstable operation identity")
	}
	for _, path := range []string{"/api/Items/{id}", "/api/items/{id}/",
		"/api/items%2F{id}", "/api/items//{id}", "/api/items/./{id}"} {
		v := base
		v.SafePath = path
		if mustAPIOperationKey(t, v) == want {
			t.Fatal("distinct route collapsed")
		}
	}
	for _, change := range []func(*APIOperationIdentity){
		func(v *APIOperationIdentity) { v.Method = "POST" },
		func(v *APIOperationIdentity) { v.Method = APIUnknownMethod },
		func(v *APIOperationIdentity) { v.Kind = APIObservedSafePath },
		func(v *APIOperationIdentity) { v.ScheduleID++ },
		func(v *APIOperationIdentity) { v.ServiceID = "service-2" },
	} {
		v := base
		change(&v)
		if mustAPIOperationKey(t, v) == want {
			t.Fatal("distinct operation collapsed")
		}
	}
}

func TestAPIOperationRejectsUnsafeRepresentation(t *testing.T) {
	for _, path := range []string{"", "https://example.test/x", "//example.test/x",
		"/api?token=SECRET_SENTINEL", "/api#SECRET_SENTINEL", "/api%2",
		"/api%ZZ", "/api\\x", "/api\n", "/api\u202e", "/api/" + strings.Repeat("x", 2048)} {
		v := apiTestOperation()
		v.SafePath = path
		key, err := APIOperationKey(v)
		if err == nil || key != "" || strings.Contains(err.Error(), "SECRET_SENTINEL") {
			t.Fatal("unsafe operation representation accepted or echoed")
		}
	}
	v := apiTestOperation()
	v.Kind = "unresolved"
	if _, err := APIOperationKey(v); err == nil {
		t.Fatal("unresolved path assigned a canonical identity")
	}
	v = apiTestOperation()
	v.Method = "get"
	if _, err := APIOperationKey(v); err == nil {
		t.Fatal("noncanonical method accepted")
	}
}

func TestAPIParameterIdentity(t *testing.T) {
	op := mustAPIOperationKey(t, apiTestOperation())
	base := APIParameterIdentity{ScheduleID: 1, OperationID: op,
		Direction: "request", Location: "header", Name: "X-Trace"}
	want := mustAPIParameterKey(t, base)
	v := base
	v.Name = "x-trace"
	if mustAPIParameterKey(t, v) != want {
		t.Fatal("header case changed identity")
	}
	v.Location = "query"
	query := mustAPIParameterKey(t, v)
	if query == want {
		t.Fatal("query and header collapsed")
	}
	v.Name = "X-Trace"
	if mustAPIParameterKey(t, v) == query {
		t.Fatal("query case collapsed")
	}
	v.Direction = "response"
	if mustAPIParameterKey(t, v) == query {
		t.Fatal("direction collapsed")
	}
	v = base
	v.ScheduleID++
	if mustAPIParameterKey(t, v) == want {
		t.Fatal("scope collapsed")
	}
	v = base
	v.Location = "body"
	v.Name = ""
	v.MediaType = "application/json"
	v.BodyPath = []APIPathSegment{{Kind: "property", Name: "*"}}
	property := mustAPIParameterKey(t, v)
	v.BodyPath = []APIPathSegment{{Kind: "array_item"}}
	if mustAPIParameterKey(t, v) == property {
		t.Fatal("property and array item collapsed")
	}
	v.BodyPath = []APIPathSegment{{Kind: "property", Name: "a/b~c"}}
	a := mustAPIParameterKey(t, v)
	v.BodyPath = []APIPathSegment{{Kind: "property", Name: "a"}, {Kind: "property", Name: "b~c"}}
	if mustAPIParameterKey(t, v) == a {
		t.Fatal("nested path collapsed")
	}
	v.BodyPath = nil
	a = mustAPIParameterKey(t, v)
	v.BodyPath = []APIPathSegment{}
	if mustAPIParameterKey(t, v) != a {
		t.Fatal("root identity differs for nil and empty path")
	}
	v.MediaType = "application/xml"
	if mustAPIParameterKey(t, v) == a {
		t.Fatal("media type collapsed")
	}
}

func TestAPIParameterRejectsInvalidMetadata(t *testing.T) {
	base := APIParameterIdentity{ScheduleID: 1, OperationID: mustAPIOperationKey(t, apiTestOperation()),
		Direction: "request", Location: "query", Name: "id"}
	for _, change := range []func(*APIParameterIdentity){
		func(v *APIParameterIdentity) { v.OperationID = "not-a-digest" },
		func(v *APIParameterIdentity) { v.ScheduleID = 0 },
		func(v *APIParameterIdentity) { v.Direction = "unknown" },
		func(v *APIParameterIdentity) { v.Location = "unknown" },
		func(v *APIParameterIdentity) { v.Name = "SECRET_SENTINEL\n" },
		func(v *APIParameterIdentity) { v.Name = strings.Repeat("x", 257) },
		func(v *APIParameterIdentity) { v.MediaType = "application/json" },
		func(v *APIParameterIdentity) { v.Location = "header"; v.Name = "x y" },
		func(v *APIParameterIdentity) { v.Location = "body"; v.Name = ""; v.MediaType = "application/*" },
	} {
		v := base
		change(&v)
		key, err := APIParameterKey(v)
		if err == nil || key != "" || strings.Contains(err.Error(), "SECRET_SENTINEL") {
			t.Fatal("invalid parameter accepted or echoed")
		}
	}
}
