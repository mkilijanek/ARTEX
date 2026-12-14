package asm

import (
	"slices"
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
	v.Location = "header"
	if mustAPIParameterKey(t, v) == want {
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

func TestAPIOriginIdentity(t *testing.T) {
	base := APIOriginIdentity{ScheduleID: 1, Scheme: "https", Host: "API.example.test", BasePath: "/api"}
	a, err := NewAPIOrigin(base)
	if err != nil || a.URL != "https://api.example.test/api" || a.Port != 443 {
		t.Fatalf("unexpected origin: %+v, %v", a, err)
	}
	base.Port = 443
	b, err := NewAPIOrigin(base)
	if err != nil || b.ID != a.ID {
		t.Fatal("explicit default port changed origin identity")
	}
	for _, change := range []func(*APIOriginIdentity){
		func(v *APIOriginIdentity) { v.Scheme = "http" },
		func(v *APIOriginIdentity) { v.Port = 8443 },
		func(v *APIOriginIdentity) { v.ScheduleID++ },
		func(v *APIOriginIdentity) { v.BasePath = "/API" },
		func(v *APIOriginIdentity) { v.VHost = "other.example.test" },
	} {
		v := base
		change(&v)
		got, err := NewAPIOrigin(v)
		if err != nil || got.ID == a.ID {
			t.Fatal("distinct origin not retained")
		}
	}
	v := base
	v.Host = "2001:db8::1"
	v.Port = 8443
	got, err := NewAPIOrigin(v)
	if err != nil || got.URL != "https://[2001:db8::1]:8443/api" {
		t.Fatalf("IPv6 origin: %+v, %v", got, err)
	}
	v = base
	v.BasePath = "/api?token=SECRET_SENTINEL"
	if _, err := NewAPIOrigin(v); err == nil || strings.Contains(err.Error(), "SECRET_SENTINEL") {
		t.Fatal("unsafe origin accepted or echoed")
	}
}

func TestAPIResponseSelectorIdentity(t *testing.T) {
	base := APIParameterIdentity{ScheduleID: 1, OperationID: mustAPIOperationKey(t, apiTestOperation()),
		Direction: "response", Location: "body", MediaType: "application/json"}
	keys := map[string]bool{}
	for _, selector := range []string{"200", "400", "2XX", "default", "unknown"} {
		v := base
		v.ResponseSelector = selector
		key := mustAPIParameterKey(t, v)
		if keys[key] {
			t.Fatal("response selector collision")
		}
		keys[key] = true
	}
	for _, selector := range []string{"000", "600", "2xx", "999", "200 OK"} {
		v := base
		v.ResponseSelector = selector
		if _, err := APIParameterKey(v); err == nil {
			t.Fatal("invalid selector accepted")
		}
	}
	base.Direction = "request"
	base.ResponseSelector = "200"
	if _, err := APIParameterKey(base); err == nil {
		t.Fatal("response selector accepted on request")
	}
}

func TestAPIRevisionContentKey(t *testing.T) {
	op := mustAPIOperationKey(t, apiTestOperation())
	a, err := APIRevisionContentKey("scan", op, "body_redacted")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := APIRevisionContentKey("scan", op, "body_redacted"); a != b {
		t.Fatal("not deterministic")
	}
	if c, _ := APIRevisionContentKey("scan", op, "ok"); a == c {
		t.Fatal("a different observation shares a key")
	}
	if d, _ := APIRevisionContentKey("scan", op, "body_redacted", op); a == d {
		t.Fatal("membership ignored")
	}
	for _, bad := range []string{"Bearer abc.def", "password=hunter2", "", "a b", strings.Repeat("a", 65), "Www-Authenticate"} {
		if _, err := APIRevisionContentKey("scan", bad); err == nil {
			t.Errorf("member %q accepted", bad)
		}
	}
	if _, err := APIRevisionContentKey("Scan x"); err == nil {
		t.Error("bad label accepted")
	}
}

func TestAPIScopeRevisionKeysTypedCanonicalScope(t *testing.T) {
	parse := func(doc string) *Scope {
		t.Helper()
		sc, err := ParseScope([]byte(doc), ScopeOptions{})
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return sc
	}
	a := parse("seed_domains: [b.example.test, a.example.test]\nowned_cidrs: [192.0.2.0/24]\ncustom_ports: [8443, 8080]\n")
	// Same typed content: a comment carrying a secret-like sentinel, other formatting and list order.
	b := parse("# SENTINEL-not-a-real-token-5f2b\nseed_domains:\n  - a.example.test\n  - b.example.test\nowned_cidrs: [ 192.0.2.0/24 ]\ncustom_ports: [8080, 8443]\n")
	ka, err := APIScopeRevision(a)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := APIScopeRevision(b)
	if err != nil {
		t.Fatal(err)
	}
	if ka != kb {
		t.Fatal("comments, formatting or list order changed the scope revision")
	}
	if strings.Contains(ka, "SENTINEL") || len(ka) != 64 {
		t.Fatalf("scope revision is not an opaque key: %q", ka)
	}
	c := parse("seed_domains: [a.example.test, b.example.test]\nowned_cidrs: [192.0.2.0/24]\ncustom_ports: [8080, 8443]\nexclusions:\n  domains: [x.a.example.test]\n")
	kc, err := APIScopeRevision(c)
	if err != nil {
		t.Fatal(err)
	}
	if kc == ka {
		t.Fatal("an added exclusion did not change the scope revision")
	}
	if _, err := APIScopeRevision(nil); err == nil {
		t.Fatal("nil scope must have no revision")
	}
}

// A03 (#314): the same safe route and the same parameter names, with different query values or a different query order,
// give the same operation and the same parameter keys. The identity has no value field at all, and a safe path can never
// carry a query or fragment, so no value can reach a key.
func TestAPIIdentityIgnoresQueryValuesAndOrder(t *testing.T) {
	op := apiTestOperation()
	op.Kind = APIObservedSafePath
	op.SafePath = "/api/items"
	opID := mustAPIOperationKey(t, op)
	for _, path := range []string{"/api/items?a=1&b=2", "/api/items?b=SENTINEL-77&a=9", "/api/items?", "/api/items#a=1"} {
		v := op
		v.SafePath = path
		if k, err := APIOperationKey(v); err == nil {
			t.Fatalf("a query or fragment reached an operation key: %q -> %s", path, k)
		}
	}
	// The query parameters of two requests, in their order of appearance: names only ever reach the identity.
	keys := func(names ...string) []string {
		var out []string
		for _, n := range names {
			out = append(out, mustAPIParameterKey(t, APIParameterIdentity{ScheduleID: op.ScheduleID, OperationID: opID, Direction: "request",
				Location: "query", Name: n}))
		}
		slices.Sort(out)
		return out
	}
	first, second := keys("a", "b"), keys("b", "a")
	if !slices.Equal(first, second) || first[0] == first[1] {
		t.Fatalf("query order changed the parameter keys: %v vs %v", first, second)
	}
	for _, k := range append(first, opID) {
		if strings.Contains(k, "SENTINEL") || len(k) != 64 {
			t.Fatalf("key %q", k)
		}
	}
	// A value spelled into the name is a different name, never folded into the same one (no value parsing in the key).
	if slices.Equal(first, keys("a=1", "b")) {
		t.Fatal("a name carrying a value collapsed into the bare name")
	}
}
