package asm

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// #442: the documented security requirement of an operation, reduced to the closed token set. The sentinel stands in
// every place the document may hold a secret or a name: scheme names, the apiKey parameter name, descriptions, the bearer
// format, token and discovery URLs, scopes and the OAuth2 flows.
const oaAuthDoc = `{"openapi":"3.1.0","security":[{"hk` + oaSentinel + `":["` + oaSentinel + `"]}],
 "components":{"securitySchemes":{
  "hk` + oaSentinel + `":{"type":"apiKey","in":"header","name":"X-` + oaSentinel + `","description":"` + oaSentinel + `"},
  "qk":{"type":"apiKey","in":"query","name":"` + oaSentinel + `"},
  "ck":{"type":"apiKey","in":"cookie","name":"` + oaSentinel + `"},
  "basic":{"type":"http","scheme":"Basic"},
  "bearer":{"type":"http","scheme":"bearer","bearerFormat":"` + oaSentinel + `"},
  "digest":{"type":"http","scheme":"Digest","description":"` + oaSentinel + `"},
  "oauth":{"type":"oauth2","flows":{"authorizationCode":{"authorizationUrl":"https://` + oaSentinel + `.example.test/a","tokenUrl":"https://` + oaSentinel + `.example.test/t","scopes":{"` + oaSentinel + `":"` + oaSentinel + `"}}}},
  "oidc":{"type":"openIdConnect","openIdConnectUrl":"https://` + oaSentinel + `.example.test/.well-known/openid-configuration"},
  "mtls":{"type":"mutualTLS","description":"` + oaSentinel + `"},
  "weird":{"type":"` + oaSentinel + `"},
  "badin":{"type":"apiKey","in":"` + oaSentinel + `","name":"x"},
  "noscheme":{"type":"http"},
  "badscheme":{"type":"http","scheme":"a b"},
  "ref":{"$ref":"#/components/securitySchemes/basic"}}},
 "paths":{
  "/inherit":{"get":{}},
  "/none":{"get":{"security":[]}},
  "/anon":{"get":{"security":[{},{"bearer":[]}]}},
  "/each":{"get":{"security":[{"qk":[]},{"ck":[]},{"basic":[]},{"bearer":["` + oaSentinel + `"]},{"digest":[]},{"oauth":["` + oaSentinel + `"]},{"oidc":[]},{"mtls":[]},{"bearer":[]}]}},
  "/unknown":{"get":{"security":[{"basic":[]},{"weird":[]}]}},
  "/undefined":{"get":{"security":[{"` + oaSentinel + `":[]}]}},
  "/combined":{"get":{"security":[{"basic":[],"qk":[]}]}},
  "/badin":{"get":{"security":[{"badin":[]}]}},
  "/noscheme":{"get":{"security":[{"noscheme":[]}]}},
  "/badscheme":{"get":{"security":[{"badscheme":[]}]}},
  "/ref":{"get":{"security":[{"ref":[]}]}},
  "/notlist":{"get":{"security":{"basic":[]}}},
  "/notobject":{"get":{"security":["basic"]}},
  "/scopesnotlist":{"get":{"security":[{"basic":"` + oaSentinel + `"}]}},
  "/many":{"get":{"security":[{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}]}}}}`

func oaAuthOf(op OfflineOpenAPIOperation) string {
	if op.Auth == nil {
		return "nil"
	}
	return fmt.Sprintf("%s %v %v", op.Auth.Status, op.Auth.Tokens, op.Auth.Reasons)
}

func TestOfflineOpenAPIAuthTokens(t *testing.T) {
	r := oaNorm(t, oaAuthDoc)
	for path, want := range map[string]string{
		// The root requirement applies to an operation without its own.
		"/inherit": "complete [apiKey-header] []",
		// An operation's own requirement overrides the root one; [] is explicitly none.
		"/none": "complete [none] []",
		// {} is the anonymous alternative.
		"/anon": "complete [http-bearer none] []",
		// Every scheme kind; duplicates collapse, scopes are not read.
		"/each": "complete [apiKey-cookie apiKey-query http-basic http-bearer http-other mutualTLS oauth2 openIdConnect] []",
		// An unknown scheme type makes the whole requirement partial: no token, not even for the known alternative.
		"/unknown":       "partial [] [security_scheme_unsupported]",
		"/undefined":     "partial [] [security_scheme_undefined]",
		"/combined":      "partial [] [security_combined_schemes]",
		"/badin":         "partial [] [security_scheme_invalid]",
		"/noscheme":      "partial [] [security_scheme_invalid]",
		"/badscheme":     "partial [] [security_scheme_invalid]",
		"/ref":           "partial [] [security_scheme_ref_unsupported]",
		"/notlist":       "partial [] [security_invalid]",
		"/notobject":     "partial [] [security_invalid]",
		"/scopesnotlist": "partial [] [security_invalid]",
		"/many":          "partial [] [security_alternatives_limit]",
	} {
		op := oaOp(t, r, "GET", path)
		if got := oaAuthOf(op); got != want {
			t.Errorf("%s: auth %s, want %s", path, got, want)
		}
		// A partial security makes the operation partial; a complete one leaves the operation complete.
		wantStatus := OfflineOpenAPIComplete
		if strings.HasPrefix(want, "partial") {
			wantStatus = OfflineOpenAPIPartial
		}
		if op.Status != wantStatus {
			t.Errorf("%s: operation status %s, want %s", path, op.Status, wantStatus)
		}
	}
	raw, err := r.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{oaSentinel, "well-known", "Digest", "Basic", "bearerFormat", "authorizationUrl", "hk", "oidc\"", "mtls"} {
		if strings.Contains(string(raw), bad) {
			t.Errorf("normalized result holds %q", bad)
		}
	}
	if oaOmitted(r, "security_not_extracted") != 0 {
		t.Error("security is extracted now; security_not_extracted must not be reported")
	}
}

// Without any "security" there is no statement at all: no claim, never "none". mutualTLS does not exist in 3.0.
func TestOfflineOpenAPIAuthAbsentAnd30(t *testing.T) {
	r := oaNorm(t, `{"openapi":"3.1.0","components":{"securitySchemes":{"b":{"type":"http","scheme":"basic"}}},"paths":{"/a":{"get":{}}}}`)
	if got := oaAuthOf(oaOp(t, r, "GET", "/a")); got != "nil" {
		t.Errorf("no security declared: %s, want no auth statement", got)
	}
	r = oaNorm(t, `{"openapi":"3.0.3","security":[{"m":[]}],"components":{"securitySchemes":{"m":{"type":"mutualTLS"},"b":{"type":"http","scheme":"basic"}}},
	 "paths":{"/a":{"get":{}},"/b":{"get":{"security":[{"b":[]}]}}}}`)
	if got := oaAuthOf(oaOp(t, r, "GET", "/a")); got != "partial [] [security_scheme_unsupported]" {
		t.Errorf("3.0 mutualTLS: %s", got)
	}
	if got := oaAuthOf(oaOp(t, r, "GET", "/b")); got != "complete [http-basic] []" {
		t.Errorf("3.0 override of a malformed root: %s", got)
	}
	// A root requirement that is not a list makes every inheriting operation partial, once each.
	r = oaNorm(t, `{"openapi":"3.1.0","security":"x","paths":{"/a":{"get":{},"put":{}}}}`)
	if oaOmitted(r, "security_invalid") != 2 || oaAuthOf(oaOp(t, r, "PUT", "/a")) != "partial [] [security_invalid]" {
		t.Errorf("malformed root: %+v", r.Coverage.Omissions)
	}
}

func TestAPIOperationClaimValidation(t *testing.T) {
	op := strings.Repeat("a", 64)
	ok := APIOperationClaim{OperationID: op, Kind: APIOperationClaimKindAuth, Value: APIAuthHTTPBearer, Confidence: "high",
		SourceID: "import-x", RevisionID: "imp-1", ObservedAt: time.Unix(1, 0)}
	if err := ValidateAPIOperationClaim(ok); err != nil {
		t.Fatal(err)
	}
	for _, tok := range APIAuthTokens {
		c := ok
		c.Value = tok
		if err := ValidateAPIOperationClaim(c); err != nil {
			t.Errorf("token %s refused", tok)
		}
	}
	for name, mut := range map[string]func(*APIOperationClaim){
		"parameter auth spelling": func(c *APIOperationClaim) { c.Value = "http_bearer" },
		"lower-case token":        func(c *APIOperationClaim) { c.Value = "apikey-header" },
		"scheme name":             func(c *APIOperationClaim) { c.Value = oaSentinel },
		"combined":                func(c *APIOperationClaim) { c.Value = "http-basic+apiKey-query" },
		"kind":                    func(c *APIOperationClaim) { c.Kind = "type" },
		"operation":               func(c *APIOperationClaim) { c.OperationID = "x" },
		"confidence":              func(c *APIOperationClaim) { c.Confidence = "certain" },
		"time":                    func(c *APIOperationClaim) { c.ObservedAt = time.Time{} },
		"source":                  func(c *APIOperationClaim) { c.SourceID = "a b" },
	} {
		c := ok
		mut(&c)
		if err := ValidateAPIOperationClaim(c); err == nil {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(err.Error(), oaSentinel) {
			t.Errorf("%s: the error echoes the value", name)
		}
	}
}

func TestDiffAPIOperationClaimsAddsOnly(t *testing.T) {
	opA, opB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	rev := func(id, coverage string) APIRevision {
		return APIRevision{ScheduleID: 1, SourceID: "import-x", SourceKind: "specification", RevisionID: id, ScopeRevision: "s",
			ParserRevision: "p", PolicyRevision: "q", Coverage: coverage, Operations: []string{opA, opB}}
	}
	claim := func(rev, op, v string) APIOperationClaim {
		return APIOperationClaim{OperationID: op, Kind: APIOperationClaimKindAuth, Value: v, Confidence: "high", SourceID: "import-x",
			RevisionID: rev, ObservedAt: time.Unix(1, 0)}
	}
	r1, r2 := rev("r1", "partial"), rev("r2", "partial")
	prev := []APIOperationClaim{claim("r1", opA, APIAuthHTTPBasic), claim("r1", opB, APIAuthNone)}
	cur := []APIOperationClaim{claim("r2", opA, APIAuthHTTPBasic), claim("r2", opA, APIAuthOAuth2), claim("r2", opB, APIAuthHTTPBearer)}
	got, err := DiffAPIOperationClaims(&r1, prev, r2, cur)
	if err != nil {
		t.Fatal(err)
	}
	// opB replaced none by http-bearer: the addition is recorded, the replaced value is not a removal (#314 A11).
	if fmt.Sprint(got) != fmt.Sprintf("[{documented_changed %s auth [oauth2]} {documented_changed %s auth [http-bearer]}]", opA, opB) {
		t.Errorf("changes %v", got)
	}
	// No baseline, an incomparable baseline and a failed baseline record nothing.
	if got, _ := DiffAPIOperationClaims(nil, nil, r2, cur); len(got) != 0 {
		t.Errorf("initial: %v", got)
	}
	other := rev("r1", "partial")
	other.ParserRevision = "older"
	if got, _ := DiffAPIOperationClaims(&other, prev, r2, cur); len(got) != 0 {
		t.Errorf("incomparable: %v", got)
	}
	failed := rev("r1", "failed")
	if got, _ := DiffAPIOperationClaims(&failed, prev, r2, cur); len(got) != 0 {
		t.Errorf("failed baseline: %v", got)
	}
	// Claims of another revision, of an operation outside the revision, or on an observation, are refused.
	if _, err := DiffAPIOperationClaims(&r1, prev, r2, []APIOperationClaim{claim("r1", opA, APIAuthNone)}); err == nil {
		t.Error("a claim of another revision was accepted")
	}
	if _, err := DiffAPIOperationClaims(nil, nil, r2, []APIOperationClaim{claim("r2", strings.Repeat("c", 64), APIAuthNone)}); err == nil {
		t.Error("a claim of an operation outside the revision was accepted")
	}
	obs := rev("r2", "partial")
	obs.SourceKind = "observation"
	if _, err := DiffAPIOperationClaims(nil, nil, obs, cur); err == nil {
		t.Error("an operation claim of an observation was accepted")
	}
}

// OpenAPI round trip (#442): the documented auth of each operation, projected under synthetic scheme names, normalizes
// back to the same tokens; a conflict or a missing claim gives no "security", and no root requirement is emitted.
func TestAPIOpenAPI31AuthRoundTrip(t *testing.T) {
	r := oaNorm(t, oaAuthDoc)
	o := r.Origin
	in := APIProjectionInput{ScheduleID: o.ScheduleID, Origins: []APIOrigin{o}}
	auth := map[string]APIOperationAuth{}
	want := map[string]string{}
	for _, op := range r.Operations {
		ident := APIOperationIdentity{ScheduleID: o.ScheduleID, ServiceID: o.ID, Method: op.Method, Kind: APIDeclaredTemplate, SafePath: op.Path}
		in.Operations = append(in.Operations, APIProjectionOperation{Identity: ident, OriginID: o.ID, SourceID: "import-1", EvidenceID: "ev-1"})
		switch {
		case op.Path == "/combined":
			auth[op.ID] = APIOperationAuth{Conflict: true}
			want[op.Path] = "nil"
		case op.Auth != nil && op.Auth.Status == OfflineOpenAPIComplete:
			auth[op.ID] = APIOperationAuth{Tokens: op.Auth.Tokens}
			want[op.Path] = fmt.Sprintf("complete %v []", op.Auth.Tokens)
		default:
			want[op.Path] = "nil"
		}
	}
	got, err := BuildAPIOpenAPI31WithAuth(in, o.ID, nil, auth)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(got.Document)
	for _, bad := range []string{oaSentinel, "well-known", "hk", "\"security\":[{\"basic\""} {
		if strings.Contains(doc, bad) {
			t.Errorf("the projection holds %q", bad)
		}
	}
	var m map[string]any
	if err := json.Unmarshal(got.Document, &m); err != nil {
		t.Fatal(err)
	}
	if _, root := m["security"]; root {
		t.Error("a root security requirement was emitted")
	}
	schemes := m["components"].(map[string]any)["securitySchemes"].(map[string]any)
	for name := range schemes {
		if !strings.HasPrefix(name, "artex_") {
			t.Errorf("scheme name %q is not synthetic", name)
		}
	}
	if len(schemes) != 9 {
		t.Errorf("%d synthetic schemes, want the 9 non-none tokens: %v", len(schemes), schemes)
	}
	paths := m["paths"].(map[string]any)
	if a := paths["/combined"].(map[string]any)["get"].(map[string]any); a["x-artex-authentication"] != "conflict" || a["security"] != nil {
		t.Errorf("conflict projected as %v", a)
	}
	if a := paths["/unknown"].(map[string]any)["get"].(map[string]any); a["x-artex-authentication"] != "unknown" || a["security"] != nil {
		t.Errorf("no claim projected as %v", a)
	}
	if s := paths["/none"].(map[string]any)["get"].(map[string]any)["security"]; fmt.Sprint(s) != "[]" {
		t.Errorf("none projected as %v, want []", s)
	}
	back, err := NormalizeOfflineOpenAPI(context.Background(), got.Document, DefaultOfflineOpenAPILimits(), oaOrigin, oaPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Operations) != len(r.Operations) {
		t.Fatalf("round trip has %d operations, want %d", len(back.Operations), len(r.Operations))
	}
	for _, op := range back.Operations {
		if got := oaAuthOf(op); got != want[op.Path] {
			t.Errorf("%s: round trip auth %s, want %s", op.Path, got, want[op.Path])
		}
	}
	// A token outside the closed set, or an entry with neither tokens nor a conflict, is refused.
	for _, bad := range []APIOperationAuth{{Tokens: []string{"http_bearer"}}, {}} {
		if _, err := BuildAPIOpenAPI31WithAuth(in, o.ID, nil, map[string]APIOperationAuth{r.Operations[0].ID: bad}); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}
