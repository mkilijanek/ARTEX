package asm

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
)

// Exactly-at-cap budgets must not truncate; cap+1 must be reported.
func TestOpenAPISemanticBudgetBoundaries(t *testing.T) {
	spec := `{"openapi":"3.1.0","paths":{
		"/a":{"get":{"parameters":[{"name":"q","in":"query","schema":{"type":"string"}}]}},
		"/b":{"get":{"parameters":[{"name":"q","in":"query","schema":{"type":"string"}}]}}}}`
	run := func(mut func(*OfflineOpenAPILimits)) OfflineOpenAPIResult {
		lim := oaLaxLimits()
		mut(&lim)
		r, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec), lim, oaOrigin, oaPolicy())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := run(func(l *OfflineOpenAPILimits) { l.MaxOperations = 2 }); r.Coverage.Truncated || len(r.Operations) != 2 {
		t.Fatalf("operations at cap truncated: %+v", r.Coverage)
	}
	if r := run(func(l *OfflineOpenAPILimits) { l.MaxOperations = 1 }); !r.Coverage.Truncated || r.Coverage.OperationsOmitted != 1 {
		t.Fatalf("operations cap+1 not reported: %+v", r.Coverage)
	}
	if r := run(func(l *OfflineOpenAPILimits) { l.MaxParameters = 2 }); r.Coverage.Truncated {
		t.Fatalf("parameters at cap truncated: %+v", r.Coverage)
	}
	if r := run(func(l *OfflineOpenAPILimits) { l.MaxParameters = 1 }); !r.Coverage.Truncated || oaOmitted(r, "parameter_limit") != 1 {
		t.Fatalf("parameters cap+1 not reported: %+v", r.Coverage)
	}
	if r := run(func(l *OfflineOpenAPILimits) { l.MaxSchemaNodes = 2 }); r.Coverage.Truncated {
		t.Fatalf("schema nodes at cap truncated: %+v", r.Coverage)
	}
	if r := run(func(l *OfflineOpenAPILimits) { l.MaxSchemaNodes = 1 }); !r.Coverage.Truncated {
		t.Fatalf("schema nodes cap+1 not reported: %+v", r.Coverage)
	}
	for _, o := range run(func(l *OfflineOpenAPILimits) { l.MaxSchemaNodes = 1 }).Operations {
		for _, p := range o.Parameters {
			if p.Schema.Status == OfflineOpenAPIComplete && p.Schema.Types == nil {
				t.Fatal("nil Types would marshal as null")
			}
		}
	}
}

// Safe path (2048 bytes) and name (256 bytes) ceilings are exact.
func TestOpenAPIPathAndNameLengthBoundaries(t *testing.T) {
	okPath := "/" + strings.Repeat("a", 2047)
	badPath := "/" + strings.Repeat("a", 2048)
	okName := strings.Repeat("n", 256)
	badName := strings.Repeat("n", 257)
	spec := fmt.Sprintf(`{"openapi":"3.1.0","paths":{%q:{"get":{"parameters":[{"name":%q,"in":"query","schema":{"type":"string"}},{"name":%q,"in":"query","schema":{"type":"string"}}]}},%q:{"get":{}}}}`,
		okPath, okName, badName, badPath)
	r := oaNorm(t, spec)
	if len(r.Operations) != 1 || r.Operations[0].Path != okPath || len(r.Operations[0].Parameters) != 1 ||
		r.Operations[0].Parameters[0].Name != okName {
		t.Fatalf("cap value rejected or cap+1 accepted: ops=%d", len(r.Operations))
	}
	if oaOmitted(r, "path_invalid") != 1 || oaOmitted(r, "parameter_invalid") != 1 {
		t.Fatalf("cap+1 must be an explicit omission: %+v", r.Coverage.Omissions)
	}
}

// Malformed percent encodings, template breakage and path forms are never
// normalized into other identities.
func TestOpenAPIMalformedPathsRejected(t *testing.T) {
	for _, p := range []string{"/a%", "/a%2", "/a%zz", "/{", "/}", "/{}", "/{a", "/a}", "/{a{b}}", "//x", "x", "", "/a?b", "/a#b", `/a\b`, "/a b"} {
		spec := fmt.Sprintf(`{"openapi":"3.1.0","paths":{%q:{"get":{}}}}`, p)
		r := oaNorm(t, spec)
		if len(r.Operations) != 0 || oaOmitted(r, "path_invalid") != 1 {
			t.Errorf("path %q: ops=%d omissions=%+v", p, len(r.Operations), r.Coverage.Omissions)
		}
	}
	r := oaNorm(t, `{"openapi":"3.1.0","paths":{"/A%2Fb/":{"get":{}},"/a%2Fb/":{"get":{}}}}`)
	if len(r.Operations) != 2 || r.Operations[0].ID == r.Operations[1].ID {
		t.Fatal("case and encoded slash must stay distinct identities")
	}
}

var oaFuzzSeeds = []string{
	``, `{}`, `[]`, `{"openapi":"3.1.0","paths":{}}`, `{"openapi":"3.0.3","paths":{"/a":{"get":{}}}}`,
	`{"openapi":"3.1.0","paths":{"/a/{id}":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/T"}}}},"responses":{"200":{"$ref":"#/components/responses/R"},"default":{"description":"d"}}}}},"components":{"schemas":{"T":{"type":["object","null"],"properties":{"t":{"$ref":"#/components/schemas/T"},"l":{"type":"array","items":{"$ref":"#/components/schemas/T"}}}}},"responses":{"R":{"description":"r","headers":{"X-A":{"schema":{"type":"integer"}}}}}}}`,
	`{"openapi":"3.1.0","paths":{"/a":{"get":{"parameters":[{"$ref":"https://x.test/p"},{"name":"a","in":"query"},{"name":"a","in":"query"}],"responses":{"2XX":{"content":{"*/*":{"schema":{"oneOf":[{}]}}}}}}}}}`,
	`{"openapi":"3.1.0","paths":{"/a":{"get":{"x":1}}},"paths":{}}`,
	`{"openapi":"3.1.0","security":[{"k":[]}],"components":{"securitySchemes":{"k":{"type":"http","scheme":"bearer"}}},"paths":{"/a":{"get":{"security":[],"parameters":[{"name":"q","in":"query","schema":{"type":"string","format":"date-time","pattern":"x","enum":["x"],"default":"x","readOnly":true,"minLength":2}}]}}}}`,
	"{\"openapi\":\"3.1.0\",\"paths\":{\"/\xff\":{}}}",
	// #442: every scheme kind, an anonymous alternative, a combined requirement, an undefined and a referenced scheme.
	`{"openapi":"3.1.0","security":[{"a":["s"]},{}],"components":{"securitySchemes":{"a":{"type":"apiKey","in":"cookie","name":"secret"},"h":{"type":"http","scheme":"Digest"},"o":{"type":"oauth2"},"i":{"type":"openIdConnect"},"m":{"type":"mutualTLS"},"r":{"$ref":"#/components/securitySchemes/a"}}},"paths":{"/a":{"get":{}},"/b":{"get":{"security":[{"h":[]},{"o":[]},{"i":[]},{"m":[]}]}},"/c":{"get":{"security":[{"a":[],"h":[]}]}},"/d":{"get":{"security":[{"x":[]}]}},"/e":{"get":{"security":[{"r":[]}]}},"/f":{"get":{"security":{}}}}}`,
}

// FuzzOfflineOpenAPIInvariants asserts the safety invariants for arbitrary
// input: no panic, bounded output, deterministic canonical bytes, valid
// partial coverage and no echo of the untrusted sentinel. The seeds also run
// as ordinary regression cases under `go test`.
func FuzzOfflineOpenAPIInvariants(f *testing.F) {
	for _, s := range oaFuzzSeeds {
		f.Add([]byte(s))
	}
	lim := DefaultOfflineOpenAPILimits()
	lim.JSON.MaxBytes, lim.MaxOperations, lim.MaxParameters, lim.MaxSchemaNodes = 64<<10, 50, 100, 200
	f.Fuzz(func(t *testing.T, data []byte) {
		r1, err1 := NormalizeOfflineOpenAPI(context.Background(), data, lim, oaOrigin, oaPolicy())
		r2, err2 := NormalizeOfflineOpenAPI(context.Background(), data, lim, oaOrigin, oaPolicy())
		if (err1 == nil) != (err2 == nil) {
			t.Fatal("non-deterministic acceptance")
		}
		if err1 != nil {
			if len(err1.Error()) > 200 {
				t.Fatal("error text unexpectedly large")
			}
			return
		}
		b1, e1 := r1.CanonicalJSON()
		b2, e2 := r2.CanonicalJSON()
		if e1 != nil || e2 != nil || !bytes.Equal(b1, b2) {
			t.Fatal("non-deterministic canonical output")
		}
		if !r1.Coverage.Partial || r1.Basis != "declared" || len(r1.Operations) > lim.MaxOperations {
			t.Fatalf("coverage/limit invariant broken: %+v", r1.Coverage)
		}
		if r1.Coverage.OperationsEmitted != len(r1.Operations) {
			t.Fatal("operations_emitted mismatch")
		}
		params := 0
		for _, op := range r1.Operations {
			params += len(op.Parameters)
			for _, rs := range op.Responses {
				params += len(rs.Headers)
			}
		}
		if params > lim.MaxParameters {
			t.Fatalf("parameter budget exceeded: %d", params)
		}
		// Only fields the policy covers are checked; media types are not
		// policy-filtered and may legitimately contain any safe text.
		bad := func(s string) bool { return strings.Contains(strings.ToLower(s), "secret") }
		// #323: a carried format is an allowlisted token and every constraint a claim-model constraint (a presence flag or
		// an integer bound), never nullable (its own field).
		tokens := func(n OfflineOpenAPISchemaNode) {
			if n.Format != "" && !apiSchemaFormats[n.Format] {
				t.Fatalf("format outside the allowlist: %q", n.Format)
			}
			for _, c := range n.Constraints {
				if !validAPISchemaConstraint(c) || c == "nullable" {
					t.Fatalf("constraint is not a claim-model constraint: %q", c)
				}
			}
		}
		nodes := func(ns []OfflineOpenAPISchemaNode) {
			for _, n := range ns {
				tokens(n)
				for _, seg := range n.Path {
					if bad(seg.Name) {
						t.Fatal("policy-suppressed property name emitted")
					}
				}
			}
		}
		for _, op := range r1.Operations {
			if bad(op.Path) {
				t.Fatal("policy-suppressed path emitted")
			}
			// #442: documented security is a token of the closed set, sorted and distinct, and only on complete security.
			if a := op.Auth; a != nil {
				switch {
				case a.Status == OfflineOpenAPIComplete && (len(a.Tokens) == 0 || len(a.Reasons) != 0):
					t.Fatalf("complete auth without tokens or with reasons: %+v", a)
				case a.Status == OfflineOpenAPIPartial && (len(a.Tokens) != 0 || len(a.Reasons) != 1 || op.Status != OfflineOpenAPIPartial):
					t.Fatalf("partial auth with tokens, or on a complete operation: %+v", a)
				case a.Status != OfflineOpenAPIComplete && a.Status != OfflineOpenAPIPartial:
					t.Fatalf("auth status %q", a.Status)
				}
				for i, tok := range a.Tokens {
					if !ValidAPIAuthToken(tok) || (i > 0 && a.Tokens[i-1] >= tok) {
						t.Fatalf("auth tokens outside the closed set or unsorted: %v", a.Tokens)
					}
				}
			}
			ps := append([]OfflineOpenAPIParameter{}, op.Parameters...)
			bodies := []OfflineOpenAPIBody{}
			if op.RequestBody != nil {
				bodies = append(bodies, op.RequestBody.Bodies...)
			}
			for _, rs := range op.Responses {
				ps = append(ps, rs.Headers...)
				bodies = append(bodies, rs.Bodies...)
			}
			for _, p := range ps {
				tokens(p.Schema)
				if bad(p.Name) {
					t.Fatal("policy-suppressed parameter name emitted")
				}
			}
			for _, b := range bodies {
				nodes(b.Nodes)
			}
		}
	})
}

// The 4096-byte encoded schema path ceiling (APIParameterKey) is exact and
// over-long paths are omitted explicitly rather than keyed or truncated.
func TestOpenAPISchemaPathByteBoundary(t *testing.T) {
	const levels = 20
	chain := func(last int) []APIPathSegment {
		p := make([]APIPathSegment, 0, levels)
		for i := 0; i < levels-1; i++ {
			p = append(p, APIPathSegment{Kind: "property", Name: strings.Repeat("a", 180)})
		}
		return append(p, APIPathSegment{Kind: "property", Name: strings.Repeat("b", last)})
	}
	keyable := func(last int) bool {
		_, err := APIParameterKey(APIParameterIdentity{ScheduleID: 7, OperationID: strings.Repeat("0", 64), Direction: "request",
			Location: "body", MediaType: "application/json", BodyPath: chain(last)})
		return err == nil
	}
	edge := 0
	for l := 1; l <= 256; l++ {
		if keyable(l) {
			edge = l
		}
	}
	if edge < 1 || edge >= 256 || keyable(edge+1) {
		t.Fatalf("could not locate the 4096-byte boundary: %d", edge)
	}
	spec := func(last int) string {
		var open, closeS strings.Builder
		for i := 0; i < levels; i++ {
			name := strings.Repeat("a", 180)
			if i == levels-1 {
				name = strings.Repeat("b", last)
			}
			fmt.Fprintf(&open, `{"type":"object","properties":{%q:`, name)
			closeS.WriteString(`}}`)
		}
		return `{"openapi":"3.1.0","paths":{"/p":{"post":{"requestBody":{"content":{"application/json":{"schema":` +
			open.String() + `{"type":"string"}` + closeS.String() + `}}}}}}}`
	}
	lim := oaLaxLimits()
	lim.JSON.MaxDepth = 64
	r, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec(edge)), lim, oaOrigin, oaPolicy())
	if err != nil {
		t.Fatal(err)
	}
	b := oaBody(t, oaOp(t, r, "POST", "/p"), "application/json")
	if len(b.Nodes) != levels+1 || oaOmitted(r, "schema_path_unkeyable") != 0 {
		t.Fatalf("at-cap path dropped: nodes=%d %+v", len(b.Nodes), r.Coverage.Omissions)
	}
	r, err = NormalizeOfflineOpenAPI(context.Background(), []byte(spec(edge+1)), lim, oaOrigin, oaPolicy())
	if err != nil {
		t.Fatal(err)
	}
	b = oaBody(t, oaOp(t, r, "POST", "/p"), "application/json")
	if len(b.Nodes) != levels || oaOmitted(r, "schema_path_unkeyable") == 0 || oaOp(t, r, "POST", "/p").Status != OfflineOpenAPIPartial {
		t.Fatalf("over-cap path not omitted explicitly: nodes=%d %+v", len(b.Nodes), r.Coverage.Omissions)
	}
}

// RejectOnBudget: at-cap passes, cap+1 returns a content-free error, and the
// default (truncate with coverage) is unchanged.
func TestOpenAPIRejectOnBudget(t *testing.T) {
	spec := `{"openapi":"3.1.0","info":{"title":"` + oaSentinel + `"},"paths":{
		"/a":{"get":{"parameters":[{"name":"q","in":"query","schema":{"type":"string"}}],"responses":{"200":{"description":"` + oaSentinel + `"}}}},
		"/b":{"get":{"parameters":[{"name":"q","in":"query","schema":{"type":"string"}}]}}}}`
	for name, tc := range map[string]struct {
		mut    func(*OfflineOpenAPILimits)
		reject bool
	}{
		"operations at cap":   {func(l *OfflineOpenAPILimits) { l.MaxOperations = 2 }, false},
		"operations cap+1":    {func(l *OfflineOpenAPILimits) { l.MaxOperations = 1 }, true},
		"parameters at cap":   {func(l *OfflineOpenAPILimits) { l.MaxParameters = 2 }, false},
		"parameters cap+1":    {func(l *OfflineOpenAPILimits) { l.MaxParameters = 1 }, true},
		"schema nodes at cap": {func(l *OfflineOpenAPILimits) { l.MaxSchemaNodes = 2 }, false},
		"schema nodes cap+1":  {func(l *OfflineOpenAPILimits) { l.MaxSchemaNodes = 1 }, true},
	} {
		strict := DefaultOfflineOpenAPILimits()
		tc.mut(&strict)
		strict.RejectOnBudget = true
		r, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec), strict, oaOrigin, oaPolicy())
		if (err != nil) != tc.reject {
			t.Errorf("%s: strict err=%v", name, err)
			continue
		}
		if tc.reject {
			if strings.Contains(err.Error(), oaSentinel) || len(r.Operations) != 0 || r.Basis != "" {
				t.Errorf("%s: rejection must carry no content: %v %+v", name, err, r)
			}
			lax := strict
			lax.RejectOnBudget = false
			if r, err := NormalizeOfflineOpenAPI(context.Background(), []byte(spec), lax, oaOrigin, oaPolicy()); err != nil || !r.Coverage.Truncated {
				t.Errorf("%s: default policy must still truncate with coverage", name)
			}
		}
	}
	// Ref budgets and over-deep ref chains also reject.
	refSpec := `{"openapi":"3.1.0","paths":{"/d":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{
		"a":{"$ref":"#/components/schemas/A"},"b":{"$ref":"#/components/schemas/A"}}}}}}}}},"components":{"schemas":{"A":{"type":"string"}}}}`
	for refs, reject := range map[int]bool{2: false, 1: true} {
		lim := DefaultOfflineOpenAPILimits()
		lim.MaxRefs, lim.RejectOnBudget = refs, true
		_, err := NormalizeOfflineOpenAPI(context.Background(), []byte(refSpec), lim, oaOrigin, oaPolicy())
		if (err != nil) != reject {
			t.Errorf("refs=%d err=%v", refs, err)
		}
	}
	// A cycle is declared structure, not a budget: still accepted in strict mode.
	cyc := `{"openapi":"3.1.0","paths":{"/c":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/S"}}}}}}},"components":{"schemas":{"S":{"$ref":"#/components/schemas/S"}}}}`
	lim := DefaultOfflineOpenAPILimits()
	lim.RejectOnBudget = true
	if _, err := NormalizeOfflineOpenAPI(context.Background(), []byte(cyc), lim, oaOrigin, oaPolicy()); err != nil {
		t.Fatalf("cycle must stay partial, not rejected: %v", err)
	}
}
