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
		lim := DefaultOfflineOpenAPILimits()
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
	"{\"openapi\":\"3.1.0\",\"paths\":{\"/\xff\":{}}}",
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
		data = bytes.ReplaceAll(data, []byte("secret"), []byte("pub"))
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
		if bytes.Contains(b1, []byte("secret")) {
			t.Fatal("policy-suppressed name emitted")
		}
	})
}
