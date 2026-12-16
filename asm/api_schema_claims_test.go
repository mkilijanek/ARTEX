package asm

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

var apiSchemaT0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func apiSchemaID(c byte) string { return strings.Repeat(string(c), 64) }

func obsClaim(param, kind, value, rev string, at int) APISchemaClaim {
	return APISchemaClaim{ParameterID: param, Fact: APISchemaFactObserved, Kind: kind, Value: value,
		Confidence: "high", SourceID: "scan-1", RevisionID: rev, ObservedAt: apiSchemaT0.Add(time.Duration(at) * time.Hour)}
}

func docClaim(param, kind, value, source, rev string, at int) APISchemaClaim {
	return APISchemaClaim{ParameterID: param, Fact: APISchemaFactDocumented, Kind: kind, Value: value,
		Confidence: "medium", SourceID: source, RevisionID: rev, ObservedAt: apiSchemaT0.Add(time.Duration(at) * time.Hour)}
}

// apiSchemaPermute deterministically reorders claims (rotation, then reversal
// of every other block) so tests need no random source.
func apiSchemaPermute(in []APISchemaClaim, seed int) {
	if len(in) == 0 {
		return
	}
	k := (seed*7 + 1) % len(in)
	rotated := append(append([]APISchemaClaim{}, in[k:]...), in[:k]...)
	copy(in, rotated)
	if seed%2 == 1 {
		for i, j := 0, len(in)-1; i < j; i, j = i+1, j-1 {
			in[i], in[j] = in[j], in[i]
		}
	}
	for i := 0; i+1 < len(in); i += 3 {
		in[i], in[i+1] = in[i+1], in[i]
	}
}

func mustAggregate(t *testing.T, claims []APISchemaClaim) APISchemaAggregate {
	t.Helper()
	agg, err := AggregateAPISchemaClaims(claims)
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	return agg
}

func apiSchemaFieldOf(t *testing.T, agg APISchemaAggregate, id string) APISchemaField {
	t.Helper()
	for _, f := range agg.Fields {
		if f.ParameterID == id {
			return f
		}
	}
	t.Fatalf("field %s missing", id[:4])
	return APISchemaField{}
}

func apiSchemaSlotOf(f APISchemaField, kind, name string) *APISchemaSlot {
	for i := range f.Documented {
		if f.Documented[i].Kind == kind && f.Documented[i].Name == name {
			return &f.Documented[i]
		}
	}
	return nil
}

func TestAPISchemaHeterogeneousArrayIsUnion(t *testing.T) {
	item := apiSchemaID('a')
	agg := mustAggregate(t, []APISchemaClaim{
		obsClaim(item, "type", "object", "r1", 0),
		obsClaim(item, "type", "string", "r1", 0),
		obsClaim(item, "type", "string", "r2", 1),
	})
	f := apiSchemaFieldOf(t, agg, item)
	if strings.Join(f.ObservedTypes, ",") != "object,string" || f.ObservedRevisions != 2 {
		t.Fatalf("union: %+v", f)
	}
	if f.Requiredness != APISchemaRequirednessNone || len(f.Documented) != 0 || f.Conflict {
		t.Fatalf("observation inferred schema facts: %+v", f)
	}
}

func TestAPISchemaSimilarNamesNeverMerge(t *testing.T) {
	op := apiSchemaID('f')
	keyOf := func(name string) string {
		k, err := APIParameterKey(APIParameterIdentity{ScheduleID: 1, OperationID: op, Direction: "response",
			ResponseSelector: "200", Location: "body", MediaType: "application/json",
			BodyPath: []APIPathSegment{{Kind: "property", Name: name}}})
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	a, b := keyOf("userId"), keyOf("user_id")
	agg := mustAggregate(t, []APISchemaClaim{obsClaim(a, "type", "string", "r1", 0), obsClaim(b, "type", "number", "r1", 0)})
	if len(agg.Fields) != 2 || apiSchemaFieldOf(t, agg, a).ObservedTypes[0] != "string" ||
		apiSchemaFieldOf(t, agg, b).ObservedTypes[0] != "number" {
		t.Fatalf("similar names merged: %+v", agg)
	}
}

func TestAPISchemaResponseSelectorsStayDistinct(t *testing.T) {
	op := apiSchemaID('f')
	ids := map[string]string{}
	var claims []APISchemaClaim
	for i, sel := range []string{"200", "400", "default"} {
		k, err := APIParameterKey(APIParameterIdentity{ScheduleID: 1, OperationID: op, Direction: "response",
			ResponseSelector: sel, Location: "body", MediaType: "application/json",
			BodyPath: []APIPathSegment{{Kind: "property", Name: "code"}}})
		if err != nil {
			t.Fatal(err)
		}
		ids[sel] = k
		claims = append(claims, obsClaim(k, "type", []string{"number", "string", "object"}[i], "r1", 0))
	}
	agg := mustAggregate(t, claims)
	if len(agg.Fields) != 3 {
		t.Fatalf("selectors merged: %d", len(agg.Fields))
	}
	for sel, want := range map[string]string{"200": "number", "400": "string", "default": "object"} {
		if got := apiSchemaFieldOf(t, agg, ids[sel]).ObservedTypes; len(got) != 1 || got[0] != want {
			t.Fatalf("%s: %v", sel, got)
		}
	}
}

func TestAPISchemaMissingInLaterSampleKeepsType(t *testing.T) {
	p, q := apiSchemaID('a'), apiSchemaID('b')
	agg := mustAggregate(t, []APISchemaClaim{
		obsClaim(p, "type", "string", "r1", 0), obsClaim(q, "type", "number", "r1", 0),
		obsClaim(q, "type", "number", "r2", 1), // p absent in r2
	})
	f := apiSchemaFieldOf(t, agg, p)
	if len(f.ObservedTypes) != 1 || f.Requiredness != APISchemaRequirednessNone {
		t.Fatalf("absence changed field: %+v", f)
	}
	// Present in every sample still proves nothing about requiredness.
	if g := apiSchemaFieldOf(t, agg, q); g.Requiredness != APISchemaRequirednessNone || g.ObservedRevisions != 2 {
		t.Fatalf("requiredness inferred from samples: %+v", g)
	}
}

func TestAPISchemaSingleSampleNeverYieldsRequiredness(t *testing.T) {
	p := apiSchemaID('a')
	for _, v := range []string{"required", "optional", "unknown"} {
		if _, err := AggregateAPISchemaClaims([]APISchemaClaim{obsClaim(p, "requiredness", v, "r1", 0)}); err == nil {
			t.Fatalf("observed requiredness %q accepted", v)
		}
	}
	agg := mustAggregate(t, []APISchemaClaim{docClaim(p, "requiredness", "required", "spec-1", "s1", 0)})
	if apiSchemaFieldOf(t, agg, p).Requiredness != APISchemaRequired {
		t.Fatal("documented requiredness lost")
	}
}

func TestAPISchemaDocumentedConflictKeepsBothSources(t *testing.T) {
	p := apiSchemaID('a')
	agg := mustAggregate(t, []APISchemaClaim{
		docClaim(p, "constraint", "max_length=64", "spec-a", "a1", 0),
		docClaim(p, "constraint", "max_length=128", "spec-b", "b1", 0),
		docClaim(p, "constraint", "min_length=1", "spec-a", "a1", 0), // only A states it: no conflict
		docClaim(p, "auth", "oauth2", "spec-a", "a1", 0),
		docClaim(p, "auth", "api_key_header", "spec-b", "b1", 0),
		docClaim(p, "requiredness", "required", "spec-a", "a1", 0),
		docClaim(p, "requiredness", "optional", "spec-b", "b1", 0),
	})
	f := apiSchemaFieldOf(t, agg, p)
	if !f.Conflict || f.Requiredness != APISchemaRequirednessNone {
		t.Fatalf("conflict hidden or winner chosen: %+v", f)
	}
	for _, c := range []struct {
		kind, name string
		conflict   bool
	}{{"constraint", "max_length", true}, {"constraint", "min_length", false}, {"auth", "", true}, {"requiredness", "", true}} {
		s := apiSchemaSlotOf(f, c.kind, c.name)
		if s == nil || s.Conflict != c.conflict {
			t.Fatalf("slot %s/%s: %+v", c.kind, c.name, s)
		}
		if c.conflict && (len(s.Sources) != 2 || s.Sources[0].SourceID != "spec-a" || s.Sources[1].SourceID != "spec-b") {
			t.Fatalf("sources not side by side: %+v", s)
		}
	}
}

func TestAPISchemaLatestRevisionPerSource(t *testing.T) {
	p := apiSchemaID('a')
	agg := mustAggregate(t, []APISchemaClaim{
		docClaim(p, "type", "string", "spec-a", "a1", 0),
		docClaim(p, "type", "integer", "spec-a", "a2", 1),
		docClaim(p, "type", "integer", "spec-b", "b1", 0),
	})
	s := apiSchemaSlotOf(apiSchemaFieldOf(t, agg, p), "type", "")
	if s == nil || s.Conflict || s.Sources[0].RevisionID != "a2" {
		t.Fatalf("superseded revision kept: %+v", s)
	}
}

func TestAPISchemaOrderIndependentAndIdempotent(t *testing.T) {
	p, q, r := apiSchemaID('a'), apiSchemaID('b'), apiSchemaID('c')
	base := []APISchemaClaim{
		obsClaim(p, "type", "string", "r1", 0), obsClaim(p, "type", "null", "r2", 2),
		obsClaim(p, "media_type", "application/json", "r1", 0), obsClaim(q, "auth", "http_bearer", "r1", 0),
		docClaim(q, "format", "uuid", "spec-a", "a1", 0), docClaim(q, "format", "email", "spec-b", "b1", 1),
		docClaim(r, "ref", p, "spec-a", "a1", 0), docClaim(r, "constraint", "has_pattern", "spec-a", "a1", 0),
	}
	want, _ := json.Marshal(mustAggregate(t, base))
	for i := 0; i < 20; i++ {
		in := append([]APISchemaClaim{}, base...)
		in = append(in, base[i%len(base)], base[(i*5+3)%len(base)])
		apiSchemaPermute(in, i)
		got, _ := json.Marshal(mustAggregate(t, in))
		if string(got) != string(want) {
			t.Fatalf("order/duplicate dependent:\n%s\n%s", got, want)
		}
	}
	// Same claim, other time: collapses to min/max regardless of order.
	late := obsClaim(p, "type", "string", "r1", 5)
	a := apiSchemaFieldOf(t, mustAggregate(t, append([]APISchemaClaim{late}, base...)), p)
	b := apiSchemaFieldOf(t, mustAggregate(t, append(append([]APISchemaClaim{}, base...), late)), p)
	if !a.FirstObservedAt.Equal(apiSchemaT0) || !a.LastObservedAt.Equal(apiSchemaT0.Add(5*time.Hour)) ||
		!a.LastObservedAt.Equal(b.LastObservedAt) {
		t.Fatalf("time collapse: %+v %+v", a, b)
	}
	// Same claim, other confidence: inconsistent input, refused.
	bad := base[0]
	bad.Confidence = "low"
	if _, err := AggregateAPISchemaClaims(append([]APISchemaClaim{bad}, base...)); err == nil {
		t.Fatal("inconsistent duplicate accepted")
	}
}

func TestAPISchemaRefusesSampleAndSecretValues(t *testing.T) {
	p := apiSchemaID('a')
	bad := []APISchemaClaim{
		docClaim(p, "format", "sk_live_51HabcdefghijklmnopQRST", "spec-a", "a1", 0),
		docClaim(p, "type", "eyJhbGciOiJIUzI1NiJ9", "spec-a", "a1", 0),
		docClaim(p, "constraint", "a@b.c", "spec-a", "a1", 0),
		docClaim(p, "constraint", "12345", "spec-a", "a1", 0),
		docClaim(p, "constraint", "max_length=12345678901", "spec-a", "a1", 0),
		docClaim(p, "constraint", "max_length", "spec-a", "a1", 0),
		docClaim(p, "constraint", "max_length=007", "spec-a", "a1", 0),
		docClaim(p, "constraint", "has_enum=admin", "spec-a", "a1", 0),
		docClaim(p, "constraint", "pattern=^AKIA[0-9A-Z]{16}$", "spec-a", "a1", 0),
		docClaim(p, "auth", "Bearer abc.def", "spec-a", "a1", 0),
		docClaim(p, "media_type", "application/json; token=abc", "spec-a", "a1", 0),
		docClaim(p, "media_type", "Application/JSON", "spec-a", "a1", 0),
		docClaim(p, "media_type", "application/*", "spec-a", "a1", 0),
		docClaim(p, "media_type", "application/sk_live_51habcdef", "spec-a", "a1", 0),
		docClaim(p, "media_type", "x-token/json", "spec-a", "a1", 0),
		docClaim(p, "media_type", "application/"+strings.Repeat("ab12", 17), "spec-a", "a1", 0),
		docClaim(p, "ref", "../definitions/User", "spec-a", "a1", 0),
		docClaim(p, "requiredness", "unknown", "spec-a", "a1", 0),
		docClaim(p, "example", "x", "spec-a", "a1", 0),
		obsClaim(p, "type", "integer", "r1", 0), // samples cannot tell integer from number
		obsClaim(p, "format", "email", "r1", 0),
		obsClaim(p, "constraint", "max_length=3", "r1", 0),
		obsClaim(p, "ref", apiSchemaID('b'), "r1", 0),
	}
	for i, c := range bad {
		_, err := AggregateAPISchemaClaims([]APISchemaClaim{c})
		if err == nil {
			t.Fatalf("case %d accepted", i)
		}
		if strings.Contains(err.Error(), c.Value) {
			t.Fatalf("case %d echoes value", i)
		}
	}
	good := docClaim(p, "type", "string", "spec-a", "a1", 0)
	for i, mutate := range []func(*APISchemaClaim){
		func(c *APISchemaClaim) { c.Confidence = "" },
		func(c *APISchemaClaim) { c.Confidence = "0.9" },
		func(c *APISchemaClaim) { c.Fact = "declared" },
		func(c *APISchemaClaim) { c.ParameterID = strings.ToUpper(c.ParameterID) },
		func(c *APISchemaClaim) { c.SourceID = "src/1" },
		func(c *APISchemaClaim) { c.RevisionID = "" },
		func(c *APISchemaClaim) { c.ObservedAt = time.Time{} },
	} {
		c := good
		mutate(&c)
		if _, err := AggregateAPISchemaClaims([]APISchemaClaim{c}); err == nil {
			t.Fatalf("envelope case %d accepted", i)
		}
	}
	for _, v := range []string{"max_length=0", "minimum=-5", "unique_items", "has_enum"} {
		mustAggregate(t, []APISchemaClaim{docClaim(p, "constraint", v, "spec-a", "a1", 0)})
	}
	mustAggregate(t, []APISchemaClaim{docClaim(p, "media_type", "application/vnd.api+json", "spec-a", "a1", 0)})
	// Known residual: a lowercase alphanumeric subtype up to 64 bytes is a
	// structural token and passes, exactly as it does in the parameter key.
	mustAggregate(t, []APISchemaClaim{docClaim(p, "media_type", "text/"+strings.Repeat("0f", 20), "spec-a", "a1", 0)})
}

func TestAPISchemaCapsArePartialNotSilent(t *testing.T) {
	p := apiSchemaID('a')
	var claims []APISchemaClaim
	for i := 0; i < apiSchemaMaxSources+3; i++ {
		claims = append(claims, docClaim(p, "type", "string", fmt.Sprintf("spec-%02d", i), "r", 0))
	}
	agg := mustAggregate(t, claims)
	f := apiSchemaFieldOf(t, agg, p)
	if !agg.Partial || agg.Omitted != 3 || !f.Partial || len(f.Documented[0].Sources) != apiSchemaMaxSources {
		t.Fatalf("source cap: partial=%v omitted=%d", agg.Partial, agg.Omitted)
	}
	// Order independent under the cap: the same sources are kept.
	apiSchemaPermute(claims, 3)
	a, _ := json.Marshal(agg)
	b, _ := json.Marshal(mustAggregate(t, claims))
	if string(a) != string(b) {
		t.Fatal("cap keeps an order-dependent subset")
	}

	claims = nil
	for i := 0; i < apiSchemaMaxRefs+2; i++ {
		claims = append(claims, docClaim(p, "ref", fmt.Sprintf("%064x", i+1), "spec-a", "a1", 0))
	}
	agg = mustAggregate(t, claims)
	if f := apiSchemaFieldOf(t, agg, p); !agg.Partial || len(f.Refs) != apiSchemaMaxRefs || agg.Omitted < 2 {
		t.Fatalf("ref cap: %+v", agg.Omitted)
	}

	claims = make([]APISchemaClaim, 0, apiSchemaMaxFields+1)
	for i := 0; i <= apiSchemaMaxFields; i++ {
		claims = append(claims, obsClaim(fmt.Sprintf("%064x", i), "type", "string", "r1", 0))
	}
	agg = mustAggregate(t, claims)
	if !agg.Partial || agg.Omitted != 1 || len(agg.Fields) != apiSchemaMaxFields {
		t.Fatalf("field cap: %d %d", agg.Omitted, len(agg.Fields))
	}

	over := make([]APISchemaClaim, apiSchemaMaxClaims+1)
	for i := range over {
		over[i] = obsClaim(p, "type", "string", "r1", 0)
	}
	if _, err := AggregateAPISchemaClaims(over); err == nil {
		t.Fatal("oversized input accepted")
	}
}

func TestAPISchemaRefsSharedCyclicBounded(t *testing.T) {
	a, b, c, d := apiSchemaID('a'), apiSchemaID('b'), apiSchemaID('c'), apiSchemaID('d')
	// Shared (diamond) node d, no cycle.
	agg := mustAggregate(t, []APISchemaClaim{
		docClaim(a, "ref", b, "spec-a", "s1", 0), docClaim(a, "ref", c, "spec-a", "s1", 0),
		docClaim(b, "ref", d, "spec-a", "s1", 0), docClaim(c, "ref", d, "spec-a", "s1", 0),
		docClaim(d, "type", "object", "spec-a", "s1", 0),
	})
	w, err := WalkAPISchemaRefs(agg, a)
	if err != nil || w.Cyclic || w.Partial || strings.Join(w.Reached, ",") != b+","+c+","+d {
		t.Fatalf("diamond: %+v %v", w, err)
	}
	// Cycle a -> b -> a and self reference: an edge, walked once.
	for _, claims := range [][]APISchemaClaim{
		{docClaim(a, "ref", b, "spec-a", "s1", 0), docClaim(b, "ref", a, "spec-a", "s1", 0)},
		{docClaim(a, "ref", a, "spec-a", "s1", 0)},
	} {
		w, err = WalkAPISchemaRefs(mustAggregate(t, claims), a)
		if err != nil || !w.Cyclic || w.Partial {
			t.Fatalf("cycle: %+v %v", w, err)
		}
	}
	// Unresolved target is reported, not invented.
	w, _ = WalkAPISchemaRefs(mustAggregate(t, []APISchemaClaim{docClaim(a, "ref", b, "spec-a", "s1", 0)}), a)
	if len(w.Unresolved) != 1 || w.Unresolved[0] != b {
		t.Fatalf("unresolved: %+v", w)
	}
	// Chain of 33 hops: explicit partial at 32.
	var chain []APISchemaClaim
	for i := 0; i < apiSchemaMaxRefHops+1; i++ {
		chain = append(chain, docClaim(fmt.Sprintf("%064x", i), "ref", fmt.Sprintf("%064x", i+1), "spec-a", "s1", 0))
	}
	chainAgg := mustAggregate(t, chain)
	w, err = WalkAPISchemaRefs(chainAgg, fmt.Sprintf("%064x", 0))
	if err != nil || !w.Partial || len(w.Reached) != apiSchemaMaxRefHops {
		t.Fatalf("hop cap: partial=%v reached=%d %v", w.Partial, len(w.Reached), err)
	}
	w, err = WalkAPISchemaRefs(chainAgg, fmt.Sprintf("%064x", 2))
	if err != nil || w.Partial || len(w.Reached) != apiSchemaMaxRefHops-1 {
		t.Fatalf("within cap: partial=%v reached=%d", w.Partial, len(w.Reached))
	}
	if _, err := WalkAPISchemaRefs(chainAgg, "x"); err == nil {
		t.Fatal("invalid start accepted")
	}
}

// #530: a bound claim outside its JSON Schema range (a negative length, item or property count, a multipleOf not above
// 0) is not a valid claim, so a reader of stored claims withholds it; the signed bounds take any integer.
func TestAPISchemaBoundRanges(t *testing.T) {
	cases := map[string]struct{ refused, accepted []string }{}
	for _, name := range []string{"min_length", "max_length", "min_items", "max_items", "min_properties", "max_properties"} {
		cases[name] = struct{ refused, accepted []string }{[]string{"-1", "-999999999"}, []string{"0", "1", "999999999"}}
	}
	cases["multiple_of"] = struct{ refused, accepted []string }{[]string{"0", "-1"}, []string{"1", "999999999"}}
	for _, name := range []string{"minimum", "maximum", "exclusive_minimum", "exclusive_maximum"} {
		cases[name] = struct{ refused, accepted []string }{nil, []string{"-999999999", "-1", "0", "1"}}
	}
	if len(cases) != len(apiSchemaBoundConstraints) {
		t.Fatalf("%d bound names tested, the claim model has %d", len(cases), len(apiSchemaBoundConstraints))
	}
	id := apiSchemaID('a')
	for name, c := range cases {
		for _, bounds := range []struct {
			list []string
			want bool
		}{{c.refused, false}, {c.accepted, true}} {
			for _, b := range bounds.list {
				v := name + "=" + b
				if got := ValidAPISchemaClaim(docClaim(id, APISchemaKindConstraint, v, "spec-a", "a1", 0)); got != bounds.want {
					t.Errorf("ValidAPISchemaClaim(%s) = %v", v, got)
				}
				if got := ValidAPISchemaClaimValue(APISchemaFactDocumented, APISchemaKindConstraint, v); got != bounds.want {
					t.Errorf("ValidAPISchemaClaimValue(%s) = %v", v, got)
				}
			}
		}
	}
}

// #530: the importer and the claim model share one range rule. For every bound keyword the importer reads, a value it
// accepts is a valid stored claim and a value it refuses is not, at and around each range edge.
func TestAPISchemaBoundRangeMatchesImporter(t *testing.T) {
	names := map[string]bool{"exclusive_minimum": true, "exclusive_maximum": true}
	for _, k := range oaBoundKeywords {
		names[k.name] = true
	}
	if len(names) != len(apiSchemaBoundConstraints) {
		t.Fatalf("the importer reads %d bound names, the claim model has %d", len(names), len(apiSchemaBoundConstraints))
	}
	for name := range names {
		for _, n := range []string{"-2", "-1", "0", "1", "2"} {
			c, imported := oaBound(name, json.Number(n))
			stored := ValidAPISchemaClaimValue(APISchemaFactDocumented, APISchemaKindConstraint, name+"="+n)
			if c != name+"="+n || imported != stored {
				t.Errorf("%s=%s: importer %q %v, stored claim %v", name, n, c, imported, stored)
			}
		}
	}
}
