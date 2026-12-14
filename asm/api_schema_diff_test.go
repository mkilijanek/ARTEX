package asm

import (
	"encoding/json"
	"testing"
)

func apiSchemaRevision(kind, rev, coverage string, params ...string) APIRevision {
	op := apiSchemaID('f')
	r := APIRevision{ScheduleID: 1, SourceID: "spec-a", SourceKind: kind, RevisionID: rev,
		ScopeRevision: "scope-1", ParserRevision: "parser-1", PolicyRevision: "policy-1",
		Coverage: coverage, Operations: []string{op}}
	if kind == "observation" {
		r.SourceID = "scan-1"
	}
	for _, p := range params {
		r.Parameters = append(r.Parameters, APIRevisionParameter{ID: p, OperationID: op})
	}
	return r
}

func apiSchemaKinds(d APISchemaDiff) []string {
	out := []string{}
	for _, c := range d.Changes {
		out = append(out, c.Kind+":"+c.ClaimKind+":"+c.Slot)
	}
	return out
}

func mustDiff(t *testing.T, prev *APISchemaSnapshot, cur APISchemaSnapshot) APISchemaDiff {
	t.Helper()
	d, err := DiffAPISchema(prev, cur)
	if err != nil {
		t.Fatalf("diff: %v", err)
	}
	return d
}

func TestAPISchemaDiffObservedTypes(t *testing.T) {
	p, q := apiSchemaID('a'), apiSchemaID('b')
	prev := APISchemaSnapshot{Revision: apiSchemaRevision("observation", "r1", "partial", p, q),
		Claims: []APISchemaClaim{obsClaim(p, "type", "string", "r1", 0)}}
	// r2: p absent from the sample, q gains a first type, p history kept.
	cur := APISchemaSnapshot{Revision: apiSchemaRevision("observation", "r2", "partial", q),
		Claims: []APISchemaClaim{obsClaim(p, "type", "string", "r1", 0), obsClaim(q, "type", "object", "r2", 1)}}
	d := mustDiff(t, &prev, cur)
	if d.Comparison != "compared" || d.NegativeAllowed || len(d.Changes) != 1 ||
		d.Changes[0].Kind != APISchemaTypeAdded || d.Changes[0].ParameterID != q {
		t.Fatalf("observed diff: %+v", d)
	}
	// r3: p gains null; a caller that omits history still never yields removal.
	next := APISchemaSnapshot{Revision: apiSchemaRevision("observation", "r3", "partial", p),
		Claims: []APISchemaClaim{obsClaim(p, "type", "null", "r3", 2)}}
	d = mustDiff(t, &cur, next)
	if len(d.Changes) != 1 || d.Changes[0].Kind != APISchemaTypeUnionChanged ||
		len(d.Changes[0].Added) != 1 || d.Changes[0].Added[0] != "null" || len(d.Changes[0].Removed) != 0 {
		t.Fatalf("union change: %+v", d)
	}
	// A type another source already contributed is not this revision's change.
	other := obsClaim(q, "type", "string", "x1", 0)
	other.SourceID = "scan-2"
	prev.Context = []APISchemaClaim{other}
	cur.Context = prev.Context
	cur.Claims = append(cur.Claims, obsClaim(q, "type", "string", "r2", 1))
	d = mustDiff(t, &prev, cur)
	if len(d.Changes) != 1 || d.Changes[0].Kind != APISchemaTypeUnionChanged || d.Changes[0].Added[0] != "object" {
		t.Fatalf("attribution: %+v", d)
	}
}

func apiSchemaConflictFixture() (APISchemaSnapshot, APISchemaSnapshot) {
	p := apiSchemaID('a')
	other := docClaim(p, "constraint", "max_length=64", "spec-b", "b1", 0)
	prev := APISchemaSnapshot{Revision: apiSchemaRevision("specification", "a1", "complete", p),
		Claims:  []APISchemaClaim{docClaim(p, "constraint", "max_length=128", "spec-a", "a1", 0)},
		Context: []APISchemaClaim{other}}
	cur := APISchemaSnapshot{Revision: apiSchemaRevision("specification", "a2", "complete", p),
		Context: []APISchemaClaim{other}}
	return prev, cur
}

func TestAPISchemaDiffDocumentedAndConflicts(t *testing.T) {
	p := apiSchemaID('a')
	// Agreement replaces disagreement: change plus conflict_resolved.
	prev, cur := apiSchemaConflictFixture()
	cur.Claims = []APISchemaClaim{docClaim(p, "constraint", "max_length=64", "spec-a", "a2", 1)}
	d := mustDiff(t, &prev, cur)
	got, _ := json.Marshal(apiSchemaKinds(d))
	if !d.NegativeAllowed || string(got) != `["conflict_resolved:constraint:max_length","documented_changed:constraint:max_length"]` {
		t.Fatalf("resolve: %s %+v", got, d)
	}
	if c := d.Changes[1]; len(c.Added) != 1 || c.Added[0] != "max_length=64" || len(c.Removed) != 1 {
		t.Fatalf("documented change: %+v", c)
	}
	// Reverse direction opens a conflict.
	d = mustDiff(t, &APISchemaSnapshot{Revision: cur.Revision, Claims: cur.Claims, Context: cur.Context},
		APISchemaSnapshot{Revision: apiSchemaRevision("specification", "a3", "complete", p),
			Claims: []APISchemaClaim{docClaim(p, "constraint", "max_length=128", "spec-a", "a3", 2)}, Context: cur.Context})
	got, _ = json.Marshal(apiSchemaKinds(d))
	if string(got) != `["conflict_opened:constraint:max_length","documented_changed:constraint:max_length"]` {
		t.Fatalf("open: %s", got)
	}
	// Complete spec drops the slot: removal plus resolution.
	prev, cur = apiSchemaConflictFixture()
	d = mustDiff(t, &prev, cur)
	if len(d.Changes) != 2 || d.Changes[1].Kind != APISchemaDocumentedChanged || d.Changes[1].Removed[0] != "max_length=128" {
		t.Fatalf("complete removal: %+v", d)
	}
}

func TestAPISchemaDiffNoFalseRemoval(t *testing.T) {
	for i, change := range []func(prev, cur *APISchemaSnapshot){
		func(_, cur *APISchemaSnapshot) { cur.Revision.Coverage = "partial" },
		func(prev, _ *APISchemaSnapshot) { prev.Revision.Coverage = "partial" },
		func(_, cur *APISchemaSnapshot) { cur.Revision.PolicyRevision = "policy-2" },
		func(_, cur *APISchemaSnapshot) { cur.Revision.ParserRevision = "parser-2" },
		func(_, cur *APISchemaSnapshot) { cur.Revision.ScopeRevision = "scope-2" },
		func(_, cur *APISchemaSnapshot) {
			cur.Revision.Coverage = "failed"
			cur.Revision.Operations, cur.Revision.Parameters = nil, nil
		},
	} {
		prev, cur := apiSchemaConflictFixture()
		change(&prev, &cur)
		d := mustDiff(t, &prev, cur)
		for _, c := range d.Changes {
			if len(c.Removed) != 0 || c.Kind == APISchemaConflictResolved {
				t.Fatalf("case %d: negative statement %+v", i, d)
			}
		}
		if d.NegativeAllowed {
			t.Fatalf("case %d: negative allowed", i)
		}
	}
	// A capped aggregate never allows negative statements.
	prev, cur := apiSchemaConflictFixture()
	for i := 0; i < apiSchemaMaxSources+1; i++ {
		c := docClaim(apiSchemaID('a'), "type", "string", "ctx-"+string(rune('a'+i)), "c1", 0)
		prev.Context = append(prev.Context, c)
	}
	cur.Context = prev.Context
	d := mustDiff(t, &prev, cur)
	if !d.Partial || d.NegativeAllowed || len(d.Changes) != 0 {
		t.Fatalf("partial aggregate: %+v", d)
	}
}

// A partial specification (an offline import) that restates a slot with another value records the addition only: a
// partial source never states a removal (#314 A11), not even of a value it replaced. The conflict gate is kept too.
func TestAPISchemaDiffPartialSpecificationRecordsAdditionsOnly(t *testing.T) {
	p, q := apiSchemaID('a'), apiSchemaID('b')
	prev := APISchemaSnapshot{Revision: apiSchemaRevision("specification", "a1", "partial", p, q), Claims: []APISchemaClaim{
		docClaim(p, "type", "integer", "spec-a", "a1", 0), docClaim(p, "requiredness", "required", "spec-a", "a1", 0),
		docClaim(p, "constraint", "nullable", "spec-a", "a1", 0), docClaim(q, "type", "string", "spec-a", "a1", 0)}}
	cur := APISchemaSnapshot{Revision: apiSchemaRevision("specification", "a2", "partial", p, q), Claims: []APISchemaClaim{
		docClaim(p, "type", "string", "spec-a", "a2", 1), docClaim(p, "requiredness", "optional", "spec-a", "a2", 1)}}
	d := mustDiff(t, &prev, cur)
	got, _ := json.Marshal(d.Changes)
	want := `[{"kind":"documented_changed","parameter_id":"` + p + `","claim_kind":"requiredness","added":["optional"]},` +
		`{"kind":"documented_changed","parameter_id":"` + p + `","claim_kind":"type","added":["string"]}]`
	if d.Comparison != "compared" || d.NegativeAllowed || string(got) != want {
		t.Fatalf("partial retype: %s %+v\nwant %s", got, d, want)
	}
	// A restated slot that now agrees with another source resolves nothing.
	prev, cur = apiSchemaConflictFixture()
	prev.Revision.Coverage, cur.Revision.Coverage = "partial", "partial"
	cur.Claims = []APISchemaClaim{docClaim(p, "constraint", "max_length=64", "spec-a", "a2", 1)}
	d = mustDiff(t, &prev, cur)
	if got, _ := json.Marshal(apiSchemaKinds(d)); string(got) != `["documented_changed:constraint:max_length"]` || len(d.Changes[0].Removed) != 0 {
		t.Fatalf("partial restated conflict slot: %s %+v", got, d)
	}
}

func TestAPISchemaDiffInitialReplayAndInvalid(t *testing.T) {
	prev, cur := apiSchemaConflictFixture()
	if d := mustDiff(t, nil, prev); d.Comparison != "initial" || len(d.Changes) != 0 {
		t.Fatalf("initial: %+v", d)
	}
	if d := mustDiff(t, &prev, prev); d.Comparison != "replay" || len(d.Changes) != 0 {
		t.Fatalf("replay: %+v", d)
	}
	grown := prev
	grown.Revision = apiSchemaRevision("specification", "a1", "complete", apiSchemaID('a'), apiSchemaID('b'))
	if _, err := DiffAPISchema(&prev, grown); err == nil {
		t.Fatal("same revision with other membership accepted")
	}
	other := prev
	other.Claims = []APISchemaClaim{docClaim(apiSchemaID('a'), "constraint", "max_length=1", "spec-a", "a1", 0)}
	if _, err := DiffAPISchema(&prev, other); err == nil {
		t.Fatal("same revision with other claims accepted")
	}
	p := apiSchemaID('a')
	for i, bad := range []func(*APISchemaSnapshot){
		func(s *APISchemaSnapshot) { // claim of an older revision of a specification
			s.Claims = []APISchemaClaim{docClaim(p, "type", "string", "spec-a", "a1", 0)}
		},
		func(s *APISchemaSnapshot) { // observed claim from a specification source
			s.Claims = []APISchemaClaim{obsClaim(p, "type", "string", "a2", 0)}
			s.Claims[0].SourceID = "spec-a"
		},
		func(s *APISchemaSnapshot) { // parameter outside the revision membership
			s.Claims = []APISchemaClaim{docClaim(apiSchemaID('9'), "type", "string", "spec-a", "a2", 0)}
		},
		func(s *APISchemaSnapshot) { // context must be other sources
			s.Context = []APISchemaClaim{docClaim(p, "type", "string", "spec-a", "a0", 0)}
		},
		func(s *APISchemaSnapshot) { s.Revision.ScheduleID = 2 },
	} {
		_, c := apiSchemaConflictFixture()
		bad(&c)
		if _, err := DiffAPISchema(&prev, c); err == nil {
			t.Fatalf("invalid case %d accepted", i)
		}
	}
	// Different source is incomparable: no events.
	c := cur
	c.Revision.SourceID = "spec-c"
	c.Context = nil
	c.Claims = []APISchemaClaim{docClaim(p, "type", "string", "spec-c", "a2", 0)}
	if d := mustDiff(t, &prev, c); d.Comparison != "incomparable" || len(d.Changes) != 0 {
		t.Fatalf("incomparable: %+v", d)
	}
}

func TestAPISchemaDiffDeterministic(t *testing.T) {
	p, q := apiSchemaID('a'), apiSchemaID('b')
	prev := APISchemaSnapshot{Revision: apiSchemaRevision("specification", "a1", "complete", p, q),
		Claims: []APISchemaClaim{docClaim(p, "type", "string", "spec-a", "a1", 0), docClaim(q, "format", "uuid", "spec-a", "a1", 0)}}
	cur := APISchemaSnapshot{Revision: apiSchemaRevision("specification", "a2", "complete", p, q),
		Claims: []APISchemaClaim{docClaim(q, "format", "email", "spec-a", "a2", 1), docClaim(p, "type", "integer", "spec-a", "a2", 1),
			docClaim(p, "type", "integer", "spec-a", "a2", 1)}}
	a, _ := json.Marshal(mustDiff(t, &prev, cur))
	cur.Claims[0], cur.Claims[1] = cur.Claims[1], cur.Claims[0]
	prev.Claims[0], prev.Claims[1] = prev.Claims[1], prev.Claims[0]
	b, _ := json.Marshal(mustDiff(t, &prev, cur))
	if string(a) != string(b) {
		t.Fatalf("unstable:\n%s\n%s", a, b)
	}
}
