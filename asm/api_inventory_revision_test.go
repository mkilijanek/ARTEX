package asm

import (
	"encoding/json"
	"strings"
	"testing"
)

func apiRevisionFixture() (APIRevision, APIRevision) {
	a, b, c := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	d, e := strings.Repeat("d", 64), strings.Repeat("e", 64)
	old := APIRevision{ScheduleID: 1, SourceID: "source-1", SourceKind: "specification",
		RevisionID: "rev-1", ScopeRevision: "scope-1", ParserRevision: "parser-1",
		PolicyRevision: "policy-1", Coverage: "complete", Operations: []string{a, b},
		Parameters: []APIRevisionParameter{{ID: c, OperationID: a}, {ID: d, OperationID: b}}}
	now := old
	now.RevisionID = "rev-2"
	now.Operations = []string{a}
	now.Parameters = []APIRevisionParameter{{ID: e, OperationID: a}}
	return old, now
}

func TestAPIRevisionDocumentedRemoval(t *testing.T) {
	old, now := apiRevisionFixture()
	got, err := DiffAPIRevision(&old, now)
	if err != nil || got.Comparison != "compared" || !got.NegativeAllowed || len(got.Changes) != 4 {
		t.Fatalf("unexpected source diff: %+v, %v", got, err)
	}
	for _, c := range got.Changes {
		if c.Kind != "added_to_source" && c.Kind != "documented_removed" {
			t.Fatal("unexpected change type")
		}
	}
	old.Operations[0], old.Operations[1] = old.Operations[1], old.Operations[0]
	old.Parameters[0], old.Parameters[1] = old.Parameters[1], old.Parameters[0]
	again, err := DiffAPIRevision(&old, now)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(again)
	if string(a) != string(b) {
		t.Fatal("unstable diff")
	}
}

func TestAPIRevisionNoFalseRemoval(t *testing.T) {
	for _, change := range []func(*APIRevision, *APIRevision){
		func(_, now *APIRevision) { now.Coverage = "partial" },
		func(old, now *APIRevision) { old.SourceKind = "observation"; now.SourceKind = "observation" },
		func(old, _ *APIRevision) { old.Coverage = "partial" },
		func(_, now *APIRevision) { now.ScopeRevision = "scope-2" },
		func(_, now *APIRevision) { now.SourceID = "source-2" },
		func(_, now *APIRevision) { now.PolicyRevision = "policy-2" },
		func(_, now *APIRevision) { now.ParserRevision = "parser-2" },
		func(_, now *APIRevision) { now.Coverage = "failed"; now.Operations = nil; now.Parameters = nil },
	} {
		old, now := apiRevisionFixture()
		change(&old, &now)
		got, err := DiffAPIRevision(&old, now)
		if err != nil || got.NegativeAllowed {
			t.Fatalf("invalid negative coverage: %+v, %v", got, err)
		}
		for _, c := range got.Changes {
			if c.Kind == "documented_removed" {
				t.Fatal("false removal")
			}
		}
	}
}

// apiObservedFixture is two partial revisions of one scan source: run 2 adds the operation c with the parameter e and
// a parameter d on the operation a, and misses the operation b with its parameter f (#422).
func apiObservedFixture() (APIRevision, APIRevision) {
	a, b, c := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	d, e, f := strings.Repeat("d", 64), strings.Repeat("e", 64), strings.Repeat("f", 64)
	old := APIRevision{ScheduleID: 1, SourceID: "scan-1", SourceKind: "observation",
		RevisionID: "rev-1", ScopeRevision: "scope-1", ParserRevision: "parser-1",
		PolicyRevision: "policy-1", Coverage: "partial", Operations: []string{a, b},
		Parameters: []APIRevisionParameter{{ID: f, OperationID: b}}}
	now := old
	now.RevisionID = "rev-2"
	now.Operations = []string{a, c}
	now.Parameters = []APIRevisionParameter{{ID: d, OperationID: a}, {ID: e, OperationID: c}}
	return old, now
}

func TestAPIRevisionPartialObservationBaselinePositiveOnly(t *testing.T) {
	old, now := apiObservedFixture()
	for _, prevCoverage := range []string{"partial", "complete"} {
		old.Coverage = prevCoverage
		got, err := DiffAPIRevision(&old, now)
		if err != nil || got.Comparison != "compared" || got.BaselineID != "rev-1" || got.NegativeAllowed {
			t.Fatalf("%s baseline: %+v, %v", prevCoverage, got, err)
		}
		want := []APIRevisionChange{
			{Kind: "added_to_source", Entity: "operation", ID: strings.Repeat("c", 64)},
			{Kind: "added_to_source", Entity: "parameter", ID: strings.Repeat("d", 64), ParentID: strings.Repeat("a", 64)},
			{Kind: "added_to_source", Entity: "parameter", ID: strings.Repeat("e", 64), ParentID: strings.Repeat("c", 64)},
		}
		a, _ := json.Marshal(got.Changes)
		b, _ := json.Marshal(want)
		if string(a) != string(b) {
			t.Fatalf("%s baseline: changes %s, want %s (a missed operation is never a removal)", prevCoverage, a, b)
		}
	}
	// A replay of the partial revision is a no-op.
	if got, err := DiffAPIRevision(&now, now); err != nil || got.Comparison != "replay" || len(got.Changes) != 0 {
		t.Fatalf("partial replay: %+v, %v", got, err)
	}
	// Failed or not tested coverage on either side is never compared.
	old, now = apiObservedFixture()
	now.Coverage, now.Operations, now.Parameters = "failed", nil, nil
	if got, err := DiffAPIRevision(&old, now); err != nil || got.Comparison != "incomparable" || len(got.Changes) != 0 {
		t.Fatalf("failed current: %+v, %v", got, err)
	}
	old, now = apiObservedFixture()
	old.Coverage, old.Operations, old.Parameters = "not_tested", nil, nil
	if got, err := DiffAPIRevision(&old, now); err != nil || got.Comparison != "incomparable" || len(got.Changes) != 0 {
		t.Fatalf("not tested baseline: %+v, %v", got, err)
	}
}

// A specification keeps its complete-only baseline: a partial specification baseline is not compared.
func TestAPIRevisionPartialSpecificationBaselineStaysIncomparable(t *testing.T) {
	old, now := apiRevisionFixture()
	old.Coverage = "partial"
	for _, cur := range []string{"partial", "complete"} {
		now.Coverage = cur
		if got, err := DiffAPIRevision(&old, now); err != nil || got.Comparison != "incomparable" || len(got.Changes) != 0 {
			t.Fatalf("partial specification baseline, %s current: %+v, %v", cur, got, err)
		}
	}
}

func TestAPIRevisionReplayAndInvalidMembership(t *testing.T) {
	old, now := apiRevisionFixture()
	got, err := DiffAPIRevision(nil, now)
	if err != nil || got.Comparison != "initial" || len(got.Changes) != 0 {
		t.Fatal("initial baseline invented changes")
	}
	got, err = DiffAPIRevision(&old, old)
	if err != nil || got.Comparison != "replay" || len(got.Changes) != 0 {
		t.Fatal("non-idempotent replay")
	}
	now.RevisionID = old.RevisionID
	if _, err := DiffAPIRevision(&old, now); err == nil {
		t.Fatal("mutated immutable revision accepted")
	}
	for _, change := range []func(*APIRevision){
		func(v *APIRevision) { v.ScheduleID = 2 },
		func(v *APIRevision) { v.Operations = nil },
		func(v *APIRevision) { v.Parameters = append(v.Parameters, v.Parameters[0]) },
		func(v *APIRevision) { v.Operations = append(v.Operations, v.Operations[0]) },
		func(v *APIRevision) { v.Parameters[0].ID = "SECRET_SENTINEL" },
	} {
		a, b := apiRevisionFixture()
		change(&b)
		if _, err := DiffAPIRevision(&a, b); err == nil || strings.Contains(err.Error(), "SECRET_SENTINEL") {
			t.Fatal("invalid source membership accepted or echoed")
		}
	}
}
