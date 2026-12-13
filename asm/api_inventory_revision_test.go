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
