package agent

import (
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

const reasonValidationRequired = "validation_required"

// #966 (GHSA-592j-hmmj-89jw): content observed in a tool result is not trustworthy evidence on
// its own. These tests use only the prove_goal tool and the store's ProveGoal, so they also
// compile against the code before the provenance check.

func TestTargetOnlyObservationDoesNotCompleteAGoal(t *testing.T) {
	f := newGoalFixture(t)
	tsx := NewToolSet(f.ts, "planner") // no operator approval is wired
	goal := f.goal(t, "flag found")
	ev := boundFactWith(t, f.ts, "worker-1", "tool_output", "observed", factBinding{single: true})
	res := callProve(t, tsx, goal, ev, "definitive")
	if !res.IsError || !strings.Contains(res.Flatten(), "validation_required") {
		t.Fatalf("a single target observation must need validation or approval: is_error=%v %q", res.IsError, res.Flatten())
	}
	if goalState(t, f.ts, goal) != "open" || proofEdges(t, f, goal) != 0 {
		t.Fatal("the refused proof changed the graph")
	}
	if _, err := f.ts.ProveGoal(t.Context(), goal, ev); db.GoalProofCode(err) != reasonValidationRequired {
		t.Fatalf("store: want %s, got %v", reasonValidationRequired, err)
	}
	if v, err := f.ts.GoalCompletion(t.Context()); err != nil || v.Complete {
		t.Fatalf("the task must not complete: %+v %v", v, err)
	}
}

func TestIndependentObservationsCompleteAGoal(t *testing.T) {
	f := newGoalFixture(t)
	tsx := NewToolSet(f.ts, "planner")
	goal := f.goal(t, "flag found")
	ev := boundFactWith(t, f.ts, "worker-1", "tool_output", "observed", factBinding{}) // bash + WebFetch
	if res := callProve(t, tsx, goal, ev, ""); res.IsError || goalState(t, f.ts, goal) != "met" {
		t.Fatalf("two observations by different tools must prove the goal: %q", res.Flatten())
	}
}

func asProofErr(err error, target **db.GoalProofError) bool {
	pe, ok := err.(*db.GoalProofError)
	if ok {
		*target = pe
	}
	return ok
}
