package agent

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// #966: operator approval, provenance storage and the fail-closed classification.

func goalProof(t *testing.T, f goalFixture, goal int64) map[string]any {
	t.Helper()
	n, err := f.ts.GetNode(goal)
	if err != nil || n == nil {
		t.Fatalf("goal %d: %v", goal, err)
	}
	var p struct {
		Proof map[string]any `json:"proof"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Proof
}

func TestApprovalCompletesATargetOnlyProofAndRecordsWhy(t *testing.T) {
	f := newGoalFixture(t)
	tsx := NewToolSet(f.ts, "planner")
	var got map[string]any
	tsx.SetGoalApprover(func(_ context.Context, rec map[string]any) bool { got = rec; return true })
	goal := f.goal(t, "flag found")
	ev := boundFactWith(t, f.ts, "worker-1", "tool_output", "observed", factBinding{single: true})
	res := callProve(t, tsx, goal, ev, "")
	if res.IsError || goalState(t, f.ts, goal) != "met" || proofEdges(t, f, goal) != 1 {
		t.Fatalf("an approved proof must complete the goal: %q", res.Flatten())
	}
	// The operator saw the provenance: tool, intent and origin of each observation.
	obs, _ := got["observations"].([]db.EvidenceObservation)
	if len(obs) != 1 || obs[0].Tool != "bash" || obs[0].Origin != db.OriginTarget || obs[0].IntentID == 0 {
		t.Fatalf("approval record lacks the provenance: %+v", got)
	}
	if got["evidence"] == nil || got["goal"] == nil || got["digest"] == "" {
		t.Fatalf("approval record incomplete: %+v", got)
	}
	// And it is stored with the goal it completed.
	p := goalProof(t, f, goal)
	if p["validation"] != db.ValidationApproval || p["observations"] == nil {
		t.Fatalf("stored proof: %+v", p)
	}
}

func TestDeniedApprovalChangesNothing(t *testing.T) {
	f := newGoalFixture(t)
	tsx := NewToolSet(f.ts, "planner")
	tsx.SetGoalApprover(func(context.Context, map[string]any) bool { return false })
	goal := f.goal(t, "flag found")
	ev := boundFactWith(t, f.ts, "worker-1", "tool_output", "observed", factBinding{single: true})
	res := callProve(t, tsx, goal, ev, "")
	if !res.IsError || goalState(t, f.ts, goal) != "open" || proofEdges(t, f, goal) != 0 {
		t.Fatalf("a denied approval must leave the goal open: %q", res.Flatten())
	}
}

func TestApprovalIsBoundToTheContentShown(t *testing.T) {
	f := newGoalFixture(t)
	goal := f.goal(t, "flag found")
	ev := boundFactWith(t, f.ts, "worker-1", "tool_output", "observed", factBinding{single: true})
	_, err := f.ts.ProveGoal(t.Context(), goal, ev)
	var pe *db.GoalProofError
	if !asProofErr(err, &pe) || pe.Review == nil {
		t.Fatalf("want a review, got %v", err)
	}
	// Wrong digest and the digest of another fact both refuse.
	for name, digest := range map[string]string{"garbage": "deadbeef", "other fact": otherDigest(t, f)} {
		if _, err := f.ts.ProveGoalWith(t.Context(), goal, ev, db.GoalProofOptions{ApprovedDigest: digest}); db.GoalProofCode(err) != db.GoalReasonValidationRequired {
			t.Fatalf("%s: approval must not apply, got %v", name, err)
		}
	}
	// The fact changes after the operator looked at it: the approved digest no longer matches.
	if _, err := f.d.Exec(`UPDATE exploration_nodes SET content_version=content_version+1 WHERE id=$1`, ev); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ts.ProveGoalWith(t.Context(), goal, ev, db.GoalProofOptions{ApprovedDigest: pe.Review.Digest}); db.GoalProofCode(err) != db.GoalReasonValidationRequired {
		t.Fatalf("a fact changed since the review must need a new approval, got %v", err)
	}
	if goalState(t, f.ts, goal) != "open" {
		t.Fatal("goal changed")
	}
}

func otherDigest(t *testing.T, f goalFixture) string {
	t.Helper()
	g := f.goal(t, "other goal")
	e := boundFactWith(t, f.ts, "worker-1", "tool_output", "observed", factBinding{single: true})
	_, err := f.ts.ProveGoal(t.Context(), g, e)
	var pe *db.GoalProofError
	if !asProofErr(err, &pe) || pe.Review == nil {
		t.Fatalf("want a review, got %v", err)
	}
	return pe.Review.Digest
}

func TestApprovalNeverWaivesTheOtherChecks(t *testing.T) {
	f := newGoalFixture(t)
	tsx := NewToolSet(f.ts, "planner")
	asked := 0
	tsx.SetGoalApprover(func(context.Context, map[string]any) bool { asked++; return true })
	for name, ev := range map[string]int64{
		"echoed input":    boundFactWith(t, f.ts, "worker-1", "tool_output", "observed", factBinding{single: true, echoInput: true}),
		"target_response": boundFactWith(t, f.ts, "worker-1", "target_response", "observed", factBinding{single: true}),
		"inference":       boundFactWith(t, f.ts, "worker-1", "inference", "observed", factBinding{single: true}),
	} {
		goal := f.goal(t, name)
		if res := callProve(t, tsx, goal, ev, ""); !res.IsError || goalState(t, f.ts, goal) != "open" {
			t.Errorf("%s: approval must not waive the binding: %q", name, res.Flatten())
		}
	}
	if asked != 0 {
		t.Fatalf("the operator was asked %d times about evidence that is refused anyway", asked)
	}
}

func TestValidationNeedsADifferentToolOrIntent(t *testing.T) {
	f := newGoalFixture(t)
	tsx := NewToolSet(f.ts, "planner")
	// Two results of the same tool on the same intent are one observation.
	goal := f.goal(t, "same tool twice")
	ev := boundFactWith(t, f.ts, "worker-1", "tool_output", "observed", factBinding{sameTool: true})
	if res := callProve(t, tsx, goal, ev, ""); !res.IsError || !strings.Contains(res.Flatten(), db.GoalReasonValidationRequired) {
		t.Fatalf("the same tool twice is not independent: %q", res.Flatten())
	}
	// Different tool, same intent, and the same tool on another intent both count.
	goal2 := f.goal(t, "different tool")
	ev2 := boundFactWith(t, f.ts, "worker-1", "tool_output", "observed", factBinding{})
	if res := callProve(t, tsx, goal2, ev2, ""); res.IsError {
		t.Fatalf("a different tool validates: %q", res.Flatten())
	}
	if p := goalProof(t, f, goal2); p["validation"] != db.ValidationIndependent {
		t.Fatalf("stored proof: %+v", p)
	}
}

func TestOnlyAnARTEXToolIsArtexDerived(t *testing.T) {
	for tool, want := range map[string]string{
		"list_goals": db.OriginARTEX, " List_Goals ": db.OriginARTEX,
		"bash": db.OriginTarget, "WebFetch": db.OriginTarget, "my_custom_http_tool": db.OriginTarget,
		"": db.OriginTarget, "graph_overview": db.OriginTarget, "get_worker_output": db.OriginTarget,
	} {
		if got := db.ObservationOrigin(tool); got != want {
			t.Errorf("ObservationOrigin(%q) = %s, want %s", tool, got, want)
		}
	}
	// An observation of ARTEX's own state needs no second observation.
	f := newGoalFixture(t)
	tsx := NewToolSet(f.ts, "planner")
	goal := f.goal(t, "state read")
	ev := boundFactWith(t, f.ts, "worker-1", "tool_output", "observed", factBinding{single: true, tool: "list_goals"})
	if res := callProve(t, tsx, goal, ev, ""); res.IsError {
		t.Fatalf("an ARTEX-derived observation passes: %q", res.Flatten())
	}
	if p := goalProof(t, f, goal); p["validation"] != db.ValidationARTEX {
		t.Fatalf("stored proof: %+v", p)
	}
}

func TestAModelCannotSeedAProofOnAGoal(t *testing.T) {
	f := newGoalFixture(t)
	id, err := f.ts.AddGoal(map[string]any{"text": "g", "proof": map[string]any{"validation": "operator_approval"}}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if goalProof(t, f, id) != nil {
		t.Fatal("a goal created with a proof key kept it")
	}
}

func TestConcurrentApprovedProofsOfOneGoal(t *testing.T) {
	f := newGoalFixture(t)
	goal := f.goal(t, "flag found")
	ev := boundFactWith(t, f.ts, "worker-1", "tool_output", "observed", factBinding{single: true})
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tsx := NewToolSet(f.ts, "planner") // one tool set per planner, as at runtime
			tsx.SetGoalApprover(func(context.Context, map[string]any) bool { return true })
			callProve(t, tsx, goal, ev, "")
		}()
	}
	wg.Wait()
	if goalState(t, f.ts, goal) != "met" || proofEdges(t, f, goal) != 1 {
		t.Fatalf("state %s edges %d", goalState(t, f.ts, goal), proofEdges(t, f, goal))
	}
}
