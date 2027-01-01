package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/mkilijanek/artex/intercept"
)

// #966: a goal proof backed by one target observation is approved by the operator through
// the existing approval mechanism; every failure to get an answer denies.

func TestGoalApprovalDeniesWithoutAnInterceptor(t *testing.T) {
	s := &Server{m: &Manager{}}
	if s.requireGoalApproval(context.Background(), map[string]any{"goal_id": 1}) {
		t.Fatal("no interceptor must deny")
	}
	if (*Server)(nil).requireGoalApproval(context.Background(), nil) {
		t.Fatal("no server must deny")
	}
}

func TestGoalApprovalShowsTheEvidenceToTheOperatorAndFollowsTheirDecision(t *testing.T) {
	for _, allow := range []bool{true, false} {
		e := newPlatEnv(t)
		seen := e.pendingIDs()
		rec := map[string]any{"goal_id": 7, "evidence_id": 9, "observations": []map[string]any{{"tool": "bash", "intent_id": 3, "origin": "target"}}}
		done := make(chan bool, 1)
		ctx := intercept.WithTaskContext(context.Background(), "42", "planner", nil)
		go func() { done <- e.s.requireGoalApproval(ctx, rec) }()
		row := e.awaitPending("prove_goal", seen)
		var in struct {
			EvidenceID   int                      `json:"evidence_id"`
			Observations []map[string]interface{} `json:"observations"`
		}
		if err := json.Unmarshal(row.ToolInput, &in); err != nil || in.EvidenceID != 9 || len(in.Observations) != 1 || in.Observations[0]["tool"] != "bash" || in.Observations[0]["origin"] != "target" {
			t.Fatalf("the approval record must show the evidence and its provenance: %s", row.ToolInput)
		}
		if row.TaskID == nil || *row.TaskID != "42" {
			t.Fatalf("the approval must belong to the task, got %v", row.TaskID)
		}
		if err := e.m.interceptor.Decide(row.ID, allow, intercept.Actor{Via: intercept.ViaWeb}); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-done:
			if got != allow {
				t.Fatalf("decision %v came back as %v", allow, got)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the approval did not return")
		}
	}
}

func TestGoalApprovalTimeoutDenies(t *testing.T) {
	e := newPlatEnv(t)
	old := goalApprovalTimeoutSeconds
	goalApprovalTimeoutSeconds = 1
	defer func() { goalApprovalTimeoutSeconds = old }()
	if e.s.requireGoalApproval(context.Background(), map[string]any{"goal_id": 1}) {
		t.Fatal("a timeout must deny")
	}
}
