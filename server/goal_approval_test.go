package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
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

// The real chain: prove_goal, the server's approval request, a person's decision through the
// interceptor, and the store reading that decision. The agent tests write the rows
// themselves; this one shows that what the server writes is what the store accepts.
func TestGoalProofThroughTheRealApproval(t *testing.T) {
	for _, allow := range []bool{true, false} {
		e := newPlatEnv(t)
		task, err := e.m.CreateTask("goal approval chain", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = e.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
		goal, err := task.Store.AddGoal(map[string]any{"text": "g"}, db.OriginOperator)
		if err != nil {
			t.Fatal(err)
		}
		ev := boundTestFact(t, task.Store)
		tsx := agent.NewToolSet(task.Store, "planner")
		tsx.SetGoalApprover(func(ctx context.Context, rec map[string]any) bool {
			return e.s.requireGoalApproval(intercept.WithTaskContext(ctx, task.ID, "planner", nil), rec)
		})
		var prove actool.CoreTool
		for _, tl := range tsx.PlannerTools() {
			if tl.Name() == "prove_goal" {
				prove = tl
			}
		}
		call := func() string {
			res, err := prove.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d}`, goal, ev)), nil)
			if err != nil {
				t.Error(err)
			}
			return res.Flatten()
		}
		seen := e.pendingIDs()
		done := make(chan string, 1)
		go func() { done <- call() }()
		row := e.awaitPending("prove_goal", seen)
		if err := e.m.interceptor.Decide(row.ID, allow, intercept.Actor{Via: intercept.ViaWeb}); err != nil {
			t.Fatal(err)
		}
		var out string
		select {
		case out = <-done:
		case <-time.After(30 * time.Second):
			t.Fatal("prove_goal did not return")
		}
		n, err := task.Store.GetNode(goal)
		if err != nil {
			t.Fatal(err)
		}
		var p struct {
			Proof struct {
				ApprovedBy map[string]string `json:"approved_by"`
				ApprovalID int64             `json:"approval_id"`
			} `json:"proof"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if allow {
			if n.State != "met" || p.Proof.ApprovedBy["via"] != "web" || p.Proof.ApprovalID != row.ID {
				t.Fatalf("allowed: state=%s payload=%s result=%q", n.State, n.Payload, out)
			}
			continue
		}
		if n.State != "open" {
			t.Fatalf("denied: state=%s result=%q", n.State, out)
		}
		before := e.pendingIDs()
		if again := call(); !strings.Contains(again, db.GoalReasonEvidenceDenied) {
			t.Fatalf("a denied proof was not remembered: %q", again)
		}
		for id := range e.pendingIDs() {
			if !before[id] {
				t.Fatalf("a second approval request #%d was created", id)
			}
		}
	}
}
