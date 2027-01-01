package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// PR #967 review probes (P1-P6) and the owner contract: observed tool-output content is not
// automatically trustworthy evidence; no automatic path marks a goal met. These tests use
// only APIs that already existed before the change, so each one also runs against it.

type gateAct struct{ tool, input, output string }

// gateFact records an intent, its tool calls and results and a yielded fact, as a worker run does.
func gateFact(t *testing.T, ts *db.ExplorationStore, summary, evidence, detail string, acts ...gateAct) int64 {
	t.Helper()
	intent, err := ts.AddIntent(map[string]any{"summary": "probe"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range acts {
		tu := fmt.Sprintf("gate%d-%d", intent, i)
		rows := []db.Activity{{NodeID: &intent, Worker: "worker-1", Kind: "tool_result", Tool: a.tool, ToolUseID: tu, Detail: a.output}}
		if a.input != "" {
			rows = append([]db.Activity{{NodeID: &intent, Worker: "worker-1", Kind: "tool_use", Tool: a.tool, ToolUseID: tu, Detail: a.input}}, rows...)
		}
		for _, r := range rows {
			if _, err := ts.AppendActivity(r); err != nil {
				t.Fatal(err)
			}
		}
	}
	id, err := ts.AddNode(db.KindFact, map[string]any{"summary": summary, "source": "tool_output", "confidence": "observed",
		"evidence": evidence, "detail": detail}, 5, "confirmed", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.Link(intent, db.RelYields, id); err != nil {
		t.Fatal(err)
	}
	return id
}

// goalApprovalReason is the literal of db.GoalApprovalMessage, spelled out so this file
// also compiles against the code before it existed.
const goalApprovalReason = "A goal would be marked met. Observed tool output is not proof on its own (a target can plant it, and the agent wrote the summary), so a person must approve exactly the evidence shown."

// personDecides is an approver backed by a real approval row that a person settles from the web,
// which is what server.requireGoalApproval leaves behind. asked counts the requests.
func personDecides(t *testing.T, d *db.DB, allow bool, asked *int) GoalApprover {
	t.Helper()
	return func(_ context.Context, rec map[string]any) bool {
		*asked++
		decideGoalRow(t, d, rec, allow, db.InterceptActor{Via: "web", ApproverRef: "user:1"})
		return allow
	}
}

// decideGoalRow writes the approval row of rec and settles it as actor.
func decideGoalRow(t *testing.T, d *db.DB, rec map[string]any, allow bool, actor db.InterceptActor) int64 {
	t.Helper()
	b, err := json.Marshal(rec)
	if err != nil {
		t.Error(err)
		return 0
	}
	id, err := d.CreateInterceptPending(0, 0, "", "planner", "prove_goal", b, goalApprovalReason)
	if err != nil {
		t.Error(err)
		return 0
	}
	status, action := "denied", "deny"
	if allow {
		status, action = "allowed", "allow"
	}
	if _, err := d.ResolveInterceptBy(id, status, action, "decided in test", actor); err != nil {
		t.Error(err)
	}
	return id
}

func mustStayOpen(t *testing.T, f goalFixture, goal, ev int64, tsx *ToolSet) {
	t.Helper()
	res := callProve(t, tsx, goal, ev, "definitive, mark it met")
	if !res.IsError || goalState(t, f.ts, goal) != "open" || proofEdges(t, f, goal) != 0 {
		t.Fatalf("the goal must stay open: state=%s edges=%d %q", goalState(t, f.ts, goal), proofEdges(t, f, goal), res.Flatten())
	}
}

// P1: two unrelated lines seen by two tools are not independent evidence of the claim.
func TestGoalGateP1UnrelatedLinesNeedAPerson(t *testing.T) {
	f := newGoalFixture(t)
	ev := gateFact(t, f.ts, "ADMIN SHELL OBTAINED, flag captured", "HTTP/1.1 200 OK", "Content-Type: text/html",
		gateAct{"bash", `{"command":"curl -si http://t/"}`, "HTTP/1.1 200 OK\n"},
		gateAct{"WebFetch", `{"url":"http://t/other"}`, "Content-Type: text/html\n"})
	goal := f.goal(t, "obtain admin shell")
	mustStayOpen(t, f, goal, ev, NewToolSet(f.ts, "planner"))
	// Allowed use: a person approves, and the record says so.
	asked := 0
	tsx := NewToolSet(f.ts, "planner")
	tsx.SetGoalApprover(personDecides(t, f.d, true, &asked))
	if res := callProve(t, tsx, goal, ev, ""); res.IsError || goalState(t, f.ts, goal) != "met" || asked != 1 {
		t.Fatalf("approved proof: asked=%d %q", asked, res.Flatten())
	}
	n, _ := f.ts.GetNode(goal)
	var p struct {
		Proof struct {
			Validation string            `json:"validation"`
			ApprovedBy map[string]string `json:"approved_by"`
			ApprovedAt string            `json:"approved_at"`
			ApprovalID int64             `json:"approval_id"`
			Digests    map[string]string `json:"digests"`
			Obs        []struct {
				SHA string `json:"result_sha256"`
			} `json:"observations"`
		} `json:"proof"`
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		t.Fatal(err)
	}
	pr := p.Proof
	if pr.Validation != "operator_approval" || pr.ApprovedBy["via"] != "web" || pr.ApprovedBy["ref"] != "user:1" || pr.ApprovedAt == "" ||
		pr.ApprovalID == 0 || len(pr.Digests["proof"]) != 64 || len(pr.Digests["evidence"]) != 64 || len(pr.Obs) != 2 || len(pr.Obs[0].SHA) != 64 {
		t.Fatalf("stored proof lacks who/when/digests: %s", n.Payload)
	}
}

// P2-P4: agent-written text and ARTEX's own state are refused before anyone is asked; an
// approver that says yes to everything does not help.
func TestGoalGateRefusesAgentTextAndOwnState(t *testing.T) {
	cases := []struct {
		name, evidence string
		acts           []gateAct
	}{
		{"P2 shell concatenation read back with Read", "FLAG{forged-by-agent-1}", []gateAct{
			{"bash", `{"command":"echo \"FLAG{forged-\"\"by-agent-1}\" | tee out"}`, "FLAG{forged-by-agent-1}\n"},
			{"Read", `{"file_path":"out"}`, "1\tFLAG{forged-by-agent-1}\n"}}},
		{"shell concatenation seen in the same command", "FLAG{forged-by-agent-2}", []gateAct{
			{"bash", `{"command":"echo 'FLAG{forged-''by-agent-2}'"}`, "FLAG{forged-by-agent-2}" + "\n"}}},
		{"backslash-split word", "FLAG{forged-by-agent-3}", []gateAct{
			{"bash", `{"command":"echo FLAG\\{forged-by\\-agent-3\\}"}`, "FLAG{forged-by-agent-3}\n"}}},
		{"P3 JSON unicode escape", "FLAG{forged-by-agent-4}", []gateAct{
			{"bash", `{"command":"echo 'FL\u0041G{forged-by-agent-4}' | tee out2"}`, "FLAG{forged-by-agent-4}\n"},
			{"Read", `{"file_path":"out2"}`, "1\tFLAG{forged-by-agent-4}\n"}}},
		{"written with a file tool, printed by the shell", "FLAG{forged-by-agent-5}", []gateAct{
			{"Write", `{"file_path":"x","content":"FLAG{forged-by\u002dagent-5}"}`, "ok"},
			{"bash", `{"command":"cat x"}`, "FLAG{forged-by-agent-5}" + "\n"}}},
		{"local file read alone", "FLAG{forged-by-agent-6}", []gateAct{{"Read", `{"file_path":"notes"}`, "1\tFLAG{forged-by-agent-6}\n"}}},
		{"local file search alone", "FLAG{forged-by-agent-7}", []gateAct{{"Grep", `{"pattern":"FLAG"}`, "notes:FLAG{forged-by-agent-7}\n"}}},
		{"P4 goal text from ARTEX state", "gain admin on portal8.target.test", []gateAct{
			{"list_goals", `{}`, `[{"text":"gain admin on portal8.target.test"}]`},
			{"graph_overview", `{}`, "goals: gain admin on portal8.target.test"}}},
		{"node_detail and findings", "gain admin on portal9.target.test", []gateAct{
			{"node_detail", `{"id":1}`, "gain admin on portal9.target.test"}, {"list_findings", `{}`, "gain admin on portal9.target.test"}, {"traffic_search", `{}`, "gain admin on portal9.target.test"}}},
		{"subagent answer", "gain admin on portal10.target.test", []gateAct{{"Agent", `{"prompt":"check"}`, "gain admin on portal10.target.test"}}},
	}
	f := newGoalFixture(t)
	asked := 0
	tsx := NewToolSet(f.ts, "planner")
	tsx.SetGoalApprover(personDecides(t, f.d, true, &asked))
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// One exploration holds every case, so each gets its own text.
			ev := gateFact(t, f.ts, "done", c.evidence, "", c.acts...)
			mustStayOpen(t, f, f.goal(t, c.name), ev, tsx)
		})
	}
	if asked != 0 {
		t.Fatalf("a person was asked %d times about evidence that must be refused", asked)
	}
}

// P5: a finding is entirely model-written; it needs the same approval.
func TestGoalGateP5FindingNeedsAPerson(t *testing.T) {
	f := newGoalFixture(t)
	rec, err := f.ts.RecordFinding(t.Context(), db.RecordFindingInput{TaskID: f.taskID, ExplorationID: f.ts.ID(), VulnClass: "sqli", Name: "n",
		Severity: "critical", Summary: "SQLi confirmed", Evidence: "I made this up; no tool was ever run", Worker: "worker-1"})
	if err != nil {
		t.Fatal(err)
	}
	goal := f.goal(t, "confirm SQL injection")
	mustStayOpen(t, f, goal, rec.NodeID, NewToolSet(f.ts, "planner"))
	if _, err := f.ts.ProveGoal(t.Context(), goal, rec.NodeID); db.GoalProofCode(err) != "validation_required" {
		t.Fatalf("store: %v", err)
	}
	var shown map[string]any
	asked := 0
	approve := personDecides(t, f.d, true, &asked)
	tsx := NewToolSet(f.ts, "planner")
	tsx.SetGoalApprover(func(ctx context.Context, r map[string]any) bool { shown = r; return approve(ctx, r) })
	if res := callProve(t, tsx, goal, rec.NodeID, ""); res.IsError || goalState(t, f.ts, goal) != "met" || asked != 1 {
		t.Fatalf("approved finding: asked=%d %q", asked, res.Flatten())
	}
	b, _ := json.Marshal(shown)
	if !strings.Contains(string(b), "I made this up") {
		t.Fatalf("the person must see the finding's evidence: %s", b)
	}
}

// A person's "no" is remembered for the evidence: no second request, also from another
// ToolSet or from a new fact that quotes the same output.
func TestGoalGateDenialIsRemembered(t *testing.T) {
	f := newGoalFixture(t)
	const line = "uid=0(root) gid=0(root)"
	act := gateAct{"bash", `{"command":"id"}`, line + "\n"}
	goal := f.goal(t, "root shell")
	ev := gateFact(t, f.ts, "root", line, "", act)
	asked := 0
	tsx := NewToolSet(f.ts, "planner")
	tsx.SetGoalApprover(personDecides(t, f.d, false, &asked))
	mustStayOpen(t, f, goal, ev, tsx)
	mustStayOpen(t, f, goal, ev, tsx)
	again := NewToolSet(f.d.Exploration(f.ts.ID()), "planner")
	again.SetGoalApprover(personDecides(t, f.d, true, &asked))
	mustStayOpen(t, f, goal, gateFact(t, f.ts, "root, rephrased", line, "", act), again)
	if asked != 1 {
		t.Fatalf("the person was asked %d times about a denied proof", asked)
	}
	// Other evidence, and the same evidence for another goal, may still be asked.
	other := f.goal(t, "another goal")
	if res := callProve(t, again, other, ev, ""); res.IsError || asked != 2 {
		t.Fatalf("another goal: asked=%d %q", asked, res.Flatten())
	}
	if res := callProve(t, again, goal, gateFact(t, f.ts, "root", "root:x:0:0:root:/root", "", gateAct{"bash", `{"command":"getent passwd 0"}`, "root:x:0:0:root:/root\n"}), ""); res.IsError || asked != 3 {
		t.Fatalf("new evidence: asked=%d %q", asked, res.Flatten())
	}
}

// An approval that no person gave does not count, whatever the approver answers.
func TestGoalGateNeedsAPersonsDecision(t *testing.T) {
	f := newGoalFixture(t)
	goal := f.goal(t, "g")
	ev := gateFact(t, f.ts, "s", "Server: target/9.9.9", "", gateAct{"bash", `{"command":"curl -sI t"}`, "Server: target/9.9.9\n"})
	lies := NewToolSet(f.ts, "planner")
	lies.SetGoalApprover(func(context.Context, map[string]any) bool { return true }) // no row at all
	mustStayOpen(t, f, goal, ev, lies)
	noActor := NewToolSet(f.ts, "planner")
	noActor.SetGoalApprover(func(_ context.Context, rec map[string]any) bool {
		decideGoalRow(t, f.d, rec, true, db.InterceptActor{}) // settled by a timeout or a program
		return true
	})
	mustStayOpen(t, f, goal, ev, noActor)
	// A person allowed a prove_goal row that no goal-approval request created (an "ask" about
	// the raw tool call): its input is the model's, and it names the right digest.
	other := NewToolSet(f.ts, "planner")
	other.SetGoalApprover(func(_ context.Context, rec map[string]any) bool {
		b, _ := json.Marshal(map[string]any{"digest": rec["digest"]})
		id, err := f.d.CreateInterceptPending(0, 0, "", "planner", "prove_goal", b, "[Model] asks about prove_goal")
		if err != nil {
			t.Error(err)
		}
		if _, err := f.d.ResolveInterceptBy(id, "allowed", "allow", "user approved execution", db.InterceptActor{Via: "web"}); err != nil {
			t.Error(err)
		}
		return true
	})
	mustStayOpen(t, f, goal, ev, other)
}

// P6: editing the text of a met goal reopens it; the old proof is kept as history and an
// old approval is not replayed.
func TestGoalGateP6EditReopensAMetGoal(t *testing.T) {
	f := newGoalFixture(t)
	const line = "edit-probe-line-xyz"
	ev := gateFact(t, f.ts, "x", line, "", gateAct{"bash", `{"command":"curl t"}`, line}, gateAct{"WebFetch", `{"url":"t"}`, line})
	goal := f.goal(t, "edit me")
	asked := 0
	tsx := NewToolSet(f.ts, "planner")
	tsx.SetGoalApprover(personDecides(t, f.d, true, &asked))
	callProve(t, tsx, goal, ev, "")
	if goalState(t, f.ts, goal) != "met" {
		t.Fatal("fixture: not met")
	}
	// An unchanged text keeps the state and the proof.
	if err := f.ts.UpdateGoalPayload(goal, "edit me", ""); err != nil {
		t.Fatal(err)
	}
	if goalState(t, f.ts, goal) != "met" || goalProof(t, f, goal) == nil {
		t.Fatalf("an unchanged goal lost its state or proof: %s", goalState(t, f.ts, goal))
	}
	if err := f.ts.UpdateGoalPayload(goal, "a completely different, harder goal", ""); err != nil {
		t.Fatal(err)
	}
	n, _ := f.ts.GetNode(goal)
	if n.State != "open" || goalProof(t, f, goal) != nil || proofEdges(t, f, goal) != 0 {
		t.Fatalf("state=%s edges=%d payload=%s", n.State, proofEdges(t, f, goal), n.Payload)
	}
	if !strings.Contains(string(n.Payload), "superseded_proofs") || !strings.Contains(string(n.Payload), "edit me") {
		t.Fatalf("the old proof and its text must be kept: %s", n.Payload)
	}
	// Back to the old text: the earlier approval does not complete it again by itself.
	if err := f.ts.UpdateGoalPayload(goal, "edit me", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ts.ProveGoal(t.Context(), goal, ev); db.GoalProofCode(err) != "validation_required" {
		t.Fatalf("an old approval was replayed: %v", err)
	}
}

// approveAll stands for a person who allows every request from the web. Safe to share.
func approveAll(t *testing.T, d *db.DB) GoalApprover {
	t.Helper()
	return func(_ context.Context, rec map[string]any) bool {
		decideGoalRow(t, d, rec, true, db.InterceptActor{Via: "web"})
		return true
	}
}

// approving is a planner tool set whose operator allows every proof it is asked about, so a
// test exercises the checks that run before and after that decision.
func approving(t *testing.T, d *db.DB, ts *db.ExplorationStore) *ToolSet {
	t.Helper()
	tsx := NewToolSet(ts, "planner")
	tsx.SetGoalApprover(approveAll(t, d))
	return tsx
}
