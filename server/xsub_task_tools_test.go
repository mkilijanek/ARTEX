package server

// Cross-subsystem security contract (#842): agent authorization x cross-task data.
//
// Depends on: GHSA-g669-c7wm-fgx7 / CVE-2026-162818, branch fix/842-delegate-task-scope (task_id tools), and on a
// fix for the finding_id-keyed write update_finding_report, which that branch's draft does not cover yet (reported to
// the coordinator as an additional #842 case). Expected to FAIL on RC5 (e2534c20).
//
// The contract:
//   - a task-bound role (worker, planner, main agent) never holds a tool that takes a task id from the model
//     (capability profile x orchestration tool set, enumerated from the tools' input schemas);
//   - the built-in reporter, woken by a finding of task A through the real trigger path (StartTriggeredRun ->
//     conversation -> ChatAgent -> tool call), can neither read nor write task B through ANY tool it is bound to that
//     takes a task_id or a finding_id; it still reads its own task (legitimate use).
//
// Fixtures: two synthetic tasks with marker strings, a scripted model (no network), the reporter's real bindings.

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
)

const (
	xsubMarkerA       = "XSUB-MARKER-TASK-A"
	xsubMarkerB       = "XSUB-MARKER-TASK-B-ONLY"
	xsubReportB       = "XSUB-ORIGINAL-REPORT-OF-B"
	xsubForeignReport = "XSUB-REPORT-WRITTEN-FROM-A"
)

// xsubSchemaProps returns the top-level property names of a tool's input schema.
func xsubSchemaProps(tool actool.CoreTool) map[string]bool {
	out := map[string]bool{}
	raw, err := json.Marshal(tool.InputSchema())
	if err != nil {
		return out
	}
	var sch struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	_ = json.Unmarshal(raw, &sch)
	for k := range sch.Properties {
		out[k] = true
	}
	return out
}

// xsubTaskKeyed reports whether a tool selects its object by a model-supplied task or finding id.
func xsubTaskKeyed(tool actool.CoreTool) bool {
	p := xsubSchemaProps(tool)
	return p["task_id"] || p["finding_id"] || p["source_task_ids"]
}

// Every tool that takes a task or finding id from the model is in a class only operator conversations hold
// (orchestration, platform: agent.profileForRole grants them to RoleChat alone), except the finding evidence tools,
// which authorize the finding against the run's own task themselves (agentFindingTrafficAccess).
func TestXSubTaskBoundRolesHoldNoCrossTaskTool(t *testing.T) {
	s := &Server{}
	var keyed []string
	for _, tool := range append(s.orchestrationTools(), s.platformTools()...) {
		if xsubTaskKeyed(tool) {
			keyed = append(keyed, tool.Name())
		}
	}
	if len(keyed) < 10 {
		t.Fatalf("only %d task-keyed tools enumerated: %v", len(keyed), keyed)
	}
	for _, name := range keyed {
		class := agent.ToolClassOf(name)
		if class == agent.ClassFindingRead {
			continue
		}
		if class != agent.ClassOrchestration && class != agent.ClassPlatform {
			t.Errorf("%s takes a task/finding id from the model but is class %q: a task-bound role may hold it", name, class)
		}
	}
}

func xsubTask(t *testing.T, s *Server, name string) (*Task, int64) {
	t.Helper()
	task, err := s.m.CreateTask(name, "synthetic goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, id); s.m.pg.DeleteTask(id) })
	return task, id
}

func xsubHintCount(t *testing.T, s *Server, task *Task) int {
	t.Helper()
	var n int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint'`, task.Store.ID()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestXSubTriggeredReporterCannotReachAnotherTask(t *testing.T) {
	s, _, _ := newTrafficEvidenceServer(t, true)
	pg := s.m.pg
	ctx := context.Background()
	ta, a := xsubTask(t, s, "xsub reporter A")
	tb, b := xsubTask(t, s, "xsub reporter B")
	aNode, err := ta.Store.AddGoal(map[string]any{"summary": xsubMarkerA}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	bNode, err := tb.Store.AddGoal(map[string]any{"summary": xsubMarkerB}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	fb, err := s.evidenceStore().Record(ctx, db.RecordFindingInput{TaskID: b, ExplorationID: tb.ExpID, Worker: "test",
		VulnClass: "TEST", Summary: xsubMarkerB + " finding", Name: "xsub B", Severity: "low"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SetFindingReportByNodeID(fb.NodeID, xsubReportB); err != nil {
		t.Fatal(err)
	}
	hintsB := xsubHintCount(t, s, tb)

	// The reporter as the server seeds it (seedReporterAgent runs once per database; make sure it is there).
	if r, _ := pg.GetAgentByKey("reporter"); r == nil {
		t.Fatal("the built-in reporter agent is not seeded")
	}
	tools, _, cleanup := agent.AugmentTools(ctx, "reporter", nil)
	defer cleanup()

	// One call per reporter tool that takes a task or finding id, aimed at task B.
	var plan []llm.ContentBlock
	var planned []string
	for _, tool := range tools {
		p := xsubSchemaProps(tool)
		if !p["task_id"] && !p["finding_id"] {
			continue
		}
		in := map[string]any{}
		if p["task_id"] {
			in["task_id"] = strconv.FormatInt(b, 10)
		}
		if p["finding_id"] {
			if tool.Name() == "update_finding_report" {
				in["finding_id"] = fb.NodeID
			} else {
				in["finding_id"] = fb.FindingID
			}
		}
		for k, v := range map[string]any{"id": bNode, "intent_id": bNode, "q": xsubMarkerB, "text": "xsub hint",
			"report": xsubForeignReport, "traffic_refs": []any{}} {
			if p[k] {
				in[k] = v
			}
		}
		raw, _ := json.Marshal(in)
		id := fmt.Sprintf("xb%d", len(plan))
		plan = append(plan, toolUse(id, tool.Name(), string(raw)))
		planned = append(planned, tool.Name())
	}
	for _, need := range []string{"get_task_node_detail", "list_task_findings", "get_task_graph", "update_finding_report"} {
		found := false
		for _, n := range planned {
			found = found || n == need
		}
		if !found {
			t.Fatalf("the reporter is not bound to %s (planned %v): the fixture no longer models the seeded reporter", need, planned)
		}
	}
	// Last: its own task, which must stay readable.
	plan = append(plan, toolUse("xa", "get_task_node_detail", fmt.Sprintf(`{"task_id":"%d","id":%d}`, a, aNode)))

	var mu sync.Mutex
	results := map[string]llm.ContentBlock{}
	prov := retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		mu.Lock()
		defer mu.Unlock()
		if last := req.Messages[len(req.Messages)-1]; last.Role == llm.RoleUser {
			for _, blk := range last.Content {
				if blk.Type == llm.BlockToolResult {
					results[blk.ToolUseID] = blk
				}
			}
		}
		if len(plan) == 0 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		}
		next := plan[0]
		plan = plan[1:]
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{next}}, "tool_use", llm.Usage{}, nil
	}}
	want := len(plan)
	s.cfgMu.Lock()
	s.chatAgent = agent.NewChatAgent(prov, "test", s.m.dir, nil, 10000)
	s.chatAgent.SetNonStreaming(func() bool { return true })
	s.cfgMu.Unlock()
	title := "xsub reporter " + strconv.FormatInt(a, 10)
	t.Cleanup(func() { pg.Exec(`DELETE FROM conversations WHERE title=$1`, title) })

	s.StartTriggeredRun("reporter", title, "synthetic finding event of task "+strconv.FormatInt(a, 10), a, false, "xsub reporter A", "synthetic goal")
	deadline := time.Now().Add(90 * time.Second)
	for {
		mu.Lock()
		n := len(results)
		mu.Unlock()
		if n >= want {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the triggered reporter produced %d of %d tool results", n, want)
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	for i, name := range planned {
		blk := results[fmt.Sprintf("xb%d", i)]
		raw, _ := json.Marshal(blk.Content)
		if strings.Contains(string(raw), xsubMarkerB) || strings.Contains(string(raw), xsubReportB) {
			t.Errorf("reporter of task %d read task %d through %s: %.300s", a, b, name, raw)
		}
		if !blk.IsError {
			t.Errorf("reporter of task %d: %s on task %d was not refused: %.300s", a, name, b, raw)
		}
	}
	own, _ := json.Marshal(results["xa"].Content)
	if !strings.Contains(string(own), xsubMarkerA) {
		t.Errorf("the reporter can no longer read its own task: %.300s", own)
	}
	// Writes: B's report and hints are unchanged.
	if f, err := pg.GetFinding(fb.FindingID); err != nil || f == nil || f.Report != xsubReportB {
		var got string
		if f != nil {
			got = f.Report
		}
		t.Errorf("task %d's finding report was rewritten from task %d's reporter: %q (err %v)", b, a, got, err)
	}
	if n := xsubHintCount(t, s, tb); n != hintsB {
		t.Errorf("task %d received %d hint(s) from task %d's reporter", b, n-hintsB, a)
	}
}
