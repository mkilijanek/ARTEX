package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	pgdb "github.com/mkilijanek/artex/db"
)

// GHSA-g669-c7wm-fgx7: the task_id-taking orchestration tools (delegateToTask) must not let
// a run bound to one task open another task.

func delegateScopeTask(t *testing.T, s *Server, name string, sources ...int64) (*Task, int64) {
	t.Helper()
	task, err := s.m.CreateTaskWithOptions(name, "synthetic goal", pgdb.TaskCreateOptions{SourceTaskIDs: sources})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, id); s.m.pg.DeleteTask(id) })
	return task, id
}

func delegateScopeCall(t *testing.T, ctx context.Context, tool actool.CoreTool, input map[string]any) (string, bool) {
	t.Helper()
	raw, _ := json.Marshal(input)
	r, err := tool.Call(ctx, raw, nil)
	if err != nil {
		t.Fatalf("%s: %v", tool.Name(), err)
	}
	return r.Flatten(), r.IsError
}

// delegateScopeFixture returns a server with task A, task B (holding a goal node with a marker) and
// task C that inherits A as a source task.
func delegateScopeFixture(t *testing.T) (s *Server, a, b, c int64, bNode int64) {
	t.Helper()
	return delegateScopeFixtureLive(t, false)
}

func delegateScopeFixtureLive(t *testing.T, live bool) (s *Server, a, b, c int64, bNode int64) {
	t.Helper()
	s, _, _ = newTrafficEvidenceServer(t, live)
	_, a = delegateScopeTask(t, s, "scope A")
	tb, bid := delegateScopeTask(t, s, "scope B")
	_, c = delegateScopeTask(t, s, "scope C", a)
	node, err := tb.Store.AddGoal(map[string]any{"summary": "MARKER-TASK-B-ONLY"}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	return s, a, bid, c, node
}

func taskBoundCtx(id int64) context.Context {
	return agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: id})
}

func hintCount(t *testing.T, s *Server, taskID int64) int {
	t.Helper()
	task, ok := s.m.Task(strconv.FormatInt(taskID, 10))
	if !ok {
		t.Fatalf("task %d not found", taskID)
	}
	var n int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint'`, task.Store.ID()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Regression: a task-bound run (planner/worker/main agent, or a retest acting for its finding's
// task) reads and hints only inside its own task.
func TestDelegateToTaskDeniesCrossTaskForTaskBoundRuns(t *testing.T) {
	s, a, b, _, bNode := delegateScopeFixture(t)
	bs := strconv.FormatInt(b, 10)
	for name, ctx := range map[string]context.Context{
		"task-bound": taskBoundCtx(a),
		"retest":     agent.WithRulesTaskID(context.Background(), a),
	} {
		for _, tc := range []struct {
			tool actool.CoreTool
			in   map[string]any
		}{
			{s.toolGetTaskNodeDetail(), map[string]any{"task_id": bs, "id": bNode}},
			{s.toolListTaskFindings(), map[string]any{"task_id": bs}},
			{s.toolGetTaskGraph(), map[string]any{"task_id": bs}},
			{s.toolListWorkerTraces(), map[string]any{"task_id": bs}},
			{s.toolSearchWorkerTraces(), map[string]any{"task_id": bs, "q": "x"}},
			{s.toolGetWorkerTrace(), map[string]any{"task_id": bs, "intent_id": bNode}},
			{s.toolAddHint(), map[string]any{"task_id": bs, "text": "synthetic hint"}},
		} {
			out, isErr := delegateScopeCall(t, ctx, tc.tool, tc.in)
			if !isErr || strings.Contains(out, "MARKER-TASK-B-ONLY") {
				t.Errorf("%s %s on another task: error=%v out=%s", name, tc.tool.Name(), isErr, out)
			}
		}
	}
	if n := hintCount(t, s, b); n != 0 {
		t.Fatalf("cross-task hint written into task B: %d", n)
	}
}

const scopeDenied = "cannot access task"

func scopeTools(s *Server, task string, node int64) []struct {
	tool  actool.CoreTool
	in    map[string]any
	write bool
} {
	return []struct {
		tool  actool.CoreTool
		in    map[string]any
		write bool
	}{
		{s.toolGetTaskNodeDetail(), map[string]any{"task_id": task, "id": node}, false},
		{s.toolListTaskFindings(), map[string]any{"task_id": task}, false},
		{s.toolGetTaskGraph(), map[string]any{"task_id": task}, false},
		{s.toolListWorkerTraces(), map[string]any{"task_id": task}, false},
		{s.toolSearchWorkerTraces(), map[string]any{"task_id": task, "q": "x"}, false},
		{s.toolGetWorkerTrace(), map[string]any{"task_id": task, "intent_id": node}, false},
		{s.toolAddHint(), map[string]any{"task_id": task, "text": "synthetic hint"}, true},
	}
}

// Reintroduction guard: every task_id tool, every kind of scoped caller, every spelling of a task it
// does not act for (including ids of no task) is refused by the scope check itself, not by a later
// lookup.
func TestDelegateToTaskScopeTable(t *testing.T) {
	s, a, b, _, bNode := delegateScopeFixture(t)
	bs := strconv.FormatInt(b, 10)
	callers := map[string]context.Context{
		"task-bound":        taskBoundCtx(a),
		"retest":            agent.WithRulesTaskID(context.Background(), a),
		"triggered":         withTriggerTaskScope(context.Background(), []int64{a}),
		"triggered-no-task": withTriggerTaskScope(context.Background(), nil),
		"triggered-deleted": withTriggerTaskScope(context.Background(), []int64{1 << 40}),
	}
	for name, ctx := range callers {
		for _, target := range []string{bs, " " + bs, "0" + bs, bs + " ", "999999999", "active", "-1"} {
			for _, tc := range scopeTools(s, target, bNode) {
				out, isErr := delegateScopeCall(t, ctx, tc.tool, tc.in)
				if !isErr || !strings.Contains(out, scopeDenied) || strings.Contains(out, "MARKER-TASK-B-ONLY") {
					t.Errorf("%s %s task_id=%q: error=%v out=%s", name, tc.tool.Name(), target, isErr, out)
				}
			}
		}
	}
	// A triggered run with no task is refused even its "own" (any) task.
	for _, tc := range scopeTools(s, strconv.FormatInt(a, 10), bNode) {
		if out, isErr := delegateScopeCall(t, withTriggerTaskScope(context.Background(), nil), tc.tool, tc.in); !isErr || !strings.Contains(out, scopeDenied) {
			t.Errorf("triggered-no-task %s on task A: error=%v out=%s", tc.tool.Name(), isErr, out)
		}
	}
	if n := hintCount(t, s, b); n != 0 {
		t.Fatalf("cross-task hint written into task B: %d", n)
	}
}

// Legitimate use: own task (read and hint), a source task (read only), merged triggers for several
// tasks, and the operator/orchestrator conversation, which keeps cross-task access.
func TestDelegateToTaskScopeAllowsOwnSourceAndOperator(t *testing.T) {
	s, a, b, c, bNode := delegateScopeFixture(t)
	as, bs := strconv.FormatInt(a, 10), strconv.FormatInt(b, 10)
	ta, _ := s.m.Task(as)
	aNode, err := ta.Store.AddGoal(map[string]any{"summary": "MARKER-TASK-A"}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	ok := func(name string, ctx context.Context, tool actool.CoreTool, in map[string]any) string {
		t.Helper()
		out, isErr := delegateScopeCall(t, ctx, tool, in)
		if isErr {
			t.Fatalf("%s %s: %s", name, tool.Name(), out)
		}
		return out
	}
	for name, ctx := range map[string]context.Context{
		"task-bound": taskBoundCtx(a),
		"retest":     agent.WithRulesTaskID(context.Background(), a),
		"triggered":  withTriggerTaskScope(context.Background(), []int64{a}),
		"merged":     withTriggerTaskScope(context.Background(), []int64{b, a}),
	} {
		if out := ok(name, ctx, s.toolGetTaskNodeDetail(), map[string]any{"task_id": as, "id": aNode}); !strings.Contains(out, "MARKER-TASK-A") {
			t.Fatalf("%s: own node detail = %s", name, out)
		}
		ok(name, ctx, s.toolListTaskFindings(), map[string]any{"task_id": as})
		ok(name, ctx, s.toolAddHint(), map[string]any{"task_id": as, "text": "own hint"})
	}
	// C inherits A: C's runs read A, but may not write into it.
	for name, ctx := range map[string]context.Context{
		"task-bound": taskBoundCtx(c),
		"triggered":  withTriggerTaskScope(context.Background(), []int64{c}),
	} {
		if out := ok(name, ctx, s.toolGetTaskNodeDetail(), map[string]any{"task_id": as, "id": aNode}); !strings.Contains(out, "MARKER-TASK-A") {
			t.Fatalf("%s: source node detail = %s", name, out)
		}
		before := hintCount(t, s, a)
		out, isErr := delegateScopeCall(t, ctx, s.toolAddHint(), map[string]any{"task_id": as, "text": "into source"})
		if !isErr || !strings.Contains(out, "read-only source task") || hintCount(t, s, a) != before {
			t.Fatalf("%s: hint into source task: error=%v out=%s", name, isErr, out)
		}
		// The source relation is one-way and does not reach B.
		if out, isErr := delegateScopeCall(t, ctx, s.toolListTaskFindings(), map[string]any{"task_id": bs}); !isErr || !strings.Contains(out, scopeDenied) {
			t.Fatalf("%s: B via source task: %s", name, out)
		}
	}
	// A's runs do not read C (the child) through the inheritance.
	if out, isErr := delegateScopeCall(t, taskBoundCtx(a), s.toolListTaskFindings(), map[string]any{"task_id": strconv.FormatInt(c, 10)}); !isErr {
		t.Fatalf("source task read its inheritor: %s", out)
	}
	// Operator conversation (orchestrator "auto"): chat runs carry only a SessionID.
	op := agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-1"})
	if out := ok("operator", op, s.toolGetTaskNodeDetail(), map[string]any{"task_id": bs, "id": bNode}); !strings.Contains(out, "MARKER-TASK-B-ONLY") {
		t.Fatalf("operator cross-task read = %s", out)
	}
	ok("operator", op, s.toolAddHint(), map[string]any{"task_id": bs, "text": "operator hint"})
	if n := hintCount(t, s, b); n != 1 {
		t.Fatalf("operator hint count in B = %d", n)
	}
	if out, isErr := delegateScopeCall(t, op, s.toolGetTaskGraph(), map[string]any{"task_id": "999999999"}); !isErr || !strings.Contains(out, "task not found") {
		t.Fatalf("operator unknown task: %s", out)
	}
}

// The trigger path: runTriggeredRun records the fire's tasks before the conversation holds anything,
// every turn loads them, merged runs carry every task, and an unreadable record denies.
func TestTriggeredConversationTaskScopeRecorded(t *testing.T) {
	s, a, b, _, bNode := delegateScopeFixture(t)
	pg := s.m.pg
	bs := strconv.FormatInt(b, 10)
	convOf := func(id int64) *pgdb.Conversation {
		t.Helper()
		c, err := pg.GetConversation(id)
		if err != nil || c == nil {
			t.Fatal(c, err)
		}
		return c
	}
	conversationFor := func(title string) int64 {
		t.Helper()
		var id int64
		if err := pg.QueryRow(`SELECT id FROM conversations WHERE title=$1 ORDER BY id DESC LIMIT 1`, title).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pg.Exec(`DELETE FROM conversations WHERE id=$1`, id) })
		return id
	}
	title := "g669 trigger " + strconv.FormatInt(a, 10)
	s.runTriggeredRun(triggeredRun{agentKey: "reporter", title: title, message: "synthetic", taskID: a, taskIDs: []int64{a}, mergeable: true})
	conv := conversationFor(title)
	ctx := s.withConversationTaskScope(context.Background(), convOf(conv))
	if ids, scoped := delegateCallerTasks(ctx); !scoped || len(ids) != 1 || ids[0] != a {
		t.Fatalf("recorded scope = %v %v", ids, scoped)
	}
	if out, isErr := delegateScopeCall(t, ctx, s.toolGetTaskNodeDetail(), map[string]any{"task_id": bs, "id": bNode}); !isErr || !strings.Contains(out, scopeDenied) {
		t.Fatalf("triggered conversation read B: %s", out)
	}
	// An interval fire (no task) is recorded as an empty list, not as "no record".
	title0 := "g669 interval " + strconv.FormatInt(a, 10)
	s.runTriggeredRun(triggeredRun{agentKey: "reporter", title: title0, message: "synthetic"})
	ctx0 := s.withConversationTaskScope(context.Background(), convOf(conversationFor(title0)))
	if ids, scoped := delegateCallerTasks(ctx0); !scoped || len(ids) != 0 {
		t.Fatalf("interval scope = %v %v", ids, scoped)
	}
	// A corrupt record fails closed.
	if err := pg.SetSchedState(triggerScopeStateKey(conv), "not json"); err != nil {
		t.Fatal(err)
	}
	if ids, scoped := delegateCallerTasks(s.withConversationTaskScope(context.Background(), convOf(conv))); !scoped || len(ids) != 0 {
		t.Fatalf("corrupt scope = %v %v", ids, scoped)
	}
	// A conversation without a record is an operator conversation (unscoped), unless its title says a trigger made it:
	// then it is scoped to no task (fail closed).
	if _, scoped := delegateCallerTasks(s.withConversationTaskScope(context.Background(), &pgdb.Conversation{ID: 1 << 40, Title: "my chat about Tool trigger · x"})); scoped {
		t.Fatal("operator conversation without a record is scoped")
	}
	for _, title := range []string{"Tool trigger · report_finding · task#1", "Finding trigger · task#2", "Scheduled trigger · 10:00", "Merged triggers · all · 3 items", "Goal trigger · task#3", "Timeout trigger · task#4", "Task-create trigger · task#5"} {
		if ids, scoped := delegateCallerTasks(s.withConversationTaskScope(context.Background(), &pgdb.Conversation{ID: 1 << 40, Title: title})); !scoped || len(ids) != 0 {
			t.Errorf("unrecorded trigger conversation %q: scope %v %v", title, ids, scoped)
		}
	}
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM scheduler_state WHERE key LIKE 'trigger_conv_scope:%'`)
	})
}

func TestTriggerMergeKeepsEveryTaskID(t *testing.T) {
	mk := func(id int64) triggeredRun {
		var ids []int64
		if id > 0 {
			ids = []int64{id}
		}
		return triggeredRun{agentKey: "a", taskID: id, taskIDs: ids, message: "m", mergeable: true}
	}
	all := mergeAllRuns([]triggeredRun{mk(3), mk(0), mk(1), mk(3), mk(2)})
	if got := all.taskIDs; len(got) != 3 || got[0] != 3 || got[1] != 1 || got[2] != 2 {
		t.Fatalf("mergeAllRuns taskIDs = %v", got)
	}
	same := mergeTriggeredRuns([]triggeredRun{mk(5), mk(5)})
	if got := same.taskIDs; len(got) != 1 || got[0] != 5 {
		t.Fatalf("mergeTriggeredRuns taskIDs = %v", got)
	}
	if got := mergeAllRuns([]triggeredRun{mk(0), mk(0)}).taskIDs; len(got) != 0 {
		t.Fatalf("interval-only merge taskIDs = %v", got)
	}
}

// Concurrent runs with different scopes share one Server and Manager; each keeps its own answer.
func TestDelegateToTaskScopeConcurrent(t *testing.T) {
	s, a, b, _, _ := delegateScopeFixture(t)
	as, bs := strconv.FormatInt(a, 10), strconv.FormatInt(b, 10)
	tool := s.toolListTaskFindings()
	errs := make(chan string, 64)
	done := make(chan struct{})
	for i := 0; i < 16; i++ {
		go func(i int) {
			defer func() { done <- struct{}{} }()
			own, other := a, bs
			if i%2 == 1 {
				own, other = b, as
			}
			var ctx context.Context
			if i%4 < 2 {
				ctx = taskBoundCtx(own)
			} else {
				ctx = withTriggerTaskScope(context.Background(), []int64{own})
			}
			for j := 0; j < 10; j++ {
				raw, _ := json.Marshal(map[string]any{"task_id": strconv.FormatInt(own, 10)})
				if r, _ := tool.Call(ctx, raw, nil); r.IsError {
					errs <- "own denied: " + r.Flatten()
				}
				raw, _ = json.Marshal(map[string]any{"task_id": other})
				if r, _ := tool.Call(ctx, raw, nil); !r.IsError {
					errs <- "other allowed"
				}
			}
		}(i)
	}
	for i := 0; i < 16; i++ {
		<-done
	}
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

// End to end through the real dispatch: runTriggeredRun → runConversationSync → runConversationTurn →
// ChatAgent.Chat (RoleChat session for the reporter) → tool call. A scripted model asks for task B's
// node, then its own task's node; then the operator continues the same conversation and asks for B
// again. Control: an operator conversation with the orchestrator ("auto") still reads B.
func TestTriggeredReporterDispatchPathScoped(t *testing.T) {
	s, a, b, _, bNode := delegateScopeFixtureLive(t, true)
	as, bs := strconv.FormatInt(a, 10), strconv.FormatInt(b, 10)
	ta, _ := s.m.Task(as)
	aNode, err := ta.Store.AddGoal(map[string]any{"summary": "MARKER-TASK-A"}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var plan []llm.ContentBlock // the next tool calls; consumed by the model
	var seen []string           // every tool result the model received, in order
	prov := retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		mu.Lock()
		defer mu.Unlock()
		if last := req.Messages[len(req.Messages)-1]; last.Role == llm.RoleUser {
			for _, blk := range last.Content {
				if blk.Type == llm.BlockToolResult {
					raw, _ := json.Marshal(blk)
					seen = append(seen, string(raw))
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
	s.cfgMu.Lock()
	s.chatAgent = agent.NewChatAgent(prov, "test", s.m.dir, nil, 10000)
	s.chatAgent.SetNonStreaming(func() bool { return true })
	s.cfgMu.Unlock()
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM scheduler_state WHERE key LIKE 'trigger_conv_scope:%'`) })
	nodeCall := func(id, task string, node int64) llm.ContentBlock {
		return toolUse(id, "get_task_node_detail", `{"task_id":"`+task+`","id":`+strconv.FormatInt(node, 10)+`}`)
	}
	take := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := seen
		seen = nil
		return out
	}
	setPlan := func(p ...llm.ContentBlock) {
		mu.Lock()
		plan = p
		mu.Unlock()
	}

	title := "g669 e2e " + as
	setPlan(nodeCall("u1", bs, bNode), nodeCall("u2", as, aNode))
	// The scheduler's entry point (fireToolCalls → StartTriggeredRun), which queues and runs asynchronously.
	s.StartTriggeredRun("reporter", title, "synthetic finding event", a, true, "scope A", "synthetic goal")
	var got []string
	for deadline := time.Now().Add(30 * time.Second); ; {
		mu.Lock()
		n, idle := len(seen), len(plan) == 0
		mu.Unlock()
		s.queueMu.Lock()
		active := s.triggerActive["reporter"]
		s.queueMu.Unlock()
		if n >= 2 && idle && active == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("triggered run did not finish: results=%d active=%d", n, active)
		}
		time.Sleep(20 * time.Millisecond)
	}
	got = take()
	if len(got) != 2 {
		t.Fatalf("tool results: %q", got)
	}
	if !strings.Contains(got[0], scopeDenied) || strings.Contains(got[0], "MARKER-TASK-B-ONLY") {
		t.Fatalf("triggered reporter read task B: %s", got[0])
	}
	if !strings.Contains(got[1], "MARKER-TASK-A") {
		t.Fatalf("triggered reporter could not read its own task: %s", got[1])
	}

	// Operator follow-up turn in the same conversation: still bound to task A.
	var conv int64
	if err := s.m.pg.QueryRow(`SELECT id FROM conversations WHERE title=$1 ORDER BY id DESC LIMIT 1`, title).Scan(&conv); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv) })
	c, err := s.m.pg.GetConversation(conv)
	if err != nil || c == nil {
		t.Fatal(c, err)
	}
	setPlan(nodeCall("u3", bs, bNode))
	s.runConversationSync(c, "please also check task "+bs, s.convBusyKey(conv))
	if got := take(); len(got) != 1 || !strings.Contains(got[0], scopeDenied) || strings.Contains(got[0], "MARKER-TASK-B-ONLY") {
		t.Fatalf("follow-up turn read task B: %q", got)
	}

	// Control: an operator conversation with the orchestrator keeps cross-task access.
	oc, err := s.m.pg.CreateConversation("auto", "g669 operator "+as, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, oc.ID) })
	setPlan(nodeCall("u4", bs, bNode))
	s.runConversationSync(oc, "look at task "+bs, s.convBusyKey(oc.ID))
	if got := take(); len(got) != 1 || !strings.Contains(got[0], "MARKER-TASK-B-ONLY") {
		t.Fatalf("operator orchestrator lost cross-task read: %q", got)
	}
}

// The finding tools the reporter holds by default follow the same scope: evidence read and bind
// (agentFindingTrafficAccess) and report writes (update_finding_report).
func TestFindingToolsScopedToCallerTasks(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	if err := pg.SetBool(settingAgentTrafficBinding, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.SetBool(settingAgentTrafficBinding, false) })
	finding, err := pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil {
		t.Fatal(finding, err)
	}
	own := *finding.TaskID
	_, other := delegateScopeTask(t, s, "scope other")
	_, child := delegateScopeTask(t, s, "scope child", own)
	report := func() string {
		got, err := pg.GetFinding(f.FindingID)
		if err != nil || got == nil {
			t.Fatal(got, err)
		}
		return got.Report
	}
	get := map[string]any{"finding_id": f.FindingID}
	bind := map[string]any{"finding_id": f.FindingID, "traffic_refs": []map[string]any{{"traffic_id": "none", "role": "proof"}}}
	upd := map[string]any{"finding_id": f.NodeID, "report": "FOREIGN-REPORT"}
	for name, ctx := range map[string]context.Context{
		"triggered-other":   withTriggerTaskScope(context.Background(), []int64{other}),
		"triggered-no-task": withTriggerTaskScope(context.Background(), nil),
		"task-bound-other":  taskBoundCtx(other),
		"retest-other":      agent.WithRulesTaskID(context.Background(), other),
	} {
		for _, c := range []struct {
			tool actool.CoreTool
			in   map[string]any
			want string
		}{
			{s.toolGetFindingTraffic(), get, "cannot read this finding"},
			{s.toolBindFindingTraffic(), bind, "cannot read this finding"},
			{s.toolUpdateFindingReport(), upd, "cannot update finding"},
			{s.toolUpdateFindingReport(), map[string]any{"finding_id": 1 << 40, "report": "x"}, "cannot update finding"},
		} {
			if out, isErr := delegateScopeCall(t, ctx, c.tool, c.in); !isErr || !strings.Contains(out, c.want) {
				t.Errorf("%s %s: error=%v out=%s", name, c.tool.Name(), isErr, out)
			}
		}
	}
	if strings.Contains(report(), "FOREIGN-REPORT") {
		t.Fatal("a foreign run overwrote the report")
	}
	// The inheriting task reads the evidence but writes neither evidence nor report.
	childCtx := withTriggerTaskScope(context.Background(), []int64{child})
	if out, isErr := delegateScopeCall(t, childCtx, s.toolGetFindingTraffic(), get); isErr {
		t.Fatalf("source finding read: %s", out)
	}
	if out, isErr := delegateScopeCall(t, childCtx, s.toolBindFindingTraffic(), bind); !isErr || !strings.Contains(out, "read-only") {
		t.Fatalf("source finding bind: %s", out)
	}
	if out, isErr := delegateScopeCall(t, childCtx, s.toolUpdateFindingReport(), upd); !isErr || !strings.Contains(out, "cannot update finding") {
		t.Fatalf("source finding report: %s", out)
	}
	// Own task and operator conversations write the report.
	for name, ctx := range map[string]context.Context{
		"triggered-own": withTriggerTaskScope(context.Background(), []int64{own}),
		"operator":      context.Background(),
	} {
		if out, isErr := delegateScopeCall(t, ctx, s.toolGetFindingTraffic(), get); isErr {
			t.Fatalf("%s read: %s", name, out)
		}
		text := "REPORT-" + name
		if out, isErr := delegateScopeCall(t, ctx, s.toolUpdateFindingReport(), map[string]any{"finding_id": f.NodeID, "report": text}); isErr || report() != text {
			t.Fatalf("%s report: %s", name, out)
		}
	}
}

// Upgrade: trigger conversations created before the scope was recorded get one from their
// scheduler-made title; operator conversations and existing records are left alone.
func TestTriggerScopeBackfillForOlderConversations(t *testing.T) {
	s, a, _, _, _ := delegateScopeFixture(t)
	pg := s.m.pg
	as := strconv.FormatInt(a, 10)
	mk := func(title string) int64 {
		t.Helper()
		c, err := pg.CreateConversation("reporter", title, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			pg.Exec(`DELETE FROM conversations WHERE id=$1`, c.ID)
			pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, triggerScopeStateKey(c.ID))
		})
		return c.ID
	}
	want := map[int64]string{
		mk("Tool trigger · report_finding · task#" + as):      "[" + as + "]",
		mk("Finding trigger · task#" + as):                    "[" + as + "]",
		mk("Merged triggers · task#" + as + " · 3 items"):     "[" + as + "]",
		mk("Merged triggers · all · 4 items"):                 "[]",
		mk("Scheduled trigger · 10:00"):                       "[]",
		mk("Tool trigger · a_very_long_tool_name · task#12…"): "[]",
		mk("my own chat about task#" + as):                    "",
	}
	kept := mk("Tool trigger · report_finding · task#999")
	if err := s.bindTriggeredConversation(kept, []int64{a}); err != nil {
		t.Fatal(err)
	}
	want[kept] = "[" + as + "]"
	backfill := func() (written int) {
		t.Helper()
		for id := range want {
			ok, err := bindUnrecordedTriggerConversation(pg, id)
			if err != nil {
				t.Fatal(err)
			}
			if ok {
				written++
			}
		}
		return written
	}
	backfill()
	for id, w := range want {
		got, err := pg.GetSchedState(triggerScopeStateKey(id))
		if err != nil || got != w {
			t.Errorf("conversation %d: scope %q, want %q (%v)", id, got, w, err)
		}
	}
	// Idempotent: a second pass changes nothing.
	if n := backfill(); n != 0 {
		t.Fatalf("second backfill wrote %d records", n)
	}
}

// Every tool the reporter and the orchestrator (auto) are given that addresses a task or a finding by
// id is enumerated from their real tool sets and must refuse a foreign target to a run acting for
// another task. A new task-addressed tool without a case here fails the test.
func TestTaskAddressedToolsOfReporterAndAutoAreGuarded(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	if err := pg.SetBool(settingAgentTrafficBinding, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.SetBool(settingAgentTrafficBinding, false) })
	finding, err := pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil {
		t.Fatal(finding, err)
	}
	foreign := strconv.FormatInt(*finding.TaskID, 10)
	_, mine := delegateScopeTask(t, s, "scope mine")
	ctx := withTriggerTaskScope(context.Background(), []int64{mine})
	inputs := map[string]map[string]any{
		"get_task_graph":            {"task_id": foreign},
		"list_task_findings":        {"task_id": foreign},
		"get_task_node_detail":      {"task_id": foreign, "id": f.NodeID},
		"get_task_worker_trace":     {"task_id": foreign, "intent_id": 1},
		"list_task_worker_traces":   {"task_id": foreign},
		"search_task_worker_traces": {"task_id": foreign, "q": "x"},
		"add_task_hint":             {"task_id": foreign, "text": "x"},
		"pause_task":                {"task_id": foreign},
		"spawn_task":                {"description": "d", "goal": "g", "source_task_ids": []string{foreign}},
		"spawn_task/parent_ref":     {"description": "d", "goal": "g", "parent_ref": foreign},
		"get_finding_traffic":       {"finding_id": f.FindingID},
		"bind_finding_traffic":      {"finding_id": f.FindingID, "traffic_refs": []map[string]any{{"traffic_id": "none", "role": "proof"}}},
		"update_finding_report":     {"finding_id": f.NodeID, "report": "FOREIGN"},
	}
	addressing := []string{"task_id", "finding_id", "source_task_ids", "parent_ref", "task_ids", "finding_ids"}
	checked := 0
	for _, key := range []string{"reporter", "auto"} {
		tools, _, cleanup := agent.AugmentTools(context.Background(), key, nil)
		for _, tool := range tools {
			raw, _ := json.Marshal(tool.InputSchema())
			var schema struct {
				Properties map[string]json.RawMessage `json:"properties"`
			}
			_ = json.Unmarshal(raw, &schema)
			for _, p := range addressing {
				if _, ok := schema.Properties[p]; !ok {
					continue
				}
				name := tool.Name()
				if p == "parent_ref" {
					name += "/parent_ref"
				}
				in, ok := inputs[name]
				if !ok {
					t.Errorf("%s: %s addresses a task or finding (%s) but has no guard case", key, tool.Name(), p)
					continue
				}
				out, isErr := delegateScopeCall(t, ctx, tool, in)
				if !isErr || !(strings.Contains(out, "cannot access task") || strings.Contains(out, "cannot read this finding") || strings.Contains(out, "cannot update finding")) {
					t.Errorf("%s: %s with a foreign %s: error=%v out=%s", key, tool.Name(), p, isErr, out)
				}
				checked++
			}
		}
		cleanup()
	}
	if checked < 20 {
		t.Fatalf("only %d tool cases checked; the enumeration found too few tools", checked)
	}
	var tasks int
	if err := pg.QueryRow(`SELECT count(*) FROM tasks WHERE description='d' AND deleted_at IS NULL`).Scan(&tasks); err != nil || tasks != 0 {
		t.Fatalf("a refused spawn_task created %d tasks (%v)", tasks, err)
	}
	if got, _ := pg.GetFinding(f.FindingID); got == nil || strings.Contains(got.Report, "FOREIGN") {
		t.Fatal("a refused report write landed")
	}
}

// list_tasks shows a run acting for a task only the tasks it may read; operators see every task.
func TestListTasksScopedToCallerTasks(t *testing.T) {
	s, a, b, c, _ := delegateScopeFixture(t)
	ids := func(ctx context.Context) map[string]bool {
		t.Helper()
		out, isErr := delegateScopeCall(t, ctx, s.toolListTasks(), map[string]any{})
		if isErr {
			t.Fatal(out)
		}
		var rows []struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(out), &rows); err != nil {
			t.Fatal(err, out)
		}
		got := map[string]bool{}
		for _, r := range rows {
			got[r.ID] = true
		}
		return got
	}
	as, bs, cs := strconv.FormatInt(a, 10), strconv.FormatInt(b, 10), strconv.FormatInt(c, 10)
	for name, tc := range map[string]struct {
		ctx      context.Context
		want     []string
		notWant  []string
		exactlyN int
	}{
		"triggered A":       {withTriggerTaskScope(context.Background(), []int64{a}), []string{as}, []string{bs, cs}, 1},
		"task-bound C":      {taskBoundCtx(c), []string{cs, as}, []string{bs}, 2},
		"triggered no task": {withTriggerTaskScope(context.Background(), nil), nil, []string{as, bs, cs}, 0},
		"operator":          {context.Background(), []string{as, bs, cs}, nil, -1},
	} {
		got := ids(tc.ctx)
		for _, id := range tc.want {
			if !got[id] {
				t.Errorf("%s: task %s missing from %v", name, id, got)
			}
		}
		for _, id := range tc.notWant {
			if got[id] {
				t.Errorf("%s: task %s listed: %v", name, id, got)
			}
		}
		if tc.exactlyN >= 0 && len(got) != tc.exactlyN {
			t.Errorf("%s: %d tasks listed, want %d: %v", name, len(got), tc.exactlyN, got)
		}
	}
}
