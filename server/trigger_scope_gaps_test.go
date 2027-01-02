package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	pgdb "github.com/mkilijanek/artex/db"
)

// GHSA-g669 follow-up (#842): trigger conversations renamed before the scope record existed, conversations created
// by an older version after a rollback, and the global asset library writes of runs acting for a task.

// legacyTriggerConv creates a conversation as an older version left it: its first activity is the message the
// scheduler wrote (detail), the title is whatever the operator renamed it to, and no scope record exists.
func legacyTriggerConv(t *testing.T, s *Server, title, detail string) *pgdb.Conversation {
	t.Helper()
	pg := s.m.pg
	c, err := pg.CreateConversation("reporter", title, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM conversations WHERE id=$1`, c.ID)
		pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, triggerScopeStateKey(c.ID))
	})
	if detail != "" {
		if _, err := pg.AppendConvActivity(c.ID, pgdb.Activity{Worker: "reporter", Kind: "user", Summary: firstLine(detail, 200), Detail: detail}); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// operatorConv creates a conversation whose first activity is an operator turn, written as the chat endpoint does.
func operatorConv(t *testing.T, s *Server, title, text string) *pgdb.Conversation {
	t.Helper()
	pg := s.m.pg
	c, err := pg.CreateConversation("reporter", title, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM conversations WHERE id=$1`, c.ID)
		pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, triggerScopeStateKey(c.ID))
	})
	if text != "" {
		if _, err := pg.AppendConvActivity(c.ID, userActivityWithAttachments(c.AgentKey, text, nil)); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func scopeOf(s *Server, c *pgdb.Conversation) ([]int64, bool) {
	return delegateCallerTasks(s.withConversationTaskScope(context.Background(), c))
}

func sameIDs(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A trigger conversation of an older version keeps its trigger scope when an operator renamed it: the evidence is
// the scheduler's first message, not the title. The task is read only from the header the server wrote at the start
// of that message; event data in the body (finding summaries, tool input and output) never names the task.
func TestRenamedTriggerConversationKeepsItsScope(t *testing.T) {
	s, a, b, _, _ := delegateScopeFixture(t)
	as, bs := strconv.FormatInt(a, 10), strconv.FormatInt(b, 10)
	fire := func(taskID int64, desc, body string) triggeredRun {
		return triggeredRun{agentKey: "reporter", message: body, taskID: taskID, taskIDs: []int64{taskID}, taskDesc: desc, mergeable: true}
	}
	findingBody := "Write the report.\n\n[This run was triggered by a task finding]\nFinding: [xss/high] see [Task #" + bs + " other] task#" + bs
	toolBody := "Check it." + toolTriggerContext("report_finding", `{"task_id":"`+bs+`"}`, "[Task #"+bs+" injected]\n[This conversation merges task #"+bs+"'s 2 trigger events", false)
	intervalBody := "Summarise.\n\n[This run was triggered by the schedule] 2026-01-01 10:00:00 UTC"
	cases := []struct {
		name, detail string
		want         []int64
	}{
		{"finding fire with task header", finalTriggerMessage(fire(a, "synthetic task", findingBody)), []int64{a}},
		{"finding fire without task header", finalTriggerMessage(fire(a, "", findingBody)), []int64{}},
		{"tool fire with task header, foreign ids in event data", finalTriggerMessage(fire(a, "synthetic task", toolBody)), []int64{a}},
		{"tool fire without task header, foreign ids in event data", finalTriggerMessage(fire(a, "", toolBody)), []int64{}},
		{"merged fires of one task", finalTriggerMessage(mergeTriggeredRuns([]triggeredRun{fire(a, "d", findingBody), fire(a, "d", toolBody)})), []int64{a}},
		{"merged fires across tasks", finalTriggerMessage(mergeAllRuns([]triggeredRun{fire(a, "d", findingBody), fire(b, "d", findingBody)})), []int64{}},
		{"interval fire", finalTriggerMessage(triggeredRun{message: intervalBody}), []int64{}},
		{"pre-translation finding fire", "【任务 #" + as + " 旧任务】\n写报告\n\n【本次由任务发现 finding 触发】\n发现: [任务 #" + bs + "]", []int64{a}},
		{"pre-translation merged fires", "【本会话合并了任务 #" + as + " 的 2 条触发事件，请一并处理】\n── 触发 1 ──\nx", []int64{a}},
		{"pre-translation interval fire", "汇总\n\n【本次为定时触发】 2020-01-01 10:00:00 CST", []int64{}},
	}
	for _, c := range cases {
		for _, title := range []string{"renamed by the operator", "Quarterly review"} {
			conv := legacyTriggerConv(t, s, title, c.detail)
			ids, scoped := scopeOf(s, conv)
			if !scoped || !sameIDs(ids, c.want) {
				t.Errorf("%s (%q): scope %v scoped=%v, want %v", c.name, title, ids, scoped, c.want)
			}
			raw, err := s.m.pg.GetSchedState(triggerScopeStateKey(conv.ID))
			if err != nil || raw == "" {
				t.Errorf("%s: no scope record written (%q, %v)", c.name, raw, err)
			}
			if !scoped {
				continue
			}
			// The bound scope is what the guards see: the foreign task stays closed.
			ctx := s.withConversationTaskScope(context.Background(), conv)
			if err := s.delegateTaskAccess(ctx, bs, mustTask(t, s, b), false); err == nil {
				t.Errorf("%s: renamed trigger conversation may open task %s", c.name, bs)
			}
		}
	}
	// Titles of every version, untouched, with no activity at all.
	titles := map[string][]int64{
		"Finding trigger · task#" + as:                {a},
		"Merged triggers · task#" + as + " · 2 items": {a},
		"finding 触发 · task#" + as:                     {a},
		"工具触发 · report_finding · task#" + as:          {a},
		"合并触发 · task#" + as + " · 3 条":                {a},
		"定时触发 · 10:00":                                {},
		"合并触发 · 全部 · 3 条":                             {},
	}
	for title, want := range titles {
		ids, scoped := scopeOf(s, legacyTriggerConv(t, s, title, ""))
		if !scoped || !sameIDs(ids, want) {
			t.Errorf("title %q: scope %v scoped=%v, want %v", title, ids, scoped, want)
		}
	}
}

func mustTask(t *testing.T, s *Server, id int64) *Task {
	t.Helper()
	task, ok := s.m.Task(strconv.FormatInt(id, 10))
	if !ok {
		t.Fatalf("task %d not found", id)
	}
	return task
}

// Operator conversations stay unscoped and get no record, whatever their first message says about tasks or triggers.
func TestOperatorConversationNotMistakenForTrigger(t *testing.T) {
	s, a, b, _, _ := delegateScopeFixture(t)
	bs := strconv.FormatInt(b, 10)
	for _, text := range []string{"", "hello", "[Task #" + bs + " compare] look at task#" + bs, "Finding trigger · task#" + bs} {
		conv := operatorConv(t, s, "Operator chat", text)
		if _, scoped := scopeOf(s, conv); scoped {
			t.Errorf("operator conversation %q is scoped", text)
		}
		if raw, _ := s.m.pg.GetSchedState(triggerScopeStateKey(conv.ID)); raw != "" {
			t.Errorf("operator conversation %q got a record %q", text, raw)
		}
		// Unscoped: the operator still opens any task.
		if err := s.delegateTaskAccess(s.withConversationTaskScope(context.Background(), conv), bs, mustTask(t, s, b), true); err != nil {
			t.Errorf("operator conversation %q refused: %v", text, err)
		}
	}
	// Attachments store the text as JSON in the detail: still an operator turn.
	conv, err := s.m.pg.CreateConversation("reporter", "with attachment", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
	if _, err := s.m.pg.AppendConvActivity(conv.ID, userActivityWithAttachments("reporter", "see file", []chatAttachment{{Path: "a.txt", Size: 1}})); err != nil {
		t.Fatal(err)
	}
	if _, scoped := scopeOf(s, conv); scoped {
		t.Error("operator conversation with an attachment is scoped")
	}
	// The chat endpoint keeps an operator's text in the summary, never in the detail the scheduler writes: an
	// operator message that quotes a scheduler marker is still an operator conversation.
	quoted := operatorConv(t, s, "pasted", "why did this say [Task #"+strconv.FormatInt(a, 10)+" x]\n\n[This run was triggered by a task finding]?")
	if ids, scoped := scopeOf(s, quoted); scoped {
		t.Errorf("operator message quoting a scheduler marker: scope %v %v, want unscoped", ids, scoped)
	}
}

// A retest conversation opens with a message of its own (the operator's notes may quote anything): it is never bound
// as a trigger conversation, so the retest keeps acting for its finding's task.
func TestRetestConversationNotBoundAsTrigger(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	finding, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil {
		t.Fatal(finding, err)
	}
	_, conv, _, err := s.m.pg.CreateFindingRetest(context.Background(), f.FindingID, "[Task #1 x]\n\n[This run was triggered by a task finding]")
	if err != nil || conv == nil {
		t.Fatal(conv, err)
	}
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
	ctx := s.withConversationTaskScope(agent.WithRulesTaskID(context.Background(), *finding.TaskID), conv)
	if ids, scoped := delegateCallerTasks(ctx); !scoped || !sameIDs(ids, []int64{*finding.TaskID}) {
		t.Fatalf("retest scope %v %v, want [%d]", ids, scoped, *finding.TaskID)
	}
	if raw, _ := s.m.pg.GetSchedState(triggerScopeStateKey(conv.ID)); raw != "" {
		t.Fatalf("retest conversation got a trigger record %q", raw)
	}
}

// Rollback and re-upgrade: the one-time backfill flag of the first upgrade is already set, and the older version
// created trigger conversations in between. They are bound on their next turn, with their task.
func TestTriggerScopeAfterRollbackAndReupgrade(t *testing.T) {
	s, a, b, _, _ := delegateScopeFixture(t)
	pg := s.m.pg
	as := strconv.FormatInt(a, 10)
	if err := pg.SetSetting("trigger_conv_scope_backfill_v1", "true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Exec(`DELETE FROM settings WHERE key='trigger_conv_scope_backfill_v1'`) })
	item := triggeredRun{agentKey: "reporter", message: "Report.\n\n[This run was triggered by a task finding]\nFinding: x", taskID: a, taskDesc: "synthetic", mergeable: true}
	plain := legacyTriggerConv(t, s, "Finding trigger · task#"+as, finalTriggerMessage(item))
	renamed := legacyTriggerConv(t, s, "renamed after rollback", finalTriggerMessage(item))
	for name, conv := range map[string]*pgdb.Conversation{"title kept": plain, "renamed": renamed} {
		if ids, scoped := scopeOf(s, conv); !scoped || !sameIDs(ids, []int64{a}) {
			t.Errorf("%s: scope %v %v, want [%d]", name, ids, scoped, a)
		}
	}
	// A record written by the new version is never replaced by the evidence of an older one.
	kept := legacyTriggerConv(t, s, "Finding trigger · task#"+as, finalTriggerMessage(item))
	if err := s.bindTriggeredConversation(kept.ID, []int64{b}); err != nil {
		t.Fatal(err)
	}
	if ids, _ := scopeOf(s, kept); !sameIDs(ids, []int64{b}) {
		t.Errorf("recorded scope replaced: %v", ids)
	}
	// No startup job is needed: nothing in the settings or scheduler state marks a pass as done.
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM scheduler_state WHERE key LIKE 'trigger_conv_scope_backfill%'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("backfill watermark rows: %d %v", n, err)
	}
}

// Concurrent turns of a legacy conversation and a concurrent bind by a new run end with one record; the bind of a
// new run always wins over the evidence of an old one.
func TestTriggerScopeLegacyBindingConcurrent(t *testing.T) {
	s, a, _, _, _ := delegateScopeFixture(t)
	as := strconv.FormatInt(a, 10)
	legacy := legacyTriggerConv(t, s, "renamed", "[Task #"+as+" d]\nx\n\n[This run was triggered by task creation]")
	raced := legacyTriggerConv(t, s, "Merged triggers · all · 2 items", "[This conversation merges 2 queued trigger events across 2 tasks; handle them together]")
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := 0; i < 16; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if ids, scoped := scopeOf(s, legacy); !scoped || !sameIDs(ids, []int64{a}) {
				errs <- fmt.Sprintf("legacy scope %v %v", ids, scoped)
			}
		}()
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				if err := s.bindTriggeredConversation(raced.ID, []int64{a}); err != nil {
					errs <- err.Error()
				}
				return
			}
			if _, err := bindUnrecordedTriggerConversation(s.m.pg, raced.ID); err != nil {
				errs <- err.Error()
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if ids, _ := scopeOf(s, raced); !sameIDs(ids, []int64{a}) {
		t.Errorf("raced conversation scope %v, want [%d]", ids, a)
	}
}

// ---- global asset library writes ----

func agentTool(t *testing.T, key, name string) actool.CoreTool {
	t.Helper()
	tools, _, cleanup := agent.AugmentTools(context.Background(), key, nil)
	t.Cleanup(cleanup)
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("%s has no %s", key, name)
	return nil
}

func assetCount(t *testing.T, s *Server, domain string) int {
	t.Helper()
	var n int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM assets WHERE domain=$1`, domain).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func companyCount(t *testing.T, s *Server, name string) int {
	t.Helper()
	var n int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM companies WHERE name=$1`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func uniqueHost(t *testing.T, label string) string {
	host := fmt.Sprintf("%s-%d.trigscope.example", label, time.Now().UnixNano())
	return host
}

func cleanupAssets(t *testing.T, s *Server, hosts ...string) {
	t.Cleanup(func() {
		for _, h := range hosts {
			s.m.Assets().DeleteByHost(h)
		}
	})
}

// A run acting for a task (a triggered conversation, a retest) cannot write the global asset library without an
// operator's approval of exactly that call; refused or timed out, nothing is written. Operator conversations and a
// task's own runs are unchanged.
func TestTriggeredRunGlobalAssetWritesNeedApproval(t *testing.T) {
	s, a, _, _, _ := delegateScopeFixture(t)
	e := &platEnv{t: t, m: s.m, s: s}
	insert := agentTool(t, "auto", "insert_assets")
	company := agentTool(t, "auto", "add_company_scope")
	del := agentTool(t, "auto", "delete_assets_by_host")
	triggered := withTriggerTaskScope(context.Background(), []int64{a})
	retest := agent.WithRulesTaskID(context.Background(), a)
	operator := context.Background()

	rootIn := func(h string) map[string]any {
		return map[string]any{"assets": []map[string]any{{"type": "root_domain", "domain": h}}}
	}

	// insert_assets: refused → nothing; approved → inserted; the approval shows the call and the run's task.
	h1 := uniqueHost(t, "ins")
	cleanupAssets(t, s, h1)
	call := e.start(triggered, insert, "insert_assets", rootIn(h1))
	var rec struct {
		Tool  string  `json:"tool"`
		Tasks []int64 `json:"acting_for_tasks"`
		Input struct {
			Assets []struct {
				Domain string `json:"domain"`
			} `json:"assets"`
		} `json:"input"`
	}
	if err := json.Unmarshal(call.row.ToolInput, &rec); err != nil || rec.Tool != "insert_assets" || !sameIDs(rec.Tasks, []int64{a}) ||
		len(rec.Input.Assets) != 1 || rec.Input.Assets[0].Domain != h1 {
		t.Errorf("approval record does not show the call: %s (%v)", call.row.ToolInput, err)
	}
	if !call.stillBlocked() {
		t.Fatal("insert_assets ran before the approval")
	}
	if r := call.decide(false); !r.IsError || assetCount(t, s, h1) != 0 {
		t.Fatalf("rejected insert_assets: %s, %d rows", r.Flatten(), assetCount(t, s, h1))
	}
	if r := e.start(triggered, insert, "insert_assets", rootIn(h1)).decide(true); r.IsError || assetCount(t, s, h1) != 1 {
		t.Fatalf("approved insert_assets: %s, %d rows", r.Flatten(), assetCount(t, s, h1))
	}
	h2 := uniqueHost(t, "retest")
	cleanupAssets(t, s, h2)
	if r := e.start(retest, insert, "insert_assets", rootIn(h2)).decide(false); !r.IsError || assetCount(t, s, h2) != 0 {
		t.Fatalf("retest insert_assets without approval: %s", r.Flatten())
	}

	// add_company_scope: refused → no company.
	co := fmt.Sprintf("Trigscope Co %d", time.Now().UnixNano())
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM companies WHERE name=$1`, co) })
	if r := e.start(triggered, company, "add_company_scope", map[string]any{"company": co, "scope": uniqueHost(t, "co"), "reason": "synthetic"}).decide(false); !r.IsError || companyCount(t, s, co) != 0 {
		t.Fatalf("rejected add_company_scope: %s", r.Flatten())
	}

	// delete_assets_by_host: refused → the asset stays; approved → removed.
	if r := e.start(triggered, del, "delete_assets_by_host", map[string]any{"host": h1}).decide(false); !r.IsError || assetCount(t, s, h1) != 1 {
		t.Fatalf("rejected delete_assets_by_host: %s, %d rows", r.Flatten(), assetCount(t, s, h1))
	}
	if r := e.start(triggered, del, "delete_assets_by_host", map[string]any{"host": h1}).decide(true); r.IsError || assetCount(t, s, h1) != 0 {
		t.Fatalf("approved delete_assets_by_host: %s, %d rows", r.Flatten(), assetCount(t, s, h1))
	}

	// Operator conversation: no approval, as before.
	before := e.pendingIDs()
	h3 := uniqueHost(t, "op")
	cleanupAssets(t, s, h3)
	if out, isErr := delegateScopeCall(t, operator, insert, rootIn(h3)); isErr || assetCount(t, s, h3) != 1 {
		t.Fatalf("operator insert_assets: %s", out)
	}
	co2 := co + " op"
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM companies WHERE name=$1`, co2) })
	if out, isErr := delegateScopeCall(t, operator, company, map[string]any{"company": co2, "scope": uniqueHost(t, "co2"), "reason": "synthetic"}); isErr || companyCount(t, s, co2) != 1 {
		t.Fatalf("operator add_company_scope: %s", out)
	}
	if out, isErr := delegateScopeCall(t, operator, del, map[string]any{"host": h3}); isErr || assetCount(t, s, h3) != 0 {
		t.Fatalf("operator delete_assets_by_host: %s", out)
	}

	// A task's own run inserts through its task-bound tool set: attributed to the task, no approval.
	tsx := agent.NewToolSet(nil, "planner")
	tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	tsx.SetTaskID(a)
	h4 := uniqueHost(t, "own")
	cleanupAssets(t, s, h4)
	for _, tool := range tsx.AllDomainTools() {
		if tool.Name() == "insert_assets" {
			if out, isErr := delegateScopeCall(t, taskBoundCtx(a), tool, rootIn(h4)); isErr || assetCount(t, s, h4) != 1 {
				t.Fatalf("task-bound insert_assets: %s", out)
			}
		}
	}
	for id := range e.pendingIDs() {
		if !before[id] {
			t.Errorf("an operator or task-bound call asked for approval (record %d)", id)
		}
	}
}

// Reintroduction guard: every global asset write tool, wherever it is bound (here: to every agent that can be
// triggered), refuses a run acting for a task without an approval; and every write tool of the server's shared tool
// set or the platform tools is classified, so a new global write tool fails here until it is guarded or reviewed.
func TestGlobalAssetWriteToolsGuardedForEveryAgent(t *testing.T) {
	s, a, _, _, _ := delegateScopeFixture(t)
	pg := s.m.pg
	old := platformApprovalTimeoutSeconds
	platformApprovalTimeoutSeconds = 1
	t.Cleanup(func() { platformApprovalTimeoutSeconds = old })
	names := []string{"insert_assets", "add_company_scope", "delete_assets_by_host"}
	agents := []string{"auto", "reporter", "pentest"}
	rows, err := pg.ListTools()
	if err != nil {
		t.Fatal(err)
	}
	bound := map[string]bool{}
	for _, r := range rows {
		for _, k := range r.Agents {
			bound[k+"/"+r.Key] = true
		}
	}
	for _, key := range agents {
		for _, n := range names {
			if bound[key+"/"+n] {
				continue
			}
			if err := pg.AddAgentToToolBinding(key, []string{n}); err != nil {
				t.Fatal(err)
			}
			key, n := key, n
			t.Cleanup(func() { pg.RemoveAgentFromTool(key, n) })
		}
	}
	h := uniqueHost(t, "guard")
	cleanupAssets(t, s, h)
	if out, isErr := delegateScopeCall(t, context.Background(), agentTool(t, "auto", "insert_assets"), map[string]any{"assets": []map[string]any{{"type": "root_domain", "domain": h}}}); isErr {
		t.Fatal(out)
	}
	co := fmt.Sprintf("Trigscope Guard %d", time.Now().UnixNano())
	t.Cleanup(func() { pg.Exec(`DELETE FROM companies WHERE name=$1`, co) })
	inputs := map[string]map[string]any{
		"insert_assets":         {"assets": []map[string]any{{"type": "root_domain", "domain": "x-" + h}}},
		"add_company_scope":     {"company": co, "scope": "x-" + h, "reason": "synthetic"},
		"delete_assets_by_host": {"host": h},
	}
	scopes := map[string]context.Context{
		"triggered":         withTriggerTaskScope(context.Background(), []int64{a}),
		"triggered no task": withTriggerTaskScope(context.Background(), nil),
		"retest":            agent.WithRulesTaskID(context.Background(), a),
	}
	for _, key := range agents {
		tools, _, cleanup := agent.AugmentTools(context.Background(), key, nil)
		seen := 0
		for _, tool := range tools {
			if !globalAssetWriteTools[tool.Name()] {
				continue
			}
			seen++
			for sname, ctx := range scopes {
				out, isErr := delegateScopeCall(t, ctx, tool, inputs[tool.Name()])
				if !isErr || !strings.Contains(out, "not approved") {
					t.Errorf("%s/%s (%s): error=%v %s", key, tool.Name(), sname, isErr, out)
				}
			}
		}
		cleanup()
		if seen != len(names) {
			t.Errorf("%s: %d of %d global asset write tools reached", key, seen, len(names))
		}
	}
	if assetCount(t, s, h) != 1 || assetCount(t, s, "x-"+h) != 0 || companyCount(t, s, co) != 0 {
		t.Fatalf("a refused call changed the store: %d %d %d", assetCount(t, s, h), assetCount(t, s, "x-"+h), companyCount(t, s, co))
	}

	// Every tool that writes and comes from the server's shared (task-less) tool set or the platform tools is
	// classified here. reviewed: why it is not a global asset write a task-acting run could misuse.
	reviewed := map[string]string{
		"create_skill": "platform approval", "update_skill_file": "platform approval", "create_custom_tool": "platform approval",
		"update_custom_tool": "platform approval", "create_mcp": "platform approval", "update_mcp": "platform approval",
		"ask_operator": "asks the operator; writes nothing shared",
	}
	shared := buildDomainReg(s.m.Assets())
	var all []actool.CoreTool
	for _, tool := range shared {
		all = append(all, tool)
	}
	all = append(all, s.platformTools()...)
	guardedReg := s.guardGlobalAssetWrites(buildDomainReg(s.m.Assets()))
	var unclassified []string
	for _, tool := range all {
		n := tool.Name()
		if tool.IsReadOnly(json.RawMessage(`{}`)) {
			continue
		}
		if globalAssetWriteTools[n] {
			if g, ok := guardedReg[n]; ok {
				if _, wrapped := g.(*scopedAssetWriteTool); !wrapped {
					t.Errorf("shared %s is not wrapped", n)
				}
			}
			continue
		}
		if _, ok := reviewed[n]; !ok {
			if _, ok := trigScopeSharedWriteReviewed[n]; !ok {
				unclassified = append(unclassified, n)
			}
		}
	}
	for _, tool := range s.platformTools() {
		if globalAssetWriteTools[tool.Name()] {
			if _, wrapped := tool.(*scopedAssetWriteTool); !wrapped {
				t.Errorf("platform %s is not wrapped", tool.Name())
			}
		}
	}
	if len(unclassified) > 0 {
		t.Errorf("write tools of the shared tool set or the platform tools with no classification: %v", unclassified)
	}
}

// trigScopeSharedWriteReviewed lists the write tools of the server's shared tool set that are not global asset
// writes, with the reason. Filled from the tool set of this version; a new entry needs a review.
var trigScopeSharedWriteReviewed = map[string]string{
	// Task-store tools: they act on the ToolSet's own task store or task callbacks, which the shared instance does not
	// have; each refuses then (t.ts == nil, taskID <= 0, nil steer/kill callback). A task's runs get them from their own
	// task-bound tool set.
	"set_constraints": "task store", "set_goals": "task store", "record_fact": "task store", "report_finding": "task store",
	"add_hint": "task store", "add_intent": "task store", "prove_goal": "task store", "goal_met": "task store",
	"expand_digest": "task store", "steer_work": "task store", "kill_work": "task store", "add_task_scope": "task store",
	"save_task_credential": "task store", "list_task_credentials": "task store",
	// Platform status read (operator-io class); writes nothing.
	"mcp_status": "read",
}

// Concurrent calls from operator and task-acting contexts: the wrapper keeps no state, operator calls are never held
// behind an approval, task-acting calls are always refused without one.
func TestGlobalAssetWriteGuardConcurrent(t *testing.T) {
	s, a, _, _, _ := delegateScopeFixture(t)
	old := platformApprovalTimeoutSeconds
	platformApprovalTimeoutSeconds = 1
	t.Cleanup(func() { platformApprovalTimeoutSeconds = old })
	insert := agentTool(t, "auto", "insert_assets")
	var wg sync.WaitGroup
	var opMu sync.Mutex
	errs := make(chan string, 64)
	var hosts []string
	for i := 0; i < 8; i++ {
		hosts = append(hosts, uniqueHost(t, fmt.Sprintf("op%d", i)), uniqueHost(t, fmt.Sprintf("tr%d", i)))
	}
	cleanupAssets(t, s, hosts...)
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(h string) {
			defer wg.Done()
			raw, _ := json.Marshal(map[string]any{"assets": []map[string]any{{"type": "root_domain", "domain": h}}})
			// Operator calls are serialized: the shared ToolSet's write counter is not synchronized (pre-existing,
			// outside this change); the task-acting calls below never reach it.
			opMu.Lock()
			r, err := insert.Call(context.Background(), raw, nil)
			opMu.Unlock()
			if err != nil || r.IsError {
				errs <- fmt.Sprintf("operator insert %s: %v %s", h, err, r.Flatten())
			}
		}(hosts[2*i])
		go func(h string) {
			defer wg.Done()
			raw, _ := json.Marshal(map[string]any{"assets": []map[string]any{{"type": "root_domain", "domain": h}}})
			if r, err := insert.Call(withTriggerTaskScope(context.Background(), []int64{a}), raw, nil); err != nil || !r.IsError {
				errs <- fmt.Sprintf("triggered insert %s ran without approval", h)
			}
		}(hosts[2*i+1])
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	for i := 0; i < 8; i++ {
		if assetCount(t, s, hosts[2*i]) != 1 || assetCount(t, s, hosts[2*i+1]) != 0 {
			t.Errorf("hosts %s/%s: %d/%d rows", hosts[2*i], hosts[2*i+1], assetCount(t, s, hosts[2*i]), assetCount(t, s, hosts[2*i+1]))
		}
	}
}
