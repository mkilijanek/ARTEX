package server

// Cross-subsystem security contract (#842): worker isolation x tool policy for the planner, goal-decomposition and
// main-agent sessions of a task.
//
// Depends on: #968, branch fix/842-session-guard-coverage (head 7357ab62): the planner round, the goal decomposition
// and the main-agent turn run with the task's intercept guard (the guard.Guard its workers use), so the task's deny
// rules apply to their tool calls. Expected to FAIL on RC5 (e2534c20), where those sessions run with no PreToolUse
// guard at all.
//
// The sessions are driven through the server's own entry points (Engine.runFinalPlannerRound, Server.startTaskChat,
// Server.createGoals) with a scripted LLM on loopback, so the wiring under test is the server's, not a context the
// test builds. Fixtures: one deny rule matching a synthetic canary, a temporary file under the task directory, a
// synthetic root domain. Nothing leaves the process.
//
// Bash is not the probe here: in ARTEX_SANDBOX=off a task-bound session is refused Bash by the task-scope check (#794)
// before any guard runs, and required mode needs a worker. Write is in the default intercept set and runs in-process,
// so the same deny rule decides it, and the guard's refusal message proves the call reached the task guard.

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
)

const (
	xsubGuardCanary  = "xsub-session-guard-canary-5d1e"
	xsubGuardMessage = "xsub session guard canary denied"
)

// xsubScriptedLLM answers each session with its plan of tool calls, then "done", and records every tool result.
type xsubScriptedLLM struct {
	mu      sync.Mutex
	plan    []llm.ContentBlock
	results map[string]llm.ContentBlock
	tools   map[string]bool
	calls   int
}

func (p *xsubScriptedLLM) set(plan ...llm.ContentBlock) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.plan, p.results, p.tools, p.calls = plan, map[string]llm.ContentBlock{}, map[string]bool{}, 0
}

func (p *xsubScriptedLLM) result(id string) (llm.ContentBlock, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r, ok := p.results[id]
	return r, ok
}

func (p *xsubScriptedLLM) asked() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func (p *xsubScriptedLLM) offered(name string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tools[name]
}

func (p *xsubScriptedLLM) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	for _, tool := range req.Tools {
		p.tools[tool.Name] = true
	}
	if n := len(req.Messages); n > 0 && req.Messages[n-1].Role == llm.RoleUser {
		for _, blk := range req.Messages[n-1].Content {
			if blk.Type == llm.BlockToolResult {
				p.results[blk.ToolUseID] = blk
			}
		}
	}
	if len(p.plan) == 0 {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	}
	next := p.plan[0]
	p.plan = p.plan[1:]
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{next}}, "tool_use", llm.Usage{}, nil
}

func (p *xsubScriptedLLM) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, fmt.Errorf("xsub scripted LLM is non-streaming"))
	}
}

func TestXSubTaskSessionsEnforceTheTaskGuard(t *testing.T) {
	s, _, _ := newTrafficEvidenceServer(t, true)
	pg := s.m.pg
	task, tid := xsubTask(t, s, "xsub session guard")

	// The task's rule: deny any call whose input carries the canary.
	rule, err := pg.CreateInterceptRule("xsub session guard canary", "tool_input", "string", xsubGuardCanary, "deny", xsubGuardMessage, 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteInterceptRule(rule.ID); s.m.interceptor.Invalidate() })
	// The operator puts add_task_scope under the rules (it is not in the default set), through the API.
	prevTools, hadTools, err := pg.GetSetting("intercept_enabled_tools")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadTools {
			_ = pg.SetSetting("intercept_enabled_tools", prevTools)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key='intercept_enabled_tools'`)
		}
		s.m.interceptor.Invalidate()
	})
	tools, err := s.m.interceptor.GetEnabledTools()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"enabled_tools": append(append([]string(nil), tools...), "add_task_scope")})
	if w := xsubBearer(t, s, "PUT", "/api/intercept/tool-config", string(body)); w.Code != 200 {
		t.Fatalf("set intercept tool config: %d %s", w.Code, w.Body.String())
	}
	s.m.interceptor.Invalidate()

	// The scripted LLM is the global provider every task role falls back to.
	prov := &xsubScriptedLLM{}
	s.cfgMu.Lock()
	oldOn, oldProv, oldCfg := s.llmOn, s.llmProv, s.llmCfg
	s.llmOn, s.llmProv = true, prov
	s.llmCfg.Stream = false
	s.cfgMu.Unlock()
	s.invalidateTaskAgents()
	t.Cleanup(func() {
		s.cfgMu.Lock()
		s.llmOn, s.llmProv, s.llmCfg = oldOn, oldProv, oldCfg
		s.cfgMu.Unlock()
		s.invalidateTaskAgents()
	})

	taskDir := filepath.Join(s.m.dir, "tasks", task.ID)
	writeCall := func(role string) (llm.ContentBlock, string) {
		path := filepath.Join(taskDir, "xsub-guard-"+role+".txt")
		in, _ := json.Marshal(map[string]string{"file_path": path, "content": "synthetic " + xsubGuardCanary + "\n"})
		return toolUse("xw-"+role, "Write", string(in)), path
	}
	checkDenied := func(role, tool, id string) {
		t.Helper()
		if prov.asked() == 0 {
			t.Fatalf("%s: the session never reached the LLM: the fixture no longer drives it", role)
		}
		if !prov.offered(tool) {
			t.Fatalf("%s: the session was not offered %s: the fixture no longer models it", role, tool)
		}
		res, ok := prov.result(id)
		if !ok {
			t.Errorf("%s: no tool result for its %s call", role, tool)
			return
		}
		raw, _ := json.Marshal(res.Content)
		if !res.IsError || !strings.Contains(string(raw), xsubGuardMessage) {
			t.Errorf("%s: %s with the canary was not refused by the task's deny rule (the session has no task guard): %.300s", role, tool, raw)
		}
	}

	// Planner: one real planner round through the engine.
	call, path := writeCall("planner")
	prov.set(call)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	s.engine.runFinalPlannerRound(ctx, task)
	checkDenied("planner", "Write", "xw-planner")
	if _, err := os.Lstat(path); err == nil {
		t.Errorf("planner: the denied Write ran: %s exists", path)
	}

	// Main agent: one operator turn through the task chat.
	call, path = writeCall("main")
	prov.set(call)
	done := make(chan error, 1)
	if mode, _, err := s.startTaskChat(task, taskChatTurn{Message: "synthetic operator turn", Done: func(_ string, err error) { done <- err }}); err != nil || mode != "llm" {
		t.Fatalf("main agent turn: mode=%q err=%v", mode, err)
	}
	select {
	case <-done:
	case <-time.After(90 * time.Second):
		t.Fatal("main agent turn did not end")
	}
	checkDenied("main agent", "Write", "xw-main")
	if _, err := os.Lstat(path); err == nil {
		t.Errorf("main agent: the denied Write ran: %s exists", path)
	}

	// Goal decomposition: add_task_scope reaches the task guard; the denied row is not stored.
	const goalsDomain = "canary-goals-xsub.invalid"
	in, _ := json.Marshal(map[string]any{"entries": []map[string]string{{"kind": "root_domain", "value": goalsDomain}}, "reason": "synthetic " + xsubGuardCanary})
	prov.set(toolUse("xg-scope", "add_task_scope", string(in)), toolUse("xg-goals", "set_goals", `{"goals":[{"text":"synthetic goal"}]}`))
	s.createGoals(ctx, task, nil)
	checkDenied("goals", "add_task_scope", "xg-scope")
	rows, err := pg.Assets().ListTaskScope(tid)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if strings.Contains(r.Domain, "canary-goals-xsub") {
			t.Errorf("goals: the denied add_task_scope stored %s %s", r.Kind, r.Domain)
		}
	}
}
