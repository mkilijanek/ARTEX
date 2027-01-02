//go:build unix

package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/guard"
	"github.com/mkilijanek/artex/sandbox"
)

// #794 step 2: with ARTEX_SANDBOX=off a task-bound run (a task's own, a retest) is refused every tool that would run a
// process on the server; a conversation bound to no task keeps them. Each server-side gate is tested on its own.

func scopeTaskCtx() context.Context {
	return agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 794})
}
func scopeRetestCtx() context.Context {
	return agent.WithRulesTaskID(agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-794"}), 794)
}
func scopeChatCtx() context.Context {
	return agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-chat"})
}

func requireSandboxOff(t *testing.T) {
	t.Helper()
	if agent.SandboxRequired() {
		t.Fatal("test expects ARTEX_SANDBOX=off")
	}
}

// Gate: a command custom tool refuses itself, by its own name, before Bash runs.
func TestCommandCustomToolRefusedForTaskBoundRun(t *testing.T) {
	requireSandboxOff(t)
	stubTestToolPolicy(t, &stubPolicy{}) // the gate on a custom tool call needs a policy: no rule matches here
	s := &Server{m: &Manager{dir: t.TempDir()}}
	marker := filepath.Join(t.TempDir(), "cmd-ran")
	tool := s.buildCustomTool(&db.Tool{Key: "touch_tool", Kind: "command", Exec: json.RawMessage(`{"command":"touch ` + marker + `"}`)})
	for name, ctx := range map[string]context.Context{"task": scopeTaskCtx(), "retest": scopeRetestCtx()} {
		res, err := tool.Call(ctx, json.RawMessage(`{}`), &actool.ToolContext{WorkingDir: t.TempDir()})
		if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "touch_tool refused: with ARTEX_SANDBOX=off") {
			t.Fatalf("%s: %v %q", name, err, res.Flatten())
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the command ran for a task-bound run")
	}
	res, err := tool.Call(scopeChatCtx(), json.RawMessage(`{}`), &actool.ToolContext{WorkingDir: t.TempDir()})
	if err != nil || res.IsError {
		t.Fatalf("task-less: %v %q", err, res.Flatten())
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("the command did not run for a conversation bound to no task")
	}
	// An http custom tool is not marked: the target policy confines it.
	httpTool := s.buildCustomTool(&db.Tool{Key: "http_tool", Kind: "http", Exec: json.RawMessage(`{"url":"http://192.0.2.1/"}`)})
	if res, _ := httpTool.Call(scopeTaskCtx(), json.RawMessage(`{}`), nil); strings.Contains(res.Flatten(), "refused: with ARTEX_SANDBOX=off") {
		t.Fatalf("http tool refused as a process tool: %q", res.Flatten())
	}
}

// Gate: the script tool path refuses a task-bound run itself (the test endpoint and a direct call reach it unwrapped).
func TestScriptToolRefusedForTaskBoundRun(t *testing.T) {
	requireSandboxOff(t)
	s := &Server{m: &Manager{dir: t.TempDir()}}
	res, err := s.runScriptTool(scopeTaskCtx(), "py_tool", json.RawMessage(`{"code":"print(1)"}`), nil, nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "script tool py_tool refused: with ARTEX_SANDBOX=off") {
		t.Fatalf("%v %q", err, res.Flatten())
	}
}

// Gates: a stdio MCP server is not started for a task-bound run; for a conversation bound to no task it is, and its
// tools carry the mark, so a task-bound call is still refused.
func TestStdioMCPNotStartedForTaskBoundRun(t *testing.T) {
	requireSandboxOff(t)
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	var connects atomic.Int32
	oldConnect := assemblyConnectMCP
	assemblyConnectMCP = func(_ context.Context, m *db.MCPServer) (mcpClient, error) {
		connects.Add(1)
		return fakeMCP{name: m.Name}, nil
	}
	t.Cleanup(func() { assemblyConnectMCP = oldConnect })
	ag, _ := pg.GetAgentByKey("worker")
	if ag == nil {
		t.Fatal("worker agent missing")
	}
	origMCP, _ := pg.AgentVisible(ag.ID, "mcp")
	origSkills, _ := pg.AgentSkillNames(ag.ID)
	t.Cleanup(func() {
		_ = pg.SetAgentVisibilityKind(ag.ID, "mcp", origMCP)
		_ = pg.SetAgentSkillVisibility(ag.ID, origSkills)
	})
	_ = pg.SetAgentSkillVisibility(ag.ID, nil)
	id, err := pg.SaveMCP(&db.MCPServer{Name: uniq("stdio794"), Transport: "stdio", Command: "true", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })
	if err := pg.SetAgentVisibilityKind(ag.ID, "mcp", []int64{id}); err != nil {
		t.Fatal(err)
	}
	wireAgentAugment(pg, t.TempDir(), nil)
	t.Cleanup(func() { agent.SetToolAugment(nil) })

	for name, ctx := range map[string]context.Context{"task": scopeTaskCtx(), "retest": scopeRetestCtx()} {
		extra, _, cleanup := agent.ToolAugment()(ctx, "worker")
		cleanup()
		if n := fakeMCPNames(extra); len(n) != 0 || connects.Load() != 0 {
			t.Fatalf("%s: stdio MCP started (connects %d, tools %v)", name, connects.Load(), n)
		}
	}
	extra, _, cleanup := agent.ToolAugment()(scopeChatCtx(), "worker")
	defer cleanup()
	if connects.Load() != 1 || len(fakeMCPNames(extra)) != 1 {
		t.Fatalf("task-less: connects %d tools %v", connects.Load(), fakeMCPNames(extra))
	}
	var mcpTool actool.CoreTool
	for _, tl := range extra {
		if strings.HasPrefix(tl.Name(), "fakemcp_") {
			mcpTool = tl
		}
	}
	res, _ := mcpTool.Call(scopeTaskCtx(), json.RawMessage(`{}`), nil)
	if !res.IsError || !strings.Contains(res.Flatten(), "refused: with ARTEX_SANDBOX=off") {
		t.Fatalf("a stdio MCP tool ran for a task-bound call: %q", res.Flatten())
	}
	if res, _ := mcpTool.Call(scopeChatCtx(), json.RawMessage(`{}`), nil); res.IsError {
		t.Fatalf("task-less call: %q", res.Flatten())
	}
}

// Gate: the interactive shell tools are not injected for a task-bound run.
func TestInteractiveShellNotOfferedToTaskBoundRun(t *testing.T) {
	requireSandboxOff(t)
	if actool.InteractiveShellDisabled() {
		t.Skip("interactive shell disabled in this build")
	}
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	ag, _ := pg.GetAgentByKey("worker")
	if ag == nil {
		t.Fatal("worker agent missing")
	}
	orig := ag.InteractiveShell
	if err := pg.SetAgentInteractiveShell("worker", true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.SetAgentInteractiveShell("worker", orig) })
	wireTools(pg, nil)
	t.Cleanup(func() { agent.SetToolResolve(nil) })
	base := []actool.CoreTool{agent.NewBashTool()}
	hasShell := func(ts []actool.CoreTool) bool {
		for _, tl := range ts {
			if strings.HasPrefix(tl.Name(), "shell_") {
				return true
			}
		}
		return false
	}
	for name, ctx := range map[string]context.Context{"task": scopeTaskCtx(), "retest": scopeRetestCtx()} {
		if hasShell(agent.ToolResolve()(ctx, "worker", base)) {
			t.Fatalf("%s: interactive shell offered with the sandbox off", name)
		}
	}
	if !hasShell(agent.ToolResolve()(scopeChatCtx(), "worker", base)) {
		t.Fatal("control: the interactive shell is not offered to a conversation bound to no task")
	}
}

// Remote MCP (owner decision option 1, #794/#805): a remote server is not connected for a task-bound run in any mode,
// LAB included; for a conversation bound to no task it is, and its tools carry the mark, so a task-bound call is still
// refused. Each refusal is audited; the server's configuration is untouched.
func TestRemoteMCPNotUsedByTaskBoundRunsInEveryMode(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	var connects atomic.Int32
	oldConnect := assemblyConnectMCP
	assemblyConnectMCP = func(_ context.Context, m *db.MCPServer) (mcpClient, error) {
		connects.Add(1)
		return fakeMCP{name: m.Name}, nil
	}
	t.Cleanup(func() { assemblyConnectMCP = oldConnect })
	ag, _ := pg.GetAgentByKey("worker")
	if ag == nil {
		t.Fatal("worker agent missing")
	}
	origMCP, _ := pg.AgentVisible(ag.ID, "mcp")
	origSkills, _ := pg.AgentSkillNames(ag.ID)
	t.Cleanup(func() {
		_ = pg.SetAgentVisibilityKind(ag.ID, "mcp", origMCP)
		_ = pg.SetAgentSkillVisibility(ag.ID, origSkills)
	})
	_ = pg.SetAgentSkillVisibility(ag.ID, nil)
	name := uniq("remote794")
	id, err := pg.SaveMCP(&db.MCPServer{Name: name, Transport: "http", URL: "http://192.0.2.1/mcp", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })
	if err := pg.SetAgentVisibilityKind(ag.ID, "mcp", []int64{id}); err != nil {
		t.Fatal(err)
	}
	wireAgentAugment(pg, t.TempDir(), nil)
	t.Cleanup(func() { agent.SetToolAugment(nil) })

	for _, mode := range []string{"off", "required"} {
		t.Run(mode, func(t *testing.T) {
			prev := agent.CurrentSandboxExecutor()
			if mode == "required" {
				agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
			} else {
				agent.SetSandboxExecutor(nil)
			}
			t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
			logs := captureSyncLog(t)
			connects.Store(0)
			for run, ctx := range map[string]context.Context{"task": scopeTaskCtx(), "retest": scopeRetestCtx()} {
				extra, _, cleanup := agent.ToolAugment()(ctx, "worker")
				cleanup()
				if n := fakeMCPNames(extra); len(n) != 0 || connects.Load() != 0 {
					t.Fatalf("%s: remote MCP used (connects %d, tools %v)", run, connects.Load(), n)
				}
			}
			if !strings.Contains(logs.String(), "[audit] scope-refusal stage=mcp-connect kind=remote-mcp tool="+name) {
				t.Fatalf("the refusal is not audited: %s", logs.String())
			}
			extra, _, cleanup := agent.ToolAugment()(scopeChatCtx(), "worker")
			defer cleanup()
			if connects.Load() != 1 || len(fakeMCPNames(extra)) != 1 {
				t.Fatalf("task-less: connects %d tools %v", connects.Load(), fakeMCPNames(extra))
			}
			var mcpTool actool.CoreTool
			for _, tl := range extra {
				if strings.HasPrefix(tl.Name(), "fakemcp_") {
					mcpTool = tl
				}
			}
			res, _ := mcpTool.Call(scopeRetestCtx(), json.RawMessage(`{}`), nil)
			if !res.IsError || !strings.Contains(res.Flatten(), "remote MCP tools are disabled for task runs and retests") {
				t.Fatalf("a remote MCP tool ran for a task-bound call: %q", res.Flatten())
			}
			if res, _ := mcpTool.Call(scopeChatCtx(), json.RawMessage(`{}`), nil); res.IsError {
				t.Fatalf("task-less call: %q", res.Flatten())
			}
		})
	}
	// The configuration is unchanged.
	all, err := pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	var kept *db.MCPServer
	for _, m := range all {
		if m.ID == id {
			kept = m
		}
	}
	if kept == nil || !kept.Enabled || kept.Transport != "http" || kept.URL != "http://192.0.2.1/mcp" {
		t.Fatalf("the MCP server's configuration changed: %+v", kept)
	}
}

// captureSyncLog collects the standard logger's output for the test.
func captureSyncLog(t *testing.T) *syncBuffer {
	t.Helper()
	b := &syncBuffer{}
	prev := log.Writer()
	log.SetOutput(b)
	t.Cleanup(func() { log.SetOutput(prev) })
	return b
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// A custom http tool of a task's own run, with the sandbox off, reaches only the task's authorised scope, read by the
// production loader: a scope that does not hold the target refuses the request before anything is sent (G2 on #806).
func TestHTTPToolRefusedByANarrowTaskScope(t *testing.T) {
	x := newRetestRulesFixture(t)
	ri := agent.RunInfo{TaskID: x.taskID}
	x.scope(t, "192.0.2.0/24", "manual")
	requireRefusal(t, callHTTPTool(t, ri, httpSpec(x.web.URL+"/probe", nil), nil), agent.TaskScopeDenied)
	if n := x.hits.Load(); n != 0 {
		t.Fatalf("the target was reached %d times outside the task's scope", n)
	}
	x.scope(t, "127.0.0.1/32", "manual")
	requireRan(t, callHTTPTool(t, ri, httpSpec(x.web.URL+"/probe", nil), nil))
	if n := x.hits.Load(); n != 1 {
		t.Fatalf("in scope: %d hits, want 1", n)
	}
}

// A refusal of a task's own run is recorded in the task's audit of blocked calls (GET /api/audit?task=), besides the
// log line; a retest has no task guard, so it is not recorded there (G2 condition A1 on #806).
func TestTaskScopeRefusalRecordedInTheTasksAudit(t *testing.T) {
	x := newRetestRulesFixture(t)
	id := strconv.FormatInt(x.taskID, 10)
	x.s.m.mu.Lock()
	x.s.m.tasks[id] = &Task{ID: id, Guard: guard.New()}
	x.s.m.mu.Unlock()
	t.Cleanup(func() {
		x.s.m.mu.Lock()
		delete(x.s.m.tasks, id)
		x.s.m.mu.Unlock()
	})
	var ran atomic.Int32
	tool := agent.RemoteMCPTool(actool.Build(actool.Spec{Name: "remote_tool", Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		ran.Add(1)
		return actool.Text("ran"), nil
	}}))
	taskCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: x.taskID})
	retestCtx := agent.WithRulesTaskID(agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "conv-1"}), x.taskID)
	for _, ctx := range []context.Context{taskCtx, retestCtx} {
		if res, _ := tool.Call(ctx, json.RawMessage(`{}`), nil); !res.IsError {
			t.Fatalf("not refused: %q", res.Flatten())
		}
	}
	if ran.Load() != 0 {
		t.Fatal("the remote tool ran")
	}
	rec := httptest.NewRecorder()
	x.s.getAudit(rec, httptest.NewRequest("GET", "/api/audit?task="+id, nil))
	var out struct {
		Entries []guard.AuditEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%v: %s", err, rec.Body)
	}
	if len(out.Entries) != 1 || out.Entries[0].Tool != "remote_tool" || out.Entries[0].Action != "block" ||
		!strings.Contains(out.Entries[0].Reason, "task_scope: remote-mcp refused at call") {
		t.Fatalf("task audit: %+v", out.Entries)
	}
}

// A long task opens many sessions, and each withholds the same tools and skips the same MCP servers again. Only the
// first of those per task, kind (or server) and mode goes into the task's audit, so they cannot evict the guard's own
// blocks from its 2,000-entry ring; every refused call is still recorded (G2 on #806).
func TestTaskAuditKeepsRealBlocksOverManySessions(t *testing.T) {
	x := newRetestRulesFixture(t)
	id := strconv.FormatInt(x.taskID, 10)
	g := guard.New()
	x.s.m.mu.Lock()
	x.s.m.tasks[id] = &Task{ID: id, Guard: g}
	x.s.m.mu.Unlock()
	t.Cleanup(func() {
		x.s.m.mu.Lock()
		delete(x.s.m.tasks, id)
		x.s.m.mu.Unlock()
	})
	g.RecordBlock("Bash", "intercept rule: a real block of the task")
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: x.taskID})
	for i := 0; i < 3000; i++ { // 3,000 sessions
		agent.AuditScopeRefusal(ctx, "assembly", "process", "Bash")
		agent.AuditScopeRefusal(ctx, "assembly", "process", "Monitor")
		agent.AuditScopeRefusal(ctx, "assembly", "remote-mcp", "remote_tool")
		agent.AuditScopeRefusal(ctx, "mcp-connect", "remote-mcp", "remote-server")
		agent.AuditScopeRefusal(ctx, "mcp-connect", "process", "stdio-server")
	}
	agent.AuditScopeRefusal(ctx, "call", "remote-mcp", "remote_tool")
	agent.AuditScopeRefusal(ctx, "call", "remote-mcp", "remote_tool")
	var real, setup, connect, calls int
	for _, e := range g.Audit() {
		switch {
		case e.Reason == "intercept rule: a real block of the task":
			real++
		case strings.Contains(e.Reason, "withheld at session setup"):
			setup++
		case strings.Contains(e.Reason, "refused at mcp-connect"):
			connect++
		case strings.Contains(e.Reason, "refused at call"):
			calls++
		default:
			t.Fatalf("unexpected entry %+v", e)
		}
	}
	if real != 1 || setup != 2 || connect != 2 || calls != 2 {
		t.Fatalf("real %d, setup %d (want one per kind), connect %d (one per server), calls %d (every one)", real, setup, connect, calls)
	}
}
