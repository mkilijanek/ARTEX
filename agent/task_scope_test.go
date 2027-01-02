package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/Norma/agentcore"
	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// #794: outside ARTEX_SANDBOX=required mode a task-bound run obeys its task's authorised scope; tools that start a
// process on the server are refused to it. Every gate is tested on its own, so a mutation of one is seen.

// withScope installs a loader that gives task 7 the given scope (and counts its calls), for the test.
func withScope(t *testing.T, domains, cidrs []string, err error) *atomic.Int32 {
	t.Helper()
	if SandboxRequired() {
		t.Fatal("test expects ARTEX_SANDBOX=off")
	}
	var n atomic.Int32
	prev := activeTaskScopeLoader.Load()
	t.Cleanup(func() { activeTaskScopeLoader.Store(prev) })
	SetTaskScopeLoader(func(_ context.Context, taskID int64) ([]string, []string, error) {
		n.Add(1)
		if taskID != 7 {
			return nil, nil, errors.New("unexpected task")
		}
		return domains, cidrs, err
	})
	return &n
}

func taskCtx() context.Context { return WithRunInfo(context.Background(), RunInfo{TaskID: 7}) }
func retestCtx() context.Context {
	return WithRulesTaskID(WithRunInfo(context.Background(), RunInfo{SessionID: "conv-1"}), 7)
}
func chatCtx() context.Context {
	return WithRunInfo(context.Background(), RunInfo{SessionID: "conv-2"})
}

func TestOffModeScopeByRun(t *testing.T) {
	withScope(t, []string{"in.example"}, []string{"192.0.2.0/24"}, nil)
	if ScopeTaskID(taskCtx()) != 7 || ScopeTaskID(retestCtx()) != 7 || ScopeTaskID(chatCtx()) != 0 {
		t.Fatal("scope task id")
	}
	if _, ok := offModeScope(chatCtx()); ok {
		t.Fatal("a run bound to no task got a scope")
	}
	for name, ctx := range map[string]context.Context{"task": taskCtx(), "retest": retestCtx()} {
		pol, ok := offModeScope(ctx)
		if !ok {
			t.Fatalf("%s: no scope", name)
		}
		if _, err := pol.AllowedAddrs("192.0.2.5", nil); err != nil {
			t.Fatalf("%s: in-scope refused: %v", name, err)
		}
		if _, err := pol.AllowedAddrs("198.51.100.5", nil); err == nil {
			t.Fatalf("%s: out-of-scope allowed", name)
		}
	}
}

func TestOffModeScopeFailsClosed(t *testing.T) {
	withScope(t, []string{"in.example"}, []string{"192.0.2.0/24"}, errors.New("db down"))
	pol, ok := offModeScope(taskCtx())
	if _, err := pol.AllowedAddrs("192.0.2.5", nil); !ok || err == nil {
		t.Fatal("an unreadable scope allowed a destination")
	}
	SetTaskScopeLoader(nil)
	pol, ok = offModeScope(taskCtx())
	if _, err := pol.AllowedAddrs("192.0.2.5", nil); !ok || err == nil {
		t.Fatal("a missing loader allowed a destination")
	}
}

// scopeGuard installs a target policy without rules over a fake resolver.
func scopeGuard(t *testing.T, table map[string][]string) *TargetGuard {
	t.Helper()
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(table)), false)
	return NewTargetGuard("", false)
}

func wantScopeDenied(t *testing.T, err error, hop int) {
	t.Helper()
	var te *TargetError
	if !errors.As(err, &te) || te.Code != TaskScopeDenied || te.Hop != hop {
		t.Fatalf("want %s at hop %d, got %v", TaskScopeDenied, hop, err)
	}
}

// Gate 1: TargetGuard checks the URL against the task scope, after the rules.
func TestTaskScopeGuardURL(t *testing.T) {
	withScope(t, []string{"in.test"}, []string{"192.0.2.0/24"}, nil)
	g := scopeGuard(t, map[string][]string{"in.test": {"192.0.2.10"}, "out.test": {"192.0.2.11"}})
	for name, ctx := range map[string]context.Context{"task": taskCtx(), "retest": retestCtx()} {
		for _, u := range []string{"http://out.test/", "http://198.51.100.7/", "http://203.0.113.9:8080/"} {
			pu, _ := url.Parse(u)
			_, err := g.Check(ctx, pu)
			wantScopeDenied(t, err, 0)
		}
		for _, u := range []string{"http://in.test/", "http://192.0.2.99/"} {
			pu, _ := url.Parse(u)
			if _, err := g.Check(ctx, pu); err != nil {
				t.Fatalf("%s %s: %v", name, u, err)
			}
		}
	}
	// A conversation bound to no task has no scope.
	pu, _ := url.Parse("http://out.test/")
	if _, err := g.Check(chatCtx(), pu); err != nil {
		t.Fatalf("task-less: %v", err)
	}
}

// Gate 2: only the resolved addresses the scope admits are dialled; a name resolving only to private addresses is
// refused, as in required mode.
func TestTaskScopeGuardPinsAdmittedAddresses(t *testing.T) {
	withScope(t, []string{"in.test"}, nil, nil)
	g := scopeGuard(t, map[string][]string{"in.test": {"10.1.2.3", "192.0.2.10"}, "priv.in.test": {"10.1.2.3"}})
	pu, _ := url.Parse("http://in.test/")
	ctx, err := g.Check(taskCtx(), pu)
	if err != nil {
		t.Fatal(err)
	}
	st := stateFrom(ctx)
	st.mu.Lock()
	got := fmt.Sprint(st.checked["in.test:80"])
	st.mu.Unlock()
	if got != "[192.0.2.10]" {
		t.Fatalf("pinned %s, want only the admitted address", got)
	}
	pu, _ = url.Parse("http://priv.in.test/")
	_, err = g.Check(taskCtx(), pu)
	wantScopeDenied(t, err, 0)
}

// Gate 3: every redirect hop.
func TestTaskScopeGuardRedirect(t *testing.T) {
	withScope(t, []string{"in.test"}, nil, nil)
	g := scopeGuard(t, map[string][]string{"in.test": {"192.0.2.10"}, "out.test": {"192.0.2.11"}})
	pu, _ := url.Parse("http://in.test/")
	ctx, err := g.Check(taskCtx(), pu)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://in.test/", nil)
	hop, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://out.test/next", nil)
	wantScopeDenied(t, g.CheckRedirect(hop, []*http.Request{first}), 1)
}

// End to end through the agents' WebFetch: refused out of scope without reaching the target, fetched in scope.
func TestTaskScopeWebFetchEndToEnd(t *testing.T) {
	lab := newLabTarget(t, "127.0.0.1:0", false)
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", nil), false)
	withScope(t, nil, []string{"192.0.2.0/24"}, nil)
	out := runWebFetchCtx(t, taskCtx(), "", lab.URL()+"/page")
	if !out.IsError || !strings.Contains(out.Text, TaskScopeDenied) {
		t.Fatalf("out of scope: %q", truncateForLog(out.Text))
	}
	requireHits(t, "out-of-scope lab", lab, 0)
	out = runWebFetchCtx(t, retestCtx(), "", lab.URL()+"/page")
	if !out.IsError || !strings.Contains(out.Text, TaskScopeDenied) {
		t.Fatalf("retest out of scope: %q", truncateForLog(out.Text))
	}
	withScope(t, nil, []string{"127.0.0.1/32"}, nil)
	requireFetched(t, runWebFetchCtx(t, taskCtx(), "", lab.URL()+"/page"), "")
	requireHits(t, "in-scope lab", lab, 1)
	// A conversation bound to no task is not scoped.
	withScope(t, nil, nil, nil)
	requireFetched(t, runWebFetchCtx(t, chatCtx(), "", lab.URL()+"/page"), "")
	requireHits(t, "task-less", lab, 2)
}

// Gate 4: Bash refuses a task-bound run outside required mode, before it starts anything.
func TestTaskScopeBashRefused(t *testing.T) {
	withScope(t, nil, nil, nil)
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	in, _ := json.Marshal(map[string]any{"command": "touch " + marker})
	for name, ctx := range map[string]context.Context{"task": taskCtx(), "retest": retestCtx()} {
		res, err := NewBashTool().Call(ctx, in, &actool.ToolContext{WorkingDir: dir})
		if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "Bash refused: with ARTEX_SANDBOX=off") {
			t.Fatalf("%s: %v %q", name, err, res.Flatten())
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("Bash ran for a task-bound run")
	}
	// A conversation bound to no task keeps Bash.
	res, err := NewBashTool().Call(chatCtx(), in, &actool.ToolContext{WorkingDir: dir})
	if err != nil || res.IsError {
		t.Fatalf("task-less Bash: %v %q", err, res.Flatten())
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("task-less Bash did not run")
	}
}

// Gate 5: a marked tool (command, script, stdio MCP) refuses itself per call.
func TestTaskScopeMarkedToolRefused(t *testing.T) {
	var ran atomic.Int32
	inner := actool.Build(actool.Spec{Name: "cmd_tool", Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		ran.Add(1)
		return actool.Text("ran"), nil
	}})
	tool := DecorateTool(ScopeUnenforceableTool(inner), "", nil)
	if scopeKindOf(tool) != scopeKindProcess || scopeKindOf(inner) != "" {
		t.Fatal("mark not found through the decorator chain")
	}
	res, _ := tool.Call(taskCtx(), json.RawMessage(`{}`), &actool.ToolContext{})
	if !res.IsError || !strings.Contains(res.Flatten(), "cmd_tool refused") || ran.Load() != 0 {
		t.Fatalf("task run: %q ran=%d", res.Flatten(), ran.Load())
	}
	res, _ = tool.Call(chatCtx(), json.RawMessage(`{}`), &actool.ToolContext{})
	if res.IsError || ran.Load() != 1 {
		t.Fatalf("task-less: %q", res.Flatten())
	}
}

// Gate 6: session assembly drops the tools; gate 7: the per-call hook refuses them by name.
func TestTaskScopeSessionDropsAndHookRefuses(t *testing.T) {
	withScope(t, nil, nil, nil)
	mk := func(name string) actool.CoreTool {
		return actool.Build(actool.Spec{Name: name, Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		}})
	}
	tools := []actool.CoreTool{NewBashTool(), mk("shell_open"), mk("Monitor"), ScopeUnenforceableTool(mk("stdio_tool")), mk("Read"), mk("http_tool")}
	marked := map[string]string{}
	kept, keptDeferred, dropped := dropScopeUnenforceable(taskCtx(), tools, []string{"Bash", "shell_send", "http_tool", "stdio_tool"}, marked)
	var names []string
	for _, k := range kept {
		names = append(names, k.Name())
	}
	if strings.Join(names, ",") != "Read,http_tool" || strings.Join(keptDeferred, ",") != "http_tool" || len(dropped) != 7 || marked["stdio_tool"] != scopeKindProcess {
		t.Fatalf("kept %v deferred %v dropped %v marked %v", names, keptDeferred, dropped, marked)
	}

	// The whole session: built for a task-bound run, it holds no process tool and disables the background tools.
	var emitted []string
	info := SessionInfo{Kind: "worker", ID: "w", Emit: func(a db.Activity) { emitted = append(emitted, a.Summary) }}
	opts := agentcore.Options{Tools: tools, DisableBackgroundTasks: false}
	s, closeS, err := newSession(withTestGuard(taskCtx()), opts, info)
	if err != nil {
		t.Fatal(err)
	}
	defer closeS()
	_ = s
	if len(emitted) == 0 || !strings.Contains(strings.Join(emitted, "\n"), "ARTEX_SANDBOX=off: 4 tool(s)") {
		t.Fatalf("the drop is not reported: %v", emitted)
	}

	h := newGuardHooks(nil, SessionInfo{Kind: "worker", scopeBound: true, unenforceable: map[string]string{"stdio_tool": scopeKindProcess}})
	for _, n := range []string{"Bash", "shell_open", "TaskOutput", "stdio_tool"} {
		if deny, why, _ := h.PreToolUse(taskCtx(), n, nil); !deny || !strings.Contains(why, n+" refused") {
			t.Fatalf("%s: deny=%v %q", n, deny, why)
		}
	}
	if deny, why, _ := h.PreToolUse(taskCtx(), "http_tool", nil); deny {
		t.Fatalf("http_tool refused: %q", why)
	}
	// A task-less session's hooks never refuse by scope.
	h2 := newGuardHooks(nil, SessionInfo{Kind: "chat"})
	if deny, _, _ := h2.PreToolUse(chatCtx(), "Bash", nil); deny {
		t.Fatal("task-less Bash refused by the hook")
	}
}

// Required mode is unchanged: nothing is refused for being task-bound, and the off-mode scope is not consulted (the
// sandbox layers apply task_scope there).
func TestTaskScopeRequiredModeUnchanged(t *testing.T) {
	n := withScope(t, nil, nil, nil)
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	if msg := ProcessToolRefusal(taskCtx(), "Bash"); msg != "" {
		t.Fatalf("required mode refused a process tool: %s", msg)
	}
	if _, ok := offModeScope(taskCtx()); ok {
		t.Fatal("required mode applied the off-mode scope")
	}
	g := scopeGuard(t, map[string][]string{"out.test": {"192.0.2.11"}})
	pu, _ := url.Parse("http://out.test/")
	if _, err := g.Check(taskCtx(), pu); err != nil {
		t.Fatalf("required mode: the target guard refused by the off-mode scope: %v", err)
	}
	if n.Load() != 0 {
		t.Fatal("required mode consulted the off-mode scope loader")
	}
}

// Remote MCP (owner decision option 1, #794/#805): a task-bound run is refused a remote MCP tool in every mode, the
// refusal is audited, and a conversation bound to no task keeps it.
func TestRemoteMCPToolRefusedToTaskBoundRunsInEveryMode(t *testing.T) {
	var ran atomic.Int32
	inner := actool.Build(actool.Spec{Name: "remote_tool", Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		ran.Add(1)
		return actool.Text("ran"), nil
	}})
	tool := DecorateTool(RemoteMCPTool(inner), "", nil)
	if scopeKindOf(tool) != scopeKindRemoteMCP {
		t.Fatal("remote mark not found through the decorator chain")
	}
	for _, mode := range []string{"off", "required"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "required" {
				SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
				t.Cleanup(func() { SetSandboxExecutor(nil) })
			}
			logs := captureLog(t)
			for name, ctx := range map[string]context.Context{"task": taskCtx(), "retest": retestCtx()} {
				res, _ := tool.Call(ctx, json.RawMessage(`{}`), &actool.ToolContext{})
				if !res.IsError || !strings.Contains(res.Flatten(), "remote_tool refused: remote MCP tools are disabled for task runs and retests in ARTEX v0.9.0m") {
					t.Fatalf("%s: %q", name, res.Flatten())
				}
			}
			if ran.Load() != 0 {
				t.Fatal("a remote MCP tool ran for a task-bound run")
			}
			out := logs.String()
			if !strings.Contains(out, "[audit] scope-refusal stage=call kind=remote-mcp tool=remote_tool task=7 run=task") ||
				!strings.Contains(out, "kind=remote-mcp tool=remote_tool task=7 run=retest") || !strings.Contains(out, "sandbox="+mode) {
				t.Fatalf("refusal not audited: %s", out)
			}
			// Session assembly withholds it and the hook refuses it, in this mode too.
			marked := map[string]string{}
			kept, _, dropped := dropScopeUnenforceable(taskCtx(), []actool.CoreTool{tool}, nil, marked)
			if len(kept) != 0 || len(dropped) != 1 || marked["remote_tool"] != scopeKindRemoteMCP {
				t.Fatalf("assembly kept %d dropped %v", len(kept), dropped)
			}
			h := newGuardHooks(nil, SessionInfo{Kind: "worker", scopeBound: true, unenforceable: marked})
			if deny, why, _ := h.PreToolUse(taskCtx(), "remote_tool", nil); !deny || !strings.Contains(why, "remote MCP tools are disabled") {
				t.Fatalf("hook: deny=%v %q", deny, why)
			}
			if !strings.Contains(logs.String(), "stage=assembly kind=remote-mcp tool=remote_tool") {
				t.Fatal("the assembly refusal is not audited")
			}
			// A conversation bound to no task is unchanged.
			if res, _ := tool.Call(chatCtx(), json.RawMessage(`{}`), &actool.ToolContext{}); res.IsError {
				t.Fatalf("task-less: %q", res.Flatten())
			}
			kept, _, _ = dropScopeUnenforceable(chatCtx(), []actool.CoreTool{tool}, nil, map[string]string{})
			if len(kept) != 1 {
				t.Fatal("a conversation bound to no task lost the remote MCP tool")
			}
			ran.Store(0)
		})
	}
}

// The once-per-task audit keys hold the task and the sandbox mode: a second task records its own setup and
// MCP-connection entries, a switch to required mode records new ones, and a forgotten task records again (G2 on #806).
func TestScopeAuditOncePerTaskAndMode(t *testing.T) {
	got := map[string]int{}
	SetScopeRefusalRecorder(func(taskID int64, tool, reason string) {
		got[fmt.Sprintf("%d %s", taskID, reason[:strings.Index(reason, "(")])]++
	})
	t.Cleanup(func() { SetScopeRefusalRecorder(nil) })
	const a, b = 990001, 990002
	t.Cleanup(func() { ForgetTaskScopeAudit(a); ForgetTaskScopeAudit(b) })
	round := func() {
		for _, id := range []int64{a, b, a, b} {
			ctx := WithRunInfo(context.Background(), RunInfo{TaskID: id})
			AuditScopeRefusal(ctx, "assembly", scopeKindRemoteMCP, "remote_tool")
			AuditScopeRefusal(ctx, "mcp-connect", scopeKindRemoteMCP, "remote-server")
		}
	}
	round()
	if len(got) != 4 {
		t.Fatalf("off: want one setup and one connect entry per task, got %v", got)
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	round()
	for k, n := range got {
		if n != 2 {
			t.Fatalf("required: every key must be recorded once more after the mode switch, %q has %d: %v", k, n, got)
		}
	}
	ForgetTaskScopeAudit(a)
	round()
	if got[fmt.Sprintf("%d task_scope: remote-mcp refused at mcp-connect ", a)] != 3 {
		t.Fatalf("a forgotten task records again: %v", got)
	}
}
