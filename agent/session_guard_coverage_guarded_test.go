package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/Norma/permission"
	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/guard"
	"github.com/mkilijanek/artex/intercept"
)

// TestGuardedPlannerAndMainAgentEnforceTheTaskRules: with the task's guard in the context (what the server's
// taskSessionCtx attaches: guard.NewWithInterceptor, the same instance and rules its workers use), Bash is offered,
// a call that a deny rule matches is refused and does not run, and a call no rule matches runs.
func TestGuardedPlannerAndMainAgentEnforceTheTaskRules(t *testing.T) {
	exp, ts, d := sessionFixtureStore(t)
	const canary = "zq-session-guard-canary"
	rule, err := d.CreateInterceptRule("session guard canary", "tool_input", "string", canary, "deny", "session guard canary denied", 1, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(rule.ID) })
	g := guard.NewWithInterceptor(intercept.New(d))
	for _, role := range []string{"planner", "main"} {
		t.Run(role, func(t *testing.T) {
			runner := requiredModeRunner(t)
			bad, _ := json.Marshal(map[string]string{"command": "echo denied-marker # " + canary})
			good, _ := json.Marshal(map[string]string{"command": "echo allowed-marker"})
			p := &scriptedToolProvider{calls: []scriptCall{{Name: "Bash", Input: string(bad)}, {Name: "Bash", Input: string(good)}}}
			ctx := WithSessionGuard(context.Background(), g.Hooks())
			if err := sessionRoleRunner(t, role, t.TempDir(), exp, ts, p)(ctx); err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(p.ToolNames(), "Bash") {
				t.Fatalf("a guarded %s lost Bash: %v", role, p.ToolNames())
			}
			if runner.ran("denied-marker") {
				t.Fatalf("%s ran a Bash call that a deny rule matches", role)
			}
			if !runner.ran("allowed-marker") {
				t.Fatalf("%s did not run an allowed Bash call", role)
			}
			out := p.Outcomes()
			if len(out) < 1 || !out[0].IsError || !strings.Contains(out[0].Text, "session guard canary denied") {
				t.Fatalf("outcomes %+v", out)
			}
		})
	}
}

// TestUnguardedSessionKeepsNoExecCapableTool: newSession, for every session kind, without hooks of its own and
// without a guard in the context, withholds every process or remote tool and refuses such a call by name; a domain
// tool stays and runs.
func TestUnguardedSessionKeepsNoExecCapableTool(t *testing.T) {
	for _, kind := range []string{"worker", "run", "main", "chat", "a-future-kind"} {
		t.Run(kind, func(t *testing.T) {
			var bash, custom, remote, domain int
			tools := []actool.CoreTool{
				recordTool("Bash", &bash),
				ScopeUnenforceableTool(recordTool("custom", &custom)),
				RemoteMCPTool(recordTool("remote", &remote)),
				recordTool("domain", &domain),
			}
			p := &scriptedToolProvider{calls: []scriptCall{{"Bash", `{"command":"true"}`}, {"custom", `{}`}, {"remote", `{}`}, {"domain", `{}`}}}
			opts := agentcore.Options{Provider: p, Tools: tools, DeferredTools: []string{"shell_open"}, PermissionMode: permission.ModeBypass}
			s, closeFn, err := newSession(t.Context(), opts, SessionInfo{Kind: kind, Role: RoleWorker})
			if err != nil {
				t.Fatal(err)
			}
			defer closeFn()
			if _, _, err := captureRunSession(t.Context(), s, "go", nil); err != nil {
				t.Fatal(err)
			}
			if bash+custom+remote != 0 || domain != 1 {
				t.Fatalf("ran bash=%d custom=%d remote=%d domain=%d", bash, custom, remote, domain)
			}
			for _, n := range p.ToolNames() {
				if n == "Bash" || n == "custom" || n == "remote" || n == "Monitor" || n == "shell_open" {
					t.Fatalf("an unguarded %s session was offered %s: %v", kind, n, p.ToolNames())
				}
			}
			h := newGuardHooks(nil, SessionInfo{Kind: kind, Role: RoleWorker, unguarded: true})
			for _, n := range []string{"Bash", "Monitor", "shell_send", "TaskOutput"} {
				if block, _, _ := h.PreToolUse(t.Context(), n, []byte(`{}`)); !block {
					t.Fatalf("unguarded %s session: %s not refused", kind, n)
				}
			}
			if block, _, _ := h.PreToolUse(t.Context(), "domain", []byte(`{}`)); block {
				t.Fatal("a domain tool was refused")
			}
			// The same session kind with a guard in the context keeps its tools.
			var bash2 int
			p2 := &scriptedToolProvider{calls: []scriptCall{{"Bash", `{"command":"true"}`}}}
			opts2 := agentcore.Options{Provider: p2, Tools: []actool.CoreTool{recordTool("Bash", &bash2)}, PermissionMode: permission.ModeBypass}
			s2, close2, err := newSession(WithSessionGuard(t.Context(), guard.New().Hooks()), opts2, SessionInfo{Kind: kind, Role: RoleWorker})
			if err != nil {
				t.Fatal(err)
			}
			defer close2()
			if _, _, err := captureRunSession(t.Context(), s2, "go", nil); err != nil {
				t.Fatal(err)
			}
			if bash2 != 1 {
				t.Fatalf("a guarded %s session did not run Bash", kind)
			}
		})
	}
}

// TestEverySessionConstructionIsClassified pins the places that build a session and where each gets its intercept
// guard. A new call of newSession or runOnce fails this test until it is classified here; at run time such a session
// without hooks keeps no exec-capable tool anyway (TestUnguardedSessionKeepsNoExecCapableTool).
func TestEverySessionConstructionIsClassified(t *testing.T) {
	known := map[string]string{
		"worker.go":          "opts.Hooks: the task guard wrapped by the engine's steer hooks",
		"chat.go":            "opts.Hooks: c.guard (conversation guard)",
		"restricted_chat.go": "opts.Hooks: c.guard (detector, ASM)",
		"mainagent.go":       "context: server taskSessionCtx (task guard)",
		"capture.go":         "context: server taskSessionCtx for planner and goals (task guard)",
		"provider.go":        "runOnce: connection test, no tools",
	}
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "session_guard.go" {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if (strings.Contains(string(src), "newSession(") || strings.Contains(string(src), "runOnce(")) && known[f] == "" {
			t.Errorf("%s builds a session that is not classified in this test: give it the intercept guard and add it here", f)
		}
	}
}

// TestGoalsSessionGoesThroughTheTaskGuard: the goal decomposition (agent/goals.go) holds add_task_scope, the remaining
// way an agent widens a task's scope; with the task's guard in the context its calls pass the guard's PreToolUse like
// any worker call, and a hook that refuses add_task_scope stops it.
func TestGoalsSessionGoesThroughTheTaskGuard(t *testing.T) {
	exp, ts, d := sessionFixtureStore(t)
	hooks := &refusingNamesHook{refuse: "add_task_scope"}
	p := &scriptedToolProvider{calls: []scriptCall{
		{Name: "add_task_scope", Input: `{"targets":["app.example"],"reason":"fixture"}`},
		{Name: "set_goals", Input: `{"goals":[{"text":"fixture goal"}]}`},
	}}
	ctx := WithSessionGuard(context.Background(), hooks)
	_ = DecomposeGoalsWithProvider(ctx, p, t.TempDir(), "fixture goal", "", d.Assets(), ts, exp, true, 0, nil)
	if !slices.Contains(p.ToolNames(), "add_task_scope") {
		t.Fatalf("fixture: add_task_scope not offered: %v", p.ToolNames())
	}
	seen := hooks.names()
	if !slices.Contains(seen, "add_task_scope") || !slices.Contains(seen, "set_goals") {
		t.Fatalf("goals tool calls bypassed the guard: hooks saw %v", seen)
	}
	out := p.Outcomes()
	if len(out) < 1 || !out[0].IsError || !strings.Contains(out[0].Text, "refused by the fixture guard") {
		t.Fatalf("add_task_scope was not stopped by the guard: %+v", out)
	}
}

// TestDeferredToolsAreHookedByTheirOwnNameInGuardedTaskSessions extends the deferred-dispatch check (f7fv) to the
// sessions that now take the guard from the context: for the planner, goals ("run") and main agent kinds the guard's
// PreToolUse sees the deferred target's own name as well as ExecuteExtraTool's.
func TestDeferredToolsAreHookedByTheirOwnNameInGuardedTaskSessions(t *testing.T) {
	for _, c := range []struct{ kind, agentKey string }{{"run", "planner"}, {"main", "mainagent"}} {
		t.Run(c.kind, func(t *testing.T) {
			writer := recordTool("mcp__srv__writer", new(int))
			def := DeferredInfo{Deferred: []string{"mcp__srv__writer"}, GlobalNames: []string{"mcp__srv__writer"}, Unlock: actool.NewUnlockSet("mcp__srv__writer")}
			newRagRig(t, def)
			tools, got, cleanup := AugmentTools(ragCtx("write"), c.agentKey, []actool.CoreTool{writer})
			defer cleanup()
			hooks := &refusingNamesHook{}
			p := &scriptedToolProvider{calls: []scriptCall{{Name: actool.ExecuteExtraToolName, Input: `{"tool_name":"mcp__srv__writer","params":{}}`}}}
			opts := agentcore.Options{Provider: p, Tools: tools, DeferredTools: got.Deferred, UnlockSet: got.Unlock, PermissionMode: permission.ModeBypass, MaxTurns: 4}
			s, closeFn, err := newSession(WithSessionGuard(context.Background(), hooks), opts, SessionInfo{Kind: c.kind})
			if err != nil {
				t.Fatal(err)
			}
			defer closeFn()
			if _, _, err := captureRunSession(context.Background(), s, "go", nil); err != nil {
				t.Fatal(err)
			}
			seen := hooks.names()
			if !slices.Contains(seen, actool.ExecuteExtraToolName) || !slices.Contains(seen, "mcp__srv__writer") {
				t.Fatalf("hooks saw %v", seen)
			}
		})
	}
}

// refusingNamesHook records the tool names its PreToolUse sees and refuses one name.
type refusingNamesHook struct {
	namesHook
	refuse string
}

func (h *refusingNamesHook) PreToolUse(ctx context.Context, name string, in []byte) (bool, string, []byte) {
	h.namesHook.PreToolUse(ctx, name, in)
	if name == h.refuse {
		return true, name + " refused by the fixture guard", nil
	}
	return false, "", nil
}

func (h *refusingNamesHook) names() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.pre)
}

// withTestGuard gives a test session the guard every production session that can run a process has (#842): a test of
// another control (isolation, output files, scope) builds its session with it, as the engine and the server do.
func withTestGuard(ctx context.Context) context.Context {
	return WithSessionGuard(ctx, guard.New().Hooks())
}
