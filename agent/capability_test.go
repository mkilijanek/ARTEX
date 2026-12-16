package agent

import (
	"context"
	"slices"
	"sort"
	"testing"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/Norma/permission"
	actool "github.com/mkilijanek/Norma/tool"
)

// KATA-03 (issue 119). A session's capability profile is code: it is chosen from the session kind and the code-known
// role, it is applied to the final tool list after every wrapper and database binding has had its say, and it is checked
// again on every call by the target's own name. These tests bind tools to roles the way a tools-table row, an MCP
// server, a custom tool or a deferred binding would, and require that the denied tool is absent from the session, is
// refused when called anyway, and that its implementation never runs.

// platformMutationTools and orchestrationTools are names the server seeds (server/platform_tools.go,
// server/orchestration.go); server/capability_test.go keeps this list in step with the server.
var (
	platformMutationTools = []string{"create_skill", "update_skill_file", "create_custom_tool", "update_custom_tool", "create_mcp", "update_mcp", "delete_assets_by_host"}
	orchestrationToolsSet = []string{"list_tasks", "list_llm_profiles", "spawn_task", "pause_task", "get_task_graph", "list_task_findings", "add_task_hint", "get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces", "get_task_node_detail", "update_finding_report"}
)

// sessionToolNames builds a session over the tools and returns the tool names the model is offered.
func sessionToolNames(t *testing.T, info SessionInfo, tools []actool.CoreTool, deferred []string) []string {
	t.Helper()
	rec := &toolListRecorder{}
	opts := agentcore.Options{Provider: rec, Tools: tools, DeferredTools: deferred, NonStreaming: true, MaxTurns: 2,
		PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir(), SessionID: "cap"}
	s, closeFn, err := newSession(t.Context(), opts, info)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	for _, err := range s.Prompt(t.Context(), "go") {
		if err != nil {
			t.Fatal(err)
		}
	}
	return rec.first(t)
}

// taskBound lists the roles that run for one task or one finding and must never hold a cross-task or platform tool.
var taskBoundSessions = []SessionInfo{
	{Kind: "worker", Role: RoleWorker},
	{Kind: "worker"}, // role derived from the kind
	{Kind: "run", Role: RolePlanner},
	{Kind: "planner"},
	{Kind: "main", Role: RoleMain},
	{Kind: "chat", Role: RoleRetest},
	// An unknown kind is not here: it holds no tool at all (capability_unclassified_test.go).
}

func TestCapabilityProfileDropsOrchestrationAndPlatformToolsFromTaskBoundRoles(t *testing.T) {
	denied := append(append([]string{}, platformMutationTools...), orchestrationToolsSet...)
	for _, info := range taskBoundSessions {
		t.Run(info.Kind+"/"+string(info.Role), func(t *testing.T) {
			ran := map[string]*int{}
			var tools []actool.CoreTool
			for _, n := range append(append([]string{"get_note", "mcp__srv__read"}, denied...), "mcp_status", "ask_operator", "get_finding_traffic") {
				c := new(int)
				ran[n] = c
				tools = append(tools, recordTool(n, c))
			}
			have := sessionToolNames(t, info, tools, nil)
			for _, n := range denied {
				if slices.Contains(have, n) {
					t.Errorf("%s/%s is offered %s", info.Kind, info.Role, n)
				}
			}
			// what is not a platform or cross-task tool stays: the profile narrows, it does not empty the session
			for _, n := range []string{"get_note", "mcp__srv__read", "mcp_status", "ask_operator", "get_finding_traffic"} {
				if !slices.Contains(have, n) {
					t.Errorf("%s/%s lost %s", info.Kind, info.Role, n)
				}
			}
		})
	}
}

// A chat with an operator is where these tools belong: the profile does not strip them there.
func TestCapabilityProfileKeepsOrchestrationAndPlatformToolsForOrdinaryChat(t *testing.T) {
	var tools []actool.CoreTool
	for _, n := range []string{"spawn_task", "create_mcp", "get_note"} {
		tools = append(tools, recordTool(n, new(int)))
	}
	have := sessionToolNames(t, SessionInfo{Kind: "chat", Role: RoleChat}, tools, nil)
	for _, n := range []string{"spawn_task", "create_mcp", "get_note"} {
		if !slices.Contains(have, n) {
			t.Errorf("ordinary chat lost %s", n)
		}
	}
}

// The model names a denied tool anyway. The call must not reach the implementation: the tool is not in the session.
func TestCapabilityDeniedToolCallNeverRuns(t *testing.T) {
	for _, info := range taskBoundSessions {
		t.Run(info.Kind+"/"+string(info.Role), func(t *testing.T) {
			var ranSpawn, ranCreate, ranOK int
			p := &scriptedProvider{uses: []llm.ContentBlock{
				toolUse("c1", "spawn_task", map[string]any{"goal": "x"}),
				toolUse("c2", "create_mcp", map[string]any{"name": "x"}),
				toolUse("c3", "get_note", map[string]any{}),
			}}
			opts := agentcore.Options{Provider: p, NonStreaming: true, MaxTurns: 3, PermissionMode: permission.ModeBypass,
				WorkingDir: t.TempDir(), SessionID: "cap2",
				Tools: []actool.CoreTool{recordTool("spawn_task", &ranSpawn), recordTool("create_mcp", &ranCreate), recordTool("get_note", &ranOK)}}
			s, closeFn, err := newSession(t.Context(), opts, info)
			if err != nil {
				t.Fatal(err)
			}
			defer closeFn()
			for _, err := range s.Prompt(t.Context(), "go") {
				if err != nil {
					t.Fatal(err)
				}
			}
			if ranSpawn != 0 || ranCreate != 0 {
				t.Fatalf("a denied tool ran: spawn_task=%d create_mcp=%d", ranSpawn, ranCreate)
			}
			if ranOK != 1 {
				t.Fatalf("the allowed tool ran %d times, want 1 (the session must still work)", ranOK)
			}
		})
	}
}

// A binding made through the tools table, a custom tool row or an MCP server reaches a session by the same
// AugmentTools path as any other tool. Simulate each and assemble the way a worker and a planner do.
func TestCapabilityHoldsAgainstDynamicBindings(t *testing.T) {
	var ranBound, ranCustom int
	SetToolAugment(func(ctx context.Context, agentKey string) ([]actool.CoreTool, DeferredInfo, func()) {
		// a custom tool whose operator-chosen name is a platform tool's name, bound to this agent
		return []actool.CoreTool{recordTool("update_mcp", &ranCustom)}, DeferredInfo{}, nil
	})
	SetToolResolve(func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
		// a tools-table row that binds a cross-task tool to this agent
		return append(tools, recordTool("spawn_task", &ranBound))
	})
	t.Cleanup(func() { SetToolAugment(nil); SetToolResolve(nil) })
	for _, role := range []struct {
		key  string
		info SessionInfo
	}{
		{"worker", SessionInfo{Kind: "worker", Role: RoleWorker}},
		{"planner", SessionInfo{Kind: "run", Role: RolePlanner}},
		{"mainagent", SessionInfo{Kind: "main", Role: RoleMain}},
		{"retester", SessionInfo{Kind: "chat", Role: RoleRetest}},
	} {
		t.Run(role.key, func(t *testing.T) {
			tools, def, cleanup := AugmentTools(t.Context(), role.key, []actool.CoreTool{recordTool("get_note", new(int))})
			defer cleanup()
			if !slices.Contains(toolNames(tools), "spawn_task") || !slices.Contains(toolNames(tools), "update_mcp") {
				t.Fatalf("the fixture did not bind the tools: %v", toolNames(tools))
			}
			have := sessionToolNames(t, role.info, tools, def.Deferred)
			for _, n := range []string{"spawn_task", "update_mcp"} {
				if slices.Contains(have, n) {
					t.Errorf("%s is offered %s through a dynamic binding", role.key, n)
				}
			}
		})
	}
	if ranBound != 0 || ranCustom != 0 {
		t.Fatalf("a bound tool ran: %d %d", ranBound, ranCustom)
	}
}

// A deferred tool is invoked through ExecuteExtraTool. Its name is in DeferredTools and in the tool list; the profile
// removes both, and the invocation fails without running it.
func TestCapabilityDeferredToolIsAuthorizedByItsOwnName(t *testing.T) {
	var ran int
	danger := recordTool("create_skill", &ran)
	safe := recordTool("mcp__srv__lookup", new(int))
	p := &scriptedProvider{uses: []llm.ContentBlock{
		toolUse("d1", actool.ExecuteExtraToolName, map[string]any{"tool_name": "create_skill", "params": map[string]any{}}),
	}}
	deferred := []string{"create_skill", "mcp__srv__lookup"}
	opts := agentcore.Options{Provider: p, NonStreaming: true, MaxTurns: 3, PermissionMode: permission.ModeBypass,
		WorkingDir: t.TempDir(), SessionID: "cap3", Tools: []actool.CoreTool{danger, safe}, DeferredTools: deferred,
		UnlockSet: actool.NewUnlockSet(deferred...)}
	s, closeFn, err := newSession(t.Context(), opts, SessionInfo{Kind: "worker", Role: RoleWorker})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	for _, err := range s.Prompt(t.Context(), "go") {
		if err != nil {
			t.Fatal(err)
		}
	}
	if ran != 0 {
		t.Fatalf("the deferred platform tool ran %d times for a worker", ran)
	}
}

// The per-call check is a second layer under the list filter: a hook sees every call by the target's own name,
// including a deferred target, and refuses a denied one even if a tool slipped into the list.
func TestCapabilityPreToolUseRefusesDeniedNames(t *testing.T) {
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "task-A"})
	h := newGuardHooks(nil, SessionInfo{Kind: "worker", Role: RoleWorker})
	for _, n := range append(append([]string{}, platformMutationTools...), orchestrationToolsSet...) {
		if block, msg, _ := h.PreToolUse(ctx, n, []byte(`{}`)); !block || msg == "" {
			t.Errorf("worker call of %s: block=%v msg=%q", n, block, msg)
		}
	}
	for _, n := range []string{"Bash", "Read", "mcp__srv__x", "get_note", "ExecuteExtraTool"} {
		if block, msg, _ := h.PreToolUse(ctx, n, []byte(`{}`)); block {
			t.Errorf("worker call of %s refused: %s", n, msg)
		}
	}
	// an ordinary chat has no task and its tools take task ids from the operator by design
	chat := newGuardHooks(nil, SessionInfo{Kind: "chat", Role: RoleChat})
	if block, msg, _ := chat.PreToolUse(t.Context(), "pause_task", []byte(`{"task_id":"task-B"}`)); block {
		t.Errorf("ordinary chat refused pause_task: %s", msg)
	}
}

// The profile must not hide a refusal of the inner hook, and must not replace it.
func TestCapabilityPreToolUseKeepsTheInnerHook(t *testing.T) {
	inner := &namesHook{}
	h := newGuardHooks(inner, SessionInfo{Kind: "worker", Role: RoleWorker})
	_, _, _ = h.PreToolUse(t.Context(), "get_note", []byte(`{}`))
	if !slices.Equal(inner.pre, []string{"get_note"}) {
		t.Fatalf("inner hook saw %v", inner.pre)
	}
	if block, _, _ := h.PreToolUse(t.Context(), "spawn_task", []byte(`{}`)); !block {
		t.Fatal("a denied name reached the inner hook's decision")
	}
	if slices.Contains(inner.pre, "spawn_task") {
		t.Fatal("the inner hook ran for a call the profile had already refused")
	}
}

// The role comes from code. The agent row, a binding or the session ID cannot select a wider profile.
func TestCapabilityRoleIsDerivedFromTheSessionKindWhenUnset(t *testing.T) {
	for kind, want := range map[string]Role{"worker": RoleWorker, "main": RoleMain, "chat": RoleChat, "run": RolePlanner, "planner": RolePlanner, "other": RoleUnclassified} {
		if got := resolveRole(SessionInfo{Kind: kind}); got != want {
			t.Errorf("kind %q resolved to %q, want %q", kind, got, want)
		}
	}
	if got := resolveRole(SessionInfo{Kind: "chat", Role: RoleRetest}); got != RoleRetest {
		t.Errorf("explicit role lost: %q", got)
	}
}

// The profile table is the single statement of what each role may hold. Pin it: widening a role is a reviewed edit
// of this table, not a side effect.
func TestCapabilityProfileTable(t *testing.T) {
	type row struct {
		role                                   Role
		orchestration, platform, operatorIO    bool
		shell, file, web, mcpOther, background bool
	}
	want := []row{
		{RoleWorker, false, false, true, true, true, true, true, true},
		{RolePlanner, false, false, true, true, true, true, true, true},
		{RoleMain, false, false, true, true, true, true, true, true},
		{RoleRetest, false, false, true, true, true, true, true, true},
		{RoleChat, true, true, true, true, true, true, true, true},
	}
	sort.Slice(want, func(i, j int) bool { return want[i].role < want[j].role })
	for _, w := range want {
		p := profileForRole(w.role)
		got := row{w.role, p.permits(ClassOrchestration), p.permits(ClassPlatform), p.permits(ClassOperatorIO),
			p.permits(ClassShell), p.permits(ClassFile), p.permits(ClassWeb), p.permits(ClassOther), p.permits(ClassBackground)}
		if !p.permits(ClassFindingRead) {
			t.Errorf("role %s lost the finding evidence tools, which the default bindings give to workers and planners", w.role)
		}
		if got != w {
			t.Errorf("role %s: got %+v, want %+v", w.role, got, w)
		}
	}
	// a role the code does not define permits nothing (TestKnownRoleProfilesAreUnchanged checks every class)
	if p := profileForRole(RoleUnclassified); len(p.permitted) != 0 {
		t.Errorf("role %s permits %v, want nothing", RoleUnclassified, p.permitted)
	}
}

// Classification is by name and total: an unknown name is ClassOther, and the SDK's own names are not.
func TestToolClassOfNames(t *testing.T) {
	cases := map[string]ToolClass{
		"Bash": ClassShell, "Monitor": ClassBackground, "TaskStop": ClassBackground, "Read": ClassFile, "Grep": ClassFile,
		"WebFetch": ClassWeb, "WebSearch": ClassWeb, "shell_open": ClassInteractive, "spawn_task": ClassOrchestration,
		"pause_task": ClassOrchestration, "create_mcp": ClassPlatform, "delete_assets_by_host": ClassPlatform,
		"get_finding_traffic": ClassFindingRead, "bind_finding_traffic": ClassFindingRead,
		"mcp_status": ClassOperatorIO, "ask_operator": ClassOperatorIO, "mcp__srv__create_mcp": ClassOther, "anything": ClassOther,
	}
	for name, want := range cases {
		if got := ToolClassOf(name); got != want {
			t.Errorf("ToolClassOf(%q) = %q, want %q", name, got, want)
		}
	}
}

// A role whose every bound tool is denied gets an empty, non-nil list: "no tools", never the SDK's defaults
// (a shell and the file tools).
func TestCapabilityEmptiedListStaysEmptyAndNeverBecomesSDKDefaults(t *testing.T) {
	have := sessionToolNames(t, SessionInfo{Kind: "worker", Role: RoleWorker}, []actool.CoreTool{recordTool("spawn_task", new(int)), recordTool("create_mcp", new(int))}, nil)
	// the SDK's background tools are a separate switch (the guard drops them when the sandbox is required); what an
	// emptied list must never turn into is the SDK's default shell and file tools
	for _, n := range have {
		if ToolClassOf(n) != ClassBackground {
			t.Fatalf("a worker whose only bindings were denied is offered %q (%v)", n, have)
		}
	}
}

// Cross-task data: a tool that reads or steers another task by a model-supplied task id is an orchestration tool, and a
// task-bound session does not hold it, so a call naming another task never reaches the store.
func TestCapabilityCrossTaskToolsNeverRunInATaskBoundSession(t *testing.T) {
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "task-A"})
	for _, info := range taskBoundSessions {
		t.Run(info.Kind+"/"+string(info.Role), func(t *testing.T) {
			var graph, hint, trace int
			p := &scriptedProvider{uses: []llm.ContentBlock{
				toolUse("x1", "get_task_graph", map[string]any{"task_id": "task-B"}),
				toolUse("x2", "add_task_hint", map[string]any{"task_id": "task-B", "hint": "go"}),
				toolUse("x3", "get_task_worker_trace", map[string]any{"task_id": "task-B", "intent_id": 1}),
			}}
			opts := agentcore.Options{Provider: p, NonStreaming: true, MaxTurns: 3, PermissionMode: permission.ModeBypass,
				WorkingDir: t.TempDir(), SessionID: "cap4",
				Tools: []actool.CoreTool{recordTool("get_task_graph", &graph), recordTool("add_task_hint", &hint), recordTool("get_task_worker_trace", &trace)}}
			s, closeFn, err := newSession(ctx, opts, info)
			if err != nil {
				t.Fatal(err)
			}
			defer closeFn()
			for _, err := range s.Prompt(ctx, "go") {
				if err != nil {
					t.Fatal(err)
				}
			}
			if graph+hint+trace != 0 {
				t.Fatalf("a cross-task tool ran in a task-bound session: graph=%d hint=%d trace=%d", graph, hint, trace)
			}
		})
	}
}
