package agent

import (
	"maps"
	"slices"
	"testing"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/Norma/permission"
	actool "github.com/mkilijanek/Norma/tool"
)

// Issue 119, first slice of the 2026-12-16 delivery order: a session whose role the guard does not know holds no tool
// at all, and an unreviewed tool name gains nothing from an unknown role. Every tool here is a harmless fake
// (recordTool) that only counts its calls; no test scripts a call to a real SDK tool, so a regression shows up as a
// non-zero count, never as a shell command or a network request.

// unknownRoleSessions are sessions the guard cannot place in a known role.
var unknownRoleSessions = []SessionInfo{
	{Kind: "test-unclassified"},              // an unknown kind
	{},                                       // no kind and no role
	{Kind: "worker", Role: Role("bogus")},    // an explicit role the code does not define, on a known kind
	{Kind: "chat", Role: RoleUnclassified},   // the restrictive default named explicitly
	{Kind: "planner", Role: Role("Planner")}, // a near miss of a known role is not that role
}

// hostReachingFakes are fake tools under the names of every class that reaches the host or the network, plus a name
// with no classification entry that stands for a newly added, unreviewed host-reaching tool.
var hostReachingFakes = []string{"Bash", "Read", "Write", "Glob", "WebFetch", "WebSearch", "web_search", "shell_open", "Monitor", "TaskOutput", "fake_host_exec"}

// The tools an unknown role may hold, for both the final list and the deferred names: none.
func TestUnknownRoleIsOfferedNoTools(t *testing.T) {
	names := append(append([]string{}, hostReachingFakes...), "get_note", "mcp__srv__read", "mcp_status", "ask_operator", "get_finding_traffic", "spawn_task", "create_mcp")
	for _, info := range unknownRoleSessions {
		t.Run(info.Kind+"/"+string(info.Role), func(t *testing.T) {
			var tools []actool.CoreTool
			for _, n := range names {
				tools = append(tools, recordTool(n, new(int)))
			}
			rec := &toolListRecorder{}
			// EnableWebSearch and the background tasks (left on) are tools the SDK adds after the guard has filtered
			// opts.Tools; the guard must switch them off for a role that may not hold them.
			opts := agentcore.Options{Provider: rec, Tools: tools, DeferredTools: slices.Clone(names), UnlockSet: actool.NewUnlockSet(names...),
				EnableWebSearch: true, NonStreaming: true, MaxTurns: 2, PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir(), SessionID: "unk"}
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
			if have := rec.first(t); len(have) != 0 {
				t.Fatalf("a session of unknown role %q (kind %q) is offered %v, want no tools", info.Role, info.Kind, have)
			}
		})
	}
}

// The fixture above proves something only if the same options give a known role the SDK-added tools.
func TestUnknownRoleFixtureOffersSDKToolsToAKnownRole(t *testing.T) {
	rec := &toolListRecorder{}
	opts := agentcore.Options{Provider: rec, Tools: []actool.CoreTool{recordTool("get_note", new(int))}, EnableWebSearch: true,
		NonStreaming: true, MaxTurns: 2, PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir(), SessionID: "known"}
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
	have := rec.first(t)
	if !slices.Contains(have, "web_search") || !slices.Contains(have, "get_note") {
		t.Fatalf("a worker with web search on is offered %v, want get_note and web_search", have)
	}
}

// The model calls the tools anyway, directly and through ExecuteExtraTool. No call reaches a fake.
func TestUnknownRoleDispatchesNothingDirectOrDeferred(t *testing.T) {
	for _, info := range unknownRoleSessions {
		t.Run(info.Kind+"/"+string(info.Role), func(t *testing.T) {
			ran := map[string]*int{}
			var tools []actool.CoreTool
			var uses []llm.ContentBlock
			names := append(append([]string{}, hostReachingFakes...), "get_note", "mcp__srv__read")
			for _, n := range names {
				c := new(int)
				ran[n] = c
				tools = append(tools, recordTool(n, c))
				uses = append(uses,
					toolUse("d"+n, n, map[string]any{}),
					toolUse("x"+n, actool.ExecuteExtraToolName, map[string]any{"tool_name": n, "params": map[string]any{}}))
			}
			p := &scriptedProvider{uses: uses}
			opts := agentcore.Options{Provider: p, Tools: tools, DeferredTools: slices.Clone(names), UnlockSet: actool.NewUnlockSet(names...),
				NonStreaming: true, MaxTurns: 3, PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir(), SessionID: "unk2"}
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
			for n, c := range ran {
				if *c != 0 {
					t.Errorf("%s ran %d times in a session of unknown role %q (kind %q)", n, *c, info.Role, info.Kind)
				}
			}
		})
	}
}

// The per-call layer refuses every name, of every class and of none, for an unknown role, so a tool that reaches the
// session by a path the list filter does not see is still refused.
func TestUnknownRolePreToolUseRefusesEveryName(t *testing.T) {
	names := append(slices.Sorted(maps.Keys(KnownToolClasses())), hostReachingFakes...)
	names = append(names, "get_note", "mcp__srv__x", actool.ExecuteExtraToolName, "SearchExtraTools", "Skill", "TodoWrite")
	for _, info := range unknownRoleSessions {
		h := newGuardHooks(nil, info)
		for _, n := range names {
			if block, msg, _ := h.PreToolUse(t.Context(), n, []byte(`{}`)); !block || msg == "" {
				t.Errorf("unknown role %q (kind %q): call of %s was not refused", info.Role, info.Kind, n)
			}
		}
	}
}

// An unreviewed tool name has no classification entry. It must not be classified into a host-reaching class that an
// unknown role could hold, and the SDK's real web search name is classified as web.
func TestUnreviewedToolNameIsNotPermittedForAnUnknownRole(t *testing.T) {
	if got := ToolClassOf("web_search"); got != ClassWeb {
		t.Fatalf("ToolClassOf(web_search) = %q, want %q (the SDK's web search tool name)", got, ClassWeb)
	}
	for _, r := range []Role{RoleUnclassified, Role("bogus"), Role("")} {
		p := profileForRole(r)
		for _, n := range []string{"fake_host_exec", "web_search", "Bash", "shell_exec"} {
			if p.permitsName(n) {
				t.Errorf("role %q permits %s", r, n)
			}
		}
	}
}

// allToolClasses is every class the guard knows.
var allToolClasses = []ToolClass{ClassShell, ClassBackground, ClassFile, ClassInteractive, ClassWeb, ClassOrchestration,
	ClassPlatform, ClassFindingRead, ClassOperatorIO, ClassOther}

// The approved profiles of the known roles, pinned class by class. Hardening the unknown role must not change them.
// ClassOther stays permitted for every known role: an unreviewed tool name is ClassOther, so a known role can still
// hold one; closing that needs the code-owned inventory of domain tools (issue 119) and is not done here.
func TestKnownRoleProfilesAreUnchanged(t *testing.T) {
	for _, c := range slices.Collect(maps.Values(KnownToolClasses())) {
		if !slices.Contains(allToolClasses, c) {
			t.Fatalf("class %q is missing from allToolClasses", c)
		}
	}
	taskBound := map[ToolClass]bool{ClassShell: true, ClassBackground: true, ClassFile: true, ClassInteractive: true, ClassWeb: true,
		ClassOperatorIO: true, ClassFindingRead: true, ClassOther: true}
	chat := maps.Clone(taskBound)
	chat[ClassOrchestration] = true
	chat[ClassPlatform] = true
	want := map[Role]map[ToolClass]bool{RoleWorker: taskBound, RolePlanner: taskBound, RoleMain: taskBound, RoleRetest: taskBound, RoleChat: chat}
	for role, permitted := range want {
		p := profileForRole(role)
		for _, c := range allToolClasses {
			if p.permits(c) != permitted[c] {
				t.Errorf("role %s: permits(%s) = %v, want %v", role, c, p.permits(c), permitted[c])
			}
		}
	}
	for _, r := range []Role{RoleUnclassified, Role("bogus")} {
		p := profileForRole(r)
		for _, c := range allToolClasses {
			if p.permits(c) {
				t.Errorf("unknown role %q permits class %s", r, c)
			}
		}
	}
}
