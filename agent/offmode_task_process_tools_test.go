package agent

import (
	"context"
	"slices"
	"testing"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/Norma/permission"
	actool "github.com/mkilijanek/Norma/tool"

	"github.com/mkilijanek/artex/guard"
)

// #940 reintroduction guard. With ARTEX_SANDBOX=off the per-task group (taskToolEnv) only reaches Bash started with the
// run's BashEnv. Every other way for a task-bound run to start a process on the server (the SDK's Monitor and
// background tools, which it adds itself after the tool list is filtered, script and command tools, stdio MCP servers,
// the interactive shell) must stay withheld from it, in a task's own run and in a finding retest alike. If one of them
// is offered again the group would not reach its processes and Pause could not end them: this test then fails.
func TestOffModeTaskBoundSessionHoldsNoProcessTool(t *testing.T) {
	withScope(t, nil, nil, nil)
	processTools := []string{"Bash", "Monitor", "TaskOutput", "TaskStop", "TaskList", "shell_open", "shell_send", "stdio_tool", "script_tool"}
	tools := func() []actool.CoreTool {
		return []actool.CoreTool{NewBashTool(), stubTool("shell_open"), stubTool("shell_send"), stubTool("Read"),
			ScopeUnenforceableTool(stubTool("stdio_tool")), ScopeUnenforceableTool(stubTool("script_tool"))}
	}
	for name, ctx := range map[string]context.Context{"task": taskCtx(), "retest": retestCtx()} {
		got := offeredTools(t, ctx, tools())
		for _, n := range processTools {
			if slices.Contains(got, n) {
				t.Errorf("%s run is offered %s with ARTEX_SANDBOX=off: the task group would not reach its processes (offered: %v)", name, n, got)
			}
		}
		if !slices.Contains(got, "Read") {
			t.Errorf("%s run lost its file tool: %v", name, got)
		}
	}
	// Control: a conversation bound to no task is offered them, so the check above can fail.
	got := offeredTools(t, chatCtx(), tools())
	for _, n := range []string{"Bash", "Monitor", "TaskOutput", "stdio_tool"} {
		if !slices.Contains(got, n) {
			t.Fatalf("control: a task-less session is expected to hold %s, got %v", n, got)
		}
	}
}

// offeredTools builds a session as a run of ctx gets it and returns the tool names its model is offered.
func offeredTools(t *testing.T, ctx context.Context, tools []actool.CoreTool) []string {
	t.Helper()
	// Every run gets an intercept guard: a session without one holds no process tool at all (#968), and then neither
	// the control nor the task-bound check would say anything about the task scope.
	ctx = WithSessionGuard(ctx, guard.New().Hooks())
	rec := &toolListRecorder{}
	s, closeFn, err := newSession(ctx, agentcore.Options{Provider: rec, Tools: tools, NonStreaming: true, MaxTurns: 1, PermissionMode: permission.ModeBypass},
		SessionInfo{Kind: "worker", ID: "w"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	for _, err := range s.Prompt(ctx, "go") {
		if err != nil {
			t.Fatal(err)
		}
	}
	return rec.first(t)
}
