package agent

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/Norma/permission"
	"github.com/mkilijanek/artex/guard"
	"github.com/mkilijanek/artex/sandbox"
)

type bgRunner struct {
	mu   sync.Mutex
	cmds [][]string
}

func (r *bgRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cmds = append(r.cmds, req.Argv)
	return sandbox.ExecResponse{}, nil
}

var bgTaskTools = []string{"Monitor", "TaskOutput", "TaskStop", "TaskList"}

// KATA-01 (issue 118): the SDK's Monitor and Task* tools run bash -c on the Core host, outside the
// sandbox. With ARTEX_SANDBOX=required no session kind may offer them.
func TestRequiredModeDropsBackgroundTools(t *testing.T) {
	for _, mode := range []string{sandbox.ModeRequired, sandbox.ModeOff} {
		t.Run(mode, func(t *testing.T) {
			required := mode == sandbox.ModeRequired
			for _, kind := range []string{"worker", "planner", "main", "chat"} {
				t.Run(kind, func(t *testing.T) {
					dir := t.TempDir()
					SetSandboxExecutor(&SandboxExecutor{Mode: mode, Runner: &bgRunner{}})
					t.Cleanup(func() { SetSandboxExecutor(nil) })
					ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "1"})
					// Every session that can run a process carries the intercept guard (#842); without it the
					// background tools are withheld in every mode (TestUnguardedSessionKeepsNoExecCapableTool).
					ctx = WithSessionGuard(ctx, guard.New().Hooks())

					rec := &toolListRecorder{}
					opts := agentcore.Options{Provider: rec, Tools: defaultTools(), NonStreaming: true, MaxTurns: 2,
						PermissionMode: permission.ModeBypass, WorkingDir: dir, SessionID: "kata01"}
					s, closeFn, err := newSession(ctx, opts, SessionInfo{Kind: kind, ID: "kata01"})
					if err != nil {
						t.Fatal(err)
					}
					defer closeFn()
					for _, err := range s.Prompt(ctx, "go") {
						if err != nil {
							t.Fatal(err)
						}
					}
					have := map[string]bool{}
					for _, n := range rec.first(t) {
						have[n] = true
					}
					for _, n := range bgTaskTools {
						if required && have[n] {
							t.Errorf("required mode offers %s", n)
						}
					}
					if !required && !have["Monitor"] {
						t.Errorf("off mode lost Monitor")
					}
				})
			}
		})
	}
}

// A model that calls Monitor anyway in required mode must not execute anything on the Core.
func TestRequiredModeMonitorCallDoesNotExecute(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "mon")
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: &bgRunner{}})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "1"})
	p := &scriptedProvider{uses: []llm.ContentBlock{toolUse("c1", "Monitor", map[string]any{"command": "touch " + marker})}}
	opts := agentcore.Options{Provider: p, Tools: defaultTools(), NonStreaming: true, MaxTurns: 3,
		PermissionMode: permission.ModeBypass, WorkingDir: dir, SessionID: "kata01b"}
	s, closeFn, err := newSession(ctx, opts, SessionInfo{Kind: "worker", ID: "kata01b"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	for _, err := range s.Prompt(ctx, "go") {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("Monitor ran a command on the Core in required mode")
	}
}
