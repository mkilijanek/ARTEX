package agent

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// sessionRoleRunner runs one session of a role with provider p in ctx: the planner and the main agent as the server
// builds them (no hooks of their own).
func sessionRoleRunner(t *testing.T, role, dir string, exp int64, ts *db.ExplorationStore, p *scriptedToolProvider) func(ctx context.Context) error {
	switch role {
	case "planner":
		pl := NewPlanner(p, "fixture", dir, nil, 100000, 4)
		return func(ctx context.Context) error {
			ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "1"})
			_, _, err := pl.Plan(ctx, exp, nil, ts, "local session fixture", nil, nil)
			return err
		}
	case "main":
		m := NewMainAgent(p, "fixture", dir, nil, 100000, 4)
		return func(ctx context.Context) error {
			ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "1"})
			_, err := m.Chat(ctx, exp, 0, nil, ts, "local session fixture", "message", nil, nil, nil, nil, nil)
			return err
		}
	}
	t.Fatalf("unknown role %s", role)
	return nil
}

func sessionFixtureStore(t *testing.T) (int64, *db.ExplorationStore, *db.DB) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("requires isolated PostgreSQL")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	exp, err := d.CreateExploration("only local session fixtures", "session guard coverage")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, exp) })
	return exp, d.Exploration(exp), d
}

// requiredModeRunner switches the sandbox to required mode for the test with a runner that records the commands the
// task's guest would run (no container is involved).
func requiredModeRunner(t *testing.T) *bgRunner {
	r := &bgRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: r})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	return r
}

func (r *bgRunner) ran(sub string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.cmds {
		if strings.Contains(strings.Join(c, " "), sub) {
			return true
		}
	}
	return false
}

// TestUnguardedPlannerAndMainAgentRunNoBash covers the session-guard gap of #842: the planner and the main agent
// were built without PreToolUse hooks, so in ARTEX_SANDBOX=required their Bash ran in the task's guest with no
// intercept rule. A session without a guard must not hold Bash (or any process tool) at all, and must not run it.
func TestUnguardedPlannerAndMainAgentRunNoBash(t *testing.T) {
	exp, ts, _ := sessionFixtureStore(t)
	for _, role := range []string{"planner", "main"} {
		t.Run(role, func(t *testing.T) {
			runner := requiredModeRunner(t)
			const marker = "zq-unguarded-marker"
			in, _ := json.Marshal(map[string]string{"command": "echo " + marker})
			p := &scriptedToolProvider{calls: []scriptCall{{Name: "Bash", Input: string(in)}}}
			if err := sessionRoleRunner(t, role, t.TempDir(), exp, ts, p)(t.Context()); err != nil {
				t.Fatal(err)
			}
			if runner.ran(marker) {
				t.Fatalf("%s ran Bash without an intercept guard", role)
			}
			if slices.Contains(p.ToolNames(), "Bash") {
				t.Fatalf("%s was offered Bash without a guard: %v", role, p.ToolNames())
			}
		})
	}
}
