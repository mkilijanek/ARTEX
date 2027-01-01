package server

import (
	"context"
	"os"
	"regexp"
	"testing"

	"github.com/mkilijanek/artex/guard"
)

// TestTaskSessionsGetTheTaskGuard pins the wiring of #842: every planner round, goal decomposition and main-agent turn
// runs in a context made by taskSessionCtx, which carries the task's guard (the same guard.Guard its workers use). A
// call site that passes a bare context fails here; at run time such a session would get no Bash, shell or MCP tool.
func TestTaskSessionsGetTheTaskGuard(t *testing.T) {
	calls := map[string]*regexp.Regexp{
		"engine.go":         regexp.MustCompile(`planner\.Plan\(([^,]+),`),
		"engine_timeout.go": regexp.MustCompile(`planner\.Plan\(([^,]+),`),
		"server.go":         regexp.MustCompile(`ma\.Chat\(([^,]+),`),
		"goals.go":          regexp.MustCompile(`agent\.DecomposeGoals(?:WithProvider)?\(([^,]+),`),
	}
	for file, re := range calls {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		ms := re.FindAllStringSubmatch(string(src), -1)
		if len(ms) == 0 {
			t.Errorf("%s: no call found by %s", file, re)
		}
		for _, m := range ms {
			if !regexp.MustCompile(`^taskSessionCtx\(`).MatchString(m[1]) {
				t.Errorf("%s: %s runs without the task guard (context %q)", file, m[0], m[1])
			}
		}
	}
	// taskSessionCtx of a task without a guard adds none: the agent then withholds every exec-capable tool.
	ctx := context.Background()
	if got := taskSessionCtx(ctx, &Task{ID: "1"}, "planner", nil); got != ctx {
		t.Fatal("a task without a guard got a context with one")
	}
	if got := taskSessionCtx(ctx, &Task{ID: "1", Guard: guard.New()}, "planner", nil); got == ctx {
		t.Fatal("the task guard was not attached")
	}
}
