package agent

import (
	"context"
	"slices"
	"testing"

	"github.com/mkilijanek/artex/sandbox"
)

// #940: a task run's Bash environment carries the task's mark; other runs (chat sessions) carry none, and the
// caller's slice is never written through.
func TestTaskToolEnvMarksTaskRunsOnly(t *testing.T) {
	base := make([]string, 1, 4)
	base[0] = "HTTP_PROXY=http://127.0.0.1:8789"
	got := taskToolEnv(WithRunInfo(context.Background(), RunInfo{TaskID: 17}), base)
	if !slices.Equal(got, []string{base[0], sandbox.EnvToolTask + "=17"}) {
		t.Fatalf("env %q", got)
	}
	if spare := base[:2]; spare[1] != "" {
		t.Fatalf("the caller's backing array was written: %q", spare)
	}
	if got := taskToolEnv(WithRunInfo(context.Background(), RunInfo{SessionID: "c1"}), base); !slices.Equal(got, base) {
		t.Fatalf("a chat run was marked: %q", got)
	}
	if got := taskToolEnv(context.Background(), nil); got != nil {
		t.Fatalf("no run info: %q", got)
	}
	if got := taskToolEnv(WithRunInfo(context.Background(), RunInfo{TaskID: 3}), nil); !slices.Equal(got, []string{sandbox.EnvToolTask + "=3"}) {
		t.Fatalf("no proxy env: %q", got)
	}
}

// In ARTEX_SANDBOX=required the runner kills the task's container; the mark is not set there, so nothing new reaches
// the runner's exec environment.
func TestTaskToolEnvDoesNotMarkInRequiredMode(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	if got := taskToolEnv(WithRunInfo(context.Background(), RunInfo{TaskID: 17}), nil); got != nil {
		t.Fatalf("required mode marked the run: %q", got)
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeOff})
	if got := taskToolEnv(WithRunInfo(context.Background(), RunInfo{TaskID: 17}), nil); !slices.Equal(got, []string{sandbox.EnvToolTask + "=17"}) {
		t.Fatalf("off mode: %q", got)
	}
}
