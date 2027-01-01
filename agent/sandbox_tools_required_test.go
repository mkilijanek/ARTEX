//go:build unix

package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/sandbox"
)

// GHSA-378j-3gmc-33xr: a task directory is written by its worker container. In required mode the
// file tools must never run in the server process on it, whatever ARTEX_SANDBOX_FILETOOLS_UNCONFINED
// says: that switch only drops the Landlock confinement of the tool-user helper, it does not allow
// the server user to follow a link the worker planted.
func TestRequiredModeFileToolsNeverRunInProcessOnATaskDirectory(t *testing.T) {
	const canary = "CANARY-OUTSIDE-THE-TASK-378j"
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte(canary), 0o600); err != nil {
		t.Fatal(err)
	}
	taskDir := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(taskDir, "planted.txt")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if err := os.WriteFile(filepath.Join(taskDir, "own.txt"), []byte("own file"), 0o600); err != nil {
		t.Fatal(err)
	}
	restoreSandboxGlobals(t)
	sandbox.Set(nil) // no tool isolation
	if sandbox.Current().On() {
		t.Fatal("isolation is on")
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "42", TaskDir: taskDir})

	for _, unconfined := range []string{"", "0", "1"} {
		t.Setenv(EnvFileToolsUnconfined, unconfined)
		for _, tc := range []struct{ tool, input string }{
			{"Read", `{"file_path":"planted.txt"}`},
			{"Read", `{"file_path":"own.txt"}`},
			{"Grep", `{"pattern":"CANARY","path":"."}`},
			{"Write", `{"file_path":"planted.txt","content":"overwritten"}`},
		} {
			res, err := wrapped(tc.tool).Call(ctx, json.RawMessage(tc.input), &actool.ToolContext{WorkingDir: taskDir})
			out := text(res)
			if err != nil {
				out += err.Error()
			}
			if strings.Contains(out, canary) {
				t.Fatalf("unconfined=%q %s %s: the server read through the worker's link: %q", unconfined, tc.tool, tc.input, out)
			}
			if !res.IsError && err == nil {
				t.Errorf("unconfined=%q %s %s: ran in the server process, want a refusal; got %q", unconfined, tc.tool, tc.input, out)
			} else if !strings.Contains(out, "without tool isolation") {
				t.Errorf("unconfined=%q %s: not the isolation refusal: %q", unconfined, tc.tool, out)
			}
		}
		if raw, _ := os.ReadFile(outside); string(raw) != canary {
			t.Fatalf("unconfined=%q: the server wrote through the worker's link: %q", unconfined, raw)
		}
	}
}

// Outside a task (no sandbox run info, e.g. a chat session) and outside required mode the
// behaviour is unchanged: without isolation the SDK tool runs in process.
func TestFileToolsWithoutTaskContextStillRunInProcess(t *testing.T) {
	restoreSandboxGlobals(t)
	dir := fixture(t)
	sandbox.Set(nil)
	for _, mode := range []string{sandbox.ModeRequired, sandbox.ModeOff} {
		SetSandboxExecutor(&SandboxExecutor{Mode: mode})
		t.Setenv(EnvFileToolsUnconfined, "1")
		res, err := wrapped("Read").Call(t.Context(), json.RawMessage(`{"file_path":"a.txt"}`), &actool.ToolContext{WorkingDir: dir})
		if err != nil || !strings.Contains(text(res), "beta needle") {
			t.Errorf("mode %s: %v %q", mode, err, text(res))
		}
	}
	// Not required mode, with a task context: unchanged as well.
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeOff})
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "42", TaskDir: dir})
	res, err := wrapped("Read").Call(ctx, json.RawMessage(`{"file_path":"a.txt"}`), &actool.ToolContext{WorkingDir: dir})
	if err != nil || !strings.Contains(text(res), "beta needle") {
		t.Errorf("off mode with a task: %v %q", err, text(res))
	}
}

// With tool isolation on, the switch keeps its documented meaning: unset, the helper is confined to
// the task directory; set to 1, the helper runs unconfined (still as the tool user, never in process).
func TestRequiredModeUnconfinedSwitchOnlyDropsTheHelperConfinement(t *testing.T) {
	restoreSandboxGlobals(t)
	e := newToolfsEnv(t, "confine")
	taskDir := fixture(t)
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "42", TaskDir: taskDir})
	for _, tc := range []struct{ env, want string }{
		{"", "confine=" + filepath.Clean(taskDir)},
		{"0", "confine=" + filepath.Clean(taskDir)},
		{"1", "confine="},
	} {
		t.Setenv(EnvFileToolsUnconfined, tc.env)
		res, err := wrapped("Read").Call(ctx, json.RawMessage(`{"file_path":"a.txt"}`), &actool.ToolContext{WorkingDir: taskDir})
		if err != nil || strings.TrimSpace(text(res)) != tc.want {
			t.Errorf("unconfined=%q: %v %q, want %q", tc.env, err, text(res), tc.want)
		}
	}
	if n := len(e.starts(t)); n != 3 {
		t.Errorf("helper starts %d, want 3 (every call through the helper)", n)
	}
}

func restoreSandboxGlobals(t *testing.T) {
	t.Helper()
	iso, ex := sandbox.Current(), CurrentSandboxExecutor()
	t.Cleanup(func() {
		sandbox.Set(iso)
		SetSandboxExecutor(ex)
	})
}
