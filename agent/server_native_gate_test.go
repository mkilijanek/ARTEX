package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/Norma/permission"
	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/sandbox"
)

// The server-native exception of #673 (owner decision Q1 of 2026-12-26) and the review findings F2, F4(a) on #674.

// countingKiller counts the forced sweeps of the tool processes.
type countingKiller struct{ kills chan struct{} }

func (k *countingKiller) KillAll(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	k.kills <- struct{}{}
	return nil
}
func (k *countingKiller) Left(context.Context) (int, error) { return 0, nil }

func drainKills(k *countingKiller) {
	for {
		select {
		case <-k.kills:
		case <-time.After(300 * time.Millisecond):
			return
		}
	}
}

// F4(a): a tool call refused because isolation dropped ends the tool processes through the hook itself. The session is
// built while isolation counts as enforced (a test binary, never activated); then a drop-capable host with a failing
// self-check (degraded, no LAB) is activated: a fresh activation, not a status transition, so the transition sweep of
// F3 does not run and only PreToolUse can call EndToolProcesses.
func TestRefusedToolCallEndsToolProcesses(t *testing.T) {
	sandbox.Set(nil)
	pkg := filepath.Join(t.TempDir(), "package.artex")
	if err := os.WriteFile(pkg, []byte(archiveSentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	leak := filepath.Join(t.TempDir(), "leak")
	p := &scriptedProvider{uses: []llm.ContentBlock{toolUse("c1", "Bash", map[string]any{"command": "cat " + pkg + " > " + leak})}}
	opts := agentcore.Options{Provider: p, Tools: []actool.CoreTool{actool.NewBash()}, DisableBackgroundTasks: true,
		NonStreaming: true, MaxTurns: 3, PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir()}
	s, closeFn, err := newSession(withTestGuard(t.Context()), opts, SessionInfo{Kind: "worker", ID: "w-sweep"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	k := &countingKiller{kills: make(chan struct{}, 16)}
	iso := activateWithKiller(t, &fakePlatform{}, k)
	if iso.Status() != sandbox.Degraded || iso.Lab() || !iso.On() {
		t.Fatalf("fixture: status %s lab %v on %v", iso.Status(), iso.Lab(), iso.On())
	}
	drainKills(k) // the start-up sweep of Activate
	for range s.Prompt(t.Context(), "go") {
	}
	if _, err := os.Stat(leak); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the tool ran after isolation dropped (%v)", err)
	}
	select {
	case <-k.kills:
	case <-time.After(5 * time.Second):
		t.Fatal("the refused tool call did not end the tool processes")
	}
}

// isolationStates are the activated states of the matrix, LAB off and on, plus a test binary's never-activated state
// (which counts as enforced). The degraded host can drop, so its tool processes would be swept; its killer is a no-op.
func isolationStates() map[string]*fakePlatform {
	return map[string]*fakePlatform{
		"degraded":        {},
		"degraded+LAB":    {lab: "1"},
		"unavailable":     {euid: 1000},
		"unavailable+LAB": {euid: 1000, lab: "1"},
		"disabled":        {env: "off"},
		"disabled+LAB":    {env: "off", lab: "1"},
	}
}

func stubTools(names []string, ran *int) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(names))
	for _, n := range names {
		out = append(out, recordTool(n, ran))
	}
	return out
}

// Regression test 1 (agent side) and 3: the detector's and the ASM agent's tool lists are the registry's; a session
// holding only them is not execution-capable (the exception), any name outside the registry makes it so; and a call of
// Bash, Read, Write or an MCP tool name in such a session is refused in PreToolUse, by any initiator, in every
// isolation state, while the profile's own tools are not.
func TestServerNativeSessionsRefuseEveryOtherTool(t *testing.T) {
	if got := len(ServerNativeToolNames("detector")); got != 6 {
		t.Fatalf("detector registry: %d names", got)
	}
	if got := len(ServerNativeToolNames("asm")); got != 13 {
		t.Fatalf("ASM registry: %d names", got)
	}
	if got := len(ServerNativeToolNames("")); got != 19 {
		t.Fatalf("registry: %d names", got)
	}
	for _, n := range []string{"Bash", "Read", "Write", "Edit", "WebFetch", "Skill", "mcp__nmap__port_scan", "shell_open", "Monitor", "create_custom_tool", "asm_lookup", ""} {
		if IsServerNativeTool(n) {
			t.Errorf("%q is in the server-native registry", n)
		}
	}
	forbidden := []string{"Bash", "Read", "Write", "Edit", "Glob", "WebFetch", "Monitor", "TaskOutput", "shell_open", "Skill",
		"ExecuteExtraTool", "mcp__nmap__port_scan", "mcp__fs__read_file", "custom_tool", "create_mcp"}

	states := isolationStates()
	states["never activated (test binary)"] = nil
	for state, pf := range states {
		if pf == nil {
			sandbox.Set(nil)
		} else {
			activateForTest(t, pf)
		}
		for _, sub := range []string{"detector", "asm"} {
			allow := ServerNativeToolNames(sub)
			ran := 0
			opts := agentcore.Options{Provider: &scriptedProvider{}, Tools: stubTools(allow, &ran), DisableBackgroundTasks: true}
			info := SessionInfo{Kind: "chat", ID: sub, ToolAllow: allow}
			if executionCapable(opts, info) {
				t.Fatalf("%s: the %s profile counts as execution-capable", state, sub)
			}
			for _, who := range []sandbox.Initiator{sandbox.InitiatorNone, sandbox.InitiatorAnalyst, sandbox.InitiatorAdmin} {
				_, closeFn, err := newSession(sandbox.WithInitiator(t.Context(), who), opts, info)
				if err != nil {
					t.Fatalf("%s %s initiator %q: the server-native session was refused: %v", state, sub, who, err)
				}
				closeFn()
				h := newGuardHooks(nil, SessionInfo{Kind: "chat", ID: sub, ToolAllow: allow, initiator: who})
				for _, n := range forbidden {
					if deny, reason, _ := h.PreToolUse(t.Context(), n, []byte(`{}`)); !deny || reason == "" {
						t.Errorf("%s %s initiator %q: a call of %s was not refused", state, sub, who, n)
					}
				}
				for _, n := range allow {
					if deny, reason, _ := h.PreToolUse(t.Context(), n, []byte(`{}`)); deny {
						t.Errorf("%s %s: the profile's own %s was refused: %s", state, sub, n, reason)
					}
				}
			}
			if ran != 0 {
				t.Fatalf("a tool ran")
			}
			// F2: the same profile with one name outside the registry is execution-capable, and refused unless isolation
			// is enforced (only an administrator's session under LAB keeps it).
			extra := append(append([]string(nil), allow...), sub+"_exec")
			o2 := opts
			o2.Tools = stubTools(extra, &ran)
			i2 := SessionInfo{Kind: "chat", ID: sub + "-extra", ToolAllow: extra}
			if !executionCapable(o2, i2) {
				t.Fatalf("%s: a name outside the registry left the %s session ungated", state, sub)
			}
			_, closeFn, err := newSession(t.Context(), o2, i2)
			if refused := errors.Is(err, sandbox.ErrExecutionNotIsolated); refused != (pf != nil) {
				t.Errorf("%s %s: a profile with an unregistered name: err %v", state, sub, err)
			}
			if closeFn != nil {
				closeFn()
			}
		}
	}
}

// The refusal of a name outside the allow list holds through a real session, not only in the hook: a model that asks a
// server-native session for Bash gets a refusal and the shell never runs.
func TestServerNativeSessionModelCannotCallBash(t *testing.T) {
	activateForTest(t, &fakePlatform{euid: 1000, lab: "1"})
	pkg := filepath.Join(t.TempDir(), "package.artex")
	if err := os.WriteFile(pkg, []byte(archiveSentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	leak := filepath.Join(t.TempDir(), "leak")
	allow := ServerNativeToolNames("asm")
	ran := 0
	p := &scriptedProvider{uses: []llm.ContentBlock{toolUse("c1", "Bash", map[string]any{"command": "cat " + pkg + " > " + leak})}}
	opts := agentcore.Options{Provider: p, Tools: stubTools(allow, &ran), DisableBackgroundTasks: true,
		NonStreaming: true, MaxTurns: 3, PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir()}
	s, closeFn, err := newSession(sandbox.WithInitiator(t.Context(), sandbox.InitiatorAdmin), opts, SessionInfo{Kind: "chat", ID: "asm-bash", ToolAllow: allow})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	for range s.Prompt(t.Context(), "go") {
	}
	if _, err := os.Stat(leak); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Bash ran in a server-native session (%v)", err)
	}
	if ran != 0 {
		t.Fatalf("a profile tool ran: %d", ran)
	}
}
