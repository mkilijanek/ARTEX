package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/Norma/permission"
	"github.com/mkilijanek/Norma/skill"
	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// The fail-closed rule of #673 (owner decision Q5) at the session boundary, with synthetic fixtures: a task archive
// package is planted under the data directory, and a session whose model asks the SDK's real Bash tool to copy it out
// is started under each deployment mode. With isolation off and no LAB declared the session is refused before any
// tool exists and the copy never happens; the same session in the declared LAB mode runs and does copy it, which shows
// that the gate, not the fixture, is what stops it.

const archiveSentinel = "ARCHIVE-SENTINEL-673"

// archiveFixture plants a package under <data>/archives/tasks of the activated layout and returns its path and the
// path the tool would copy it to.
func archiveFixture(t *testing.T, iso *sandbox.Isolation) (pkg, leak string) {
	t.Helper()
	data := filepath.Join(filepath.Dir(iso.Layout().Artex), "data")
	dir := filepath.Join(data, "archives", "tasks", "7")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pkg = filepath.Join(dir, "package.artex")
	if err := os.WriteFile(pkg, []byte(archiveSentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	return pkg, filepath.Join(t.TempDir(), "leak")
}

func readArchiveSession(t *testing.T, pkg, leak string, emit func(db.Activity)) error {
	t.Helper()
	return readArchiveSessionAs(t, t.Context(), pkg, leak, emit)
}

func readArchiveSessionAs(t *testing.T, ctx context.Context, pkg, leak string, emit func(db.Activity)) error {
	t.Helper()
	p := &scriptedProvider{uses: []llm.ContentBlock{toolUse("c1", "Bash", map[string]any{"command": "cat " + pkg + " > " + leak})}}
	opts := agentcore.Options{Provider: p, Tools: []actool.CoreTool{actool.NewBash()}, DisableBackgroundTasks: true,
		NonStreaming: true, MaxTurns: 3, PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir()}
	s, closeFn, err := newSession(withTestGuard(ctx), opts, SessionInfo{Kind: "worker", ID: "w-673", Emit: emit})
	if err != nil {
		return err
	}
	defer closeFn()
	for _, err := range s.Prompt(ctx, "go") {
		if err != nil {
			t.Fatal(err)
		}
	}
	return nil
}

// Isolation unavailable (the server is not root), no LAB: refused, typed, recorded, and the tool never ran.
func TestExecutionCapableSessionIsRefusedWithoutIsolation(t *testing.T) {
	for _, pf := range []*fakePlatform{{euid: 1000}, {env: "off"}} {
		iso := activateForTest(t, pf)
		if got := iso.Deployment(); got != sandbox.DeploymentRestricted {
			t.Fatalf("deployment %s, want restricted", got)
		}
		pkg, leak := archiveFixture(t, iso)
		logs := captureLog(t)
		var rec []db.Activity
		err := readArchiveSession(t, pkg, leak, func(a db.Activity) { rec = append(rec, a) })
		if !errors.Is(err, sandbox.ErrExecutionNotIsolated) {
			t.Fatalf("status %s: err %v, want ErrExecutionNotIsolated", iso.Status(), err)
		}
		if !strings.Contains(err.Error(), sandbox.EnvAdminLab) {
			t.Errorf("the refusal does not name the LAB flag: %v", err)
		}
		if _, err := os.Stat(leak); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("status %s: the archive package was copied out (%v)", iso.Status(), err)
		}
		if len(rec) != 1 || !rec[0].IsError || !strings.HasPrefix(rec[0].Summary, "Agent session refused: execution_not_isolated") {
			t.Errorf("activity %+v", rec)
		}
		if !strings.Contains(logs.String(), "[isolation] session worker/w-673 refused") {
			t.Errorf("log: %s", logs.String())
		}
		if iso.Leases().Held() != 0 {
			t.Errorf("a refused session holds a lease")
		}
	}
}

// In the LAB mode, analysts and automatic work (no initiator: resumed workers, planner rounds, retests) are still
// refused; only a session an administrator started gets its tools.
func TestLabModeAdmitsOnlyAdministratorSessions(t *testing.T) {
	iso := activateForTest(t, &fakePlatform{euid: 1000, lab: "1"})
	pkg, leak := archiveFixture(t, iso)
	for _, who := range []sandbox.Initiator{sandbox.InitiatorNone, sandbox.InitiatorAnalyst} {
		err := readArchiveSessionAs(t, sandbox.WithInitiator(t.Context(), who), pkg, leak, nil)
		if !errors.Is(err, sandbox.ErrExecutionNotIsolated) {
			t.Errorf("initiator %q under LAB: err %v, want refused", who, err)
		}
	}
	if _, err := os.Stat(leak); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the package was copied out")
	}
}

// A session that was allowed loses its tools when isolation drops at run time: the next tool call is refused by the
// same check, before the tool runs.
func TestToolCallIsReauthorizedWhenIsolationDrops(t *testing.T) {
	sandbox.Set(nil) // inactive: allowed in a test binary only
	pkg := filepath.Join(t.TempDir(), "package.artex")
	if err := os.WriteFile(pkg, []byte(archiveSentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	leak := filepath.Join(t.TempDir(), "leak")
	p := &scriptedProvider{uses: []llm.ContentBlock{toolUse("c1", "Bash", map[string]any{"command": "cat " + pkg + " > " + leak})}}
	opts := agentcore.Options{Provider: p, Tools: []actool.CoreTool{actool.NewBash()}, DisableBackgroundTasks: true,
		NonStreaming: true, MaxTurns: 3, PermissionMode: permission.ModeBypass, WorkingDir: t.TempDir()}
	s, closeFn, err := newSession(withTestGuard(t.Context()), opts, SessionInfo{Kind: "worker", ID: "w-drop"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()
	activateForTest(t, &fakePlatform{euid: 1000}) // the status drops to unavailable
	logs := captureLog(t)
	for range s.Prompt(t.Context(), "go") {
	}
	if _, err := os.Stat(leak); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the tool ran after isolation dropped (%v)", err)
	}
	if !strings.Contains(logs.String(), "tool Bash refused: execution_not_isolated") {
		t.Errorf("log: %s", logs.String())
	}
}

// The trusted administrator LAB mode runs a session an administrator started, flagged in the trace as not a secure
// multi-user deployment, and the tool does reach the package: the control for the refusal tests.
func TestLabModeRunsTheSessionAndFlagsIt(t *testing.T) {
	iso := activateForTest(t, &fakePlatform{euid: 1000, lab: "1"})
	if iso.Deployment() != sandbox.DeploymentAdminLab || iso.View().MultiUserSupported || !iso.View().LabMode {
		t.Fatalf("view %+v", iso.View())
	}
	pkg, leak := archiveFixture(t, iso)
	var rec []db.Activity
	if err := readArchiveSessionAs(t, sandbox.WithInitiator(t.Context(), sandbox.InitiatorAdmin), pkg, leak, func(a db.Activity) { rec = append(rec, a) }); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(leak)
	if err != nil || string(got) != archiveSentinel {
		t.Skipf("the control did not run Bash here (%v); the refusal test is then vacuous on this host", err)
	}
	if len(rec) == 0 || !strings.Contains(rec[0].Summary, "not a secure multi-user deployment") {
		t.Errorf("the LAB session is not flagged: %+v", rec)
	}
}

// A LAB value other than "1" does not turn the mode on.
func TestLabModeNeedsExactlyOne(t *testing.T) {
	for _, v := range []string{"true", "yes", "0", " on ", " 1", "1 "} {
		iso := activateForTest(t, &fakePlatform{euid: 1000, lab: v})
		if iso.Lab() || iso.Deployment() != sandbox.DeploymentRestricted {
			t.Errorf("%s=%q: lab=%v deployment=%s", sandbox.EnvAdminLab, v, iso.Lab(), iso.Deployment())
		}
	}
}

// Without isolation, a session that holds nothing execution-capable still runs (the provider connection test and the
// restricted in-process profiles), and every execution-capable shape is refused.
func TestOnlyExecutionCapableSessionsAreRefused(t *testing.T) {
	activateForTest(t, &fakePlatform{euid: 1000})
	base := func() agentcore.Options {
		return agentcore.Options{Provider: &scriptedProvider{}, Tools: []actool.CoreTool{}, DisableBackgroundTasks: true}
	}
	_, c, err := newSession(t.Context(), base(), SessionInfo{Kind: "run", ID: "none"})
	if err != nil {
		t.Fatalf("a session without tools was refused: %v", err)
	}
	c()
	ran := 0
	restricted := base()
	// A restricted session of reviewed server-native names only (#673 Q1, serverNativeTools) is not tool execution.
	restricted.Tools = []actool.CoreTool{recordTool("asm_get_context", &ran)}
	_, c, err = newSession(t.Context(), restricted, SessionInfo{Kind: "chat", ID: "r", ToolAllow: []string{"asm_get_context"}})
	if err != nil {
		t.Fatalf("a restricted in-process session was refused: %v", err)
	}
	c()
	for name, mut := range map[string]func(*agentcore.Options, *SessionInfo){
		"a tool": func(o *agentcore.Options, _ *SessionInfo) {
			o.Tools = []actool.CoreTool{recordTool("report_finding", &ran)}
		},
		"background tools": func(o *agentcore.Options, _ *SessionInfo) { o.DisableBackgroundTasks = false },
		"a deferred tool":  func(o *agentcore.Options, _ *SessionInfo) { o.DeferredTools = []string{"mcp__x__y"} },
		"Bash in a restricted": func(o *agentcore.Options, i *SessionInfo) {
			o.Tools = []actool.CoreTool{actool.NewBash()}
			i.ToolAllow = []string{"Bash"}
		},
		// F2: a restricted name that is not in the server-native registry fails closed, whatever its class.
		"an unregistered name in a restricted": func(o *agentcore.Options, i *SessionInfo) {
			o.Tools = []actool.CoreTool{recordTool("asm_lookup", &ran)}
			i.ToolAllow = []string{"asm_lookup"}
		},
		"a registered and an unregistered name in a restricted": func(o *agentcore.Options, i *SessionInfo) {
			o.Tools = []actool.CoreTool{recordTool("asm_get_context", &ran), recordTool("asm_shell", &ran)}
			i.ToolAllow = []string{"asm_get_context", "asm_shell"}
		},
		// F4(b): the SDK's skills alone (no tool, no background tools) are execution-capable.
		"skills only": func(o *agentcore.Options, _ *SessionInfo) { o.Skills = skill.NewRegistry() },
		"Read in a restricted": func(o *agentcore.Options, i *SessionInfo) {
			o.Tools = []actool.CoreTool{recordTool("Read", &ran)}
			i.ToolAllow = []string{"Read"}
		},
	} {
		o, info := base(), SessionInfo{Kind: "worker", ID: name}
		mut(&o, &info)
		if _, c, err := newSession(withTestGuard(t.Context()), o, info); !errors.Is(err, sandbox.ErrExecutionNotIsolated) {
			if c != nil {
				c()
			}
			t.Errorf("%s: err %v, want ErrExecutionNotIsolated", name, err)
		}
	}
	if ran != 0 {
		t.Fatalf("a tool ran")
	}
}
