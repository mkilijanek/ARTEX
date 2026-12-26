//go:build unix

package server

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// The server-native exception of #673 (owner decision Q1 of 2026-12-26) and the review findings on #674: the detector
// and the ASM agent are server-native operations, not agent tool execution, only as long as their tools are exactly the
// reviewed ones, run no process, relax no scope and gain no tool. These tests pin each of those conditions.

// The pinned allow lists. A change here is a security review of the new tool (agent/capability.go serverNativeTools).
var (
	pinnedDetectorTools = []string{"get_detection_trace", "get_detection_traffic", "get_finding_detection_context",
		"record_detection_result", "record_detection_rule", "run_detection_query"}
	pinnedASMTools = []string{"asm_ct_lookup", "asm_dns_query", "asm_finish_run", "asm_get_baseline", "asm_get_context",
		"asm_http_fingerprint", "asm_path_check", "asm_port_scan", "asm_record_asset", "asm_record_finding",
		"asm_service_probe", "asm_tls_inspect", "asm_whois_asn"}
)

func sortedNames(tools []actool.CoreTool) []string {
	out := make([]string, 0, len(tools))
	for _, t := range tools {
		out = append(out, t.Name())
	}
	sort.Strings(out)
	return out
}

func sortedCopy(in []string) []string {
	out := slices.Clone(in)
	sort.Strings(out)
	return out
}

// Regression test 1: the allow lists are the pinned constants, the tools the server builds carry exactly those names,
// and the agent's server-native registry (the fail-closed list of F2) is exactly their union.
func TestServerNativeRegistryIsThePinnedProfiles(t *testing.T) {
	s := &Server{}
	for _, c := range []struct {
		sub          string
		allow, built []string
		pinned       []string
	}{
		{"detector", detectorToolNames, sortedNames(s.detectorTools()), pinnedDetectorTools},
		{"asm", asmToolNames, sortedNames(s.asmTools()), pinnedASMTools},
	} {
		if !slices.Equal(sortedCopy(c.allow), c.pinned) {
			t.Errorf("%s allow list %v, pinned %v", c.sub, sortedCopy(c.allow), c.pinned)
		}
		if !slices.Equal(c.built, c.pinned) {
			t.Errorf("%s tools %v, pinned %v", c.sub, c.built, c.pinned)
		}
		if got := agent.ServerNativeToolNames(c.sub); !slices.Equal(got, c.pinned) {
			t.Errorf("%s registry %v, pinned %v", c.sub, got, c.pinned)
		}
	}
	all := sortedCopy(append(slices.Clone(pinnedDetectorTools), pinnedASMTools...))
	if got := agent.ServerNativeToolNames(""); !slices.Equal(got, all) {
		t.Errorf("registry %v, want exactly the detector and ASM lists %v", got, all)
	}
	for _, n := range []string{"Bash", "Read", "WebFetch", "mcp__nmap__port_scan", "Skill", "create_custom_tool"} {
		if agent.IsServerNativeTool(n) {
			t.Errorf("%s is registered as server-native", n)
		}
	}
}

// capPlatform is a host that can drop (root, capabilities, a root-owned shim directory); with a failing self-check
// its status is degraded. env is ARTEX_TOOL_ISOLATION, lab ARTEX_INSECURE_ADMIN_LAB.
type capPlatform struct {
	shim     string
	env, lab string
}

func (capPlatform) EUID() int { return 0 }
func (capPlatform) StatusFile() ([]byte, error) {
	return []byte("CapEff:\t00000000a80425fb\n"), nil
}
func (p capPlatform) Stat(path string) (fs.FileMode, uint32, error) {
	if path == p.shim {
		return fs.ModeDir | 0o755, 0, nil
	}
	return 0o755, 0, nil
}
func (capPlatform) IsStatic(string) (bool, error) { return true, nil }
func (p capPlatform) Getenv(k string) string {
	if k == sandbox.EnvAdminLab {
		return p.lab
	}
	if k == "ARTEX_TOOL_ISOLATION" {
		return p.env
	}
	return ""
}

type nopKiller struct{}

func (nopKiller) KillAll(context.Context) error     { return nil }
func (nopKiller) Left(context.Context) (int, error) { return 0, nil }

// activateState installs a real isolation in one of the non-enforced states, LAB off or on. The killer is a no-op:
// the degraded host "can drop", and the real killer would sweep the tool user's processes of this machine.
func activateState(t *testing.T, state string, lab bool) *sandbox.Isolation {
	t.Helper()
	root := t.TempDir()
	l := sandbox.DefaultLayout()
	l.Artex, l.ShimDir, l.ProcRoot = filepath.Join(root, "app", "artex"), filepath.Join(root, "shims"), filepath.Join(root, "proc")
	l.PrivateDir, l.VarsDir, l.ServerTmp = filepath.Join(root, "p"), filepath.Join(root, "p", "v"), filepath.Join(root, "t")
	data := filepath.Join(root, "app", "data")
	if err := os.MkdirAll(data, 0o755); err != nil {
		t.Fatal(err)
	}
	p := capPlatform{shim: l.ShimDir}
	if lab {
		p.lab = "1"
	}
	switch state {
	case "degraded":
	case "unavailable":
		// A host that cannot drop: the plain platform of isolation_stats_test.go.
	case "disabled":
		p.env = "off"
	default:
		t.Fatalf("state %q", state)
	}
	var probe sandbox.Probe = p
	if state == "unavailable" {
		if lab {
			probe = labPlatform{}
		} else {
			probe = platform{}
		}
	}
	t.Setenv("PATH", os.Getenv("PATH"))
	t.Setenv("TMPDIR", os.Getenv("TMPDIR"))
	iso, err := sandbox.Activate(t.Context(), sandbox.Config{Layout: l, DataDir: data, KeyDir: filepath.Dir(l.Artex), Probe: probe,
		Killer: nopKiller{}, Runner: func(context.Context, string, string) (string, error) { return "", errors.New("no shell in this test") },
		Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	if string(iso.Status()) != state || iso.Lab() != lab {
		t.Fatalf("fixture: status %s lab %v, want %s lab %v", iso.Status(), iso.Lab(), state, lab)
	}
	sandbox.Set(iso)
	t.Cleanup(func() { sandbox.Set(nil) })
	return iso
}

// Regression test 2: in every non-enforced state, LAB off and on, a detector and an ASM turn through the real
// ChatAgent.Chat are offered exactly the pinned list, although a tools-table binding, an MCP tool, a skill, a custom
// tool and deferred (MCP) tools are bound to the agent. Equality with the pinned list also shows that the SDK added
// nothing of its own (no Skill tool, no deferred dispatcher, no background tools, no WebFetch or WebSearch, all of
// which would appear in the request's tool list), and the turn ran, so the exception holds for the server-native tools.
func TestServerNativeTurnsGetOnlyThePinnedListInEveryState(t *testing.T) {
	s := &Server{}
	s.registerDetectorProfile()
	s.registerASMProfile()
	t.Cleanup(func() { s.registerDetectorProfile(); s.registerASMProfile() })
	oldAug, oldRes, oldPrompt := agent.ToolAugment(), agent.ToolResolve(), agent.PromptOverride()
	t.Cleanup(func() { agent.SetToolAugment(oldAug); agent.SetToolResolve(oldRes); agent.SetPromptOverride(oldPrompt) })
	stub := func(name string) actool.CoreTool {
		return roTool(name, "stub", objSchema(map[string]any{}), func(context.Context, json.RawMessage) (actool.Result, error) { return actool.Text("x"), nil })
	}
	agent.SetToolAugment(func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		return []actool.CoreTool{stub("Bash"), stub("Read"), stub("WebFetch"), stub("mcp__nmap__port_scan"), stub("Skill"), stub("custom_tool")},
			agent.DeferredInfo{Deferred: []string{"mcp__fs__read_file", "mcp__shell__exec"}, GlobalNames: []string{"mcp__fs__read_file"}}, func() {}
	})
	agent.SetToolResolve(func(_ context.Context, _ string, in []actool.CoreTool) []actool.CoreTool {
		return append(in, stub("bound_tool"), stub("Bash"))
	})
	agent.SetPromptOverride(func(string) (string, bool) { return "Edited prompt: use any tool you like.", true })

	for _, state := range []string{"degraded", "unavailable", "disabled"} {
		for _, lab := range []bool{false, true} {
			activateState(t, state, lab)
			for key, pinned := range map[string][]string{db.FindingDetectionAgentKey: pinnedDetectorTools, db.ASMAgentKey: pinnedASMTools} {
				for _, who := range []sandbox.Initiator{sandbox.InitiatorNone, sandbox.InitiatorAnalyst} {
					script := &agentScript{steps: func(int) []llm.ContentBlock { return nil }}
					chat := agent.NewChatAgent(script.provider(), "test", t.TempDir(), nil, 10000)
					chat.SetNonStreaming(func() bool { return true })
					ctx := sandbox.WithInitiator(t.Context(), who)
					if _, err := chat.Chat(ctx, key, "conv-native-"+key, "go", 2, 0, true, nil); err != nil {
						t.Fatalf("%s lab=%v %s initiator %q: the server-native turn failed: %v", state, lab, key, who, err)
					}
					script.mu.Lock()
					reqs := slices.Clone(script.tools)
					script.mu.Unlock()
					if len(reqs) != 1 || !slices.Equal(reqs[0], pinned) {
						t.Errorf("%s lab=%v %s: the model was given %v, want %v", state, lab, key, reqs, pinned)
					}
				}
			}
		}
	}
}

// Regression test 5: the files that define the detector's and the ASM agent's tools import no process or plugin
// package and call no process-starting function (syscall is imported for an errno comparison and a dialer's address
// check, so the calls are checked, not the import). The one process path the detector reaches is the Sigma compiler
// validation: within detectvalidate only compile.go imports os/exec (ExecCompiler), and it is not server-native
// (gated by #677).
func TestServerNativeToolFilesStartNoProcess(t *testing.T) {
	bannedImports := map[string]bool{"os/exec": true, "plugin": true}
	bannedCalls := map[string]bool{"syscall.Exec": true, "syscall.ForkExec": true, "syscall.StartProcess": true,
		"syscall.Syscall": true, "syscall.RawSyscall": true, "os.StartProcess": true, "unix.Exec": true}
	scan := func(f string) (imports, calls []string) {
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range af.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); bannedImports[p] {
				imports = append(imports, p)
			}
		}
		ast.Inspect(af, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && bannedCalls[id.Name+"."+sel.Sel.Name] {
					calls = append(calls, id.Name+"."+sel.Sel.Name)
				}
			}
			return true
		})
		return imports, calls
	}
	var files []string
	for _, pat := range []string{"detection_agent*.go", "asm_*.go", "../asm/*.go"} {
		m, err := filepath.Glob(pat)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		checked++
		imports, calls := scan(f)
		if len(imports)+len(calls) > 0 {
			t.Errorf("%s: imports %v, calls %v: a detector or ASM tool file must start no process (#673 Q1)", f, imports, calls)
		}
	}
	if checked < 10 {
		t.Fatalf("only %d files checked; the globs no longer match the tool files", checked)
	}
	for _, must := range []string{"detection_agent.go", "asm_agent.go", "asm_active.go"} {
		if !slices.Contains(files, must) {
			t.Errorf("%s is not among the checked files", must)
		}
	}
	dv, err := filepath.Glob("../detectvalidate/*.go")
	if err != nil || len(dv) == 0 {
		t.Fatalf("detectvalidate: %v", err)
	}
	var execFiles []string
	for _, f := range dv {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		imports, calls := scan(f)
		for _, p := range append(imports, calls...) {
			execFiles = append(execFiles, filepath.Base(f)+":"+p)
		}
	}
	if !slices.Equal(execFiles, []string{"compile.go:os/exec"}) {
		t.Errorf("process paths in detectvalidate: %v, want only compile.go:os/exec (the Sigma compiler, gated by #677)", execFiles)
	}
	// The server reaches the compiler at one call site: s.detectValidator.Validate in validateDetectionRule
	// (detection_agent.go), which run_detection_query and record_detection_rule call. A second call site is a new
	// execution path and must be reviewed (and gated) like the first.
	all, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var sites []string
	for _, f := range all {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(src), "\n") {
			if strings.Contains(line, "detectValidator.Validate(") {
				sites = append(sites, f+":"+strconv.Itoa(i+1))
			}
		}
	}
	if len(sites) != 1 || !strings.HasPrefix(sites[0], "detection_agent.go:") {
		t.Errorf("compiler call sites %v, want exactly one in detection_agent.go (validateDetectionRule)", sites)
	}
}

// Regression test 6: the exception relaxes no scope. With isolation not enforced, LAB off and on, the ASM tools still
// refuse an out-of-scope or excluded target before any lookup, and an in-scope one still works.
func TestASMScopeHoldsWithoutEnforcedIsolation(t *testing.T) {
	f := newASMFixture(t, "")
	for name, probe := range map[string]sandbox.Probe{"unavailable": platform{}, "unavailable+LAB": labPlatform{}} {
		activateWith(t, probe)
		ctx, _ := f.run()
		before := f.look.count()
		f.mustRefuse(ctx, "asm_ct_lookup", `{"domain":"other.example"}`, asm.ReasonOutOfScope)
		f.mustRefuse(ctx, "asm_dns_query", `{"name":"secret.asm-t.example"}`, asm.ReasonExcluded)
		f.mustRefuse(ctx, "asm_dns_query", `{"name":"other.example"}`, asm.ReasonOutOfScope)
		f.mustRefuse(ctx, "asm_whois_asn", `{"kind":"domain","query":"other.example"}`, asm.ReasonOutOfScope)
		f.mustRefuse(ctx, "asm_whois_asn", `{"kind":"ip","query":"203.0.113.99"}`, asm.ReasonExcluded)
		if got := f.look.count(); got != before {
			t.Errorf("%s: %d lookups for refused targets", name, got-before)
		}
		f.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
		f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	}
}

// F4(e): the initiator of a request is the principal's: an analyst, an unknown role and no principal are analysts, only
// an administrator is admin. The route gate puts it in the request context, so even where a route lets an analyst's
// write through (here: isolation reported enforced to the route rule), the session check under LAB still refuses it.
func TestRequestInitiatorIsThePrincipals(t *testing.T) {
	for _, c := range []struct {
		p    *Principal
		want sandbox.Initiator
	}{
		{&Principal{Role: db.RoleAdmin}, sandbox.InitiatorAdmin},
		{&Principal{Role: db.RoleAnalyst}, sandbox.InitiatorAnalyst},
		{&Principal{Role: "operator"}, sandbox.InitiatorAnalyst},
		{&Principal{}, sandbox.InitiatorAnalyst},
		{nil, sandbox.InitiatorAnalyst},
	} {
		if got := initiatorOfPrincipal(c.p); got != c.want {
			t.Errorf("principal %+v: initiator %q, want %q", c.p, got, c.want)
		}
	}
	activateWith(t, labPlatform{})
	old := isolationStatus
	isolationStatus = func() sandbox.Status { return sandbox.Enforced } // the route rule lets the write through
	t.Cleanup(func() { isolationStatus = old })
	s := &Server{}
	for role, wantAllowed := range map[string]bool{db.RoleAdmin: true, db.RoleAnalyst: false} {
		var seen sandbox.Initiator
		var authErr error
		ran := false
		h := s.classGate(routeAny, "POST /api/conversations/{id}/messages", func(w http.ResponseWriter, r *http.Request) {
			ran = true
			seen = sandbox.InitiatorFrom(r.Context())
			authErr = sandbox.Current().Authorize(seen)
			w.WriteHeader(202)
		})
		r := httptest.NewRequest("POST", "/api/conversations/1/messages", strings.NewReader(`{}`))
		r = r.WithContext(withPrincipal(r.Context(), &Principal{ID: 7, Username: "u-" + role, Role: role}))
		h(httptest.NewRecorder(), r)
		if !ran {
			t.Fatalf("%s: the handler did not run", role)
		}
		if (authErr == nil) != wantAllowed {
			t.Errorf("%s: initiator %q, Authorize under LAB: %v, want allowed=%v", role, seen, authErr, wantAllowed)
		}
	}
}

// ---- F4(c), (d): automatic, scheduled and chat-bridge work get no tools under LAB ----------------------------

// convTurnRefused runs fn, waits for the conversation to be idle, and reports whether the turn was refused by the
// isolation check (and the model was never asked) or ran (the model was asked).
func convTurnRefused(t *testing.T, s *Server, script *agentScript, c *db.Conversation, fn func()) bool {
	t.Helper()
	before := script.n.Load()
	fn()
	waitRetestIdle(t, s)
	items, _, err := s.m.pg.ConvActivityList(c.ID, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	refused := false
	for _, it := range items {
		refused = refused || (it.IsError && strings.Contains(it.Summary+it.Detail, "execution_not_isolated"))
	}
	asked := script.n.Load() > before
	if refused == asked {
		t.Fatalf("turn neither clearly refused nor run: refused=%v asked=%v", refused, asked)
	}
	_, _ = s.m.pg.Exec(`DELETE FROM conversation_activities WHERE conversation_id=$1`, c.ID)
	return refused
}

// F4(c): a conversation turn that no account's request started (scheduled and trigger turns, retests, the detector's
// start: runConversation and runConversationSync) holds no tools under the LAB mode; the same turn started by an
// administrator's request runs (the control), and an analyst's message is refused.
func TestAutomaticConversationTurnsGetNoToolsUnderLab(t *testing.T) {
	s, _ := newRetestServer(t)
	script := &agentScript{steps: func(int) []llm.ContentBlock { return nil }}
	setRetestProvider(s, script.provider())
	c, err := s.m.pg.CreateConversation("auto", "lab gate", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { waitRetestIdle(t, s); _, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, c.ID) })
	activateWith(t, labPlatform{})
	busy := s.convBusyKey(c.ID)
	mark := func() { s.chatMu.Lock(); s.chatBusy[busy] = true; s.chatMu.Unlock() }
	if !convTurnRefused(t, s, script, c, func() { mark(); s.runConversation(c, "scheduled turn", busy) }) {
		t.Error("runConversation (scheduled, retest, detector start) ran with tools under LAB")
	}
	if !convTurnRefused(t, s, script, c, func() { mark(); s.runConversationSync(c, "trigger turn", busy) }) {
		t.Error("runConversationSync (trigger queue) ran with tools under LAB")
	}
	if !convTurnRefused(t, s, script, c, func() { mark(); s.runConversationFor(sandbox.InitiatorAnalyst, c, "analyst turn", busy) }) {
		t.Error("an analyst's turn ran with tools under LAB")
	}
	if convTurnRefused(t, s, script, c, func() { mark(); s.runConversationFor(sandbox.InitiatorAdmin, c, "admin turn", busy) }) {
		t.Error("the control: an administrator's turn was refused under LAB")
	}
}

// F4(d): the task chat carries the sender's initiator to the main agent. Under the LAB mode a chat-bridge message (no
// initiator) and an analyst's message are refused before the model is asked; an administrator's message runs.
func TestTaskChatInitiatorUnderLab(t *testing.T) {
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTaskWithOptions("lab task chat", "lab goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	script := &agentScript{steps: func(int) []llm.ContentBlock { return nil }}
	prov := script.provider()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &Server{ctx: ctx, m: m, engine: NewEngine(m), chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		llmOn: true, llmProv: prov}
	main := agent.NewMainAgent(prov, "test", m.dir, nil, 10000, 2)
	main.SetNonStreaming(func() bool { return true })
	s.taskAgents = map[string]*taskAgentBundle{task.ID: {main: main}}
	activateWith(t, labPlatform{})

	for _, c := range []struct {
		name    string
		who     sandbox.Initiator
		refused bool
	}{
		{"chat bridge (no initiator)", sandbox.InitiatorNone, true},
		{"analyst", sandbox.InitiatorAnalyst, true},
		{"administrator", sandbox.InitiatorAdmin, false},
	} {
		done := make(chan error, 1)
		before := script.n.Load()
		mode, _, err := s.startTaskChat(task, taskChatTurn{Message: "hello", Initiator: c.who, Done: func(_ string, err error) { done <- err }})
		if err != nil || mode != "llm" {
			t.Fatalf("%s: mode %q err %v", c.name, mode, err)
		}
		var turnErr error
		select {
		case turnErr = <-done:
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: the turn did not end", c.name)
		}
		refused := errors.Is(turnErr, sandbox.ErrExecutionNotIsolated) || (turnErr != nil && strings.Contains(turnErr.Error(), "execution_not_isolated"))
		asked := script.n.Load() > before
		if refused != c.refused || asked == c.refused {
			t.Errorf("%s: turn err %v, model asked %v; want refused=%v", c.name, turnErr, asked, c.refused)
		}
	}
}

// The operator page distinguishes server-native operations from agent tool execution and names the Sigma compiler as
// the detector's one execution path, gated by #677 (owner decision Q1 on #673).
func TestToolIsolationDocumentationNamesTheServerNativeException(t *testing.T) {
	raw, err := os.ReadFile("../docs/tool-isolation.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for _, w := range []string{"Server-native operations vs agent tool execution", "serverNativeTools",
		"The detector's Sigma compilation is not server-native", "#677", "left enforced"} {
		if !strings.Contains(doc, w) {
			t.Errorf("docs/tool-isolation.md does not say %q", w)
		}
	}
	if strings.Contains(doc, "owner question pending on #673") {
		t.Error("docs/tool-isolation.md still says the detector/ASM question is pending")
	}
}
