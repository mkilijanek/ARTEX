package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"

	actool "github.com/mkilijanek/Norma/tool"

	"github.com/mkilijanek/artex/sandbox"
)

// Task scope in every sandbox mode (#794, owner decision of 2026-12-29).
//
// A run bound to a task (the task's own worker, planner and main agent runs, and every turn of a finding retest, which
// acts for the task that filed the finding) obeys three layers cumulatively: the global target rules, the task's
// target rules (TargetGuard) and the task's authorised scope (task_scope, the same EgressPolicy the runner's egress
// proxy enforces in ARTEX_SANDBOX=required mode). Switching the sandbox off, or the administrator LAB mode, bypasses
// none of them:
//
//   - in-process tools that reach a target (WebFetch, its redirects, the custom http tools) check the scope in the
//     server process: TargetGuard applies it with the target rules, on the same resolution, and dials only the
//     addresses both admit (offModeScope, sandbox.EgressPolicy.AllowedAddrs);
//   - tools that start a process on the server (Bash, command and script tools, the interactive shell, the SDK's
//     background tools, stdio MCP servers, and so every skill that runs through Bash) cannot be confined to a scope
//     there, so with ARTEX_SANDBOX=off a task-bound run is refused them: at session assembly and again before every
//     call (ProcessToolRefusal). In required mode they run in the task's worker behind its egress proxy, unchanged.
//
// Conversations bound to no task keep their own rules: the global target rules, no scope, every tool their profile
// permits.
//
// Remote MCP tools (sse, http transports) cannot be confined in any mode: a task-bound run is refused them in every
// mode, LAB included (RemoteMCPRefusal; owner decision option 1, a temporary restriction of v0.9.0m, follow-up #805).
//
// A tool that cannot enforce the scope is marked with its kind (ScopeUnenforceableTool, RemoteMCPTool); the session
// guard drops it from a task-bound session, the per-call hook refuses it by name, and the wrapper refuses it itself.
// Every refusal is written to the audit log (AuditScopeRefusal).

// ScopeTaskID returns the task whose authorisation binds the run of ctx: the run's own task, else the task a retest
// acts for (WithRulesTaskID). 0 means the run is bound to no task.
func ScopeTaskID(ctx context.Context) int64 {
	if id := RunInfoFrom(ctx).TaskID; id > 0 {
		return id
	}
	return RulesTaskIDFrom(ctx)
}

// TaskScopeLoader returns the authorised scope of a task: the domains and CIDRs its egress may reach (the operator- and
// goal-approved task_scope rows plus its allow rules). An error leaves the scope unresolved: nothing is allowed.
type TaskScopeLoader func(ctx context.Context, taskID int64) (domains, cidrs []string, err error)

var activeTaskScopeLoader atomic.Pointer[TaskScopeLoader]

// SetTaskScopeLoader installs (nil clears) the loader of task scopes. Without one a task-bound run outside required
// mode reaches no destination (fail closed).
func SetTaskScopeLoader(fn TaskScopeLoader) {
	if fn == nil {
		activeTaskScopeLoader.Store(nil)
		return
	}
	activeTaskScopeLoader.Store(&fn)
}

// offModeScope returns the authorised scope a task-bound run obeys outside ARTEX_SANDBOX=required mode, and whether
// one applies. TargetGuard applies it to every URL and redirect hop and to the addresses it dials (WebFetch, the
// custom http tools). In required mode it returns none: the sandbox layers apply the same task_scope there. A run
// bound to no task has none. A missing loader or an unresolved scope allows nothing.
func offModeScope(ctx context.Context) (*sandbox.EgressPolicy, bool) {
	if SandboxRequired() {
		return nil, false
	}
	tid := ScopeTaskID(ctx)
	if tid <= 0 {
		return nil, false
	}
	name := strconv.FormatInt(tid, 10)
	denyAll := func(why error) (*sandbox.EgressPolicy, bool) {
		log.Printf("[task-scope] task %d: %v; egress denied until it resolves", tid, why)
		pol, _ := sandbox.NewEgressPolicy(name, nil, nil, nil)
		return pol, true
	}
	lp := activeTaskScopeLoader.Load()
	if lp == nil {
		return denyAll(fmt.Errorf("no task scope loader"))
	}
	domains, cidrs, err := (*lp)(ctx, tid)
	if err != nil {
		return denyAll(err)
	}
	pol, err := sandbox.NewEgressPolicy(name, domains, cidrs, nil)
	if err != nil {
		return denyAll(err)
	}
	return pol, true
}

// ProcessToolRefusal returns why a tool that starts a process on the server may not run for ctx, or "" when it may.
// It refuses only outside required mode and only for a task-bound run.
func ProcessToolRefusal(ctx context.Context, tool string) string {
	if SandboxRequired() || ScopeTaskID(ctx) <= 0 {
		return ""
	}
	return fmt.Sprintf("Error: %s refused: with ARTEX_SANDBOX=off it would run on the ARTEX server, where the task's authorised scope (task_scope) cannot be enforced, so task runs and retests may not use it (the administrator LAB mode does not change this). WebFetch and http tools still work within the task's scope; run the server with ARTEX_SANDBOX=required to use %s in the task's sandbox.", tool, tool)
}

// processToolClass reports the tool classes that always start a process on the server outside required mode.
func processToolClass(name string) bool {
	switch ToolClassOf(name) {
	case ClassShell, ClassBackground, ClassInteractive:
		return true
	}
	return false
}

// RemoteMCPRefusal returns why a remote MCP tool (sse, http transport) may not run for ctx, or "" when it may. The
// remote server makes its connections itself, so ARTEX cannot confine them to a task's scope in any mode: a task-bound
// run is refused every remote MCP tool, whatever ARTEX_SANDBOX says and with or without the LAB mode (owner decision
// of 2026-12-29 on #794, option 1: a deliberate, temporary restriction of v0.9.0m; follow-up #805). A conversation
// bound to no task keeps them.
func RemoteMCPRefusal(ctx context.Context, tool string) string {
	if ScopeTaskID(ctx) <= 0 {
		return ""
	}
	return fmt.Sprintf("Error: %s refused: remote MCP tools are disabled for task runs and retests in ARTEX v0.9.0m, because the remote server makes its own connections and the task's authorised scope (task_scope) cannot be enforced on them, in any sandbox mode. The MCP server's configuration is unchanged and it stays available to conversations that belong to no task.", tool)
}

// Kinds of tools the task scope cannot confine.
const (
	scopeKindProcess   = "process"    // runs a process on the server: refused to task-bound runs outside required mode
	scopeKindRemoteMCP = "remote-mcp" // a remote MCP tool: refused to task-bound runs in every mode
)

// scopeRefusal returns why a tool of kind may not run for ctx, or "".
func scopeRefusal(ctx context.Context, kind, tool string) string {
	switch kind {
	case scopeKindProcess:
		return ProcessToolRefusal(ctx, tool)
	case scopeKindRemoteMCP:
		return RemoteMCPRefusal(ctx, tool)
	}
	return ""
}

// AuditScopeRefusal writes the audit line of a tool the task scope refused to a task-bound run: the stage (session
// assembly, a call, an MCP server not started), the kind, the tool or server, the task, whether the run is the task's
// own or a retest, and the sandbox mode. It carries no input or output of the tool.
func AuditScopeRefusal(ctx context.Context, stage, kind, name string) {
	run := "task"
	if RunInfoFrom(ctx).TaskID <= 0 {
		run = "retest"
	}
	mode := "off"
	if SandboxRequired() {
		mode = "required"
	}
	log.Printf("[audit] scope-refusal stage=%s kind=%s tool=%s task=%d run=%s session=%s sandbox=%s",
		auditSafe(stage), auditSafe(kind), auditSafe(name), ScopeTaskID(ctx), run, auditSafe(RunInfoFrom(ctx).SessionID), mode)
	// A task's own run also records the refusal in the task's audit of blocked calls (GET /api/audit?task=). A retest
	// is a conversation with no task guard of its own: its record is this line and its activity trace.
	//
	// That audit is a ring of the guard's recent blocks, so only refusals worth an entry go there: every refused call,
	// a refused MCP server connection once per task, server and sandbox mode, and at most one "withheld at session
	// setup" entry per task, tool kind and sandbox mode, for the task's lifetime. Every session of a task withholds the same tools again; recording each of those
	// would evict the guard's own blocks. The log line above records every one.
	if id := RunInfoFrom(ctx).TaskID; id > 0 {
		rec := scopeRefusalRecorder.Load()
		if rec == nil {
			return
		}
		tool, reason := name, fmt.Sprintf("task_scope: %s refused at %s (sandbox=%s)", kind, stage, mode)
		if stage == "assembly" {
			if _, seen := scopeSetupRecorded.LoadOrStore(fmt.Sprintf("%d|%s|%s", id, kind, mode), struct{}{}); seen {
				return
			}
			tool = "session setup (" + kind + ")"
			reason = fmt.Sprintf("task_scope: %s tools withheld at session setup (sandbox=%s), first: %s; recorded once per task, every session is in the server log", kind, mode, name)
		}
		if stage == "mcp-connect" { // every session of the task skips the server again: once per task, server and mode
			if _, seen := scopeSetupRecorded.LoadOrStore(fmt.Sprintf("%d|%s|%s|%s", id, stage, name, mode), struct{}{}); seen {
				return
			}
		}
		(*rec)(id, tool, reason)
	}
}

// ForgetTaskScopeAudit drops a deleted task's once-per-task keys, so the set lives as long as the task does.
func ForgetTaskScopeAudit(taskID int64) {
	prefix := strconv.FormatInt(taskID, 10) + "|"
	scopeSetupRecorded.Range(func(k, _ any) bool {
		if ks, _ := k.(string); strings.HasPrefix(ks, prefix) {
			scopeSetupRecorded.Delete(k)
		}
		return true
	})
}

// scopeSetupRecorded holds the keys of the once-per-task entries already in a task's audit (session setup by kind and
// mode; MCP connections by server and mode).
var scopeSetupRecorded sync.Map

// ScopeRefusalRecorder records a task-scope refusal of a task's own run in that task's audit.
type ScopeRefusalRecorder func(taskID int64, tool, reason string)

var scopeRefusalRecorder atomic.Pointer[ScopeRefusalRecorder]

// SetScopeRefusalRecorder installs the recorder (the server: the task's guard audit); nil removes it.
func SetScopeRefusalRecorder(r ScopeRefusalRecorder) {
	if r == nil {
		scopeRefusalRecorder.Store(nil)
		return
	}
	scopeRefusalRecorder.Store(&r)
}

// auditSafe makes a value one key=value field: spaces and non-graphic characters become "_", empty is "-".
func auditSafe(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || !unicode.IsGraphic(r) || r == '=' {
			return '_'
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	if s == "" {
		return "-"
	}
	return s
}

// scopeMarked marks a tool the task scope cannot confine, with its kind.
type scopeMarked interface{ scopeKind() string }

// ScopeUnenforceableTool marks t as a tool that starts a process on the server (a command or script custom tool, a
// stdio MCP tool): a task-bound session outside required mode does not get it, and its every call is refused there.
// Other runs call it unchanged.
func ScopeUnenforceableTool(t actool.CoreTool) actool.CoreTool { return markScope(t, scopeKindProcess) }

// RemoteMCPTool marks t as a tool of a remote MCP server: a task-bound session does not get it in any mode, and its
// every call is refused there. Other runs call it unchanged.
func RemoteMCPTool(t actool.CoreTool) actool.CoreTool { return markScope(t, scopeKindRemoteMCP) }

func markScope(t actool.CoreTool, kind string) actool.CoreTool {
	if t == nil || scopeKindOf(t) != "" {
		return t
	}
	return &unenforceableTool{CoreTool: t, kind: kind}
}

type unenforceableTool struct {
	actool.CoreTool
	kind string
}

func (t *unenforceableTool) scopeKind() string { return t.kind }

func (t *unenforceableTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if msg := scopeRefusal(ctx, t.kind, t.Name()); msg != "" {
		AuditScopeRefusal(ctx, "call", t.kind, t.Name())
		return actool.Errorf(msg), nil
	}
	return t.CoreTool.Call(ctx, in, tc)
}

// scopeKindOf walks the decorator chain (embedded CoreTool fields) for the mark and returns its kind, or "".
func scopeKindOf(t actool.CoreTool) string {
	for depth := 0; depth < 32 && t != nil; depth++ {
		if m, ok := t.(scopeMarked); ok {
			return m.scopeKind()
		}
		v := reflect.ValueOf(t)
		if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
			return ""
		}
		f := v.Elem().FieldByName("CoreTool")
		if !f.IsValid() || f.Kind() != reflect.Interface || f.IsNil() || !f.CanInterface() {
			return ""
		}
		inner, ok := f.Interface().(actool.CoreTool)
		if !ok {
			return ""
		}
		t = inner
	}
	return ""
}

// toolScopeKind returns the kind under which a task-bound session must not hold t: the process classes by name, else
// the tool's mark; "" when it may hold it.
func toolScopeKind(t actool.CoreTool) string {
	if processToolClass(t.Name()) {
		return scopeKindProcess
	}
	return scopeKindOf(t)
}
