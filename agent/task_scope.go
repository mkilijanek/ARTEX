package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"reflect"
	"strconv"
	"sync/atomic"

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
// A tool that cannot enforce the scope in some mode is marked with ScopeUnenforceableTool; the session guard drops it
// and the wrapper refuses it per call. Remote MCP tools can be marked the same way if the owner decides so.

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

// scopeUnenforceable marks a tool whose effect the task scope cannot confine outside required mode.
type scopeUnenforceable interface{ scopeUnenforceable() }

// ScopeUnenforceableTool marks t as a tool that starts a process on the server (a command or script custom tool, a
// stdio MCP tool): a task-bound session outside required mode does not get it, and its every call is refused there.
// Other runs call it unchanged.
func ScopeUnenforceableTool(t actool.CoreTool) actool.CoreTool {
	if t == nil || isScopeUnenforceable(t) {
		return t
	}
	return &unenforceableTool{CoreTool: t}
}

type unenforceableTool struct{ actool.CoreTool }

func (*unenforceableTool) scopeUnenforceable() {}

func (t *unenforceableTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if msg := ProcessToolRefusal(ctx, t.Name()); msg != "" {
		return actool.Errorf(msg), nil
	}
	return t.CoreTool.Call(ctx, in, tc)
}

// isScopeUnenforceable walks the decorator chain (embedded CoreTool fields) for the mark.
func isScopeUnenforceable(t actool.CoreTool) bool {
	for depth := 0; depth < 32 && t != nil; depth++ {
		if _, ok := t.(scopeUnenforceable); ok {
			return true
		}
		v := reflect.ValueOf(t)
		if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
			return false
		}
		f := v.Elem().FieldByName("CoreTool")
		if !f.IsValid() || f.Kind() != reflect.Interface || f.IsNil() || !f.CanInterface() {
			return false
		}
		inner, ok := f.Interface().(actool.CoreTool)
		if !ok {
			return false
		}
		t = inner
	}
	return false
}

// refusedForScope reports whether a session bound to a task outside required mode must not hold or call t.
func refusedForScope(t actool.CoreTool) bool {
	return processToolClass(t.Name()) || isScopeUnenforceable(t)
}
