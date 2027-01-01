package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/Norma/harness"
	"github.com/mkilijanek/Norma/llm"
	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/guard"
	"github.com/mkilijanek/artex/sandbox"
)

// This file is the one place an agent session is built. newSession and runOnce run after the
// last rewrite of the options (noa, the WebFetch policy, side-question capture), so the checks
// see the list the SDK will use. The architecture test (session_guard_arch_test.go) fails the
// build when another file calls agentcore.NewSession or agentcore.Run.

// errNilToolList is returned for options without a tool list. The SDK turns a nil list into its
// default tools (a shell and the file tools), so a session must always name its tools; an empty
// but non-nil list means "no tools".
var errNilToolList = errors.New("session options carry no tool list: every session names its tools explicitly")

// SessionInfo identifies a session in the isolation warnings and to the PostToolUse hooks.
type SessionInfo struct {
	Kind string // worker, chat, main, run
	ID   string
	// Role is the code-known role behind the session; it selects the capability profile (capability.go). The code that
	// builds the session sets it. Empty means "derive it from Kind"; it is never read from an agent row or a binding.
	Role Role
	// Emit receives the warning record the guard adds to the session's activity trace when
	// isolation is not enforced. It may be nil.
	Emit func(db.Activity)
	// NoaDir is the session's noa archive directory (<data>/noa/<noa session>), "" when the
	// session has none. A tool result that names a file in it makes the file readable.
	NoaDir string
	// ToolAllow, when non-nil, marks a session of a restricted tool profile (restricted_chat.go): newSession
	// refuses it unless the tool names are exactly this set and no option adds a tool of its own.
	ToolAllow []string

	roots *outputRoots // set by newSession

	// initiator and gated are set by newSession: who started the work (from the context, never from the caller's
	// options) and whether the session holds execution-capable tools, so every tool call is authorized again.
	initiator sandbox.Initiator
	gated     bool
	// scopeBound and unenforceable are set by newSession for a task-bound run outside required mode (#794): the
	// session's tools that the task scope cannot confine are refused by name before every call.
	scopeBound    bool
	unenforceable map[string]string // tool name -> kind (scopeKindProcess, scopeKindRemoteMCP)
	// unguarded is set by newSession for a session that has no PreToolUse hooks, so no intercept guard: it holds no
	// tool that runs a process or reaches a remote MCP server, and such a call is refused by name (GHSA session-guard
	// coverage, #842).
	unguarded bool
}

// sessionGuardKey carries the intercept guard of the work a session belongs to (WithSessionGuard).
type sessionGuardKey struct{}

// WithSessionGuard attaches hooks, the task's intercept guard (guard.Guard.Hooks: the task's rules, judge and approval
// flow, the same instance its workers use), to ctx. newSession installs them in a session whose options carry no
// hooks of their own: the planner, the goal decomposition and the main agent are built that way.
func WithSessionGuard(ctx context.Context, hooks harness.HookRunner) context.Context {
	if hooks == nil {
		return ctx
	}
	return context.WithValue(ctx, sessionGuardKey{}, hooks)
}

func sessionGuardFrom(ctx context.Context) harness.HookRunner {
	h, _ := ctx.Value(sessionGuardKey{}).(harness.HookRunner)
	return h
}

// execCapableTool reports whether t runs a process (Bash, the background and interactive-shell tools, a command or
// script custom tool, a stdio MCP tool) or reaches a remote MCP server: a tool that must pass the intercept guard.
func execCapableTool(t actool.CoreTool) bool { return toolScopeKind(t) != "" }

// dropUnguarded removes every exec-capable tool, and every deferred name of one, from a session without a guard.
func dropUnguarded(tools []actool.CoreTool, deferred []string) (kept []actool.CoreTool, keptDeferred, dropped []string) {
	kept = make([]actool.CoreTool, 0, len(tools))
	marked := map[string]bool{}
	for _, t := range tools {
		if execCapableTool(t) {
			marked[t.Name()] = true
			dropped = append(dropped, t.Name())
			continue
		}
		kept = append(kept, t)
	}
	if deferred != nil {
		keptDeferred = make([]string, 0, len(deferred))
	}
	for _, n := range deferred {
		if marked[n] || processToolClass(n) {
			dropped = append(dropped, n)
			continue
		}
		keptDeferred = append(keptDeferred, n)
	}
	return kept, keptDeferred, dropped
}

// newSession builds a session. It refuses a nil tool list and any option set that would hand the
// session a tool the policy layer has not seen; it takes a lease on tool processes for the life
// of the session; it installs the PostToolUse hook registry; and when isolation is not enforced
// it says so in the log and in the session's activity trace. The returned function closes the
// session and releases the lease; call it exactly once, normally with defer.
func newSession(ctx context.Context, opts agentcore.Options, info SessionInfo) (*agentcore.Session, func(), error) {
	if opts.Tools == nil {
		return nil, nil, errNilToolList
	}
	if opts.EnableWebFetch {
		// attachWebFetchPolicy clears this flag after substituting the policy-checked tool; still
		// set here means the SDK's own WebFetch (no deny-list) would run.
		return nil, nil, errors.New("session options enable the SDK's WebFetch, which bypasses the egress policy")
	}
	if info.ToolAllow != nil {
		if err := checkRestrictedOptions(opts, info.ToolAllow); err != nil {
			return nil, nil, err
		}
	}
	// The capability profile of the session's role applies to the final list: whatever AugmentTools, the tools table,
	// an MCP server, a custom tool or a deferred binding put there, a tool of a class the role does not permit is removed
	// here, and the per-call check in guardHooks refuses it again by name.
	info.Role = resolveRole(info)
	{
		profile := profileForRole(info.Role)
		kept, keptDeferred, dropped := applyCapabilityProfile(profile, opts.Tools, opts.DeferredTools)
		opts.Tools = kept
		if opts.DeferredTools != nil {
			opts.DeferredTools = keptDeferred
		}
		reportDroppedTools(info, info.Role, dropped)
		// The SDK adds its background tools and web_search after this point, so the list filter never sees them; a
		// role whose profile does not permit those classes must not be offered them either.
		if !profile.permits(ClassBackground) {
			opts.DisableBackgroundTasks = true
		}
		if !profile.permits(ClassWeb) {
			opts.EnableWebSearch = false
		}
	}
	// Every session that can run a process gets the intercept guard (#842): hooks set by the caller (worker, chat), or
	// the work's guard from the context (planner, goals, main agent). A session left without one keeps no exec-capable
	// tool, and its PreToolUse refuses such a call by name; the SDK's background tools are not offered either.
	if opts.Hooks == nil {
		if h := sessionGuardFrom(ctx); h != nil {
			opts.Hooks = h
		}
	}
	if opts.Hooks == nil {
		info.unguarded = true
		var dropped []string
		opts.Tools, opts.DeferredTools, dropped = dropUnguarded(opts.Tools, opts.DeferredTools)
		opts.DisableBackgroundTasks = true
		if len(dropped) > 0 {
			msg := fmt.Sprintf("%d tool(s) are not available to this session because it has no intercept guard: %s.", len(dropped), strings.Join(dropped, ", "))
			log.Printf("[guard] session %s/%s: %s", info.Kind, info.ID, msg)
			if info.Emit != nil {
				info.Emit(db.Activity{Worker: "system", Kind: "text", Summary: msg, Detail: msg})
			}
		}
	}
	if SandboxRequired() {
		// The SDK's Monitor and TaskOutput/TaskStop/TaskList run bash -c on the Core host and
		// are not routed through the sandbox executor; drop them for every session kind.
		opts.DisableBackgroundTasks = true
	}
	if ScopeTaskID(ctx) > 0 {
		// A run bound to a task (#794): a tool the task's authorised scope cannot confine is not given to the session:
		// with ARTEX_SANDBOX=off the tools that start a process on the server, and in every mode the remote MCP tools,
		// whatever the isolation status or the LAB mode. guardHooks.PreToolUse refuses such a call again by name, and
		// the marked tools refuse it themselves.
		info.scopeBound = true
		info.unenforceable = map[string]string{}
		var dropped []string
		opts.Tools, opts.DeferredTools, dropped = dropScopeUnenforceable(ctx, opts.Tools, opts.DeferredTools, info.unenforceable)
		if !SandboxRequired() {
			opts.DisableBackgroundTasks = true
		}
		reportScopeDropped(ctx, info, dropped)
	}
	iso := sandbox.Current()
	// Fail-closed (#673, docs/tool-isolation.md "Deployment modes"): the centralized check decides whether the work's
	// initiator may hold execution-capable tools under the current isolation status. A refused session never gets a
	// tool; an allowed one is authorized again before every tool call (guardHooks.PreToolUse). The checks above have
	// already narrowed the list, so a session the profile leaves without such tools still runs.
	info.initiator = sandbox.InitiatorFrom(ctx)
	if executionCapable(opts, info) {
		info.gated = true
		if err := iso.Authorize(info.initiator); err != nil {
			refuseSession(info, err)
			return nil, nil, err
		}
	}
	if iso.On() {
		// The spill directory must be the session's own, made by the server and out of the tool
		// user's reach; and every file tool must run in the helper.
		if err := checkSpillDir(opts.ToolOutputDir, info); err != nil {
			return nil, nil, err
		}
		opts.Tools = isolateSessionTools(opts.Tools)
	}
	lease, err := iso.Leases().Acquire(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("take a tool-process lease: %w", err)
	}
	info.roots = &outputRoots{spill: opts.ToolOutputDir, noa: info.NoaDir}
	opts.Hooks = newGuardHooks(opts.Hooks, info)
	warnSession(iso, info)
	s := agentcore.NewSession(opts)
	info.roots.setSessionID(s.SessionID())
	var once sync.Once
	return s, func() {
		once.Do(func() {
			s.Close()
			lease.Release()
		})
	}, nil
}

// executionCapable reports whether a session could start a process or reach the filesystem through a tool: any tool
// or deferred tool, the SDK's skills, or its background tools (Monitor runs a shell). A restricted profile's session
// (ToolAllow) holds an exact list of the server's in-process tools, already checked by checkRestrictedOptions; it is
// not execution-capable only if every name, in the list and in the allow set, is a reviewed server-native operation
// (serverNativeTools, capability.go). Any other name fails closed: the session is gated like any other.
func executionCapable(opts agentcore.Options, info SessionInfo) bool {
	if !opts.DisableBackgroundTasks || len(opts.DeferredTools) > 0 || opts.Skills != nil {
		return true
	}
	if info.ToolAllow == nil {
		return len(opts.Tools) > 0
	}
	for _, n := range info.ToolAllow {
		if !IsServerNativeTool(n) {
			return true
		}
	}
	for _, t := range opts.Tools {
		if !IsServerNativeTool(t.Name()) {
			return true
		}
	}
	return false
}

// dropScopeUnenforceable removes from a task-bound session every tool the task scope cannot confine in the current
// mode (toolScopeKind, scopeRefusal) and every deferred name of such a tool, recording each marked tool's kind in
// marked (also the ones kept, so the per-call hook knows them). The results are never nil for a non-nil input, so an
// empty session stays "no tools".
func dropScopeUnenforceable(ctx context.Context, tools []actool.CoreTool, deferred []string, marked map[string]string) (kept []actool.CoreTool, keptDeferred, dropped []string) {
	kept = make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		kind := toolScopeKind(t)
		if kind != "" && !processToolClass(t.Name()) {
			marked[t.Name()] = kind
		}
		if kind != "" && scopeRefusal(ctx, kind, t.Name()) != "" {
			dropped = append(dropped, t.Name())
			AuditScopeRefusal(ctx, "assembly", kind, t.Name())
			continue
		}
		kept = append(kept, t)
	}
	if deferred != nil {
		keptDeferred = make([]string, 0, len(deferred))
	}
	for _, n := range deferred {
		kind := marked[n]
		if processToolClass(n) {
			kind = scopeKindProcess
		}
		if kind != "" && scopeRefusal(ctx, kind, n) != "" {
			dropped = append(dropped, n)
			continue
		}
		keptDeferred = append(keptDeferred, n)
	}
	return kept, keptDeferred, dropped
}

// reportScopeDropped says, in the log and in the session's activity trace, which tools a task-bound session does not
// get and why.
func reportScopeDropped(ctx context.Context, info SessionInfo, dropped []string) {
	if len(dropped) == 0 {
		return
	}
	why := "remote MCP tools are disabled for task runs and retests in v0.9.0m (the remote server's connections cannot be confined to the task's scope)"
	if !SandboxRequired() {
		why = "with ARTEX_SANDBOX=off, tools that would run on the ARTEX server, and in every mode remote MCP tools, cannot be confined to the task's authorised scope (task_scope)"
	}
	msg := fmt.Sprintf("%d tool(s) are not available to this task-bound session: %s. Withheld: %s.", len(dropped), why, strings.Join(dropped, ", "))
	if !SandboxRequired() {
		msg = "ARTEX_SANDBOX=off: " + msg + " WebFetch and http tools stay available within the task's scope."
	}
	log.Printf("[task-scope] session %s/%s: %s", info.Kind, info.ID, msg)
	if info.Emit != nil {
		info.Emit(db.Activity{Worker: "system", Kind: "text", Summary: msg, Detail: msg})
	}
}

// refuseSession records a session the isolation gate refused, in the log and in the session's activity trace.
func refuseSession(info SessionInfo, err error) {
	log.Printf("[isolation] session %s/%s refused: %v", info.Kind, info.ID, err)
	if info.Emit != nil {
		msg := "Agent session refused: " + err.Error()
		info.Emit(db.Activity{Worker: "system", Kind: "text", IsError: true, Summary: msg, Detail: msg})
	}
}

// warnSession stamps a session that does not run fully isolated.
func warnSession(iso *sandbox.Isolation, info SessionInfo) {
	w := iso.SessionWarning()
	if w == "" {
		return
	}
	log.Printf("[isolation] WARNING session %s/%s: %s", info.Kind, info.ID, w)
	if info.Emit != nil {
		info.Emit(db.Activity{Worker: "system", Kind: "text", IsError: true, Summary: w, Detail: w})
	}
}

// runOnce runs a single prompt with no tools at all: the provider connection test. The options
// must carry an empty, non-nil tool list, disable the SDK's background tools (which include
// Monitor, a shell) and enable neither WebFetch nor WebSearch, so a provider's tool call finds
// nothing to run. These rules hold in every isolation mode.
func runOnce(ctx context.Context, opts agentcore.Options, input string) (string, error) {
	switch {
	case opts.Tools == nil:
		return "", errNilToolList
	case len(opts.Tools) != 0 || len(opts.DeferredTools) != 0:
		return "", errors.New("runOnce takes no tools")
	case !opts.DisableBackgroundTasks:
		return "", errors.New("runOnce needs the SDK's background tools disabled")
	case opts.EnableWebFetch || opts.EnableWebSearch:
		return "", errors.New("runOnce takes no web tools")
	}
	lease, err := sandbox.Current().Leases().Acquire(ctx)
	if err != nil {
		return "", fmt.Errorf("take a tool-process lease: %w", err)
	}
	defer lease.Release()
	return agentcore.Run(ctx, opts, input)
}

// PostToolUseFunc runs after every tool call of every guarded session, with the final result
// (after the SDK's output cap). It must not block for long and must not follow links in any
// tree a tool can write.
type PostToolUseFunc func(ctx context.Context, s SessionInfo, tool string, input, result []byte, isErr bool)

var postToolUse = struct {
	sync.RWMutex
	hooks []postHook
}{}

type postHook struct {
	name string
	fn   PostToolUseFunc
}

// registerPostToolUse adds a hook to the registry the guard installs on every session. The
// returned function removes it again (tests use it). The spill, background-output and noa
// readability hook registers here.
func registerPostToolUse(name string, fn PostToolUseFunc) (remove func()) {
	postToolUse.Lock()
	defer postToolUse.Unlock()
	h := postHook{name: name, fn: fn}
	postToolUse.hooks = append(postToolUse.hooks, h)
	return func() {
		postToolUse.Lock()
		defer postToolUse.Unlock()
		for i := range postToolUse.hooks {
			if postToolUse.hooks[i].name == name {
				postToolUse.hooks = append(postToolUse.hooks[:i:i], postToolUse.hooks[i+1:]...)
				return
			}
		}
	}
}

// guardHooks composes the session's own hooks (workers and chats have a registry; the planner,
// main agent, goals and the connection test have none) with the PostToolUse registry.
type guardHooks struct {
	inner   harness.HookRunner
	info    SessionInfo
	profile capabilityProfile
	// shellScope names this session for the guard's interactive-shell line state: shell ids are numbered per
	// session, and one task guard serves all the task's sessions.
	shellScope string
}

var shellScopeSeq atomic.Uint64

func newGuardHooks(inner harness.HookRunner, info SessionInfo) *guardHooks {
	info.Role = resolveRole(info)
	return &guardHooks{inner: inner, info: info, profile: profileForRole(info.Role),
		shellScope: strconv.FormatUint(shellScopeSeq.Add(1), 10)}
}

func (h *guardHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	ctx = guard.WithShellScope(ctx, h.shellScope)
	// The capability profile is checked first and by the name of the tool that would run (a deferred tool reaches here
	// under its own name as well as the dispatcher's). A refused call never reaches the session's own hooks or the tool.
	if reason := capabilityDenied(h.profile, name); reason != "" {
		return true, reason, nil
	}
	// A restricted session (detector, ASM) runs only the names of its allow list. The chat role's class profile
	// permits the shell and the file tools, and such a session is not gated when every name is server-native, so the
	// call of any other name (Bash, Read, an MCP tool the model invents) is refused here, in every isolation state.
	if h.info.ToolAllow != nil && !slices.Contains(h.info.ToolAllow, name) {
		return true, fmt.Sprintf("tool %s is not in this restricted session's allow list", name), nil
	}
	// A task-bound run outside required mode: a process-starting tool is refused on every call (#794).
	if h.info.scopeBound {
		kind := h.info.unenforceable[name]
		if processToolClass(name) {
			kind = scopeKindProcess
		}
		if msg := scopeRefusal(ctx, kind, name); msg != "" {
			AuditScopeRefusal(ctx, "call", kind, name)
			return true, msg, nil
		}
	}
	// The same isolation check as at session creation, on every call: a status that dropped at run time takes the
	// session's tools away, and the tool processes still running are ended.
	if h.info.gated {
		iso := sandbox.Current()
		if err := iso.Authorize(h.info.initiator); err != nil {
			log.Printf("[isolation] session %s/%s: tool %s refused: %v", h.info.Kind, h.info.ID, name, err)
			iso.EndToolProcesses(ctx)
			return true, err.Error(), nil
		}
	}
	if h.inner == nil {
		// No intercept guard: a process or remote tool never runs unchecked (#842). newSession already withheld such
		// tools; this refuses one that reaches the session another way (an SDK-added or deferred tool).
		if h.info.unguarded && (processToolClass(name) || h.info.unenforceable[name] != "") {
			return true, fmt.Sprintf("tool %s refused: this session has no intercept guard", name), nil
		}
		return false, "", nil
	}
	return h.inner.PreToolUse(ctx, name, input)
}

func (h *guardHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	ctx = guard.WithShellScope(ctx, h.shellScope)
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
	postToolUse.RLock()
	hooks := append([]postHook(nil), postToolUse.hooks...)
	postToolUse.RUnlock()
	for _, p := range hooks {
		runPostHook(ctx, p, h.info, name, input, result, isErr)
	}
}

// runPostHook isolates a failing hook: a panic is logged and the session goes on.
func runPostHook(ctx context.Context, p postHook, info SessionInfo, name string, input, result []byte, isErr bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[session-guard] post-tool hook %s panicked: %v", p.name, r)
		}
	}()
	p.fn(ctx, info, name, input, result, isErr)
}

func (h *guardHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner == nil {
		return false, nil, ""
	}
	return h.inner.Stop(ctx, messages)
}

// FireSessionStart and FireUserPromptSubmit keep the SDK's optional host-fired hooks working
// when the session's own runner has them.
func (h *guardHooks) FireSessionStart(ctx context.Context) {
	if f, ok := h.inner.(interface{ FireSessionStart(context.Context) }); ok {
		f.FireSessionStart(ctx)
	}
}

func (h *guardHooks) FireUserPromptSubmit(ctx context.Context, prompt string) string {
	if f, ok := h.inner.(interface {
		FireUserPromptSubmit(context.Context, string) string
	}); ok {
		return f.FireUserPromptSubmit(ctx, prompt)
	}
	return ""
}

// spillMaxAge is how old a spill directory must be (by the time of its last change) before the
// sweep removes it. Spill directories are kept after their session ends: a resumed chat, main agent
// or planner round still holds pointers to files an earlier session spilled.
const spillMaxAge = 7 * 24 * time.Hour

// SweepSpill removes the session spill directories under <dataDir>/spill that have not changed for
// spillMaxAge. The server calls it once at start, before any session runs, and logs the count.
func SweepSpill(dataDir string) {
	root := filepath.Join(dataDir, "spill")
	n, err := sweepSpill(root, spillMaxAge, time.Now())
	if err != nil {
		log.Printf("[spill] sweep: %v", err)
	}
	log.Printf("[spill] removed %d spill directories older than %s", n, spillMaxAge)
}

// sweepSpill removes the session directories under <spillRoot>/<kind>/ whose last change is older
// than maxAge and returns how many it removed. It looks at nothing outside the spill root and
// follows no link (an entry that is not a directory is left alone). Kind directories stay.
func sweepSpill(spillRoot string, maxAge time.Duration, now time.Time) (int, error) {
	root, err := os.OpenRoot(spillRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	defer root.Close()
	kinds, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return 0, err
	}
	removed := 0
	var errs []error
	for _, k := range kinds {
		if !validSpillName(k.Name()) {
			continue
		}
		kfi, err := root.Lstat(k.Name())
		if err != nil || !kfi.IsDir() {
			continue
		}
		ids, err := fs.ReadDir(root.FS(), k.Name())
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, id := range ids {
			rel := filepath.Join(k.Name(), id.Name())
			fi, err := root.Lstat(rel)
			if err != nil || !fi.IsDir() || now.Sub(fi.ModTime()) < maxAge {
				continue
			}
			if err := root.RemoveAll(rel); err != nil {
				errs = append(errs, err)
				continue
			}
			removed++
		}
	}
	return removed, errors.Join(errs...)
}
