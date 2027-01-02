package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/sandbox"
)

// SandboxRunner is the minimal execution interface the agent package needs from
// the runner client (*sandbox.Client in production, fakes in unit tests).
type SandboxRunner interface {
	Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
}

// SandboxExecutor wires the panel's sandbox mode and runner client into agent tools.
type SandboxExecutor struct {
	Mode          string
	Runner        SandboxRunner
	OnUnavailable func(taskID string, err error)
}

var activeSandboxExecutor atomic.Pointer[SandboxExecutor]

// SetSandboxExecutor installs (or clears when nil) the process-wide sandbox executor.
func SetSandboxExecutor(ex *SandboxExecutor) {
	activeSandboxExecutor.Store(ex)
}

// CurrentSandboxExecutor returns the installed sandbox executor, if any.
func CurrentSandboxExecutor() *SandboxExecutor {
	return activeSandboxExecutor.Load()
}

// SandboxRequired reports whether the process-wide sandbox executor is in required mode.
func SandboxRequired() bool {
	ex := activeSandboxExecutor.Load()
	return ex != nil && ex.Mode == sandbox.ModeRequired
}

// SandboxRunInfo carries per-task sandbox metadata on context.Context.
type SandboxRunInfo struct {
	TaskID string
	// TaskDir is the panel host directory the file tools are confined to in required mode; a
	// working directory under it maps onto /workspace for Bash. For a task it is
	// <data>/tasks/<id>, the worker's /workspace. For a finding retest it is the session
	// directory <data>/sessions/conv-<id>, which is not the retest's /workspace
	// (<data>/tasks/retest-<id>): there the file tools and Bash do not share files.
	TaskDir      string
	ScopeDomains []string
	ScopeCIDRs   []string
	// ScopeErr is set when the task's egress scope could not be resolved. The
	// scope lists are then empty and every sandbox exec and panel-side fetch of
	// the task is refused (fail closed), never run with an empty or open scope.
	ScopeErr error
	// RulesTaskID is the task whose target rules (block, allow) apply to WebFetch and http tools
	// when the run itself is not a task's (a finding retest); 0 = the global rules only.
	RulesTaskID int64
	// Admit, when set, is asked before every sandbox exec and every panel-side
	// fetch of this context, for work that outlives the check made when the
	// context was built (a finding retest, #774). An error refuses the call (fail
	// closed); release is called once the runner call is over.
	Admit func(ctx context.Context) (release func(), err error)
	// Rescope, when set, re-reads the task's egress scope (its allow scope and every operator block
	// rule). Every sandbox exec and every panel-side check calls it, so a rule added or removed while
	// a planning round or a worker intent runs binds the next request, not the next intent. The
	// lists above are only what the context was built with; once Rescope is set they are never used.
	// An error refuses the call (fail closed): a stale snapshot is never the fallback.
	Rescope func(ctx context.Context) (domains, cidrs []string, err error)
	// ScopeStamp orders the scope reads of one task (set by current, sent to the runner).
	ScopeEpoch string
	ScopeStamp int64
}

// scopeReads serialises the scope read and the stamp of one task, so stamps follow read order. An entry
// lives only while a read of its task is in flight (no growth with the number of tasks ever run).
var scopeReads = struct {
	mu sync.Mutex
	m  map[string]*scopeReadLock
}{m: map[string]*scopeReadLock{}}

type scopeReadLock struct {
	mu sync.Mutex
	n  int
}

func lockScopeRead(task string) (unlock func()) {
	scopeReads.mu.Lock()
	l := scopeReads.m[task]
	if l == nil {
		l = &scopeReadLock{}
		scopeReads.m[task] = l
	}
	l.n++
	scopeReads.mu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		scopeReads.mu.Lock()
		if l.n--; l.n == 0 {
			delete(scopeReads.m, task)
		}
		scopeReads.mu.Unlock()
	}
}

// scopeEpoch names this panel process; scopeCounter numbers its scope reads. No wall clock is used, so a
// clock step cannot reorder reads.
var (
	scopeEpoch, scopeEpochErr = newScopeEpoch(rand.Read)
	scopeCounter              atomic.Int64
)

// newScopeEpoch draws the epoch. It has no fallback: without one the reads cannot be ordered, and
// current refuses every call that needs one (scopeEpochErr) instead of dropping the ordering.
func newScopeEpoch(read func([]byte) (int, error)) (string, error) {
	var b [12]byte
	if _, err := read(b[:]); err != nil {
		return "", fmt.Errorf("scope read ordering unavailable: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// current returns info with its scope read now (Rescope), or unchanged when it has no Rescope. A
// failed read clears the lists and sets ScopeErr, which refuses the call.
func (info SandboxRunInfo) current(ctx context.Context) SandboxRunInfo {
	if info.Rescope == nil {
		return info
	}
	defer lockScopeRead(info.TaskID)()
	if scopeEpochErr != nil {
		info.ScopeDomains, info.ScopeCIDRs, info.ScopeErr = nil, nil, scopeEpochErr
		return info
	}
	d, c, err := info.Rescope(ctx)
	info.ScopeEpoch, info.ScopeStamp = scopeEpoch, scopeCounter.Add(1)
	if err != nil {
		info.ScopeDomains, info.ScopeCIDRs = nil, nil
		info.ScopeErr = fmt.Errorf("re-read the egress scope: %w", err)
		return info
	}
	info.ScopeDomains, info.ScopeCIDRs, info.ScopeErr = d, c, nil
	return info
}

type sandboxCtxKey struct{}

// WithSandboxRunInfo attaches per-task sandbox metadata to ctx.
func WithSandboxRunInfo(ctx context.Context, info SandboxRunInfo) context.Context {
	return context.WithValue(ctx, sandboxCtxKey{}, info)
}

// SandboxRunInfoFromContext retrieves per-task sandbox metadata from ctx.
func SandboxRunInfoFromContext(ctx context.Context) (SandboxRunInfo, bool) {
	if ctx == nil {
		return SandboxRunInfo{}, false
	}
	v, ok := ctx.Value(sandboxCtxKey{}).(SandboxRunInfo)
	return v, ok && v.TaskID != ""
}

// containerWorkdir maps a panel WorkingDir under TaskDir onto /workspace inside the worker.
func containerWorkdir(taskDir, workingDir string) string {
	if strings.TrimSpace(workingDir) == "" || strings.TrimSpace(taskDir) == "" {
		return "/workspace"
	}
	rel, err := filepath.Rel(filepath.Clean(taskDir), filepath.Clean(workingDir))
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "/workspace"
	}
	return path.Clean("/workspace/" + filepath.ToSlash(rel))
}

// ExecInSandbox runs argv inside the task's worker container via the configured runner.
// In ARTEX_SANDBOX=required mode it fails closed (no local fallback) and notifies
// OnUnavailable when the runner cannot be reached so the engine pauses the task.
func ExecInSandbox(ctx context.Context, argv []string, workingDir string, timeoutMS int, env []string) (sandbox.ExecResponse, error) {
	ex := activeSandboxExecutor.Load()
	if ex == nil || ex.Mode != sandbox.ModeRequired {
		return sandbox.ExecResponse{}, errors.New("sandbox executor not in required mode")
	}
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok || info.TaskID == "" {
		return sandbox.ExecResponse{}, fmt.Errorf("%w: missing task sandbox context (no local fallback)", sandbox.ErrRunnerUnavailable)
	}
	info = info.current(ctx)
	if info.ScopeErr != nil {
		return sandbox.ExecResponse{}, fmt.Errorf("sandbox exec refused, egress scope unresolved: %w", info.ScopeErr)
	}
	if info.Admit != nil {
		release, err := info.Admit(ctx)
		if err != nil {
			return sandbox.ExecResponse{}, fmt.Errorf("sandbox exec refused: %w", err)
		}
		defer release()
	}
	if ex.Runner == nil {
		err := fmt.Errorf("%w: runner client is not configured", sandbox.ErrRunnerUnavailable)
		if ex.OnUnavailable != nil {
			ex.OnUnavailable(info.TaskID, err)
		}
		return sandbox.ExecResponse{}, err
	}
	req := sandbox.ExecRequest{
		Argv:         argv,
		Workdir:      containerWorkdir(info.TaskDir, workingDir),
		TimeoutMS:    timeoutMS,
		Env:          sandbox.FilterPanelEnv(env),
		ScopeDomains: info.ScopeDomains,
		ScopeCIDRs:   info.ScopeCIDRs,
		ScopeEpoch:   info.ScopeEpoch,
		ScopeStamp:   info.ScopeStamp,
	}
	resp, err := ex.Runner.Exec(ctx, info.TaskID, req)
	// A dead caller context (tool timeout, cancel, pause) is a per-call failure, not
	// proof the runner is down; only genuine unavailability pauses the task.
	if err != nil && ctx.Err() == nil && sandbox.IsUnavailable(err) && ex.OnUnavailable != nil {
		ex.OnUnavailable(info.TaskID, err)
	}
	return resp, err
}

// NewBashTool is the SDK Bash tool for callers outside the agent package (custom
// command tools): with ARTEX_SANDBOX=required it runs in the task's worker
// container, otherwise it is the SDK tool unchanged.
func NewBashTool() actool.CoreTool { return &sandboxBashTool{CoreTool: actool.NewBash()} }

// sandboxBashTool wraps the SDK Bash tool so all Bash invocations route through
// artex-runner when ARTEX_SANDBOX=required (CONTRACT.md §§3, 6).
type sandboxBashTool struct {
	actool.CoreTool
}

// workerProfileNote is added to the Bash prompt in required mode (issue 575). The SDK prompt suggests
// Node scripts and package managers, which the worker image does not have. The tools it names match
// docker/profiles/worker.manifest (a test keeps them in step). The note describes the default image
// and grants nothing; an operator image may differ, so it tells the model to check, not assume.
const workerProfileNote = `Runtime profile (sandbox worker): commands run in the task's worker container as an unprivileged user without sudo; the root filesystem is read-only, /workspace and HOME are writable, /tmp is writable but noexec. Outbound traffic leaves only through the task's egress proxy (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY are set; scope-limited): direct connections, ICMP and DNS queries to outside resolvers do not leave the task network, so use curl or proxy-aware scripts for targets. The default worker image has bash, the Debian base utilities, curl, dig, nslookup, git, ping, jq, nc, nmap, openssl, perl, ps and python3 with the standard library only. It has no node, npm, npx, pip or third-party Python packages, no playwright or browser, and none of the panel recon tools (bbot, nuclei, httpx CLI, katana, ffuf, dalfox, sqlmap). Packages cannot be installed at run time: write helpers with the standard library, and check a tool with command -v before relying on it.`

// Prompt is the SDK Bash prompt, plus the worker's runtime profile when commands run in the worker.
func (t *sandboxBashTool) Prompt() string {
	p := t.CoreTool.Prompt()
	if SandboxRequired() {
		return p + "\n\n" + workerProfileNote
	}
	return p
}

func (t *sandboxBashTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if !SandboxRequired() {
		// A task-bound run (a task's own, a retest) cannot be confined to its task's scope on the server (#794).
		if msg := ProcessToolRefusal(ctx, "Bash"); msg != "" {
			AuditScopeRefusal(ctx, "call", scopeKindProcess, "Bash")
			return actool.Errorf(msg), nil
		}
		if msg := heavyToolRefusal(input); msg != "" {
			return actool.Errorf(msg), nil
		}
		return t.CoreTool.Call(ctx, input, tc)
	}
	var in struct {
		Command   string `json:"command"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Errorf(fmt.Sprintf("Error: invalid Bash arguments: %v", err)), nil
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}
	workDir := ""
	var env []string
	if tc != nil {
		workDir = tc.WorkingDir
		env = tc.Env
	}
	resp, err := ExecInSandbox(ctx, []string{"bash", "-c", in.Command}, workDir, in.TimeoutMS, env)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error: sandbox execution failed (ARTEX_SANDBOX=required, no local fallback): %v", err)), nil
	}
	return formatSandboxExecResult(resp, tc), nil
}

func formatSandboxExecResult(resp sandbox.ExecResponse, tc *actool.ToolContext) actool.Result {
	var b strings.Builder
	if resp.Stdout != "" {
		b.WriteString(resp.Stdout)
	}
	if resp.Stderr != "" {
		if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
			b.WriteByte('\n')
		}
		b.WriteString(resp.Stderr)
	}
	if resp.Truncated {
		b.WriteString("\n[output truncated at 1 MiB]")
	}
	out := b.String()
	if tc != nil {
		out = actool.Capture(tc, out)
	}
	if resp.TimedOut {
		return actool.Errorf(fmt.Sprintf("%s\n\n[command timed out (exit code %d)]", out, resp.ExitCode))
	}
	if resp.ExitCode != 0 {
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, resp.ExitCode))
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(out)
}

// SandboxEgressPolicy builds the egress policy of the task whose sandbox metadata
// ctx carries: its scope domains and CIDRs, nothing else. A task without scope, one
// whose scope does not parse, or a context its Admit refuses gets a policy that
// allows no host.
func SandboxEgressPolicy(ctx context.Context) *sandbox.EgressPolicy {
	info, _ := SandboxRunInfoFromContext(ctx)
	info = info.current(ctx)
	admitted := true
	if info.Admit != nil {
		release, err := info.Admit(ctx)
		if admitted = err == nil; admitted {
			release()
		}
	}
	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil || info.ScopeErr != nil || !admitted {
		pol, _ = sandbox.NewEgressPolicy(info.TaskID, nil, nil, nil)
	}
	return pol
}

// SandboxScopeDialContext is the WebFetch sandbox dialer for another panel tool that
// connects out from the panel process (http tools): every connection is checked
// against policy and dials only the IP it resolved and allowed. label names the tool
// in a refusal.
func SandboxScopeDialContext(label string, policy *sandbox.EgressPolicy, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("sandbox %s blocked invalid target %q: %w", label, addr, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("sandbox %s blocked invalid port %q", label, portStr)
		}
		ip, err := policy.ResolveAndCheck(ctx, host)
		if err != nil {
			return nil, SandboxRefusal(0) // typed; the sandbox's text names hosts and addresses
		}
		pinned := net.JoinHostPort(ip.String(), strconv.Itoa(port))
		if baseDial != nil {
			return baseDial(withSandboxDialName(ctx, host), network, pinned)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, pinned)
	}
}

// sandboxScopeDialContext wraps baseDial so that, in ARTEX_SANDBOX=required mode,
// every TCP connection the panel's WebFetch makes validates and pins the target IP
// through the egress policy of the task the call belongs to (blocking non-scope IPs,
// IMDS, loopback, RFC1918 and IPv6 across all hops and redirects). The policy is
// read from the dial context, which carries the request's values, so one tool can
// serve many tasks.
func sandboxScopeDialContext(baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !SandboxRequired() {
			if baseDial != nil {
				return baseDial(ctx, network, addr)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("sandbox WebFetch blocked invalid target %q: %w", addr, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("sandbox WebFetch blocked invalid port %q", portStr)
		}
		pinnedIP, err := SandboxEgressPolicy(ctx).ResolveAndCheck(ctx, host)
		if err != nil {
			return nil, SandboxRefusal(0) // typed; the sandbox's text names hosts and addresses
		}
		pinnedAddr := net.JoinHostPort(pinnedIP.String(), strconv.Itoa(port))
		if baseDial != nil {
			return baseDial(withSandboxDialName(ctx, host), network, pinnedAddr)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, pinnedAddr)
	}
}

// sandboxScopeCheckURL checks rawURL against the task's sandbox scope in the canonical
// form the target policy will judge and put on the wire (canonicalizeURL: lowercase,
// no trailing dot, IDNA). It reports ok=false when the URL has no canonical form; the
// target policy then refuses it without a lookup. The scope check resolves a name only
// once the name is in scope, so an out-of-scope name never reaches a resolver.
func sandboxScopeCheckURL(ctx context.Context, u *url.URL) (ok bool, err error) {
	c := *u
	if canonicalizeURL(&c) != nil {
		return false, nil
	}
	return true, SandboxEgressPolicy(ctx).CheckURL(ctx, c.String())
}

// sandboxScopeCheckRedirect runs, in ARTEX_SANDBOX=required mode, the task's sandbox scope
// on a redirect hop, then the target policy's redirect check (which rewrites the hop's URL to
// its canonical authority). The scope goes first, on the canonical form, so the target policy
// never resolves an out-of-scope hop name (GHSA-xwfw-pfg9-9rrw). Through a proxy the sandbox
// dialer sees only the proxy, so without this a redirect hop's own destination would get one
// layer's decision. A refusal is a typed SandboxEgressDenied for the hop; a context without
// task sandbox info allows no host.
func sandboxScopeCheckRedirect(next func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if !SandboxRequired() {
			return next(req, via)
		}
		ok, err := sandboxScopeCheckURL(req.Context(), req.URL)
		if err != nil {
			return SandboxRefusal(len(via))
		}
		if err := next(req, via); err != nil {
			return err
		}
		if !ok {
			// No canonical form, yet the target policy admitted it: refuse (fail closed).
			return SandboxRefusal(len(via))
		}
		return nil
	}
}

// sandboxScopeWebFetchTool gates WebFetch inputs against the calling task's egress
// policy before the target policy resolves anything and before Norma issues any HTTP
// request: it wraps policyWebFetch, so an out-of-scope name is refused without a DNS
// lookup on the panel (GHSA-xwfw-pfg9-9rrw). Outside required mode it is a no-op.
type sandboxScopeWebFetchTool struct {
	actool.CoreTool
}

func (t *sandboxScopeWebFetchTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if SandboxRequired() {
		var in struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return actool.Errorf(fmt.Sprintf("Error: invalid WebFetch arguments: %v", err)), nil
		}
		if _, ok := SandboxRunInfoFromContext(ctx); !ok {
			return actool.Errorf("Error: sandbox WebFetch blocked: missing task sandbox context (no local fallback)"), nil
		}
		u, err := url.Parse(strings.TrimSpace(in.URL))
		if err != nil {
			return actool.Errorf(SandboxRefusal(0).Error()), nil
		}
		ok, err := sandboxScopeCheckURL(ctx, u)
		if !ok && u.Scheme != "http" && u.Scheme != "https" {
			// Not a URL the target policy judges: the scope refuses it by scheme or host.
			err = SandboxEgressPolicy(ctx).CheckURL(ctx, in.URL)
		}
		// An http(s) URL without a canonical form goes on to the target policy, which
		// refuses it (TargetInvalid) before any lookup.
		if err != nil {
			// Typed, fixed reason: the sandbox's text names hosts and resolved addresses.
			return actool.Errorf(SandboxRefusal(0).Error()), nil
		}
	}
	return t.CoreTool.Call(ctx, input, tc)
}
