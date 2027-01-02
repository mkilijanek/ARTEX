package sandbox

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Inactive is the status of an Isolation that was never activated. The server always
// activates; tests that do not are not warned.
const Inactive Status = "inactive"

// Config is what Activate needs. Nothing in it is a secret value.
type Config struct {
	Layout     Layout
	DataDir    string
	KeyDir     string // directory with jwt.key
	ConfigPath string // config.Path()
	SkillDir   string
	DBSockets  []string // database socket files, from the DSN
	DBTCP      []string // database host:port endpoints reached over TCP, from the DSN

	// SignalSocket is the Signal service socket file, from ARTEX_SIGNAL_API. Empty: no C12.
	SignalSocket string

	// SecretNames are the variables main read once and removed. Activation refuses to go on
	// while one is still set.
	SecretNames []string

	Probe  Probe        // default: the host
	Killer Killer       // default: the real kill through the drop chain
	Runner ScriptRunner // default: the SDK's Bash tool
	Lease  LeaseOptions
	Logf   func(format string, args ...any) // default: the standard logger

	// Steps, when set, is told the name of each activation step as it starts.
	Steps func(step string)
}

// Isolation is the process-wide isolation state: whether the drop chain is on (fixed for the
// life of the process), the status and its reasons, and the lease counter.
type Isolation struct {
	layout Layout
	on     bool
	lab    bool // EnvAdminLab=1, read once at activation (deployment.go)
	leases *Leases
	killer Killer
	// groupsUnmapped is set by CheckTaskGroups (C13): the task groups cannot exist in this user namespace, so a stop
	// by group can never be confirmed (#940).
	groupsUnmapped atomic.Bool
	logf           func(string, ...any)

	permsIn   PermsInput
	permsSeen string // the problems of the last pass, to log a change only

	// What a C12 re-run needs, set at activation when the drop chain is on and a Signal socket
	// is configured. c12lock (a 1-buffered channel, so a waiter can give up with its context) keeps
	// two re-runs from overlapping; the result goes through setCheck and clearCheck, which take mu.
	c12in   SelfCheckInput
	runner  ScriptRunner
	c12lock chan struct{}
	c12once sync.Once
	c12wait time.Duration // pause between the re-runs of watchC12; zero means c12Every

	mu       sync.Mutex
	pre      Preconditions
	failed   []CheckResult
	status   Status
	view     View
	lastLeft time.Time
	lastEnd  time.Time // last EndToolProcesses kill
}

var current atomic.Pointer[Isolation]

// Set installs the isolation the guard and the spawners consult.
func Set(i *Isolation) { current.Store(i) }

// Current returns the installed isolation, or an inactive one.
func Current() *Isolation {
	if i := current.Load(); i != nil {
		return i
	}
	return &Isolation{status: Inactive, view: View{Status: Inactive, Warnings: []string{}}, logf: log.Printf}
}

// On reports whether tool processes go through the drop chain. It is fixed at activation.
func (i *Isolation) On() bool { return i != nil && i.on }

// Layout returns the paths in use.
func (i *Isolation) Layout() Layout { return i.layout }

// Leases returns the lease counter. It is nil for an inactive isolation, which hands out
// leases that count nothing.
func (i *Isolation) Leases() *Leases {
	if i == nil {
		return nil
	}
	return i.leases
}

// Status returns the current status.
func (i *Isolation) Status() Status {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.status
}

// View returns a copy of the status, reason and warnings.
func (i *Isolation) View() View {
	i.mu.Lock()
	defer i.mu.Unlock()
	v := i.view
	v.Warnings = append([]string{}, v.Warnings...)
	d := DeploymentFor(v.Status, i.lab)
	v.Deployment, v.MultiUserSupported, v.LabMode = d, d == DeploymentMultiUser, i.lab
	return v
}

// SessionWarning is the text stamped on every session's activity trace, or "" when the status
// needs none (enforced, or inactive).
func (i *Isolation) SessionWarning() string {
	v := i.View()
	switch v.Status {
	case Unavailable, Disabled:
		w := "tool isolation " + string(v.Status) + ": tools run as the server user (" + v.Reason + ")"
		if i.Lab() {
			w += "; trusted administrator LAB mode (" + EnvAdminLab + "=1), not a secure multi-user deployment"
		}
		return w
	case Degraded:
		w := "tool isolation degraded: " + v.Reason
		if i.Lab() {
			w += "; trusted administrator LAB mode (" + EnvAdminLab + "=1), not a secure multi-user deployment"
		}
		return w
	}
	return ""
}

// recompute derives the status and view from the stored facts. The caller holds i.mu.
func (i *Isolation) recompute() {
	i.status, i.view = ComputeStatus(i.pre, i.failed)
}

// setCheck records a failed check and recomputes the status. When the status leaves enforced, the tool processes are
// ended at once (leftEnforced), whether or not any session makes another tool call.
func (i *Isolation) setCheck(c CheckResult) {
	i.mu.Lock()
	prev := i.status
	replaced := false
	for k := range i.failed {
		if i.failed[k].ID == c.ID {
			i.failed[k] = c
			replaced = true
			break
		}
	}
	if !replaced {
		i.failed = append(i.failed, c)
	}
	i.recompute()
	now := i.status
	i.mu.Unlock()
	i.statusChanged(prev, now)
}

func (i *Isolation) clearCheck(id string) {
	i.mu.Lock()
	prev := i.status
	kept := i.failed[:0:0]
	for _, c := range i.failed {
		if c.ID != id {
			kept = append(kept, c)
		}
	}
	i.failed = kept
	i.recompute()
	now := i.status
	i.mu.Unlock()
	i.statusChanged(prev, now)
}

// statusChanged runs after a run-time status change, outside mu. Leaving enforced ends every tool process (#673 F3):
// sessions lose their execution-capable tools on the transition (Authorize), and a background process a session
// started while isolation was enforced must not outlive that decision just because the session makes no further tool
// call. The sweep is forced (it ignores the once-a-minute limit of the per-call path), because each exit from enforced
// is a new decision; it is not repeated while the status stays below enforced.
func (i *Isolation) statusChanged(prev, now Status) {
	if prev == Enforced && now != Enforced {
		i.endToolProcesses(context.Background(), true, "tool isolation left enforced (now "+string(now)+")")
	}
}

// Activate runs the activation steps in their fixed order and returns the isolation. Step 1
// of the order (read every secret once, then remove it) belongs to main; Activate refuses to
// go on while any of them is still in the environment, so the order cannot be broken by a
// later edit of main.
//
// The platform preconditions are read first because they only read; the kill and the check
// start tool processes and run only when they hold. Whether isolation is on is decided by the
// preconditions alone, never by a check a tool could make fail.
func Activate(ctx context.Context, cfg Config) (*Isolation, error) {
	l := cfg.Layout
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	step := func(s string) {
		if cfg.Steps != nil {
			cfg.Steps(s)
		}
	}
	probe := cfg.Probe
	if probe == nil {
		probe = HostProbe{Layout: l}
	}

	step("secrets")
	for _, name := range cfg.SecretNames {
		if os.Getenv(name) != "" {
			return nil, fmt.Errorf("%s is still set in the environment: secrets must be read and removed before isolation starts", name)
		}
	}
	// Removing a variable does not change /proc/<pid>/environ. The host probe reports whether the
	// process was made non-dumpable (server.SealProcess), which keeps that file and the process's
	// memory from tool processes (GHSA-prm8-vw2v-wjwh). Test probes do not report it.
	if d, ok := probe.(interface{ Dumpable() (bool, error) }); ok {
		dumpable, err := d.Dumpable()
		if err != nil {
			return nil, fmt.Errorf("cannot read whether the process is dumpable: %w", err)
		}
		if dumpable {
			return nil, errors.New("the process is dumpable: its initial environment must be sealed before isolation starts")
		}
	}

	step("preconditions")
	pre := CheckPreconditions(l, probe)
	on := pre.DropPossible() && pre.P5
	if v := strings.TrimSpace(probe.Getenv(EnvIsolation)); v != "" && !strings.EqualFold(v, "off") && !strings.EqualFold(v, "on") {
		cfg.Logf("[isolation] %s=%q is not recognised and is ignored; only \"off\" changes the behaviour", EnvIsolation, v)
	}

	opt := cfg.Lease
	if v := os.Getenv("ARTEX_TEST_IDLE_SWEEP_DELAY"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			opt.Delay = d
		} else {
			cfg.Logf("[isolation] ARTEX_TEST_IDLE_SWEEP_DELAY=%q is ignored", v)
		}
	}
	killer := cfg.Killer
	if killer == nil {
		killer = ProcKiller{Layout: l}
	}
	// The task mark is per tool environment, never the server's own: a value the operator left in the server's
	// environment would mark every chain spawn as that task's (#940).
	if os.Getenv(EnvToolTask) != "" {
		cfg.Logf("[isolation] %s was set in the server's environment and is removed", EnvToolTask)
	}
	_ = os.Unsetenv(EnvToolTask)
	iso := &Isolation{layout: l, on: on, lab: labFromEnv(probe.Getenv, cfg.Logf), logf: cfg.Logf, pre: pre, killer: killer}
	iso.status, iso.view = ComputeStatus(pre, nil)
	userLeft, userClear, userFailure := opt.OnLeftover, opt.OnClear, opt.OnFailure
	opt.OnLeftover = func(n int) {
		iso.setCheck(CheckResult{ID: "C10", Detail: fmt.Sprintf("%d tool processes remain after the kill", n), Degrades: true})
		iso.mu.Lock()
		due := time.Since(iso.lastLeft) >= time.Minute
		if due {
			iso.lastLeft = time.Now()
		}
		iso.mu.Unlock()
		if due {
			cfg.Logf("[isolation] %d leftover tool processes; killing again every few seconds", n)
		}
		if userLeft != nil {
			userLeft(n)
		}
	}
	opt.OnFailure = func(err error) {
		iso.setCheck(CheckResult{ID: "C10", Detail: "the cleanup of leftover tool processes failed: " + err.Error(), Degrades: true})
		if userFailure != nil {
			userFailure(err)
		}
	}
	opt.OnClear = func() {
		iso.clearCheck("C10")
		cfg.Logf("[isolation] leftover tool processes are gone")
		if userClear != nil {
			userClear()
		}
	}
	iso.leases = NewLeases(killer, opt)

	if on {
		step("kill")
		res, err := iso.leases.Sweep(ctx, true)
		switch {
		case err != nil:
			cfg.Logf("[isolation] cleanup of leftover tool processes failed: %v", err)
			iso.leases.sweepFailed(err)
		case res.Left > 0:
			cfg.Logf("[isolation] cleanup: %d tool processes survived the kill", res.Left)
		default:
			cfg.Logf("[isolation] cleanup: no tool process left")
		}

		step("tmpdir")
		if err := os.Setenv("TMPDIR", l.ServerTmp); err != nil {
			return nil, fmt.Errorf("set TMPDIR: %w", err)
		}
		step("path")
		if err := os.Setenv("PATH", l.ShimDir+string(os.PathListSeparator)+withoutPathEntry(os.Getenv("PATH"), l.ShimDir)); err != nil {
			return nil, fmt.Errorf("set PATH: %w", err)
		}
	} else {
		// the shim must never be reachable when the drop is not available
		if p := os.Getenv("PATH"); p != withoutPathEntry(p, l.ShimDir) {
			_ = os.Setenv("PATH", withoutPathEntry(p, l.ShimDir))
		}
	}

	step("perms")
	iso.permsIn = PermsInput{Layout: l, AppDir: filepath.Dir(l.Artex), KeyDir: cfg.KeyDir, DataDir: cfg.DataDir, Drop: on}
	rep, err := ApplyPermissions(iso.permsIn)
	if err != nil {
		return nil, fmt.Errorf("permissions: %w", err)
	}
	for _, p := range rep.Problems {
		cfg.Logf("[isolation] permissions: %s", p)
	}
	for _, s := range rep.Symlinks {
		cfg.Logf("[isolation] permissions: %s is a symbolic link and was not followed", s)
	}

	// The offline ownership command refuses to run while this lock is held.
	if cfg.DataDir != "" {
		if err := HoldServerLock(cfg.DataDir); err != nil {
			cfg.Logf("[workspace] the server lock could not be taken: %v (the offline ownership command cannot tell that this server is running)", err)
		}
	}

	if on {
		step("selfcheck")
		in := SelfCheckInput{
			ServerUID: os.Geteuid(), ServerPID: os.Getpid(),
			Key: filepath.Join(cfg.KeyDir, "jwt.key"), ConfigPath: cfg.ConfigPath, Config: fileExists(cfg.ConfigPath),
			DataDir: cfg.DataDir, VarsDir: l.VarsDir, SkillsDir: cfg.SkillDir, Skills: dirExists(cfg.SkillDir),
			Symlinks: rep.Symlinks, Sockets: cfg.DBSockets, TCP: cfg.DBTCP, SignalSocket: cfg.SignalSocket,
			WorkDirParent: filepath.Join(cfg.DataDir, "tasks"), FallbackDir: l.ToolHome,
		}
		run := cfg.Runner
		if run == nil {
			run = SDKRunner
		}
		iso.c12in, iso.runner = in, run
		lease, lerr := iso.leases.Acquire(ctx)
		if lerr != nil {
			return nil, lerr
		}
		failed := RunSelfCheck(ctx, run, in)
		lease.Release()
		if c, bad := linkProtection(l.ProcRoot); bad {
			failed = append(failed, c)
		}

		iso.mu.Lock()
		iso.failed = append(iso.failed, failed...)
		iso.recompute()
		iso.mu.Unlock()
	}

	step("mode")
	iso.mu.Lock()
	iso.recompute()
	iso.mu.Unlock()
	iso.logStatus()
	return iso, nil
}

// linkProtection is check C11: the kernel's hard-link and symbolic-link protection
// (fs.protected_hardlinks, fs.protected_symlinks; host-wide, readable in the container). Without
// them a tool can put a link to a server file where the server works in a tool-writable directory,
// so a value other than 1, or one that cannot be read, degrades the status.
func linkProtection(procRoot string) (CheckResult, bool) {
	var off []string
	for _, p := range []struct{ file, what string }{
		{"protected_hardlinks", "hard-link protection (fs.protected_hardlinks)"},
		{"protected_symlinks", "symbolic-link protection (fs.protected_symlinks)"},
	} {
		if v, err := os.ReadFile(filepath.Join(procRoot, "sys", "fs", p.file)); err != nil || strings.TrimSpace(string(v)) != "1" {
			off = append(off, p.what)
		}
	}
	if len(off) == 0 {
		return CheckResult{}, false
	}
	return CheckResult{ID: "C11", Detail: strings.Join(off, " and ") + " not enabled on the host", Degrades: true}, true
}

func fileExists(p string) bool {
	if p == "" {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

func dirExists(p string) bool {
	if p == "" {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// withoutPathEntry removes every occurrence of dir from a PATH value.
func withoutPathEntry(path, dir string) string {
	var out []string
	for _, e := range filepath.SplitList(path) {
		if e != dir {
			out = append(out, e)
		}
	}
	return strings.Join(out, string(os.PathListSeparator))
}

// logStatus writes the status line, and the warning block when the status is not enforced.
func (i *Isolation) logStatus() {
	v := i.View()
	uid := "30002"
	if !v.Status.IsolationOn() {
		uid = "none"
	}
	i.logf("[isolation] status=%s tool_uid=%s", v.Status, uid)
	if v.Status == Enforced {
		for _, w := range v.Warnings {
			i.logf("[isolation] warning %s", w)
		}
		i.logDeployment()
		return
	}
	i.logWarningBlock()
}

// logWarningBlock is the loud block of every start and of every six hours.
func (i *Isolation) logWarningBlock() {
	v := i.View()
	if v.Status == Enforced || v.Status == Inactive || v.Status == "" {
		return
	}
	i.logf("[isolation] WARNING tool isolation is %s: %s", v.Status, v.Reason)
	if v.Status == Degraded {
		i.logf("[isolation] WARNING agent tools are isolated, but the check above failed; they can still reach what it names")
	} else {
		i.logf("[isolation] WARNING agent tools run with the access of the server user, including its files and its database")
	}
	for _, w := range v.Warnings {
		i.logf("[isolation] WARNING %s", w)
	}
	i.logf("[isolation] WARNING see the \"Tool isolation\" section of the documentation")
	i.logDeployment()
}

// ReapplyPermissions runs the permission step again. The server creates top-level entries of the
// data directory lazily after start-up; every pass closes what appeared since. A problem is logged
// when it first shows up, not on every pass.
func (i *Isolation) ReapplyPermissions() {
	if i == nil || i.permsIn.DataDir == "" {
		return
	}
	rep, err := ApplyPermissions(i.permsIn)
	seen := strings.Join(rep.Problems, "\n")
	if err != nil {
		seen = err.Error()
	}
	i.mu.Lock()
	changed := seen != i.permsSeen
	i.permsSeen = seen
	i.mu.Unlock()
	if !changed || seen == "" {
		return
	}
	if err != nil {
		i.logf("[isolation] permissions: %v", err)
		return
	}
	for _, p := range rep.Problems {
		i.logf("[isolation] permissions: %s", p)
	}
}

// RecheckSignal runs check C12 alone again and publishes the result like any other check: a
// "not verified" that was set because the Signal service socket was not there yet clears once the socket
// exists and the tool user is kept out of it, and a socket that turns out reachable degrades the
// status. The self-check runs once, at start, and Run repeats C12 only while the socket is absent, so
// the server also calls this after the first successful Signal send and on each Signal channel test. It does nothing (nil)
// when the drop chain is off or no Signal socket is configured, and is safe to call concurrently.
//
// The result is nil only when the check ran and its result was published. It is an error when ctx
// ended while waiting for another re-run or for the lease, when the lease could not be taken, or
// when the tool shell failed to run (C12 is still published as degraded in that last case).
func (i *Isolation) RecheckSignal(ctx context.Context) error {
	if i == nil || !i.on || i.c12in.SignalSocket == "" || i.runner == nil {
		return nil
	}
	i.c12once.Do(func() { i.c12lock = make(chan struct{}, 1) })
	select {
	case i.c12lock <- struct{}{}:
		defer func() { <-i.c12lock }()
	case <-ctx.Done():
		return fmt.Errorf("C12 re-run: waiting for another re-run: %w", ctx.Err())
	}
	lease, err := i.leases.Acquire(ctx)
	if err != nil {
		i.logf("[isolation] C12 re-run skipped: %v", err)
		return fmt.Errorf("C12 re-run: %w", err)
	}
	var runErr error
	run := func(rctx context.Context, dir, script string) (string, error) {
		out, err := i.runner(rctx, dir, script)
		if err != nil {
			runErr = err
		}
		return out, err
	}
	failed := RunSignalCheck(ctx, run, i.c12in)
	lease.Release()

	before := i.checkDetail("C12")
	if len(failed) == 0 {
		i.clearCheck("C12")
	} else {
		i.setCheck(failed[0])
	}
	if after := i.checkDetail("C12"); after != before {
		i.logStatus()
	}
	if runErr != nil {
		return fmt.Errorf("C12 re-run: the tool shell failed to run: %w", runErr)
	}
	return nil
}

// checkDetail is the detail of the failed check id, or "" when it has not failed.
func (i *Isolation) checkDetail(id string) string {
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, c := range i.failed {
		if c.ID == id {
			return c.Detail
		}
	}
	return ""
}

// Run starts the sweeper, repeats the permission step every five minutes and the warning block
// every six hours. It returns when ctx ends.
func (i *Isolation) Run(ctx context.Context) {
	if i == nil || i.leases == nil {
		return
	}
	if i.on {
		go i.leases.Run(ctx)
		go i.watchC12(ctx)
	}
	warn := time.NewTicker(6 * time.Hour)
	defer warn.Stop()
	perms := time.NewTicker(5 * time.Minute)
	defer perms.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-warn.C:
			i.logWarningBlock()
		case <-perms.C:
			i.ReapplyPermissions()
		}
	}
}

const (
	c12Every      = 15 * time.Second // pause between C12 re-runs while C12 is not verified
	c12MaxRetries = 240              // about an hour; after that only a Signal send or test re-runs C12
	// c12NotVerified starts the detail of every C12 result that is not a verdict (c12Precheck).
	c12NotVerified = "not verified:"
)

// watchC12 re-runs C12 on its own while it is "not verified", mostly because the Signal service
// socket was not there yet (a fresh deployment starts this server before the service creates it).
// It stops when C12 is verified or has a real result, when ctx ends, or after c12MaxRetries re-runs.
func (i *Isolation) watchC12(ctx context.Context) {
	if i == nil || !i.on || i.c12in.SignalSocket == "" || i.runner == nil {
		return
	}
	every := i.c12wait
	if every <= 0 {
		every = c12Every
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for n := 0; n < c12MaxRetries && strings.HasPrefix(i.checkDetail("C12"), c12NotVerified); n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = i.RecheckSignal(ctx) // a failure is published as the check result and retried by the next tick
		}
	}
}

// Drain is the graceful stop: wait up to five seconds for the leases, then sweep.
func (i *Isolation) Drain(ctx context.Context) {
	if !i.On() {
		return
	}
	res, err := i.leases.Drain(ctx, 5*time.Second)
	switch {
	case err != nil:
		i.logf("[isolation] stop: cleanup failed: %v", err)
	case res.Left > 0:
		i.logf("[isolation] stop: %d tool processes survived the kill", res.Left)
	default:
		i.logf("[isolation] stop: no tool process left")
	}
}

// Spec describes one tool-user process.
type Spec struct {
	Dir     string            // working directory
	Vars    map[string]string // per-call variables; never on the command line
	Program string
	Args    []string
}

// ChainArgs returns the program and arguments that start spec: through the drop chain when
// isolation is on, the program itself otherwise. It is what the MCP spawn function hands to the
// SDK's stdio client, which builds the process itself. The variables travel in a root-only file
// whose name is the only part on the command line (isolation on); the returned cleanup removes
// that file if the spawn did not consume it. The key check applies in every mode.
func (i *Isolation) ChainArgs(lease *Lease, spec Spec) (program string, args []string, cleanup func(), err error) {
	noop := func() {}
	if lease == nil {
		return "", nil, nil, errors.New("a tool process needs a lease")
	}
	if spec.Program == "" {
		return "", nil, nil, errors.New("no program")
	}
	if err := ValidateVars(spec.Vars); err != nil {
		return "", nil, nil, err
	}
	if !i.On() {
		return spec.Program, spec.Args, noop, nil
	}
	args = []string{CmdAstool}
	cleanup = noop
	if spec.Dir != "" {
		args = append(args, "--cd", spec.Dir)
	}
	if len(spec.Vars) > 0 {
		name, err := WriteVarsFile(i.layout.VarsDir, spec.Vars)
		if err != nil {
			return "", nil, nil, err
		}
		dir := i.layout.VarsDir
		cleanup = func() { _ = os.Remove(filepath.Join(dir, name)) }
		args = append(args, "--vars", name)
	}
	args = append(args, "--", spec.Program)
	return i.layout.Artex, append(args, spec.Args...), cleanup, nil
}

// Command builds the process for spec. Every ARTEX-side spawn of a tool-user process goes
// through here or through the MCP spawn function, and both need a lease. With isolation on the
// program starts through the drop chain (see ChainArgs); with isolation off it starts directly,
// as before, with the variables in its environment.
func (i *Isolation) Command(ctx context.Context, lease *Lease, spec Spec) (*exec.Cmd, func(), error) {
	prog, args, cleanup, err := i.ChainArgs(lease, spec)
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.CommandContext(ctx, prog, args...)
	if !i.On() {
		cmd.Dir = spec.Dir
		cmd.Env = os.Environ()
		for k, v := range spec.Vars {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	return cmd, cleanup, nil
}

// EnsureToolDir makes base/rel... a directory owned by the tool user with mode 0700, creating
// what is missing. base must exist. Every component is made and checked relative to its parent
// and refuses a link or a file in the way; ownership and mode are changed on a descriptor opened
// without following links and compared with what was checked, never by name, so a tool that
// replaced a component (by a link, or a hard link to a server file) cannot make the server change
// anything else. Ownership needs root; without it only the mode is set.
func EnsureToolDir(base string, rel ...string) (string, error) {
	for _, c := range rel {
		if !plainName(c) {
			return "", fmt.Errorf("%q is not a plain directory name", c)
		}
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return "", err
	}
	for _, c := range rel {
		next, err := ensureDir(root, c, 0o700, os.Geteuid() == 0, ToolUID, ToolGID)
		root.Close()
		if err != nil {
			return "", fmt.Errorf("%s: %w", c, err)
		}
		root = next
	}
	root.Close()
	return filepath.Join(append([]string{base}, rel...)...), nil
}

// killAllTimeout bounds one KillAll.
var killAllTimeout = 10 * time.Second

// ProcKiller kills the tool user's processes through the drop chain and counts them in /proc.
type ProcKiller struct{ Layout Layout }

// KillAll runs `__astool -- artex __killall`. The kill signals the helper itself, so ending by
// SIGKILL is the success case. The helper gets killAllTimeout; running out of it is a failure
// (the helper is then ended by SIGKILL too, which must not pass for success).
func (k ProcKiller) KillAll(ctx context.Context) error {
	tctx, cancel := context.WithTimeout(ctx, killAllTimeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, k.Layout.Artex, CmdAstool, "--", k.Layout.Artex, CmdKillall)
	cmd.WaitDelay = time.Second // a child left holding the output pipe does not hold the kill up
	out, err := cmd.CombinedOutput()
	if cerr := tctx.Err(); cerr != nil {
		return fmt.Errorf("kill the tool user's processes: not finished in %s: %w", killAllTimeout, cerr)
	}
	if err == nil || killedBySIGKILL(err) {
		return nil
	}
	return fmt.Errorf("kill the tool user's processes: %w (%s)", err, firstLine(string(out)))
}

// Left counts the tool user's processes that are not zombies.
func (k ProcKiller) Left(context.Context) (int, error) {
	return CountToolProcesses(k.Layout.ProcRoot, ToolUID)
}

// killTaskTimeout bounds one KillTask: the helper's grace period and kill rounds, plus the start of the chain.
var killTaskTimeout = 15 * time.Second

// ErrTaskProcessesLeft is a per-task kill that ended with processes of the task still running.
var ErrTaskProcessesLeft = errors.New("processes of the task are still running after the kill")

// TaskKiller is the part of a Killer that ends the processes of one task (#940). ProcKiller has it.
type TaskKiller interface {
	KillTask(ctx context.Context, key string) error
}

// KillTask runs `__astool -- artex __killtask <gid>` for the task key (a task id, or "retest-<id>"). The helper is
// started without a task mark, so it is not one of the processes it ends. Exit 3 is ErrTaskProcessesLeft; any other
// failure, or running out of killTaskTimeout, is an error: nothing is known then, and the caller reports it.
func (k ProcKiller) KillTask(ctx context.Context, key string) error {
	gid, err := TaskGID(key)
	if err != nil {
		return err
	}
	tctx, cancel := context.WithTimeout(ctx, killTaskTimeout)
	defer cancel()
	cmd := exec.CommandContext(tctx, k.Layout.Artex, CmdAstool, "--", k.Layout.Artex, CmdKilltask, strconv.FormatUint(uint64(gid), 10))
	cmd.Env = withoutEnv(os.Environ(), EnvToolTask)
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if cerr := tctx.Err(); cerr != nil {
		return fmt.Errorf("kill the processes of task %s: not finished in %s: %w", key, killTaskTimeout, cerr)
	}
	var ee *exec.ExitError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ee) && ee.ExitCode() == 3:
		return fmt.Errorf("task %s: %w (%s)", key, ErrTaskProcessesLeft, firstLine(string(out)))
	}
	return fmt.Errorf("kill the processes of task %s: %w (%s)", key, err, firstLine(string(out)))
}

// withoutEnv drops every entry named name from environ.
func withoutEnv(environ []string, name string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		if !strings.HasPrefix(kv, name+"=") {
			out = append(out, kv)
		}
	}
	return out
}

// KillTask ends the processes of one task's tools through the drop chain (#940). It needs isolation on: without it
// tools carry no group, see KillUnisolatedTask.
func (i *Isolation) KillTask(ctx context.Context, key string) error {
	if !i.On() {
		return errors.New("tool isolation is off: tool processes carry no task group")
	}
	k, ok := i.killer.(TaskKiller)
	if !ok {
		return errors.New("the configured killer cannot end the processes of one task")
	}
	return k.KillTask(ctx, key)
}

// CheckTaskGroups runs check C13 (#940). The server calls it when ARTEX_SANDBOX=off, the only mode whose Pause and
// Stop use the per-task groups; with the runner sandbox required the groups are not used and a host that does not
// map them is not degraded for it.
func (i *Isolation) CheckTaskGroups() {
	if !i.On() {
		return
	}
	if c, bad := taskGroupsMapped(i.layout.ProcRoot); bad {
		i.groupsUnmapped.Store(true)
		i.setCheck(c)
		i.logf("[isolation] %s: %s", c.ID, c.Detail)
	}
}

// TaskGroupsUnmapped reports that check C13 failed: the task groups cannot be mapped here, so no stop of a task's
// tool processes by group can be confirmed (#940).
func (i *Isolation) TaskGroupsUnmapped() bool { return i != nil && i.groupsUnmapped.Load() }
