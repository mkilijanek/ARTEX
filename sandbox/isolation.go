package sandbox

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
	logf   func(string, ...any)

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
	iso := &Isolation{layout: l, on: on, lab: labFromEnv(probe.Getenv, cfg.Logf), logf: cfg.Logf, pre: pre}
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
		// A trial proves nothing while a tool process from before the start is alive: it could give the answers.
		trial := run
		iso.mu.Lock()
		leftover := slices.ContainsFunc(iso.failed, func(c CheckResult) bool { return c.ID == "C10" })
		iso.mu.Unlock()
		if leftover {
			trial = func(context.Context, string, string) (string, error) {
				return "", errors.New("tool processes were left over at the start; restart to check again")
			}
		}
		if c, found := linkProtection(ctx, trial, l.ProcRoot, in.WorkDirParent); found {
			failed = append(failed, c)
		}
		lease.Release()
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
// so a value other than 1, or one that cannot be read, degrades the status. One exception: where the
// user namespace hides a setting (hiddenByUserNamespace), the protection itself is tried in tasksDir,
// and only a proof that it works stands in for the value. The result then says so, without degrading.
func linkProtection(ctx context.Context, run ScriptRunner, procRoot, tasksDir string) (CheckResult, bool) {
	var bad, proved []string
	var hard, sym error
	try := sync.OnceFunc(func() { hard, sym = tryLinkProtection(ctx, run, tasksDir) })
	for _, p := range []struct {
		file, what string
		tried      *error
	}{
		{"protected_hardlinks", "hard-link protection (fs.protected_hardlinks)", &hard},
		{"protected_symlinks", "symbolic-link protection (fs.protected_symlinks)", &sym},
	} {
		v, err := readLinkSysctl(filepath.Join(procRoot, "sys", "fs", p.file))
		switch {
		case hiddenByUserNamespace(procRoot, p.file, err):
			try()
			if err = *p.tried; err == nil {
				proved = append(proved, p.what)
			}
		case err != nil:
			err = fmt.Errorf("could not be verified: %w", err)
		case strings.TrimSpace(string(v)) != "1":
			err = errLinkProtectionOff
		}
		if err != nil {
			bad = append(bad, p.what+" "+err.Error())
		}
	}
	switch {
	case len(bad) > 0:
		return CheckResult{ID: "C11", Detail: strings.Join(bad, "; "), Degrades: true}, true
	case len(proved) > 0:
		return CheckResult{ID: "C11", Detail: strings.Join(proved, " and ") + " verified by a trial at the start, because only root of the host can read the setting"}, true
	}
	return CheckResult{}, false
}

var (
	errLinkProtectionOff = errors.New("is not enabled on the host")
	readLinkSysctl       = os.ReadFile      // replaced in tests
	isProcfs             = onProcfs         // replaced in tests
	linkTrialTimeout     = 45 * time.Second // as for the self-check; tests shorten it
)

// hiddenByUserNamespace reports the one read failure of a setting that is no reason to doubt it: the server runs in a
// user namespace, such as an unprivileged LXD container, and the kernel shows the setting to root of the host only.
// Each part of that is checked, and anything else is a failure like any other:
//   - the answer is EACCES, not EPERM;
//   - the server is not in the initial user namespace;
//   - the file is procfs itself, where a setting belongs to root of the host, and nothing mounted over it;
//   - its owner is shown as the overflow id, so that root has no id in this namespace;
//   - its mode shuts everybody else out, so the mode explains the answer, and no security module has to.
func hiddenByUserNamespace(procRoot, file string, err error) bool {
	if !errors.Is(err, syscall.EACCES) {
		return false
	}
	ids, err := os.ReadFile(filepath.Join(procRoot, "self", "uid_map"))
	if m := strings.Join(strings.Fields(string(ids)), " "); err != nil || m == "" || m == "0 0 4294967295" {
		return false
	}
	overflow, err := os.ReadFile(filepath.Join(procRoot, "sys", "kernel", "overflowuid"))
	if err != nil {
		return false
	}
	path := filepath.Join(procRoot, "sys", "fs", file)
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o004 != 0 || !isProcfs(path) {
		return false
	}
	uid, ok := fileUID(fi)
	return ok && uid != 0 && strconv.FormatUint(uint64(uid), 10) == strings.TrimSpace(string(overflow))
}

// linkTrialScript is the tool user's part of tryLinkProtection. It prints ok or the errno name.
const linkTrialScript = `python3 -I -S -c 'import errno, os
def link(name):
    try:
        os.link("shared/" + name, "shared/" + name + ".link")
        return "ok"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
print("c11.open=" + link("open"))
print("c11.closed=" + link("closed"))
os.symlink("closed", "shared/sym")'`

// tryLinkProtection tries both protections in a new directory under tasksDir, where tools and the server really meet,
// with the tool user's part done by a tool shell. nil means proved. Each verdict compares attempts that differ only in
// what the protection looks at, so a failure with another cause fails the other attempt too and proves nothing:
//   - hard links: the tool user can link a file of root that it may read and write, and gets EPERM for one it may not;
//   - symbolic links: root can follow the tool user's link, and gets EACCES once the directory is sticky, where it can
//     still follow a link of its own to the same file.
//
// The directory is safe from a tool process that should not be there. shared belongs to root, in a directory of root,
// so no tool can put a link in its place. Root is done with the files in it before tools may write there, and after
// that it only looks where a link leads, without opening what it finds.
func tryLinkProtection(ctx context.Context, run ScriptRunner, tasksDir string) (hard, sym error) {
	unproved := func(err error) error { return fmt.Errorf("could not be verified: %w", err) }
	dir, err := os.MkdirTemp(tasksDir, ".selfcheck-")
	if err != nil {
		return unproved(err), unproved(err)
	}
	shared := filepath.Join(dir, "shared")
	open, closed := filepath.Join(shared, "open"), filepath.Join(shared, "closed")
	defer func() {
		// closed first, so that nothing can be added while it is removed
		if err := cmp.Or(os.Chmod(shared, 0o700), os.RemoveAll(dir)); err != nil {
			hard, sym = cmp.Or(hard, unproved(err)), cmp.Or(sym, unproved(err))
		}
	}()
	// Chmod, because the umask cuts the mode of a new file
	err = cmp.Or(os.Mkdir(shared, 0o700), os.WriteFile(open, nil, 0o600), os.WriteFile(closed, nil, 0o600),
		os.Symlink("closed", filepath.Join(shared, "own")), os.Chmod(open, 0o666))
	target, terr := os.Lstat(closed)
	if err := cmp.Or(err, terr, os.Chmod(shared, 0o777), os.Chmod(dir, 0o711)); err != nil {
		return unproved(err), unproved(err)
	}
	cctx, cancel := context.WithTimeout(ctx, linkTrialTimeout)
	defer cancel()
	out, err := run(cctx, dir, linkTrialScript)
	if err != nil {
		err = unproved(fmt.Errorf("the tool user's part did not run: %w", err))
		return err, err
	}

	kv := parseProbeOutput(out)
	switch o, c := kv["c11.open"], kv["c11.closed"]; {
	case o == "ok" && c == "EPERM":
	case o == "ok" && c == "ok":
		hard = errLinkProtectionOff
	default:
		hard = unproved(fmt.Errorf("linking an open file: %q, a closed one: %q", o, c))
	}

	follow := func(name string) error {
		fi, err := os.Stat(filepath.Join(shared, name))
		if err == nil && !os.SameFile(fi, target) {
			err = fmt.Errorf("%s does not lead to the file of the trial", name)
		}
		return err
	}
	if err := cmp.Or(follow("closed"), follow("own"), follow("sym")); err != nil {
		return hard, unproved(err)
	}
	if err := cmp.Or(os.Chmod(shared, 0o777|os.ModeSticky), follow("closed"), follow("own")); err != nil {
		return hard, unproved(err)
	}
	switch err := follow("sym"); {
	case err == nil:
		sym = errLinkProtectionOff
	case !errors.Is(err, syscall.EACCES):
		sym = unproved(err)
	}
	return hard, sym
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
