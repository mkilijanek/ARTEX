package sandbox

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"time"
)

// The deployment contract of #673 (owner decisions of 2026-12-26). The isolation status says what the drop achieved;
// Authorize says who may hold execution-capable tools on top of it. It is the one check for every execution path: the
// agent session guard (at session creation and before every tool call), the stdio MCP spawn and the custom tool test.
//
//	status                   | administrator              | analyst      | no initiator (automatic work)
//	enforced                 | allow                      | allow (RBAC) | allow
//	degraded, LAB off        | deny                       | deny         | deny
//	degraded, LAB on         | allow (flagged)            | deny         | deny
//	unavailable/disabled     | deny; with LAB on: allow   | deny         | deny
//	inactive, unknown        | deny                       | deny         | deny
//
// The LAB mode (EnvAdminLab=1) is the operator's explicit statement that the server is a trusted, single-administrator
// lab. It never overrides RBAC, network or tool policy: it only lets an administrator's own sessions hold tools while
// isolation is not verified. Work that no administrator started in this request (resumed task workers, planner rounds,
// intents, retests, start-up MCP discovery) has no initiator and gets no tools unless isolation is enforced.
//
// "inactive" (isolation never activated) is denied like an unknown status. Only a Go test binary may treat it as
// enforced (inTestBinary), so package tests that never activate isolation keep running; the server binary cannot.

// EnvAdminLab turns the trusted administrator LAB mode on. Only the exact value "1" does; it is read from the
// environment once, at start, and is never set automatically.
const EnvAdminLab = "ARTEX_INSECURE_ADMIN_LAB"

// Deployment is the mode derived from the status and the LAB flag, for the log, /api/stats and the banner.
type Deployment string

const (
	DeploymentMultiUser  Deployment = "multi_user" // enforced: the only supported multi-user deployment
	DeploymentAdminLab   Deployment = "admin_lab"  // not enforced, LAB on: administrator sessions only, flagged
	DeploymentRestricted Deployment = "restricted" // not enforced, LAB off (or unknown): no tools for anyone
	DeploymentInactive   Deployment = "inactive"   // never activated (tests)
)

// Initiator is who started the work a session or a process belongs to.
type Initiator string

const (
	InitiatorNone    Initiator = ""        // automatic work: no request of an account started it
	InitiatorAdmin   Initiator = "admin"   // an administrator's request
	InitiatorAnalyst Initiator = "analyst" // an analyst's request
)

type initiatorKey struct{}

// WithInitiator records who started the work carried by ctx. Code that starts an agent turn or a tool process on
// behalf of a request sets it from the authenticated principal; nothing else may.
func WithInitiator(ctx context.Context, who Initiator) context.Context {
	return context.WithValue(ctx, initiatorKey{}, who)
}

// InitiatorFrom returns the initiator recorded in ctx, or InitiatorNone.
func InitiatorFrom(ctx context.Context) Initiator {
	if ctx == nil {
		return InitiatorNone
	}
	if who, ok := ctx.Value(initiatorKey{}).(Initiator); ok {
		return who
	}
	return InitiatorNone
}

// ErrExecutionNotIsolated is the refusal of execution-capable tools by Authorize.
var ErrExecutionNotIsolated = errors.New("execution_not_isolated")

// DeploymentFor derives the mode. A status this code does not know is restricted (fail-closed).
func DeploymentFor(st Status, lab bool) Deployment {
	switch st {
	case Enforced:
		return DeploymentMultiUser
	case Inactive:
		return DeploymentInactive
	case Degraded, Unavailable, Disabled:
		if lab {
			return DeploymentAdminLab
		}
	}
	return DeploymentRestricted
}

// inTestBinary reports whether this is a Go test binary: testing.MainStart registers the -test.v flag before any
// test runs, and the server binary neither imports the testing package (session_guard_arch_test.go) nor defines the
// flag. It is evaluated at call time, not at package init, when the flag is not registered yet. Renaming the server
// binary does not change it.
func inTestBinary() bool { return flag.Lookup("test.v") != nil }

// AuthorizeStatus is the decision table.
func AuthorizeStatus(st Status, lab bool, who Initiator) error {
	return authorizeStatus(st, lab, who, inTestBinary())
}

// authorizeStatus is the table with the test-only override made explicit: inTest is true only in a test binary,
// where an isolation that was never activated counts as enforced.
func authorizeStatus(st Status, lab bool, who Initiator, inTest bool) error {
	if st == Inactive && inTest {
		st = Enforced
	}
	notVerified := st == Degraded || st == Unavailable || st == Disabled
	switch {
	case st == Enforced:
		return nil
	case notVerified && lab && who == InitiatorAdmin:
		return nil
	}
	why := "the trusted administrator LAB mode is not set"
	switch {
	case !notVerified:
		why = "the isolation status is not known to be safe"
	case lab && who == InitiatorAnalyst:
		why = "the LAB mode admits administrator sessions only"
	case lab:
		why = "the LAB mode admits only work an administrator started, not automatic work"
	}
	return fmt.Errorf("%w: tool isolation is %s and %s, so tools would run with access to every account's data "+
		"and archives; execution-capable tools are refused. Run the official image with its default settings "+
		"(isolation enforced); a trusted single-administrator lab may set %s=1 (not a secure multi-user deployment)",
		ErrExecutionNotIsolated, st, why, EnvAdminLab)
}

// labFromEnv reads EnvAdminLab: exactly "1" turns it on (no trimming). Any other non-empty value is logged and ignored.
func labFromEnv(getenv func(string) string, logf func(string, ...any)) bool {
	v := getenv(EnvAdminLab)
	if v == "" {
		return false
	}
	if v == "1" {
		return true
	}
	logf("[isolation] %s=%q is not recognised and is ignored; only \"1\" turns the trusted administrator LAB mode on", EnvAdminLab, v)
	return false
}

// Lab reports whether the operator set the trusted administrator LAB mode.
func (i *Isolation) Lab() bool { return i != nil && i.lab }

// Deployment returns the current deployment mode.
func (i *Isolation) Deployment() Deployment { return DeploymentFor(i.Status(), i.Lab()) }

// Authorize is the centralized check: nil when work started by who may hold execution-capable tools now, otherwise
// an error wrapping ErrExecutionNotIsolated. The status is read on every call, so a change at run time applies to the
// next session and the next tool call.
func (i *Isolation) Authorize(who Initiator) error {
	return AuthorizeStatus(i.Status(), i.Lab(), who)
}

// EndToolProcesses kills every tool process after Authorize started refusing (isolation dropped at run time): the
// sessions lose their tools, and background processes they started must not outlive the decision. It is rate limited
// to one kill a minute and does nothing when the drop chain is off (there is no separate tool user to kill).
func (i *Isolation) EndToolProcesses(ctx context.Context) {
	i.endToolProcesses(ctx, false, "tools refused after a status change")
}

// endToolProcesses is EndToolProcesses with the rate limit made explicit: force skips it (the status transition out of
// enforced, statusChanged). It must not be called with mu held.
func (i *Isolation) endToolProcesses(ctx context.Context, force bool, why string) {
	if i == nil || !i.on || i.leases == nil {
		return
	}
	i.mu.Lock()
	due := force || time.Since(i.lastEnd) >= time.Minute
	if due {
		i.lastEnd = time.Now()
	}
	i.mu.Unlock()
	if !due {
		return
	}
	go func() {
		res, err := i.leases.Sweep(context.WithoutCancel(ctx), true)
		i.logf("[isolation] %s: tool processes killed (left=%d, err=%v)", why, res.Left, err)
	}()
}

// logDeployment writes the deployment line of every start, and the warning of every mode but multi_user.
func (i *Isolation) logDeployment() {
	d := i.Deployment()
	i.logf("[isolation] deployment=%s multi_user_supported=%t lab=%t", d, d == DeploymentMultiUser, i.Lab())
	switch d {
	case DeploymentAdminLab:
		i.logf("[isolation] WARNING %s=1: trusted administrator LAB mode. Tools of sessions an administrator starts run "+
			"without verified isolation. This is NOT a secure multi-user deployment and is not supported as one; analysts "+
			"and automatic work (task workers, planner rounds, retests) get no tools", EnvAdminLab)
	case DeploymentRestricted:
		i.logf("[isolation] WARNING execution-capable tools are refused for every account and for automatic work until "+
			"tool isolation is enforced. A trusted single-administrator lab may set %s=1 (not a secure multi-user deployment)", EnvAdminLab)
	}
	if i.Lab() && d == DeploymentMultiUser {
		i.logf("[isolation] %s=1 is set but tool isolation is enforced; the LAB mode has no effect", EnvAdminLab)
	}
}
