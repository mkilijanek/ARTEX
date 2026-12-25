package sandbox

import (
	"errors"
	"fmt"
	"strings"
)

// The deployment contract (#673, owner decision of 2026-12-25 on inactive tool isolation). The isolation status says
// what the drop achieved; the deployment mode says what the server lets run on top of it, so that a configuration
// without verified filesystem isolation is never operated or presented as a secure multi-user deployment:
//
//   - multi_user: the status is enforced. Analysts and administrators work as documented. The only mode that is a
//     supported multi-user deployment.
//   - admin_only: the status is degraded. Tools still run as the tool user, but a check failed, so the isolation is
//     not verified: analysts are read-only (server/router.go), administrators keep working.
//   - admin_lab: isolation is off (unavailable or disabled) and the operator set EnvAdminLab=1. Agent tools run with
//     the server user's access; administrators may run agent sessions, analysts are read-only. NOT a secure
//     multi-user deployment, and never shown as one.
//   - restricted: isolation is off and EnvAdminLab is not set. Fail-closed: no agent session that holds an
//     execution-capable tool starts, for any role; analysts are read-only.
//   - inactive: isolation was never activated. Only package tests run like this: cmd/artex activates before it builds
//     the manager and stops when activation fails (TestServerActivatesIsolationBeforeTheManager).

// EnvAdminLab is the operator's explicit statement that this server is a trusted, single-administrator lab in which
// agent tools may run with the server user's access. Only "1" turns it on; it is read from the environment at start.
const EnvAdminLab = "ARTEX_INSECURE_ADMIN_LAB"

// Deployment is the deployment mode derived from the status and the LAB flag.
type Deployment string

const (
	DeploymentMultiUser  Deployment = "multi_user"
	DeploymentAdminOnly  Deployment = "admin_only"
	DeploymentAdminLab   Deployment = "admin_lab"
	DeploymentRestricted Deployment = "restricted"
	DeploymentInactive   Deployment = "inactive"
)

// ErrExecutionNotIsolated is the refusal of an agent session that would hold an execution-capable tool while tool
// isolation is off and the LAB mode is not set.
var ErrExecutionNotIsolated = errors.New("execution_not_isolated")

// DeploymentFor derives the mode. A status this code does not know is restricted (fail-closed).
func DeploymentFor(st Status, lab bool) Deployment {
	switch st {
	case Enforced:
		return DeploymentMultiUser
	case Degraded:
		return DeploymentAdminOnly
	case Inactive:
		return DeploymentInactive
	case Unavailable, Disabled:
		if lab {
			return DeploymentAdminLab
		}
	}
	return DeploymentRestricted
}

// labFromEnv reads EnvAdminLab: exactly "1" turns it on. Any other non-empty value is logged and ignored.
func labFromEnv(getenv func(string) string, logf func(string, ...any)) bool {
	v := strings.TrimSpace(getenv(EnvAdminLab))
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

// ExecutionRefusal returns nil when an agent session may hold execution-capable tools, and otherwise an error that
// wraps ErrExecutionNotIsolated and says why. It refuses exactly in the restricted mode: tools would run with the
// server user's access (isolation off) and the operator has not declared a trusted administrator LAB.
func (i *Isolation) ExecutionRefusal() error {
	v := i.View()
	if DeploymentFor(v.Status, i.Lab()) != DeploymentRestricted {
		return nil
	}
	return fmt.Errorf("%w: tool isolation is %s (%s), so agent tools would run with the server user's access to every "+
		"account's data and archives; agent sessions with execution-capable tools are refused. Run the official image "+
		"with its default settings, or, for a trusted single-administrator lab that is not a multi-user deployment, set %s=1",
		ErrExecutionNotIsolated, v.Status, v.Reason, EnvAdminLab)
}

// logDeployment writes the deployment line of every start, and the warning of the modes that are not multi_user.
func (i *Isolation) logDeployment() {
	d := i.Deployment()
	i.logf("[isolation] deployment=%s multi_user_supported=%t lab=%t", d, d == DeploymentMultiUser, i.Lab())
	switch d {
	case DeploymentAdminOnly:
		i.logf("[isolation] WARNING tool isolation is not verified: analyst accounts are read-only until it is enforced")
	case DeploymentAdminLab:
		i.logf("[isolation] WARNING %s=1: trusted administrator LAB mode. Agent tools run with the server user's access. "+
			"This is NOT a secure multi-user deployment and is not supported as one; analyst accounts are read-only", EnvAdminLab)
	case DeploymentRestricted:
		i.logf("[isolation] WARNING agent sessions with execution-capable tools are refused for every account, and analyst "+
			"accounts are read-only, until tool isolation is active. A trusted single-administrator lab may set %s=1 "+
			"(not a secure multi-user deployment)", EnvAdminLab)
	}
	if i.Lab() && d == DeploymentMultiUser {
		i.logf("[isolation] %s=1 is set but tool isolation is enforced; the LAB mode has no effect", EnvAdminLab)
	}
}
