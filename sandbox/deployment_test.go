package sandbox

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// The deployment contract of #673 (Q5): only enforced is multi_user; isolation off is restricted unless the LAB mode
// is set; an unknown status is restricted.
func TestDeploymentFor(t *testing.T) {
	for _, c := range []struct {
		st   Status
		lab  bool
		want Deployment
	}{
		{Enforced, false, DeploymentMultiUser}, {Enforced, true, DeploymentMultiUser},
		{Degraded, false, DeploymentAdminOnly}, {Degraded, true, DeploymentAdminOnly},
		{Unavailable, false, DeploymentRestricted}, {Unavailable, true, DeploymentAdminLab},
		{Disabled, false, DeploymentRestricted}, {Disabled, true, DeploymentAdminLab},
		{Inactive, false, DeploymentInactive},
		{Status("bogus"), true, DeploymentRestricted}, {Status(""), false, DeploymentRestricted},
	} {
		if got := DeploymentFor(c.st, c.lab); got != c.want {
			t.Errorf("DeploymentFor(%q, %v) = %s, want %s", c.st, c.lab, got, c.want)
		}
	}
}

func isoWith(st Status, lab bool, logs *[]string) *Isolation {
	return &Isolation{status: st, view: View{Status: st, Reason: "why", Warnings: []string{}}, lab: lab,
		logf: func(f string, a ...any) { *logs = append(*logs, fmt.Sprintf(f, a...)) }}
}

// ExecutionRefusal refuses exactly the restricted mode, with a typed error; View carries the mode for /api/stats.
func TestExecutionRefusalAndView(t *testing.T) {
	var logs []string
	for _, st := range []Status{Enforced, Degraded, Unavailable, Disabled, Inactive, Status("bogus")} {
		for _, lab := range []bool{false, true} {
			i := isoWith(st, lab, &logs)
			err := i.ExecutionRefusal()
			wantRefused := DeploymentFor(st, lab) == DeploymentRestricted
			if wantRefused != (err != nil) || (err != nil && !errors.Is(err, ErrExecutionNotIsolated)) {
				t.Errorf("%s lab=%v: err %v, want refused=%v", st, lab, err, wantRefused)
			}
			v := i.View()
			if v.Deployment != DeploymentFor(st, lab) || v.MultiUserSupported != (st == Enforced) || v.LabMode != lab {
				t.Errorf("%s lab=%v: view %+v", st, lab, v)
			}
		}
	}
}

// The start-up log names the mode and, for every mode but multi_user, says it is not a secure multi-user deployment
// or what is refused.
func TestLogDeployment(t *testing.T) {
	for st, want := range map[Status]string{
		Degraded:    "analyst accounts are read-only",
		Unavailable: "agent sessions with execution-capable tools are refused",
	} {
		var logs []string
		isoWith(st, false, &logs).logDeployment()
		if !strings.Contains(strings.Join(logs, "\n"), want) || !strings.Contains(logs[0], "multi_user_supported=false") {
			t.Errorf("%s: %q", st, logs)
		}
	}
	var logs []string
	isoWith(Disabled, true, &logs).logDeployment()
	if all := strings.Join(logs, "\n"); !strings.Contains(all, "deployment=admin_lab") || !strings.Contains(all, "NOT a secure multi-user deployment") {
		t.Errorf("lab: %q", logs)
	}
	logs = nil
	isoWith(Enforced, false, &logs).logDeployment()
	if len(logs) != 1 || logs[0] != "[isolation] deployment=multi_user multi_user_supported=true lab=false" {
		t.Errorf("enforced: %q", logs)
	}
}
