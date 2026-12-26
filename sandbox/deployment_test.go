package sandbox

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// The owner's final matrix of #673 (2026-12-26), row by row: who may hold execution-capable tools.
func TestAuthorizeMatrix(t *testing.T) {
	const allow, deny = true, false
	for _, c := range []struct {
		st               Status
		lab              bool
		admin, ana, none bool
	}{
		{Enforced, false, allow, allow, allow},
		{Enforced, true, allow, allow, allow},
		{Degraded, false, deny, deny, deny},
		{Degraded, true, allow, deny, deny},
		{Unavailable, false, deny, deny, deny},
		{Unavailable, true, allow, deny, deny},
		{Disabled, false, deny, deny, deny},
		{Disabled, true, allow, deny, deny},
		{Inactive, false, deny, deny, deny},
		{Inactive, true, deny, deny, deny},
		{Status("bogus"), true, deny, deny, deny},
		{Status(""), true, deny, deny, deny},
	} {
		for who, want := range map[Initiator]bool{InitiatorAdmin: c.admin, InitiatorAnalyst: c.ana, InitiatorNone: c.none} {
			err := authorizeStatus(c.st, c.lab, who, false)
			if (err == nil) != want || (err != nil && !errors.Is(err, ErrExecutionNotIsolated)) {
				t.Errorf("status=%q lab=%v initiator=%q: err=%v, want allow=%v", c.st, c.lab, who, err, want)
			}
		}
	}
	// The test-only override: inactive counts as enforced in a test binary, and nothing else changes.
	if !inTestBinary() || authorizeStatus(Inactive, false, InitiatorNone, true) != nil || authorizeStatus(Degraded, false, InitiatorAdmin, true) == nil {
		t.Fatal("test-only override")
	}
	if AuthorizeStatus(Inactive, false, InitiatorNone) != nil {
		t.Fatal("AuthorizeStatus must apply the test override in a test binary")
	}
}

func TestDeploymentFor(t *testing.T) {
	for _, c := range []struct {
		st   Status
		lab  bool
		want Deployment
	}{
		{Enforced, false, DeploymentMultiUser}, {Enforced, true, DeploymentMultiUser},
		{Degraded, false, DeploymentRestricted}, {Degraded, true, DeploymentAdminLab},
		{Unavailable, false, DeploymentRestricted}, {Unavailable, true, DeploymentAdminLab},
		{Disabled, false, DeploymentRestricted}, {Disabled, true, DeploymentAdminLab},
		{Inactive, false, DeploymentInactive},
		{Status("bogus"), true, DeploymentRestricted},
	} {
		if got := DeploymentFor(c.st, c.lab); got != c.want {
			t.Errorf("DeploymentFor(%q, %v) = %s, want %s", c.st, c.lab, got, c.want)
		}
	}
}

func TestLabFlagIsExactlyOne(t *testing.T) {
	var logs []string
	logf := func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	for v, want := range map[string]bool{"1": true, "": false, " 1": false, "1 ": false, "true": false, "yes": false, "on": false} {
		if got := labFromEnv(func(string) string { return v }, logf); got != want {
			t.Errorf("%q: lab=%v", v, got)
		}
	}
}

func TestInitiatorContext(t *testing.T) {
	ctx := context.Background()
	if InitiatorFrom(ctx) != InitiatorNone {
		t.Fatal("default initiator")
	}
	if InitiatorFrom(WithInitiator(ctx, InitiatorAdmin)) != InitiatorAdmin {
		t.Fatal("round trip")
	}
}

func isoWith(st Status, lab bool, logs *[]string) *Isolation {
	return &Isolation{status: st, view: View{Status: st, Reason: "why", Warnings: []string{}}, lab: lab,
		logf: func(f string, a ...any) { *logs = append(*logs, fmt.Sprintf(f, a...)) }}
}

func TestViewAndLogDeployment(t *testing.T) {
	var logs []string
	for _, st := range []Status{Enforced, Degraded, Unavailable, Disabled, Inactive} {
		for _, lab := range []bool{false, true} {
			v := isoWith(st, lab, &logs).View()
			if v.Deployment != DeploymentFor(st, lab) || v.MultiUserSupported != (st == Enforced) || v.LabMode != lab {
				t.Errorf("%s lab=%v: view %+v", st, lab, v)
			}
		}
	}
	logs = nil
	isoWith(Degraded, true, &logs).logDeployment()
	if all := strings.Join(logs, "\n"); !strings.Contains(all, "deployment=admin_lab") || !strings.Contains(all, "NOT a secure multi-user deployment") {
		t.Errorf("lab: %q", logs)
	}
	logs = nil
	isoWith(Unavailable, false, &logs).logDeployment()
	if all := strings.Join(logs, "\n"); !strings.Contains(all, "deployment=restricted") || !strings.Contains(all, "refused for every account") {
		t.Errorf("restricted: %q", logs)
	}
	logs = nil
	isoWith(Enforced, false, &logs).logDeployment()
	if len(logs) != 1 || logs[0] != "[isolation] deployment=multi_user multi_user_supported=true lab=false" {
		t.Errorf("enforced: %q", logs)
	}
}

type recordingKiller struct{ kills chan struct{} }

func (k *recordingKiller) KillAll(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err // a sweep bound to a cancelled context kills nothing
	}
	k.kills <- struct{}{}
	return nil
}
func (k *recordingKiller) Left(context.Context) (int, error) { return 0, nil }

// A tool call refused after a status change ends the tool user's processes (forced sweep, even with leases held), at
// most once a minute; with isolation off there is no tool user and nothing to end.
func TestEndToolProcessesSweepsOnceAMinute(t *testing.T) {
	var logs []string
	k := &recordingKiller{kills: make(chan struct{}, 4)}
	iso := isoWith(Degraded, false, &logs)
	iso.on = true
	iso.leases = NewLeases(k, LeaseOptions{})
	held, err := iso.leases.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // the refused session's context is going away; the sweep must not depend on it
	iso.EndToolProcesses(ctx)
	select {
	case <-k.kills:
	case <-time.After(5 * time.Second):
		t.Fatal("no forced sweep after the refusal")
	}
	iso.EndToolProcesses(t.Context())
	select {
	case <-k.kills:
		t.Fatal("second sweep within a minute")
	case <-time.After(200 * time.Millisecond):
	}
	off := isoWith(Unavailable, false, &logs)
	off.leases = NewLeases(k, LeaseOptions{})
	off.EndToolProcesses(t.Context())
	select {
	case <-k.kills:
		t.Fatal("sweep with isolation off")
	case <-time.After(100 * time.Millisecond):
	}
}
