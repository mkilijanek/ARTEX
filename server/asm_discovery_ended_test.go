package server

// Tests of the quiet stop of the deterministic executors when the run ended before they began (#386, after #612): the
// work writes of asmWorkBegin and asmDiscoveryCurrent refuse an ended run with db.ErrASMRunNotRunning, and the executors
// stop on it as they do when the claim refuses the run. Synthetic data only.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// A run that ended before the executors began: every stage stops quietly, no stage reports <stage>_error and nothing
// is logged as a stage error.
func TestASMEndedRunBeforeWorkBeginStopsQuietly(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	if _, err := f.s.m.pg.FailASMRun(context.Background(), run.ID, "test"); err != nil {
		t.Fatal(err)
	}
	for name, exec := range map[string]func(context.Context, *asmSession) error{
		"discovery": f.s.asmRunDiscovery, "fingerprint": f.s.asmRunFingerprint, "baseline": f.s.asmRunBaselineRest,
	} {
		if err := exec(context.Background(), ses); err != nil {
			t.Errorf("%s executor on an ended run: %v, want nil", name, err)
		}
	}
	logs := asmCaptureLog(t)
	stop := f.s.asmRunPipeline(context.Background(), ses)
	if strings.HasSuffix(stop, "_error") {
		t.Fatalf("pipeline on an ended run: stop %q", stop)
	}
	for _, bad := range []string{"stage:", "retire stale work", "recover work"} {
		if strings.Contains(logs.String(), bad) {
			t.Fatalf("pipeline on an ended run logged %q:\n%s", bad, logs.String())
		}
	}
	if len(f.resolverCalls()) != 0 || len(f.lookupCalls()) != 0 {
		t.Fatalf("an ended run did work: resolver %v lookups %v", f.resolverCalls(), f.lookupCalls())
	}
}

// Any other error of asmWorkBegin still surfaces: a run that does not exist fails the stage with retire stale work.
func TestASMWorkBeginOtherErrorStillSurfaces(t *testing.T) {
	f := discFixture(t, "")
	_, ses := discSession(t, f)
	gone := *ses.run
	gone.ID = 1 << 40
	bad := *ses
	bad.run = &gone
	err := f.s.asmRunDiscovery(context.Background(), &bad)
	if err == nil || errors.Is(err, db.ErrASMRunNotRunning) || !strings.Contains(err.Error(), "retire stale work") {
		t.Fatalf("executor on a missing run: %v, want a retire stale work error", err)
	}
	logs := asmCaptureLog(t)
	if stop := f.s.asmRunPipeline(context.Background(), &bad); stop != "discovery_error" {
		t.Fatalf("pipeline on a missing run: stop %q, want discovery_error", stop)
	}
	if !strings.Contains(logs.String(), "retire stale work") {
		t.Fatalf("the stage error was not logged:\n%s", logs.String())
	}
}

// asmDiscoveryChangePolicy changes the limits (the policy revision) of the schedule of f.
func asmDiscoveryChangePolicy(t *testing.T, f *asmFixture) {
	t.Helper()
	if _, err := f.s.m.pg.Exec(`UPDATE asm_schedules SET limits=$1::jsonb WHERE id=$2`,
		`{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)","rps_global":2}`, f.sched.ID); err != nil {
		t.Fatal(err)
	}
}

// The schedule's revision changed and the run ended before the revalidation of the claim loop: asmDiscoveryCurrent
// leaves the ended run to the claim (nil), not a retire stale work error.
func TestASMDiscoveryCurrentOnEndedRunIsQuiet(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	rev, err := asmDiscoveryRevision(ses)
	if err != nil {
		t.Fatal(err)
	}
	asmDiscoveryChangePolicy(t, f)
	if _, err := f.s.m.pg.FailASMRun(context.Background(), run.ID, "test"); err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithConvID(context.Background(), *run.ConversationID)
	if err := f.s.asmDiscoveryCurrent(ctx, run.ID, rev); err != nil {
		t.Fatalf("revalidation of an ended run: %v, want nil", err)
	}
}

// Any other error of the retire in asmDiscoveryCurrent still surfaces.
func TestASMDiscoveryCurrentOtherErrorStillSurfaces(t *testing.T) {
	f := discFixture(t, "")
	run, ses := discSession(t, f)
	rev, err := asmDiscoveryRevision(ses)
	if err != nil {
		t.Fatal(err)
	}
	asmDiscoveryChangePolicy(t, f)
	ctx := intercept.WithConvID(context.Background(), *run.ConversationID)
	err = f.s.asmDiscoveryCurrent(ctx, 1<<40, rev)
	if err == nil || errors.Is(err, db.ErrASMRunNotRunning) || !strings.Contains(err.Error(), "retire stale work") {
		t.Fatalf("revalidation of a missing run: %v, want a retire stale work error", err)
	}
}
