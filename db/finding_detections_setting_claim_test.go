package db

import (
	"context"
	"testing"
)

// Issue 92 residual window: the worker's claim reads the automatic settings itself, in the statement that picks the
// run. These tests switch the setting inside the claim's own window (its advisory lock, held by the test), never
// with a sleep.

var detAutoKeys = []string{"detection_auto", "detection_auto_after_retest"}

func (x *detLayer) claimBySettings(ctx context.Context, autoCap int) (*ClaimedDetection, error) {
	return x.d.ClaimFindingDetectionBySettings(ctx, autoCap, detAutoKeys...)
}

func (x *detLayer) setSetting(key, value string) {
	x.t.Helper()
	if err := x.d.SetSetting(key, value); err != nil {
		x.t.Fatal(err)
	}
}

// The setting is on when the claim begins (so its stop sweep leaves the waiting automatic run alone) and is switched
// off before the pick: the pick sees the switch-off and does not start the run. The next claim stops it.
func TestAutoDetectionSettingsClaimSeesASwitchOffBeforeThePick(t *testing.T) {
	x := newDetLayer(t, "auto_setting_claim_off")
	x.setSetting("detection_auto", "true")
	auto, _, err := x.auto(x.finding(), false)
	if err != nil {
		t.Fatal(err)
	}
	c := x.claimAcrossBy(func(ctx context.Context) (*ClaimedDetection, error) { return x.claimBySettings(ctx, 2) }, func() {
		if st := x.status(auto.ID); st != "pending" {
			t.Fatalf("the claim's sweep ran with the setting on and changed the automatic run: status=%s", st)
		}
		x.setSetting("detection_auto", "false")
	})
	if c != nil {
		t.Fatalf("the claim started run %d after the setting was switched off", c.ID)
	}
	if st, n := x.status(auto.ID), x.attemptsOf(auto.ID); st != "pending" || n != 0 {
		t.Fatalf("the automatic run: status=%s attempts=%d", st, n)
	}
	if c, err := x.claimBySettings(x.ctx, 2); err != nil || c != nil {
		t.Fatalf("the next claim: %v %v", c, err)
	}
	if st, code := x.status(auto.ID), x.text(`SELECT COALESCE(end_code,'') FROM finding_detections WHERE id=$1`, auto.ID); st != "stopped" || code != "operator_stop" {
		t.Fatalf("after the next claim: status=%s end_code=%s", st, code)
	}
}

// The reverse switch inside the window: off when the claim begins, on before the pick. The sweep has already run
// with the setting off, so the waiting run is stopped and nothing is started; a run enqueued after the switch-on is
// started by the next claim.
func TestAutoDetectionSettingsClaimSeesASwitchOnBeforeThePick(t *testing.T) {
	x := newDetLayer(t, "auto_setting_claim_on")
	early, _, err := x.auto(x.finding(), false)
	if err != nil {
		t.Fatal(err)
	}
	c := x.claimAcrossBy(func(ctx context.Context) (*ClaimedDetection, error) { return x.claimBySettings(ctx, 2) }, func() {
		x.setSetting("detection_auto_after_retest", "1")
	})
	if c != nil {
		t.Fatalf("the claim started run %d, but its sweep stopped the waiting run", c.ID)
	}
	if st := x.status(early.ID); st != "stopped" {
		t.Fatalf("the run waiting while the setting was off: status=%s", st)
	}
	late, _, err := x.auto(x.finding(), false)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := x.claimBySettings(x.ctx, 2); err != nil || c == nil || c.ID != late.ID {
		t.Fatalf("with detection_auto_after_retest=1 the claim must take automatic run %d: %v %v", late.ID, c, err)
	}
}

// The settings are read as GetBool reads them: only "true" and "1" are on, an unset key is off, and no key at all
// means off. A manual run is claimed whatever the settings say; the uncapped claim reads them too.
func TestAutoDetectionSettingsClaimReadsTheSettingsAsGetBool(t *testing.T) {
	x := newDetLayer(t, "auto_setting_claim_values")
	x.setSetting("detection_auto", "TRUE")
	x.setSetting("detection_auto_after_retest", "yes")
	if x.d.GetBool("detection_auto", false) || x.d.GetBool("detection_auto_after_retest", false) {
		t.Fatal("setup: GetBool reads these values as on")
	}
	auto, _, err := x.auto(x.finding(), false)
	if err != nil {
		t.Fatal(err)
	}
	manual := x.create(x.finding(), "engine")
	if c, err := x.claimBySettings(x.ctx, 0); err != nil || c == nil || c.ID != manual.ID {
		t.Fatalf("with both settings off the claim must take the manual run %d: %v %v", manual.ID, c, err)
	}
	if st := x.status(auto.ID); st != "stopped" {
		t.Fatalf("the automatic run with both settings off: status=%s", st)
	}

	x.setSetting("detection_auto", "true")
	on, _, err := x.auto(x.finding(), false)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := x.d.ClaimFindingDetectionBySettings(x.ctx, 0); err != nil || c != nil {
		t.Fatalf("a claim with no setting key must treat the trigger as off: %v %v", c, err)
	}
	if st := x.status(on.ID); st != "stopped" {
		t.Fatalf("the automatic run claimed with no setting key: status=%s", st)
	}
	next, _, err := x.auto(x.finding(), false)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := x.claimBySettings(x.ctx, 0); err != nil || c == nil || c.ID != next.ID {
		t.Fatalf("with detection_auto=true the uncapped claim must take automatic run %d: %v %v", next.ID, c, err)
	}
}
