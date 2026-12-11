package server

import (
	"testing"
	"time"
)

// Retry mode of the automatic trigger (issue 92): a failed attempt is tried again by the scheduler after the delay,
// up to the cap, only when the retry setting is on; an operator stop, a completed run and a triaged finding are never
// retried; and a failing start does not stop the scheduler.

// failAuto marks the run failed a while ago (as if the engine had ended it), or stopped with an end code.
func (h *detHarness) endAuto(runID int64, status, endCode string) {
	h.t.Helper()
	if _, err := h.a.s.m.pg.Exec(`UPDATE finding_detections SET status=$2, end_code=$3, finished_at=now() - interval '1 hour' WHERE id=$1`,
		runID, status, endCode); err != nil {
		h.t.Fatal(err)
	}
}

func TestAutoDetectionRetryIsOffByDefaultAndBlocksAfterAFailure(t *testing.T) {
	h, sc := autoHarness(t)
	h.setAuto(settingDetectionAuto, true)
	f := h.extraFinding("retry off")
	sc.step()
	runs := h.autoRuns(f)
	if len(runs) != 1 {
		t.Fatalf("first attempt: %+v", runs)
	}
	h.endAuto(runs[0].ID, "failed", "load_error")
	detectionAutoRetryDelayOld := detectionAutoRetryDelay
	detectionAutoRetryDelay = time.Second
	t.Cleanup(func() { detectionAutoRetryDelay = detectionAutoRetryDelayOld })
	sc.step()
	sc.step()
	if got := len(h.autoRuns(f)); got != 1 {
		t.Fatalf("with retry off a failed attempt stays the only one: %d runs", got)
	}
}

func TestAutoDetectionRetryStartsTheNextAttemptAfterTheDelayAndStopsAtTheCap(t *testing.T) {
	h, sc := autoHarness(t)
	h.setAuto(settingDetectionAuto, true)
	h.setAuto(settingDetectionAutoRetry, true)
	old := detectionAutoRetryDelay
	detectionAutoRetryDelay = time.Minute
	t.Cleanup(func() { detectionAutoRetryDelay = old })
	f := h.extraFinding("retry on")
	sc.step()
	for attempt := 1; attempt <= detectionAutoRetryMax; attempt++ {
		runs := h.autoRuns(f)
		if len(runs) != attempt {
			t.Fatalf("before attempt %d ends: %d runs", attempt, len(runs))
		}
		var cur int64
		for _, r := range runs {
			if r.AutoAttempt == attempt {
				cur = r.ID
				if r.StartedBySubject != settingDetectionAuto {
					t.Errorf("attempt %d started by %q", attempt, r.StartedBySubject)
				}
			}
		}
		if cur == 0 {
			t.Fatalf("attempt %d missing: %+v", attempt, runs)
		}
		// While the attempt is active nothing new starts.
		sc.step()
		if len(h.autoRuns(f)) != attempt {
			t.Fatalf("a second run started while attempt %d is active", attempt)
		}
		// A failure younger than the delay is not retried yet.
		if _, err := h.a.s.m.pg.Exec(`UPDATE finding_detections SET status='failed', end_code='load_error', finished_at=now() WHERE id=$1`, cur); err != nil {
			t.Fatal(err)
		}
		sc.step()
		if len(h.autoRuns(f)) != attempt {
			t.Fatalf("attempt %d was retried before the delay", attempt)
		}
		h.endAuto(cur, "failed", "load_error")
		sc.step()
	}
	runs := h.autoRuns(f)
	if len(runs) != detectionAutoRetryMax {
		t.Fatalf("after the cap: %d runs, want %d", len(runs), detectionAutoRetryMax)
	}
	sc.step()
	if len(h.autoRuns(f)) != detectionAutoRetryMax {
		t.Fatal("a run beyond the cap started")
	}
}

func TestAutoDetectionRetryNeverFollowsAnOperatorStopOrACompletedRun(t *testing.T) {
	for _, tc := range []struct{ name, status, endCode string }{
		{"operator stop", "stopped", "operator_stop"},
		{"completed", "completed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, sc := autoHarness(t)
			h.setAuto(settingDetectionAuto, true)
			h.setAuto(settingDetectionAutoRetry, true)
			old := detectionAutoRetryDelay
			detectionAutoRetryDelay = time.Second
			t.Cleanup(func() { detectionAutoRetryDelay = old })
			f := h.extraFinding("no retry " + tc.name)
			sc.step()
			runs := h.autoRuns(f)
			if len(runs) != 1 {
				t.Fatalf("first attempt: %+v", runs)
			}
			h.endAuto(runs[0].ID, tc.status, tc.endCode)
			sc.step()
			sc.step()
			if got := len(h.autoRuns(f)); got != 1 {
				t.Fatalf("a retry followed %s: %d runs", tc.name, got)
			}
		})
	}
}

func TestAutoDetectionRetryNeedsAnAutomaticModeOn(t *testing.T) {
	h, sc := autoHarness(t)
	h.setAuto(settingDetectionAuto, true)
	h.setAuto(settingDetectionAutoRetry, true)
	old := detectionAutoRetryDelay
	detectionAutoRetryDelay = time.Second
	t.Cleanup(func() { detectionAutoRetryDelay = old })
	f := h.extraFinding("retry needs a mode")
	sc.step()
	runs := h.autoRuns(f)
	if len(runs) != 1 {
		t.Fatalf("first attempt: %+v", runs)
	}
	h.endAuto(runs[0].ID, "failed", "load_error")
	h.setAuto(settingDetectionAuto, false) // switched off: retry alone starts nothing
	sc.step()
	if got := len(h.autoRuns(f)); got != 1 {
		t.Fatalf("a retry started with both automatic modes off: %d runs", got)
	}
}
