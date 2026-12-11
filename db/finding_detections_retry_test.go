package db

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// Retry mode of the automatic trigger (issue 92, owner decision of 2026-11-20): retry only after a failure, with a
// delay and a cap; never after an operator stop, a finding triaged away, a deleted session or a completed run.

func (x *detLayer) autoMax(finding int64, retry bool, max int) (*FindingDetection, bool, error) {
	x.t.Helper()
	run, _, created, err := x.d.CreateFindingDetection(x.ctx, CreateDetectionInput{FindingID: finding, Path: "engine",
		TriggerKind: "auto", AutoNext: true, AutoRetry: retry, AutoMaxAttempts: max, StartedByKind: "system", StartedBySubject: "detection_auto"})
	return run, created, err
}

func (x *detLayer) candidates(minAge time.Duration, max int) []int64 {
	x.t.Helper()
	ids, err := x.d.DetectionAutoRetryCandidates(x.ctx, minAge, max, 100)
	if err != nil {
		x.t.Fatal(err)
	}
	return ids
}

func TestAutoRetryCandidateAfterAFailureOnlyOnceTheDelayHasPassed(t *testing.T) {
	x := newDetLayer(t, "auto_retry_delay")
	f := x.finding()
	run, _, err := x.autoMax(f, true, 3)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(x.candidates(0, 3), f) {
		t.Fatal("an active run is a candidate")
	}
	x.exec(`UPDATE finding_detections SET status='failed', end_code='load_error', finished_at=now() WHERE id=$1`, run.ID)
	if slices.Contains(x.candidates(time.Hour, 3), f) {
		t.Fatal("a failure that just ended is a candidate before the delay")
	}
	x.exec(`UPDATE finding_detections SET finished_at=now() - interval '2 hours' WHERE id=$1`, run.ID)
	if !slices.Contains(x.candidates(time.Hour, 3), f) {
		t.Fatal("a failure older than the delay is not a candidate")
	}
	// A stop by a restart is retried like a failure.
	x.exec(`UPDATE finding_detections SET status='stopped', end_code='restart' WHERE id=$1`, run.ID)
	if !slices.Contains(x.candidates(time.Hour, 3), f) {
		t.Fatal("a run stopped by a restart is not a candidate")
	}
	r2, created, err := x.autoMax(f, true, 3)
	if err != nil || !created || r2.AutoAttempt != 2 {
		t.Fatalf("retry: %+v created=%t err=%v", r2, created, err)
	}
	if slices.Contains(x.candidates(0, 3), f) {
		t.Fatal("a finding with an active retry is a candidate")
	}
}

func TestAutoRetryIsCappedAtTheMaximumNumberOfAttempts(t *testing.T) {
	x := newDetLayer(t, "auto_retry_cap")
	f := x.finding()
	for attempt := 1; attempt <= 3; attempt++ {
		run, created, err := x.autoMax(f, true, 3)
		if err != nil || !created || run.AutoAttempt != attempt {
			t.Fatalf("attempt %d: %+v created=%t err=%v", attempt, run, created, err)
		}
		x.exec(`UPDATE finding_detections SET status='failed', end_code='load_error', finished_at=now() - interval '2 hours' WHERE id=$1`, run.ID)
	}
	if _, _, err := x.autoMax(f, true, 3); !errors.Is(err, ErrDetectionAutoRunExists) {
		t.Fatalf("a fourth attempt with a cap of 3: err=%v", err)
	}
	if slices.Contains(x.candidates(time.Hour, 3), f) {
		t.Fatal("a finding at the cap is a candidate")
	}
}

func TestAutoRetryNeverFollowsAStopByAnOperatorOrATriagedFindingOrACompletedRun(t *testing.T) {
	for _, tc := range []struct {
		name, status, endCode string
	}{
		{"operator stop", "stopped", "operator_stop"},
		{"finding excluded", "stopped", "finding_excluded"},
		{"session deleted", "stopped", "conversation_deleted"},
		{"completed", "completed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newDetLayer(t, "auto_retry_never")
			f := x.finding()
			run, _, err := x.autoMax(f, true, 3)
			if err != nil {
				t.Fatal(err)
			}
			x.exec(`UPDATE finding_detections SET status=$2, end_code=$3, finished_at=now() - interval '2 hours' WHERE id=$1`, run.ID, tc.status, tc.endCode)
			if slices.Contains(x.candidates(time.Hour, 3), f) {
				t.Fatal("listed as a retry candidate")
			}
			if _, _, err := x.autoMax(f, true, 3); !errors.Is(err, ErrDetectionAutoRunExists) {
				t.Fatalf("a retry after %s: err=%v", tc.name, err)
			}
		})
	}
}

func TestAutoRetrySkipsAFindingWithANewerCompletedManualRun(t *testing.T) {
	x := newDetLayer(t, "auto_retry_manual")
	f := x.finding()
	run, _, err := x.autoMax(f, true, 3)
	if err != nil {
		t.Fatal(err)
	}
	x.exec(`UPDATE finding_detections SET status='failed', end_code='load_error', finished_at=now() - interval '2 hours' WHERE id=$1`, run.ID)
	if !slices.Contains(x.candidates(time.Hour, 3), f) {
		t.Fatal("setup: the failed attempt is not a candidate")
	}
	manual, _, _, err := x.d.CreateFindingDetection(x.ctx, CreateDetectionInput{FindingID: f, Path: "engine"})
	if err != nil {
		t.Fatal(err)
	}
	x.exec(`UPDATE finding_detections SET status='completed', finished_at=now() WHERE id=$1`, manual.ID)
	if slices.Contains(x.candidates(time.Hour, 3), f) {
		t.Fatal("a finding with a newer completed manual run is a retry candidate")
	}
}

func TestAutoRetrySkipsAFindingInAnExcludedStatus(t *testing.T) {
	x := newDetLayer(t, "auto_retry_status")
	f := x.finding()
	run, _, err := x.autoMax(f, true, 3)
	if err != nil {
		t.Fatal(err)
	}
	x.exec(`UPDATE finding_detections SET status='failed', end_code='load_error', finished_at=now() - interval '2 hours' WHERE id=$1`, run.ID)
	x.exec(`UPDATE findings SET status='false_positive' WHERE id=$1`, f)
	if slices.Contains(x.candidates(time.Hour, 3), f) {
		t.Fatal("a false positive is a retry candidate")
	}
}
