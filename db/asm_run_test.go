package db

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func asmArtifactNames(t *testing.T, d *DB, runID int64) map[string]bool {
	t.Helper()
	arts, err := d.ListASMRunArtifacts(context.Background(), runID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, a := range arts {
		out[a.Name] = true
	}
	return out
}

// asmMarkImported gives the schedule its legacy import marker, as every schedule has once the import of #386 ran: the
// retention then follows retention_runs alone (a pending import's selection is kept, see
// TestASMLegacyRetentionProtectsExactlyTheSelection).
func asmMarkImported(t *testing.T, d *DB, scheduleID int64) {
	t.Helper()
	if _, err := d.Exec(`INSERT INTO asm_legacy_imports (schedule_id, counts, over_cap) VALUES ($1, '{}'::jsonb, false)`, scheduleID); err != nil {
		t.Fatal(err)
	}
}

func asmAddRun(t *testing.T, d *DB, scheduleID int64, status string, complete bool) *ASMRun {
	t.Helper()
	run, err := d.CreateASMRun(context.Background(), ASMRun{ScheduleID: scheduleID, Status: status, Complete: complete})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range ASMArtifactNames {
		if _, err := d.PutASMRunArtifact(context.Background(), run.ID, n, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	return run
}

// ADR 13, question 5: the artifacts of the last 10 runs, actions.log of the last 3, per schedule.
func TestPruneASMArtifactsDefaultsAndOtherSchedule(t *testing.T) {
	d := asmTestDB(t)
	ctx := context.Background()
	s := asmCreate(t, d, asmTestInput("asm-prune"))
	other := asmCreate(t, d, asmTestInput("asm-prune-other"))
	asmMarkImported(t, d, s.ID)
	var runs []*ASMRun
	for range 12 {
		runs = append(runs, asmAddRun(t, d, s.ID, ASMRunComplete, true))
	}
	otherRun := asmAddRun(t, d, other.ID, ASMRunComplete, true)
	skipped, err := d.RecordASMSkippedRun(ctx, s.ID, ASMRunSkippedOverlap, "busy", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.PruneASMArtifacts(ctx, s.ID, s.RetentionRuns, s.ActionsLogRuns); err != nil {
		t.Fatal(err)
	}
	for i, r := range runs {
		got := asmArtifactNames(t, d, r.ID)
		age := len(runs) - 1 - i // 0 is the newest
		switch {
		case age >= 10 && i < len(runs)-1 && len(got) != 0:
			t.Errorf("run %d (age %d) kept %v", r.ID, age, got)
		case age < 10 && age >= 3 && (len(got) != len(ASMArtifactNames)-1 || got["actions.log"]):
			t.Errorf("run %d (age %d): want every file but actions.log, got %v", r.ID, age, got)
		case age < 3 && len(got) != len(ASMArtifactNames):
			t.Errorf("run %d (age %d): want all %d, got %v", r.ID, age, len(ASMArtifactNames), got)
		}
	}
	// A skipped row does not count as a run and the other schedule is untouched.
	if n := len(asmArtifactNames(t, d, otherRun.ID)); n != len(ASMArtifactNames) {
		t.Errorf("another schedule lost artifacts: %d left", n)
	}
	if _, err := d.GetASMRun(ctx, skipped.ID); err != nil {
		t.Errorf("a skipped row was removed: %v", err)
	}
	// The run rows stay.
	if got, _ := d.ListASMRuns(ctx, s.ID, 500); len(got) != 13 {
		t.Errorf("run rows: %d, want 13", len(got))
	}
}

// After a string of partial runs the baseline must keep its inventory, or every later run would find it unreadable.
func TestPruneASMArtifactsKeepsTheBaseline(t *testing.T) {
	d := asmTestDB(t)
	ctx := context.Background()
	s := asmCreate(t, d, asmTestInput("asm-prune-base"))
	asmMarkImported(t, d, s.ID)
	baseline := asmAddRun(t, d, s.ID, ASMRunComplete, true)
	var partials []*ASMRun
	for range 12 {
		partials = append(partials, asmAddRun(t, d, s.ID, ASMRunPartial, false))
	}
	if _, err := d.PruneASMArtifacts(ctx, s.ID, 10, 3); err != nil {
		t.Fatal(err)
	}
	got := asmArtifactNames(t, d, baseline.ID)
	if !got["assets.json"] || !got["findings.json"] {
		t.Errorf("the baseline lost its inventory: %v", got)
	}
	if got["actions.log"] {
		t.Errorf("the baseline's actions.log is older than the last 3 runs and goes: %v", got)
	}
	if n := len(asmArtifactNames(t, d, partials[0].ID)); n != 0 {
		t.Errorf("an old partial run kept %d artifacts", n)
	}
	if b, err := d.LatestCompleteASMRun(ctx, s.ID, 0); err != nil || b == nil || b.ID != baseline.ID {
		t.Errorf("baseline = %+v, %v", b, err)
	}
}

func TestStartASMRunIsExclusive(t *testing.T) {
	d := asmTestDB(t)
	ctx := context.Background()
	s := asmCreate(t, d, asmTestInput("asm-start-excl"))
	var wg sync.WaitGroup
	var mu sync.Mutex
	started, active := 0, 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := d.StartASMRun(ctx, ASMRunStart{ScheduleID: s.ID, WindowEnd: time.Now().Add(time.Hour)})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				started++
			case errors.Is(err, ErrASMRunActive):
				active++
			default:
				t.Errorf("start: %v", err)
			}
		}()
	}
	wg.Wait()
	if started != 1 || active != 7 {
		t.Fatalf("started %d, refused %d; want 1 and 7", started, active)
	}
	if _, err := d.StartASMRun(ctx, ASMRunStart{ScheduleID: 0}); !errors.Is(err, ErrASMNotFound) {
		t.Errorf("unknown schedule: %v", err)
	}
	// A failed run frees the schedule.
	runs, _ := d.ListASMRuns(ctx, s.ID, 10)
	if ok, err := d.FailASMRun(ctx, runs[0].ID, "interrupted"); err != nil || !ok {
		t.Fatalf("fail: %v %v", ok, err)
	}
	if _, err := d.StartASMRun(ctx, ASMRunStart{ScheduleID: s.ID}); err != nil {
		t.Errorf("start after a failed run: %v", err)
	}
}

func TestSetASMRunTaskOnlyWhileQueued(t *testing.T) {
	d := asmTestDB(t)
	ctx := context.Background()
	s := asmCreate(t, d, asmTestInput("asm-set-task"))
	run, err := d.StartASMRun(ctx, ASMRunStart{ScheduleID: s.ID})
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("asm task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if is, _ := d.TaskIsASMRun(ctx, task.ID); is {
		t.Fatal("an unlinked task is an ASM run's")
	}
	if err := d.SetASMRunTask(ctx, run.ID, task.ID); err != nil {
		t.Fatal(err)
	}
	if is, err := d.TaskIsASMRun(ctx, task.ID); err != nil || !is {
		t.Fatalf("TaskIsASMRun = %v %v", is, err)
	}
	if _, err := d.FailASMRun(ctx, run.ID, "x"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetASMRunTask(ctx, run.ID, task.ID); !errors.Is(err, ErrASMRunNotRunning) {
		t.Errorf("a finished run took a task: %v", err)
	}
	// The baseline of a run is the newest complete run before it.
	a := asmAddRun(t, d, s.ID, ASMRunComplete, true)
	p := asmAddRun(t, d, s.ID, ASMRunPartial, false)
	b := asmAddRun(t, d, s.ID, ASMRunComplete, true)
	if got, _ := d.ASMBaselineOf(ctx, p); got == nil || got.ID != a.ID {
		t.Errorf("baseline of the partial run: %+v", got)
	}
	if got, _ := d.ASMBaselineOf(ctx, b); got == nil || got.ID != a.ID {
		t.Errorf("baseline of the second complete run: %+v", got)
	}
	if got, _ := d.ASMBaselineOf(ctx, a); got != nil {
		t.Errorf("the first complete run has a baseline: %+v", got)
	}
}

// ClaimASMSlot is a compare-and-set on last_slot for an enabled schedule; switching a schedule on clears last_slot.
func TestClaimASMSlotAndEnableClearsLastSlot(t *testing.T) {
	d := asmTestDB(t)
	ctx := context.Background()
	s := asmCreate(t, d, asmTestInput("asm-claim-slot"))
	t0 := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	if ok, err := d.ClaimASMSlot(ctx, s.ID, t0); err != nil || ok {
		t.Fatalf("claim on a disabled schedule = %v, %v", ok, err)
	}
	if err := d.SetASMScheduleEnabled(ctx, s.ID, true); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{{t0, true}, {t0, false}, {t0.Add(-time.Minute), false}, {t0.Add(time.Minute), true}} {
		if ok, err := d.ClaimASMSlot(ctx, s.ID, tc.at); err != nil || ok != tc.want {
			t.Fatalf("claim %s = %v, %v, want %v", tc.at, ok, err, tc.want)
		}
	}
	// Enabled again with no change in state keeps last_slot; off and on clears it.
	if err := d.SetASMScheduleEnabled(ctx, s.ID, true); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.GetASMSchedule(ctx, s.ID); got.LastSlot == nil {
		t.Fatal("last_slot cleared by enabling an enabled schedule")
	}
	if err := d.SetASMScheduleEnabled(ctx, s.ID, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.GetASMSchedule(ctx, s.ID); got.LastSlot == nil {
		t.Fatal("last_slot cleared by disabling")
	}
	if _, err := d.UpdateASMSchedule(ctx, s.ID, asmTestInput("asm-claim-slot"), true); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.GetASMSchedule(ctx, s.ID); got.LastSlot != nil {
		t.Fatalf("last_slot after off and on = %v, want nil", got.LastSlot)
	}
	// A new cron or timezone starts from a fresh baseline; an update that changes neither keeps last_slot.
	if ok, _ := d.ClaimASMSlot(ctx, s.ID, t0); !ok {
		t.Fatal("claim")
	}
	same := asmTestInput("asm-claim-slot")
	if _, err := d.UpdateASMSchedule(ctx, s.ID, same, true); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.GetASMSchedule(ctx, s.ID); got.LastSlot == nil {
		t.Fatal("last_slot cleared by an update that changed neither cron nor timezone")
	}
	same.Cron = "5 4 * * *"
	if _, err := d.UpdateASMSchedule(ctx, s.ID, same, true); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.GetASMSchedule(ctx, s.ID); got.LastSlot != nil {
		t.Fatalf("last_slot after a cron change = %v, want nil", got.LastSlot)
	}
}
