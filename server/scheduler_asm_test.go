package server

import (
	"context"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

// Tests of Scheduler.fireASM (ADR 0018 phase 6) on the ASM runtime's fake clock. The fixture's schedule is "0 2 * * 1"
// UTC with the window 01:00 to 05:00 UTC; the tests change that where they need to.

func asmSchedFixture(t *testing.T, mod func(*db.ASMScheduleInput)) (*asmFixture, *Scheduler) {
	t.Helper()
	f := newRunFixture(t, func(in *db.ASMScheduleInput) {
		in.Cron = "0 2 * * *"
		if mod != nil {
			mod(in)
		}
	})
	f.drive(f.finishing())
	return f, newScheduler(f.s)
}

// at sets the clock and ticks the scheduler once.
func (f *asmFixture) tick(sc *Scheduler, now time.Time) {
	f.t.Helper()
	f.clock.set(now)
	sc.fireASM()
	f.s.asmRT().wg.Wait()
}

func (f *asmFixture) enable() {
	f.t.Helper()
	if err := f.s.m.pg.SetASMScheduleEnabled(context.Background(), f.sched.ID, true); err != nil {
		f.t.Fatal(err)
	}
}

// statuses counts the run rows of the schedule by status.
func (f *asmFixture) statuses() map[string]int {
	f.t.Helper()
	runs, err := f.s.m.pg.ListASMRuns(context.Background(), f.sched.ID, 500)
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[string]int{}
	for _, r := range runs {
		out[r.Status]++
	}
	return out
}

func (f *asmFixture) lastSlot() *time.Time {
	f.t.Helper()
	s, err := f.s.m.pg.GetASMSchedule(context.Background(), f.sched.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	return s.LastSlot
}

func d(h, m, s int) time.Time { return time.Date(2026, 12, 8, h, m, s, 0, time.UTC) }

// A newly enabled schedule takes a baseline and starts nothing; the next slot starts exactly one run, and the same
// slot is not started again by later ticks.
func TestASMSchedulerCronSlot(t *testing.T) {
	f, sc := asmSchedFixture(t, nil)
	f.enable()
	f.tick(sc, d(1, 59, 0))
	if got := f.statuses(); len(got) != 0 {
		t.Fatalf("baseline tick made runs: %v", got)
	}
	if ls := f.lastSlot(); ls == nil || !ls.Equal(d(1, 59, 0)) {
		t.Fatalf("last_slot = %v", ls)
	}
	f.tick(sc, d(2, 0, 5))
	if got := f.statuses(); got[db.ASMRunComplete] != 1 || len(got) != 1 {
		t.Fatalf("after the slot: %v", got)
	}
	if ls := f.lastSlot(); ls == nil || !ls.Equal(d(2, 0, 0)) {
		t.Fatalf("last_slot = %v, want the slot 02:00", ls)
	}
	for _, at := range []time.Time{d(2, 0, 10), d(2, 30, 0), d(23, 59, 0)} {
		f.tick(sc, at)
	}
	if got := f.statuses(); got[db.ASMRunComplete] != 1 || len(got) != 1 {
		t.Fatalf("later ticks of the same slot: %v", got)
	}
	// The next day's slot is a new run.
	f.tick(sc, d(2, 0, 5).AddDate(0, 0, 1))
	if got := f.statuses(); got[db.ASMRunComplete] != 2 || len(got) != 1 {
		t.Fatalf("next day: %v", got)
	}
}

func TestASMSchedulerDisabledStartsNothing(t *testing.T) {
	f, sc := asmSchedFixture(t, nil)
	f.tick(sc, d(1, 0, 0))
	f.tick(sc, d(2, 0, 5))
	f.tick(sc, d(2, 0, 5).AddDate(0, 0, 3))
	if got := f.statuses(); len(got) != 0 {
		t.Fatalf("a disabled schedule made runs: %v", got)
	}
	if ls := f.lastSlot(); ls != nil {
		t.Fatalf("a disabled schedule has last_slot %v", ls)
	}
}

// A schedule switched off and on again does not run the slots that came due while it was off.
func TestASMSchedulerReEnableTakesNewBaseline(t *testing.T) {
	f, sc := asmSchedFixture(t, nil)
	pg := f.s.m.pg
	f.enable()
	f.tick(sc, d(1, 0, 0))
	if err := pg.SetASMScheduleEnabled(context.Background(), f.sched.ID, false); err != nil {
		t.Fatal(err)
	}
	f.tick(sc, d(2, 0, 5)) // the slot comes due while it is off
	f.enable()
	f.tick(sc, d(3, 0, 0)) // switched on inside the window: the old slot is not run
	if got := f.statuses(); len(got) != 0 {
		t.Fatalf("re-enabled schedule ran a slot from while it was off: %v", got)
	}
}

// The server was down over many slots: back inside the window it starts one run, not one per slot; back outside the
// window it leaves one skipped_window row.
func TestASMSchedulerRestartNoBurst(t *testing.T) {
	f, sc := asmSchedFixture(t, func(in *db.ASMScheduleInput) { in.Cron = "*/10 * * * *" })
	f.enable()
	f.tick(sc, d(0, 0, 0)) // baseline at midnight, then the server "stops" for three hours
	f.tick(sc, d(3, 5, 0))
	got := f.statuses()
	if got[db.ASMRunComplete] != 1 || len(got) != 1 {
		t.Fatalf("restart inside the window: %v, want one run", got)
	}
	if ls := f.lastSlot(); ls == nil || !ls.Equal(d(3, 0, 0)) {
		t.Fatalf("last_slot = %v, want the latest slot 03:00", ls)
	}

	// Down again, back at 09:07 (outside 01:00-05:00): one skipped_window row, no run.
	f.tick(sc, d(9, 7, 0))
	got = f.statuses()
	if got[db.ASMRunComplete] != 1 || got[db.ASMRunSkippedWindow] != 1 || len(got) != 2 {
		t.Fatalf("restart outside the window: %v", got)
	}
	if ls := f.lastSlot(); ls == nil || !ls.Equal(d(9, 0, 0)) {
		t.Fatalf("last_slot = %v, want 09:00", ls)
	}
}

// A slot that falls outside the run window is skipped_window, once.
func TestASMSchedulerOutsideWindow(t *testing.T) {
	f, sc := asmSchedFixture(t, func(in *db.ASMScheduleInput) { in.Cron = "0 12 * * *" })
	f.enable()
	f.tick(sc, d(11, 0, 0))
	f.tick(sc, d(12, 0, 5))
	f.tick(sc, d(12, 1, 5))
	if got := f.statuses(); got[db.ASMRunSkippedWindow] != 1 || len(got) != 1 {
		t.Fatalf("outside the window: %v", got)
	}
}

// A cross-midnight window, in the schedule's zone, and the zone across a DST change.
func TestASMSchedulerZoneAndCrossMidnightWindow(t *testing.T) {
	f, sc := asmSchedFixture(t, func(in *db.ASMScheduleInput) {
		in.Cron, in.Timezone, in.WindowStart, in.WindowEnd = "30 23 * * *", "Europe/Warsaw", "22:00", "04:00"
	})
	f.enable()
	// Winter: 23:30 Warsaw is 22:30Z. Summer: it is 21:30Z.
	f.tick(sc, time.Date(2026, 12, 7, 22, 0, 0, 0, time.UTC))
	f.tick(sc, time.Date(2026, 12, 7, 22, 30, 5, 0, time.UTC))
	if got := f.statuses(); got[db.ASMRunComplete] != 1 || len(got) != 1 {
		t.Fatalf("winter slot: %v", got)
	}
	// 21:30Z in winter is 22:30 Warsaw: inside the window but not a slot.
	f.tick(sc, time.Date(2026, 12, 8, 21, 30, 5, 0, time.UTC))
	if got := f.statuses(); got[db.ASMRunComplete] != 1 || len(got) != 1 {
		t.Fatalf("winter 21:30Z must not fire: %v", got)
	}
	f.tick(sc, time.Date(2026, 12, 8, 22, 30, 5, 0, time.UTC))
	if got := f.statuses(); got[db.ASMRunComplete] != 2 || len(got) != 1 {
		t.Fatalf("second winter slot: %v", got)
	}

	// A schedule whose baseline is the summer day before: 21:30Z (23:30 CEST) fires, 22:30Z does not fire again.
	pg := f.s.m.pg
	if _, err := pg.Exec(`UPDATE asm_schedules SET last_slot=$2 WHERE id=$1`, f.sched.ID, time.Date(2026, 7, 7, 22, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	f.tick(sc, time.Date(2026, 7, 7, 21, 30, 5, 0, time.UTC)) // before the baseline: nothing
	before := f.statuses()
	f.tick(sc, time.Date(2026, 7, 8, 21, 30, 5, 0, time.UTC))
	after := f.statuses()
	if after[db.ASMRunComplete] != before[db.ASMRunComplete]+1 {
		t.Fatalf("summer slot: before %v after %v", before, after)
	}
	f.tick(sc, time.Date(2026, 7, 8, 22, 30, 5, 0, time.UTC))
	if got := f.statuses(); got[db.ASMRunComplete] != after[db.ASMRunComplete] {
		t.Fatalf("22:30Z in summer is 00:30 CEST, not a slot: %v", got)
	}
}

// A slot that comes while the previous run is still active is a skipped_overlap row, not a queued run.
func TestASMSchedulerOverlap(t *testing.T) {
	f, sc := asmSchedFixture(t, func(in *db.ASMScheduleInput) { in.Cron = "*/30 * * * *" })
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	f.drive(func(ctx context.Context, c *db.Conversation) error {
		select { // the driver is called again for a reminder when the turn ends without asm_finish_run
		case started <- struct{}{}:
		default:
		}
		<-release
		return nil
	})
	f.enable()
	f.clock.set(d(2, 0, 0))
	sc.fireASM() // baseline
	f.clock.set(d(2, 30, 5))
	sc.fireASM()
	<-started
	f.clock.set(d(3, 0, 5))
	sc.fireASM() // the 02:30 run is still going
	got := f.statuses()
	if got[db.ASMRunSkippedOverlap] != 1 || got[db.ASMRunRunning] != 1 {
		close(release)
		t.Fatalf("overlap: %v", got)
	}
	if ls := f.lastSlot(); ls == nil || !ls.Equal(d(3, 0, 0)) {
		t.Errorf("last_slot = %v: the skipped slot is consumed", ls)
	}
	sc.fireASM() // same slot again: nothing more
	if got := f.statuses(); got[db.ASMRunSkippedOverlap] != 1 {
		t.Errorf("the skip repeated: %v", got)
	}
	close(release)
	f.s.asmRT().wg.Wait()
}

// An expired authorisation starts nothing and writes no run row; the slot is still consumed, so it does not retry
// every tick.
func TestASMSchedulerExpiredAuthorization(t *testing.T) {
	past := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)
	f, sc := asmSchedFixture(t, func(in *db.ASMScheduleInput) { in.RoeValidUntil = &past })
	f.enable()
	f.tick(sc, d(1, 30, 0))
	f.tick(sc, d(2, 0, 5))
	f.tick(sc, d(2, 0, 10))
	if got := f.statuses(); len(got) != 0 {
		t.Fatalf("expired authorisation made runs: %v", got)
	}
	if ls := f.lastSlot(); ls == nil || !ls.Equal(d(2, 0, 0)) {
		t.Fatalf("last_slot = %v", ls)
	}
	// Extending the authorisation lets the next slot run.
	until := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := f.s.m.pg.Exec(`UPDATE asm_schedules SET roe_valid_until=$2 WHERE id=$1`, f.sched.ID, until); err != nil {
		t.Fatal(err)
	}
	f.tick(sc, d(2, 0, 5).AddDate(0, 0, 1))
	if got := f.statuses(); got[db.ASMRunComplete] != 1 {
		t.Fatalf("after the extension: %v", got)
	}
}
