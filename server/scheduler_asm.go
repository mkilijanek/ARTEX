package server

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// fireASM starts the due runs of the enabled ASM schedules (ADR 0018 section 3.3, phase 6). It runs each tick, on the
// ASM runtime's clock so a test can drive it.
//
// For each enabled schedule it takes the one most recent cron slot in the schedule's zone after last_slot. Older
// slots that were missed (the server was down, the tick was late) are dropped: there is no catch-up burst, however
// many came due. The slot is claimed in the database (last_slot, a compare-and-set) before anything starts, so it fires
// at most once, also across a restart or a second tick. Then StartASMRun does the rest with the gates of a manual
// start: the authorisation, the run window, one active run per schedule. With RecordSkips set, a slot that is outside
// the window leaves a skipped_window row and one that finds a run still active leaves a skipped_overlap row; a run
// started after downtime inside the window is the one run of the missed slot.
//
// A schedule that was never seen (last_slot is null: just created enabled, or just switched on) gets last_slot = now
// and no run: only slots after the moment it became live count.
func (sc *Scheduler) fireASM() {
	ctx := sc.s.ctx
	if ctx == nil || ctx.Err() != nil {
		ctx = context.Background()
	}
	list, err := sc.pg.ListASMSchedules(ctx)
	if err != nil {
		return
	}
	now := sc.s.asmRT().clock.Now()
	for _, sched := range list {
		if sched.Enabled {
			sc.fireASMSchedule(ctx, sched, now)
		}
	}
}

func (sc *Scheduler) fireASMSchedule(ctx context.Context, sched *db.ASMSchedule, now time.Time) {
	if sched.LastSlot == nil {
		if _, err := sc.pg.ClaimASMSlot(ctx, sched.ID, now); err != nil {
			log.Printf("[asm] schedule=%d baseline: %v", sched.ID, err)
		}
		return
	}
	slot, ok, err := asm.LatestSlot(sched.Cron, sched.Timezone, *sched.LastSlot, now)
	if err != nil {
		log.Printf("[asm] schedule=%d cron %q: %v", sched.ID, sched.Cron, err)
		return
	}
	if !ok {
		return
	}
	if claimed, err := sc.pg.ClaimASMSlot(ctx, sched.ID, slot); err != nil || !claimed {
		if err != nil {
			log.Printf("[asm] schedule=%d claim slot: %v", sched.ID, err)
		}
		return
	}
	_, err = sc.s.StartASMRun(ctx, ASMRunRequest{ScheduleID: sched.ID, RecordSkips: true})
	var serr *asmStartError
	switch {
	case err == nil:
		log.Printf("[asm] schedule=%d slot %s: run started", sched.ID, slot.UTC().Format(time.RFC3339))
	case errors.As(err, &serr):
		// A skip already left its row; an authorisation or scope refusal leaves none, so say it here.
		log.Printf("[asm] schedule=%d slot %s: not started: %s", sched.ID, slot.UTC().Format(time.RFC3339), serr.Message)
	default:
		log.Printf("[asm] schedule=%d slot %s: start failed: %v", sched.ID, slot.UTC().Format(time.RFC3339), err)
	}
}
