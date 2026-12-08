package asm

import (
	"testing"
	"time"
)

func utc(y int, mo time.Month, d, h, m, s int) time.Time {
	return time.Date(y, mo, d, h, m, s, 0, time.UTC)
}

func TestLatestSlot(t *testing.T) {
	warsaw, _ := time.LoadLocation("Europe/Warsaw")
	for _, tc := range []struct {
		name, expr, tz string
		after, now     time.Time
		want           time.Time // zero: no slot
	}{
		{"daily, slot just passed", "0 2 * * *", "UTC", utc(2026, 12, 7, 2, 0, 0), utc(2026, 12, 8, 2, 0, 5), utc(2026, 12, 8, 2, 0, 0)},
		{"daily, not yet due", "0 2 * * *", "UTC", utc(2026, 12, 8, 2, 0, 0), utc(2026, 12, 8, 23, 59, 0), time.Time{}},
		{"the slot at last_slot is not new", "0 2 * * *", "UTC", utc(2026, 12, 8, 2, 0, 0), utc(2026, 12, 8, 2, 0, 30), time.Time{}},
		{"many missed: only the latest", "*/10 * * * *", "UTC", utc(2026, 12, 1, 0, 0, 0), utc(2026, 12, 8, 3, 7, 0), utc(2026, 12, 8, 3, 0, 0)},
		{"weekly on Monday", "0 2 * * 1", "UTC", utc(2026, 12, 1, 3, 0, 0), utc(2026, 12, 9, 12, 0, 0), utc(2026, 12, 7, 2, 0, 0)},
		{"sunday as 7", "0 2 * * 7", "UTC", utc(2026, 12, 1, 3, 0, 0), utc(2026, 12, 9, 12, 0, 0), utc(2026, 12, 6, 2, 0, 0)},
		{"dom or dow when both restricted", "0 2 1 * 1", "UTC", utc(2026, 12, 1, 2, 0, 0), utc(2026, 12, 9, 12, 0, 0), utc(2026, 12, 7, 2, 0, 0)},
		{"list range and step", "5,35 8-10/2 * * *", "UTC", utc(2026, 12, 8, 0, 0, 0), utc(2026, 12, 8, 9, 0, 0), utc(2026, 12, 8, 8, 35, 0)},
		{"month restriction", "0 0 1 3 *", "UTC", utc(2025, 1, 1, 0, 0, 0), utc(2026, 12, 8, 0, 0, 0), utc(2026, 3, 1, 0, 0, 0)},
		{"zone: 03:30 Warsaw in winter is 02:30Z", "30 3 * * *", "Europe/Warsaw", utc(2026, 12, 7, 12, 0, 0), utc(2026, 12, 8, 2, 31, 0), time.Date(2026, 12, 8, 3, 30, 0, 0, warsaw)},
		{"zone: 03:30 Warsaw in summer is 01:30Z", "30 3 * * *", "Europe/Warsaw", utc(2026, 7, 7, 12, 0, 0), utc(2026, 7, 8, 1, 31, 0), time.Date(2026, 7, 8, 3, 30, 0, 0, warsaw)},
		{"zone: 02:30Z is not a Warsaw 03:30 in summer", "30 3 * * *", "Europe/Warsaw", utc(2026, 7, 8, 1, 31, 0), utc(2026, 7, 8, 2, 30, 0), time.Time{}},
		// 2026-03-29 02:00 to 03:00 does not exist in Warsaw: a 02:30 job is skipped that day, not moved.
		{"DST gap: no slot", "30 2 * * *", "Europe/Warsaw", utc(2026, 3, 27, 12, 0, 0), utc(2026, 3, 29, 3, 0, 0), time.Date(2026, 3, 28, 2, 30, 0, 0, warsaw)},
		{"DST gap: next day is back", "30 2 * * *", "Europe/Warsaw", utc(2026, 3, 29, 3, 0, 0), utc(2026, 3, 30, 1, 0, 0), time.Date(2026, 3, 30, 2, 30, 0, 0, warsaw)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok, err := LatestSlot(tc.expr, tc.tz, tc.after, tc.now)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want.IsZero() {
				if ok {
					t.Fatalf("slot %s, want none", got)
				}
				return
			}
			if !ok || !got.Equal(tc.want) {
				t.Fatalf("slot %v %v, want %s", got, ok, tc.want)
			}
		})
	}
}

// 2026-10-25 02:30 happens twice in Warsaw (the clocks go back at 03:00 to 02:00). The slot is one instant, so once
// last_slot is it, the second 02:30 is not new.
func TestLatestSlotAutumnOverlapFiresOnce(t *testing.T) {
	first, ok, err := LatestSlot("30 2 * * *", "Europe/Warsaw", utc(2026, 10, 24, 12, 0, 0), utc(2026, 10, 25, 1, 31, 0))
	if err != nil || !ok {
		t.Fatalf("first: %v %v", ok, err)
	}
	for _, now := range []time.Time{utc(2026, 10, 25, 1, 31, 0), utc(2026, 10, 25, 2, 31, 0), utc(2026, 10, 25, 12, 0, 0)} {
		if s, ok, _ := LatestSlot("30 2 * * *", "Europe/Warsaw", first, now); ok {
			t.Errorf("a second slot %s at %s", s, now)
		}
	}
}

func TestLatestSlotErrorsAndEmpty(t *testing.T) {
	if _, _, err := LatestSlot("bad", "UTC", time.Time{}, time.Now()); err == nil {
		t.Error("bad cron accepted")
	}
	if _, _, err := LatestSlot("0 2 * * *", "Nowhere/Zone", time.Time{}, time.Now()); err == nil {
		t.Error("bad zone accepted")
	}
	// Feb 30 never exists: no slot, and the search ends.
	if _, ok, _ := LatestSlot("0 0 30 2 *", "UTC", time.Time{}, utc(2026, 12, 8, 0, 0, 0)); ok {
		t.Error("a slot on Feb 30")
	}
}
