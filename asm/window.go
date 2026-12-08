package asm

import (
	"fmt"
	"time"
)

// WindowAt places now relative to the run window of a schedule (ADR 3.3). start and end are local "HH:MM" times in the
// IANA zone tz; the window may cross midnight, and start == end is refused by ValidateWindow. When now is inside the
// window, in is true and end is the instant the current occurrence closes. Otherwise in is false and end is the instant
// the next occurrence would close (the end of the next window), which the caller may use as a deadline for a confirmed
// out-of-window run, together with length.
func WindowAt(tz, start, end string, now time.Time) (in bool, windowEnd time.Time, length time.Duration, err error) {
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return false, time.Time{}, 0, fmt.Errorf("timezone: %w", err)
	}
	a, err := ParseClock(start)
	if err != nil {
		return false, time.Time{}, 0, err
	}
	b, err := ParseClock(end)
	if err != nil {
		return false, time.Time{}, 0, err
	}
	if a == b {
		return false, time.Time{}, 0, fmt.Errorf("window_start and window_end must differ")
	}
	at := func(day time.Time, mins int) time.Time {
		return time.Date(day.Year(), day.Month(), day.Day(), mins/60, mins%60, 0, 0, loc)
	}
	local := now.In(loc)
	// Look at the occurrences that start yesterday, today and tomorrow: one of them contains now or is the next one.
	var next time.Time
	for off := -1; off <= 1; off++ {
		day := local.AddDate(0, 0, off)
		s, e := at(day, a), at(day, b)
		if !e.After(s) { // crosses midnight: the end is on the following day
			e = at(day.AddDate(0, 0, 1), b)
		}
		if !now.Before(s) && now.Before(e) {
			return true, e, e.Sub(s), nil
		}
		if s.After(now) && (next.IsZero() || e.Before(next)) {
			next, length = e, e.Sub(s)
		}
	}
	return false, next, length, nil
}
