package asm

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Cron evaluation for the scheduler (ADR 0018 section 3.3, phase 6). ValidateCron (schedule.go) decides what is stored;
// this file decides when a stored expression fires. The expression is read in the schedule's zone.
//
// Standard cron rules: a slot is a minute whose minute, hour and month fields match, and whose day matches by
// day-of-month and day-of-week. When both day fields are restricted (neither starts with "*") a day matches if either
// does. Day-of-week 7 is Sunday like 0. DST: a local time that does not exist (the spring gap) is not a slot, and one
// that exists twice (the autumn overlap) is one instant, so the slot fires once.

type cronSpec struct {
	min, hour, dom, month, dow uint64 // bit sets
	domStar, dowStar           bool
}

func parseCronField(f cronField, s string) (set uint64, star bool, err error) {
	star = strings.HasPrefix(s, "*")
	for _, item := range strings.Split(s, ",") {
		rng, stepS, hasStep := strings.Cut(item, "/")
		step := 1
		if hasStep {
			if step, err = strconv.Atoi(stepS); err != nil || step < 1 {
				return 0, false, fmt.Errorf("bad step %q", stepS)
			}
		}
		lo, hi := f.min, f.max
		if rng != "*" {
			a, b, isRange := strings.Cut(rng, "-")
			if lo, err = strconv.Atoi(a); err != nil {
				return 0, false, err
			}
			hi = lo
			if isRange {
				if hi, err = strconv.Atoi(b); err != nil {
					return 0, false, err
				}
			} else if hasStep {
				hi = f.max
			}
		}
		for v := lo; v <= hi; v += step {
			if f.name == "day-of-week" && v == 7 {
				set |= 1
			} else {
				set |= 1 << uint(v)
			}
		}
	}
	return set, star, nil
}

func parseCron(expr string) (*cronSpec, error) {
	if err := ValidateCron(expr); err != nil {
		return nil, err
	}
	p := strings.Fields(expr)
	var c cronSpec
	var err error
	if c.min, _, err = parseCronField(cronFields[0], p[0]); err != nil {
		return nil, err
	}
	if c.hour, _, err = parseCronField(cronFields[1], p[1]); err != nil {
		return nil, err
	}
	if c.dom, c.domStar, err = parseCronField(cronFields[2], p[2]); err != nil {
		return nil, err
	}
	if c.month, _, err = parseCronField(cronFields[3], p[3]); err != nil {
		return nil, err
	}
	if c.dow, c.dowStar, err = parseCronField(cronFields[4], p[4]); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *cronSpec) dayMatches(d time.Time) bool {
	if c.month&(1<<uint(d.Month())) == 0 {
		return false
	}
	dom := c.dom&(1<<uint(d.Day())) != 0
	dow := c.dow&(1<<uint(d.Weekday())) != 0
	switch {
	case c.domStar || c.dowStar:
		return dom && dow
	default:
		return dom || dow
	}
}

// cronLookbackDays bounds the search: a slot older than this is not looked for (a schedule that fires less often than
// yearly, or one that was off for longer, just waits for its next slot).
const cronLookbackDays = 400

// LatestSlot returns the most recent slot of the cron expression in tz that is after `after` and not after now, at
// minute resolution. ok is false when there is none. It is the one slot the scheduler considers: slots before it that
// were missed are dropped (no catch-up burst).
func LatestSlot(expr, tz string, after, now time.Time) (slot time.Time, ok bool, err error) {
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("timezone: %w", err)
	}
	c, err := parseCron(expr)
	if err != nil {
		return time.Time{}, false, err
	}
	local := now.In(loc)
	for off := 0; off <= cronLookbackDays; off++ {
		day := time.Date(local.Year(), local.Month(), local.Day()-off, 12, 0, 0, 0, loc) // noon: never in a gap
		if !c.dayMatches(day) {
			continue
		}
		for h := 23; h >= 0; h-- {
			if c.hour&(1<<uint(h)) == 0 {
				continue
			}
			for m := 59; m >= 0; m-- {
				if c.min&(1<<uint(m)) == 0 {
					continue
				}
				t := time.Date(day.Year(), day.Month(), day.Day(), h, m, 0, 0, loc)
				if t.Hour() != h || t.Minute() != m || t.Day() != day.Day() {
					continue // the local time does not exist (spring gap)
				}
				if t.After(now) {
					continue
				}
				if !t.After(after) {
					return time.Time{}, false, nil // everything further back is not newer
				}
				return t, true, nil
			}
		}
		if !after.IsZero() && day.Before(after.In(loc).AddDate(0, 0, -1)) {
			break
		}
	}
	return time.Time{}, false, nil
}
