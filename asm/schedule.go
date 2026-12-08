package asm

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the IANA zone database travels with the binary: the image may not ship one
)

// Schedule field validation for asm_schedules (ADR 0018 section 3.3). Phase 2 only
// validates syntax; evaluating a cron slot against a clock is the scheduler's job
// (phase 6). Cron here is the classic 5-field form (minute hour day-of-month month
// day-of-week) with lists, ranges, steps and "*"; names (JAN, MON) and "@" macros
// are not accepted, so that what is stored is unambiguous.

type cronField struct {
	name     string
	min, max int
}

var cronFields = []cronField{
	{"minute", 0, 59}, {"hour", 0, 23}, {"day-of-month", 1, 31}, {"month", 1, 12}, {"day-of-week", 0, 7},
}

// ValidateCron checks a 5-field cron expression.
func ValidateCron(expr string) error {
	parts := strings.Fields(expr)
	if len(parts) != 5 {
		return fmt.Errorf("cron: want 5 fields (minute hour day-of-month month day-of-week), got %d", len(parts))
	}
	var errs []error
	for i, p := range parts {
		if err := validateCronField(cronFields[i], p); err != nil {
			errs = append(errs, fmt.Errorf("cron: %s: %w", cronFields[i].name, err))
		}
	}
	return errors.Join(errs...)
}

func validateCronField(f cronField, s string) error {
	for _, item := range strings.Split(s, ",") {
		if item == "" {
			return errors.New("empty list item")
		}
		rng, step, hasStep := strings.Cut(item, "/")
		if hasStep {
			n, err := strconv.Atoi(step)
			if err != nil || n < 1 || n > f.max {
				return fmt.Errorf("bad step %q", step)
			}
		}
		if rng == "*" {
			continue
		}
		lo, hi, isRange := strings.Cut(rng, "-")
		a, err := strconv.Atoi(lo)
		if err != nil || a < f.min || a > f.max {
			return fmt.Errorf("%q is not in [%d, %d]", lo, f.min, f.max)
		}
		if isRange {
			b, err := strconv.Atoi(hi)
			if err != nil || b < f.min || b > f.max || b < a {
				return fmt.Errorf("bad range %q", rng)
			}
		} else if hasStep {
			return fmt.Errorf("a step needs a range or *, got %q", item)
		}
	}
	return nil
}

// ParseClock parses a local wall-clock time "HH:MM" (24 hour) into minutes since midnight.
func ParseClock(s string) (int, error) {
	if len(s) != 5 || s[2] != ':' {
		return 0, fmt.Errorf("time %q must be HH:MM", s)
	}
	h, err1 := strconv.Atoi(s[:2])
	m, err2 := strconv.Atoi(s[3:])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, fmt.Errorf("time %q must be HH:MM, 00:00 to 23:59", s)
	}
	return h*60 + m, nil
}

// ValidateWindow checks the run window: two HH:MM times that differ. The window may
// cross midnight (start after end). A window of the whole day is "00:00" to "23:59".
func ValidateWindow(start, end string) error {
	a, err := ParseClock(start)
	if err != nil {
		return fmt.Errorf("window_start: %w", err)
	}
	b, err := ParseClock(end)
	if err != nil {
		return fmt.Errorf("window_end: %w", err)
	}
	if a == b {
		return errors.New("window_start and window_end must differ")
	}
	return nil
}

// ValidateTimezone checks an IANA time zone name. "Local" is refused: the server's zone is not a property of the schedule.
func ValidateTimezone(name string) error {
	if name == "" || strings.EqualFold(name, "local") {
		return errors.New("timezone: an IANA name such as Europe/Warsaw or UTC is required")
	}
	if _, err := time.LoadLocation(name); err != nil {
		return fmt.Errorf("timezone: unknown zone %q", name)
	}
	return nil
}
