package asm

import (
	"testing"
	"time"
)

func TestWindowAt(t *testing.T) {
	utc := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, time.UTC) }
	cases := []struct {
		name       string
		tz, s, e   string
		now        time.Time
		in         bool
		end        time.Time
		wantLength time.Duration
	}{
		{"inside", "UTC", "01:00", "05:00", utc(8, 2, 0), true, utc(8, 5, 0), 4 * time.Hour},
		{"before", "UTC", "01:00", "05:00", utc(8, 0, 30), false, utc(8, 5, 0), 4 * time.Hour},
		{"after", "UTC", "01:00", "05:00", utc(8, 6, 0), false, utc(9, 5, 0), 4 * time.Hour},
		{"end is outside", "UTC", "01:00", "05:00", utc(8, 5, 0), false, utc(9, 5, 0), 4 * time.Hour},
		{"cross midnight late", "UTC", "22:00", "04:00", utc(8, 23, 0), true, utc(9, 4, 0), 6 * time.Hour},
		{"cross midnight early", "UTC", "22:00", "04:00", utc(8, 3, 0), true, utc(8, 4, 0), 6 * time.Hour},
		{"cross midnight outside", "UTC", "22:00", "04:00", utc(8, 12, 0), false, utc(9, 4, 0), 6 * time.Hour},
		// Warsaw is UTC+1 in December: 02:00 UTC is 03:00 local, inside 01:00-05:00 local, closing at 04:00 UTC.
		{"zone", "Europe/Warsaw", "01:00", "05:00", utc(8, 2, 0), true, utc(8, 4, 0), 4 * time.Hour},
	}
	for _, c := range cases {
		in, end, length, err := WindowAt(c.tz, c.s, c.e, c.now)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if in != c.in || !end.Equal(c.end) || length != c.wantLength {
			t.Errorf("%s: in=%v end=%v length=%v, want in=%v end=%v length=%v", c.name, in, end, length, c.in, c.end, c.wantLength)
		}
	}
	if _, _, _, err := WindowAt("Nowhere/Zone", "01:00", "05:00", time.Now()); err == nil {
		t.Error("an unknown zone was accepted")
	}
	if _, _, _, err := WindowAt("UTC", "05:00", "05:00", time.Now()); err == nil {
		t.Error("an empty window was accepted")
	}
}
