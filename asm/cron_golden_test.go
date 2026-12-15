package asm

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// cronGoldenCase is one case of testdata/cron_slots_golden.json, the cases the web's cadence evaluator
// (web/src/lib/asm-cadence.ts) is checked against too (#514), so the two never drift apart.
type cronGoldenCase struct {
	Name    string  `json:"name"`
	Cron    string  `json:"cron"`
	TZ      string  `json:"tz"`
	After   string  `json:"after"`
	Now     string  `json:"now"`
	Want    *string `json:"want"`
	Next    *string `json:"next"`
	Error   bool    `json:"error"`
	Enabled *bool   `json:"enabled"`
}

func goldenTime(t *testing.T, s string) time.Time {
	t.Helper()
	if s == "" {
		return time.Time{}
	}
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("golden time %q: %v", s, err)
	}
	return v
}

func TestLatestSlotGolden(t *testing.T) {
	b, err := os.ReadFile("testdata/cron_slots_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []cronGoldenCase `json:"cases"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) < 20 {
		t.Fatalf("%d golden cases", len(doc.Cases))
	}
	for _, tc := range doc.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			after, now := goldenTime(t, tc.After), goldenTime(t, tc.Now)
			got, ok, err := LatestSlot(tc.Cron, tc.TZ, after, now)
			if tc.Error {
				if err == nil {
					t.Fatalf("accepted: slot %v %v", got, ok)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.Enabled != nil && !*tc.Enabled {
				// The scheduler never evaluates a disabled schedule; the case is not vacuous: its cron has a slot.
				if tc.Want != nil || !ok {
					t.Fatalf("disabled case: want null in the file and a slot from the cron, got %v %v", got, ok)
				}
				return
			}
			switch {
			case tc.Want == nil && ok:
				t.Fatalf("slot %s, want none", got.UTC().Format(time.RFC3339))
			case tc.Want != nil && (!ok || !got.Equal(goldenTime(t, *tc.Want))):
				t.Fatalf("slot %s %v, want %s", got.UTC().Format(time.RFC3339), ok, *tc.Want)
			}
			if tc.Next != nil {
				// The next slot after now, by LatestSlot itself: it is the slot at next, and there is none before it.
				next := goldenTime(t, *tc.Next)
				if s, ok, _ := LatestSlot(tc.Cron, tc.TZ, now, next); !ok || !s.Equal(next) {
					t.Fatalf("next: slot %s %v at %s, want it", s.UTC().Format(time.RFC3339), ok, *tc.Next)
				}
				if s, ok, _ := LatestSlot(tc.Cron, tc.TZ, now, next.Add(-time.Second)); ok {
					t.Fatalf("next: a slot %s before %s", s.UTC().Format(time.RFC3339), *tc.Next)
				}
			}
		})
	}
}
