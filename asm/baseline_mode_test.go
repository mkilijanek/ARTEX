package asm

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestBaselineModeParse(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want BaselineMode
	}{{"A", BaselineCompleteOnly}, {"B", BaselineRolling}, {"C", BaselineCycle}} {
		got, err := ParseBaselineMode(tc.in)
		if err != nil || got != tc.want || got.String() != tc.in || !got.Valid() {
			t.Errorf("ParseBaselineMode(%q) = %q, %v", tc.in, got, err)
		}
	}
	for _, in := range []string{"", "a", "b", "c", "D", " A", "A ", "AB", "complete", "\x00", "Ａ"} {
		got, err := ParseBaselineMode(in)
		if !errors.Is(err, ErrBaselineModeInvalid) || got != "" {
			t.Errorf("ParseBaselineMode(%q) = %q, %v; want ErrBaselineModeInvalid", in, got, err)
		}
		if BaselineMode(in).Valid() {
			t.Errorf("BaselineMode(%q).Valid() = true", in)
		}
	}
}

func TestBaselineModeAvailability(t *testing.T) {
	for _, tc := range []struct {
		m    BaselineMode
		want bool
	}{{BaselineCompleteOnly, true}, {BaselineRolling, false}, {BaselineCycle, false}, {"", false}, {"D", false}} {
		if got := BaselineModeAvailable(tc.m); got != tc.want {
			t.Errorf("BaselineModeAvailable(%q) = %v, want %v", tc.m, got, tc.want)
		}
	}
	if got := DefaultBaselineModeForNewSchedule(); got != BaselineCompleteOnly {
		t.Errorf("default for a new schedule = %q while B is unavailable, want A", got)
	}
}

func TestBaselineModeEffective(t *testing.T) {
	got, err := EffectiveBaselineMode(BaselineCompleteOnly)
	if err != nil || got != BaselineCompleteOnly {
		t.Fatalf("EffectiveBaselineMode(A) = %q, %v", got, err)
	}
	// An unavailable mode is a typed conflict, never a silent downgrade to A.
	for _, m := range []BaselineMode{BaselineRolling, BaselineCycle} {
		got, err := EffectiveBaselineMode(m)
		var ue *BaselineModeUnavailableError
		if got != "" || !errors.Is(err, ErrBaselineModeUnavailable) || !errors.As(err, &ue) || ue.Mode != m {
			t.Errorf("EffectiveBaselineMode(%q) = %q, %v; want a *BaselineModeUnavailableError", m, got, err)
		}
		if errors.Is(err, ErrBaselineModeInvalid) {
			t.Errorf("EffectiveBaselineMode(%q): an unavailable mode is not an invalid one", m)
		}
	}
	for _, m := range []BaselineMode{"", "b", "D"} {
		got, err := EffectiveBaselineMode(m)
		if got != "" || !errors.Is(err, ErrBaselineModeInvalid) || errors.Is(err, ErrBaselineModeUnavailable) {
			t.Errorf("EffectiveBaselineMode(%q) = %q, %v; want ErrBaselineModeInvalid", m, got, err)
		}
	}
}

func TestBaselineModeJSON(t *testing.T) {
	type wrap struct {
		Mode BaselineMode `json:"mode"`
	}
	for _, m := range []BaselineMode{BaselineCompleteOnly, BaselineRolling, BaselineCycle} {
		b, err := json.Marshal(wrap{m})
		if err != nil || string(b) != `{"mode":"`+string(m)+`"}` {
			t.Fatalf("Marshal(%q) = %s, %v", m, b, err)
		}
		var w wrap
		if err := json.Unmarshal(b, &w); err != nil || w.Mode != m {
			t.Fatalf("round trip of %q = %q, %v", m, w.Mode, err)
		}
	}
	for _, m := range []BaselineMode{"", "b", "D"} {
		if b, err := json.Marshal(wrap{m}); !errors.Is(err, ErrBaselineModeInvalid) {
			t.Errorf("Marshal(%q) = %s, %v; want ErrBaselineModeInvalid", m, b, err)
		}
	}
	for _, in := range []string{`null`, `""`, `"b"`, `"D"`, `1`, `true`, `["A"]`, `{"m":"A"}`, `" A"`} {
		w := wrap{Mode: BaselineCycle}
		err := json.Unmarshal([]byte(`{"mode":`+in+`}`), &w)
		if !errors.Is(err, ErrBaselineModeInvalid) || w.Mode != BaselineCycle {
			t.Errorf("Unmarshal(%s) = %q, %v; want ErrBaselineModeInvalid and the value kept", in, w.Mode, err)
		}
	}
}
