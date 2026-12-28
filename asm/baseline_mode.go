package asm

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Baseline modes of an ASM schedule (issue #340, ADR 0021 section 2, plan docs/design-340-baseline-modes-plan.md slice
// P1). Pure and, in this slice, unreferenced by production code: no schedule, run, API or Diff path reads a
// BaselineMode yet. Wiring it (slices R1, B3, C3) stays gated on #333 AC13 and #559.
//
//   - A, complete-only: today's behaviour. The baseline is the newest complete run.
//   - B, coverage-qualified rolling baseline: facts merge at their identity; partial runs never destroy.
//   - C, resume across nights: a bounded cycle of runs that together cover every mandatory work item (cycle.go).
//
// Requested and effective mode (owner decisions on #340, 2026-12-16 answer 1 and 2026-12-25 Q3): this binary
// implements only A. A request for B or C is refused with a *BaselineModeUnavailableError (an API maps it to 409
// Conflict); it is never silently downgraded to A, and nothing is ever stamped with a mode whose behaviour the binary
// lacks. B and C become available only when the slice that implements them flips its constant below.

// BaselineMode is the baseline mode of a schedule or a run. Its only valid values are "A", "B" and "C" (the planned
// database CHECK). The zero value is not a valid mode.
type BaselineMode string

const (
	BaselineCompleteOnly BaselineMode = "A" // mode A: complete-only (compatibility)
	BaselineRolling      BaselineMode = "B" // mode B: coverage-qualified rolling baseline
	BaselineCycle        BaselineMode = "C" // mode C: resume across nights
)

// Availability of each mode in this build. Following the asmSchedulerAvailable precedent (server/asm_api.go), these
// are build constants, not configuration: only the slice that implements a mode may set it to true.
const (
	baselineModeAAvailable = true
	baselineModeBAvailable = false // until slice B3
	baselineModeCAvailable = false // until slice C3
)

var (
	// ErrBaselineModeInvalid: the value is not exactly "A", "B" or "C" (an API maps it to 400).
	ErrBaselineModeInvalid = errors.New("asm: invalid baseline mode")
	// ErrBaselineModeUnavailable: the mode is valid but this build does not implement it (an API maps it to 409).
	// Match it with errors.Is; the concrete error is a *BaselineModeUnavailableError.
	ErrBaselineModeUnavailable = errors.New("asm: baseline mode not available in this build")
)

// BaselineModeUnavailableError is the typed conflict for a request of a valid mode this build does not implement.
type BaselineModeUnavailableError struct {
	Mode BaselineMode
}

func (e *BaselineModeUnavailableError) Error() string {
	return fmt.Sprintf("%s: %s", ErrBaselineModeUnavailable.Error(), e.Mode)
}

// Is makes errors.Is(err, ErrBaselineModeUnavailable) match.
func (e *BaselineModeUnavailableError) Is(target error) bool {
	return target == ErrBaselineModeUnavailable
}

// ParseBaselineMode returns the mode spelled exactly s. It is case-sensitive and trims nothing: "", "a", " A", "D" and
// every other spelling are ErrBaselineModeInvalid.
func ParseBaselineMode(s string) (BaselineMode, error) {
	m := BaselineMode(s)
	if !m.Valid() {
		return "", fmt.Errorf("%w: %q", ErrBaselineModeInvalid, s)
	}
	return m, nil
}

// Valid reports whether m is A, B or C.
func (m BaselineMode) Valid() bool {
	switch m {
	case BaselineCompleteOnly, BaselineRolling, BaselineCycle:
		return true
	}
	return false
}

// String returns the stored spelling of m ("A", "B", "C"); an invalid mode prints as itself.
func (m BaselineMode) String() string { return string(m) }

// BaselineModeAvailable reports whether this build implements m. False for every invalid mode.
func BaselineModeAvailable(m BaselineMode) bool {
	switch m {
	case BaselineCompleteOnly:
		return baselineModeAAvailable
	case BaselineRolling:
		return baselineModeBAvailable
	case BaselineCycle:
		return baselineModeCAvailable
	}
	return false
}

// EffectiveBaselineMode returns the mode a run of a schedule that requests requested is stamped with. It is requested
// itself when this build implements it. Otherwise it is an error, never a silent downgrade:
// ErrBaselineModeInvalid for an invalid mode (the zero value included), and a *BaselineModeUnavailableError for a
// valid mode this build lacks.
func EffectiveBaselineMode(requested BaselineMode) (BaselineMode, error) {
	if !requested.Valid() {
		return "", fmt.Errorf("%w: %q", ErrBaselineModeInvalid, string(requested))
	}
	if !BaselineModeAvailable(requested) {
		return "", &BaselineModeUnavailableError{Mode: requested}
	}
	return requested, nil
}

// DefaultBaselineModeForNewSchedule is the mode a new schedule gets when its request names none: B once B is
// available, A until then (owner decision 2026-12-25 Q3). Existing schedules are never reinterpreted.
func DefaultBaselineModeForNewSchedule() BaselineMode {
	if BaselineModeAvailable(BaselineRolling) {
		return BaselineRolling
	}
	return BaselineCompleteOnly
}

// MarshalJSON encodes a valid mode as its JSON string. An invalid mode, the zero value included, is an error, so an
// unset mode is never written as "".
func (m BaselineMode) MarshalJSON() ([]byte, error) {
	if !m.Valid() {
		return nil, fmt.Errorf("%w: %q", ErrBaselineModeInvalid, string(m))
	}
	return json.Marshal(string(m))
}

// UnmarshalJSON accepts only a JSON string that ParseBaselineMode accepts. null, numbers and every other spelling are
// ErrBaselineModeInvalid (a plain string type would silently keep its value on null).
func (m *BaselineMode) UnmarshalJSON(b []byte) error {
	var s string
	if len(b) == 0 || b[0] != '"' || json.Unmarshal(b, &s) != nil {
		return fmt.Errorf("%w: not a JSON string", ErrBaselineModeInvalid)
	}
	v, err := ParseBaselineMode(s)
	if err != nil {
		return err
	}
	*m = v
	return nil
}
