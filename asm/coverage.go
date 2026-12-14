package asm

import (
	"encoding/json"
	"fmt"
	"sort"
)

// CoverageOutcome is the result of one check against one target of a run. It
// lets a consumer tell "checked and absent" (ok, empty) from "not checked"
// (every other outcome). Today the only coverage notion is the run-level
// DiffOptions.Complete flag; this model is per (check, target).
type CoverageOutcome string

const (
	CoverageOK              CoverageOutcome = "ok"               // the check ran to completion and observed something
	CoverageEmpty           CoverageOutcome = "empty"            // the check ran to completion and observed nothing
	CoveragePartial         CoverageOutcome = "partial"          // the check ran but did not cover everything it should
	CoverageFailed          CoverageOutcome = "failed"           // the check ran and failed (transport error, breaker stop, ...)
	CoverageTimeout         CoverageOutcome = "timeout"          // the check hit its deadline
	CoverageOutOfScope      CoverageOutcome = "out_of_scope"     // the guard refused the target
	CoverageBudgetExhausted CoverageOutcome = "budget_exhausted" // a run, window or token budget was spent
	CoverageInterrupted     CoverageOutcome = "interrupted"      // the run was interrupted before the check finished
	CoverageNotRun          CoverageOutcome = "not_run"          // the check was planned but never attempted
)

// coveragePrecedence is the merge rule for a (check, target) pair recorded
// twice: the outcome with the higher rank wins. The fixed table, highest
// first:
//
//	failed > timeout > interrupted > budget_exhausted > out_of_scope >
//	partial > ok > empty > not_run
//
// So any attempted non-ok outcome overrides ok (no silent upgrade to
// covered), and not_run never overrides an attempted outcome.
var coveragePrecedence = map[CoverageOutcome]int{
	CoverageFailed:          9,
	CoverageTimeout:         8,
	CoverageInterrupted:     7,
	CoverageBudgetExhausted: 6,
	CoverageOutOfScope:      5,
	CoveragePartial:         4,
	CoverageOK:              3,
	CoverageEmpty:           2,
	CoverageNotRun:          1,
}

// Valid reports whether o is one of the nine defined outcomes.
func (o CoverageOutcome) Valid() bool { return coveragePrecedence[o] > 0 }

// MaxCoverageEntries bounds one manifest. Adding a new (check, target) pair
// beyond it is an error; entries are never dropped silently.
const MaxCoverageEntries = 200000

// Bounds of the fixed-token fields.
const (
	maxCoverageCheckLen  = 64
	maxCoverageDetailLen = 64
)

// CoverageEntry is the outcome of one check against one target. Check is a
// lower-case tool or check name (a-z, 0-9, '_', '.', '-'). Target is a
// NormalizeHost host key or an endpoint key (64 lower-case hex digits); Add
// stores the normalized form. Detail is an optional fixed token (A-Z, a-z,
// 0-9, '_', '.', ':', '-', at most 64 bytes) such as a breaker stop reason,
// never free text or an observed value.
type CoverageEntry struct {
	Check   string          `json:"check"`
	Target  string          `json:"target"`
	Outcome CoverageOutcome `json:"outcome"`
	Detail  string          `json:"detail,omitempty"`
}

// CoverageManifest is the explicit coverage of one run: one entry per
// (check, target). Build it with Add; the zero value is empty and ready.
// Entries is exported for encoding; change it only through Add. A manifest
// is not safe for concurrent mutation.
type CoverageManifest struct {
	Entries []CoverageEntry `json:"entries"`

	index map[coverageKey]int // (check, normalized target) -> position in Entries
}

type coverageKey struct{ check, target string }

func validCoverageCheck(s string) bool {
	if s == "" || len(s) > maxCoverageCheckLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func validCoverageDetail(s string) bool {
	if len(s) > maxCoverageDetailLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '_' || c == '.' || c == ':' || c == '-') {
			return false
		}
	}
	return true
}

// isEndpointKeyString reports whether s has the shape of an endpoint key:
// a hex-encoded SHA-256 digest in lower case. Such a string is never a valid
// host (its single label is longer than 63 bytes), so the forms cannot clash.
func isEndpointKeyString(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// normalizeCoverageTarget returns the canonical target key.
func normalizeCoverageTarget(t string) (string, error) {
	if isEndpointKeyString(t) {
		return t, nil
	}
	h, _, ok := NormalizeHost(t)
	if !ok {
		return "", fmt.Errorf("coverage target %q is neither a host nor an endpoint key", t)
	}
	return h, nil
}

// normalize validates e and returns it with its target in canonical form.
func (e CoverageEntry) normalize() (CoverageEntry, error) {
	if !validCoverageCheck(e.Check) {
		return e, fmt.Errorf("invalid coverage check %q", e.Check)
	}
	if !e.Outcome.Valid() {
		return e, fmt.Errorf("unknown coverage outcome %q", e.Outcome)
	}
	if !validCoverageDetail(e.Detail) {
		return e, fmt.Errorf("coverage detail %q is not a fixed token of at most %d bytes", e.Detail, maxCoverageDetailLen)
	}
	t, err := normalizeCoverageTarget(e.Target)
	if err != nil {
		return e, err
	}
	e.Target = t
	return e, nil
}

// wins reports whether n replaces the existing entry o of the same pair. A
// higher-precedence outcome wins; for an equal outcome the detail is chosen
// independently of insert order (a non-empty detail, then the smaller one).
func (n CoverageEntry) wins(o CoverageEntry) bool {
	pn, po := coveragePrecedence[n.Outcome], coveragePrecedence[o.Outcome]
	if pn != po {
		return pn > po
	}
	if n.Detail == "" || o.Detail == "" {
		return o.Detail == "" && n.Detail != ""
	}
	return n.Detail < o.Detail
}

// Validate checks every entry (known outcome, valid check and detail tokens,
// target already in normalized form), that no (check, target) pair repeats
// and that the manifest is within MaxCoverageEntries.
func (m CoverageManifest) Validate() error {
	_, err := m.buildIndex()
	return err
}

func (m CoverageManifest) buildIndex() (map[coverageKey]int, error) {
	if len(m.Entries) > MaxCoverageEntries {
		return nil, fmt.Errorf("coverage manifest has %d entries, more than %d", len(m.Entries), MaxCoverageEntries)
	}
	idx := make(map[coverageKey]int, len(m.Entries))
	for i, e := range m.Entries {
		n, err := e.normalize()
		if err != nil {
			return nil, fmt.Errorf("coverage entry %d: %w", i, err)
		}
		if n.Target != e.Target {
			return nil, fmt.Errorf("coverage entry %d: target %q is not normalized", i, e.Target)
		}
		k := coverageKey{e.Check, e.Target}
		if _, dup := idx[k]; dup {
			return nil, fmt.Errorf("coverage entry %d: duplicate (%s, %s)", i, e.Check, e.Target)
		}
		idx[k] = i
	}
	return idx, nil
}

// lookup returns the position of k in m.Entries. It uses the index while
// that matches Entries and falls back to a scan otherwise (for example for
// a manifest whose Entries were set directly, without Add).
func (m *CoverageManifest) lookup(k coverageKey) (int, bool) {
	if len(m.index) == len(m.Entries) {
		i, ok := m.index[k]
		if !ok {
			return 0, false
		}
		if i < len(m.Entries) && m.Entries[i].Check == k.check && m.Entries[i].Target == k.target {
			return i, true
		}
	}
	for i, e := range m.Entries {
		if e.Check == k.check && e.Target == k.target {
			return i, true
		}
	}
	return 0, false
}

// Add records e. The target is normalized; an invalid check, target, outcome
// or detail is an error and nothing is stored. If the (check, target) pair is
// already present, the outcome with the higher precedence wins (see
// coveragePrecedence). Adding a new pair to a full manifest is an error.
func (m *CoverageManifest) Add(e CoverageEntry) error {
	n, err := e.normalize()
	if err != nil {
		return err
	}
	if m.index == nil || len(m.index) != len(m.Entries) {
		idx, err := m.buildIndex()
		if err != nil {
			return err
		}
		m.index = idx
	}
	k := coverageKey{n.Check, n.Target}
	if i, ok := m.lookup(k); ok {
		if n.wins(m.Entries[i]) {
			m.Entries[i] = n
		}
		return nil
	}
	if len(m.Entries) >= MaxCoverageEntries {
		return fmt.Errorf("coverage manifest is full (%d entries)", MaxCoverageEntries)
	}
	m.index[k] = len(m.Entries)
	m.Entries = append(m.Entries, n)
	return nil
}

// Outcome returns the recorded outcome of (check, target). ok is false if
// the pair was never recorded or the target is invalid.
func (m *CoverageManifest) Outcome(check, target string) (CoverageOutcome, bool) {
	t, err := normalizeCoverageTarget(target)
	if err != nil {
		return "", false
	}
	i, ok := m.lookup(coverageKey{check, t})
	if !ok {
		return "", false
	}
	return m.Entries[i].Outcome, true
}

// Covered reports whether check ran to completion against target: true only
// for ok and empty. Any other outcome, or no entry, means "not checked".
func (m *CoverageManifest) Covered(check, target string) bool {
	o, ok := m.Outcome(check, target)
	return ok && (o == CoverageOK || o == CoverageEmpty)
}

// MarshalJSON writes {"entries":[...]} sorted by check, then target, so the
// output does not depend on insert order. An invalid manifest is an error.
func (m CoverageManifest) MarshalJSON() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	out := make([]CoverageEntry, len(m.Entries))
	copy(out, m.Entries)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Check != out[j].Check {
			return out[i].Check < out[j].Check
		}
		return out[i].Target < out[j].Target
	})
	return json.Marshal(struct {
		Entries []CoverageEntry `json:"entries"`
	}{out})
}
