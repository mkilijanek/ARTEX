package asm

import (
	"encoding/json"
	"errors"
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

// MaxCoverageEntries bounds one manifest. It counts both the (check, target)
// pairs and the retained attempts of all pairs: adding a new pair when either
// count is at the bound is an error; an attempt of an existing pair beyond it
// still merges into the effective outcome and is counted in
// AttemptsTruncated. Nothing is dropped silently.
const MaxCoverageEntries = 200000

// MaxCoverageAttempts bounds the retained attempts of one (check, target)
// pair. Further attempts still merge into the effective outcome and Observed
// and are counted in AttemptsTruncated.
const MaxCoverageAttempts = 16

// Bounds of the fixed-token fields.
const (
	maxCoverageCheckLen    = 64
	maxCoverageDetailLen   = 64
	maxCoverageEvidenceLen = 128
)

// ErrCoverageFull is returned when a new (check, target) pair would exceed
// MaxCoverageEntries.
var ErrCoverageFull = errors.New("coverage manifest is full")

// CoverageAttempt is one recorded attempt of a check against a target. Seq is
// its 1-based position among all attempts of the pair in recording order
// (truncated attempts included).
type CoverageAttempt struct {
	Seq      int             `json:"seq"`
	Outcome  CoverageOutcome `json:"outcome"`
	Detail   string          `json:"detail,omitempty"`
	Evidence string          `json:"evidence,omitempty"`
}

// CoverageEntry is the coverage of one check against one target. Check is a
// lower-case tool or check name (a-z, 0-9, '_', '.', '-'). Target is a
// NormalizeHost host key or an endpoint key (64 lower-case hex digits); Add
// stores the normalized form. Detail is an optional fixed token (A-Z, a-z,
// 0-9, '_', '.', ':', '-', at most 64 bytes) such as a breaker stop reason,
// never free text or an observed value. Evidence is an optional opaque
// evidence reference (A-Z, a-z, 0-9, '_', '-', at most 128 bytes), never the
// evidence itself.
//
// As input to Add, an entry is one attempt: Check, Target, Outcome, Detail and
// Evidence; Observed, Attempts and AttemptsTruncated must be zero. As stored,
// Outcome, Detail and Evidence are the effective attempt (the winner by the
// precedence of coveragePrecedence, independent of the recording order),
// Attempts are the retained attempts in recording order, AttemptsTruncated
// counts the attempts beyond MaxCoverageAttempts (or beyond the manifest
// bound), and Observed is true when any attempt, retained or not, was ok: a
// positive observation is never discarded because another attempt failed.
type CoverageEntry struct {
	Check             string            `json:"check"`
	Target            string            `json:"target"`
	Outcome           CoverageOutcome   `json:"outcome"`
	Detail            string            `json:"detail,omitempty"`
	Evidence          string            `json:"evidence,omitempty"`
	Observed          bool              `json:"observed"`
	Attempts          []CoverageAttempt `json:"attempts,omitempty"`
	AttemptsTruncated int               `json:"attempts_truncated"`
}

// CoverageManifest is the explicit coverage of one run: one entry per
// (check, target). Build it with Add; the zero value is empty and ready.
// Entries is exported for encoding; change it only through Add. A manifest
// is not safe for concurrent mutation.
type CoverageManifest struct {
	Entries []CoverageEntry `json:"entries"`

	index    map[coverageKey]int // (check, normalized target) -> position in Entries
	attempts int                 // retained attempts of all entries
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

func validCoverageEvidence(s string) bool {
	if len(s) > maxCoverageEvidenceLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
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

// validAttemptFields checks the token fields shared by an entry and an attempt.
func validAttemptFields(o CoverageOutcome, detail, evidence string) error {
	if !o.Valid() {
		return fmt.Errorf("unknown coverage outcome %q", o)
	}
	if !validCoverageDetail(detail) {
		return fmt.Errorf("coverage detail %q is not a fixed token of at most %d bytes", detail, maxCoverageDetailLen)
	}
	if !validCoverageEvidence(evidence) {
		return fmt.Errorf("coverage evidence reference %q is not a token of at most %d bytes", evidence, maxCoverageEvidenceLen)
	}
	return nil
}

// normalize validates the effective fields of e and returns it with its
// target in canonical form.
func (e CoverageEntry) normalize() (CoverageEntry, error) {
	if !validCoverageCheck(e.Check) {
		return e, fmt.Errorf("invalid coverage check %q", e.Check)
	}
	if err := validAttemptFields(e.Outcome, e.Detail, e.Evidence); err != nil {
		return e, err
	}
	t, err := normalizeCoverageTarget(e.Target)
	if err != nil {
		return e, err
	}
	e.Target = t
	return e, nil
}

// attemptWins reports whether attempt n replaces the effective attempt o of
// the same pair. A higher-precedence outcome wins; for an equal outcome the
// detail, then the evidence reference, is chosen independently of the
// recording order (a non-empty value, then the smaller one).
func attemptWins(n, o CoverageAttempt) bool {
	pn, po := coveragePrecedence[n.Outcome], coveragePrecedence[o.Outcome]
	if pn != po {
		return pn > po
	}
	if n.Detail != o.Detail {
		return tokenWins(n.Detail, o.Detail)
	}
	if n.Evidence != o.Evidence {
		return tokenWins(n.Evidence, o.Evidence)
	}
	return false
}

func tokenWins(n, o string) bool {
	if n == "" || o == "" {
		return o == "" && n != ""
	}
	return n < o
}

func (e CoverageEntry) effective() CoverageAttempt {
	return CoverageAttempt{Outcome: e.Outcome, Detail: e.Detail, Evidence: e.Evidence}
}

func sameAttempt(a, b CoverageAttempt) bool {
	return a.Outcome == b.Outcome && a.Detail == b.Detail && a.Evidence == b.Evidence
}

// MergeCoverageAttempt records the attempt a (an input entry, see
// CoverageEntry) into cur, the stored entry of the same pair (exists false:
// the pair is new and cur is ignored), and returns the new entry and whether
// it changed. The attempt is validated and its target normalized. room says
// whether the caller's bound (MaxCoverageEntries for a manifest) still admits
// a retained attempt: a new pair without room is ErrCoverageFull; an attempt
// of an existing pair without room, or beyond MaxCoverageAttempts, merges
// into the effective outcome and Observed and is counted in
// AttemptsTruncated. An attempt identical (outcome, detail, evidence) to a
// retained one is a replay: nothing changes. Add uses it; a store that keeps
// one pair per row uses it to apply exactly the same rule.
func MergeCoverageAttempt(cur CoverageEntry, exists bool, a CoverageEntry, room bool) (CoverageEntry, bool, error) {
	if a.Observed || len(a.Attempts) > 0 || a.AttemptsTruncated != 0 {
		return cur, false, errors.New("a coverage attempt carries no observed flag, attempts or truncation count")
	}
	n, err := a.normalize()
	if err != nil {
		return cur, false, err
	}
	att := n.effective()
	if !exists {
		if !room {
			return cur, false, fmt.Errorf("%w (%d entries)", ErrCoverageFull, MaxCoverageEntries)
		}
		att.Seq = 1
		n.Observed = n.Outcome == CoverageOK
		n.Attempts = []CoverageAttempt{att}
		return n, true, nil
	}
	if cur.Check != n.Check || cur.Target != n.Target {
		return cur, false, fmt.Errorf("coverage attempt (%s, %s) merged into (%s, %s)", n.Check, n.Target, cur.Check, cur.Target)
	}
	next := cur
	next.Attempts = append([]CoverageAttempt(nil), cur.Attempts...)
	if len(next.Attempts) == 0 && next.AttemptsTruncated == 0 {
		// An entry built without attempts: its effective outcome is its first attempt.
		first := next.effective()
		first.Seq = 1
		next.Attempts = []CoverageAttempt{first}
		next.Observed = next.Observed || next.Outcome == CoverageOK
	}
	for _, r := range next.Attempts {
		if sameAttempt(r, att) {
			return cur, false, nil
		}
	}
	if attemptWins(att, next.effective()) {
		next.Outcome, next.Detail, next.Evidence = att.Outcome, att.Detail, att.Evidence
	}
	if att.Outcome == CoverageOK {
		next.Observed = true
	}
	if room && len(next.Attempts) < MaxCoverageAttempts {
		att.Seq = len(next.Attempts) + next.AttemptsTruncated + 1
		next.Attempts = append(next.Attempts, att)
	} else {
		next.AttemptsTruncated++
	}
	return next, true, nil
}

// validateAttempts checks the attempts of the normalized entry e against its
// effective fields and Observed.
func (e CoverageEntry) validateAttempts() error {
	if e.AttemptsTruncated < 0 {
		return errors.New("negative attempts_truncated")
	}
	if len(e.Attempts) > MaxCoverageAttempts {
		return fmt.Errorf("%d attempts, more than %d", len(e.Attempts), MaxCoverageAttempts)
	}
	if len(e.Attempts) == 0 {
		if e.AttemptsTruncated != 0 {
			return errors.New("truncated attempts without a retained one")
		}
		return nil // built without attempts: the effective fields stand alone
	}
	var fold CoverageAttempt
	anyOK, prev := false, 0
	for i, a := range e.Attempts {
		if err := validAttemptFields(a.Outcome, a.Detail, a.Evidence); err != nil {
			return fmt.Errorf("attempt %d: %w", i, err)
		}
		if a.Seq <= prev {
			return fmt.Errorf("attempt %d: seq %d is not after %d", i, a.Seq, prev)
		}
		prev = a.Seq
		for _, b := range e.Attempts[:i] {
			if sameAttempt(a, b) {
				return fmt.Errorf("attempt %d repeats an earlier attempt", i)
			}
		}
		if i == 0 || attemptWins(a, fold) {
			fold = a
		}
		anyOK = anyOK || a.Outcome == CoverageOK
	}
	if prev > len(e.Attempts)+e.AttemptsTruncated {
		return fmt.Errorf("seq %d exceeds the %d recorded attempts", prev, len(e.Attempts)+e.AttemptsTruncated)
	}
	if e.AttemptsTruncated == 0 {
		if !sameAttempt(fold, e.effective()) {
			return fmt.Errorf("the effective outcome %s is not the precedence of its attempts (%s)", e.Outcome, fold.Outcome)
		}
		if e.Observed != anyOK {
			return errors.New("observed does not match the attempts")
		}
		return nil
	}
	// Truncated attempts may have raised the effective outcome or set Observed, never lowered them.
	if attemptWins(fold, e.effective()) {
		return fmt.Errorf("a retained attempt (%s) beats the effective outcome %s", fold.Outcome, e.Outcome)
	}
	if anyOK && !e.Observed {
		return errors.New("observed does not match the attempts")
	}
	return nil
}

// Validate checks every entry (known outcome, valid check, detail and
// evidence tokens, target already in normalized form, attempts consistent
// with the effective outcome and Observed), that no (check, target) pair
// repeats and that the manifest is within MaxCoverageEntries.
func (m CoverageManifest) Validate() error {
	_, _, err := m.buildIndex()
	return err
}

func (m CoverageManifest) buildIndex() (map[coverageKey]int, int, error) {
	if len(m.Entries) > MaxCoverageEntries {
		return nil, 0, fmt.Errorf("coverage manifest has %d entries, more than %d", len(m.Entries), MaxCoverageEntries)
	}
	idx := make(map[coverageKey]int, len(m.Entries))
	attempts := 0
	for i, e := range m.Entries {
		n, err := e.normalize()
		if err != nil {
			return nil, 0, fmt.Errorf("coverage entry %d: %w", i, err)
		}
		if n.Target != e.Target {
			return nil, 0, fmt.Errorf("coverage entry %d: target %q is not normalized", i, e.Target)
		}
		if err := e.validateAttempts(); err != nil {
			return nil, 0, fmt.Errorf("coverage entry %d: %w", i, err)
		}
		k := coverageKey{e.Check, e.Target}
		if _, dup := idx[k]; dup {
			return nil, 0, fmt.Errorf("coverage entry %d: duplicate (%s, %s)", i, e.Check, e.Target)
		}
		idx[k] = i
		attempts += len(e.Attempts)
	}
	if attempts > MaxCoverageEntries {
		return nil, 0, fmt.Errorf("coverage manifest has %d attempts, more than %d", attempts, MaxCoverageEntries)
	}
	return idx, attempts, nil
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

// Add records the attempt e (see CoverageEntry). The target is normalized; an
// invalid check, target, outcome, detail or evidence is an error and nothing
// is stored. If the (check, target) pair is already present, the attempt is
// retained (see MergeCoverageAttempt) and the outcome with the higher
// precedence becomes the effective one (see coveragePrecedence). Adding a new
// pair to a full manifest is an error.
func (m *CoverageManifest) Add(e CoverageEntry) error {
	n, err := e.normalize()
	if err != nil {
		return err
	}
	if m.index == nil || len(m.index) != len(m.Entries) {
		idx, attempts, err := m.buildIndex()
		if err != nil {
			return err
		}
		m.index, m.attempts = idx, attempts
	}
	k := coverageKey{n.Check, n.Target}
	i, exists := m.lookup(k)
	var cur CoverageEntry
	if exists {
		cur = m.Entries[i]
	} else if len(m.Entries) >= MaxCoverageEntries {
		return fmt.Errorf("%w (%d entries)", ErrCoverageFull, MaxCoverageEntries)
	}
	next, changed, err := MergeCoverageAttempt(cur, exists, e, m.attempts < MaxCoverageEntries)
	if err != nil || !changed {
		return err
	}
	m.attempts += len(next.Attempts) - len(cur.Attempts)
	if exists {
		m.Entries[i] = next
		return nil
	}
	m.index[k] = len(m.Entries)
	m.Entries = append(m.Entries, next)
	return nil
}

func (m *CoverageManifest) entry(check, target string) (CoverageEntry, bool) {
	t, err := normalizeCoverageTarget(target)
	if err != nil {
		return CoverageEntry{}, false
	}
	i, ok := m.lookup(coverageKey{check, t})
	if !ok {
		return CoverageEntry{}, false
	}
	return m.Entries[i], true
}

// Outcome returns the effective outcome of (check, target). ok is false if
// the pair was never recorded or the target is invalid.
func (m *CoverageManifest) Outcome(check, target string) (CoverageOutcome, bool) {
	e, ok := m.entry(check, target)
	return e.Outcome, ok
}

// Covered reports whether check ran to completion against target: true only
// for an effective ok or empty. Any other outcome, or no entry, means "not
// checked".
func (m *CoverageManifest) Covered(check, target string) bool {
	o, ok := m.Outcome(check, target)
	return ok && (o == CoverageOK || o == CoverageEmpty)
}

// Observed reports whether any attempt of check against target was ok, even
// if another attempt failed and the effective outcome is not covered.
func (m *CoverageManifest) Observed(check, target string) bool {
	e, ok := m.entry(check, target)
	return ok && (e.Observed || e.Outcome == CoverageOK)
}

// MarshalJSON writes {"entries":[...]} sorted by check, then target, each
// with its attempts in recording order, so the output depends only on the
// content of the manifest. An invalid manifest is an error.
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
