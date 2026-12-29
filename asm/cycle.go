package asm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Mode C cycle model (issue #340, ADR 0021 section 2.4, plan docs/design-340-baseline-modes-plan.md section 1.4 and
// slice P4, owner decisions on #340 of 2026-12-25). Pure: no database, no clock (now is a parameter), no network, no
// randomness. In this slice it is unreferenced by production code; persistence (C2) and wiring (C3) stay gated on
// #333 AC13 and #559.
//
//   - Cycle. A sequence of runs of one schedule that together give every mandatory work item qualifying coverage
//     under one cycle revision. States: open -> complete | invalidated | expired | abandoned; the four end states
//     are terminal and nothing leaves them.
//   - Revision. CycleRevisionOf keys the cycle by the scope revision (exclusions included), the policy revision
//     (limits included), the authorization record (RoE id, approver, valid-until), scope_allow_private and the
//     canonical effective set of frozen owned prefixes (CanonicalOwnedPrefixes). Reordering, duplicates, equivalent
//     spellings, covered prefixes and equivalent decompositions do not change the key; any material change does, and
//     the cycle ends invalidated.
//   - Old coverage never counts. A durable work item's ID does not include the authorization, allow_private or the
//     owned prefixes, so the same item ID survives such a change. Qualification is therefore bound to the cycle
//     revision recorded with each attempt and each evidence record, never to the item ID: a record of another
//     revision is ignored.
//   - Completion. An item qualifies only when its latest attempt in the cycle is done with outcome ok or empty and
//     the caller's C1 judgement says its required coverage was achieved. An attempt alone does not count; planned,
//     running, done+partial, failed, timeout, interrupted, budget_exhausted, skipped and out_of_scope stay
//     unresolved. A cycle with no mandatory item is never complete (fail closed).
//   - Bounds. Both bounds are required parameters with no default (the owner approved no default; the QUA
//     measurement of #333 AC13 is to set them). CycleRunsCeiling and CycleAgeCeilingDays are provisional safety
//     ceilings only.
//   - Facts. CycleFactVerdict counts misses inside a cycle under the owner's safeguards: only independently
//     qualifying evidence counts, the same evidence is never counted twice (dedupe by evidence identity, whatever
//     the write, retry, replay or completion that repeats it), a later positive resets, failed / truncated /
//     interrupted / unauthorized / incomplete evidence never manufactures an absence, and a destructive transition
//     needs a complete cycle whose own latest evidence for the fact is a qualifying absence at the threshold.

// CycleKeyVersion namespaces the cycle revision. It is hashed into every key.
const CycleKeyVersion = "asm-cycle/v1"

// CycleState is the state of a mode C cycle.
type CycleState string

const (
	CycleOpen        CycleState = "open"
	CycleComplete    CycleState = "complete"
	CycleInvalidated CycleState = "invalidated"
	CycleExpired     CycleState = "expired"
	CycleAbandoned   CycleState = "abandoned"
)

// Valid reports whether s is one of the five states.
func (s CycleState) Valid() bool {
	switch s {
	case CycleOpen, CycleComplete, CycleInvalidated, CycleExpired, CycleAbandoned:
		return true
	}
	return false
}

// Terminal reports whether nothing leaves s.
func (s CycleState) Terminal() bool { return s.Valid() && s != CycleOpen }

// Errors of the cycle model.
var (
	ErrCycleTransition       = errors.New("asm: cycle transition not allowed")
	ErrCycleBoundsUnset      = errors.New("asm: mode C needs both cycle bounds set explicitly")
	ErrCycleBounds           = errors.New("asm: cycle bound out of range")
	ErrCycleInvalid          = errors.New("asm: invalid cycle record")
	ErrCycleEvidenceConflict = errors.New("asm: the same cycle evidence was recorded with different content")
)

// ValidCycleTransition returns nil when a cycle may go from one state to the other: only open -> an end state.
func ValidCycleTransition(from, to CycleState) error {
	if from == CycleOpen && to.Terminal() {
		return nil
	}
	return fmt.Errorf("%w: %s -> %s", ErrCycleTransition, from, to)
}

// Provisional safety ceilings of the cycle bounds (plan section 1.4). They are not defaults: the bounds themselves are
// parameters, and their values come from the QUA measurement (#333 AC13), not from this package.
const (
	CycleRunsCeiling    = 30
	CycleAgeCeilingDays = 31
)

// CycleBounds are the bounds of a cycle: at most MaxRuns runs and at most MaxAgeDays days (24 h each) from its start.
// The zero value is unset, and unset is refused.
type CycleBounds struct {
	MaxRuns    int
	MaxAgeDays int
}

// ValidateCycleBounds returns ErrCycleBoundsUnset when either bound is 0 and ErrCycleBounds when either is outside
// 1..CycleRunsCeiling or 1..CycleAgeCeilingDays.
func ValidateCycleBounds(b CycleBounds) error {
	if b.MaxRuns == 0 || b.MaxAgeDays == 0 {
		return ErrCycleBoundsUnset
	}
	if b.MaxRuns < 1 || b.MaxRuns > CycleRunsCeiling || b.MaxAgeDays < 1 || b.MaxAgeDays > CycleAgeCeilingDays {
		return fmt.Errorf("%w: runs %d (1..%d), days %d (1..%d)", ErrCycleBounds, b.MaxRuns, CycleRunsCeiling,
			b.MaxAgeDays, CycleAgeCeilingDays)
	}
	return nil
}

// CycleBoundsExceeded reports whether a cycle started at startedAt, with runs runs so far (the current one included), is
// beyond its bounds at now: more than MaxRuns runs, or older than MaxAgeDays*24h (exactly MaxAgeDays*24h is not
// expired). Invalid bounds, a negative run count or now before startedAt are ErrCycleInvalid or a bounds error.
func CycleBoundsExceeded(b CycleBounds, startedAt, now time.Time, runs int) (bool, error) {
	if err := ValidateCycleBounds(b); err != nil {
		return false, err
	}
	if runs < 0 || startedAt.IsZero() || now.Before(startedAt) {
		return false, fmt.Errorf("%w: run count or time", ErrCycleInvalid)
	}
	return runs > b.MaxRuns || now.Sub(startedAt) > time.Duration(b.MaxAgeDays)*24*time.Hour, nil
}

// CycleAuthorization is the authorization record of the schedule (db.ASMSchedule RoeID, RoeApprover, RoeValidUntil).
// Every field is material: any change ends the cycle.
type CycleAuthorization struct {
	RoeID         string
	RoeApprover   string
	RoeValidUntil *time.Time
}

// CycleRevisionInput is what a cycle revision is computed from.
type CycleRevisionInput struct {
	Scope         string             // APIScopeRevision of the scope (exclusions included)
	Policy        string             // policy revision of the run (WorkRevision.Policy: discovery policy and limits)
	Auth          CycleAuthorization // the authorization record
	AllowPrivate  bool               // scope_allow_private
	OwnedPrefixes []string           // the frozen owned prefixes of the effective scope (RDAP for owned ASNs)
}

// CanonicalOwnedPrefixes returns the canonical form of the effective address set a list of prefixes covers (owner
// decision Q4 on #340: equivalent representations must not invalidate a cycle, a material change must). The result is
// the unique minimal list of CIDR prefixes whose union is exactly the union of the input: IPv4 first, then IPv6, each
// in address order, printed by net/netip. So:
//
//   - spelling: "10.0.0.0/8", "10.0.0.0/08", "10.1.2.3/8" and " 10.0.0.0/8 " are one prefix, and "2001:DB8::/32" is
//     "2001:db8::/32";
//   - order and duplicates do not matter;
//   - a covered prefix disappears: {10.0.0.0/8, 10.1.0.0/16} is {10.0.0.0/8};
//   - an equivalent decomposition aggregates: {10.0.0.0/9, 10.128.0.0/9} is {10.0.0.0/8}.
//
// Aggregation never broadens the set: two adjacent ranges that do not form one aligned block stay separate
// ({10.1.0.0/16, 10.2.0.0/16} stays two prefixes, never 10.0.0.0/15). The families are canonicalized separately and
// never merge (IPv4-mapped IPv6 is refused below). canonical(canonical(x)) == canonical(x).
//
// Refused (fail closed, no key): a bare address, an octet with a leading zero, an IPv6 zone, an IPv4-mapped IPv6
// address, a bit length that is not 1 to 3 decimal digits or exceeds the address. A nil and an empty set are both the
// empty set.
func CanonicalOwnedPrefixes(in []string) ([]string, error) {
	var v4, v6 []addrRange
	for _, s := range in {
		p, err := canonicalPrefix(s)
		if err != nil {
			return nil, err
		}
		if p.Addr().Is4() {
			v4 = append(v4, prefixRange(p))
		} else {
			v6 = append(v6, prefixRange(p))
		}
	}
	out := make([]string, 0, len(in))
	for _, fam := range []struct {
		ranges []addrRange
		bits   int
	}{{v4, 32}, {v6, 128}} {
		for _, r := range mergeRanges(fam.ranges, fam.bits) {
			ps, err := rangePrefixes(r, fam.bits, maxRangePrefixes(fam.bits))
			if err != nil {
				return nil, err
			}
			for _, p := range ps {
				out = append(out, p.String())
			}
		}
	}
	return out, nil
}

// u128 is an unsigned 128-bit address value; an IPv4 address uses the low 32 bits of lo.
type u128 struct{ hi, lo uint64 }

func (a u128) less(b u128) bool { return a.hi < b.hi || a.hi == b.hi && a.lo < b.lo }
func (a u128) or(b u128) u128   { return u128{a.hi | b.hi, a.lo | b.lo} }

// lowOnes returns a value with its k low bits set (0 <= k <= 128).
func lowOnes(k int) u128 {
	switch {
	case k >= 128:
		return u128{^uint64(0), ^uint64(0)}
	case k >= 64:
		return u128{uint64(1)<<(k-64) - 1, ^uint64(0)}
	}
	return u128{0, uint64(1)<<k - 1}
}

// inc returns a+1 and whether it overflowed the width-bit space.
func (a u128) inc(width int) (u128, bool) {
	if a == lowOnes(width) {
		return u128{}, true
	}
	if a.lo == ^uint64(0) {
		return u128{a.hi + 1, 0}, false
	}
	return u128{a.hi, a.lo + 1}, false
}

// trailingZeros returns the trailing zero bits of a, at most width.
func (a u128) trailingZeros(width int) int {
	n := 128
	switch {
	case a.lo != 0:
		n = bits.TrailingZeros64(a.lo)
	case a.hi != 0:
		n = 64 + bits.TrailingZeros64(a.hi)
	}
	return min(n, width)
}

func addrValue(a netip.Addr) u128 {
	if a.Is4() {
		b := a.As4()
		return u128{0, uint64(binary.BigEndian.Uint32(b[:]))}
	}
	b := a.As16()
	return u128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

func valueAddr(v u128, width int) netip.Addr {
	if width == 32 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(v.lo))
		return netip.AddrFrom4(b)
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], v.hi)
	binary.BigEndian.PutUint64(b[8:], v.lo)
	return netip.AddrFrom16(b)
}

// addrRange is an inclusive range of addresses of one family.
type addrRange struct{ first, last u128 }

func prefixRange(p netip.Prefix) addrRange {
	first := addrValue(p.Masked().Addr())
	return addrRange{first, first.or(lowOnes(p.Addr().BitLen() - p.Bits()))}
}

// mergeRanges sorts the ranges and merges those that overlap or touch into disjoint, non-adjacent ranges.
func mergeRanges(rs []addrRange, width int) []addrRange {
	sort.Slice(rs, func(i, j int) bool { return rs[i].first.less(rs[j].first) })
	var out []addrRange
	for _, r := range rs {
		if n := len(out); n > 0 {
			next, overflow := out[n-1].last.inc(width)
			if overflow || !next.less(r.first) { // r starts inside or right after the previous range
				if out[n-1].last.less(r.last) {
					out[n-1].last = r.last
				}
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

// maxRangePrefixes is the most prefixes the minimal decomposition of one range of a width-bit family can have: at
// most one per bit length on each side of the range's largest block, 2*width-2 (for example 1 .. 2^width-2). The
// decomposition is bounded by it by construction, so a defect can never make it grow without limit; the output of
// CanonicalOwnedPrefixes is therefore at most len(input) * maxRangePrefixes(128) prefixes.
func maxRangePrefixes(width int) int { return 2*width - 2 }

// rangePrefixes decomposes one inclusive range into its unique minimal list of aligned CIDR prefixes, in order. It
// returns ErrCycleInvalid instead of more than limit prefixes.
func rangePrefixes(r addrRange, width, limit int) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for s := r.first; ; {
		if len(out) >= limit {
			return nil, fmt.Errorf("%w: owned prefix decomposition exceeds %d prefixes", ErrCycleInvalid, limit)
		}
		k := s.trailingZeros(width)
		for k > 0 && r.last.less(s.or(lowOnes(k))) {
			k--
		}
		out = append(out, netip.PrefixFrom(valueAddr(s, width), width-k))
		end := s.or(lowOnes(k))
		if end == r.last {
			return out, nil
		}
		s, _ = end.inc(width) // end < r.last, so no overflow
	}
}

func canonicalPrefix(s string) (netip.Prefix, error) {
	bad := func() (netip.Prefix, error) {
		return netip.Prefix{}, fmt.Errorf("%w: owned prefix %q", ErrCycleInvalid, s)
	}
	addr, bits, ok := strings.Cut(strings.TrimSpace(s), "/")
	if !ok || bits == "" || len(bits) > 3 {
		return bad()
	}
	for i := 0; i < len(bits); i++ {
		if bits[i] < '0' || bits[i] > '9' {
			return bad()
		}
	}
	n, err := strconv.Atoi(bits)
	if err != nil {
		return bad()
	}
	a, err := netip.ParseAddr(addr)
	if err != nil || a.Zone() != "" || a.Is4In6() || n > a.BitLen() {
		return bad()
	}
	p := netip.PrefixFrom(a, n).Masked()
	if !p.IsValid() {
		return bad()
	}
	return p, nil
}

// CycleRevisionOf returns the revision of a cycle: a digest of CycleKeyVersion, the scope and policy revisions, the
// authorization record (valid-until in UTC at nanosecond precision; unset differs from every set time),
// allow_private and the canonical owned prefixes. Scope and Policy must be valid work revision tokens.
func CycleRevisionOf(in CycleRevisionInput) (string, error) {
	if !(WorkRevision{Scope: in.Scope, Policy: in.Policy}).Valid() {
		return "", fmt.Errorf("%w: scope or policy revision", ErrCycleInvalid)
	}
	prefixes, err := CanonicalOwnedPrefixes(in.OwnedPrefixes)
	if err != nil {
		return "", err
	}
	validUntil := []string{}
	if in.Auth.RoeValidUntil != nil {
		validUntil = append(validUntil, in.Auth.RoeValidUntil.UTC().Format(time.RFC3339Nano))
	}
	return apiKey(CycleKeyVersion, "cycle", in.Scope, in.Policy, in.Auth.RoeID, in.Auth.RoeApprover, validUntil,
		in.AllowPrivate, prefixes)
}

// Cycle is the state of one mode C cycle.
type Cycle struct {
	Revision  string
	Bounds    CycleBounds
	StartedAt time.Time
	State     CycleState
}

// OpenCycle returns an open cycle under revision with bounds b, started at startedAt. The bounds must be set and
// within the ceilings.
func OpenCycle(revision string, b CycleBounds, startedAt time.Time) (Cycle, error) {
	if err := ValidateCycleBounds(b); err != nil {
		return Cycle{}, err
	}
	if !apiOpaqueID(revision) || startedAt.IsZero() {
		return Cycle{}, fmt.Errorf("%w: revision or start", ErrCycleInvalid)
	}
	return Cycle{Revision: revision, Bounds: b, StartedAt: startedAt, State: CycleOpen}, nil
}

// End moves an open cycle to the end state to (an administrator reset or a mode change: abandoned).
// ErrCycleTransition when c is not open or to is not an end state.
func (c Cycle) End(to CycleState) (Cycle, error) {
	if err := ValidCycleTransition(c.State, to); err != nil {
		return c, err
	}
	c.State = to
	return c, nil
}

// Evaluate decides the state of an open cycle at the start or end of a run, in this order:
//  1. currentRevision differs from the cycle's: invalidated (nothing of the cycle counts any more);
//  2. CycleBoundsExceeded(runs, now): expired (incomplete, never destructive), even if the items are complete;
//  3. itemsComplete (EvaluateCycleItems): complete;
//  4. otherwise still open.
//
// A cycle in an end state is returned unchanged, so evaluating it again (a replay) changes nothing.
func (c Cycle) Evaluate(currentRevision string, now time.Time, runs int, itemsComplete bool) (Cycle, error) {
	if !c.State.Valid() {
		return c, fmt.Errorf("%w: state", ErrCycleInvalid)
	}
	if c.State.Terminal() {
		return c, nil
	}
	if currentRevision != c.Revision {
		return c.End(CycleInvalidated)
	}
	expired, err := CycleBoundsExceeded(c.Bounds, c.StartedAt, now, runs)
	if err != nil {
		return c, err
	}
	if expired {
		return c.End(CycleExpired)
	}
	if itemsComplete {
		return c.End(CycleComplete)
	}
	return c, nil
}

// CycleItemAttempt is one recorded attempt of a mandatory work item within a cycle.
type CycleItemAttempt struct {
	ItemID        string          // DurableWorkItem.ID
	CycleRevision string          // the cycle revision the attempt was made under
	RunSeq        int             // order of the run within the cycle, from 1
	Attempt       int             // claim generation within the run (DurableWorkItem.Attempts)
	State         WorkState       // the item's state after the attempt
	Outcome       CoverageOutcome // the coverage outcome of the attempt
	// CoverageAchieved is the caller's C1 judgement of an ok or empty outcome: false when the required coverage was
	// not achieved (for example a port scan that saw the port filtered). It is never inferred here.
	CoverageAchieved bool
}

// CycleAttemptOf records the current state of durable item w as an attempt of run runSeq of the cycle under
// cycleRevision, with the caller's required-coverage judgement.
func CycleAttemptOf(w DurableWorkItem, cycleRevision string, runSeq int, coverageAchieved bool) CycleItemAttempt {
	return CycleItemAttempt{ItemID: w.ID, CycleRevision: cycleRevision, RunSeq: runSeq, Attempt: w.Attempts,
		State: w.State, Outcome: w.Outcome, CoverageAchieved: coverageAchieved}
}

func (a CycleItemAttempt) valid() bool {
	return a.ItemID != "" && a.RunSeq >= 1 && a.Attempt >= 0 && a.State.Valid() && a.Outcome.Valid()
}

// qualifying reports whether the attempt by itself is qualifying coverage.
func (a CycleItemAttempt) qualifying() bool {
	return a.State == WorkDone && (a.Outcome == CoverageOK || a.Outcome == CoverageEmpty) && a.CoverageAchieved
}

// ItemQualifies reports whether one item is qualified in the cycle under cycleRevision: its latest attempt of that
// revision, by run and then by attempt, is qualifying. Attempts of another revision are ignored. The same attempt
// recorded twice counts once; a running record of an attempt is superseded by the settled record of the same attempt;
// two other records of one attempt that differ are ErrCycleEvidenceConflict. Attempts of more than one item, or an
// invalid attempt, are ErrCycleInvalid.
func ItemQualifies(cycleRevision string, attempts []CycleItemAttempt) (bool, error) {
	type key struct{ run, attempt int }
	latest := map[key]CycleItemAttempt{}
	id := ""
	for _, a := range attempts {
		if !a.valid() || id != "" && a.ItemID != id {
			return false, fmt.Errorf("%w: item attempt", ErrCycleInvalid)
		}
		id = a.ItemID
		if a.CycleRevision != cycleRevision {
			continue
		}
		k := key{a.RunSeq, a.Attempt}
		prev, seen := latest[k]
		switch {
		case !seen || prev == a:
			latest[k] = a
		case prev.State == WorkRunning && a.State != WorkRunning:
			latest[k] = a
		case a.State == WorkRunning && prev.State != WorkRunning:
		default:
			return false, fmt.Errorf("%w: item %s run %d attempt %d", ErrCycleEvidenceConflict, id, a.RunSeq, a.Attempt)
		}
	}
	var last CycleItemAttempt
	var lastKey key
	found := false
	for k, a := range latest {
		if !found || k.run > lastKey.run || k.run == lastKey.run && k.attempt > lastKey.attempt {
			last, lastKey, found = a, k, true
		}
	}
	return found && last.qualifying(), nil
}

// CycleItems is the progress of a cycle over its mandatory items.
type CycleItems struct {
	Mandatory  int      // distinct mandatory items
	Qualified  int      // of them, qualified
	Unresolved []string // the item IDs not qualified, sorted
	Complete   bool     // every mandatory item is qualified, and there is at least one
}

// EvaluateCycleItems groups attempts by item and reports which mandatory items are qualified under cycleRevision
// (ItemQualifies). Attempts of items that are not mandatory are ignored. An empty mandatory set is never complete.
func EvaluateCycleItems(cycleRevision string, mandatory []string, attempts []CycleItemAttempt) (CycleItems, error) {
	byItem := map[string][]CycleItemAttempt{}
	for _, a := range attempts {
		byItem[a.ItemID] = append(byItem[a.ItemID], a)
	}
	seen := map[string]bool{}
	var out CycleItems
	for _, id := range mandatory {
		if id == "" {
			return CycleItems{}, fmt.Errorf("%w: empty mandatory item", ErrCycleInvalid)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out.Mandatory++
		ok, err := ItemQualifies(cycleRevision, byItem[id])
		if err != nil {
			return CycleItems{}, err
		}
		if ok {
			out.Qualified++
		} else {
			out.Unresolved = append(out.Unresolved, id)
		}
	}
	sort.Strings(out.Unresolved)
	out.Complete = out.Mandatory > 0 && out.Qualified == out.Mandatory
	return out, nil
}

// CycleEvidenceClass classifies one piece of evidence about a fact (an asset, port, service or finding) in a cycle.
type CycleEvidenceClass string

const (
	CycleEvidencePositive          CycleEvidenceClass = "positive"           // the fact was observed: resets the counter
	CycleEvidenceQualifyingAbsence CycleEvidenceClass = "qualifying_absence" // qualifying negative evidence (C1/C2): one miss
	// Non-qualifying classes: they neither increment nor reset the counter, and never make an absence.
	CycleEvidenceFailed       CycleEvidenceClass = "failed"       // failed or timeout
	CycleEvidenceTruncated    CycleEvidenceClass = "truncated"    // budget_exhausted: the run's cap or window refused the check
	CycleEvidenceInterrupted  CycleEvidenceClass = "interrupted"  // the run was interrupted before the check finished
	CycleEvidenceUnauthorized CycleEvidenceClass = "unauthorized" // out of scope, revoked or stale authorization
	CycleEvidenceIncomplete   CycleEvidenceClass = "incomplete"   // partial, not_run, or required coverage not achieved
)

// Valid reports whether c is one of the classes.
func (c CycleEvidenceClass) Valid() bool {
	switch c {
	case CycleEvidencePositive, CycleEvidenceQualifyingAbsence, CycleEvidenceFailed, CycleEvidenceTruncated, CycleEvidenceInterrupted, CycleEvidenceUnauthorized,
		CycleEvidenceIncomplete:
		return true
	}
	return false
}

// CycleEvidenceFromAbsence maps the C1 verdict on an unobserved fact in one cycle run to its evidence class. It does
// not judge coverage itself: reason is the absence reason the Diff coverage classification (diff_coverage.go qualify)
// gave the fact, "" for qualifying negative evidence in a complete run, and outcome is the outcome of the entry
// (UnverifiedAbsence.Outcome). authorized is false when the run's authorization was revoked or stale.
//
//   - Qualifying absence: "" and AbsenceReasonRunIncomplete (qualifying evidence in a run that is not complete; each
//     cycle run counts its own qualifying misses as a mode B partial run does, plan section 1.4).
//   - AbsenceReasonFailed: failed. AbsenceReasonOutOfScope, or !authorized: unauthorized.
//   - AbsenceReasonIncomplete: truncated for budget_exhausted, interrupted for interrupted, incomplete otherwise.
//   - Every other reason (coverage_missing, no_target, not_capable, no_entry, coverage_not_achieved,
//     producer_not_run, conflicting, the candidate reasons) and any unknown reason: incomplete.
func CycleEvidenceFromAbsence(reason string, outcome CoverageOutcome, authorized bool) CycleEvidenceClass {
	if !authorized {
		return CycleEvidenceUnauthorized
	}
	switch reason {
	case "", AbsenceReasonRunIncomplete:
		return CycleEvidenceQualifyingAbsence
	case AbsenceReasonFailed:
		return CycleEvidenceFailed
	case AbsenceReasonOutOfScope:
		return CycleEvidenceUnauthorized
	case AbsenceReasonIncomplete:
		switch outcome {
		case CoverageBudgetExhausted:
			return CycleEvidenceTruncated
		case CoverageInterrupted:
			return CycleEvidenceInterrupted
		}
	}
	return CycleEvidenceIncomplete
}

// CycleEvidenceID names one immutable piece of evidence: one observation or one coverage result, produced once. It is
// deliberately a distinct type from a work item ID (DurableWorkItem.ID, CycleItemAttempt.ItemID): a work item is
// reusable and is attempted again in every run, retry and revision, while an evidence ID never names more than one
// observation. Using a work item ID as an evidence ID would collapse every run's evidence for that item into one and
// undercount misses; the type makes that an explicit conversion instead of an accident.
type CycleEvidenceID string

// CycleFactEvidence is one piece of evidence about one fact within a cycle.
type CycleFactEvidence struct {
	// EvidenceID is the identity of the evidence (for example the coverage attempt's evidence reference, or the
	// observation's identity). A write, retry or replay of the same evidence carries the same ID; it is the dedupe key.
	EvidenceID    CycleEvidenceID
	CycleRevision string             // the cycle revision the evidence was produced under
	RunSeq        int                // order of the run within the cycle, from 1
	Seq           int                // order within the run (the run's classification order, C3)
	Class         CycleEvidenceClass // its classification
}

// FactVerdict is the per-cycle verdict for one fact.
type FactVerdict struct {
	MissedRuns int                // the counter after the cycle's evidence
	Counted    int                // misses the cycle added (one per run at most)
	Reset      bool               // a positive observation in the cycle reset the counter
	Latest     CycleEvidenceClass // the class of the latest run with evidence ("" without evidence)
	Destroy    bool               // the cycle authorizes the destructive transition (removal or resolution)
	Pending    bool               // at or above the threshold, but not destroyed
}

// CycleFactVerdict computes the verdict for one fact over the cycle's evidence, starting from the counter baseMissed
// the fact had when the cycle opened, with the existing threshold (>= 1).
//
//   - Only evidence of c.Revision counts; evidence of another revision is ignored.
//   - Dedupe by EvidenceID: the same evidence recorded again (a write, retry, replay or the completing run) counts
//     once, at its earliest position. The same ID with another class or revision is ErrCycleEvidenceConflict.
//   - Per run: a positive anywhere in the run resets the counter to 0; otherwise the run's latest evidence decides:
//     a qualifying absence adds one miss (one per run, however many pieces of evidence), any other class leaves the
//     counter alone. At equal Seq a non-qualifying class is taken as the later one.
//   - Destroy needs all of: c is complete, the counter has reached the threshold, and the latest run with evidence
//     for the fact ended with a qualifying absence. A later non-qualifying run therefore blocks destruction (stricter
//     than skipping it); a counter at the threshold from before the cycle, without qualifying evidence in the cycle,
//     never destroys (owner answer 2). Open, expired, invalidated and abandoned cycles never destroy.
//
// The result does not depend on the order of evidence.
func CycleFactVerdict(c Cycle, baseMissed, threshold int, evidence []CycleFactEvidence) (FactVerdict, error) {
	if baseMissed < 0 || threshold < 1 || !c.State.Valid() {
		return FactVerdict{}, fmt.Errorf("%w: counter, threshold or state", ErrCycleInvalid)
	}
	byID := map[CycleEvidenceID]CycleFactEvidence{}
	for _, e := range evidence {
		if e.EvidenceID == "" || !validCoverageEvidence(string(e.EvidenceID)) || e.RunSeq < 1 || e.Seq < 0 || !e.Class.Valid() {
			return FactVerdict{}, fmt.Errorf("%w: fact evidence", ErrCycleInvalid)
		}
		prev, seen := byID[e.EvidenceID]
		if !seen {
			byID[e.EvidenceID] = e
			continue
		}
		if prev.Class != e.Class || prev.CycleRevision != e.CycleRevision {
			return FactVerdict{}, fmt.Errorf("%w: evidence %s", ErrCycleEvidenceConflict, e.EvidenceID)
		}
		if e.RunSeq < prev.RunSeq || e.RunSeq == prev.RunSeq && e.Seq < prev.Seq {
			byID[e.EvidenceID] = e
		}
	}
	list := make([]CycleFactEvidence, 0, len(byID))
	for _, e := range byID {
		if e.CycleRevision == c.Revision {
			list = append(list, e)
		}
	}
	nonQualifying := func(e CycleFactEvidence) int {
		if e.Class == CycleEvidencePositive || e.Class == CycleEvidenceQualifyingAbsence {
			return 0
		}
		return 1
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.RunSeq != b.RunSeq {
			return a.RunSeq < b.RunSeq
		}
		if a.Seq != b.Seq {
			return a.Seq < b.Seq
		}
		if nonQualifying(a) != nonQualifying(b) {
			return nonQualifying(a) < nonQualifying(b)
		}
		return a.EvidenceID < b.EvidenceID
	})
	v := FactVerdict{MissedRuns: baseMissed}
	for i := 0; i < len(list); {
		run, class := list[i].RunSeq, CycleEvidenceClass("")
		for ; i < len(list) && list[i].RunSeq == run; i++ {
			if class != CycleEvidencePositive {
				class = list[i].Class
			}
		}
		switch class {
		case CycleEvidencePositive:
			v.MissedRuns, v.Reset = 0, true
		case CycleEvidenceQualifyingAbsence:
			v.MissedRuns++
			v.Counted++
		}
		v.Latest = class
	}
	atThreshold := v.MissedRuns >= threshold
	v.Destroy = c.State == CycleComplete && atThreshold && v.Latest == CycleEvidenceQualifyingAbsence
	v.Pending = atThreshold && !v.Destroy
	return v, nil
}
