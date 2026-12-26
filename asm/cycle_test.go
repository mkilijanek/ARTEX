package asm

import (
	"errors"
	"math/rand"
	"net/netip"
	"reflect"
	"testing"
	"time"
)

var cycleT0 = time.Date(2026, 12, 1, 22, 0, 0, 0, time.UTC)

func cycleBaseInput() CycleRevisionInput {
	until := time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC)
	return CycleRevisionInput{
		Scope:         "scope-rev-1",
		Policy:        "policy-rev-1",
		Auth:          CycleAuthorization{RoeID: "RoE-2026-07", RoeApprover: "ciso", RoeValidUntil: &until},
		AllowPrivate:  false,
		OwnedPrefixes: []string{"192.0.2.0/24", "2001:db8::/32"},
	}
}

func mustCycleRev(t *testing.T, in CycleRevisionInput) string {
	t.Helper()
	r, err := CycleRevisionOf(in)
	if err != nil {
		t.Fatalf("CycleRevisionOf: %v", err)
	}
	return r
}

func mustOpenCycle(t *testing.T, rev string, b CycleBounds) Cycle {
	t.Helper()
	c, err := OpenCycle(rev, b, cycleT0)
	if err != nil {
		t.Fatalf("OpenCycle: %v", err)
	}
	return c
}

func TestCycleStateMachine(t *testing.T) {
	states := []CycleState{CycleOpen, CycleComplete, CycleInvalidated, CycleExpired, CycleAbandoned}
	for _, from := range states {
		for _, to := range states {
			err := ValidCycleTransition(from, to)
			want := from == CycleOpen && to != CycleOpen
			if (err == nil) != want {
				t.Errorf("%s -> %s: err %v, want allowed=%v", from, to, err, want)
			}
			if err != nil && !errors.Is(err, ErrCycleTransition) {
				t.Errorf("%s -> %s: %v is not ErrCycleTransition", from, to, err)
			}
		}
	}
	for _, s := range []CycleState{"", "OPEN", "closed"} {
		if s.Valid() || s.Terminal() || ValidCycleTransition(CycleOpen, s) == nil {
			t.Errorf("state %q accepted", s)
		}
	}
	c := mustOpenCycle(t, "rev", CycleBounds{MaxRuns: 4, MaxAgeDays: 5})
	ended, err := c.End(CycleAbandoned)
	if err != nil || ended.State != CycleAbandoned {
		t.Fatalf("End(abandoned) = %v, %v", ended.State, err)
	}
	for _, to := range states {
		if got, err := ended.End(to); !errors.Is(err, ErrCycleTransition) || got.State != CycleAbandoned {
			t.Errorf("abandoned -> %s: %v, %v; want refused and unchanged", to, got.State, err)
		}
	}
	// A terminal cycle evaluated again (replay) is unchanged, whatever the input.
	got, err := ended.Evaluate("other", cycleT0.AddDate(1, 0, 0), 99, true)
	if err != nil || got != ended {
		t.Errorf("Evaluate of an ended cycle = %+v, %v", got, err)
	}
}

func TestCycleBounds(t *testing.T) {
	for _, tc := range []struct {
		b    CycleBounds
		want error
	}{
		{CycleBounds{1, 1}, nil},
		{CycleBounds{30, 31}, nil},
		{CycleBounds{6, 7}, nil},
		{CycleBounds{}, ErrCycleBoundsUnset},
		{CycleBounds{MaxRuns: 6}, ErrCycleBoundsUnset},
		{CycleBounds{MaxAgeDays: 7}, ErrCycleBoundsUnset},
		{CycleBounds{31, 7}, ErrCycleBounds},
		{CycleBounds{6, 32}, ErrCycleBounds},
		{CycleBounds{-1, 7}, ErrCycleBounds},
		{CycleBounds{6, -1}, ErrCycleBounds},
	} {
		err := ValidateCycleBounds(tc.b)
		if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("ValidateCycleBounds(%+v) = %v, want %v", tc.b, err, tc.want)
		}
	}
	if _, err := OpenCycle("rev", CycleBounds{}, cycleT0); !errors.Is(err, ErrCycleBoundsUnset) {
		t.Errorf("OpenCycle without bounds: %v", err)
	}
	if _, err := OpenCycle("", CycleBounds{1, 1}, cycleT0); !errors.Is(err, ErrCycleInvalid) {
		t.Errorf("OpenCycle without revision: %v", err)
	}
	if _, err := OpenCycle("rev", CycleBounds{1, 1}, time.Time{}); !errors.Is(err, ErrCycleInvalid) {
		t.Errorf("OpenCycle without start: %v", err)
	}
}

func TestCycleBoundsExceeded(t *testing.T) {
	b := CycleBounds{MaxRuns: 4, MaxAgeDays: 5}
	age := 5 * 24 * time.Hour
	for _, tc := range []struct {
		name string
		now  time.Time
		runs int
		want bool
	}{
		{"first run", cycleT0, 1, false},
		{"max runs", cycleT0.Add(time.Hour), 4, false},
		{"max+1 runs", cycleT0.Add(time.Hour), 5, true},
		{"exactly max age", cycleT0.Add(age), 2, false},
		{"over max age", cycleT0.Add(age + time.Nanosecond), 2, true},
		{"both", cycleT0.Add(age + time.Hour), 5, true},
	} {
		got, err := CycleBoundsExceeded(b, cycleT0, tc.now, tc.runs)
		if err != nil || got != tc.want {
			t.Errorf("%s: CycleBoundsExceeded = %v, %v; want %v", tc.name, got, err, tc.want)
		}
	}
	if _, err := CycleBoundsExceeded(b, cycleT0, cycleT0.Add(-time.Second), 1); !errors.Is(err, ErrCycleInvalid) {
		t.Errorf("now before start: %v", err)
	}
	if _, err := CycleBoundsExceeded(b, cycleT0, cycleT0, -1); !errors.Is(err, ErrCycleInvalid) {
		t.Errorf("negative runs: %v", err)
	}
	if _, err := CycleBoundsExceeded(CycleBounds{}, cycleT0, cycleT0, 1); !errors.Is(err, ErrCycleBoundsUnset) {
		t.Errorf("unset bounds: %v", err)
	}
}

func TestCycleEvaluatePrecedence(t *testing.T) {
	c := mustOpenCycle(t, "rev-1", CycleBounds{MaxRuns: 3, MaxAgeDays: 4})
	over := cycleT0.Add(4*24*time.Hour + time.Second)
	for _, tc := range []struct {
		name     string
		rev      string
		now      time.Time
		runs     int
		complete bool
		want     CycleState
	}{
		{"still open", "rev-1", cycleT0, 1, false, CycleOpen},
		{"complete in the last allowed run", "rev-1", cycleT0.Add(48 * time.Hour), 3, true, CycleComplete},
		{"revision change beats completion", "rev-2", cycleT0, 2, true, CycleInvalidated},
		{"revision change beats expiry", "rev-2", over, 9, true, CycleInvalidated},
		{"max+1 runs expires even when complete", "rev-1", cycleT0, 4, true, CycleExpired},
		{"age over max expires even when complete", "rev-1", over, 2, true, CycleExpired},
		{"max+1 runs incomplete", "rev-1", cycleT0, 4, false, CycleExpired},
	} {
		got, err := c.Evaluate(tc.rev, tc.now, tc.runs, tc.complete)
		if err != nil || got.State != tc.want {
			t.Errorf("%s: state %s, %v; want %s", tc.name, got.State, err, tc.want)
		}
	}
}

func TestCycleRevisionCanonicalPrefixes(t *testing.T) {
	base := mustCycleRev(t, cycleBaseInput())
	for _, tc := range []struct {
		name     string
		prefixes []string
	}{
		{"reordered", []string{"2001:db8::/32", "192.0.2.0/24"}},
		{"duplicates", []string{"192.0.2.0/24", "2001:db8::/32", "192.0.2.0/24", "2001:db8::/32"}},
		{"leading zero bits", []string{"192.0.2.0/024", "2001:db8::/032"}},
		{"host bits", []string{"192.0.2.77/24", "2001:db8::1/32"}},
		{"ipv6 spelling", []string{"192.0.2.0/24", "2001:DB8:0:0::/32"}},
		{"surrounding space", []string{" 192.0.2.0/24", "2001:db8::/32\t"}},
		{"all at once", []string{"2001:DB8::ffff/032", "192.0.2.1/24", "192.0.2.0/24"}},
	} {
		in := cycleBaseInput()
		in.OwnedPrefixes = tc.prefixes
		if got := mustCycleRev(t, in); got != base {
			t.Errorf("%s: revision changed", tc.name)
		}
	}
	// The issue's own example.
	a, b := cycleBaseInput(), cycleBaseInput()
	a.OwnedPrefixes, b.OwnedPrefixes = []string{"10.0.0.0/8"}, []string{"10.0.0.0/08", "10.9.8.7/8"}
	if mustCycleRev(t, a) != mustCycleRev(t, b) {
		t.Error("10.0.0.0/8 and 10.0.0.0/08 differ")
	}
	// nil and empty are the same empty set.
	a.OwnedPrefixes, b.OwnedPrefixes = nil, []string{}
	if mustCycleRev(t, a) != mustCycleRev(t, b) {
		t.Error("nil and empty prefix sets differ")
	}
	got, err := CanonicalOwnedPrefixes([]string{"10.9.8.7/08", "2001:DB8::1/32", "10.0.0.0/8"})
	if err != nil || !reflect.DeepEqual(got, []string{"10.0.0.0/8", "2001:db8::/32"}) {
		t.Errorf("CanonicalOwnedPrefixes = %v, %v", got, err)
	}
	for _, bad := range []string{"", "10.0.0.0", "10.0.0.0/", "10.0.0.0/33", "2001:db8::/129", "010.0.0.0/8",
		"10.0.0.0/+8", "10.0.0.0/-8", "10.0.0.0/0008", "10.0.0.0/8/8", "10.0.0.0/ 8", "fe80::1%eth0/64",
		"::ffff:10.0.0.0/104", "example.com/24", "10.0.0.0/8x"} {
		in := cycleBaseInput()
		in.OwnedPrefixes = []string{"192.0.2.0/24", bad}
		if _, err := CycleRevisionOf(in); !errors.Is(err, ErrCycleInvalid) {
			t.Errorf("prefix %q: %v; want ErrCycleInvalid", bad, err)
		}
	}
}

func TestCycleRevisionMaterialChange(t *testing.T) {
	base := mustCycleRev(t, cycleBaseInput())
	otherUntil := time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)
	sameInstant := time.Date(2027, 6, 30, 2, 0, 0, 0, time.FixedZone("CEST", 2*3600))
	for _, tc := range []struct {
		name   string
		change func(*CycleRevisionInput)
		same   bool
	}{
		{"scope (exclusions are part of it)", func(in *CycleRevisionInput) { in.Scope = "scope-rev-2" }, false},
		{"policy and limits", func(in *CycleRevisionInput) { in.Policy = "policy-rev-2" }, false},
		{"roe id", func(in *CycleRevisionInput) { in.Auth.RoeID = "RoE-2026-08" }, false},
		{"roe approver", func(in *CycleRevisionInput) { in.Auth.RoeApprover = "cto" }, false},
		{"roe valid until", func(in *CycleRevisionInput) { in.Auth.RoeValidUntil = &otherUntil }, false},
		{"roe valid until unset", func(in *CycleRevisionInput) { in.Auth.RoeValidUntil = nil }, false},
		{"roe valid until zero time", func(in *CycleRevisionInput) { in.Auth.RoeValidUntil = &time.Time{} }, false},
		{"same instant in another zone", func(in *CycleRevisionInput) { in.Auth.RoeValidUntil = &sameInstant }, true},
		{"allow_private", func(in *CycleRevisionInput) { in.AllowPrivate = true }, false},
		{"prefix added", func(in *CycleRevisionInput) { in.OwnedPrefixes = append(in.OwnedPrefixes, "198.51.100.0/24") }, false},
		{"prefix removed", func(in *CycleRevisionInput) { in.OwnedPrefixes = in.OwnedPrefixes[:1] }, false},
		{"prefix narrowed", func(in *CycleRevisionInput) { in.OwnedPrefixes = []string{"192.0.2.0/25", "2001:db8::/32"} }, false},
		// Q4: an equivalent decomposition is the same effective set, so the same revision.
		{"prefix split, same addresses", func(in *CycleRevisionInput) {
			in.OwnedPrefixes = []string{"192.0.2.0/25", "192.0.2.128/25", "2001:db8::/32"}
		}, true},
		{"covered prefix added, same addresses", func(in *CycleRevisionInput) {
			in.OwnedPrefixes = append(in.OwnedPrefixes, "192.0.2.64/26", "2001:db8:1::/48")
		}, true},
		{"adjacent prefix added", func(in *CycleRevisionInput) { in.OwnedPrefixes = append(in.OwnedPrefixes, "192.0.3.0/24") }, false},
		{"prefix widened", func(in *CycleRevisionInput) { in.OwnedPrefixes = []string{"192.0.2.0/23", "2001:db8::/32"} }, false},
		{"all prefixes gone", func(in *CycleRevisionInput) { in.OwnedPrefixes = nil }, false},
	} {
		in := cycleBaseInput()
		tc.change(&in)
		if got := mustCycleRev(t, in); (got == base) != tc.same {
			t.Errorf("%s: same revision = %v, want %v", tc.name, got == base, tc.same)
		}
	}
	for _, in := range []CycleRevisionInput{{Policy: "p"}, {Scope: "s"}, {Scope: "s p", Policy: "p"}} {
		if _, err := CycleRevisionOf(in); !errors.Is(err, ErrCycleInvalid) {
			t.Errorf("CycleRevisionOf(%+v): %v", in, err)
		}
	}
}

// att is a cycle item attempt of item id under revision rev.
func att(id, rev string, run, attempt int, st WorkState, o CoverageOutcome, achieved bool) CycleItemAttempt {
	return CycleItemAttempt{ItemID: id, CycleRevision: rev, RunSeq: run, Attempt: attempt, State: st, Outcome: o,
		CoverageAchieved: achieved}
}

func TestCycleItemQualifies(t *testing.T) {
	const r = "rev"
	for _, tc := range []struct {
		name     string
		attempts []CycleItemAttempt
		want     bool
	}{
		{"no attempt", nil, false},
		{"ok", []CycleItemAttempt{att("i", r, 1, 1, WorkDone, CoverageOK, true)}, true},
		{"empty", []CycleItemAttempt{att("i", r, 1, 1, WorkDone, CoverageEmpty, true)}, true},
		{"ok, coverage not achieved (filtered)", []CycleItemAttempt{att("i", r, 1, 1, WorkDone, CoverageOK, false)}, false},
		{"planned", []CycleItemAttempt{att("i", r, 1, 0, WorkPlanned, CoverageNotRun, false)}, false},
		{"running", []CycleItemAttempt{att("i", r, 1, 1, WorkRunning, CoverageNotRun, true)}, false},
		{"done + partial", []CycleItemAttempt{att("i", r, 1, 1, WorkDone, CoveragePartial, true)}, false},
		{"failed", []CycleItemAttempt{att("i", r, 1, 3, WorkFailed, CoverageFailed, true)}, false},
		{"timeout", []CycleItemAttempt{att("i", r, 1, 3, WorkFailed, CoverageTimeout, true)}, false},
		{"interrupted", []CycleItemAttempt{att("i", r, 1, 1, WorkPlanned, CoverageInterrupted, true)}, false},
		{"budget_exhausted", []CycleItemAttempt{att("i", r, 1, 0, WorkSkipped, CoverageBudgetExhausted, true)}, false},
		{"skipped", []CycleItemAttempt{att("i", r, 1, 0, WorkSkipped, CoverageNotRun, true)}, false},
		{"out_of_scope", []CycleItemAttempt{att("i", r, 1, 1, WorkSkipped, CoverageOutOfScope, true)}, false},
		{"failed in run 1, ok in run 2", []CycleItemAttempt{
			att("i", r, 1, 3, WorkFailed, CoverageFailed, false), att("i", r, 2, 1, WorkDone, CoverageOK, true)}, true},
		{"ok in run 1, failed in run 2: the latest decides", []CycleItemAttempt{
			att("i", r, 2, 3, WorkFailed, CoverageTimeout, false), att("i", r, 1, 1, WorkDone, CoverageOK, true)}, false},
		{"retry within one run", []CycleItemAttempt{
			att("i", r, 1, 1, WorkPlanned, CoverageInterrupted, false), att("i", r, 1, 2, WorkDone, CoverageEmpty, true)}, true},
		{"the same attempt written twice", []CycleItemAttempt{
			att("i", r, 1, 1, WorkDone, CoverageOK, true), att("i", r, 1, 1, WorkDone, CoverageOK, true)}, true},
		{"running then settled record of one attempt", []CycleItemAttempt{
			att("i", r, 1, 1, WorkDone, CoverageOK, true), att("i", r, 1, 1, WorkRunning, CoverageNotRun, false)}, true},
		{"only an old revision qualified it", []CycleItemAttempt{att("i", "old", 1, 1, WorkDone, CoverageOK, true)}, false},
		{"old revision later in run order does not count", []CycleItemAttempt{
			att("i", r, 1, 1, WorkDone, CoverageOK, true), att("i", "old", 5, 1, WorkFailed, CoverageFailed, false)}, true},
	} {
		got, err := ItemQualifies(r, tc.attempts)
		if err != nil || got != tc.want {
			t.Errorf("%s: ItemQualifies = %v, %v; want %v", tc.name, got, err, tc.want)
		}
	}
	conflict := []CycleItemAttempt{att("i", r, 1, 1, WorkDone, CoverageOK, true), att("i", r, 1, 1, WorkDone, CoverageEmpty, true)}
	if _, err := ItemQualifies(r, conflict); !errors.Is(err, ErrCycleEvidenceConflict) {
		t.Errorf("conflicting records of one attempt: %v", err)
	}
	for name, bad := range map[string][]CycleItemAttempt{
		"two items":   {att("i", r, 1, 1, WorkDone, CoverageOK, true), att("j", r, 1, 1, WorkDone, CoverageOK, true)},
		"no item":     {att("", r, 1, 1, WorkDone, CoverageOK, true)},
		"run 0":       {att("i", r, 0, 1, WorkDone, CoverageOK, true)},
		"bad state":   {att("i", r, 1, 1, "finished", CoverageOK, true)},
		"bad outcome": {att("i", r, 1, 1, WorkDone, "fine", true)},
	} {
		if _, err := ItemQualifies(r, bad); !errors.Is(err, ErrCycleInvalid) {
			t.Errorf("%s: %v; want ErrCycleInvalid", name, err)
		}
	}
}

func TestCycleItemsDurableWork(t *testing.T) {
	rev := WorkRevision{Scope: "scope-rev-1", Policy: "policy-rev-1"}
	w, err := NewDurableWork(7, 100, rev, WorkItem{Kind: WorkDNSResolve, Target: "www.example.com"}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if a := CycleAttemptOf(w, "c", 1, true); a.State != WorkPlanned || a.Attempt != 0 || a.ItemID != w.ID {
		t.Fatalf("CycleAttemptOf(planned) = %+v", a)
	}
	w, _ = w.Claim(7, 100, rev)
	if ok, _ := ItemQualifies("c", []CycleItemAttempt{CycleAttemptOf(w, "c", 1, true)}); ok {
		t.Error("a running item qualified")
	}
	w, _ = w.Settle(1, CoverageEmpty, "", "")
	if ok, err := ItemQualifies("c", []CycleItemAttempt{CycleAttemptOf(w, "c", 1, true)}); !ok || err != nil {
		t.Errorf("a done/empty item did not qualify: %v", err)
	}
}

func TestCycleCompletesOverThreeRuns(t *testing.T) {
	const r = "rev"
	mandatory := []string{"dns:a", "dns:b", "ports:c", "dns:a"}
	runs := [][]CycleItemAttempt{
		{att("dns:a", r, 1, 1, WorkDone, CoverageOK, true), att("dns:b", r, 1, 3, WorkFailed, CoverageTimeout, false),
			att("ports:c", r, 1, 0, WorkSkipped, CoverageBudgetExhausted, false)},
		{att("dns:b", r, 2, 1, WorkDone, CoverageEmpty, true), att("ports:c", r, 2, 1, WorkDone, CoverageOK, false),
			att("extra:x", r, 2, 1, WorkFailed, CoverageFailed, false)},
		{att("ports:c", r, 3, 1, WorkDone, CoverageOK, true)},
	}
	c := mustOpenCycle(t, r, CycleBounds{MaxRuns: 4, MaxAgeDays: 4})
	var all []CycleItemAttempt
	wantQualified := []int{1, 2, 3}
	wantUnresolved := [][]string{{"dns:b", "ports:c"}, {"ports:c"}, nil}
	for i, run := range runs {
		all = append(all, run...)
		items, err := EvaluateCycleItems(r, mandatory, all)
		if err != nil {
			t.Fatal(err)
		}
		if items.Mandatory != 3 || items.Qualified != wantQualified[i] || !reflect.DeepEqual(items.Unresolved, wantUnresolved[i]) {
			t.Fatalf("run %d: %+v", i+1, items)
		}
		c, err = c.Evaluate(r, cycleT0.Add(time.Duration(i)*24*time.Hour), i+1, items.Complete)
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]CycleState{false: CycleOpen, true: CycleComplete}[i == 2]; c.State != want {
			t.Fatalf("run %d: state %s, want %s", i+1, c.State, want)
		}
	}
	// Replaying every attempt twice changes nothing.
	again, err := EvaluateCycleItems(r, mandatory, append(append([]CycleItemAttempt(nil), all...), all...))
	if err != nil || !again.Complete || again.Qualified != 3 {
		t.Errorf("replayed attempts: %+v, %v", again, err)
	}
	// No mandatory item: never complete.
	if items, err := EvaluateCycleItems(r, nil, all); err != nil || items.Complete {
		t.Errorf("empty mandatory set: %+v, %v", items, err)
	}
	if _, err := EvaluateCycleItems(r, []string{""}, all); !errors.Is(err, ErrCycleInvalid) {
		t.Errorf("empty mandatory id: %v", err)
	}
}

// TestCycleInvalidationOldItemsNeverCount changes each material input after a cycle qualified every item. The item
// IDs do not change (WorkItemID does not hash the authorization, allow_private or the prefixes), so only the cycle
// revision keeps the old qualification out of the new cycle.
func TestCycleInvalidationOldItemsNeverCount(t *testing.T) {
	until := time.Date(2027, 8, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		change func(*CycleRevisionInput)
	}{
		{"scope", func(in *CycleRevisionInput) { in.Scope = "scope-rev-2" }},
		{"exclusion (via the scope revision)", func(in *CycleRevisionInput) { in.Scope = "scope-rev-1-excl" }},
		{"limits (via the policy revision)", func(in *CycleRevisionInput) { in.Policy = "policy-rev-2" }},
		{"roe id", func(in *CycleRevisionInput) { in.Auth.RoeID = "RoE-2" }},
		{"roe approver", func(in *CycleRevisionInput) { in.Auth.RoeApprover = "other" }},
		{"roe valid until", func(in *CycleRevisionInput) { in.Auth.RoeValidUntil = &until }},
		{"allow_private", func(in *CycleRevisionInput) { in.AllowPrivate = true }},
		{"owned prefixes", func(in *CycleRevisionInput) { in.OwnedPrefixes = []string{"192.0.2.0/24"} }},
	} {
		oldIn, newIn := cycleBaseInput(), cycleBaseInput()
		tc.change(&newIn)
		oldRev, newRev := mustCycleRev(t, oldIn), mustCycleRev(t, newIn)
		old := mustOpenCycle(t, oldRev, CycleBounds{MaxRuns: 5, MaxAgeDays: 5})
		ended, err := old.Evaluate(newRev, cycleT0.Add(time.Hour), 2, true)
		if err != nil || ended.State != CycleInvalidated {
			t.Errorf("%s: old cycle %s, %v; want invalidated", tc.name, ended.State, err)
		}
		mandatory := []string{"item-1", "item-2"}
		oldAttempts := []CycleItemAttempt{att("item-1", oldRev, 1, 1, WorkDone, CoverageOK, true),
			att("item-2", oldRev, 1, 1, WorkDone, CoverageEmpty, true)}
		items, err := EvaluateCycleItems(newRev, mandatory, oldAttempts)
		if err != nil || items.Qualified != 0 || items.Complete {
			t.Errorf("%s: old attempts counted in the new cycle: %+v, %v", tc.name, items, err)
		}
		fresh := mustOpenCycle(t, newRev, CycleBounds{MaxRuns: 5, MaxAgeDays: 5})
		v, err := CycleFactVerdict(completedCycle(fresh), 2, 2, []CycleFactEvidence{
			{EvidenceID: "ev-old", CycleRevision: oldRev, RunSeq: 1, Class: CycleEvidenceQualifyingAbsence}})
		if err != nil || v.Counted != 0 || v.Destroy || v.Latest != "" {
			t.Errorf("%s: old evidence counted in the new cycle: %+v, %v", tc.name, v, err)
		}
	}
}

// completedCycle returns c completed, for tests of the destructive decision.
func completedCycle(c Cycle) Cycle { c.State = CycleComplete; return c }

// TestCycleEvidenceFromAbsence: the cycle consumes the C1 verdict and never re-derives it. Only "" and run_incomplete
// qualify, and only under a current authorization; every other absence reason, known or not, is non-qualifying.
func TestCycleEvidenceFromAbsence(t *testing.T) {
	outcomes := []CoverageOutcome{CoverageOK, CoverageEmpty, CoveragePartial, CoverageFailed, CoverageTimeout,
		CoverageOutOfScope, CoverageBudgetExhausted, CoverageInterrupted, CoverageNotRun, ""}
	reasons := []string{"", AbsenceReasonCoverageMissing, AbsenceReasonNoTarget, AbsenceReasonNotCapable,
		AbsenceReasonNoEntry, AbsenceReasonIncomplete, AbsenceReasonFailed, AbsenceReasonOutOfScope,
		AbsenceReasonCoverageNotAchieved, AbsenceReasonRunIncomplete, AbsenceReasonProducerNotRun,
		AbsenceReasonConflicting, AbsenceReasonCandidateNoCredit, AbsenceReasonCandidateDNSEmpty, "future_reason"}
	for _, r := range reasons {
		for _, o := range outcomes {
			if got := CycleEvidenceFromAbsence(r, o, false); got != CycleEvidenceUnauthorized {
				t.Errorf("(%q, %q, unauthorized) = %s", r, o, got)
			}
			got := CycleEvidenceFromAbsence(r, o, true)
			if qualifies := r == "" || r == AbsenceReasonRunIncomplete; (got == CycleEvidenceQualifyingAbsence) != qualifies {
				t.Errorf("(%q, %q) = %s; qualifying must be %v", r, o, got, qualifies)
			}
			if !got.Valid() || got == CycleEvidencePositive {
				t.Errorf("(%q, %q) = %q", r, o, got)
			}
		}
	}
	for _, tc := range []struct {
		reason  string
		outcome CoverageOutcome
		want    CycleEvidenceClass
	}{
		{AbsenceReasonFailed, CoverageTimeout, CycleEvidenceFailed},
		{AbsenceReasonOutOfScope, CoverageOutOfScope, CycleEvidenceUnauthorized},
		{AbsenceReasonIncomplete, CoverageBudgetExhausted, CycleEvidenceTruncated},
		{AbsenceReasonIncomplete, CoverageInterrupted, CycleEvidenceInterrupted},
		{AbsenceReasonIncomplete, CoveragePartial, CycleEvidenceIncomplete},
		{AbsenceReasonNotCapable, CoverageOK, CycleEvidenceIncomplete},
		{AbsenceReasonCoverageNotAchieved, CoverageOK, CycleEvidenceIncomplete},
	} {
		if got := CycleEvidenceFromAbsence(tc.reason, tc.outcome, true); got != tc.want {
			t.Errorf("(%q, %q) = %s, want %s", tc.reason, tc.outcome, got, tc.want)
		}
	}
}

// ev is fact evidence of the cycle revision "rev".
func ev(id CycleEvidenceID, run, seq int, c CycleEvidenceClass) CycleFactEvidence {
	return CycleFactEvidence{EvidenceID: id, CycleRevision: "rev", RunSeq: run, Seq: seq, Class: c}
}

func TestCycleFactVerdict(t *testing.T) {
	open := mustOpenCycle(t, "rev", CycleBounds{MaxRuns: 5, MaxAgeDays: 5})
	done := completedCycle(open)
	expired, _ := open.End(CycleExpired)
	invalidated, _ := open.End(CycleInvalidated)
	abandoned, _ := open.End(CycleAbandoned)
	type want struct {
		missed, counted int
		reset           bool
		latest          CycleEvidenceClass
		destroy, pend   bool
	}
	for _, tc := range []struct {
		name      string
		c         Cycle
		base, thr int
		evidence  []CycleFactEvidence
		want      want
	}{
		{"no evidence", done, 0, 2, nil, want{}},
		{"counter already at threshold, no evidence in the cycle (answer 2)", done, 3, 2, nil,
			want{missed: 3, pend: true}},
		{"counter at threshold, only failed evidence in the cycle", done, 3, 2,
			[]CycleFactEvidence{ev("e1", 1, 0, CycleEvidenceFailed)}, want{missed: 3, latest: CycleEvidenceFailed, pend: true}},
		{"one miss reaches the threshold in the completing cycle", done, 1, 2,
			[]CycleFactEvidence{ev("e1", 2, 0, CycleEvidenceQualifyingAbsence)},
			want{missed: 2, counted: 1, latest: CycleEvidenceQualifyingAbsence, destroy: true}},
		{"misses in three runs count once each", done, 0, 3, []CycleFactEvidence{
			ev("e1", 1, 0, CycleEvidenceQualifyingAbsence), ev("e2", 2, 0, CycleEvidenceQualifyingAbsence), ev("e3", 3, 0, CycleEvidenceQualifyingAbsence)},
			want{missed: 3, counted: 3, latest: CycleEvidenceQualifyingAbsence, destroy: true}},
		{"two pieces of evidence in one run are one miss", done, 0, 2, []CycleFactEvidence{
			ev("e1", 1, 0, CycleEvidenceQualifyingAbsence), ev("e2", 1, 1, CycleEvidenceQualifyingAbsence)},
			want{missed: 1, counted: 1, latest: CycleEvidenceQualifyingAbsence}},
		{"miss in run 1, no later evidence: +1 once", done, 0, 3, []CycleFactEvidence{ev("e1", 1, 0, CycleEvidenceQualifyingAbsence)},
			want{missed: 1, counted: 1, latest: CycleEvidenceQualifyingAbsence}},
		{"miss in run 1, positive in run 3: reset, not removed", done, 1, 2, []CycleFactEvidence{
			ev("e1", 1, 0, CycleEvidenceQualifyingAbsence), ev("p3", 3, 0, CycleEvidencePositive)},
			want{missed: 0, counted: 1, reset: true, latest: CycleEvidencePositive}},
		{"positive then misses: counts again from 0", done, 5, 2, []CycleFactEvidence{
			ev("p1", 1, 0, CycleEvidencePositive), ev("e2", 2, 0, CycleEvidenceQualifyingAbsence), ev("e3", 3, 0, CycleEvidenceQualifyingAbsence)},
			want{missed: 2, counted: 2, reset: true, latest: CycleEvidenceQualifyingAbsence, destroy: true}},
		{"positive and miss in one run: positive wins", done, 1, 2, []CycleFactEvidence{
			ev("e1", 1, 5, CycleEvidenceQualifyingAbsence), ev("p1", 1, 0, CycleEvidencePositive)},
			want{missed: 0, reset: true, latest: CycleEvidencePositive}},
		{"failed, truncated, interrupted, unauthorized, incomplete never make an absence", done, 1, 2, []CycleFactEvidence{
			ev("f", 1, 0, CycleEvidenceFailed), ev("t", 2, 0, CycleEvidenceTruncated), ev("i", 3, 0, CycleEvidenceInterrupted),
			ev("u", 4, 0, CycleEvidenceUnauthorized), ev("n", 5, 0, CycleEvidenceIncomplete)},
			want{missed: 1, latest: CycleEvidenceIncomplete}},
		{"non-qualifying evidence neither increments nor resets", done, 0, 2, []CycleFactEvidence{
			ev("e1", 1, 0, CycleEvidenceQualifyingAbsence), ev("f2", 2, 0, CycleEvidenceFailed), ev("e3", 3, 0, CycleEvidenceQualifyingAbsence)},
			want{missed: 2, counted: 2, latest: CycleEvidenceQualifyingAbsence, destroy: true}},
		{"a later non-qualifying run blocks destruction", done, 0, 2, []CycleFactEvidence{
			ev("e1", 1, 0, CycleEvidenceQualifyingAbsence), ev("e2", 2, 0, CycleEvidenceQualifyingAbsence), ev("t3", 3, 0, CycleEvidenceTruncated)},
			want{missed: 2, counted: 2, latest: CycleEvidenceTruncated, pend: true}},
		{"within a run, the latest evidence decides: failed then qualifying", done, 1, 2, []CycleFactEvidence{
			ev("f", 1, 0, CycleEvidenceFailed), ev("e", 1, 1, CycleEvidenceQualifyingAbsence)},
			want{missed: 2, counted: 1, latest: CycleEvidenceQualifyingAbsence, destroy: true}},
		{"within a run, qualifying then interrupted: no miss", done, 1, 2, []CycleFactEvidence{
			ev("e", 1, 0, CycleEvidenceQualifyingAbsence), ev("x", 1, 1, CycleEvidenceInterrupted)},
			want{missed: 1, latest: CycleEvidenceInterrupted}},
		{"within a run, a tie goes to the non-qualifying evidence", done, 1, 2, []CycleFactEvidence{
			ev("a", 1, 0, CycleEvidenceQualifyingAbsence), ev("z", 1, 0, CycleEvidenceUnauthorized)},
			want{missed: 1, latest: CycleEvidenceUnauthorized}},
		{"open cycle never destroys", open, 1, 2, []CycleFactEvidence{ev("e1", 1, 0, CycleEvidenceQualifyingAbsence)},
			want{missed: 2, counted: 1, latest: CycleEvidenceQualifyingAbsence, pend: true}},
		{"expired cycle never destroys", expired, 1, 2, []CycleFactEvidence{ev("e1", 1, 0, CycleEvidenceQualifyingAbsence)},
			want{missed: 2, counted: 1, latest: CycleEvidenceQualifyingAbsence, pend: true}},
		{"invalidated cycle never destroys", invalidated, 1, 2, []CycleFactEvidence{ev("e1", 1, 0, CycleEvidenceQualifyingAbsence)},
			want{missed: 2, counted: 1, latest: CycleEvidenceQualifyingAbsence, pend: true}},
		{"abandoned cycle never destroys", abandoned, 1, 2, []CycleFactEvidence{ev("e1", 1, 0, CycleEvidenceQualifyingAbsence)},
			want{missed: 2, counted: 1, latest: CycleEvidenceQualifyingAbsence, pend: true}},
		{"below threshold in a complete cycle", done, 0, 3, []CycleFactEvidence{ev("e1", 1, 0, CycleEvidenceQualifyingAbsence)},
			want{missed: 1, counted: 1, latest: CycleEvidenceQualifyingAbsence}},
		// An evidence ID names one observation, not the reusable work item: two runs of one item carry two IDs and
		// count two misses, while one ID seen again in a later run is the same observation and counts once.
		{"one item, two runs, two evidence IDs: two misses", done, 0, 2, []CycleFactEvidence{
			ev("item1-run1", 1, 0, CycleEvidenceQualifyingAbsence), ev("item1-run2", 2, 0, CycleEvidenceQualifyingAbsence)},
			want{missed: 2, counted: 2, latest: CycleEvidenceQualifyingAbsence, destroy: true}},
		{"one evidence ID replayed in a later run: one miss", done, 0, 2, []CycleFactEvidence{
			ev("item1-run1", 1, 0, CycleEvidenceQualifyingAbsence), ev("item1-run1", 2, 0, CycleEvidenceQualifyingAbsence)},
			want{missed: 1, counted: 1, latest: CycleEvidenceQualifyingAbsence, pend: false}},
	} {
		got, err := CycleFactVerdict(tc.c, tc.base, tc.thr, tc.evidence)
		w := FactVerdict{MissedRuns: tc.want.missed, Counted: tc.want.counted, Reset: tc.want.reset,
			Latest: tc.want.latest, Destroy: tc.want.destroy, Pending: tc.want.pend}
		if err != nil || got != w {
			t.Errorf("%s:\n got %+v, %v\nwant %+v", tc.name, got, err, w)
		}
	}
}

func TestCycleFactVerdictNoDoubleCount(t *testing.T) {
	done := completedCycle(mustOpenCycle(t, "rev", CycleBounds{MaxRuns: 5, MaxAgeDays: 5}))
	evidence := []CycleFactEvidence{ev("e1", 1, 0, CycleEvidenceQualifyingAbsence), ev("f2", 2, 0, CycleEvidenceFailed),
		ev("e2", 2, 1, CycleEvidenceQualifyingAbsence), ev("e3", 3, 0, CycleEvidenceQualifyingAbsence)}
	base, err := CycleFactVerdict(done, 0, 3, evidence)
	if err != nil || base.MissedRuns != 3 || base.Counted != 3 || !base.Destroy {
		t.Fatalf("base verdict %+v, %v", base, err)
	}
	for _, tc := range []struct {
		name     string
		evidence []CycleFactEvidence
	}{
		{"the whole evidence replayed", append(append([]CycleFactEvidence(nil), evidence...), evidence...)},
		{"a retry writes e1 again", append(append([]CycleFactEvidence(nil), evidence...), ev("e1", 1, 0, CycleEvidenceQualifyingAbsence))},
		{"the completing run re-records e1 as its own", append(append([]CycleFactEvidence(nil), evidence...),
			ev("e1", 3, 7, CycleEvidenceQualifyingAbsence))},
		{"the completing run re-records every earlier piece", append(append([]CycleFactEvidence(nil), evidence...),
			ev("e1", 3, 1, CycleEvidenceQualifyingAbsence), ev("e2", 3, 2, CycleEvidenceQualifyingAbsence), ev("f2", 3, 3, CycleEvidenceFailed))},
	} {
		got, err := CycleFactVerdict(done, 0, 3, tc.evidence)
		if err != nil || got != base {
			t.Errorf("%s: %+v, %v; want %+v", tc.name, got, err, base)
		}
	}
	// A replayed miss from run 1 recorded again in run 4 does not count in run 4, so it cannot outrank a positive in
	// run 3 and make the latest evidence look like an absence.
	withPositive := []CycleFactEvidence{ev("e1", 1, 0, CycleEvidenceQualifyingAbsence), ev("p3", 3, 0, CycleEvidencePositive),
		ev("e1", 4, 0, CycleEvidenceQualifyingAbsence)}
	got, err := CycleFactVerdict(done, 2, 2, withPositive)
	if err != nil || got.MissedRuns != 0 || got.Latest != CycleEvidencePositive || got.Destroy {
		t.Errorf("replayed miss after a positive: %+v, %v", got, err)
	}
	// Order of the input never matters.
	rng := rand.New(rand.NewSource(340))
	for i := 0; i < 50; i++ {
		p := append(append([]CycleFactEvidence(nil), evidence...), evidence[0], evidence[2])
		rng.Shuffle(len(p), func(a, b int) { p[a], p[b] = p[b], p[a] })
		if got, err := CycleFactVerdict(done, 0, 3, p); err != nil || got != base {
			t.Fatalf("permutation %v: %+v, %v", p, got, err)
		}
	}
	// Evaluating the completed cycle again with no new evidence gives the same verdict.
	if again, err := CycleFactVerdict(done, 0, 3, evidence); err != nil || again != base {
		t.Errorf("re-evaluation: %+v, %v", again, err)
	}
}

func TestCycleFactVerdictRefusals(t *testing.T) {
	done := completedCycle(mustOpenCycle(t, "rev", CycleBounds{MaxRuns: 5, MaxAgeDays: 5}))
	conflicts := map[string][]CycleFactEvidence{
		"same id, other class": {ev("e1", 1, 0, CycleEvidenceQualifyingAbsence), ev("e1", 1, 0, CycleEvidencePositive)},
		"same id, other revision": {ev("e1", 1, 0, CycleEvidenceQualifyingAbsence),
			{EvidenceID: "e1", CycleRevision: "old", RunSeq: 1, Class: CycleEvidenceQualifyingAbsence}},
	}
	for name, e := range conflicts {
		if _, err := CycleFactVerdict(done, 0, 2, e); !errors.Is(err, ErrCycleEvidenceConflict) {
			t.Errorf("%s: %v; want ErrCycleEvidenceConflict", name, err)
		}
	}
	invalid := map[string]struct {
		c         Cycle
		base, thr int
		e         []CycleFactEvidence
	}{
		"threshold 0":      {done, 0, 0, nil},
		"negative counter": {done, -1, 2, nil},
		"bad state":        {Cycle{Revision: "rev", State: "x"}, 0, 2, nil},
		"empty id":         {done, 0, 2, []CycleFactEvidence{ev("", 1, 0, CycleEvidencePositive)}},
		"unsafe id":        {done, 0, 2, []CycleFactEvidence{ev("a b", 1, 0, CycleEvidencePositive)}},
		"run 0":            {done, 0, 2, []CycleFactEvidence{ev("e", 0, 0, CycleEvidencePositive)}},
		"negative seq":     {done, 0, 2, []CycleFactEvidence{ev("e", 1, -1, CycleEvidencePositive)}},
		"unknown class":    {done, 0, 2, []CycleFactEvidence{ev("e", 1, 0, "absent")}},
	}
	for name, tc := range invalid {
		if _, err := CycleFactVerdict(tc.c, tc.base, tc.thr, tc.e); !errors.Is(err, ErrCycleInvalid) {
			t.Errorf("%s: %v; want ErrCycleInvalid", name, err)
		}
	}
}

func TestCanonicalOwnedPrefixesEffectiveSet(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []string
		want []string
	}{
		{"empty", nil, []string{}},
		{"overlapping: a covered prefix disappears", []string{"10.0.0.0/8", "10.1.0.0/16"}, []string{"10.0.0.0/8"}},
		{"overlapping, covered first", []string{"10.1.0.0/16", "10.0.0.0/8"}, []string{"10.0.0.0/8"}},
		{"equivalent decomposition", []string{"10.0.0.0/9", "10.128.0.0/9"}, []string{"10.0.0.0/8"}},
		{"decomposition into four, shuffled", []string{"10.192.0.0/10", "10.0.0.0/10", "10.128.0.0/10", "10.64.0.0/10"},
			[]string{"10.0.0.0/8"}},
		{"three quarters", []string{"10.0.0.0/10", "10.64.0.0/10", "10.128.0.0/10"},
			[]string{"10.0.0.0/9", "10.128.0.0/10"}},
		// Adjacent but not one aligned block: merging into 10.0.0.0/15 would broaden it to 10.0.0.0/16.
		{"unaligned adjacency stays split", []string{"10.1.0.0/16", "10.2.0.0/16"}, []string{"10.1.0.0/16", "10.2.0.0/16"}},
		{"unaligned adjacency, three", []string{"10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"},
			[]string{"10.1.0.0/16", "10.2.0.0/15"}},
		{"disjoint stay apart", []string{"192.0.2.0/24", "10.0.0.0/8"}, []string{"10.0.0.0/8", "192.0.2.0/24"}},
		{"host routes merge", []string{"192.0.2.1/32", "192.0.2.0/32"}, []string{"192.0.2.0/31"}},
		{"whole v4 space from halves", []string{"128.0.0.0/1", "0.0.0.0/1"}, []string{"0.0.0.0/0"}},
		{"whole v4 space absorbs", []string{"0.0.0.0/0", "10.0.0.0/8", "255.255.255.255/32"}, []string{"0.0.0.0/0"}},
		{"top of v4 space", []string{"255.255.255.255/32", "255.255.255.254/32"}, []string{"255.255.255.254/31"}},
		{"top of v4 space with a gap", []string{"255.255.255.255/32", "255.255.255.253/32"},
			[]string{"255.255.255.253/32", "255.255.255.255/32"}},
		{"v6 overlapping", []string{"2001:db8::/32", "2001:db8:1::/48"}, []string{"2001:db8::/32"}},
		{"v6 decomposition", []string{"2001:db8:8000::/33", "2001:db8::/33"}, []string{"2001:db8::/32"}},
		{"v6 unaligned adjacency stays split", []string{"2001:db8:1::/48", "2001:db8:2::/48"},
			[]string{"2001:db8:1::/48", "2001:db8:2::/48"}},
		{"v6 across the 64-bit word", []string{"2001:db8::/65", "2001:db8::8000:0:0:0/65"}, []string{"2001:db8::/64"}},
		{"v6 carry across the 64-bit word", []string{"2001:db8:0:0:ffff:ffff:ffff:ffff/128", "2001:db8:0:1::/128"},
			[]string{"2001:db8::ffff:ffff:ffff:ffff/128", "2001:db8:0:1::/128"}},
		{"whole v6 space from halves", []string{"8000::/1", "::/1"}, []string{"::/0"}},
		{"top of v6 space", []string{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/128"},
			[]string{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127"}},
		// A range that ends at the top of the space absorbs a later one starting inside it (no wrap-around).
		{"v6 range ending at the top absorbs a covered one", []string{"::/0", "ffff::/16"}, []string{"::/0"}},
		{"v6 upper half absorbs a covered one", []string{"ffff::/16", "8000::/1"}, []string{"8000::/1"}},
		{"v4 upper half absorbs a covered one", []string{"255.0.0.0/8", "128.0.0.0/1"}, []string{"128.0.0.0/1"}},
		// Families never merge: 0.0.0.0/0 and ::/0 are two sets, and v4 comes first.
		{"families stay apart", []string{"::/0", "0.0.0.0/0"}, []string{"0.0.0.0/0", "::/0"}},
		{"v4 and v6 of the same bits stay apart", []string{"::/97", "0.0.0.0/1"}, []string{"0.0.0.0/1", "::/97"}},
	} {
		got, err := CanonicalOwnedPrefixes(tc.in)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: CanonicalOwnedPrefixes(%v) = %v, %v; want %v", tc.name, tc.in, got, err, tc.want)
		}
	}
	// The owner's examples through the revision.
	for _, pair := range [][2][]string{
		{{"10.0.0.0/8", "10.1.0.0/16"}, {"10.0.0.0/8"}},
		{{"10.0.0.0/8"}, {"10.0.0.0/9", "10.128.0.0/9"}},
	} {
		a, b := cycleBaseInput(), cycleBaseInput()
		a.OwnedPrefixes, b.OwnedPrefixes = pair[0], pair[1]
		if mustCycleRev(t, a) != mustCycleRev(t, b) {
			t.Errorf("%v and %v: revisions differ", pair[0], pair[1])
		}
	}
}

// randomPrefixes returns n random prefixes inside base, with lengths from base.Bits() to the address length, so that
// overlaps, adjacency and decompositions are frequent.
func randomPrefixes(r *rand.Rand, base netip.Prefix, n int) []string {
	out := make([]string, n)
	for i := range out {
		// Randomize the low host bits of base (at most 16 in this test); host bits are kept in the string on
		// purpose, because masking is part of the contract.
		b := base.Masked().Addr().AsSlice()
		host := base.Addr().BitLen() - base.Bits()
		x := uint16(r.Intn(1 << host))
		b[len(b)-2] |= byte(x >> 8)
		b[len(b)-1] |= byte(x)
		addr, _ := netip.AddrFromSlice(b)
		out[i] = netip.PrefixFrom(addr, base.Bits()+r.Intn(host+1)).String()
	}
	return out
}

func covered(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func parsePrefixes(t *testing.T, ss []string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			t.Fatalf("parse %q: %v", s, err)
		}
		out[i] = p
	}
	return out
}

// TestCanonicalOwnedPrefixesProperty checks, over random prefix sets confined to a small space, every address of that
// space: the canonical set covers exactly the addresses the input covers (it never broadens or narrows the
// authorization), it is idempotent, order independent, disjoint and minimal (no two prefixes form one aligned block).
func TestCanonicalOwnedPrefixesProperty(t *testing.T) {
	r := rand.New(rand.NewSource(340))
	for _, base := range []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16"), netip.MustParsePrefix("2001:db8::/112")} {
		for iter := 0; iter < 200; iter++ {
			in := randomPrefixes(r, base, 1+r.Intn(12))
			got, err := CanonicalOwnedPrefixes(in)
			if err != nil {
				t.Fatalf("%v: %v", in, err)
			}
			inP, gotP := parsePrefixes(t, in), parsePrefixes(t, got)
			for a, i := base.Masked().Addr(), 0; i < 1<<16; a, i = a.Next(), i+1 {
				if covered(inP, a) != covered(gotP, a) {
					t.Fatalf("%v -> %v: %s covered %v by the input, %v by the canonical set", in, got, a,
						covered(inP, a), covered(gotP, a))
				}
			}
			again, err := CanonicalOwnedPrefixes(got)
			if err != nil || !reflect.DeepEqual(again, got) {
				t.Fatalf("not idempotent: %v -> %v -> %v, %v", in, got, again, err)
			}
			shuffled := append([]string(nil), in...)
			r.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
			if s, err := CanonicalOwnedPrefixes(shuffled); err != nil || !reflect.DeepEqual(s, got) {
				t.Fatalf("order dependent: %v -> %v, %v -> %v", in, got, shuffled, s)
			}
			for i := range gotP {
				if gotP[i] != gotP[i].Masked() {
					t.Fatalf("%v: %s not masked", got, gotP[i])
				}
				for j := range gotP {
					if i == j {
						continue
					}
					if gotP[i].Overlaps(gotP[j]) {
						t.Fatalf("%v: %s and %s overlap", got, gotP[i], gotP[j])
					}
					if i < j && gotP[i].Bits() == gotP[j].Bits() && gotP[i].Bits() > 0 {
						pi, _ := gotP[i].Addr().Prefix(gotP[i].Bits() - 1)
						pj, _ := gotP[j].Addr().Prefix(gotP[j].Bits() - 1)
						if pi == pj {
							t.Fatalf("%v: %s and %s are mergeable siblings", got, gotP[i], gotP[j])
						}
					}
				}
				if i > 0 && !gotP[i-1].Addr().Less(gotP[i].Addr()) {
					t.Fatalf("%v: not in address order", got)
				}
			}
		}
	}
}

// TestCanonicalOwnedPrefixesBounded: the decomposition of one range is bounded by construction. The worst range of
// each family (1 .. 2^width-2) needs exactly maxRangePrefixes(width) prefixes; one fewer allowed fails cleanly with
// ErrCycleInvalid instead of growing.
func TestCanonicalOwnedPrefixesBounded(t *testing.T) {
	for _, width := range []int{32, 128} {
		max := lowOnes(width)
		worst := addrRange{first: u128{0, 1}, last: u128{max.hi, max.lo - 1}}
		ps, err := rangePrefixes(worst, width, maxRangePrefixes(width))
		if err != nil || len(ps) != maxRangePrefixes(width) {
			t.Fatalf("width %d: %d prefixes, %v; want %d", width, len(ps), err, maxRangePrefixes(width))
		}
		if _, err := rangePrefixes(worst, width, maxRangePrefixes(width)-1); !errors.Is(err, ErrCycleInvalid) {
			t.Fatalf("width %d: limit not enforced: %v", width, err)
		}
	}
	// The worst range through the public API: every host route of the v4 space but the first and the last, written as
	// its 62 maximal blocks shuffled, canonicalizes to the same 62 blocks and stays within the bound.
	ps, _ := rangePrefixes(addrRange{u128{0, 1}, u128{0, 1<<32 - 2}}, 32, maxRangePrefixes(32))
	in := make([]string, len(ps))
	for i, p := range ps {
		in[i] = p.String()
	}
	rand.New(rand.NewSource(1)).Shuffle(len(in), func(i, j int) { in[i], in[j] = in[j], in[i] })
	got, err := CanonicalOwnedPrefixes(in)
	if err != nil || len(got) != len(ps) || got[0] != "0.0.0.1/32" || got[len(got)-1] != "255.255.255.254/32" {
		t.Fatalf("worst v4 range: %d prefixes, %v", len(got), err)
	}
}
