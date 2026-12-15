package asm

import (
	"errors"
	"testing"
)

// Synthetic data only, as in discovery_test.go.

var (
	testRev  = WorkRevision{Scope: "scope1", Policy: "policy1"}
	testRev2 = WorkRevision{Scope: "scope1", Policy: "policy2"}
)

const testRunID = 11

func mustDurable(t *testing.T, it WorkItem, maxAttempts int) DurableWorkItem {
	t.Helper()
	w, err := NewDurableWork(testScheduleID, testRunID, testRev, it, maxAttempts)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Validate(); err != nil {
		t.Fatalf("a new item does not validate: %v", err)
	}
	return w
}

func mustValid(t *testing.T, w DurableWorkItem) DurableWorkItem {
	t.Helper()
	if err := w.Validate(); err != nil {
		t.Fatalf("%+v: %v", w, err)
	}
	return w
}

// The identity is stable: the same item in another spelling is the same ID (a replay); another revision, kind or
// virtual host is another ID.
func TestDurableWorkIdentity(t *testing.T) {
	a := mustDurable(t, WorkItem{Kind: WorkDNSResolve, Target: "www.example.test", Depth: 1}, 0)
	b := mustDurable(t, WorkItem{Kind: WorkDNSResolve, Target: "WWW.Example.Test.", Depth: 1}, 0)
	if a.ID != b.ID || a.Item != b.Item {
		t.Errorf("two spellings of one item: %s / %s", a.ID, b.ID)
	}
	if !isIdentityDigest(a.ID) {
		t.Errorf("ID %q is not a digest", a.ID)
	}
	if a.State != WorkPlanned || a.Attempts != 0 || a.MaxAttempts != DefaultWorkAttempts || a.Outcome != CoverageNotRun {
		t.Errorf("new item %+v", a)
	}
	other, err := NewDurableWork(testScheduleID, testRunID, testRev2, a.Item, 0)
	if err != nil || other.ID == a.ID {
		t.Errorf("another policy revision has the same ID (%v)", err)
	}
	seed := mustDurable(t, WorkItem{Kind: WorkSeedDomain, Target: "www.example.test"}, 0)
	if seed.ID == a.ID {
		t.Error("another kind has the same ID")
	}
	v1 := mustDurable(t, testProbe(t, "192.0.2.10", 443, "a.example.test", 2), 0)
	v2 := mustDurable(t, testProbe(t, "192.0.2.10", 443, "b.example.test", 2), 0)
	v1again := mustDurable(t, testProbe(t, "::ffff:192.0.2.10", 443, "A.Example.Test.", 2), 0)
	if v1.ID == v2.ID {
		t.Error("two virtual hosts on one ip:port have one ID")
	}
	if v1.ID != v1again.ID {
		t.Error("another spelling of an endpoint has another ID")
	}
	if v1.Item.Target != "192.0.2.10:443" || v2.Item.Target != v1.Item.Target {
		t.Errorf("targets %q %q, want the ip:port", v1.Item.Target, v2.Item.Target)
	}
	for _, tc := range []struct{ in, want int }{{-1, DefaultWorkAttempts}, {1, 1}, {MaxWorkAttempts + 3, MaxWorkAttempts}} {
		if w := mustDurable(t, a.Item, tc.in); w.MaxAttempts != tc.want {
			t.Errorf("maxAttempts %d: %d, want %d", tc.in, w.MaxAttempts, tc.want)
		}
	}
}

// Invalid input is refused: a revision that is not a token, no run, a bad item, a depth beyond the ceiling, and an
// endpoint of another schedule (ErrWorkCrossSchedule).
func TestDurableWorkRejectsInvalid(t *testing.T) {
	good := WorkItem{Kind: WorkDNSResolve, Target: "www.example.test", Depth: 1}
	for name, f := range map[string]func() error{
		"bad revision": func() error {
			_, err := NewDurableWork(testScheduleID, testRunID, WorkRevision{Scope: "a b", Policy: "p"}, good, 0)
			return err
		},
		"empty revision": func() error { _, err := NewDurableWork(testScheduleID, testRunID, WorkRevision{}, good, 0); return err },
		"no run":         func() error { _, err := NewDurableWork(testScheduleID, 0, testRev, good, 0); return err },
		"no schedule":    func() error { _, err := NewDurableWork(0, testRunID, testRev, good, 0); return err },
		"bad item": func() error {
			_, err := NewDurableWork(testScheduleID, testRunID, testRev, WorkItem{Kind: WorkDNSResolve, Target: "192.0.2.1"}, 0)
			return err
		},
		"too deep": func() error {
			_, err := NewDurableWork(testScheduleID, testRunID, testRev, WorkItem{Kind: WorkDNSResolve, Target: "a.example.test", Depth: MaxDiscoveryDepth + 1}, 0)
			return err
		},
		"endpoint without identity": func() error {
			_, err := NewDurableWork(testScheduleID, testRunID, testRev, WorkItem{Kind: WorkEndpointProbe, Target: "192.0.2.1:443"}, 0)
			return err
		},
	} {
		if err := f(); !errors.Is(err, ErrWorkInvalid) {
			t.Errorf("%s: %v, want ErrWorkInvalid", name, err)
		}
	}
	other := testProbe(t, "192.0.2.1", 443, "", 1)
	if _, err := NewDurableWork(testScheduleID+1, testRunID, testRev, other, 0); !errors.Is(err, ErrWorkCrossSchedule) {
		t.Errorf("an endpoint of another schedule: %v, want ErrWorkCrossSchedule", err)
	}
}

// The lifecycle: planned -> running -> done, and nothing leaves a terminal state (no done -> planned).
func TestDurableWorkLifecycle(t *testing.T) {
	w := mustDurable(t, WorkItem{Kind: WorkDNSResolve, Target: "www.example.test", Depth: 1}, 0)
	if _, err := w.Settle(0, CoverageOK, "", ""); !errors.Is(err, ErrWorkTransition) {
		t.Errorf("settle of a planned item: %v", err)
	}
	r, err := w.Claim(testScheduleID, testRunID, testRev)
	if err != nil || r.State != WorkRunning || r.Attempts != 1 {
		t.Fatalf("claim: %+v %v", r, err)
	}
	mustValid(t, r)
	if _, err := r.Claim(testScheduleID, testRunID, testRev); !errors.Is(err, ErrWorkTransition) {
		t.Errorf("a second claim of a running item: %v", err)
	}
	d, err := r.Settle(1, CoverageOK, "", "ev-1")
	if err != nil || d.State != WorkDone || d.Outcome != CoverageOK || d.Evidence != "ev-1" {
		t.Fatalf("settle ok: %+v %v", d, err)
	}
	mustValid(t, d)
	if _, err := d.Claim(testScheduleID, testRunID, testRev); !errors.Is(err, ErrWorkTransition) {
		t.Errorf("claim of a done item: %v", err)
	}
	if _, err := d.Settle(1, CoverageFailed, "", ""); !errors.Is(err, ErrWorkTransition) {
		t.Errorf("settle of a done item: %v", err)
	}
	if _, err := d.Skip(CoverageNotRun, WorkDetailStaleRevision); !errors.Is(err, ErrWorkTransition) {
		t.Errorf("skip of a done item: %v", err)
	}
	if _, err := d.Interrupt(); !errors.Is(err, ErrWorkTransition) {
		t.Errorf("interrupt of a done item: %v", err)
	}
	for _, s := range []WorkState{WorkDone, WorkFailed, WorkSkipped} {
		if !s.Terminal() {
			t.Errorf("%s is not terminal", s)
		}
		for _, to := range []WorkState{WorkPlanned, WorkRunning, WorkDone, WorkFailed, WorkSkipped} {
			if ValidWorkTransition(s, to) == nil {
				t.Errorf("%s -> %s allowed", s, to)
			}
		}
	}
	for _, ok := range [][2]WorkState{{WorkPlanned, WorkRunning}, {WorkPlanned, WorkSkipped}, {WorkRunning, WorkPlanned},
		{WorkRunning, WorkDone}, {WorkRunning, WorkFailed}, {WorkRunning, WorkSkipped}} {
		if err := ValidWorkTransition(ok[0], ok[1]); err != nil {
			t.Errorf("%s -> %s refused: %v", ok[0], ok[1], err)
		}
	}
	for _, bad := range [][2]WorkState{{WorkPlanned, WorkDone}, {WorkPlanned, WorkFailed}, {WorkPlanned, WorkPlanned}, {WorkRunning, WorkRunning}} {
		if ValidWorkTransition(bad[0], bad[1]) == nil {
			t.Errorf("%s -> %s allowed", bad[0], bad[1])
		}
	}
	// Outcomes: partial and empty are done, out_of_scope skipped; not_run and an invalid token are not attempt outcomes.
	for o, want := range map[CoverageOutcome]WorkState{CoverageEmpty: WorkDone, CoveragePartial: WorkDone, CoverageOutOfScope: WorkSkipped} {
		if s, err := r.Settle(1, o, "", ""); err != nil || s.State != want {
			t.Errorf("settle %s: %s %v, want %s", o, s.State, err, want)
		} else {
			mustValid(t, s)
		}
	}
	for _, bad := range []struct {
		o        CoverageOutcome
		detail   string
		evidence string
	}{{CoverageNotRun, "", ""}, {"bogus", "", ""}, {CoverageOK, "free text", ""}, {CoverageOK, "", "a/b"}} {
		if _, err := r.Settle(1, bad.o, bad.detail, bad.evidence); !errors.Is(err, ErrWorkInvalid) {
			t.Errorf("settle %+v: %v, want ErrWorkInvalid", bad, err)
		}
	}
}

// The retry bound: a retryable outcome plans the item again while attempts remain and fails it when they are spent;
// a failed item is never claimed again.
func TestDurableWorkRetryBound(t *testing.T) {
	w := mustDurable(t, WorkItem{Kind: WorkDNSResolve, Target: "www.example.test", Depth: 1}, 2)
	for attempt, o := range []CoverageOutcome{CoverageTimeout, CoverageFailed} {
		r, err := w.Claim(testScheduleID, testRunID, testRev)
		if err != nil {
			t.Fatalf("claim %d: %v", attempt+1, err)
		}
		if w, err = r.Settle(attempt+1, o, "", ""); err != nil {
			t.Fatal(err)
		}
		mustValid(t, w)
	}
	if w.State != WorkFailed || w.Attempts != 2 || w.Outcome != CoverageFailed {
		t.Fatalf("after two failed attempts of 2: %+v, want failed", w)
	}
	if _, err := w.Claim(testScheduleID, testRunID, testRev); !errors.Is(err, ErrWorkTransition) {
		t.Errorf("claim of a failed item: %v", err)
	}
	// A planned item whose attempts are spent cannot exist (Validate) and cannot be claimed.
	spent := w
	spent.State, spent.Outcome = WorkPlanned, CoverageTimeout
	if spent.Validate() == nil {
		t.Error("a planned item with its attempts spent validates")
	}
	if _, err := spent.Claim(testScheduleID, testRunID, testRev); !errors.Is(err, ErrWorkRetryBound) {
		t.Errorf("claim beyond the bound: %v, want ErrWorkRetryBound", err)
	}
	// Interrupted (the claiming process died) is retryable too, and spends the attempt.
	one := mustDurable(t, WorkItem{Kind: WorkDNSResolve, Target: "one.example.test", Depth: 1}, 1)
	r, _ := one.Claim(testScheduleID, testRunID, testRev)
	if f, err := r.Interrupt(); err != nil || f.State != WorkFailed || f.Outcome != CoverageInterrupted {
		t.Errorf("an interrupted last attempt: %+v %v, want failed interrupted", f, err)
	}
}

// The claim fence: after an interrupted claim is claimed again, the stale worker's settle (the older generation) is
// refused and changes nothing; the current claim settles.
func TestDurableWorkClaimFence(t *testing.T) {
	w := mustDurable(t, WorkItem{Kind: WorkDNSResolve, Target: "www.example.test", Depth: 1}, 3)
	first, _ := w.Claim(testScheduleID, testRunID, testRev)
	back, err := first.Interrupt()
	if err != nil || back.State != WorkPlanned || back.Outcome != CoverageInterrupted {
		t.Fatalf("interrupt: %+v %v", back, err)
	}
	if _, err := back.Settle(first.Attempts, CoverageOK, "", ""); !errors.Is(err, ErrWorkTransition) {
		t.Errorf("the stale worker settled a planned item: %v", err)
	}
	second, err := back.Claim(testScheduleID, testRunID, testRev)
	if err != nil || second.Attempts != 2 {
		t.Fatalf("re-claim: %+v %v", second, err)
	}
	if _, err := second.Settle(first.Attempts, CoverageOK, "", ""); !errors.Is(err, ErrWorkFenced) {
		t.Errorf("the stale worker settled the newer claim: %v, want ErrWorkFenced", err)
	}
	if d, err := second.Settle(second.Attempts, CoverageOK, "", ""); err != nil || d.State != WorkDone {
		t.Errorf("the current claim: %+v %v", d, err)
	}
}

// Claims are attributed: another schedule or run is refused, and a change of the scope or policy revision makes the
// items of the old one stale: not resumable, not claimable, closable as skipped with WorkDetailStaleRevision.
func TestDurableWorkCrossScheduleAndStaleRevision(t *testing.T) {
	w := mustDurable(t, WorkItem{Kind: WorkDNSResolve, Target: "www.example.test", Depth: 1}, 0)
	if _, err := w.Claim(testScheduleID+1, testRunID, testRev); !errors.Is(err, ErrWorkCrossSchedule) {
		t.Errorf("claim by another schedule: %v", err)
	}
	if _, err := w.Claim(testScheduleID, testRunID+1, testRev); !errors.Is(err, ErrWorkCrossSchedule) {
		t.Errorf("claim by another run: %v", err)
	}
	if !w.Resumable(testRev) || w.Resumable(testRev2) || w.Resumable(WorkRevision{Scope: "scope2", Policy: "policy1"}) {
		t.Error("Resumable does not follow the revision")
	}
	if _, err := w.Claim(testScheduleID, testRunID, testRev2); !errors.Is(err, ErrWorkStale) {
		t.Errorf("claim under a new policy revision: %v, want ErrWorkStale", err)
	}
	s, err := w.Skip(CoverageNotRun, WorkDetailStaleRevision)
	if err != nil || s.State != WorkSkipped || s.Detail != WorkDetailStaleRevision {
		t.Fatalf("skip: %+v %v", s, err)
	}
	mustValid(t, s)
	if _, err := w.Skip(CoverageOK, ""); !errors.Is(err, ErrWorkInvalid) {
		t.Errorf("skip as ok: %v", err)
	}
}

// Truncation is explicit item by item: skipped, budget_exhausted, TRUNCATED.
func TestDurableWorkTruncate(t *testing.T) {
	w := mustDurable(t, WorkItem{Kind: WorkDNSResolve, Target: "www.example.test", Depth: 1}, 0)
	tr, err := w.Truncate()
	if err != nil || tr.State != WorkSkipped || tr.Outcome != CoverageBudgetExhausted || tr.Detail != WorkDetailTruncated {
		t.Fatalf("truncate: %+v %v", tr, err)
	}
	mustValid(t, tr)
	r, _ := w.Claim(testScheduleID, testRunID, testRev)
	if _, err := r.Truncate(); !errors.Is(err, ErrWorkTransition) {
		t.Errorf("truncation of a running item: %v", err)
	}
}

// ResumableWork keeps the planned items of the current revision in queue order: done, running, failed, skipped and
// stale items are not resumed, so a restart never repeats a done item.
func TestResumableWorkAfterRestart(t *testing.T) {
	mk := func(it WorkItem) DurableWorkItem { return mustDurable(t, it, 0) }
	deep := mk(testProbe(t, "192.0.2.10", 443, "b.example.test", 3))
	deepA := mk(testProbe(t, "192.0.2.10", 443, "a.example.test", 3))
	shallow := mk(WorkItem{Kind: WorkDNSResolve, Target: "z.example.test", Depth: 1})
	done := mk(WorkItem{Kind: WorkDNSResolve, Target: "done.example.test", Depth: 1})
	done, _ = done.Claim(testScheduleID, testRunID, testRev)
	done, _ = done.Settle(1, CoverageOK, "", "")
	running := mk(WorkItem{Kind: WorkDNSResolve, Target: "running.example.test", Depth: 1})
	running, _ = running.Claim(testScheduleID, testRunID, testRev)
	retry := mk(WorkItem{Kind: WorkDNSResolve, Target: "retry.example.test", Depth: 1})
	retry, _ = retry.Claim(testScheduleID, testRunID, testRev)
	retry, _ = retry.Settle(1, CoverageTimeout, "", "")
	stale, _ := NewDurableWork(testScheduleID, testRunID, testRev2, WorkItem{Kind: WorkDNSResolve, Target: "a.example.test", Depth: 1}, 0)

	got := ResumableWork([]DurableWorkItem{deep, done, stale, running, shallow, deepA, retry}, testRev)
	want := []DurableWorkItem{retry, shallow, deepA, deep}
	if len(got) != len(want) {
		t.Fatalf("resumable %d items %v, want %d", len(got), got, len(want))
	}
	for i := range want {
		if got[i].ID != want[i].ID {
			t.Errorf("resumable[%d] = %s, want %s", i, got[i].Item, want[i].Item)
		}
	}
	// The interrupted running item is resumed once it was interrupted (restart recovery).
	rec, err := running.Interrupt()
	if err != nil || !rec.Resumable(testRev) {
		t.Errorf("a recovered running item is not resumable: %+v %v", rec, err)
	}
}

// Validate refuses inconsistent items, as read back from storage.
func TestDurableWorkValidateRefusesInconsistent(t *testing.T) {
	w := mustDurable(t, WorkItem{Kind: WorkDNSResolve, Target: "www.example.test", Depth: 1}, 0)
	d, _ := w.Claim(testScheduleID, testRunID, testRev)
	d, _ = d.Settle(1, CoverageOK, "", "")
	for name, f := range map[string]func(*DurableWorkItem){
		"tampered id":            func(x *DurableWorkItem) { x.ID = w.ID[:63] + "0" },
		"other schedule":         func(x *DurableWorkItem) { x.ScheduleID++ },
		"other revision":         func(x *DurableWorkItem) { x.Revision = testRev2 },
		"non-canonical target":   func(x *DurableWorkItem) { x.Item.Target = "WWW.example.test" },
		"done without attempt":   func(x *DurableWorkItem) { x.Attempts = 0 },
		"done with not_run":      func(x *DurableWorkItem) { x.Outcome = CoverageNotRun },
		"unknown state":          func(x *DurableWorkItem) { x.State = "paused" },
		"attempts over the cap":  func(x *DurableWorkItem) { x.Attempts = x.MaxAttempts + 1 },
		"failed before the cap":  func(x *DurableWorkItem) { x.State, x.Outcome = WorkFailed, CoverageFailed },
		"attempt bound over max": func(x *DurableWorkItem) { x.MaxAttempts = MaxWorkAttempts + 1 },
		"no run":                 func(x *DurableWorkItem) { x.RunID = 0 },
	} {
		x := d
		f(&x)
		if x.Validate() == nil {
			t.Errorf("%s validates", name)
		}
	}
}

// A host_scan item (#474) names the one port scan of an owned asset by its host, a name or an address, in canonical
// form: two spellings are one item (a replay), the scan of another host or a DNS item of the same name is another, and
// it carries no endpoint identity.
func TestDurableWorkHostScan(t *testing.T) {
	a := mustDurable(t, WorkItem{Kind: WorkHostScan, Target: "www.example.test", Depth: 2}, 0)
	b := mustDurable(t, WorkItem{Kind: WorkHostScan, Target: "WWW.Example.Test.", Depth: 2}, 0)
	if a.ID != b.ID || a.Item != b.Item || a.Item.Key() != "host_scan:www.example.test" {
		t.Errorf("two spellings of one scan: %+v / %+v", a.Item, b.Item)
	}
	if d := mustDurable(t, WorkItem{Kind: WorkDNSResolve, Target: "www.example.test", Depth: 2}, 0); d.ID == a.ID {
		t.Error("the scan and the DNS item of one name have the same ID")
	}
	if o := mustDurable(t, WorkItem{Kind: WorkHostScan, Target: "other.example.test", Depth: 2}, 0); o.ID == a.ID {
		t.Error("the scans of two hosts have the same ID")
	}
	ip := mustDurable(t, WorkItem{Kind: WorkHostScan, Target: "::ffff:192.0.2.10", Depth: 2}, 0)
	if ip.Item.Target != "192.0.2.10" {
		t.Errorf("an address target is stored as %q, want 192.0.2.10", ip.Item.Target)
	}
	for _, it := range []WorkItem{
		{Kind: WorkHostScan, Target: ""},
		{Kind: WorkHostScan, Target: "bad host"},
		{Kind: WorkHostScan, Target: "fe80::1%eth0"},
		{Kind: WorkHostScan, Target: "192.0.2.10:443"},
		{Kind: WorkHostScan, Target: "192.0.2.10", Endpoint: testEndpoint(t, "192.0.2.10", 443, "")},
	} {
		if _, err := NewDurableWork(testScheduleID, testRunID, testRev, it, 0); err == nil {
			t.Errorf("%+v accepted", it)
		}
	}
	// Claimed once, fenced, retried under the bound.
	c, err := a.Claim(testScheduleID, testRunID, testRev)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Claim(testScheduleID, testRunID, testRev); err == nil {
		t.Error("a running scan was claimed again")
	}
	if _, err := c.Settle(c.Attempts+1, CoverageOK, "", ""); !errors.Is(err, ErrWorkFenced) {
		t.Errorf("a settle of another claim: %v, want ErrWorkFenced", err)
	}
	next, err := c.Settle(c.Attempts, CoverageInterrupted, "", "")
	if err != nil || next.State != WorkPlanned {
		t.Fatalf("an interrupted scan: %+v %v, want planned again", next, err)
	}
}
