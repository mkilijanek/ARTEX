package asm

import (
	"bytes"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Finding check mapping (#468, ADR 0022 C1 and C2): a finding carries the
// check and target that produced it, and a run with a coverage version
// resolves it only after RemovalAfterRuns qualifying misses on that target.

func mappedFinding(id, host string, class FindingClass, check, target string) Finding {
	f := finding(id, host, SeverityHigh)
	f.Coverage = &FindingCheck{Version: FindingCheckVersion, Class: class, Check: check, Target: target, Producer: FindingProducerModel}
	return f
}

// Evidence references of the tests: a model tool call (its tool use id) and a deterministic executor item.
const (
	modelRef = "toolu_01model"
	execRef  = "work-0123456789abcdef0123456789abcdef-1-s0"
)

func testModelAttempt(a CoverageAttempt) bool { return strings.HasPrefix(a.Evidence, "toolu_") }

// modelOpts is covOpts with the model attempt classifier of the tests.
func modelOpts(m *CoverageManifest) DiffOptions {
	o := covOpts(m)
	o.ModelAttempt = testModelAttempt
	return o
}

func findingByID(t *testing.T, fs []Finding, id string) Finding {
	t.Helper()
	for _, f := range fs {
		if f.ID == id {
			return f
		}
	}
	t.Fatalf("finding %s not in %+v", id, fs)
	return Finding{}
}

func manifestOf(t *testing.T, es ...CoverageEntry) *CoverageManifest {
	t.Helper()
	var m CoverageManifest
	for _, e := range es {
		mustAdd(t, &m, e)
	}
	return &m
}

// nextBaseline is the baseline the next run sees: this run's stored findings.
func nextBaseline(r Result) Snapshot {
	return Snapshot{Assets: r.Assets, Findings: r.Findings}
}

// TestFindingCheckResolvedAcrossThreshold: the finding's own check ran ok or
// empty on its target in two consecutive complete runs: one pending miss,
// then resolution.
func TestFindingCheckResolvedAcrossThreshold(t *testing.T) {
	for _, outcome := range []CoverageOutcome{CoverageOK, CoverageEmpty} {
		t.Run(string(outcome), func(t *testing.T) {
			h := asset("a.example.test", port(443, "https", ""))
			base := Snapshot{Assets: []Asset{h}, Findings: []Finding{mappedFinding("f", "a.example.test", ClassCertInvalid, CheckTLS, epKey("a"))}}
			cur := Snapshot{Assets: []Asset{h}}
			opts := modelOpts(manifestOf(t, CoverageEntry{Check: CheckTLS, Target: epKey("a"), Outcome: outcome, Evidence: modelRef}))

			r1 := Diff(base, cur, opts)
			if len(r1.Changes.ResolvedFindings) != 0 {
				t.Fatalf("run 1 resolved %v, want none (threshold 2)", refIDs(r1.Changes.ResolvedFindings))
			}
			if want := []PendingResolution{{ID: "f", Asset: "a.example.test", MissedRuns: 1}}; !reflect.DeepEqual(r1.Changes.PendingResolution, want) {
				t.Fatalf("run 1 pending %+v, want %+v", r1.Changes.PendingResolution, want)
			}
			f1 := findingByID(t, r1.Findings, "f")
			if f1.Status != StatusExisting || f1.MissedRuns != 1 || f1.Coverage == nil || f1.Coverage.Target != epKey("a") {
				t.Fatalf("run 1 stored %+v, want existing, missed_runs 1, mapping kept", f1)
			}
			if len(r1.Unverified) != 0 {
				t.Fatalf("run 1 unverified %+v", r1.Unverified)
			}

			r2 := Diff(nextBaseline(r1), cur, opts)
			if got := refIDs(r2.Changes.ResolvedFindings); !reflect.DeepEqual(got, []string{"f"}) {
				t.Fatalf("run 2 resolved %v, want [f]", got)
			}
			if s := findingStatus(r2.Findings, "f"); s != StatusResolved {
				t.Fatalf("run 2 status %q", s)
			}
			if len(r2.Changes.PendingResolution) != 0 {
				t.Fatalf("run 2 pending %+v", r2.Changes.PendingResolution)
			}
		})
	}
}

// TestFindingCheckUnqualifiedKeepsCounter: a failed, timed-out, filtered,
// interrupted or otherwise incomplete check, an out-of-scope target and a
// partial run leave the finding existing and unverified, and its accumulated
// miss counter is neither incremented nor reset.
func TestFindingCheckUnqualifiedKeepsCounter(t *testing.T) {
	cases := []struct {
		name     string
		entry    CoverageEntry
		partial  bool
		reason   string
		status   string
		outcome  CoverageOutcome
		noTarget bool
	}{
		{name: "failed", entry: CoverageEntry{Outcome: CoverageFailed, Detail: "CONNECT"}, reason: AbsenceReasonFailed, outcome: CoverageFailed},
		{name: "timeout", entry: CoverageEntry{Outcome: CoverageTimeout}, reason: AbsenceReasonFailed, outcome: CoverageTimeout},
		{name: "filtered", entry: CoverageEntry{Outcome: CoveragePartial, Detail: "FILTERED"}, reason: AbsenceReasonIncomplete, outcome: CoveragePartial},
		{name: "interrupted", entry: CoverageEntry{Outcome: CoverageInterrupted, Detail: "WINDOW_CLOSED"}, reason: AbsenceReasonIncomplete, outcome: CoverageInterrupted},
		{name: "budget_exhausted", entry: CoverageEntry{Outcome: CoverageBudgetExhausted}, reason: AbsenceReasonIncomplete, outcome: CoverageBudgetExhausted},
		{name: "not_run", entry: CoverageEntry{Outcome: CoverageNotRun}, reason: AbsenceReasonIncomplete, outcome: CoverageNotRun},
		{name: "out_of_scope", entry: CoverageEntry{Outcome: CoverageOutOfScope}, reason: AbsenceReasonOutOfScope, outcome: CoverageOutOfScope},
		{name: "partial run", entry: CoverageEntry{Outcome: CoverageEmpty}, partial: true, reason: AbsenceReasonRunIncomplete, outcome: CoverageEmpty},
		{name: "no entry", reason: AbsenceReasonNoEntry},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := asset("a.example.test", port(8443, "https", ""))
			f := mappedFinding("f", "a.example.test", ClassExposedAdminPanel, CheckHTTP, epKey("b"))
			f.MissedRuns = 1
			base := Snapshot{Assets: []Asset{h}, Findings: []Finding{f}}
			var m *CoverageManifest
			if c.entry.Outcome != "" {
				e := c.entry
				e.Check, e.Target, e.Evidence = CheckHTTP, epKey("b"), modelRef
				m = manifestOf(t, e)
			} else {
				m = manifestOf(t, CoverageEntry{Check: CheckDNS, Target: "a.example.test", Outcome: CoverageOK})
			}
			opts := modelOpts(m)
			opts.RemovalAfterRuns = 2
			opts.Complete = !c.partial
			r := Diff(base, Snapshot{Assets: []Asset{h}}, opts)
			if len(r.Changes.ResolvedFindings) != 0 || len(r.Changes.PendingResolution) != 0 {
				t.Fatalf("resolved %v pending %+v, want neither", refIDs(r.Changes.ResolvedFindings), r.Changes.PendingResolution)
			}
			got := findingByID(t, r.Findings, "f")
			if got.Status != StatusExisting || got.MissedRuns != 1 {
				t.Fatalf("stored %+v, want existing with missed_runs 1 (unchanged)", got)
			}
			status := AbsenceUnverified
			if c.reason == AbsenceReasonOutOfScope {
				status = AbsenceOutOfScope
			}
			want := []UnverifiedAbsence{{Kind: FactFinding, Asset: "a.example.test", FindingID: "f", Check: CheckHTTP, Target: epKey("b"),
				Outcome: c.outcome, Status: status, Reason: c.reason, MissedRuns: 1}}
			if !reflect.DeepEqual(r.Unverified, want) {
				t.Fatalf("unverified\n got %+v\nwant %+v", r.Unverified, want)
			}
		})
	}
}

// TestFindingCheckRetryAfterFailureNotQualifying: a failed attempt followed by
// an ok one is failed by precedence (C3): no miss is counted.
func TestFindingCheckRetryAfterFailureNotQualifying(t *testing.T) {
	m := manifestOf(t,
		CoverageEntry{Check: CheckService, Target: epKey("c"), Outcome: CoverageFailed},
		CoverageEntry{Check: CheckService, Target: epKey("c"), Outcome: CoverageOK})
	f := mappedFinding("f", "a.example.test", ClassExposedRDP, CheckService, epKey("c"))
	f.MissedRuns = 1
	r := Diff(Snapshot{Findings: []Finding{f}}, Snapshot{}, modelOpts(m))
	if got := findingByID(t, r.Findings, "f"); got.Status != StatusExisting || got.MissedRuns != 1 {
		t.Fatalf("stored %+v, want existing with missed_runs 1", got)
	}
}

// TestFindingCheckUnrelatedSuccessQualifiesNothing: ok and empty outcomes of
// checks that are not the finding's own on its own target qualify nothing,
// however many runs they cover.
func TestFindingCheckUnrelatedSuccessQualifiesNothing(t *testing.T) {
	h := asset("a.example.test", port(443, "https", ""))
	f := mappedFinding("f", "a.example.test", ClassExposedSensitive, CheckPath, epKey("d"))
	m := manifestOf(t,
		CoverageEntry{Check: CheckDNS, Target: "a.example.test", Outcome: CoverageOK},
		CoverageEntry{Check: CheckPortScan, Target: "a.example.test", Outcome: CoverageOK},
		CoverageEntry{Check: CheckHTTP, Target: epKey("d"), Outcome: CoverageEmpty},    // same endpoint, other check
		CoverageEntry{Check: CheckTLS, Target: epKey("d"), Outcome: CoverageOK},        // same endpoint, other check
		CoverageEntry{Check: CheckPath, Target: epKey("e"), Outcome: CoverageEmpty},    // same check, other endpoint
		CoverageEntry{Check: CheckService, Target: epKey("d"), Outcome: CoverageEmpty}, // same endpoint, other check
	)
	base := Snapshot{Assets: []Asset{h}, Findings: []Finding{f}}
	for run := 1; run <= 3; run++ {
		r := Diff(base, Snapshot{Assets: []Asset{h}}, modelOpts(m))
		if len(r.Changes.ResolvedFindings) != 0 || len(r.Changes.PendingResolution) != 0 {
			t.Fatalf("run %d: resolved %v pending %+v", run, refIDs(r.Changes.ResolvedFindings), r.Changes.PendingResolution)
		}
		got := findingByID(t, r.Findings, "f")
		if got.MissedRuns != 0 {
			t.Fatalf("run %d: missed_runs %d, want 0", run, got.MissedRuns)
		}
		if len(r.Unverified) != 1 || r.Unverified[0].Reason != AbsenceReasonNoEntry {
			t.Fatalf("run %d: unverified %+v, want one no_entry", run, r.Unverified)
		}
		base = nextBaseline(r)
	}

	// A mapping to a check that is not capable of the class qualifies nothing either.
	g := mappedFinding("g", "a.example.test", ClassExposedSensitive, CheckTLS, epKey("d"))
	r := Diff(Snapshot{Findings: []Finding{g}}, Snapshot{}, modelOpts(m))
	if len(r.Unverified) != 1 || r.Unverified[0].Reason != AbsenceReasonNotCapable || findingStatus(r.Findings, "g") != StatusExisting {
		t.Fatalf("not capable mapping: %+v %+v", r.Unverified, r.Findings)
	}
}

// TestFindingCheckUnmappedNeverResolved: a finding without a mapping (one the
// model reported that no check could be tied to, or one written before #468)
// and a mapping of a version this package does not know stay no_target in
// every run, even when every check of the host ran ok.
func TestFindingCheckUnmappedNeverResolved(t *testing.T) {
	h := asset("a.example.test", port(443, "https", ""))
	llm := finding("llm", "a.example.test", SeverityHigh)
	future := mappedFinding("future", "a.example.test", ClassCertInvalid, CheckTLS, epKey("a"))
	future.Coverage.Version = FindingCheckVersion + 1
	var es []CoverageEntry
	for _, c := range []string{CheckTLS, CheckHTTP, CheckPath, CheckService} {
		es = append(es, CoverageEntry{Check: c, Target: epKey("a"), Outcome: CoverageEmpty})
	}
	es = append(es, CoverageEntry{Check: CheckDNS, Target: "a.example.test", Outcome: CoverageOK},
		CoverageEntry{Check: CheckPortScan, Target: "a.example.test", Outcome: CoverageOK})
	opts := modelOpts(manifestOf(t, es...))
	opts.RemovalAfterRuns = 1
	base := Snapshot{Assets: []Asset{h}, Findings: []Finding{llm, future}}
	for run := 1; run <= 3; run++ {
		r := Diff(base, Snapshot{Assets: []Asset{h}}, opts)
		if len(r.Changes.ResolvedFindings) != 0 {
			t.Fatalf("run %d resolved %v", run, refIDs(r.Changes.ResolvedFindings))
		}
		for _, id := range []string{"future", "llm"} {
			got := findingByID(t, r.Findings, id)
			if got.Status != StatusExisting || got.MissedRuns != 0 {
				t.Fatalf("run %d: %s stored %+v", run, id, got)
			}
		}
		want := []UnverifiedAbsence{
			{Kind: FactFinding, Asset: "a.example.test", FindingID: "future", Status: AbsenceUnverified, Reason: AbsenceReasonNoTarget},
			{Kind: FactFinding, Asset: "a.example.test", FindingID: "llm", Status: AbsenceUnverified, Reason: AbsenceReasonNoTarget},
		}
		if !reflect.DeepEqual(r.Unverified, want) {
			t.Fatalf("run %d unverified %+v", run, r.Unverified)
		}
		if f := findingByID(t, r.Findings, "future"); f.Coverage == nil || f.Coverage.Version != FindingCheckVersion+1 {
			t.Fatalf("run %d: the unknown mapping was not carried unchanged: %+v", run, f.Coverage)
		}
		base = nextBaseline(r)
	}
}

// TestFindingCheckReobservedResets: a finding the current run reports again
// is a positive observation: missed_runs 0 and the current run's mapping
// (also no mapping: nothing is inherited from the baseline).
func TestFindingCheckReobservedResets(t *testing.T) {
	b := mappedFinding("f", "a.example.test", ClassCertInvalid, CheckTLS, epKey("a"))
	b.MissedRuns = 1
	b2 := mappedFinding("g", "a.example.test", ClassCertInvalid, CheckTLS, epKey("a"))
	b2.MissedRuns = 1
	c := mappedFinding("f", "a.example.test", ClassCertInvalid, CheckTLS, epKey("b"))
	c.MissedRuns = 7 // whatever the producer wrote, the diff stores 0
	c2 := finding("g", "a.example.test", SeverityHigh)
	r := Diff(Snapshot{Findings: []Finding{b, b2}}, Snapshot{Findings: []Finding{c, c2}}, modelOpts(manifestOf(t, CoverageEntry{Check: CheckTLS, Target: epKey("a"), Outcome: CoverageEmpty})))
	f := findingByID(t, r.Findings, "f")
	if f.Status != StatusExisting || f.MissedRuns != 0 || f.Coverage.Target != epKey("b") {
		t.Fatalf("f stored %+v", f)
	}
	if g := findingByID(t, r.Findings, "g"); g.MissedRuns != 0 || g.Coverage != nil {
		t.Fatalf("g stored %+v, want missed_runs 0 and no mapping", g)
	}
	if len(r.Unverified) != 0 || len(r.Changes.PendingResolution) != 0 {
		t.Fatalf("unverified %+v pending %+v", r.Unverified, r.Changes.PendingResolution)
	}
}

// TestFindingCheckLegacyRun: a run without a coverage version keeps the
// legacy rule: one complete run resolves every finding not seen, mapped or
// not, a partial run resolves none, and missed_runs is never touched.
func TestFindingCheckLegacyRun(t *testing.T) {
	mapped := mappedFinding("mapped", "a.example.test", ClassCertInvalid, CheckTLS, epKey("a"))
	mapped.MissedRuns = 1
	base := Snapshot{Findings: []Finding{mapped, finding("plain", "a.example.test", SeverityLow)}}
	failed := manifestOf(t, CoverageEntry{Check: CheckTLS, Target: epKey("a"), Outcome: CoverageFailed})

	r := Diff(base, Snapshot{}, DiffOptions{Complete: true, Now: t1, Coverage: failed, RemovalAfterRuns: 3})
	if got := refIDs(r.Changes.ResolvedFindings); !reflect.DeepEqual(got, []string{"mapped", "plain"}) {
		t.Fatalf("legacy complete resolved %v", got)
	}
	if f := findingByID(t, r.Findings, "mapped"); f.MissedRuns != 1 {
		t.Fatalf("legacy run changed missed_runs: %+v", f)
	}
	if r.Unverified != nil || r.Changes.PendingResolution != nil {
		t.Fatalf("legacy run: unverified %+v pending %+v", r.Unverified, r.Changes.PendingResolution)
	}
	r = Diff(base, Snapshot{}, DiffOptions{Complete: false, Now: t1})
	if len(r.Changes.ResolvedFindings) != 0 {
		t.Fatalf("legacy partial resolved %v", refIDs(r.Changes.ResolvedFindings))
	}
	out, err := MarshalChanges(r.Changes)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte("pending_resolution")) {
		t.Fatalf("legacy changes.json has pending_resolution: %s", out)
	}
}

// TestFindingCheckMixedCoverage is the ADR 0022 C2 mixed run for findings:
// hosts, ports and finding types with different coverage in one run.
func TestFindingCheckMixedCoverage(t *testing.T) {
	hA := asset("a.example.test", port(443, "https", ""), port(3389, "rdp", ""))
	hB := asset("b.example.test", port(80, "http", ""), port(22, "ssh", "8.0"))
	hC := asset("c.example.test", port(8080, "http", ""))
	f := func(id, host string, class FindingClass, check, target string, missed int) Finding {
		x := mappedFinding(id, host, class, check, target)
		x.MissedRuns = missed
		return x
	}
	base := Snapshot{
		Assets: []Asset{hA, hB, hC},
		Findings: []Finding{
			f("a-tls", "a.example.test", ClassCertInvalid, CheckTLS, epKey("1"), 1),          // tls empty, 2nd miss -> resolved
			f("a-rdp", "a.example.test", ClassExposedRDP, CheckService, epKey("2"), 0),       // service ok, 1st miss -> pending
			f("b-admin", "b.example.test", ClassExposedAdminPanel, CheckPath, epKey("3"), 1), // path interrupted -> unverified, kept 1
			f("b-ssh", "b.example.test", ClassSSHPasswordAuth, CheckService, epKey("4"), 1),  // service failed -> unverified, kept 1
			f("c-hdr", "c.example.test", ClassMissingHeaders, CheckHTTP, epKey("5"), 1),      // http ran on another endpoint -> no_entry
			finding("c-llm", "c.example.test", SeverityMedium),                               // unmapped -> no_target
		},
	}
	// The current run still sees every host and port; only the findings are gone.
	cur := Snapshot{Assets: []Asset{hA, hB, hC}}
	m := manifestOf(t,
		CoverageEntry{Check: CheckTLS, Target: epKey("1"), Outcome: CoverageEmpty, Evidence: modelRef},
		CoverageEntry{Check: CheckService, Target: epKey("2"), Outcome: CoverageOK, Evidence: modelRef},
		CoverageEntry{Check: CheckPath, Target: epKey("3"), Outcome: CoverageInterrupted},
		CoverageEntry{Check: CheckService, Target: epKey("4"), Outcome: CoverageFailed},
		CoverageEntry{Check: CheckHTTP, Target: epKey("6"), Outcome: CoverageOK},
		CoverageEntry{Check: CheckHTTP, Target: epKey("3"), Outcome: CoverageOK}, // b's http ran: not the path check
	)
	opts := modelOpts(m)
	opts.RemovalAfterRuns = 2
	r := Diff(base, cur, opts)

	if got := refIDs(r.Changes.ResolvedFindings); !reflect.DeepEqual(got, []string{"a-tls"}) {
		t.Errorf("resolved %v, want [a-tls]", got)
	}
	if want := []PendingResolution{{ID: "a-rdp", Asset: "a.example.test", MissedRuns: 1}}; !reflect.DeepEqual(r.Changes.PendingResolution, want) {
		t.Errorf("pending %+v, want %+v", r.Changes.PendingResolution, want)
	}
	wantMissed := map[string]int{"a-tls": 2, "a-rdp": 1, "b-admin": 1, "b-ssh": 1, "c-hdr": 1, "c-llm": 0}
	for id, n := range wantMissed {
		if got := findingByID(t, r.Findings, id).MissedRuns; got != n {
			t.Errorf("%s missed_runs %d, want %d", id, got, n)
		}
	}
	var reasons []string
	for _, u := range r.Unverified {
		reasons = append(reasons, u.FindingID+":"+u.Reason)
	}
	if want := []string{"b-admin:" + AbsenceReasonIncomplete, "b-ssh:" + AbsenceReasonFailed, "c-hdr:" + AbsenceReasonNoEntry, "c-llm:" + AbsenceReasonNoTarget}; !reflect.DeepEqual(reasons, want) {
		t.Errorf("unverified %v, want %v", reasons, want)
	}
	if len(r.Changes.RemovedAssets)+len(r.Changes.ClosedPorts)+len(r.Changes.PendingRemoval) != 0 {
		t.Errorf("asset changes %+v", r.Changes)
	}
}

// TestFindingsJSONCompatible: a findings.json written before #468 (no
// coverage, no missed_runs) still parses, a finding without them is written
// without them, and the new fields round-trip.
func TestFindingsJSONCompatible(t *testing.T) {
	old := []byte(`[{"id":"f1","asset":"a.example.test","severity":"high","title":"t","evidence":"e","cve":[],"kev":false,"status":"existing","recommendation":"r","ticket_summary":"s"}]`)
	s, err := ParseSnapshot(nil, old)
	if err != nil {
		t.Fatalf("old findings.json: %v", err)
	}
	if len(s.Findings) != 1 || s.Findings[0].Coverage != nil || s.Findings[0].MissedRuns != 0 {
		t.Fatalf("old findings.json parsed as %+v", s.Findings)
	}
	out, err := MarshalFindings(s.Findings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "coverage") || strings.Contains(string(out), "missed_runs") {
		t.Fatalf("unmapped finding written with the new fields: %s", out)
	}

	f := mappedFinding("f2", "a.example.test", ClassExposedSensitive, CheckPath, epKey("a"))
	f.MissedRuns = 1
	f.Status = StatusExisting
	out, err = MarshalFindings([]Finding{f})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"coverage": {`) || !strings.Contains(string(out), `"v": 1`) || !strings.Contains(string(out), `"missed_runs": 1`) {
		t.Fatalf("findings.json %s", out)
	}
	back, err := ParseSnapshot(nil, out)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Findings[0], f) {
		t.Fatalf("round trip\n got %+v\nwant %+v", back.Findings[0], f)
	}
}

// TestFindingChecks: every check the capability table lists for findings is
// in the order FindingChecks uses, and each class maps to its capable checks.
func TestFindingChecks(t *testing.T) {
	for check, c := range coverageCapabilities {
		if slices.Contains(c.facts, FactFinding) && !slices.Contains(findingCheckOrder, check) {
			t.Errorf("check %s establishes findings but is not in findingCheckOrder", check)
		}
	}
	cases := map[FindingClass][]string{
		ClassExposedAdminPanel:  {CheckPath, CheckHTTP},
		ClassVersionDisclosure:  {CheckHTTP, CheckService},
		ClassCertInvalid:        {CheckTLS},
		ClassExposedRDP:         {CheckService},
		ClassBrandedUnverify:    nil,
		FindingClass("nothing"): nil,
	}
	for class, want := range cases {
		if got := FindingChecks(class); !reflect.DeepEqual(got, want) {
			t.Errorf("FindingChecks(%s) = %v, want %v", class, got, want)
		}
	}
}

// TestFindingProducerNotRunNeverResolves: an LLM-off or executor-only run whose
// deterministic checks ran clean on the finding's own target never counts a
// miss for a model finding, whatever the number of runs: it is carried over
// unchanged as producer_not_run. Also without a classifier at all.
func TestFindingProducerNotRunNeverResolves(t *testing.T) {
	for _, name := range []string{"executor attempts", "no evidence", "no classifier"} {
		t.Run(name, func(t *testing.T) {
			ev := execRef
			if name == "no evidence" {
				ev = ""
			}
			m := manifestOf(t,
				CoverageEntry{Check: CheckTLS, Target: epKey("a"), Outcome: CoverageEmpty, Evidence: ev},
				CoverageEntry{Check: CheckTLS, Target: epKey("a"), Outcome: CoverageOK, Evidence: "scan-0123"})
			opts := modelOpts(m)
			if name == "no classifier" {
				m = manifestOf(t, CoverageEntry{Check: CheckTLS, Target: epKey("a"), Outcome: CoverageEmpty, Evidence: modelRef})
				opts = covOpts(m)
			}
			opts.RemovalAfterRuns = 1
			f := mappedFinding("f", "a.example.test", ClassCertInvalid, CheckTLS, epKey("a"))
			f.MissedRuns = 1
			base := Snapshot{Findings: []Finding{f}}
			for run := 1; run <= 5; run++ {
				r := Diff(base, Snapshot{}, opts)
				got := findingByID(t, r.Findings, "f")
				if got.Status != StatusExisting || got.MissedRuns != 1 || len(r.Changes.ResolvedFindings)+len(r.Changes.PendingResolution) != 0 {
					t.Fatalf("run %d: %+v resolved %v pending %+v", run, got, refIDs(r.Changes.ResolvedFindings), r.Changes.PendingResolution)
				}
				want := []UnverifiedAbsence{{Kind: FactFinding, Asset: "a.example.test", FindingID: "f", Check: CheckTLS, Target: epKey("a"),
					Outcome: m.Entries[0].Outcome, Status: AbsenceUnverified, Reason: AbsenceReasonProducerNotRun, MissedRuns: 1}}
				if !reflect.DeepEqual(r.Unverified, want) {
					t.Fatalf("run %d unverified\n got %+v\nwant %+v", run, r.Unverified, want)
				}
				base = nextBaseline(r)
			}
		})
	}
}

// TestFindingProducerMixedRuns: executor-only runs and runs in which the model
// re-ran the check alternate; only the model runs count a miss, the others
// keep the counter, and the finding is resolved at the threshold.
func TestFindingProducerMixedRuns(t *testing.T) {
	exec := modelOpts(manifestOf(t, CoverageEntry{Check: CheckService, Target: epKey("c"), Outcome: CoverageEmpty, Evidence: execRef}))
	llm := modelOpts(manifestOf(t,
		CoverageEntry{Check: CheckService, Target: epKey("c"), Outcome: CoverageEmpty, Evidence: execRef},
		CoverageEntry{Check: CheckService, Target: epKey("c"), Outcome: CoverageOK, Evidence: modelRef}))
	exec.RemovalAfterRuns, llm.RemovalAfterRuns = 2, 2
	base := Snapshot{Findings: []Finding{mappedFinding("f", "a.example.test", ClassExposedRDP, CheckService, epKey("c"))}}
	steps := []struct {
		name   string
		opts   DiffOptions
		missed int // -1: resolved
	}{
		{"executor only", exec, 0},
		{"llm", llm, 1},
		{"executor only", exec, 1},
		{"executor only", exec, 1},
		{"llm", llm, -1},
	}
	for i, s := range steps {
		r := Diff(base, Snapshot{}, s.opts)
		got := findingByID(t, r.Findings, "f")
		if s.missed < 0 {
			if got.Status != StatusResolved || !reflect.DeepEqual(refIDs(r.Changes.ResolvedFindings), []string{"f"}) {
				t.Fatalf("step %d %s: %+v, want resolved", i, s.name, got)
			}
			break
		}
		if got.Status != StatusExisting || got.MissedRuns != s.missed {
			t.Fatalf("step %d %s: %+v, want existing with missed_runs %d", i, s.name, got, s.missed)
		}
		base = nextBaseline(r)
	}
}

// TestFindingProducerCheckResolvesOnItsOwnCheck: a finding the check itself
// emits (FindingProducerCheck; no class is produced that way today) resolves
// on the check's own qualifying outcome, executor attempts included.
func TestFindingProducerCheckResolvesOnItsOwnCheck(t *testing.T) {
	f := mappedFinding("f", "a.example.test", ClassLegacyTLSOnly, CheckTLS, epKey("a"))
	f.Coverage.Producer = FindingProducerCheck
	opts := modelOpts(manifestOf(t, CoverageEntry{Check: CheckTLS, Target: epKey("a"), Outcome: CoverageEmpty, Evidence: execRef}))
	opts.RemovalAfterRuns = 2
	r := Diff(Snapshot{Findings: []Finding{f}}, Snapshot{}, opts)
	if got := findingByID(t, r.Findings, "f"); got.MissedRuns != 1 || len(r.Unverified) != 0 {
		t.Fatalf("run 1: %+v unverified %+v", got, r.Unverified)
	}
	r = Diff(nextBaseline(r), Snapshot{}, opts)
	if !reflect.DeepEqual(refIDs(r.Changes.ResolvedFindings), []string{"f"}) {
		t.Fatalf("run 2 resolved %v", refIDs(r.Changes.ResolvedFindings))
	}
	// An unknown producer is treated as the model's.
	f.Coverage.Producer = "someone"
	r = Diff(Snapshot{Findings: []Finding{f}}, Snapshot{}, opts)
	if len(r.Unverified) != 1 || r.Unverified[0].Reason != AbsenceReasonProducerNotRun {
		t.Fatalf("unknown producer: %+v", r.Unverified)
	}
}
