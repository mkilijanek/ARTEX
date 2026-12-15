package asm

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// epKey returns a synthetic endpoint key (64 lower-case hex digits).
func epKey(c string) string { return strings.Repeat(c, 64) }

func covOpts(m *CoverageManifest) DiffOptions {
	return DiffOptions{Complete: true, Now: t1, CoverageVersion: DiffCoverageVersion, Coverage: m}
}

func findAsset(t *testing.T, as []Asset, key string) (Asset, bool) {
	t.Helper()
	for _, a := range as {
		if a.Key() == key {
			return a, true
		}
	}
	return Asset{}, false
}

func findingStatus(fs []Finding, id string) FindingStatus {
	for _, f := range fs {
		if f.ID == id {
			return f.Status
		}
	}
	return ""
}

func refIDs(r []FindingRef) []string {
	out := []string{}
	for _, f := range r {
		out = append(out, f.ID)
	}
	return out
}

// TestDiffCoverageMixedRun is the ADR 0022 section 2.2 scenario in one run:
// mixed coverage across hosts, ports, services and findings.
func TestDiffCoverageMixedRun(t *testing.T) {
	hostA := asset("a.example.test") // covered and absent -> one qualifying miss
	hostB := asset("b.example.test") // DNS failed -> unchanged
	hostB.MissedRuns = 1             // ... neither incremented nor reset
	hostC := asset("c.example.test", port(22, "ssh", "8.0"), port(8080, "http", ""))
	hostCNow := asset("c.example.test", port(22, "", "")) // 8080 filtered, 22's service probe interrupted
	hostE := asset("e.example.test", port(80, "http", ""), port(3306, "mysql", ""))
	hostENow := asset("e.example.test", port(80, "http", "")) // 3306 scanned, absent -> closed
	hostH := asset("h.example.test")                          // guard refused -> out_of_scope
	ipHost := asset("192.0.2.9")                              // nothing resolves an IP -> unverified

	base := Snapshot{
		Assets: []Asset{hostA, hostB, hostC, hostE, hostH, ipHost},
		Findings: []Finding{
			finding("f-other-ep", "c.example.test", SeverityCritical), // check ran on another endpoint
			finding("f-path", "e.example.test", SeverityCritical),     // path check empty on its endpoint
			finding("f-connect", "e.example.test", SeverityCritical),  // TCP connect cannot resolve a finding
			finding("f-unlinked", "e.example.test", SeverityLow),      // no coverage link
			finding("f-tls-failed", "e.example.test", SeverityHigh),   // capable check failed
			finding("f-tls-timeout", "e.example.test", SeverityHigh),  // capable check timed out
		},
	}
	cur := Snapshot{Assets: []Asset{hostCNow, hostENow}}

	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "a.example.test", Outcome: CoverageEmpty})
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "b.example.test", Outcome: CoverageFailed, Detail: "SERVFAIL"})
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "h.example.test", Outcome: CoverageOutOfScope})
	mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: "c.example.test", Outcome: CoverageOK, Detail: "FILTERED"})
	mustAdd(t, &m, CoverageEntry{Check: CheckService, Target: epKey("c"), Outcome: CoverageInterrupted})
	mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: "e.example.test", Outcome: CoverageOK})
	mustAdd(t, &m, CoverageEntry{Check: CheckHTTP, Target: epKey("d"), Outcome: CoverageOK}) // the other endpoint
	mustAdd(t, &m, CoverageEntry{Check: CheckPath, Target: epKey("e"), Outcome: CoverageEmpty})
	mustAdd(t, &m, CoverageEntry{Check: CheckTLS, Target: epKey("7"), Outcome: CoverageFailed})
	mustAdd(t, &m, CoverageEntry{Check: CheckTLS, Target: epKey("8"), Outcome: CoverageTimeout})
	// A successful DNS lookup of e.example.test qualifies none of its ports.
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "e.example.test", Outcome: CoverageOK})

	opts := covOpts(&m)
	opts.ScannedPorts = map[string][]int{"c.example.test": {22, 8080}, "e.example.test": {80, 3306}}
	opts.EndpointTargets = map[PortRef]string{{Asset: "c.example.test", Port: 22, Proto: "tcp"}: epKey("c")}
	opts.FindingCoverage = map[string]FindingCoverageRef{
		"f-other-ep":    {Class: ClassExposedAdminPanel, Check: CheckHTTP, Target: epKey("f")},
		"f-path":        {Class: ClassExposedSensitive, Check: CheckPath, Target: epKey("e")},
		"f-connect":     {Class: ClassExposedRDP, Check: CheckPortScan, Target: "e.example.test"},
		"f-tls-failed":  {Class: ClassCertInvalid, Check: CheckTLS, Target: epKey("7")},
		"f-tls-timeout": {Class: ClassLegacyTLSOnly, Check: CheckTLS, Target: epKey("8")},
	}
	// Every attempt counts as the model's here; the producer gate (#468) is tested in diff_finding_check_test.go.
	opts.ModelAttempt = func(CoverageAttempt) bool { return true }
	res := Diff(base, cur, opts)
	ch := res.Changes

	if len(ch.RemovedAssets) != 0 {
		t.Errorf("removed %v, want none", ch.RemovedAssets)
	}
	if want := []PendingRemoval{{Asset: "a.example.test", MissedRuns: 1}}; !reflect.DeepEqual(ch.PendingRemoval, want) {
		t.Errorf("pending %+v, want %+v", ch.PendingRemoval, want)
	}
	if want := []PortRef{{Asset: "e.example.test", Port: 3306, Proto: "tcp"}}; !reflect.DeepEqual(ch.ClosedPorts, want) {
		t.Errorf("closed %+v, want %+v", ch.ClosedPorts, want)
	}
	if len(ch.VersionChanges) != 0 {
		t.Errorf("version changes %+v, want none (service probe interrupted)", ch.VersionChanges)
	}
	// One qualifying miss of f-path; the default threshold (2) is not reached (ADR 0022 C2, #468).
	if len(ch.ResolvedFindings) != 0 {
		t.Errorf("resolved %v, want none before the threshold", refIDs(ch.ResolvedFindings))
	}
	if want := []PendingResolution{{ID: "f-path", Asset: "e.example.test", MissedRuns: 1}}; !reflect.DeepEqual(ch.PendingResolution, want) {
		t.Errorf("pending resolution %+v, want %+v", ch.PendingResolution, want)
	}
	for _, id := range []string{"f-path", "f-other-ep", "f-connect", "f-unlinked", "f-tls-failed", "f-tls-timeout"} {
		if s := findingStatus(res.Findings, id); s != StatusExisting {
			t.Errorf("finding %s status %q, want existing", id, s)
		}
	}

	if b, _ := findAsset(t, res.Assets, "b.example.test"); b.MissedRuns != 1 {
		t.Errorf("host B missed_runs %d, want 1 (unchanged)", b.MissedRuns)
	}
	if h, ok := findAsset(t, res.Assets, "h.example.test"); !ok || h.MissedRuns != 0 {
		t.Errorf("out-of-scope host %+v kept=%v, want kept with missed_runs 0", h, ok)
	}
	c, _ := findAsset(t, res.Assets, "c.example.test")
	if want := []Port{port(22, "ssh", "8.0"), port(8080, "http", "")}; !reflect.DeepEqual(c.Ports, want) {
		t.Errorf("host C ports %+v, want %+v (unverified port and service carried)", c.Ports, want)
	}
	if !reflect.DeepEqual(cur.Assets[0].Ports, []Port{port(22, "", "")}) {
		t.Errorf("current snapshot was modified: %+v", cur.Assets[0].Ports)
	}

	want := []UnverifiedAbsence{
		{Kind: FactAsset, Asset: "192.0.2.9", Status: AbsenceUnverified, Reason: AbsenceReasonNoTarget},
		{Kind: FactAsset, Asset: "b.example.test", Check: CheckDNS, Target: "b.example.test", Outcome: CoverageFailed, Status: AbsenceUnverified, Reason: AbsenceReasonFailed, MissedRuns: 1},
		{Kind: FactAsset, Asset: "h.example.test", Check: CheckDNS, Target: "h.example.test", Outcome: CoverageOutOfScope, Status: AbsenceOutOfScope, Reason: AbsenceReasonOutOfScope},
		{Kind: FactFinding, Asset: "c.example.test", FindingID: "f-other-ep", Check: CheckHTTP, Target: epKey("f"), Status: AbsenceUnverified, Reason: AbsenceReasonNoEntry},
		{Kind: FactFinding, Asset: "e.example.test", FindingID: "f-connect", Check: CheckPortScan, Target: "e.example.test", Status: AbsenceUnverified, Reason: AbsenceReasonNotCapable},
		{Kind: FactFinding, Asset: "e.example.test", FindingID: "f-tls-failed", Check: CheckTLS, Target: epKey("7"), Outcome: CoverageFailed, Status: AbsenceUnverified, Reason: AbsenceReasonFailed},
		{Kind: FactFinding, Asset: "e.example.test", FindingID: "f-tls-timeout", Check: CheckTLS, Target: epKey("8"), Outcome: CoverageTimeout, Status: AbsenceUnverified, Reason: AbsenceReasonFailed},
		{Kind: FactFinding, Asset: "e.example.test", FindingID: "f-unlinked", Status: AbsenceUnverified, Reason: AbsenceReasonNoTarget},
		{Kind: FactPort, Asset: "c.example.test", Port: 8080, Proto: "tcp", Check: CheckPortScan, Target: "c.example.test", Outcome: CoverageOK, Status: AbsenceUnverified, Reason: AbsenceReasonCoverageNotAchieved},
		{Kind: FactService, Asset: "c.example.test", Port: 22, Proto: "tcp", Check: CheckService, Target: epKey("c"), Outcome: CoverageInterrupted, Status: AbsenceUnverified, Reason: AbsenceReasonIncomplete},
	}
	if !reflect.DeepEqual(res.Unverified, want) {
		t.Errorf("unverified:\n got %+v\nwant %+v", res.Unverified, want)
	}
	if res.CoverageError != "" {
		t.Errorf("coverage error %q", res.CoverageError)
	}
}

func TestCoverageCapabilityTable(t *testing.T) {
	cases := []struct {
		check string
		kind  FactKind
		class FindingClass
		want  bool
	}{
		{CheckDNS, FactAsset, "", true},
		{CheckDNS, FactPort, "", false}, // a DNS lookup never qualifies a port
		{CheckDNS, FactFinding, ClassExposedRDP, false},
		{CheckPortScan, FactPort, "", true},
		{CheckPortScan, FactAsset, "", false},
		{CheckPortScan, FactService, "", false},                  // TCP connect says nothing about the service
		{CheckPortScan, FactFinding, ClassExposedRDP, false},     // ... nor about a finding
		{CheckPortScan, FactFinding, ClassMissingHeaders, false}, // ... nor about HTTP
		{CheckService, FactService, "", true},
		{CheckService, FactFinding, ClassExposedRDP, true},
		{CheckService, FactFinding, ClassMissingHeaders, false},
		{CheckTLS, FactFinding, ClassCertInvalid, true},
		{CheckTLS, FactFinding, ClassExposedSensitive, false},
		{CheckHTTP, FactFinding, ClassMissingHeaders, true},
		{CheckHTTP, FactPort, "", false},
		{CheckPath, FactFinding, ClassExposedSensitive, true},
		{CheckPath, FactFinding, ClassVulnerableSoftware, false},
		{"ct_names", FactAsset, "", false},
		{"unknown", FactFinding, ClassExposedRDP, false},
	}
	for _, c := range cases {
		if got := CoverageCapable(c.check, c.kind, c.class); got != c.want {
			t.Errorf("CoverageCapable(%s, %s, %s) = %v, want %v", c.check, c.kind, c.class, got, c.want)
		}
	}
	for _, class := range []FindingClass{ClassBrandedUnverify, ClassSeedThirdParty, ClassNewAssetClean} {
		for check := range coverageCapabilities {
			if CoverageCapable(check, FactFinding, class) {
				t.Errorf("%s qualifies %s, which no probe re-tests", check, class)
			}
		}
	}
	for _, class := range Classes() {
		if !class.Valid() {
			t.Fatalf("invalid class %s", class)
		}
	}
}

// TestDiffCoverageThresholdOnlyQualifyingMisses: removal needs RemovalAfterRuns
// qualifying misses; unqualified runs in between neither count nor reset.
func TestDiffCoverageThresholdOnlyQualifyingMisses(t *testing.T) {
	base := Snapshot{Assets: []Asset{asset("x.example.test")}}
	steps := []struct {
		outcome CoverageOutcome
		missed  int
		removed bool
	}{
		{CoverageFailed, 0, false},
		{CoverageEmpty, 1, false},
		{CoverageInterrupted, 1, false},
		{CoverageTimeout, 1, false},
		{CoverageNotRun, 1, false},
		{CoverageBudgetExhausted, 1, false},
		{CoveragePartial, 1, false},
		{CoverageEmpty, 2, true},
	}
	for i, s := range steps {
		var m CoverageManifest
		mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "x.example.test", Outcome: s.outcome})
		opts := covOpts(&m)
		opts.RemovalAfterRuns = 2
		res := Diff(base, Snapshot{}, opts)
		if s.removed {
			if !reflect.DeepEqual(res.Changes.RemovedAssets, []string{"x.example.test"}) || len(res.Assets) != 0 {
				t.Fatalf("step %d: removed %v assets %+v, want removed", i, res.Changes.RemovedAssets, res.Assets)
			}
			return
		}
		if len(res.Changes.RemovedAssets) != 0 || len(res.Assets) != 1 || res.Assets[0].MissedRuns != s.missed {
			t.Fatalf("step %d (%s): removed %v assets %+v, want kept with missed_runs %d", i, s.outcome, res.Changes.RemovedAssets, res.Assets, s.missed)
		}
		base = Snapshot{Assets: res.Assets}
	}
	t.Fatal("never removed")
}

// TestDiffCoverageRetryCountsAsObserved: a failed attempt followed by an ok
// one has the effective outcome failed, but the ok attempt observed the host:
// MissedRuns is reset, not left unchanged (ADR 0022 C3).
func TestDiffCoverageRetryCountsAsObserved(t *testing.T) {
	x := asset("x.example.test")
	x.MissedRuns = 1
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "x.example.test", Outcome: CoverageFailed})
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "x.example.test", Outcome: CoverageOK})
	if o, _ := m.Outcome(CheckDNS, "x.example.test"); o != CoverageFailed {
		t.Fatalf("effective outcome %s, want failed", o)
	}
	res := Diff(Snapshot{Assets: []Asset{x}}, Snapshot{}, covOpts(&m))
	if len(res.Assets) != 1 || res.Assets[0].MissedRuns != 0 {
		t.Fatalf("assets %+v, want x kept with missed_runs 0", res.Assets)
	}
	if len(res.Changes.PendingRemoval) != 0 || len(res.Changes.RemovedAssets) != 0 || len(res.Unverified) != 0 {
		t.Fatalf("pending %v removed %v unverified %v, want none", res.Changes.PendingRemoval, res.Changes.RemovedAssets, res.Unverified)
	}
}

// TestDiffCoveragePartialRunNeverRemoves: qualifying evidence does not lift the
// Complete rule.
func TestDiffCoveragePartialRunNeverRemoves(t *testing.T) {
	x := asset("x.example.test", port(22, "ssh", "8.0"))
	x.MissedRuns = 5
	xNow := asset("x.example.test")
	gone := asset("gone.example.test")
	gone.MissedRuns = 5
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "gone.example.test", Outcome: CoverageEmpty})
	mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: "x.example.test", Outcome: CoverageEmpty})
	mustAdd(t, &m, CoverageEntry{Check: CheckPath, Target: epKey("a"), Outcome: CoverageEmpty})
	opts := covOpts(&m)
	opts.Complete = false
	opts.ScannedPorts = map[string][]int{"x.example.test": {22}}
	opts.FindingCoverage = map[string]FindingCoverageRef{"f": {Class: ClassExposedSensitive, Check: CheckPath, Target: epKey("a")}}
	res := Diff(Snapshot{Assets: []Asset{x, gone}, Findings: []Finding{finding("f", "x.example.test", SeverityHigh)}},
		Snapshot{Assets: []Asset{xNow}}, opts)
	ch := res.Changes
	if len(ch.RemovedAssets)+len(ch.PendingRemoval)+len(ch.ClosedPorts)+len(ch.ResolvedFindings) != 0 {
		t.Fatalf("partial run changed: %+v", ch)
	}
	g, _ := findAsset(t, res.Assets, "gone.example.test")
	xs, _ := findAsset(t, res.Assets, "x.example.test")
	if g.MissedRuns != 5 || len(xs.Ports) != 1 {
		t.Fatalf("gone %+v x %+v, want unchanged", g, xs)
	}
	for _, u := range res.Unverified {
		if u.Reason != AbsenceReasonRunIncomplete {
			t.Errorf("unverified %+v, want reason %s", u, AbsenceReasonRunIncomplete)
		}
	}
	if len(res.Unverified) != 3 {
		t.Errorf("unverified %+v, want 3 entries", res.Unverified)
	}
}

// TestDiffCoverageTargetNormalization: IPv6 spelling and IPv4-mapped IPv6
// targets match the asset key.
func TestDiffCoverageTargetNormalization(t *testing.T) {
	v6 := asset("2001:DB8:0:0::5", port(22, "ssh", ""))
	v4 := asset("192.0.2.7", port(22, "ssh", ""))
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: "2001:db8::5", Outcome: CoverageEmpty})
	mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: "::ffff:192.0.2.7", Outcome: CoverageEmpty})
	opts := covOpts(&m)
	opts.ScannedPorts = map[string][]int{"[2001:db8::0005]": {22}, "192.0.2.7": {22}}
	res := Diff(Snapshot{Assets: []Asset{v6, v4}}, Snapshot{Assets: []Asset{asset("2001:db8::5"), asset("::ffff:192.0.2.7")}}, opts)
	want := []PortRef{{Asset: "192.0.2.7", Port: 22, Proto: "tcp"}, {Asset: "2001:db8::5", Port: 22, Proto: "tcp"}}
	if !reflect.DeepEqual(res.Changes.ClosedPorts, want) {
		t.Fatalf("closed %+v, want %+v (unverified %+v)", res.Changes.ClosedPorts, want, res.Unverified)
	}
}

// TestDiffCoverageServiceQualified: a qualifying service probe clears the
// service as the legacy rule does; a port whose endpoint is unknown keeps it.
func TestDiffCoverageServiceQualified(t *testing.T) {
	// 22: cleared, qualified; 25: cleared, no endpoint target; 26: version
	// only cleared, no endpoint target; 27: a different service observed.
	b := asset("s.example.test", port(22, "ssh", "8.0"), port(25, "smtp", "x"), port(26, "ssh", "8.0"), port(27, "ssh", "8.0"))
	c := asset("s.example.test", port(22, "", ""), port(25, "", ""), port(26, "ssh", ""), port(27, "http", ""))
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckService, Target: epKey("1"), Outcome: CoverageEmpty})
	opts := covOpts(&m)
	opts.EndpointTargets = map[PortRef]string{{Asset: "S.example.test.", Port: 22, Proto: "TCP"}: epKey("1")}
	res := Diff(Snapshot{Assets: []Asset{b}}, Snapshot{Assets: []Asset{c}}, opts)
	want := []VersionChange{
		{Asset: "s.example.test", Port: 22, Proto: "tcp", FromService: "ssh", FromVersion: "8.0"},
		{Asset: "s.example.test", Port: 27, Proto: "tcp", FromService: "ssh", ToService: "http", FromVersion: "8.0"},
	}
	if !reflect.DeepEqual(res.Changes.VersionChanges, want) {
		t.Fatalf("version changes %+v, want %+v", res.Changes.VersionChanges, want)
	}
	wantPorts := []Port{port(22, "", ""), port(25, "smtp", "x"), port(26, "ssh", "8.0"), port(27, "http", "")}
	if got := res.Assets[0].Ports; !reflect.DeepEqual(got, wantPorts) {
		t.Fatalf("ports %+v, want %+v", got, wantPorts)
	}
	if len(res.Unverified) != 2 || res.Unverified[0].Port != 25 || res.Unverified[1].Port != 26 {
		t.Fatalf("unverified %+v, want ports 25 and 26", res.Unverified)
	}
}

func TestDiffCoverageFailClosed(t *testing.T) {
	base, cur := legacyGoldenFixture()
	invalid := &CoverageManifest{Entries: []CoverageEntry{{Check: CheckDNS, Target: "gone.example.test", Outcome: "bogus"}}}
	var empty CoverageManifest
	mustAdd(t, &empty, CoverageEntry{Check: CheckDNS, Target: "gone.example.test", Outcome: CoverageEmpty})
	cases := []struct {
		name    string
		version int
		m       *CoverageManifest
	}{
		{"missing manifest", DiffCoverageVersion, nil},
		{"invalid manifest", DiffCoverageVersion, invalid},
		{"unknown version", DiffCoverageVersion + 1, &empty},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			opts := DiffOptions{Complete: true, Now: t1, CoverageVersion: c.version, Coverage: c.m, RemovalAfterRuns: 1,
				ScannedPorts:    map[string][]int{"www.example.test": {80}},
				FindingCoverage: map[string]FindingCoverageRef{"f-gone": {Class: ClassExposedSensitive, Check: CheckPath, Target: epKey("a")}},
			}
			res := Diff(base, cur, opts)
			ch := res.Changes
			if res.CoverageError != CoverageMissing {
				t.Fatalf("coverage error %q, want %q", res.CoverageError, CoverageMissing)
			}
			if ch.Complete {
				t.Error("fail-closed run reported complete")
			}
			if n := len(ch.RemovedAssets) + len(ch.PendingRemoval) + len(ch.ClosedPorts) + len(ch.ResolvedFindings); n != 0 {
				t.Errorf("fail-closed run changed something: %+v", ch)
			}
			for _, b := range base.Assets {
				if _, observed := findAsset(t, cur.Assets, b.Key()); observed {
					continue
				}
				got, ok := findAsset(t, res.Assets, b.Key())
				if !ok || got.MissedRuns != b.MissedRuns {
					t.Errorf("asset %s: kept=%v missed_runs %d, want kept with %d", b.Key(), ok, got.MissedRuns, b.MissedRuns)
				}
			}
			if len(res.Unverified) == 0 {
				t.Fatal("no unverified absences reported")
			}
			for _, u := range res.Unverified {
				if u.Reason != AbsenceReasonCoverageMissing {
					t.Errorf("unverified %+v, want reason %s", u, AbsenceReasonCoverageMissing)
				}
			}
		})
	}
}

// TestDiffCoverageVersionZeroIsLegacy: without a coverage version every
// coverage field is ignored and the output is the legacy golden.
func TestDiffCoverageVersionZeroIsLegacy(t *testing.T) {
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "gone.example.test", Outcome: CoverageFailed})
	got := renderLegacyGolden(t, legacyGoldenCases(), func(o *DiffOptions) {
		o.Coverage = &m
		o.ScannedPorts = map[string][]int{}
		o.EndpointTargets = map[PortRef]string{}
		o.FindingCoverage = map[string]FindingCoverageRef{}
	})
	want := renderLegacyGolden(t, legacyGoldenCases(), nil)
	if !bytes.Equal(got, want) {
		t.Fatal("coverage fields changed a legacy (version 0) run")
	}
	base, cur := legacyGoldenFixture()
	res := Diff(base, cur, DiffOptions{Complete: true, Coverage: &m})
	if res.Unverified != nil || res.CoverageError != "" {
		t.Fatalf("legacy run: unverified %v coverage error %q", res.Unverified, res.CoverageError)
	}
}

// fullCoverage builds, for the golden fixture, a manifest in which every
// absence that any capable check can prove is proven.
func fullCoverage(t *testing.T) DiffOptions {
	var m CoverageManifest
	for _, h := range []string{"www.example.test", "claimed.example.test", "gone.example.test", "pending.example.test", "twice.example.test", "ns1.provider.test"} {
		mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: h, Outcome: CoverageEmpty})
		mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: h, Outcome: CoverageOK})
	}
	mustAdd(t, &m, CoverageEntry{Check: CheckService, Target: epKey("4"), Outcome: CoverageEmpty})
	mustAdd(t, &m, CoverageEntry{Check: CheckService, Target: epKey("5"), Outcome: CoverageEmpty})
	mustAdd(t, &m, CoverageEntry{Check: CheckPath, Target: epKey("6"), Outcome: CoverageEmpty})
	opts := covOpts(&m)
	opts.ScannedPorts = map[string][]int{"www.example.test": {22, 53, 80, 443, 8443}}
	opts.EndpointTargets = map[PortRef]string{{Asset: "www.example.test", Port: 443, Proto: "tcp"}: epKey("4")}
	opts.FindingCoverage = map[string]FindingCoverageRef{
		"f-gone": {Class: ClassExposedSensitive, Check: CheckPath, Target: epKey("6")},
		"f-ip":   {Class: ClassExposedRDP, Check: CheckService, Target: epKey("5")},
	}
	// Every attempt counts as the model's here; the producer gate (#468) is tested in diff_finding_check_test.go.
	opts.ModelAttempt = func(CoverageAttempt) bool { return true }
	return opts
}

// TestDiffCoverageNeverAddsAChange is the issue's stop condition: for the
// same inputs, what coverage removes, resolves and closes is a subset of what
// the legacy rule does, and with full qualifying evidence the qualified facts
// change exactly as in the legacy rule.
func TestDiffCoverageNeverAddsAChange(t *testing.T) {
	base, cur := legacyGoldenFixture()
	full := fullCoverage(t)
	variants := map[string]DiffOptions{"full": full, "empty manifest": covOpts(&CoverageManifest{})}
	for _, n := range []int{1, 2, 3} {
		for name, opts := range variants {
			opts.RemovalAfterRuns = n
			legacy := Diff(base, cur, DiffOptions{Complete: true, Now: t1, RemovalAfterRuns: n}).Changes
			got := Diff(base, cur, opts).Changes
			subset := func(what string, g, l []string) {
				for _, x := range g {
					if !slices.Contains(l, x) {
						t.Errorf("%s n=%d: %s %q not in the legacy result %v", name, n, what, x, l)
					}
				}
			}
			subset("removed", got.RemovedAssets, legacy.RemovedAssets)
			subset("resolved", refIDs(got.ResolvedFindings), refIDs(legacy.ResolvedFindings))
			var gc, lc []string
			for _, p := range got.ClosedPorts {
				gc = append(gc, fmt.Sprint(p))
			}
			for _, p := range legacy.ClosedPorts {
				lc = append(lc, fmt.Sprint(p))
			}
			subset("closed", gc, lc)
		}
	}
	res := Diff(base, cur, full)
	ch := res.Changes
	if !reflect.DeepEqual(ch.RemovedAssets, []string{"twice.example.test"}) {
		t.Errorf("removed %v", ch.RemovedAssets)
	}
	// One qualifying miss each: below the default threshold (2) the findings are pending (C2, #468) ...
	if len(ch.ResolvedFindings) != 0 {
		t.Errorf("resolved %v, want none before the threshold", refIDs(ch.ResolvedFindings))
	}
	if want := []PendingResolution{{ID: "f-gone", Asset: "www.example.test", MissedRuns: 1}, {ID: "f-ip", Asset: "2001:db8::10", MissedRuns: 1}}; !reflect.DeepEqual(ch.PendingResolution, want) {
		t.Errorf("pending resolution %+v, want %+v", ch.PendingResolution, want)
	}
	// ... and with a threshold of one they are resolved exactly as by the legacy rule.
	one := full
	one.RemovalAfterRuns = 1
	if got := refIDs(Diff(base, cur, one).Changes.ResolvedFindings); !reflect.DeepEqual(got, []string{"f-gone", "f-ip"}) {
		t.Errorf("resolved with n=1 %v", got)
	}
	// UDP 53 is not a TCP connect fact: only TCP 80 closes; the IP asset stays unverified.
	if want := []PortRef{{Asset: "www.example.test", Port: 80, Proto: "tcp"}}; !reflect.DeepEqual(ch.ClosedPorts, want) {
		t.Errorf("closed %+v", ch.ClosedPorts)
	}
	if len(ch.VersionChanges) != 2 {
		t.Errorf("version changes %+v, want the legacy two", ch.VersionChanges)
	}
}

func TestDiffCoverageDeterministic(t *testing.T) {
	base, cur := legacyGoldenFixture()
	opts := fullCoverage(t)
	first := Diff(base, cur, opts)

	rb, rc := base, cur
	rb.Assets = slices.Clone(base.Assets)
	slices.Reverse(rb.Assets)
	rb.Findings = slices.Clone(base.Findings)
	slices.Reverse(rb.Findings)
	rc.Assets = slices.Clone(cur.Assets)
	slices.Reverse(rc.Assets)
	m := *opts.Coverage
	m.Entries = slices.Clone(m.Entries)
	slices.Reverse(m.Entries)
	m.index = nil
	ropts := opts
	ropts.Coverage = &m
	for i := 0; i < 20; i++ {
		if got := Diff(rb, rc, ropts); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n got %+v\nwant %+v", i, got, first)
		}
	}
	before, err := opts.Coverage.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	Diff(base, cur, opts)
	after, _ := opts.Coverage.MarshalJSON()
	if !bytes.Equal(before, after) {
		t.Fatal("Diff modified the coverage manifest")
	}
}
