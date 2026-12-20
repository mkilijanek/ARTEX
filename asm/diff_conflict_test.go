package asm

import (
	"reflect"
	"testing"
	"time"
)

// Conflicting sources in Diff (#561, ADR 0022 C1/C2/C7). Synthetic names under example.test.

var conflictNA = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

func cand(src string, vals ...string) ConflictCandidate {
	return ConflictCandidate{Source: src, ObservedAt: t0, Values: vals}
}

// conflictBaseline is the last verified state of c.example.test: ssh on 22, https 1.0 on 443 and its certificate.
func conflictBaseline() Asset {
	a := asset("c.example.test", port(22, "ssh", "8.0"), port(443, "https", "1.0"))
	a.IPs = []string{"192.0.2.10"}
	a.TLS = &TLSInfo{Fingerprint: "aa", NotAfter: conflictNA}
	return a
}

// conflictCurrent is a run in which the sources disagree on the service, version and certificate of 443: the
// projection withheld those values (empty) and marked them.
func conflictCurrent(svcA, svcB string) Asset {
	a := asset("c.example.test", port(22, "ssh", "8.0"), port(443, "", ""))
	a.IPs = []string{"192.0.2.10"}
	a.TLS = &TLSInfo{}
	a.Conflicts = []FieldConflict{
		NewFieldConflict("ports[].service", 443, "tcp", ConflictWithheld, []ConflictCandidate{cand("src_a", svcA), cand("src_b", svcB)}),
		NewFieldConflict("ports[].version", 443, "tcp", ConflictWithheld, []ConflictCandidate{cand("src_a", "1.0"), cand("src_b", "2.0")}),
		NewFieldConflict("tls.fingerprint", 0, "", ConflictWithheld, []ConflictCandidate{cand("src_a", "aa"), cand("src_b", "bb")}),
		NewFieldConflict("tls.not_after", 0, "", ConflictWithheld, []ConflictCandidate{cand("src_a", "2027-03-01T00:00:00Z"), cand("src_b", "2028-01-01T00:00:00Z")}),
	}
	return a
}

// A conflict makes no version or certificate change: Diff stores the last verified baseline values, marks them so,
// and leaves the input unmodified.
func TestDiffConflictKeepsLastVerifiedValues(t *testing.T) {
	cur := conflictCurrent("https", "http")
	r := Diff(Snapshot{Assets: []Asset{conflictBaseline()}}, Snapshot{Assets: []Asset{cur}}, DiffOptions{Complete: true, Now: t1})
	if len(r.Changes.VersionChanges)+len(r.Changes.CertificateChanges)+len(r.Changes.ClosedPorts)+len(r.Changes.OpenedPorts) != 0 {
		t.Fatalf("changes %+v, want none from a conflict", r.Changes)
	}
	a := r.Assets[0]
	if want := []Port{port(22, "ssh", "8.0"), port(443, "https", "1.0")}; !reflect.DeepEqual(a.Ports, want) {
		t.Errorf("ports %+v, want the last verified %+v", a.Ports, want)
	}
	if a.TLS == nil || a.TLS.Fingerprint != "aa" || !a.TLS.NotAfter.Equal(conflictNA) {
		t.Errorf("tls %+v, want the last verified certificate", a.TLS)
	}
	for _, c := range a.Conflicts {
		if c.Projected != ConflictLastVerified || len(c.Candidates) != 2 {
			t.Errorf("conflict %+v, want last_verified with both candidates kept", c)
		}
	}
	if cur.Ports[1].Service != "" || cur.TLS.Fingerprint != "" || cur.Conflicts[0].Projected != ConflictWithheld {
		t.Errorf("the current snapshot was modified: %+v", cur)
	}
	if a.MissedRuns != 0 {
		t.Errorf("missed_runs %d: a service or certificate conflict says nothing against the asset's existence", a.MissedRuns)
	}
}

// The winner flips from night to night (newest-wins would report a change every night); Diff reports none, and once
// the sources agree again the change is measured against the last verified value: none when it is the same, a genuine
// change when it is not.
func TestDiffConflictFlipThenConsensus(t *testing.T) {
	base := Snapshot{Assets: []Asset{conflictBaseline()}}
	for night, pair := range [][2]string{{"https", "http"}, {"http", "https"}, {"https", "http"}} {
		r := Diff(base, Snapshot{Assets: []Asset{conflictCurrent(pair[0], pair[1])}}, DiffOptions{Complete: true, Now: t1})
		if len(r.Changes.VersionChanges)+len(r.Changes.CertificateChanges) != 0 {
			t.Fatalf("night %d: %+v, want no change while the sources disagree", night, r.Changes)
		}
		base = Snapshot{Assets: r.Assets}
	}

	same := asset("c.example.test", port(22, "ssh", "8.0"), port(443, "https", "1.0"))
	same.TLS = &TLSInfo{Fingerprint: "aa", NotAfter: conflictNA}
	if r := Diff(base, Snapshot{Assets: []Asset{same}}, DiffOptions{Complete: true, Now: t1}); len(r.Changes.VersionChanges)+len(r.Changes.CertificateChanges) != 0 {
		t.Fatalf("consensus on the verified values: %+v, want no change", r.Changes)
	}
	changed := asset("c.example.test", port(22, "ssh", "8.0"), port(443, "http", "2.0"))
	changed.TLS = &TLSInfo{Fingerprint: "bb", NotAfter: conflictNA}
	r := Diff(base, Snapshot{Assets: []Asset{changed}}, DiffOptions{Complete: true, Now: t1})
	wantV := []VersionChange{{Asset: "c.example.test", Port: 443, Proto: "tcp", FromService: "https", ToService: "http", FromVersion: "1.0", ToVersion: "2.0"}}
	wantC := []CertChange{{Asset: "c.example.test", Field: "fingerprint", From: "aa", To: "bb"}}
	if !reflect.DeepEqual(r.Changes.VersionChanges, wantV) || !reflect.DeepEqual(r.Changes.CertificateChanges, wantC) {
		t.Fatalf("consensus on new values: versions %+v certs %+v, want the change from the last verified values", r.Changes.VersionChanges, r.Changes.CertificateChanges)
	}
}

// A field in conflict with no verified baseline value (a new port) stays withheld; the port opening, observed by its
// own dial, is reported.
func TestDiffConflictWithoutBaselineStaysWithheld(t *testing.T) {
	cur := asset("c.example.test", port(22, "ssh", "8.0"), port(8443, "", ""))
	cur.Conflicts = []FieldConflict{NewFieldConflict("ports[].service", 8443, "tcp", ConflictWithheld, []ConflictCandidate{cand("a", "http"), cand("b", "https")})}
	r := Diff(Snapshot{Assets: []Asset{asset("c.example.test", port(22, "ssh", "8.0"))}}, Snapshot{Assets: []Asset{cur}}, DiffOptions{Complete: true, Now: t1})
	if len(r.Changes.OpenedPorts) != 1 || len(r.Changes.VersionChanges) != 0 {
		t.Fatalf("changes %+v, want the opened port only", r.Changes)
	}
	if r.Assets[0].Ports[1].Service != "" || r.Assets[0].Conflicts[0].Projected != ConflictWithheld {
		t.Fatalf("asset %+v, want the service withheld", r.Assets[0])
	}
	// Next night the sources agree: the first verified value is stored with no change event (without the conflict
	// there would have been none); a night after that, a genuine change is reported against it.
	agreed := asset("c.example.test", port(22, "ssh", "8.0"), port(8443, "https", ""))
	r2 := Diff(Snapshot{Assets: r.Assets}, Snapshot{Assets: []Asset{agreed}}, DiffOptions{Complete: true, Now: t1})
	if len(r2.Changes.VersionChanges) != 0 || r2.Assets[0].Ports[1].Service != "https" {
		t.Fatalf("first verified value: %+v %+v, want it stored without a change", r2.Changes.VersionChanges, r2.Assets[0].Ports)
	}
	changed := asset("c.example.test", port(22, "ssh", "8.0"), port(8443, "http", ""))
	r3 := Diff(Snapshot{Assets: r2.Assets}, Snapshot{Assets: []Asset{changed}}, DiffOptions{Complete: true, Now: t1})
	if len(r3.Changes.VersionChanges) != 1 || r3.Changes.VersionChanges[0].FromService != "https" {
		t.Fatalf("genuine change: %+v", r3.Changes.VersionChanges)
	}
}

// A new asset seen with conflicting certificates: the night the sources agree, the first verified certificate is
// stored without a certificate change.
func TestDiffConflictFirstVerifiedCertificate(t *testing.T) {
	cur := asset("n.example.test", port(443, "https", ""))
	cur.TLS = &TLSInfo{}
	cur.Conflicts = []FieldConflict{NewFieldConflict("tls.fingerprint", 443, "tcp", ConflictWithheld, []ConflictCandidate{cand("a", "aa"), cand("b", "bb")})}
	r := Diff(Snapshot{}, Snapshot{Assets: []Asset{cur}}, DiffOptions{Complete: true, Now: t1})
	agreed := asset("n.example.test", port(443, "https", ""))
	agreed.TLS = &TLSInfo{Fingerprint: "bb"}
	r2 := Diff(Snapshot{Assets: r.Assets}, Snapshot{Assets: []Asset{agreed}}, DiffOptions{Complete: true, Now: t1})
	if len(r2.Changes.CertificateChanges) != 0 || r2.Assets[0].TLS.Fingerprint != "bb" {
		t.Fatalf("first verified certificate: %+v %+v", r2.Changes.CertificateChanges, r2.Assets[0].TLS)
	}
}

// conflictCoverage is a complete coverage run that qualifies every absence of c.example.test.
func conflictCoverage(t *testing.T) DiffOptions {
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "c.example.test", Outcome: CoverageOK})
	mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: "c.example.test", Outcome: CoverageOK})
	mustAdd(t, &m, CoverageEntry{Check: CheckService, Target: epKey("c"), Outcome: CoverageEmpty})
	mustAdd(t, &m, CoverageEntry{Check: CheckTLS, Target: epKey("c"), Outcome: CoverageEmpty})
	o := covOpts(&m)
	o.ScannedPorts = map[string][]int{"c.example.test": {22, 443}}
	o.EndpointTargets = map[PortRef]string{{Asset: "c.example.test", Port: 443, Proto: "tcp"}: epKey("c")}
	o.FindingCoverage = map[string]FindingCoverageRef{
		"f-svc": {Class: ClassExposedRDP, Check: CheckService, Target: epKey("c")},
		"f-tls": {Class: ClassCertInvalid, Check: CheckTLS, Target: epKey("c")},
	}
	o.ModelAttempt = func(CoverageAttempt) bool { return true }
	return o
}

func conflictFindings() []Finding {
	var out []Finding
	for _, id := range []string{"f-svc", "f-tls", "f-unlinked"} {
		f := finding(id, "c.example.test", SeverityHigh)
		f.Status, f.MissedRuns = StatusExisting, 1
		out = append(out, f)
	}
	return out
}

// Field level: a service conflict on 443 withholds the service-checked finding only. Port 22, closed by a qualifying
// scan, is still closed, the TLS-checked finding (unrelated) is still resolved, and the asset's missed_runs is reset.
// A finding with no known check is withheld (fail closed).
func TestDiffConflictOnlyRelatedFactsAreWithheld(t *testing.T) {
	b := conflictBaseline()
	b.MissedRuns = 1
	base := Snapshot{Assets: []Asset{b}, Findings: conflictFindings()}
	cur := asset("c.example.test", port(443, "", ""))
	cur.TLS = &TLSInfo{Fingerprint: "aa", NotAfter: conflictNA}
	cur.Conflicts = []FieldConflict{NewFieldConflict("ports[].service", 443, "tcp", ConflictWithheld, []ConflictCandidate{cand("a", "https"), cand("b", "http")})}
	r := Diff(base, Snapshot{Assets: []Asset{cur}}, conflictCoverage(t))
	ch := r.Changes
	if !reflect.DeepEqual(ch.ClosedPorts, []PortRef{{Asset: "c.example.test", Port: 22, Proto: "tcp"}}) {
		t.Errorf("closed %+v, want port 22 (unrelated, qualified)", ch.ClosedPorts)
	}
	if !reflect.DeepEqual(refIDs(ch.ResolvedFindings), []string{"f-tls"}) {
		t.Errorf("resolved %v, want f-tls only", refIDs(ch.ResolvedFindings))
	}
	for _, id := range []string{"f-svc", "f-unlinked"} {
		f := findingByID(t, r.Findings, id)
		if f.Status != StatusExisting || f.MissedRuns != 1 {
			t.Errorf("%s: %+v, want existing with missed_runs 1", id, f)
		}
	}
	if r.Assets[0].MissedRuns != 0 {
		t.Errorf("missed %d, want 0", r.Assets[0].MissedRuns)
	}
	for _, v := range ch.VersionChanges {
		if v.Port == 443 && (v.FromService != v.ToService) {
			t.Errorf("version change %+v on the conflicting service", v)
		}
	}
}

// An address conflict withholds every fact of the host (each is located by its addresses), on the legacy rule and with
// coverage: no port closed, no service cleared, no finding resolved, missed_runs carried; the withheld absences are
// listed as conflicting. The control without the marker makes every change.
func TestDiffConflictOnAddressesWithholdsTheHost(t *testing.T) {
	b := conflictBaseline()
	b.MissedRuns = 1
	base := Snapshot{Assets: []Asset{b}, Findings: conflictFindings()[:2]}
	legacy := DiffOptions{Complete: true, Now: t1}
	for name, opts := range map[string]DiffOptions{"coverage": conflictCoverage(t), "legacy": legacy} {
		cur := asset("c.example.test", port(443, "", ""))
		cur.IPs = []string{"192.0.2.10", "192.0.2.11"}
		cur.TLS = &TLSInfo{Fingerprint: "aa", NotAfter: conflictNA}
		ctl := Diff(base, Snapshot{Assets: []Asset{cur}}, opts)
		if len(ctl.Changes.ClosedPorts) != 1 || len(ctl.Changes.VersionChanges) != 1 || len(ctl.Changes.ResolvedFindings) != 2 || ctl.Assets[0].MissedRuns != 0 {
			t.Fatalf("%s control: %+v; the setup does not qualify the absences", name, ctl.Changes)
		}
		cur.Conflicts = []FieldConflict{NewFieldConflict("ips", 0, "", ConflictObservedCandidates,
			[]ConflictCandidate{cand("a", "192.0.2.10"), cand("b", "192.0.2.10", "192.0.2.11")})}
		r := Diff(base, Snapshot{Assets: []Asset{cur}}, opts)
		ch := r.Changes
		if len(ch.RemovedAssets)+len(ch.PendingRemoval)+len(ch.ClosedPorts)+len(ch.VersionChanges)+len(ch.ResolvedFindings)+len(ch.PendingResolution) != 0 {
			t.Errorf("%s: %+v, want no lifecycle change", name, ch)
		}
		a := r.Assets[0]
		if a.MissedRuns != 1 || !reflect.DeepEqual(a.IPs, []string{"192.0.2.10"}) || a.Conflicts[0].Projected != ConflictLastVerified {
			t.Errorf("%s: asset %+v, want missed_runs 1 and the last verified addresses", name, a)
		}
		if want := []Port{port(443, "https", "1.0"), port(22, "ssh", "8.0")}; !reflect.DeepEqual(a.Ports, want) {
			t.Errorf("%s: ports %+v, want %+v carried", name, a.Ports, want)
		}
		if name == "legacy" {
			if r.Unverified != nil {
				t.Errorf("legacy: unverified %+v", r.Unverified)
			}
			continue
		}
		want := []UnverifiedAbsence{
			{Kind: FactFinding, Asset: "c.example.test", FindingID: "f-svc", Status: AbsenceUnverified, Reason: AbsenceReasonConflicting, MissedRuns: 1},
			{Kind: FactFinding, Asset: "c.example.test", FindingID: "f-tls", Status: AbsenceUnverified, Reason: AbsenceReasonConflicting, MissedRuns: 1},
			{Kind: FactPort, Asset: "c.example.test", Port: 22, Proto: "tcp", Status: AbsenceUnverified, Reason: AbsenceReasonConflicting},
			{Kind: FactService, Asset: "c.example.test", Port: 443, Proto: "tcp", Status: AbsenceUnverified, Reason: AbsenceReasonConflicting},
		}
		if !reflect.DeepEqual(r.Unverified, want) {
			t.Errorf("unverified:\n got %+v\nwant %+v", r.Unverified, want)
		}
	}
}

// Partial coverage: a conflicting asset in a partial run, and in a coverage run whose DNS check failed, changes
// nothing either.
func TestDiffConflictPartialCoverage(t *testing.T) {
	b := conflictBaseline()
	b.MissedRuns = 1
	cur := conflictCurrent("https", "http")
	cur.Ports = cur.Ports[1:] // 22 not seen
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "c.example.test", Outcome: CoverageFailed})
	for name, opts := range map[string]DiffOptions{"partial": {Complete: false, Now: t1}, "dns failed": covOpts(&m)} {
		r := Diff(Snapshot{Assets: []Asset{b}, Findings: conflictFindings()}, Snapshot{Assets: []Asset{cur}}, opts)
		ch := r.Changes
		if len(ch.ClosedPorts)+len(ch.VersionChanges)+len(ch.CertificateChanges)+len(ch.ResolvedFindings)+len(ch.RemovedAssets) != 0 {
			t.Errorf("%s: %+v, want no change", name, ch)
		}
	}
}

// The marker round-trips through assets.json, and candidates are sorted and bounded.
func TestFieldConflictRoundTripAndBounds(t *testing.T) {
	cur := conflictCurrent("https", "http")
	b, err := MarshalAssets([]Asset{cur})
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseSnapshot(b, nil)
	if err != nil || !reflect.DeepEqual(s.Assets[0].Conflicts, cur.Conflicts) {
		t.Fatalf("round trip: %+v %v", s.Assets, err)
	}
	var many []ConflictCandidate
	for i := MaxConflictCandidates + 1; i >= 0; i-- {
		many = append(many, cand(string(rune('a'+i)), "x"))
	}
	c := NewFieldConflict("ips", 0, "", ConflictObservedCandidates, many)
	if len(c.Candidates) != MaxConflictCandidates || c.CandidatesOmitted != 2 || c.Candidates[0].Source != "a" {
		t.Fatalf("%+v", c)
	}
}

// The consensus rule (#561, owner contract): after a conflict, a consensus is compared with the last verified
// baseline. (a) A consensus that differs from it is one genuine change, on the consensus night; (b) a consensus equal
// to it is no change; (c) with no verified value before the conflict, the first consensus establishes it without a
// change event. For service/version and for the TLS fields alike.
func TestDiffConflictConsensusRule(t *testing.T) {
	na1, na2 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	opts := DiffOptions{Complete: true, Now: t1}
	verified := func(ver, fp string, na time.Time) Asset {
		a := asset("v.example.test", port(443, "nginx", ver))
		if fp != "" || !na.IsZero() {
			a.TLS = &TLSInfo{Fingerprint: fp, NotAfter: na}
		}
		return a
	}
	conflictNight := func() Asset {
		a := asset("v.example.test", port(443, "nginx", ""))
		a.TLS = &TLSInfo{}
		a.Conflicts = []FieldConflict{
			NewFieldConflict("ports[].version", 443, "tcp", ConflictWithheld, []ConflictCandidate{cand("a", "1.24"), cand("b", "1.26")}),
			NewFieldConflict("tls.fingerprint", 443, "tcp", ConflictWithheld, []ConflictCandidate{cand("a", "aa"), cand("b", "bb")}),
			NewFieldConflict("tls.not_after", 443, "tcp", ConflictWithheld, []ConflictCandidate{cand("a", "2027-01-01T00:00:00Z"), cand("b", "2028-01-01T00:00:00Z")}),
		}
		return a
	}
	type events struct {
		versions []VersionChange
		certs    []CertChange
	}
	run := func(base *Snapshot, cur Asset) events {
		r := Diff(*base, Snapshot{Assets: []Asset{cur}}, opts)
		*base = Snapshot{Assets: r.Assets}
		return events{r.Changes.VersionChanges, r.Changes.CertificateChanges}
	}
	for _, tc := range []struct {
		name      string
		base      []Asset
		consensus Asset
		want      events
	}{
		{"(a) consensus differs from the last verified", []Asset{verified("1.24", "aa", na1)}, verified("1.26", "bb", na2), events{
			[]VersionChange{{Asset: "v.example.test", Port: 443, Proto: "tcp", FromService: "nginx", ToService: "nginx", FromVersion: "1.24", ToVersion: "1.26"}},
			[]CertChange{{Asset: "v.example.test", Field: "fingerprint", From: "aa", To: "bb"}, {Asset: "v.example.test", Field: "not_after", From: "2027-01-01T00:00:00Z", To: "2028-01-01T00:00:00Z"}},
		}},
		{"(b) consensus equals the last verified", []Asset{verified("1.24", "aa", na1)}, verified("1.24", "aa", na1), events{}},
		{"(c) no verified value before the conflict", nil, verified("1.26", "bb", na2), events{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := Snapshot{Assets: tc.base}
			if tc.base == nil { // first observation in conflict: a new asset, no event but the new asset
				run(&base, conflictNight())
			} else if e := run(&base, conflictNight()); len(e.versions)+len(e.certs) != 0 {
				t.Fatalf("conflict night: %+v, want no change event", e)
			}
			if e := run(&base, conflictNight()); len(e.versions)+len(e.certs) != 0 {
				t.Fatalf("second conflict night: %+v, want no change event", e)
			}
			got := run(&base, tc.consensus)
			if len(got.versions) != len(tc.want.versions) || len(got.certs) != len(tc.want.certs) ||
				(len(tc.want.versions) > 0 && !reflect.DeepEqual(got.versions, tc.want.versions)) ||
				(len(tc.want.certs) > 0 && !reflect.DeepEqual(got.certs, tc.want.certs)) {
				t.Fatalf("consensus night: %+v, want %+v", got, tc.want)
			}
			a := base.Assets[0]
			if a.Ports[0].Version != tc.consensus.Ports[0].Version || a.TLS.Fingerprint != tc.consensus.TLS.Fingerprint || !a.TLS.NotAfter.Equal(tc.consensus.TLS.NotAfter) {
				t.Fatalf("stored %+v %+v, want the consensus as the new verified baseline", a.Ports, a.TLS)
			}
			if e := run(&base, tc.consensus); len(e.versions)+len(e.certs) != 0 {
				t.Fatalf("next night, same consensus: %+v, want no change event", e)
			}
		})
	}
}
