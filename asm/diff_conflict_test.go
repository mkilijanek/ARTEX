package asm

import (
	"reflect"
	"testing"
)

// A current asset with Conflicts (#561) is not qualifying evidence: with the same baseline and inputs, the asset without
// the marker closes its port, clears its service, resolves its finding and resets missed_runs; with the marker none of
// that happens, on the legacy rule and with coverage, and the withheld facts are listed as conflicting.
func TestDiffConflictIsNotQualifyingEvidence(t *testing.T) {
	baseAsset := asset("c.example.test", port(22, "ssh", "8.0"), port(443, "https", ""))
	baseAsset.MissedRuns = 1
	f := finding("f-c", "c.example.test", SeverityHigh)
	f.Status, f.MissedRuns = StatusExisting, 1
	base := Snapshot{Assets: []Asset{baseAsset}, Findings: []Finding{f}}

	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "c.example.test", Outcome: CoverageOK})
	mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: "c.example.test", Outcome: CoverageOK})
	mustAdd(t, &m, CoverageEntry{Check: CheckService, Target: epKey("c"), Outcome: CoverageEmpty})
	cov := covOpts(&m)
	cov.ScannedPorts = map[string][]int{"c.example.test": {22, 443}}
	cov.EndpointTargets = map[PortRef]string{{Asset: "c.example.test", Port: 443, Proto: "tcp"}: epKey("c")}
	cov.FindingCoverage = map[string]FindingCoverageRef{"f-c": {Class: ClassExposedRDP, Check: CheckService, Target: epKey("c")}}
	cov.ModelAttempt = func(CoverageAttempt) bool { return true }
	legacy := DiffOptions{Complete: true, Now: t1}

	for name, opts := range map[string]DiffOptions{"coverage": cov, "legacy": legacy} {
		cur := asset("c.example.test", port(443, "", ""))
		ctl := Diff(base, Snapshot{Assets: []Asset{cur}}, opts)
		if len(ctl.Changes.ClosedPorts) != 1 || len(ctl.Changes.VersionChanges) != 1 || len(ctl.Changes.ResolvedFindings) != 1 || ctl.Assets[0].MissedRuns != 0 {
			t.Fatalf("%s control: %+v missed %d; the setup does not qualify the absences", name, ctl.Changes, ctl.Assets[0].MissedRuns)
		}

		cur.Conflicts = []FieldConflict{NewFieldConflict("ips", []string{"src_b", "src_a"})}
		r := Diff(base, Snapshot{Assets: []Asset{cur}}, opts)
		ch := r.Changes
		if len(ch.RemovedAssets)+len(ch.PendingRemoval)+len(ch.ClosedPorts)+len(ch.VersionChanges)+len(ch.ResolvedFindings)+len(ch.PendingResolution) != 0 {
			t.Errorf("%s: conflicting asset changed lifecycle state: %+v", name, ch)
		}
		a := r.Assets[0]
		if want := []Port{port(443, "https", ""), port(22, "ssh", "8.0")}; !reflect.DeepEqual(a.Ports, want) || a.MissedRuns != 1 {
			t.Errorf("%s: asset %+v, want the baseline ports and services carried and missed_runs 1", name, a)
		}
		if !reflect.DeepEqual(a.Conflicts, cur.Conflicts) {
			t.Errorf("%s: conflicts %+v, want them stored as observed", name, a.Conflicts)
		}
		if len(r.Findings) != 1 || r.Findings[0].Status != StatusExisting || r.Findings[0].MissedRuns != 1 {
			t.Errorf("%s: findings %+v, want f-c existing with missed_runs 1", name, r.Findings)
		}
		if name == "legacy" {
			if r.Unverified != nil {
				t.Errorf("legacy: unverified %+v, want none", r.Unverified)
			}
			continue
		}
		want := []UnverifiedAbsence{
			{Kind: FactFinding, Asset: "c.example.test", FindingID: "f-c", Status: AbsenceUnverified, Reason: AbsenceReasonConflicting, MissedRuns: 1},
			{Kind: FactPort, Asset: "c.example.test", Port: 22, Proto: "tcp", Status: AbsenceUnverified, Reason: AbsenceReasonConflicting},
			{Kind: FactService, Asset: "c.example.test", Port: 443, Proto: "tcp", Status: AbsenceUnverified, Reason: AbsenceReasonConflicting},
		}
		if !reflect.DeepEqual(r.Unverified, want) {
			t.Errorf("unverified:\n got %+v\nwant %+v", r.Unverified, want)
		}
	}
}

// A positive change of a conflicting asset is still reported, and the marker round-trips through assets.json.
func TestDiffConflictKeepsPositiveChangesAndParses(t *testing.T) {
	cur := asset("c.example.test", port(443, "https", ""), port(8443, "https", ""))
	cur.Conflicts = []FieldConflict{NewFieldConflict("ips", []string{"a", "b"})}
	r := Diff(Snapshot{Assets: []Asset{asset("c.example.test", port(443, "http", ""))}}, Snapshot{Assets: []Asset{cur}}, DiffOptions{Complete: true, Now: t1})
	if len(r.Changes.OpenedPorts) != 1 || len(r.Changes.VersionChanges) != 1 {
		t.Fatalf("changes %+v, want the opened port and the observed service change", r.Changes)
	}
	b, err := MarshalAssets(r.Assets)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseSnapshot(b, nil)
	if err != nil || !reflect.DeepEqual(s.Assets[0].Conflicts, cur.Conflicts) {
		t.Fatalf("round trip: %+v %v", s.Assets, err)
	}
}

func TestNewFieldConflictIsSortedAndBounded(t *testing.T) {
	c := NewFieldConflict("ips", []string{"z", "a", "a", "m"})
	if !reflect.DeepEqual(c, FieldConflict{Field: "ips", Sources: []string{"a", "m", "z"}}) {
		t.Fatalf("%+v", c)
	}
	var many []string
	for i := 0; i < MaxConflictSources+2; i++ {
		many = append(many, string(rune('a'+i)))
	}
	c = NewFieldConflict("ips", many)
	if len(c.Sources) != MaxConflictSources || c.SourcesOmitted != 2 || c.Sources[0] != "a" {
		t.Fatalf("%+v", c)
	}
}
