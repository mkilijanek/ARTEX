package asm

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// TestDiffCoverageFilteredHostPortsBeyondK is the #428 requirement: a complete
// run in which one host was filtered (#330). Its port scan probed only the
// first K ports, so a baseline port beyond K is neither closed nor dropped,
// and the scan's FILTERED detail qualifies no port at all, not even the K it
// probed. Another host's full scan in the same run still closes its port.
func TestDiffCoverageFilteredHostPortsBeyondK(t *testing.T) {
	filt := asset("f.example.test", port(22, "ssh", ""), port(80, "http", ""), port(8443, "https", ""), port(9000, "http", ""))
	filtNow := asset("f.example.test") // the scan found nothing open
	full := asset("o.example.test", port(25, "smtp", ""))
	fullNow := asset("o.example.test")
	base := Snapshot{Assets: []Asset{filt, full}}
	cur := Snapshot{Assets: []Asset{filtNow, fullNow}}

	for _, detail := range []string{"FILTERED", ""} {
		var m CoverageManifest
		mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: "f.example.test", Outcome: CoverageOK, Detail: detail})
		mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: "o.example.test", Outcome: CoverageEmpty})
		opts := covOpts(&m)
		opts.ScannedPorts = map[string][]int{"o.example.test": {25}}
		if detail != "" {
			opts.ScannedPorts["f.example.test"] = []int{22, 80} // K=2 probed before the filtered decision
		}
		// detail "": the caller did not name the filtered host's ports (the server leaves a filtered host out).
		res := Diff(base, cur, opts)
		ch := res.Changes
		if want := []PortRef{{Asset: "o.example.test", Port: 25, Proto: "tcp"}}; !reflect.DeepEqual(ch.ClosedPorts, want) {
			t.Fatalf("detail %q: closed %+v, want %+v", detail, ch.ClosedPorts, want)
		}
		if len(ch.RemovedAssets)+len(ch.PendingRemoval) != 0 {
			t.Fatalf("detail %q: removed %v pending %v", detail, ch.RemovedAssets, ch.PendingRemoval)
		}
		f, _ := findAsset(t, res.Assets, "f.example.test")
		if !reflect.DeepEqual(f.Ports, filt.Ports) || f.MissedRuns != 0 {
			t.Fatalf("detail %q: filtered host %+v, want its four ports carried", detail, f)
		}
		got := map[int]string{}
		for _, u := range res.Unverified {
			if u.Kind != FactPort || u.Asset != "f.example.test" {
				t.Errorf("detail %q: unexpected unverified %+v", detail, u)
				continue
			}
			got[u.Port] = u.Reason
		}
		for _, p := range []int{22, 80, 8443, 9000} {
			if got[p] != AbsenceReasonCoverageNotAchieved {
				t.Errorf("detail %q: port %d reason %q, want %s", detail, p, got[p], AbsenceReasonCoverageNotAchieved)
			}
		}
	}
}

// TestDiffCoverageUnrelatedSuccessQualifiesNothing: a DNS success does not
// cover ports; a TCP connect success does not cover an HTTP finding; an
// endpoint's HTTP check does not cover the TCP port of the host.
func TestDiffCoverageUnrelatedSuccessQualifiesNothing(t *testing.T) {
	b := asset("u.example.test", port(80, "http", "nginx"), port(443, "https", ""))
	c := asset("u.example.test", port(80, "", ""))
	base := Snapshot{Assets: []Asset{b}, Findings: []Finding{finding("f-admin", "u.example.test", SeverityHigh)}}
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "u.example.test", Outcome: CoverageOK})
	mustAdd(t, &m, CoverageEntry{Check: CheckHTTP, Target: epKey("9"), Outcome: CoverageEmpty})
	opts := covOpts(&m)
	opts.ScannedPorts = map[string][]int{"u.example.test": {80, 443}}                                        // no port_scan entry: DNS cannot close 443
	opts.EndpointTargets = map[PortRef]string{{Asset: "u.example.test", Port: 80, Proto: "tcp"}: epKey("9")} // http is not a service probe
	opts.FindingCoverage = map[string]FindingCoverageRef{"f-admin": {Class: ClassExposedAdminPanel, Check: CheckPortScan, Target: "u.example.test"}}
	res := Diff(base, Snapshot{Assets: []Asset{c}}, opts)
	ch := res.Changes
	if len(ch.ClosedPorts)+len(ch.VersionChanges)+len(ch.ResolvedFindings) != 0 {
		t.Fatalf("an unrelated success changed something: %+v", ch)
	}
	reasons := map[FactKind]string{}
	for _, u := range res.Unverified {
		reasons[u.Kind] = u.Reason
	}
	want := map[FactKind]string{FactPort: AbsenceReasonNoEntry, FactService: AbsenceReasonNoEntry, FactFinding: AbsenceReasonNotCapable}
	if !reflect.DeepEqual(reasons, want) {
		t.Fatalf("reasons %v, want %v (unverified %+v)", reasons, want, res.Unverified)
	}
}

// TestDiffCoveragePossiblyDecommissionedQualified is the #380 carry-over: with
// coverage an inventory entry not observed is possibly decommissioned only on
// qualifying negative evidence for it; otherwise it is unverified, never
// silently listed.
func TestDiffCoveragePossiblyDecommissionedQualified(t *testing.T) {
	inv := []string{"gone.example.test", "failed.example.test", "nocheck.example.test", "resolves.example.test", "192.0.2.50", "seen.example.test", "missed.example.test"}
	base := Snapshot{Assets: []Asset{asset("missed.example.test")}}
	cur := Snapshot{Assets: []Asset{asset("seen.example.test")}}
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "gone.example.test", Outcome: CoverageEmpty})
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "failed.example.test", Outcome: CoverageFailed})
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "resolves.example.test", Outcome: CoverageOK})
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "missed.example.test", Outcome: CoverageTimeout})
	opts := covOpts(&m)
	opts.Inventory = inv

	res := Diff(base, cur, opts)
	if want := []string{"gone.example.test"}; !reflect.DeepEqual(res.Changes.PossiblyDecommissioned, want) {
		t.Fatalf("possibly decommissioned %v, want %v", res.Changes.PossiblyDecommissioned, want)
	}
	got := map[string]string{}
	n := 0
	for _, u := range res.Unverified {
		if u.Kind == FactAsset {
			got[u.Asset] = u.Reason
			n++
		}
	}
	want := map[string]string{
		"192.0.2.50":           AbsenceReasonNoTarget,
		"failed.example.test":  AbsenceReasonFailed,
		"missed.example.test":  AbsenceReasonFailed, // once, from the missed baseline asset
		"nocheck.example.test": AbsenceReasonNoEntry,
	}
	if !reflect.DeepEqual(got, want) || n != len(want) {
		t.Fatalf("unverified assets %v (%d entries), want %v", got, n, want)
	}

	// Legacy: every unobserved entry of a complete run, as before.
	legacy := Diff(base, cur, DiffOptions{Complete: true, Now: t1, Inventory: inv})
	if len(legacy.Changes.PossiblyDecommissioned) != 6 {
		t.Fatalf("legacy possibly decommissioned %v, want 6", legacy.Changes.PossiblyDecommissioned)
	}

	// Fail closed and a partial run: nothing listed.
	for name, o := range map[string]DiffOptions{
		"missing": {Complete: true, Now: t1, CoverageVersion: DiffCoverageVersion, Inventory: inv},
		"partial": func() DiffOptions { p := opts; p.Complete = false; return p }(),
	} {
		if r := Diff(base, cur, o); len(r.Changes.PossiblyDecommissioned) != 0 {
			t.Errorf("%s: possibly decommissioned %v, want none", name, r.Changes.PossiblyDecommissioned)
		}
	}
}

// TestChangesJSONCoverageFields: changes.json of a legacy run has no coverage
// field (byte-identical legacy output); a coverage run carries its version,
// its unverified facts and, when it failed closed, coverage_missing.
func TestChangesJSONCoverageFields(t *testing.T) {
	base, cur := legacyGoldenFixture()
	legacy, err := MarshalChanges(Diff(base, cur, DiffOptions{Complete: true, Now: t1}).Changes)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"coverage_version", "coverage_error", "unverified"} {
		if strings.Contains(string(legacy), `"`+k+`":`) {
			t.Errorf("legacy changes.json has %q", k)
		}
	}

	decode := func(o DiffOptions) map[string]json.RawMessage {
		t.Helper()
		b, err := MarshalChanges(Diff(base, cur, o).Changes)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	empty := decode(covOpts(&CoverageManifest{}))
	if string(empty["coverage_version"]) != "1" || empty["unverified"] == nil || empty["coverage_error"] != nil {
		t.Fatalf("coverage run: version %s unverified %s error %s", empty["coverage_version"], empty["unverified"], empty["coverage_error"])
	}
	var us []UnverifiedAbsence
	if err := json.Unmarshal(empty["unverified"], &us); err != nil || len(us) == 0 {
		t.Fatalf("unverified %s: %v", empty["unverified"], err)
	}
	missing := decode(DiffOptions{Complete: true, Now: t1, CoverageVersion: DiffCoverageVersion})
	if string(missing["coverage_error"]) != `"coverage_missing"` || string(missing["complete"]) != "false" {
		t.Fatalf("fail closed: error %s complete %s", missing["coverage_error"], missing["complete"])
	}
}
