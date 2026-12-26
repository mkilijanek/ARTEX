package asm

import (
	"reflect"
	"slices"
	"testing"
	"time"
)

// The listed rule for an owned IP literal (ADR 0022 C7, owner decisions on #386 of 2026-12-23): listing is scope
// membership only, never presence, coverage, a miss, a new asset, a removal or a resolution; a literal is present from
// its first qualifying observation, which starts its presence epoch.

func literal(host string, ports ...Port) Asset {
	return Asset{Host: host, IPs: []string{host}, Ownership: OwnershipOwned, Ports: ports, FirstSeen: t0, LastSeen: t0}
}

func TestSplitListed(t *testing.T) {
	obsAt := t0.Add(5 * time.Minute)
	in := []Asset{
		asset("www.example.test"),
		literal("192.0.2.21"),                         // listed only
		literal("192.0.2.22", port(443, "https", "")), // observed
		literal("2001:db8:1::21"),                     // listed only, IPv6
		{Host: "198.51.100.7", IPs: []string{"198.51.100.7"}, Ownership: OwnershipUnverified, FirstSeen: t0, LastSeen: t0}, // a candidate, not listed
	}
	orig := slices.Clone(in)
	present, listed := SplitListed(in, map[string]time.Time{"192.0.2.22": obsAt})
	if !reflect.DeepEqual(in, orig) {
		t.Fatal("SplitListed modified its input")
	}
	var keys []string
	for _, a := range present {
		keys = append(keys, a.Key())
	}
	if want := []string{"www.example.test", "192.0.2.22", "198.51.100.7"}; !slices.Equal(keys, want) {
		t.Errorf("present %v, want %v", keys, want)
	}
	if got := ListedKeys(listed); !slices.Equal(got, []string{"192.0.2.21", "2001:db8:1::21"}) {
		t.Errorf("listed %v", got)
	}
	if p, _ := findAsset(t, present, "192.0.2.22"); !p.FirstSeen.Equal(obsAt) || !p.LastSeen.Equal(t0) {
		t.Errorf("observed literal first_seen %v last_seen %v, want the first observation %v and the recorded last_seen", p.FirstSeen, p.LastSeen, obsAt)
	}
	if p, _ := findAsset(t, present, "www.example.test"); !p.FirstSeen.Equal(t0) {
		t.Errorf("a host name's first_seen changed: %v", p.FirstSeen)
	}
	// A zero time is no observation.
	if _, l := SplitListed([]Asset{literal("192.0.2.23")}, map[string]time.Time{"192.0.2.23": {}}); len(l) != 1 {
		t.Errorf("a zero observation time made the literal present")
	}
}

// diffListed is the Diff of a run that recorded the given assets, with the run's observations of literals, as asmFinalize
// computes it.
func diffListed(base Snapshot, recorded []Asset, observed map[string]time.Time, findings []Finding, opts DiffOptions) Result {
	present, listed := SplitListed(recorded, observed)
	opts.Listed = ListedKeys(listed)
	return Diff(base, Snapshot{Assets: present, Findings: findings}, opts)
}

func TestListedLiteralIsNeitherPresenceNorMiss(t *testing.T) {
	const lit = "192.0.2.21"
	fid := "f-lit"
	baseFinding := finding(fid, lit, SeverityHigh)
	baseFinding.Status = StatusExisting
	var m CoverageManifest
	if err := m.Add(CoverageEntry{Check: CheckDNS, Target: "www.example.test", Outcome: CoverageOK}); err != nil {
		t.Fatal(err)
	}
	modes := map[string]DiffOptions{
		"legacy":   {Now: t1},
		"coverage": {Now: t1, CoverageVersion: DiffCoverageVersion, Coverage: &m},
	}
	for mode, o := range modes {
		for _, complete := range []bool{true, false} {
			for _, missed := range []int{0, 1} {
				opts := o
				opts.Complete = complete
				b := literal(lit, port(443, "https", ""))
				b.MissedRuns = missed
				base := Snapshot{Assets: []Asset{asset("www.example.test"), b}, Findings: []Finding{baseFinding}}
				recorded := []Asset{asset("www.example.test"), literal(lit)}
				r := diffListed(base, recorded, nil, nil, opts)
				name := mode + map[bool]string{true: " complete", false: " partial"}[complete]
				got, ok := findAsset(t, r.Assets, lit)
				if !ok || !reflect.DeepEqual(got, b) {
					t.Errorf("%s missed=%d: the baseline literal is %+v (found %v), want it carried unchanged %+v", name, missed, got, ok, b)
				}
				if slices.Contains(r.Changes.NewAssets, lit) || slices.Contains(r.Changes.RemovedAssets, lit) ||
					slices.ContainsFunc(r.Changes.PendingRemoval, func(p PendingRemoval) bool { return p.Asset == lit }) {
					t.Errorf("%s missed=%d: the listed literal is a change: %+v", name, missed, r.Changes)
				}
				if len(r.Changes.ClosedPorts) != 0 {
					t.Errorf("%s missed=%d: listing closed a port: %v", name, missed, r.Changes.ClosedPorts)
				}
				// Findings: the listing never resolves (nor keeps) a finding; the outcome is that of a run that did not
				// record the literal at all.
				without := diffListed(base, recorded[:1], nil, nil, opts)
				if !reflect.DeepEqual(r.Findings, without.Findings) || !reflect.DeepEqual(r.Changes.ResolvedFindings, without.Changes.ResolvedFindings) ||
					!reflect.DeepEqual(r.Changes.PendingResolution, without.Changes.PendingResolution) {
					t.Errorf("%s missed=%d: the listing changed the findings: %+v / %+v", name, missed, r.Findings, without.Findings)
				}
			}
		}
	}
}

func TestListedLiteralOnEmptyBaselineIsNotNew(t *testing.T) {
	for _, complete := range []bool{true, false} {
		r := diffListed(Snapshot{}, []Asset{literal("192.0.2.21"), literal("2001:db8:1::21")}, nil, nil, DiffOptions{Complete: complete, Now: t1})
		if len(r.Assets) != 0 || len(r.Changes.NewAssets) != 0 {
			t.Errorf("complete=%v: assets %+v, new_assets %v, want none: a listed address is never a present asset", complete, r.Assets, r.Changes.NewAssets)
		}
	}
}

// A literal with a qualifying observation is present: new with first_seen at its first observation (not its listing),
// or, against a baseline, kept with the baseline's first_seen and missed_runs reset, as any observed asset.
func TestObservedLiteralStartsItsEpochAtTheFirstObservation(t *testing.T) {
	const lit = "192.0.2.22"
	listedAt, obsAt := t0, t0.Add(7*time.Minute)
	rec := literal(lit, port(443, "https", ""))
	rec.FirstSeen, rec.LastSeen = listedAt, obsAt
	observed := map[string]time.Time{lit: obsAt}

	r := diffListed(Snapshot{}, []Asset{rec}, observed, nil, DiffOptions{Complete: true, Now: t1})
	got, ok := findAsset(t, r.Assets, lit)
	if !ok || !got.FirstSeen.Equal(obsAt) || !slices.Contains(r.Changes.NewAssets, lit) {
		t.Errorf("new observed literal %+v (found %v) new_assets %v, want first_seen %v and new", got, ok, r.Changes.NewAssets, obsAt)
	}

	b := literal(lit, port(443, "https", ""))
	b.FirstSeen, b.MissedRuns = t0.Add(-30*24*time.Hour), 1
	r = diffListed(Snapshot{Assets: []Asset{b}}, []Asset{rec}, observed, nil, DiffOptions{Complete: true, Now: t1})
	got, _ = findAsset(t, r.Assets, lit)
	if !got.FirstSeen.Equal(b.FirstSeen) || got.MissedRuns != 0 || !got.LastSeen.Equal(t1) {
		t.Errorf("returning observed literal %+v, want the baseline first_seen, missed_runs 0 and last_seen %v", got, t1)
	}
}

// A non-owned IP literal is a candidate, never listed: SplitListed leaves it to the candidate rule.
func TestNonOwnedLiteralIsNotListed(t *testing.T) {
	c := Asset{Host: "198.51.100.7", IPs: []string{"198.51.100.7"}, Ownership: OwnershipUnverified, ThirdParty: true, FirstSeen: t0, LastSeen: t0}
	present, listed := SplitListed([]Asset{c}, nil)
	if len(listed) != 0 || len(present) != 1 || IsOwnedIPLiteral(c) {
		t.Errorf("present %v listed %v", present, listed)
	}
}
