package asm

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Conformance tests of the C7 bounds and non-retained values (ADR 0022 section 2.4, #386, owner decision of
// 2026-12-22). Synthetic data only: example.test, 192.0.2.0/24 and 2001:db8::/32.

func candidate(host string) Asset {
	return Asset{Host: host, IPs: []string{"192.0.2.200"}, Ownership: OwnershipUnverified, FirstSeen: t0, LastSeen: t0}
}

// The owner's numbers, as fixed counts: a per-run cap and two per-schedule caps, none derived from retention_runs.
func TestCandidateBoundsAreTheOwnerValues(t *testing.T) {
	if MaxCandidatesPerRun != 2000 || MaxCandidateObservationsPerSchedule != 20000 || MaxCandidateAssetsPerSchedule != 20000 {
		t.Errorf("bounds %d per run, %d observations and %d assets per schedule; want 2000, 20000, 20000",
			MaxCandidatesPerRun, MaxCandidateObservationsPerSchedule, MaxCandidateAssetsPerSchedule)
	}
}

func selectedHosts(s CandidateSelection) []string {
	out := []string{}
	for _, a := range s.Selected {
		out = append(out, a.Host)
	}
	return out
}

// Selection: owned assets are not candidates; the candidates the baseline references come first, then the others by
// asset key; the result does not depend on the order of the input, and what the cap leaves out is counted.
func TestSelectCandidatesIsDeterministicAndKeepsBaselineReferences(t *testing.T) {
	const sid = 7
	var cur []Asset
	for i := range 10 {
		cur = append(cur, candidate(fmt.Sprintf("c%d.example.test", i)))
	}
	cur = append(cur, asset("www.example.test"))
	base := []Asset{candidate("c8.example.test"), candidate("c3.example.test"), asset("www.example.test")}

	got := SelectCandidates(sid, cur, base, 4)
	if got.Offered != 10 || got.Truncated != 6 || got.Refused || len(got.Selected) != 4 {
		t.Fatalf("selection %+v, want 10 offered, 4 selected, 6 truncated", got)
	}
	// The two baseline references first, in asset key order, then the two smallest keys of the rest.
	key := func(h string) string { k, _ := AssetKey(sid, h); return k }
	refs := []string{"c8.example.test", "c3.example.test"}
	slices.SortFunc(refs, func(a, b string) int { return strings.Compare(key(a), key(b)) })
	var rest []string
	for i := range 10 {
		if h := fmt.Sprintf("c%d.example.test", i); !slices.Contains(refs, h) {
			rest = append(rest, h)
		}
	}
	slices.SortFunc(rest, func(a, b string) int { return strings.Compare(key(a), key(b)) })
	want := append(slices.Clone(refs), rest[:2]...)
	if h := selectedHosts(got); !slices.Equal(h, want) {
		t.Errorf("selected %v, want %v", h, want)
	}
	for _, a := range got.Selected {
		if a.Ownership != OwnershipUnverified {
			t.Errorf("selected a verified asset %+v", a)
		}
	}

	// Arrival order is not evidence: any permutation selects the same.
	rev := slices.Clone(cur)
	slices.Reverse(rev)
	rot := append(slices.Clone(cur[5:]), cur[:5]...)
	for name, in := range map[string][]Asset{"reversed": rev, "rotated": rot} {
		if h := selectedHosts(SelectCandidates(sid, in, base, 4)); !slices.Equal(h, want) {
			t.Errorf("%s input: selected %v, want %v", name, h, want)
		}
	}

	// Under the cap: everything is selected, nothing is truncated.
	if all := SelectCandidates(sid, cur, base, MaxCandidatesPerRun); all.Truncated != 0 || len(all.Selected) != 10 || all.Refused {
		t.Errorf("under the cap: %+v", all)
	}
}

// When the baseline's references alone do not fit, nothing is selected and the selection is refused: a baseline
// reference is never dropped to make room.
func TestSelectCandidatesRefusesWhenBaselineReferencesExceedTheCap(t *testing.T) {
	var cur, base []Asset
	for i := range 5 {
		c := candidate(fmt.Sprintf("b%d.example.test", i))
		cur, base = append(cur, c), append(base, c)
	}
	cur = append(cur, candidate("new.example.test"))
	got := SelectCandidates(7, cur, base, 4)
	if !got.Refused || len(got.Selected) != 0 || got.Offered != 6 || got.Truncated != 6 {
		t.Errorf("selection %+v, want refused with all 6 offered left out", got)
	}
}

// The boundary: exactly max baseline references and one more candidate fit; the extra one is truncated, every
// reference is selected, and nothing is refused.
func TestSelectCandidatesBaselineReferencesAtTheCap(t *testing.T) {
	var cur, base []Asset
	for i := range 4 {
		c := candidate(fmt.Sprintf("b%d.example.test", i))
		cur, base = append(cur, c), append(base, c)
	}
	cur = append(cur, candidate("new.example.test"))
	got := SelectCandidates(7, cur, base, 4)
	if got.Refused || got.Truncated != 1 || got.Offered != 5 || len(got.Selected) != 4 {
		t.Fatalf("selection %+v, want 4 selected, 1 truncated, not refused", got)
	}
	for _, a := range got.Selected {
		if !strings.HasPrefix(a.Host, "b") {
			t.Errorf("selected %s instead of a baseline reference", a.Host)
		}
	}
}

// Edge cases: no input, duplicate hosts (one record per asset key), a host that has no asset key.
func TestSelectCandidatesEdgeCases(t *testing.T) {
	if got := SelectCandidates(7, nil, nil, MaxCandidatesPerRun); got.Offered != 0 || len(got.Selected) != 0 || got.Refused {
		t.Errorf("empty input: %+v", got)
	}
	dup := []Asset{candidate("Dup.Example.Test"), candidate("dup.example.test")}
	if got := SelectCandidates(7, dup, nil, MaxCandidatesPerRun); got.Offered != 1 || len(got.Selected) != 1 {
		t.Errorf("duplicate host: %+v, want one record", got)
	}
	bad := []Asset{{Host: "", Ownership: OwnershipUnverified}, candidate("ok.example.test")}
	if got := SelectCandidates(7, bad, nil, MaxCandidatesPerRun); got.Offered != 2 || got.Unstorable != 1 || len(got.Selected) != 1 {
		t.Errorf("a host without an asset key: %+v, want it counted unstorable", got)
	}
	if got := SelectCandidates(7, []Asset{candidate("a.example.test")}, nil, 0); !got.Refused || len(got.Selected) != 0 {
		t.Errorf("a cap of zero: %+v, want refused", got)
	}
}

// A field marked not_retained is unknown: Diff reports no version or issuer change for it, under the legacy rule and
// with coverage, complete or partial, and nothing is removed or closed because of it. An unmarked omission is still
// a change.
func TestDiffNotRetainedValuesAreUnknown(t *testing.T) {
	baseA := withTLS(asset("www.example.test", port(22, "ssh", "OpenSSH_9.6"), port(443, "https", "")), "ab", "CN=Synthetic CA", t1)
	cur := withTLS(asset("www.example.test", port(22, "ssh", ""), port(443, "https", "")), "ab", "", t1)
	cur.NotRetained = []string{NotRetainedVersion, NotRetainedIssuer}

	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "www.example.test", Outcome: CoverageOK})
	mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: "www.example.test", Outcome: CoverageOK})
	mustAdd(t, &m, CoverageEntry{Check: CheckService, Target: epKey("a"), Outcome: CoverageOK})
	withCov := covOpts(&m)
	withCov.ScannedPorts = map[string][]int{"www.example.test": {22, 443}}
	withCov.EndpointTargets = map[PortRef]string{{Asset: "www.example.test", Port: 22, Proto: "tcp"}: epKey("a")}
	partial := withCov
	partial.Complete = false

	for name, opts := range map[string]DiffOptions{
		"legacy complete":  {Complete: true, Now: t1},
		"legacy partial":   {Complete: false, Now: t1},
		"coverage":         withCov,
		"coverage partial": partial,
	} {
		r := Diff(Snapshot{Assets: []Asset{baseA}}, Snapshot{Assets: []Asset{cur}}, opts)
		if len(r.Changes.VersionChanges) != 0 || len(r.Changes.CertificateChanges) != 0 {
			t.Errorf("%s: version changes %+v, certificate changes %+v, want none", name, r.Changes.VersionChanges, r.Changes.CertificateChanges)
		}
		if len(r.Changes.ClosedPorts) != 0 || len(r.Changes.RemovedAssets) != 0 || len(r.Changes.PendingRemoval) != 0 {
			t.Errorf("%s: closed %v removed %v pending %v, want none", name, r.Changes.ClosedPorts, r.Changes.RemovedAssets, r.Changes.PendingRemoval)
		}
		got, ok := findAsset(t, r.Assets, "www.example.test")
		if !ok || !slices.Equal(got.NotRetained, cur.NotRetained) {
			t.Errorf("%s: the stored asset %+v does not keep the marker", name, got)
		}
		for _, p := range got.Ports {
			if p.Version != "" {
				t.Errorf("%s: a not-retained version was restored into the stored asset: %+v", name, p)
			}
		}
		if got.TLS == nil || got.TLS.Issuer != "" {
			t.Errorf("%s: a not-retained issuer was restored into the stored asset: %+v", name, got.TLS)
		}
	}

	// A marked baseline (the projection's own previous run) against a current with a value: also unknown.
	if r := Diff(Snapshot{Assets: []Asset{cur}}, Snapshot{Assets: []Asset{baseA}}, DiffOptions{Complete: true, Now: t1}); len(r.Changes.VersionChanges) != 0 || len(r.Changes.CertificateChanges) != 0 {
		t.Errorf("marked baseline: version changes %+v, certificate changes %+v, want none", r.Changes.VersionChanges, r.Changes.CertificateChanges)
	}

	// A real service change on a port whose version is not retained is still one change, without version text.
	svc := cur
	svc.Ports = []Port{port(22, "telnet", ""), port(443, "https", "")}
	r := Diff(Snapshot{Assets: []Asset{baseA}}, Snapshot{Assets: []Asset{svc}}, DiffOptions{Complete: true, Now: t1})
	want := VersionChange{Asset: "www.example.test", Port: 22, Proto: "tcp", FromService: "ssh", ToService: "telnet"}
	if !slices.Equal(r.Changes.VersionChanges, []VersionChange{want}) {
		t.Errorf("service change: %+v, want %+v", r.Changes.VersionChanges, want)
	}
	// A real certificate change (fingerprint) is still reported.
	fp := cur
	fp.TLS = &TLSInfo{Fingerprint: "cd", NotAfter: t1}
	r = Diff(Snapshot{Assets: []Asset{baseA}}, Snapshot{Assets: []Asset{fp}}, DiffOptions{Complete: true, Now: t1})
	if !slices.Equal(r.Changes.CertificateChanges, []CertChange{{Asset: "www.example.test", Field: "fingerprint", From: "ab", To: "cd"}}) {
		t.Errorf("fingerprint change: %+v", r.Changes.CertificateChanges)
	}

	// The counter-example: the same omission without the marker is reported as a change.
	plain := cur
	plain.NotRetained = nil
	r = Diff(Snapshot{Assets: []Asset{baseA}}, Snapshot{Assets: []Asset{plain}}, DiffOptions{Complete: true, Now: t1})
	if len(r.Changes.VersionChanges) != 1 || len(r.Changes.CertificateChanges) != 1 {
		t.Errorf("unmarked omission: version changes %+v, certificate changes %+v, want one of each", r.Changes.VersionChanges, r.Changes.CertificateChanges)
	}
}

// The marker is part of the assets.json schema: the strict reader accepts it, and it is omitted while empty.
func TestNotRetainedRoundTripsThroughAssetsJSON(t *testing.T) {
	a := asset("www.example.test", port(22, "ssh", ""))
	a.NotRetained = []string{NotRetainedVersion}
	doc, err := MarshalAssets([]Asset{a, asset("mail.example.test")})
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseSnapshot(doc, nil)
	if err != nil {
		t.Fatalf("the strict reader refuses the marker: %v", err)
	}
	w, _ := findAsset(t, s.Assets, "www.example.test")
	m, _ := findAsset(t, s.Assets, "mail.example.test")
	if !slices.Equal(w.NotRetained, []string{NotRetainedVersion}) || m.NotRetained != nil {
		t.Errorf("round trip: %v and %v", w.NotRetained, m.NotRetained)
	}
	plain, err := MarshalAssets([]Asset{asset("mail.example.test")})
	if err != nil || strings.Contains(string(plain), "not_retained") {
		t.Errorf("an asset without the marker renders it: %s", plain)
	}
}

// Unknown candidates (a run whose candidate record is truncated, refused or missing) are never a miss: a baseline
// candidate the run lacks is carried unchanged, under the legacy rule and with coverage. Verified assets are decided as
// before.
func TestDiffCandidatesUnknownNeverCountsAMiss(t *testing.T) {
	c := candidate("cand.example.test")
	c.MissedRuns = 1
	owned := asset("gone.example.test")
	base := Snapshot{Assets: []Asset{c, owned}}

	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "cand.example.test", Outcome: CoverageEmpty})
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "gone.example.test", Outcome: CoverageEmpty})
	withCov := covOpts(&m)
	withCov.CandidatesUnknown = true

	for name, opts := range map[string]DiffOptions{
		"legacy":   {Complete: true, Now: t1, CandidatesUnknown: true},
		"coverage": withCov,
	} {
		r := Diff(base, Snapshot{}, opts)
		got, ok := findAsset(t, r.Assets, "cand.example.test")
		if !ok || got.MissedRuns != 1 || slices.Contains(r.Changes.RemovedAssets, "cand.example.test") ||
			slices.ContainsFunc(r.Changes.PendingRemoval, func(p PendingRemoval) bool { return p.Asset == "cand.example.test" }) {
			t.Errorf("%s: candidate %+v (kept %v), removed %v, pending %v", name, got, ok, r.Changes.RemovedAssets, r.Changes.PendingRemoval)
		}
		if !slices.Contains(r.Changes.PendingRemoval, PendingRemoval{Asset: "gone.example.test", MissedRuns: 1}) {
			t.Errorf("%s: the verified asset is no longer decided on its own evidence: %v", name, r.Changes.PendingRemoval)
		}
	}
	// Without the flag the legacy rule counts the miss (the counter-example).
	r := Diff(base, Snapshot{}, DiffOptions{Complete: true, Now: t1})
	if !slices.Contains(r.Changes.RemovedAssets, "cand.example.test") {
		t.Errorf("without CandidatesUnknown: removed %v, want the candidate", r.Changes.RemovedAssets)
	}
}

// A baseline candidate the run did not record earns no coverage credit from its dns_resolve entry (ADR 0022 C7, owner
// decision on #386 of 2026-12-23): an ok or observed entry neither resets its MissedRuns (it does not prove the
// candidate present) nor counts a miss (a resolving name is not evidence of absence); it is carried unchanged and
// listed as unverified. A verified asset with the same entry is a positive observation, as before. No entry or a
// failed lookup carries it unchanged, as for any fact. An empty lookup (NXDOMAIN) in a complete run is a negative DNS
// result, not qualifying evidence of a candidate's removal (owner decision Q-B on #386 of 2026-12-23; this case counted
// a miss before): carried unchanged, a third-party candidate included, with reason candidate_dns_empty. For a verified
// asset it is still qualifying negative evidence: one miss.
func TestDiffCandidateDNSResolveEarnsNoCoverageCredit(t *testing.T) {
	const host = "cand.example.test"
	cases := []struct {
		name     string
		owned    bool
		third    bool              // ThirdParty
		partial  bool              // the run is not complete
		attempts []CoverageOutcome // dns_resolve attempts on host, in order; none: no entry
		missed   int               // MissedRuns of the returned asset
		pending  bool              // listed in PendingRemoval
		reason   string            // its Unverified reason, "" when not listed
	}{
		{name: "candidate, dns ok", attempts: []CoverageOutcome{CoverageOK}, missed: 2, reason: AbsenceReasonCandidateNoCredit},
		{name: "candidate, dns observed then failed", attempts: []CoverageOutcome{CoverageOK, CoverageFailed}, missed: 2, reason: AbsenceReasonCandidateNoCredit},
		{name: "candidate, no dns entry", missed: 2, reason: AbsenceReasonNoEntry},
		{name: "candidate, dns failed", attempts: []CoverageOutcome{CoverageFailed}, missed: 2, reason: AbsenceReasonFailed},
		{name: "candidate, dns empty (Q-B: no miss)", attempts: []CoverageOutcome{CoverageEmpty}, missed: 2, reason: AbsenceReasonCandidateDNSEmpty},
		{name: "third-party candidate, dns empty (Q-B: not dropped)", third: true, attempts: []CoverageOutcome{CoverageEmpty}, missed: 2, reason: AbsenceReasonCandidateDNSEmpty},
		{name: "candidate, dns empty, partial run", partial: true, attempts: []CoverageOutcome{CoverageEmpty}, missed: 2, reason: AbsenceReasonRunIncomplete},
		{name: "owned, dns ok (positive observation, unchanged)", owned: true, attempts: []CoverageOutcome{CoverageOK}, missed: 0},
		{name: "owned, dns observed then failed (unchanged)", owned: true, attempts: []CoverageOutcome{CoverageOK, CoverageFailed}, missed: 0},
		{name: "owned, dns empty (qualifying miss, unchanged)", owned: true, attempts: []CoverageOutcome{CoverageEmpty}, missed: 3, pending: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := candidate(host)
			if c.owned {
				b = asset(host)
			}
			b.MissedRuns = 2 // non-zero, so a reset is visible
			b.ThirdParty = c.third
			var m CoverageManifest
			for _, o := range c.attempts {
				mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: host, Outcome: o})
			}
			opts := covOpts(&m)
			opts.Complete = !c.partial
			opts.RemovalAfterRuns = 5 // above every count here: a miss is pending, never a removal
			r := Diff(Snapshot{Assets: []Asset{b}}, Snapshot{}, opts)
			got, ok := findAsset(t, r.Assets, host)
			if !ok || got.MissedRuns != c.missed {
				t.Errorf("asset %+v (kept %v), want kept with missed_runs %d", got, ok, c.missed)
			}
			if slices.Contains(r.Changes.RemovedAssets, host) {
				t.Errorf("removed %v", r.Changes.RemovedAssets)
			}
			if pending := slices.ContainsFunc(r.Changes.PendingRemoval, func(p PendingRemoval) bool { return p.Asset == host }); pending != c.pending {
				t.Errorf("pending removal %v, want listed %v", r.Changes.PendingRemoval, c.pending)
			}
			var reasons []string
			for _, u := range r.Unverified {
				if u.Kind == FactAsset && u.Asset == host {
					reasons = append(reasons, u.Reason)
					if u.MissedRuns != 2 {
						t.Errorf("unverified %+v: missed_runs %d, want the unchanged 2", u, u.MissedRuns)
					}
				}
			}
			if want := []string{c.reason}; c.reason == "" && len(reasons) != 0 || c.reason != "" && !slices.Equal(reasons, want) {
				t.Errorf("unverified reasons %v, want %q", reasons, c.reason)
			}
		})
	}
}

// A candidate missing from a run's candidate set because the set was truncated or the record was not complete
// (truncated, refused, unstorable entries or no record: DiffOptions.CandidatesUnknown, which the server sets for each,
// truncation by owner decision Q-A on #386 of 2026-12-23) is unknown, not absent, also when its dns_resolve entry is ok:
// no miss, no removal, no reset. Selection keeps every baseline reference before the cap applies
// (TestSelectCandidatesIsDeterministicAndKeepsBaselineReferences), so the baseline candidate a truncated run recorded is
// present in the run and not a miss either.
func TestDiffTruncatedOrUnknownCandidatesAreNeverAFalseMiss(t *testing.T) {
	ref, other := "ref.example.test", "zz-other.example.test"
	refBase := candidate(ref)
	refBase.MissedRuns = 2
	cur := []Asset{candidate("aa-new.example.test"), candidate(ref), candidate(other)}
	sel := SelectCandidates(1, cur, []Asset{refBase}, 2)
	if sel.Refused || sel.Truncated != 1 || !slices.Contains(selectedHosts(sel), ref) {
		t.Fatalf("selection %+v: want the baseline reference kept and one candidate truncated", sel)
	}

	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: ref, Outcome: CoverageOK})
	for name, opts := range map[string]DiffOptions{
		"legacy, truncated":   {Complete: true, Now: t1},
		"coverage, truncated": covOpts(&m),
	} {
		r := Diff(Snapshot{Assets: []Asset{refBase}}, Snapshot{Assets: sel.Selected}, opts)
		if got, ok := findAsset(t, r.Assets, ref); !ok || got.MissedRuns != 0 ||
			slices.Contains(r.Changes.RemovedAssets, ref) || slices.ContainsFunc(r.Changes.PendingRemoval, func(p PendingRemoval) bool { return p.Asset == ref }) {
			t.Errorf("%s: the recorded baseline candidate %+v (kept %v), removed %v, pending %v", name, got, ok, r.Changes.RemovedAssets, r.Changes.PendingRemoval)
		}
	}

	unknown := covOpts(&m)
	unknown.CandidatesUnknown = true
	for name, opts := range map[string]DiffOptions{
		"legacy, unknown":   {Complete: true, Now: t1, CandidatesUnknown: true},
		"coverage, unknown": unknown,
	} {
		r := Diff(Snapshot{Assets: []Asset{refBase}}, Snapshot{}, opts)
		if got, ok := findAsset(t, r.Assets, ref); !ok || got.MissedRuns != 2 ||
			slices.Contains(r.Changes.RemovedAssets, ref) || slices.ContainsFunc(r.Changes.PendingRemoval, func(p PendingRemoval) bool { return p.Asset == ref }) {
			t.Errorf("%s: the unknown baseline candidate %+v (kept %v), removed %v, pending %v", name, got, ok, r.Changes.RemovedAssets, r.Changes.PendingRemoval)
		}
	}
}

// A candidate never reaches removal on DNS alone (owner decision Q-B on #386 of 2026-12-23): one run short of the
// threshold, an empty dns_resolve in a complete run leaves it with its counter, while a verified asset with the same
// entry and counter is removed.
func TestDiffCandidateNXDOMAINNeverRemoves(t *testing.T) {
	c, owned := candidate("cand.example.test"), asset("gone.example.test")
	c.MissedRuns, owned.MissedRuns = 1, 1
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "cand.example.test", Outcome: CoverageEmpty})
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "gone.example.test", Outcome: CoverageEmpty})
	opts := covOpts(&m)
	opts.RemovalAfterRuns = 2
	r := Diff(Snapshot{Assets: []Asset{c, owned}}, Snapshot{}, opts)
	if got, ok := findAsset(t, r.Assets, "cand.example.test"); !ok || got.MissedRuns != 1 || slices.Contains(r.Changes.RemovedAssets, "cand.example.test") {
		t.Errorf("candidate %+v (kept %v), removed %v: want kept with missed_runs 1", got, ok, r.Changes.RemovedAssets)
	}
	if !slices.Equal(r.Changes.RemovedAssets, []string{"gone.example.test"}) {
		t.Errorf("removed %v, want the verified asset only", r.Changes.RemovedAssets)
	}
}
