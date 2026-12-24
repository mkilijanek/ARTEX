package asm

import (
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"testing"
	"time"
)

// Owner decision Q-C, variant B, on #386 of 2026-12-24 (ADR 0022 C7): an unverified candidate never produces a
// new_assets event, and assets.json carries at most MaxCandidatesInAssetsArtifact candidates, the least recently seen
// dropped first, as retention only. Synthetic data only: example.test, 192.0.2.0/24, 203.0.113.0/24.

// diffModes are the rule versions every Q-C rule holds under: the legacy rule (complete and partial) and coverage
// version 1 with an empty manifest (no fact qualifies, so nothing is removed or resolved).
func diffModes() []struct {
	name string
	opts func() DiffOptions
} {
	return []struct {
		name string
		opts func() DiffOptions
	}{
		{"legacy complete", func() DiffOptions { return DiffOptions{Complete: true, Now: t1} }},
		{"legacy partial", func() DiffOptions { return DiffOptions{Complete: false, Now: t1} }},
		{"coverage v1", func() DiffOptions { return covOpts(&CoverageManifest{}) }},
	}
}

// candidateSeen is a candidate last seen at time at.
func candidateSeen(host string, at time.Time) Asset {
	a := candidate(host)
	a.FirstSeen, a.LastSeen = at, at
	return a
}

func TestMaxCandidatesInAssetsArtifactIsTheOwnerValue(t *testing.T) {
	if MaxCandidatesInAssetsArtifact != 20000 {
		t.Errorf("MaxCandidatesInAssetsArtifact %d, want 20000 (Q-C)", MaxCandidatesInAssetsArtifact)
	}
}

// A candidate seen for the first time is stored in assets.json but is not a new asset; an owned asset seen for the
// first time is, as before. A key with no baseline entry that is first seen as owned (a candidate dropped by the cap
// that later qualifies included) is a new asset.
func TestDiffCandidateIsNeverANewAsset(t *testing.T) {
	ext := candidate("cdn.example.test")
	ext.ExternalHosting = true
	third := candidate("ns1.provider.test")
	third.ThirdParty = true
	cur := Snapshot{Assets: []Asset{candidate("cand.example.test"), ext, third, asset("owned.example.test"), asset("192.0.2.7")}}
	for _, m := range diffModes() {
		for _, base := range []Snapshot{{}, {Assets: []Asset{asset("other.example.test")}}} {
			t.Run(fmt.Sprintf("%s, baseline %d", m.name, len(base.Assets)), func(t *testing.T) {
				r := Diff(base, cur, m.opts())
				if want := []string{"192.0.2.7", "owned.example.test"}; !slices.Equal(r.Changes.NewAssets, want) {
					t.Errorf("new assets %v, want %v", r.Changes.NewAssets, want)
				}
				for _, k := range []string{"cand.example.test", "cdn.example.test", "ns1.provider.test"} {
					if a, ok := findAsset(t, r.Assets, k); !ok || a.Ownership != OwnershipUnverified || !a.FirstSeen.Equal(t0) {
						t.Errorf("candidate %s: %+v (kept %v), want stored as unverified with its first_seen", k, a, ok)
					}
				}
			})
		}
	}
}

// Owner decision on #386 of 2026-12-24 (option 1 of the PR #611 question): a baseline candidate that the run observes
// as owned is an ownership change (unverified to owned) only, not a new asset, and keeps its first_seen.
func TestDiffCandidateBecomingOwnedIsAnOwnershipChange(t *testing.T) {
	base := Snapshot{Assets: []Asset{candidate("x.example.test")}}
	owned := asset("x.example.test")
	owned.FirstSeen, owned.LastSeen = time.Time{}, time.Time{}
	for _, m := range diffModes() {
		t.Run(m.name, func(t *testing.T) {
			r := Diff(base, Snapshot{Assets: []Asset{owned}}, m.opts())
			if len(r.Changes.NewAssets) != 0 {
				t.Errorf("new assets %v, want none", r.Changes.NewAssets)
			}
			want := []OwnershipChange{{Asset: "x.example.test", From: OwnershipUnverified, To: OwnershipOwned}}
			if !reflect.DeepEqual(r.Changes.OwnershipChanges, want) {
				t.Errorf("ownership changes %+v, want %+v", r.Changes.OwnershipChanges, want)
			}
			if a, _ := findAsset(t, r.Assets, "x.example.test"); !a.FirstSeen.Equal(t0) {
				t.Errorf("first_seen %v, want the candidate's %v", a.FirstSeen, t0)
			}
		})
	}
}

// A key that flips unverified -> owned -> unverified -> owned over consecutive runs, staying in the baseline, is exactly
// one ownership change per flip, never a new asset, and keeps the first_seen of its first discovery as a candidate.
func TestDiffOwnershipFlapIsOnlyOwnershipChanges(t *testing.T) {
	const host = "flap.example.test"
	steps := []string{OwnershipOwned, OwnershipUnverified, OwnershipOwned}
	for _, m := range diffModes() {
		t.Run(m.name, func(t *testing.T) {
			base := Snapshot{Assets: []Asset{candidate(host)}} // first discovered as a candidate at t0
			from := OwnershipUnverified
			for i, own := range steps {
				opts := m.opts()
				opts.Now = t1.Add(time.Duration(i) * 24 * time.Hour)
				cur := Asset{Host: host, IPs: []string{"192.0.2.200"}, Ownership: own}
				r := Diff(base, Snapshot{Assets: []Asset{cur}}, opts)
				want := []OwnershipChange{{Asset: host, From: from, To: own}}
				if !reflect.DeepEqual(r.Changes.OwnershipChanges, want) || len(r.Changes.NewAssets) != 0 || changeCount(r.Changes) != 1 {
					t.Fatalf("run %d (%s -> %s): ownership changes %+v, new assets %v, %d changes; want exactly %+v",
						i+1, from, own, r.Changes.OwnershipChanges, r.Changes.NewAssets, changeCount(r.Changes), want)
				}
				a, ok := findAsset(t, r.Assets, host)
				if !ok || !a.FirstSeen.Equal(t0) || a.Ownership != own {
					t.Fatalf("run %d: asset %+v (kept %v), want ownership %s and first_seen %v", i+1, a, ok, own, t0)
				}
				base, from = Snapshot{Assets: r.Assets}, own
			}
		})
	}
}

func keysOf(as []Asset) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.Key())
	}
	return out
}

// The cap keeps at most max candidates: the least recently seen go first (a zero last_seen is the oldest), ties by
// asset key ascending. Owned assets are never dropped and never counted, and neither is an asset with an empty
// ownership. The kept assets keep their order.
func TestCapCandidatesDropsTheLeastRecentlySeenFirst(t *testing.T) {
	old := asset("old-owned.example.test")
	old.LastSeen = time.Time{} // older than every candidate: still never dropped
	blank := candidateSeen("blank.example.test", time.Time{})
	blank.Ownership = ""
	in := []Asset{
		candidateSeen("c.example.test", t1),
		old,
		candidateSeen("b.example.test", t0),
		candidateSeen("zero.example.test", time.Time{}),
		blank,
		candidateSeen("a.example.test", t0),
		asset("new-owned.example.test"),
		candidateSeen("d.example.test", t1.Add(time.Hour)),
	}
	cases := []struct {
		max     int
		dropped int
		kept    []string
	}{
		{5, 0, keysOf(in)},
		{4, 1, []string{"c.example.test", "old-owned.example.test", "b.example.test", "blank.example.test", "a.example.test", "new-owned.example.test", "d.example.test"}},
		{3, 2, []string{"c.example.test", "old-owned.example.test", "b.example.test", "blank.example.test", "new-owned.example.test", "d.example.test"}},
		{2, 3, []string{"c.example.test", "old-owned.example.test", "blank.example.test", "new-owned.example.test", "d.example.test"}},
		{0, 5, []string{"old-owned.example.test", "blank.example.test", "new-owned.example.test"}},
	}
	for _, c := range cases {
		got, dropped := capCandidates(slices.Clone(in), c.max)
		if dropped != c.dropped || !slices.Equal(keysOf(got), c.kept) {
			t.Errorf("max %d: dropped %d, kept %v; want %d, %v", c.max, dropped, keysOf(got), c.dropped, c.kept)
		}
	}
}

// Ties of last_seen are broken by asset key, so the survivors never depend on the input order.
func TestCapCandidatesTiesAreDeterministic(t *testing.T) {
	var in []Asset
	for i := range 40 {
		at := t0
		if i%4 == 0 {
			at = t1 // ten newer candidates, then thirty tied at t0
		}
		in = append(in, candidateSeen(fmt.Sprintf("h%02d.example.test", i), at))
	}
	in = append(in, asset("owned.example.test"))
	// max 25: the ten newer ones stay, and of the thirty tied the fifteen with the greatest keys.
	var newer, tied []string
	for i := range 40 {
		if k := fmt.Sprintf("h%02d.example.test", i); i%4 == 0 {
			newer = append(newer, k)
		} else {
			tied = append(tied, k)
		}
	}
	want := append(append(newer, tied[15:]...), "owned.example.test")
	slices.Sort(want)
	rng := rand.New(rand.NewSource(386))
	for p := range 50 {
		perm := slices.Clone(in)
		rng.Shuffle(len(perm), func(i, j int) { perm[i], perm[j] = perm[j], perm[i] })
		got, dropped := capCandidates(perm, 25)
		k := keysOf(got)
		slices.Sort(k)
		if dropped != 15 || !slices.Equal(k, want) {
			t.Fatalf("permutation %d: dropped %d, kept %v; want 15, %v", p, dropped, k, want)
		}
	}
}

// At the owner's bound: 20,000 candidates are all kept, 20,001 drop the least recently seen one; owned assets are
// neither dropped nor counted, under every rule version.
func TestDiffCandidateCapAtTheOwnerBound(t *testing.T) {
	build := func(n int) []Asset {
		as := make([]Asset, 0, n+3)
		for i := range n {
			as = append(as, candidateSeen(fmt.Sprintf("c%05d.example.test", i), t0.Add(time.Duration(n-i)*time.Second)))
		}
		for i := range 3 {
			o := asset(fmt.Sprintf("o%d.example.test", i))
			o.LastSeen = time.Time{}
			as = append(as, o)
		}
		return as
	}
	for _, m := range diffModes() {
		t.Run(m.name, func(t *testing.T) {
			// Partial-run and coverage mode carry the baseline candidates the run lacks; the run observes nothing.
			for _, n := range []int{MaxCandidatesInAssetsArtifact, MaxCandidatesInAssetsArtifact + 1} {
				opts := m.opts()
				opts.CandidatesUnknown = true // the legacy complete run carries its baseline candidates too
				r := Diff(Snapshot{Assets: build(n)}, Snapshot{}, opts)
				want := n - MaxCandidatesInAssetsArtifact
				if r.CandidatesDropped != want {
					t.Fatalf("%d candidates: dropped %d, want %d", n, r.CandidatesDropped, want)
				}
				owned, cands := 0, 0
				for _, a := range r.Assets {
					if a.Ownership == OwnershipOwned {
						owned++
					} else {
						cands++
					}
				}
				if owned != 3 || cands != MaxCandidatesInAssetsArtifact {
					t.Fatalf("%d candidates: kept %d owned and %d candidates, want 3 and %d", n, owned, cands, MaxCandidatesInAssetsArtifact)
				}
				// The oldest candidate is the last built one (c<n-1>).
				_, kept := findAsset(t, r.Assets, fmt.Sprintf("c%05d.example.test", n-1))
				if kept != (want == 0) {
					t.Fatalf("%d candidates: the least recently seen kept %v", n, kept)
				}
			}
		})
	}
}

// capFixture is a baseline over a small cap with owned assets, candidates, findings and ports, and a current run
// that observes some of each, so that a diff exercises new, removed, pending, ownership, port and finding changes.
func capFixture() (Snapshot, Snapshot) {
	var base Snapshot
	for i := range 8 {
		base.Assets = append(base.Assets, candidateSeen(fmt.Sprintf("old%d.example.test", i), t0.Add(time.Duration(i)*time.Hour)))
	}
	gone := asset("gone.example.test", port(25, "smtp", ""))
	gone.MissedRuns = 1
	flip := asset("flip.example.test")
	base.Assets = append(base.Assets, asset("www.example.test", port(22, "ssh", "8.0"), port(443, "https", "")), gone, flip,
		candidate("promoted.example.test"))
	base.Findings = []Finding{finding("f-keep", "www.example.test", SeverityHigh), finding("f-gone", "gone.example.test", SeverityMedium)}

	flipNow := asset("flip.example.test")
	flipNow.Ownership = OwnershipUnverified
	cur := Snapshot{
		Assets: []Asset{
			asset("www.example.test", port(22, "ssh", "9.0"), port(8443, "https", "")),
			asset("fresh.example.test"),
			asset("promoted.example.test"),
			flipNow,
			candidateSeen("old3.example.test", t1), // re-sighted: newest now
			candidateSeen("brand-new.example.test", t1),
		},
		Findings: []Finding{finding("f-keep", "www.example.test", SeverityHigh), finding("f-new", "fresh.example.test", SeverityLow)},
	}
	return base, cur
}

// The cap is retention only: a capped diff has exactly the Changes, Findings and Unverified of the uncapped one, and
// the same assets except the dropped candidates: dropping adds no removal, pending removal or resolution. (Under the
// legacy rule a complete run still counts a miss for a baseline candidate it lacks, as before Q-C, so the uncapped
// diff can list one in pending_removal; the capped one lists it the same way.)
func TestDiffCandidateCapChangesNothingButTheInventory(t *testing.T) {
	base, cur := capFixture()
	for _, m := range diffModes() {
		for _, unknown := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, candidates unknown %v", m.name, unknown), func(t *testing.T) {
				opts := m.opts()
				opts.CandidatesUnknown = unknown
				free := diff(base, cur, opts, -1)
				for _, max := range []int{0, 1, 3, 6, 9, 50} {
					capped := diff(base, cur, opts, max)
					if !reflect.DeepEqual(capped.Changes, free.Changes) {
						t.Errorf("max %d: changes\n got %+v\nwant %+v", max, capped.Changes, free.Changes)
					}
					if !reflect.DeepEqual(capped.Findings, free.Findings) || !reflect.DeepEqual(capped.Unverified, free.Unverified) ||
						capped.CoverageError != free.CoverageError {
						t.Errorf("max %d: findings, unverified or coverage error differ", max)
					}
					var dropped []string
					var rest []Asset
					for _, a := range free.Assets {
						if slices.ContainsFunc(capped.Assets, func(c Asset) bool { return c.Key() == a.Key() }) {
							rest = append(rest, a)
							continue
						}
						if a.Ownership != OwnershipUnverified {
							t.Errorf("max %d: dropped %s with ownership %q", max, a.Key(), a.Ownership)
						}
						dropped = append(dropped, a.Key())
					}
					if !reflect.DeepEqual(rest, capped.Assets) || len(dropped) != capped.CandidatesDropped {
						t.Errorf("max %d: kept %v, dropped %v (counted %d)", max, keysOf(capped.Assets), dropped, capped.CandidatesDropped)
					}
				}
				if free.CandidatesDropped != 0 {
					t.Errorf("uncapped diff dropped %d", free.CandidatesDropped)
				}
			})
		}
	}
}

// A candidate dropped by the cap and seen again later is a candidate seen for the first time: no change at all.
func TestDiffResightedDroppedCandidateIsNoChange(t *testing.T) {
	const max = 3
	var base Snapshot
	for i := range 4 {
		base.Assets = append(base.Assets, candidateSeen(fmt.Sprintf("c%d.example.test", i), t0.Add(time.Duration(i)*time.Hour)))
	}
	base.Assets = append(base.Assets, asset("www.example.test"))
	for _, m := range diffModes() {
		t.Run(m.name, func(t *testing.T) {
			opts := m.opts()
			opts.CandidatesUnknown = true // a run whose candidate set is not known: its baseline candidates are carried
			www := asset("www.example.test")
			r1 := diff(base, Snapshot{Assets: []Asset{www}}, opts, max)
			if r1.CandidatesDropped != 1 {
				t.Fatalf("first run dropped %d, want 1", r1.CandidatesDropped)
			}
			if _, ok := findAsset(t, r1.Assets, "c0.example.test"); ok {
				t.Fatal("c0, the least recently seen, was kept")
			}
			// The next run sees c0 again, as the only candidate it records.
			r2 := diff(Snapshot{Assets: r1.Assets}, Snapshot{Assets: []Asset{www, candidate("c0.example.test")}}, opts, max)
			if n := changeCount(r2.Changes); n != 0 {
				t.Errorf("re-sighted dropped candidate: %d changes %+v, want none", n, r2.Changes)
			}
			if _, ok := findAsset(t, r2.Assets, "c0.example.test"); !ok {
				t.Error("re-sighted candidate not stored")
			}
		})
	}
}

// changeCount is the number of entries in the change lists of changes.json (not Unverified: a carried fact).
func changeCount(c Changes) int {
	return len(c.NewAssets) + len(c.RemovedAssets) + len(c.PendingRemoval) + len(c.OwnershipChanges) + len(c.OpenedPorts) +
		len(c.ClosedPorts) + len(c.VersionChanges) + len(c.CertificateChanges) + len(c.NewFindings) + len(c.ResolvedFindings) +
		len(c.PendingResolution)
}
