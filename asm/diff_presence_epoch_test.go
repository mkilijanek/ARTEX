package asm

import (
	"slices"
	"testing"
	"time"
)

// Presence epoch (owner decision on #386 of 2026-12-25, ADR 0022 "Presence epoch and first_seen"): in assets.json,
// first_seen is the start of the asset's current presence epoch. Only a genuine removal (the asset reached
// RemovalAfterRuns qualifying misses and is in removed_assets) ends an epoch; an asset that returns after it starts a
// new one at the returning run's observation. A pending miss, a partial run, a listing, a failed or timed-out
// observation, a missing coverage manifest or an unknown candidate set never resets it. The tests feed the current
// run with the first_seen the projection gives a run's asset (its earliest observed_at in the run), so a reset would
// show as that value.

var (
	epochStart = time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC) // the baseline's presence epoch
	epochT2    = time.Date(2026, 12, 15, 22, 0, 0, 0, time.UTC)
	epochT3    = time.Date(2026, 12, 22, 22, 0, 0, 0, time.UTC)
)

// epochSeen is asset host as a run observes it: first_seen and last_seen are the run's observation time at.
func epochSeen(a Asset, at time.Time) Asset {
	a.FirstSeen, a.LastSeen, a.MissedRuns = at, at, 0
	return a
}

func epochManifest(t *testing.T, target string, o CoverageOutcome) *CoverageManifest {
	t.Helper()
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: target, Outcome: o})
	return &m
}

// A run that does not genuinely remove the asset carries it with its epoch, and the asset observed again in the
// next complete run keeps that epoch: it is not new and its first_seen is not the returning run's time.
func TestDiffPresenceEpochIsNotResetWithoutAGenuineRemoval(t *testing.T) {
	host := asset("www.example.test")
	host.FirstSeen = epochStart
	lit := Asset{Host: "192.0.2.10", IPs: []string{"192.0.2.10"}, Ownership: OwnershipOwned, FirstSeen: epochStart, LastSeen: t0}
	cand := candidate("cand.example.test")
	cand.FirstSeen = epochStart
	other := asset("api.example.test")

	for _, tc := range []struct {
		name string
		a    Asset
		opts func(t *testing.T) DiffOptions
	}{
		{"legacy complete, pending removal (N=2, one miss)", host, func(*testing.T) DiffOptions {
			return DiffOptions{Complete: true, RemovalAfterRuns: 2, Now: t1}
		}},
		{"legacy partial run", host, func(*testing.T) DiffOptions {
			return DiffOptions{Complete: false, RemovalAfterRuns: 1, Now: t1}
		}},
		{"legacy complete, owned IP literal only listed", lit, func(*testing.T) DiffOptions {
			return DiffOptions{Complete: true, RemovalAfterRuns: 1, Now: t1, Listed: []string{lit.Key()}}
		}},
		{"coverage, dns_resolve failed", host, func(t *testing.T) DiffOptions {
			o := covOpts(epochManifest(t, host.Key(), CoverageFailed))
			o.RemovalAfterRuns = 1
			return o
		}},
		{"coverage, dns_resolve timeout", host, func(t *testing.T) DiffOptions {
			o := covOpts(epochManifest(t, host.Key(), CoverageTimeout))
			o.RemovalAfterRuns = 1
			return o
		}},
		{"coverage, dns_resolve partial", host, func(t *testing.T) DiffOptions {
			o := covOpts(epochManifest(t, host.Key(), CoveragePartial))
			o.RemovalAfterRuns = 1
			return o
		}},
		{"coverage, no entry for the asset", host, func(*testing.T) DiffOptions {
			o := covOpts(&CoverageManifest{})
			o.RemovalAfterRuns = 1
			return o
		}},
		{"coverage, empty dns_resolve in a partial run", host, func(t *testing.T) DiffOptions {
			o := covOpts(epochManifest(t, host.Key(), CoverageEmpty))
			o.Complete, o.RemovalAfterRuns = false, 1
			return o
		}},
		{"coverage version with no manifest (fail closed)", host, func(*testing.T) DiffOptions {
			o := covOpts(nil)
			o.RemovalAfterRuns = 1
			return o
		}},
		{"legacy complete, candidate set unknown", cand, func(*testing.T) DiffOptions {
			return DiffOptions{Complete: true, RemovalAfterRuns: 1, Now: t1, CandidatesUnknown: true}
		}},
		{"coverage, candidate with an empty dns_resolve", cand, func(t *testing.T) DiffOptions {
			o := covOpts(epochManifest(t, cand.Key(), CoverageEmpty))
			o.RemovalAfterRuns = 1
			return o
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := Snapshot{Assets: []Asset{tc.a, other}}
			r1 := Diff(base, Snapshot{Assets: []Asset{epochSeen(other, t1)}}, tc.opts(t))
			if slices.Contains(r1.Changes.RemovedAssets, tc.a.Key()) {
				t.Fatalf("the run removed %s: %+v", tc.a.Key(), r1.Changes)
			}
			kept, ok := findAsset(t, r1.Assets, tc.a.Key())
			if !ok || !kept.FirstSeen.Equal(epochStart) {
				t.Fatalf("carried %v with first_seen %v, want %v", ok, kept.FirstSeen, epochStart)
			}
			// The next complete run observes it again (projected first_seen: that run's observation).
			r2 := Diff(Snapshot{Assets: r1.Assets}, Snapshot{Assets: []Asset{epochSeen(tc.a, epochT2), epochSeen(other, epochT2)}},
				DiffOptions{Complete: true, RemovalAfterRuns: 1, Now: epochT2})
			back, _ := findAsset(t, r2.Assets, tc.a.Key())
			if !back.FirstSeen.Equal(epochStart) || back.MissedRuns != 0 || slices.Contains(r2.Changes.NewAssets, tc.a.Key()) {
				t.Errorf("back: first_seen %v missed_runs %d new %v, want the epoch %v, 0, not new", back.FirstSeen,
					back.MissedRuns, r2.Changes.NewAssets, epochStart)
			}
		})
	}
}

// A genuine removal ends the epoch: after RemovalAfterRuns qualifying misses (legacy complete runs, or complete runs
// with an empty dns_resolve under coverage) the asset is in removed_assets and leaves the inventory; when it returns it
// is new and its first_seen is the returning run's observation, never the old epoch and never an invented time.
func TestDiffPresenceEpochRestartsAfterAGenuineRemoval(t *testing.T) {
	host := asset("www.example.test")
	host.FirstSeen = epochStart
	other := asset("api.example.test")
	other.FirstSeen = epochStart

	for _, tc := range []struct {
		name string
		miss func(t *testing.T) DiffOptions
	}{
		{"legacy", func(*testing.T) DiffOptions { return DiffOptions{Complete: true, RemovalAfterRuns: 2, Now: t1} }},
		{"coverage, empty dns_resolve", func(t *testing.T) DiffOptions {
			o := covOpts(epochManifest(t, host.Key(), CoverageEmpty))
			o.RemovalAfterRuns = 2
			return o
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := Snapshot{Assets: []Asset{host, other}}
			cur := Snapshot{Assets: []Asset{epochSeen(other, t1)}}
			r1 := Diff(base, cur, tc.miss(t))
			if p, ok := findAsset(t, r1.Assets, host.Key()); !ok || p.MissedRuns != 1 || !p.FirstSeen.Equal(epochStart) {
				t.Fatalf("after one miss: %+v (kept %v), want pending with the epoch", p, ok)
			}
			r2 := Diff(Snapshot{Assets: r1.Assets}, cur, tc.miss(t))
			if !slices.Equal(r2.Changes.RemovedAssets, []string{host.Key()}) {
				t.Fatalf("after two misses removed %v, want %s", r2.Changes.RemovedAssets, host.Key())
			}
			if _, ok := findAsset(t, r2.Assets, host.Key()); ok {
				t.Fatal("a removed asset stays in the inventory")
			}
			r3 := Diff(Snapshot{Assets: r2.Assets}, Snapshot{Assets: []Asset{epochSeen(host, epochT3), epochSeen(other, epochT3)}},
				DiffOptions{Complete: true, RemovalAfterRuns: 2, Now: epochT3.Add(time.Hour)})
			back, _ := findAsset(t, r3.Assets, host.Key())
			if !back.FirstSeen.Equal(epochT3) || !slices.Contains(r3.Changes.NewAssets, host.Key()) {
				t.Errorf("returned: first_seen %v new %v, want a new epoch at %v and new_assets", back.FirstSeen, r3.Changes.NewAssets, epochT3)
			}
			if o, _ := findAsset(t, r3.Assets, other.Key()); !o.FirstSeen.Equal(epochStart) {
				t.Errorf("an asset present throughout has first_seen %v, want %v", o.FirstSeen, epochStart)
			}
		})
	}
}

// Candidate-to-owned promotion (owner decision on #386 of 2026-12-24, option 1): a baseline candidate observed as
// owned is an ownership change only and keeps the candidate's first_seen, whatever first_seen the run projects.
func TestDiffPresenceEpochPromotionKeepsFirstSeen(t *testing.T) {
	cand := candidate("x.example.test")
	cand.FirstSeen = epochStart
	owned := epochSeen(asset("x.example.test"), epochT2)
	r := Diff(Snapshot{Assets: []Asset{cand}}, Snapshot{Assets: []Asset{owned}}, DiffOptions{Complete: true, Now: epochT2})
	got, _ := findAsset(t, r.Assets, "x.example.test")
	if !got.FirstSeen.Equal(epochStart) || got.Ownership != OwnershipOwned {
		t.Errorf("promoted: first_seen %v ownership %s, want %v owned", got.FirstSeen, got.Ownership, epochStart)
	}
	if len(r.Changes.NewAssets) != 0 || len(r.Changes.OwnershipChanges) != 1 {
		t.Errorf("promotion: new %v ownership changes %+v, want none and one", r.Changes.NewAssets, r.Changes.OwnershipChanges)
	}
}
