package asm

import (
	"sort"
)

// Unverified candidates and values that are not retained (ADR 0022 section 2.4, "C7 bounds and non-retained values",
// #386, owner decision of 2026-12-22).
//
// A candidate is an asset the guard did not prove owned (Ownership unverified). The durable model keeps it as
// unverified metadata only, bounded per run and per schedule; a candidate is never evidence of presence, removal,
// resolution, coverage or scope, and never planned for a probe.

// Bounds of the durable candidate records. Fixed counts: a schedule's retention_runs does not change them.
const (
	// MaxCandidatesPerRun is the most candidate records one run stores.
	MaxCandidatesPerRun = 2000
	// MaxCandidateObservationsPerSchedule is the most candidate observations a schedule retains.
	MaxCandidateObservationsPerSchedule = 20000
	// MaxCandidateAssetsPerSchedule is the most candidate assets a schedule retains.
	MaxCandidateAssetsPerSchedule = 20000
	// MaxCandidatesInAssetsArtifact is the most unverified candidates one assets.json carries (owner decision Q-C,
	// variant B, on #386 of 2026-12-24). Diff drops the oldest beyond it (capCandidates). Unlike
	// MaxCandidateAssetsPerSchedule, which bounds the durable candidate tables, it bounds the artifact.
	MaxCandidatesInAssetsArtifact = 20000
)

// Asset.NotRetained values: the assets.json fields the durable model never stores. Diff treats a marked field as
// unknown, never as a change.
const (
	NotRetainedVersion = "ports[].version"
	NotRetainedIssuer  = "tls.issuer"
	// NotRetainedHTTPStatus marks an http.status the durable model does not hold: a historical http observation that
	// followed a redirect and has no final_status (owner decision D1 on #386). Never fabricated from the root status.
	NotRetainedHTTPStatus = "http.status"
)

// CandidateSelection is the deterministic choice of the candidates one run stores.
type CandidateSelection struct {
	// Selected are the candidates to store, in selection order, at most the cap.
	Selected []Asset
	// Offered is the number of distinct candidates of the run (by asset key, Unstorable included).
	Offered int
	// Truncated is the number of storable candidates the cap left out (all of them when Refused).
	Truncated int
	// Unstorable is the number of candidates without an asset key: never selected.
	Unstorable int
	// Refused: the candidates the baseline references do not fit under the cap on their own, so none is selected
	// rather than drop a baseline reference.
	Refused bool
}

// Complete reports whether every candidate of the run was selected.
func (s CandidateSelection) Complete() bool {
	return !s.Refused && s.Truncated == 0 && s.Unstorable == 0
}

// SelectCandidates chooses, from the current run's assets, the candidates (Ownership other than owned) to store, at
// most max. The order never depends on the input order: the candidates whose key the baseline has first, then the
// others, each group by asset key (AssetKey of the schedule) in byte order. A later duplicate of a key is the same
// candidate. When the baseline's references alone exceed max (max below 1 included), nothing is selected and the
// selection is Refused.
func SelectCandidates(scheduleID int64, current, baseline []Asset, max int) CandidateSelection {
	type cand struct {
		key string
		ref bool
		a   Asset
	}
	inBase := map[string]bool{}
	for _, b := range baseline {
		inBase[b.Key()] = true
	}
	seen := map[string]bool{}
	var out CandidateSelection
	var cs []cand
	for _, a := range current {
		if a.Ownership == OwnershipOwned || seen[a.Key()] {
			continue
		}
		seen[a.Key()] = true
		out.Offered++
		k, err := AssetKey(scheduleID, a.Host)
		if err != nil {
			out.Unstorable++
			continue
		}
		cs = append(cs, cand{key: k, ref: inBase[a.Key()], a: a})
	}
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].ref != cs[j].ref {
			return cs[i].ref
		}
		return cs[i].key < cs[j].key
	})
	refs := 0
	for _, c := range cs {
		if c.ref {
			refs++
		}
	}
	if len(cs) > 0 && (refs > max || max < 1) {
		out.Refused, out.Truncated = true, len(cs)
		return out
	}
	for i, c := range cs {
		if i >= max {
			out.Truncated = len(cs) - max
			break
		}
		out.Selected = append(out.Selected, c.a)
	}
	return out
}

// capCandidates keeps at most max unverified candidates (Ownership exactly OwnershipUnverified) in assets, dropping
// the oldest first: by LastSeen ascending (a zero LastSeen is the oldest), ties by Asset.Key ascending, so the result
// never depends on the input order. Every other asset (owned, or with any other Ownership) is kept and never counted.
// The kept assets stay in their input order. It returns the kept assets and the number dropped.
//
// Dropping is retention, not an observation (owner decision Q-C on #386): the caller reports no removal, no pending
// removal, no finding resolution, no coverage and no scope change for a dropped candidate. A dropped candidate seen
// again later is a candidate seen for the first time, which produces no change either (Diff never reports an
// unverified candidate in new_assets).
func capCandidates(assets []Asset, max int) ([]Asset, int) {
	if max < 0 {
		max = 0
	}
	var cands []int
	for i, a := range assets {
		if a.Ownership == OwnershipUnverified {
			cands = append(cands, i)
		}
	}
	if len(cands) <= max {
		return assets, 0
	}
	sort.Slice(cands, func(i, j int) bool {
		a, b := assets[cands[i]], assets[cands[j]]
		if !a.LastSeen.Equal(b.LastSeen) {
			return a.LastSeen.Before(b.LastSeen)
		}
		return a.Key() < b.Key()
	})
	drop := make(map[int]bool, len(cands)-max)
	for _, i := range cands[:len(cands)-max] {
		drop[i] = true
	}
	kept := make([]Asset, 0, len(assets)-len(drop))
	for i, a := range assets {
		if !drop[i] {
			kept = append(kept, a)
		}
	}
	return kept, len(drop)
}
