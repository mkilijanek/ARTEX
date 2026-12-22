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
)

// Asset.NotRetained values: the assets.json fields the durable model never stores. Diff treats a marked field as
// unknown, never as a change.
const (
	NotRetainedVersion = "ports[].version"
	NotRetainedIssuer  = "tls.issuer"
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
