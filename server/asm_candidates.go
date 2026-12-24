package server

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Unverified candidates of a run, stored at finalize (ADR 0022 section 2.4, "C7 bounds and non-retained values", #386).
//
// The guard records a host it did not prove owned in the run's buffer as a candidate (asm_record_asset); #384 writes no
// observation for it, and assets.json keeps listing it from the buffer. asmFinalize stores the run's candidates once, in
// its transaction, as unverified metadata (db.ASMRunTx.RecordCandidates): the selection of asm.SelectCandidates under the
// per-run cap (the baseline's references first, then by asset key), with the run's notice of what it offered, recorded,
// truncated or could not store. A truncated, unstorable or refused record is in the run's counters and its summary. The
// candidate tables feed the projection only: nothing plans a probe, writes coverage or decides scope from them.

// Counters of the candidate record (asmCounters), set only when non-zero.
const (
	asmCtrCandidatesRecorded   = "candidates_recorded"
	asmCtrCandidatesTruncated  = "candidates_truncated"
	asmCtrCandidatesUnstorable = "candidates_unstorable"
	asmCtrCandidatesRefused    = "candidates_refused"
	// asmCtrCandidatesDropped counts the unverified candidates asm.Diff left out of assets.json under
	// asm.MaxCandidatesInAssetsArtifact (owner decision Q-C on #386): retention, not a removal.
	asmCtrCandidatesDropped = "candidates_dropped"
)

// asmCandidateSource is the source of a stored candidate: the tool that recorded it.
const asmCandidateSource = "asm_record_asset"

// asmCandidateMaxAddrs is the most addresses a stored candidate holds (db asmCandidateMaxAddrs).
const asmCandidateMaxAddrs = 64

func (s *Server) asmCandidateLimits() db.ASMCandidateLimits {
	if l := s.asmRT().candidates; l != nil {
		return *l
	}
	return db.DefaultASMCandidateLimits
}

// asmCandidateStorable reports whether the candidate's addresses fit the stored form (at most asmCandidateMaxAddrs
// addresses without a zone). The guard's addresses always do; anything else is counted unstorable, never cut.
func asmCandidateStorable(a asm.Asset) bool {
	if len(a.IPs) > asmCandidateMaxAddrs {
		return false
	}
	for _, s := range a.IPs {
		if ip, err := netip.ParseAddr(s); err != nil || ip.Zone() != "" {
			return false
		}
	}
	return true
}

// asmSelectCandidates is the selection of the candidates of the run's buffer cur against the baseline base under the
// per-run cap perRun: asm.SelectCandidates over the storable ones, with the unstorable ones counted. Pure.
func asmSelectCandidates(scheduleID int64, cur, base []asm.Asset, perRun int) asm.CandidateSelection {
	storable := make([]asm.Asset, 0, len(cur))
	unstorable := 0
	for _, a := range cur {
		if a.Ownership != asm.OwnershipOwned && !asmCandidateStorable(a) {
			unstorable++
			continue
		}
		storable = append(storable, a)
	}
	sel := asm.SelectCandidates(scheduleID, storable, base, perRun)
	sel.Offered += unstorable
	sel.Unstorable += unstorable
	return sel
}

// asmCandidatesTruncated reports whether the run's candidate set (the buffer cur against the baseline base) is
// truncated by the per-run cap, a refused record included. A baseline candidate's absence from such a run must not, on
// its own, count a miss (owner decision Q-A on #386 of 2026-12-23): asmFinalize diffs it with
// asm.DiffOptions.CandidatesUnknown, as a diff over the run's projection does (asmCandidatesUnknown).
func (s *Server) asmCandidatesTruncated(scheduleID int64, cur, base []asm.Asset) bool {
	return asmSelectCandidates(scheduleID, cur, base, s.asmCandidateLimits().PerRun).Truncated > 0
}

// asmWriteCandidates selects the candidates of the run's buffer cur against the baseline base and stores them with the
// run's notice in the finalize transaction t. An error leaves the transaction to roll back.
func (s *Server) asmWriteCandidates(t *db.ASMRunTx, cur, base []asm.Asset) (asm.CandidateSelection, error) {
	lim := s.asmCandidateLimits()
	sel := asmSelectCandidates(t.Run.ScheduleID, cur, base, lim.PerRun)
	rec := db.ASMCandidateRecord{Source: asmCandidateSource, Offered: sel.Offered, Truncated: sel.Truncated, Unstorable: sel.Unstorable, Refused: sel.Refused}
	for _, a := range sel.Selected {
		rec.Candidates = append(rec.Candidates, db.ASMCandidateInput{Host: a.Host, IPs: a.IPs, ThirdParty: a.ThirdParty,
			ExternalHosting: a.ExternalHosting, ObservedAt: a.FirstSeen})
	}
	if _, err := t.RecordCandidates(rec, lim); err != nil {
		return sel, fmt.Errorf("store the run's candidates: %w", err)
	}
	return sel, nil
}

// asmCandidateCounters sets the run's counters of the candidate record.
func asmCandidateCounters(c asmCounters, sel asm.CandidateSelection) {
	for k, v := range map[string]int{asmCtrCandidatesRecorded: len(sel.Selected), asmCtrCandidatesTruncated: sel.Truncated,
		asmCtrCandidatesUnstorable: sel.Unstorable} {
		if v > 0 {
			c[k] = int64(v)
		}
	}
	if sel.Refused {
		c[asmCtrCandidatesRefused] = 1
	}
}

// asmCandidatesDroppedCounter sets the run's candidates_dropped counter from its diff result, only when non-zero.
func asmCandidatesDroppedCounter(c asmCounters, r asm.Result) {
	if r.CandidatesDropped > 0 {
		c[asmCtrCandidatesDropped] = int64(r.CandidatesDropped)
	}
}

// asmSummaryCandidates writes the summary line of an incomplete candidate record and the line of the candidates the
// assets.json cap dropped; a complete record without a drop writes nothing.
func asmSummaryCandidates(b *strings.Builder, c asmCounters) {
	switch {
	case c[asmCtrCandidatesRefused] > 0:
		fmt.Fprintf(b, "- Unverified candidates: none stored, refused (the baseline references more candidates than the per-run cap); %d left out, unstorable %d\n",
			c[asmCtrCandidatesTruncated], c[asmCtrCandidatesUnstorable])
	case c[asmCtrCandidatesTruncated] > 0 || c[asmCtrCandidatesUnstorable] > 0:
		fmt.Fprintf(b, "- Unverified candidates stored: %d (truncated %d by the per-run cap, unstorable %d)\n",
			c[asmCtrCandidatesRecorded], c[asmCtrCandidatesTruncated], c[asmCtrCandidatesUnstorable])
	}
	asmSummaryCandidatesDropped(b, c)
}

// asmSummaryCandidatesDropped writes the summary line of the candidates the assets.json cap dropped, if any.
func asmSummaryCandidatesDropped(b *strings.Builder, c asmCounters) {
	if c[asmCtrCandidatesDropped] > 0 {
		fmt.Fprintf(b, "- Unverified candidates dropped from assets.json: %d (the least recently seen beyond the cap of %d; retention, not a removal)\n",
			c[asmCtrCandidatesDropped], asm.MaxCandidatesInAssetsArtifact)
	}
}
