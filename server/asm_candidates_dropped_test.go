package server

import (
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// The candidates asm.Diff drops from assets.json under asm.MaxCandidatesInAssetsArtifact (owner decision Q-C on #386
// of 2026-12-24) are a run counter next to the other candidates_* counters and a summary line, set only when non-zero.
func TestASMCandidatesDroppedCounterAndSummary(t *testing.T) {
	c := asmCounters{}
	asmCandidatesDroppedCounter(c, asm.Result{})
	var b strings.Builder
	asmSummaryCandidates(&b, c)
	if _, ok := c[asmCtrCandidatesDropped]; ok || b.Len() != 0 {
		t.Fatalf("no drop: counters %v, summary %q; want neither", c, b.String())
	}
	if asmCtrCandidatesDropped != "candidates_dropped" {
		t.Fatalf("counter name %q", asmCtrCandidatesDropped)
	}

	asmCandidatesDroppedCounter(c, asm.Result{CandidatesDropped: 7})
	if c[asmCtrCandidatesDropped] != 7 {
		t.Fatalf("counter %v, want candidates_dropped 7", c)
	}
	want := "- Unverified candidates dropped from assets.json: 7 (the least recently seen beyond the cap of 20000; retention, not a removal)\n"
	b.Reset()
	asmSummaryCandidates(&b, c)
	if b.String() != want {
		t.Fatalf("summary %q, want %q", b.String(), want)
	}
	// Next to a truncated record: both lines.
	c[asmCtrCandidatesTruncated], c[asmCtrCandidatesRecorded] = 3, 2000
	b.Reset()
	asmSummaryCandidates(&b, c)
	if !strings.HasPrefix(b.String(), "- Unverified candidates stored: 2000 (truncated 3") || !strings.HasSuffix(b.String(), want) {
		t.Fatalf("summary %q", b.String())
	}
	// The recovered run's summary carries the line too.
	if s := asmRecoveredSummary(&db.ASMRun{ID: 1}, "s", asmRecovery{}, asm.Result{CandidatesDropped: 7}, c, true, false); !strings.Contains(s, want) {
		t.Fatalf("recovered summary %q lacks %q", s, want)
	}
}

// A baseline candidate observed as owned (owner decision on #386 of 2026-12-24, option 1 of the PR #611 question) is
// counted by the run notification as a changed asset, never as a new one; a first-seen candidate is neither.
func TestASMNotificationCountsAPromotedCandidateAsChanged(t *testing.T) {
	at := time.Date(2026, 12, 1, 22, 0, 0, 0, time.UTC)
	cand := func(h string) asm.Asset {
		return asm.Asset{Host: h, IPs: []string{"192.0.2.200"}, Ownership: asm.OwnershipUnverified, FirstSeen: at, LastSeen: at}
	}
	owned := func(h string) asm.Asset {
		return asm.Asset{Host: h, IPs: []string{"192.0.2.10"}, Ownership: asm.OwnershipOwned, FirstSeen: at, LastSeen: at}
	}
	base := asm.Snapshot{Assets: []asm.Asset{cand("promoted.example.test")}}
	cur := asm.Snapshot{Assets: []asm.Asset{owned("promoted.example.test"), cand("fresh-cand.example.test"), owned("fresh.example.test")}}
	r := asm.Diff(base, cur, asm.DiffOptions{Complete: true, Now: at.Add(time.Hour)})
	snap := asmRunSnapshot(&db.ASMRun{ID: 1, Status: db.ASMRunComplete}, &db.ASMSchedule{ID: 1, Name: "s"}, r.Changes)
	sum := snap.ASMRun
	if sum == nil || sum.NewAssets != 1 || sum.ChangedAssets != 1 || sum.ResolvedAssets != 0 {
		t.Fatalf("summary %+v (changes %+v), want 1 new (fresh), 1 changed (promoted), 0 resolved", sum, r.Changes)
	}
}
