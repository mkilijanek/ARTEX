package server

import (
	"strings"
	"testing"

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
