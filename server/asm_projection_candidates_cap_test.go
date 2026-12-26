package server

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// #611 (owner decision Q-C, variant B, and option 1 of 2026-12-24) under the producer switch (#386): the run's
// assets.json is asm.Diff over the projection, so the candidate cap, the candidates_dropped counter and the candidate
// rules must hold there, at finalize and at recovery, next to the D3-a truncation signal. Synthetic data only.

// asmCapBaseline stores a complete run with www.example.test as an unverified candidate and n further candidates, all
// last seen at seen, and returns it.
func asmCapBaseline(t *testing.T, x *asmTruncFixture, n int, seen time.Time) *db.ASMRun {
	t.Helper()
	assets := []asm.Asset{{Host: "www.example.test", IPs: []string{"192.0.2.10"}, Ownership: asm.OwnershipUnverified, FirstSeen: seen, LastSeen: seen}}
	for i := 0; i < n; i++ {
		assets = append(assets, asm.Asset{Host: fmt.Sprintf("c%05d.example.test", i), IPs: []string{"198.51.100.1"},
			Ownership: asm.OwnershipUnverified, FirstSeen: seen, LastSeen: seen})
	}
	base := legacyServerRun(t, x.s, x.sched.ID, seen.Add(-time.Hour), assets, nil)
	if _, err := x.s.m.pg.PutASMRunArtifact(context.Background(), base.ID, "findings.json", []byte("[]")); err != nil {
		t.Fatal(err)
	}
	return base
}

func asmCountUnverified(as []asm.Asset) int {
	n := 0
	for _, a := range as {
		if a.Ownership == asm.OwnershipUnverified {
			n++
		}
	}
	return n
}

// Finalize: the projection-produced assets.json keeps at most asm.MaxCandidatesInAssetsArtifact candidates (the oldest
// dropped), the run counts the drop in candidates_dropped and summary.md, no candidate is a new asset, the baseline
// candidate www observed as owned is only an ownership change, and the truncated host still reaches the diff.
func TestASMProjectionAppliesTheCandidateCap(t *testing.T) {
	x := newASMTruncFixture(t)
	extra := asm.MaxCandidatesInAssetsArtifact + 3
	asmCapBaseline(t, x, extra, x.clock.Now().Add(-7*24*time.Hour).UTC())
	x.answer(asmTruncV4(81, 120))
	x.scan(x.ctx)
	if fin := x.mustOK(x.ctx, "asm_finish_run", `{"summary":"cap"}`); fin["status"] != "complete" {
		t.Fatalf("finish: %v, want complete", fin)
	}
	run := x.reload(&db.ASMRun{ID: x.run})
	// Candidates: the baseline's extra ones plus cand.example.test, first seen in this run; www became owned.
	wantDropped := extra + 1 - asm.MaxCandidatesInAssetsArtifact
	c := parseASMCounters(run.Counters)
	if c[asmCtrCandidatesDropped] != int64(wantDropped) {
		t.Errorf("counters %v: want candidates_dropped %d", c, wantDropped)
	}
	if sum := x.artifact(run, "summary.md"); !strings.Contains(sum, fmt.Sprintf("- Unverified candidates dropped from assets.json: %d", wantDropped)) {
		t.Errorf("summary.md lacks the dropped line:\n%s", sum)
	}
	assets := asmAssetsOf(t, x.asmActive, run.ID)
	if n := asmCountUnverified(assets); n != asm.MaxCandidatesInAssetsArtifact {
		t.Errorf("assets.json holds %d candidates, want the cap %d", n, asm.MaxCandidatesInAssetsArtifact)
	}
	for _, h := range []string{"cand.example.test", "www.example.test", "big.example.test"} {
		if _, ok := asmSwitchFind(assets, h); !ok {
			t.Errorf("%s is missing from assets.json: the newest candidate and owned assets are never dropped", h)
		}
	}
	ch := asmChangesOf(t, x.asmActive, run.ID)
	for _, k := range ch.NewAssets {
		if k == "cand.example.test" || k == "www.example.test" || strings.HasPrefix(k, "c0") {
			t.Errorf("new_assets %v names a candidate or the promoted baseline candidate %s", ch.NewAssets, k)
		}
	}
	if !slices.Contains(ch.OwnershipChanges, asm.OwnershipChange{Asset: "www.example.test", From: asm.OwnershipUnverified, To: asm.OwnershipOwned}) {
		t.Errorf("ownership_changes %v, want www unverified -> owned", ch.OwnershipChanges)
	}
	if len(ch.RemovedAssets) != 0 {
		t.Errorf("removed_assets %v: a drop by the cap is retention, not a removal", ch.RemovedAssets)
	}
	if got := x.truncatedSeen(run.ID); !reflect.DeepEqual(got, [][]string{{"big.example.test"}}) {
		t.Errorf("finalize's diff got TruncatedIPs %v, want [[big.example.test]]", got)
	}
}

// Recovery: the recovered run's assets.json is Diff over the projection of what was stored, with the cap; the drop is
// counted as at finalize.
func TestASMRecoveryAppliesTheCandidateCap(t *testing.T) {
	x := newASMTruncFixture(t)
	extra := asm.MaxCandidatesInAssetsArtifact + 2
	asmCapBaseline(t, x, extra, x.clock.Now().Add(-7*24*time.Hour).UTC())
	x.answer(asmTruncV4(81, 120))
	ctx, cancel := context.WithCancel(x.ctx)
	x.mustOK(ctx, "asm_record_asset", `{"host":"big.example.test"}`)
	cancel()
	x.s.asmDropBuf(x.run)
	if ended, err := x.s.asmRecoverInterrupted(context.Background(), x.run); err != nil || !ended {
		t.Fatalf("recovery: ended=%v err=%v", ended, err)
	}
	run := x.reload(&db.ASMRun{ID: x.run})
	// www (still a baseline candidate: the run did not see it) and the extra ones are carried.
	wantDropped := extra + 1 - asm.MaxCandidatesInAssetsArtifact
	if c := parseASMCounters(run.Counters); c[asmCtrCandidatesDropped] != int64(wantDropped) {
		t.Errorf("counters %v: want candidates_dropped %d", c, wantDropped)
	}
	if n := asmCountUnverified(asmAssetsOf(t, x.asmActive, run.ID)); n != asm.MaxCandidatesInAssetsArtifact {
		t.Errorf("recovered assets.json holds %d candidates, want the cap %d", n, asm.MaxCandidatesInAssetsArtifact)
	}
	if got := x.truncatedSeen(run.ID); !reflect.DeepEqual(got, [][]string{{"big.example.test"}}) {
		t.Errorf("recovery's diff got TruncatedIPs %v", got)
	}
}
