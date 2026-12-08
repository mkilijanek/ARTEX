package server

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Defect D4 (issue 220): crt.sh fails the first request (PROVIDER_ERROR after ~27 s) and answers "ok names=0" later, and
// a run that finishes on that is complete and becomes a baseline with a part of the inventory. The tests use a CT
// provider that fails, recovers or answers empty, and check the retry and the gate of the run's status.

var errCTDown = errors.New("the provider answered HTTP 502")

func newCTFixture(t *testing.T) *asmFixture {
	f := newASMFixture(t, "")
	f.s.asmRT().ctBackoff = []time.Duration{time.Millisecond, time.Millisecond}
	f.look.ct = []string{"www.asm-t.example", "cdn.asm-t.example", "api.asm-t.example"}
	return f
}

// finishRun does a CT lookup, records the www asset, finishes the run and returns the finished run.
func finishCTRun(t *testing.T, f *asmFixture) *db.ASMRun {
	t.Helper()
	ctx, run := f.run()
	f.call(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_finish_run", `{"summary":"x"}`)
	return f.reload(run)
}

func TestASMCTRetryThenSuccess(t *testing.T) {
	f := newCTFixture(t)
	f.look.ctErrs = []error{errCTDown, errCTDown}
	ctx, run := f.run()
	out := f.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	if out["count"].(float64) != 3 {
		t.Fatalf("result: %v", out)
	}
	if n := f.look.count(); n != 3 {
		t.Fatalf("CT calls: %d", n)
	}
	f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_finish_run", `{"summary":"x"}`)
	if r := f.reload(run); r.Status != db.ASMRunComplete || !r.Complete {
		t.Fatalf("run after a recovered lookup: %+v", r)
	}
}

func TestASMCTPersistentFailureIsPartial(t *testing.T) {
	f := newCTFixture(t)
	f.look.ctFail = errCTDown
	ctx, run := f.run()
	_, ref := f.call(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	if !strings.Contains(ref, asmReasonProvider) || !strings.Contains(ref, "again") {
		t.Fatalf("refusal: %q", ref)
	}
	if n := f.look.count(); n != 3 {
		t.Fatalf("attempts: %d", n)
	}
	// DNS discovery worked, so the run has an inventory; it still must not be complete.
	f.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
	f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	out := f.mustOK(ctx, "asm_finish_run", `{"summary":"x"}`)
	if out["status"] != "partial" || out["stop_reason"] != "discovery_incomplete" {
		t.Fatalf("finish: %v", out)
	}
	if base, _ := f.s.m.pg.LatestCompleteASMRun(ctx, f.sched.ID, 0); base != nil {
		t.Fatal("a run whose CT failed became a baseline")
	}
	if r := f.reload(run); r.Complete {
		t.Fatalf("run: %+v", r)
	}
}

func TestASMCTFailureRedeemedByLaterSuccess(t *testing.T) {
	f := newCTFixture(t)
	f.look.ctFail = errCTDown
	ctx, run := f.run()
	f.call(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	f.look.mu.Lock()
	f.look.ctFail = nil
	f.look.mu.Unlock()
	f.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_finish_run", `{"summary":"x"}`)
	if r := f.reload(run); r.Status != db.ASMRunComplete {
		t.Fatalf("run: %+v", r)
	}
}

func TestASMCTEmptyAfterBaselineWithNamesIsPartial(t *testing.T) {
	f := newCTFixture(t)
	// Run 1 (first run, CT found names): complete, the baseline.
	if r := finishCTRun(t, f); r.Status != db.ASMRunComplete {
		t.Fatalf("run 1: %+v", r)
	}
	// Run 2: crt.sh answers "ok names=0". The tool says so and hints to ask again; the run is partial.
	f.look.mu.Lock()
	f.look.ct = nil
	f.look.mu.Unlock()
	ctx, run := f.run()
	out := f.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	if h, _ := out["hint"].(string); !strings.Contains(h, "again") {
		t.Fatalf("no retry hint: %v", out)
	}
	f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	fin := f.mustOK(ctx, "asm_finish_run", `{"summary":"x"}`)
	if fin["status"] != "partial" || fin["stop_reason"] != "discovery_incomplete" {
		t.Fatalf("finish: %v", fin)
	}
	// Nothing is removed or counted as missed by the partial run, and it is not the baseline.
	snap, err := asm.ParseSnapshot([]byte(f.artifact(run, "assets.json")), nil)
	if err != nil || len(snap.Assets) != 1 {
		t.Fatalf("partial run dropped the baseline assets: %d %v", len(snap.Assets), err)
	}
	for _, a := range snap.Assets {
		if a.MissedRuns != 0 {
			t.Errorf("missed run counted by a partial run: %+v", a)
		}
	}
	if base, _ := f.s.m.pg.LatestCompleteASMRun(ctx, f.sched.ID, 0); base == nil || base.ID == run.ID {
		t.Fatalf("baseline moved: %+v", base)
	}
	// Run 3: the provider is back; the run is complete and the diff is against run 1, not the partial run.
	f.look.mu.Lock()
	f.look.ct = []string{"www.asm-t.example", "cdn.asm-t.example", "api.asm-t.example"}
	f.look.mu.Unlock()
	if r := finishCTRun(t, f); r.Status != db.ASMRunComplete {
		t.Fatalf("run 3: %+v", r)
	}
}

func TestASMCTEmptyAtFirstRunIsAccepted(t *testing.T) {
	f := newCTFixture(t)
	f.look.ct = nil // a domain with no logged certificates: a real names=0
	if r := finishCTRun(t, f); r.Status != db.ASMRunComplete || !r.Complete {
		t.Fatalf("first run with names=0: %+v", r)
	}
	// ...and after it the baseline has no CT names, so names=0 again is not suspect.
	if r := finishCTRun(t, f); r.Status != db.ASMRunComplete {
		t.Fatalf("second run with names=0: %+v", r)
	}
}

func TestASMCTSkippedWhenBaselineHadNamesIsPartial(t *testing.T) {
	f := newCTFixture(t)
	if r := finishCTRun(t, f); r.Status != db.ASMRunComplete {
		t.Fatalf("run 1: %+v", r)
	}
	ctx, run := f.run()
	f.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
	f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_finish_run", `{"summary":"x"}`)
	if r := f.reload(run); r.Status != db.ASMRunPartial {
		t.Fatalf("run without CT: %+v", r)
	}
}
