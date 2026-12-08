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

// finishCTRun does a CT lookup, records the given assets (www only by default), finishes the run and returns it.
func finishCTRun(t *testing.T, f *asmFixture, hosts ...string) *db.ASMRun {
	t.Helper()
	if len(hosts) == 0 {
		hosts = []string{"www"}
	}
	ctx, run := f.run()
	f.call(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	for _, h := range hosts {
		f.mustOK(ctx, "asm_record_asset", `{"host":"`+h+`.asm-t.example"}`)
	}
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
	missed := func(run *db.ASMRun, host string) int {
		snap, err := asm.ParseSnapshot([]byte(f.artifact(run, "assets.json")), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range snap.Assets {
			if a.Host == host {
				return a.MissedRuns
			}
		}
		t.Fatalf("%s is not in assets.json of run %d", host, run.ID)
		return -1
	}
	// Run 1 (first run, CT found names): complete, the baseline, with www and cdn.
	if r := finishCTRun(t, f, "www", "cdn"); r.Status != db.ASMRunComplete {
		t.Fatalf("run 1: %+v", r)
	}
	// Run 2: crt.sh answers "ok names=0" and only www is recorded. The tool says so and hints to ask again; the run is
	// partial, cdn is neither removed nor counted as missed, and the run is not the baseline.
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
	if got := missed(run, "cdn.asm-t.example"); got != 0 {
		t.Fatalf("a partial run counted a missed run: %d", got)
	}
	if base, _ := f.s.m.pg.LatestCompleteASMRun(ctx, f.sched.ID, 0); base == nil || base.ID == run.ID {
		t.Fatalf("baseline moved: %+v", base)
	}
	// Run 3: the provider is back, only www is recorded. The diff is against run 1, so cdn has exactly one missed run:
	// run 2 did not count.
	f.look.mu.Lock()
	f.look.ct = []string{"www.asm-t.example", "cdn.asm-t.example"}
	f.look.mu.Unlock()
	r3 := finishCTRun(t, f)
	if r3.Status != db.ASMRunComplete {
		t.Fatalf("run 3: %+v", r3)
	}
	if got := missed(r3, "cdn.asm-t.example"); got != 1 {
		t.Fatalf("missed runs after one complete run without cdn: %d", got)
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

func TestASMCTSkippedIsPartial(t *testing.T) {
	f := newCTFixture(t)
	if r := finishCTRun(t, f); r.Status != db.ASMRunComplete {
		t.Fatalf("run 1: %+v", r)
	}
	ctx, run := f.run()
	f.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
	f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_finish_run", `{"summary":"x"}`)
	if r := f.reload(run); r.Status != db.ASMRunPartial || r.StopReason != "discovery_incomplete" {
		t.Fatalf("run without CT: %+v", r)
	}
}
