package server

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// asmCovRuns marks runs as created with coverage support (#381): it writes the run's coverage marker, the coverage
// totals row db.StartASMRun writes with the run. A run of the fixture (db.CreateASMRun) has none: a historical run.
type asmCovRuns struct{ f *asmFixture }

func (c *asmCovRuns) install(f *asmFixture) { c.f = f }

func (c *asmCovRuns) mark(run *db.ASMRun) {
	c.f.t.Helper()
	if _, err := c.f.s.m.pg.Exec(`INSERT INTO asm_run_coverage_totals (run_id, attempts) VALUES ($1, 0)`, run.ID); err != nil {
		c.f.t.Fatal(err)
	}
}

// asmCover records one coverage attempt of the run, as the tool calls will (#378).
func (f *asmFixture) asmCover(run *db.ASMRun, check, target string, o asm.CoverageOutcome, detail string) {
	f.t.Helper()
	if err := f.s.m.pg.RecordASMCoverage(context.Background(), run.ID, asm.CoverageEntry{Check: check, Target: target, Outcome: o, Detail: detail}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *asmFixture) changesOf(run *db.ASMRun) (asm.Changes, map[string]json.RawMessage) {
	f.t.Helper()
	text := f.artifact(run, "changes.json")
	var ch asm.Changes
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &ch); err != nil {
		f.t.Fatalf("changes.json: %v", err)
	}
	if err := json.Unmarshal([]byte(text), &raw); err != nil {
		f.t.Fatal(err)
	}
	return ch, raw
}

func (f *asmFixture) assetOf(run *db.ASMRun, key string) (asm.Asset, bool) {
	f.t.Helper()
	snap, err := asm.ParseSnapshot([]byte(f.artifact(run, "assets.json")), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, a := range snap.Assets {
		if a.Key() == key {
			return a, true
		}
	}
	return asm.Asset{}, false
}

func unverifiedOf(ch asm.Changes, kind asm.FactKind, asset string) []asm.UnverifiedAbsence {
	var out []asm.UnverifiedAbsence
	for _, u := range ch.Unverified {
		if u.Kind == kind && u.Asset == asset {
			out = append(out, u)
		}
	}
	return out
}

const asmCovOld = "old.asm-t.example"

// asmCovBaseline is a complete legacy run (coverage version 0) with www and old, and a finding on old.
func asmCovBaseline(f *asmFixture) (*db.ASMRun, string) {
	f.t.Helper()
	ctx, run := f.run()
	f.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
	f.res.names[asmCovOld] = []string{"203.0.113.20"}
	f.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_record_asset", `{"host":"`+asmCovOld+`"}`)
	fd := f.mustOK(ctx, "asm_record_finding", `{"asset":"`+asmCovOld+`","class":"certificate_expired_or_untrusted","port":443,"detail":"expired","title":"expired cert","evidence":"notAfter in the past"}`)
	if out := f.mustOK(ctx, "asm_finish_run", `{"summary":"base"}`); out["status"] != "complete" {
		f.t.Fatalf("baseline: %v", out)
	}
	return run, fd["id"].(string)
}

// asmCovPass runs one more run that sees only www, with the given coverage of old, and finishes it.
func asmCovPass(f *asmFixture, cov *asmCovRuns, oldOutcome asm.CoverageOutcome) (*db.ASMRun, map[string]any) {
	f.t.Helper()
	ctx, run := f.run()
	if cov != nil {
		cov.mark(run)
	}
	f.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	if cov == nil {
		// A historical run: no marker and no coverage (any coverage write creates the run's totals row, the marker).
		return run, f.mustOK(ctx, "asm_finish_run", `{"summary":"pass"}`)
	}
	f.asmCover(run, asm.CheckDNS, "www.asm-t.example", asm.CoverageOK, "")
	if oldOutcome != "" {
		f.asmCover(run, asm.CheckDNS, asmCovOld, oldOutcome, "")
	}
	return run, f.mustOK(ctx, "asm_finish_run", `{"summary":"pass"}`)
}

// The #381 two-run fixtures for one host, run after run against the latest complete baseline (ADR 0022 C1, C2): a
// failed check keeps the host with its counter unchanged and unverified; only qualifying negative evidence counts a
// miss; an uncovered check neither increments nor resets; a positive observation resets; across the threshold the host
// is removed as today. The finding on the host is never resolved: no check is mapped to it, which is visible.
func TestASMCoverageDiffMissedRunsQualified(t *testing.T) {
	f := newASMFixture(t, "")
	var cov asmCovRuns
	cov.install(f)
	_, findingID := asmCovBaseline(f)

	steps := []struct {
		name    string
		outcome asm.CoverageOutcome // dns_resolve of old in this run ("": no entry)
		missed  int                 // old's missed_runs after the run (-1: removed)
		reason  string              // its unverified reason ("": none)
	}{
		{"DNS failed", asm.CoverageFailed, 0, asm.AbsenceReasonFailed},
		{"qualifying miss", asm.CoverageEmpty, 1, ""},
		{"no entry", "", 1, asm.AbsenceReasonNoEntry},
		{"timeout", asm.CoverageTimeout, 1, asm.AbsenceReasonFailed},
		{"positive observation", asm.CoverageOK, 0, ""},
		{"qualifying miss again", asm.CoverageEmpty, 1, ""},
		{"threshold", asm.CoverageEmpty, -1, ""},
	}
	for _, s := range steps {
		run, out := asmCovPass(f, &cov, s.outcome)
		if out["status"] != "complete" {
			t.Fatalf("%s: finish %v", s.name, out)
		}
		ch, raw := f.changesOf(run)
		if string(raw["coverage_version"]) != "1" || ch.CoverageError != "" {
			t.Fatalf("%s: coverage_version %s error %q", s.name, raw["coverage_version"], ch.CoverageError)
		}
		old, kept := f.assetOf(run, asmCovOld)
		switch {
		case s.missed < 0:
			if kept || !slices.Equal(ch.RemovedAssets, []string{asmCovOld}) {
				t.Fatalf("%s: kept=%v removed %v, want removed", s.name, kept, ch.RemovedAssets)
			}
		case !kept || old.MissedRuns != s.missed || len(ch.RemovedAssets) != 0:
			t.Fatalf("%s: kept=%v missed_runs %d removed %v, want kept with %d", s.name, kept, old.MissedRuns, ch.RemovedAssets, s.missed)
		}
		us := unverifiedOf(ch, asm.FactAsset, asmCovOld)
		if s.reason == "" && len(us) != 0 || s.reason != "" && (len(us) != 1 || us[0].Reason != s.reason) {
			t.Fatalf("%s: unverified %+v, want reason %q", s.name, us, s.reason)
		}
		if len(ch.ResolvedFindings) != 0 {
			t.Fatalf("%s: resolved %+v without a mapped check", s.name, ch.ResolvedFindings)
		}
		fs := unverifiedOf(ch, asm.FactFinding, asmCovOld)
		if len(fs) != 1 || fs[0].FindingID != findingID || fs[0].Reason != asm.AbsenceReasonNoTarget {
			t.Fatalf("%s: finding unverified %+v, want no_target", s.name, fs)
		}
		sum := f.artifact(run, "summary.md")
		if !strings.Contains(sum, "- Coverage version: 1") || !strings.Contains(sum, "Missing check mapping (no_target): ") || !strings.Contains(sum, "## Unverified absences (") {
			t.Fatalf("%s: summary.md:\n%s", s.name, sum)
		}
	}
}

// C4: a run created with coverage support whose manifest is missing (no entry) or unreadable (a stored row the model
// refuses) fails closed: partial with coverage_missing, nothing removed or resolved, visible in changes.json and
// summary.md, and the baseline stays the previous complete run. A run already stopped for another reason keeps it.
func TestASMCoverageDiffMissingManifestFailsClosed(t *testing.T) {
	for _, name := range []string{"no entries", "invalid stored row", "window closed"} {
		t.Run(name, func(t *testing.T) {
			f := newASMFixture(t, "")
			var cov asmCovRuns
			cov.install(f)
			base, findingID := asmCovBaseline(f)

			ctx, run := f.run()
			cov.mark(run)
			if name != "invalid stored row" {
				// Every tool call records its attempt (#378), so a manifest without entries (ADR 0022 C4: missing) is a
				// run whose coverage writes stored nothing: a writer that keeps no row and reports no failure.
				f.s.asmRT().recordCov = func(context.Context, int64, asm.CoverageEntry) error { return nil }
			}
			f.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
			f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
			f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
			wantStop := asm.CoverageMissing
			switch name {
			case "invalid stored row":
				// The CHECK constraints admit it; the asm model refuses it (the effective outcome is not its attempts').
				if _, err := f.s.m.pg.Exec(`INSERT INTO asm_run_coverage (run_id, check_name, target, outcome, attempts) VALUES ($1, 'dns_resolve', $2, 'empty', '[{"seq":1,"outcome":"failed"}]'::jsonb)`, run.ID, asmCovOld); err != nil {
					t.Fatal(err)
				}
			case "window closed":
				// No entry either, and the window closes first: the run keeps window_closed as its stop reason, and
				// coverage_missing is still in changes.json and summary.md.
				f.clock.set(f.window.Add(1))
				wantStop = "window_closed"
			}
			out := f.mustOK(ctx, "asm_finish_run", `{"summary":"no manifest"}`)
			if out["status"] != "partial" || out["stop_reason"] != wantStop || out["complete"] != false {
				t.Fatalf("finish: %v", out)
			}
			r := f.reload(run)
			if r.Status != db.ASMRunPartial || r.Complete || r.StopReason != wantStop {
				t.Fatalf("run: %+v", r)
			}
			if b, _ := f.s.m.pg.LatestCompleteASMRun(context.Background(), f.sched.ID, 0); b == nil || b.ID != base.ID {
				t.Fatalf("baseline %+v, want run %d", b, base.ID)
			}
			ch, raw := f.changesOf(run)
			if ch.CoverageError != asm.CoverageMissing || ch.Complete || string(raw["coverage_version"]) != "1" {
				t.Fatalf("changes.json: error %q complete %v version %s", ch.CoverageError, ch.Complete, raw["coverage_version"])
			}
			if n := len(ch.RemovedAssets) + len(ch.PendingRemoval) + len(ch.ClosedPorts) + len(ch.ResolvedFindings); n != 0 {
				t.Fatalf("a fail-closed run changed something: %+v", ch)
			}
			if old, ok := f.assetOf(run, asmCovOld); !ok || old.MissedRuns != 0 {
				t.Fatalf("old %+v kept=%v, want kept unchanged", old, ok)
			}
			for _, u := range ch.Unverified {
				if u.Reason != asm.AbsenceReasonCoverageMissing {
					t.Errorf("unverified %+v, want coverage_missing", u)
				}
			}
			if len(unverifiedOf(ch, asm.FactFinding, asmCovOld)) != 1 {
				t.Errorf("finding %s not listed unverified: %+v", findingID, ch.Unverified)
			}
			sum := f.artifact(run, "summary.md")
			if !strings.Contains(sum, "- Status: partial ("+wantStop+")") || !strings.Contains(sum, "- Coverage error: coverage_missing") {
				t.Fatalf("summary.md:\n%s", sum)
			}
		})
	}
}

// C4: a historical run (no coverage marker, coverage version 0) keeps the legacy rule, and its changes.json has no
// coverage field.
func TestASMCoverageDiffLegacyRunUnchanged(t *testing.T) {
	f := newASMFixture(t, "")
	var cov asmCovRuns
	cov.install(f)
	asmCovBaseline(f)
	run, out := asmCovPass(f, nil, asm.CoverageFailed) // not marked: version 0
	if out["status"] != "complete" {
		t.Fatalf("finish: %v", out)
	}
	ch, raw := f.changesOf(run)
	if len(ch.PendingRemoval) != 1 || ch.PendingRemoval[0].Asset != asmCovOld || len(ch.ResolvedFindings) != 1 {
		t.Fatalf("legacy changes: %+v", ch)
	}
	for _, k := range []string{"coverage_version", "coverage_error", "unverified"} {
		if _, ok := raw[k]; ok {
			t.Errorf("legacy changes.json has %q", k)
		}
	}
	if sum := f.artifact(run, "summary.md"); strings.Contains(sum, "Coverage version") || strings.Contains(sum, "Unverified absences") {
		t.Fatalf("legacy summary.md has coverage lines:\n%s", sum)
	}
}

// #428: a complete run with one filtered host. The FILTERED scan probed only the first K top ports and the custom
// port, so no port of the host is closed (legacy would close all four) and its ports are carried over as unverified,
// even with a port_scan entry that carries no FILTERED detail. A later full scan of the host in a complete run, with
// every port refused, closes them: the scanned set is wired through.
func TestASMCoverageDiffFilteredHostClosesNothing(t *testing.T) {
	a := newASMActive(t, asmFilterLimits)
	var cov asmCovRuns
	cov.install(a.asmFixture)
	const host = "www.asm-t.example"
	a.record(host)
	a.nf.route("203.0.113.10:2222", asmBannerServer(t, "SSH-2.0-OpenSSH_9.6p1\r\n"))
	if out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"`+host+`"}`); out["complete"] != true {
		t.Fatalf("full scan: %v", out)
	}
	a.mustOK(a.ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	if out := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"base"}`); out["status"] != "complete" {
		t.Fatalf("baseline: %v", out)
	}
	run1 := &db.ASMRun{ID: a.run}
	base, _ := a.assetOf(run1, host)
	var basePorts []int
	for _, p := range base.Ports {
		basePorts = append(basePorts, p.Port)
	}
	if !slices.Equal(basePorts, []int{22, 80, 443, 2222}) {
		t.Fatalf("baseline ports %v", basePorts)
	}

	// Run 2: every top port times out (FILTERED after K), the custom port 2222 is refused.
	ctx, run := a.asmFixture.run()
	cov.mark(run)
	a.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	a.mustOK(ctx, "asm_record_asset", `{"host":"`+host+`"}`)
	fd := &asmFilterDial{nf: a.nf, refused: asmSet("203.0.113.10:2222")}
	a.s.asmRT().dial = fd.dial
	if out := a.mustOK(ctx, "asm_port_scan", `{"host":"`+host+`"}`); out["filtered"] != true {
		t.Fatalf("scan: %v", out)
	}
	a.asmCover(run, asm.CheckDNS, host, asm.CoverageOK, "")
	// The scan itself recorded its attempt as partial FILTERED (#378). An ok attempt added without a detail does not
	// change the effective outcome: partial wins over ok (ADR 0022 section 2.1 precedence), so the ports are
	// unverified as incomplete, never closed.
	a.asmCover(run, asm.CheckPortScan, host, asm.CoverageOK, "")
	if out := a.mustOK(ctx, "asm_finish_run", `{"summary":"filtered"}`); out["status"] != "complete" {
		t.Fatalf("finish: %v", out)
	}
	ch, _ := a.changesOf(run)
	if len(ch.ClosedPorts) != 0 || len(ch.RemovedAssets)+len(ch.PendingRemoval) != 0 {
		t.Fatalf("filtered host changed: closed %+v removed %v pending %v", ch.ClosedPorts, ch.RemovedAssets, ch.PendingRemoval)
	}
	got, _ := a.assetOf(run, host)
	var gotPorts []int
	for _, p := range got.Ports {
		gotPorts = append(gotPorts, p.Port)
	}
	slices.Sort(gotPorts) // carried ports follow the observed ones (asm.Diff)
	if !slices.Equal(gotPorts, basePorts) || got.MissedRuns != 0 {
		t.Fatalf("ports %v missed_runs %d, want %v carried", gotPorts, got.MissedRuns, basePorts)
	}
	us := unverifiedOf(ch, asm.FactPort, host)
	if len(us) != 4 {
		t.Fatalf("unverified ports %+v, want 4", us)
	}
	for _, u := range us {
		if u.Reason != asm.AbsenceReasonIncomplete || u.Outcome != asm.CoveragePartial {
			t.Errorf("port %d reason %s outcome %s, want incomplete partial", u.Port, u.Reason, u.Outcome)
		}
	}

	// Run 3: a full scan, every port refused.
	ctx3, run3 := a.asmFixture.run()
	cov.mark(run3)
	a.mustOK(ctx3, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	a.mustOK(ctx3, "asm_record_asset", `{"host":"`+host+`"}`)
	a.s.asmRT().dial = func(_ context.Context, network, _ string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	}
	if out := a.mustOK(ctx3, "asm_port_scan", `{"host":"`+host+`"}`); out["complete"] != true {
		t.Fatalf("full scan: %v", out)
	}
	a.asmCover(run3, asm.CheckDNS, host, asm.CoverageOK, "")
	a.asmCover(run3, asm.CheckPortScan, host, asm.CoverageEmpty, "")
	if out := a.mustOK(ctx3, "asm_finish_run", `{"summary":"full"}`); out["status"] != "complete" {
		t.Fatalf("finish: %v", out)
	}
	ch3, _ := a.changesOf(run3)
	var closed []int
	for _, p := range ch3.ClosedPorts {
		closed = append(closed, p.Port)
	}
	slices.Sort(closed)
	if !slices.Equal(closed, basePorts) || len(unverifiedOf(ch3, asm.FactPort, host)) != 0 {
		t.Fatalf("full scan closed %v unverified %+v, want %v closed", closed, ch3.Unverified, basePorts)
	}
}

// A run started by the runner (db.StartASMRun) carries the coverage marker. Without any recorded coverage it fails
// closed: partial with coverage_missing, and it is not a baseline. This is why enabling the marker depends on the tool
// calls recording coverage (#378). With coverage recorded during the run (here through db.RecordASMCoverage, the
// write #378 makes per tool call) the manifest is not empty and the run completes and becomes the baseline.
func TestASMCoverageDiffRunnerRunsCarryTheMarker(t *testing.T) {
	f := newRunFixture(t, nil)
	pg := f.s.m.pg
	// Run 1: every tool call records its attempt (#378), so a run without coverage is one whose coverage writes stored
	// nothing (a writer that keeps no row and reports no failure). Its manifest is missing: fail closed (ADR 0022 C4).
	f.s.asmRT().recordCov = func(context.Context, int64, asm.CoverageEntry) error { return nil }
	f.drive(f.finishing())
	r1 := f.mustRun(ASMRunRequest{})
	if v, err := pg.ASMRunCoverageVersion(context.Background(), r1.ID); err != nil || v != asm.DiffCoverageVersion {
		t.Fatalf("started run: coverage version %d, %v", v, err)
	}
	if r1.Status != db.ASMRunPartial || r1.Complete || r1.StopReason != asm.CoverageMissing {
		t.Fatalf("run without coverage: %+v", r1)
	}
	if b, _ := pg.LatestCompleteASMRun(context.Background(), f.sched.ID, 0); b != nil {
		t.Fatalf("a coverage_missing run became the baseline: %+v", b)
	}
	if ch, _ := f.changesOf(r1); ch.CoverageError != asm.CoverageMissing {
		t.Fatalf("changes.json coverage_error %q", ch.CoverageError)
	}

	// Run 2: the tool calls record their coverage; the run has a manifest and completes.
	f.s.asmRT().recordCov = nil
	f.drive(f.finishing())
	r2 := f.mustRun(ASMRunRequest{})
	m, err := pg.ASMRunCoverage(context.Background(), r2.ID)
	if err != nil || len(m.Entries) == 0 {
		t.Fatalf("manifest %+v, %v; want the entries the tool calls recorded", m, err)
	}
	for _, h := range []string{"www.asm-t.example", "cdn.asm-t.example"} {
		if o, ok := m.Outcome(asm.CheckDNS, h); !ok || o != asm.CoverageOK {
			t.Fatalf("dns_resolve %s: %q %v; manifest %+v", h, o, ok, m.Entries)
		}
	}
	if r2.Status != db.ASMRunComplete || !r2.Complete {
		t.Fatalf("run with coverage: %+v", r2)
	}
	if b, _ := pg.LatestCompleteASMRun(context.Background(), f.sched.ID, 0); b == nil || b.ID != r2.ID {
		t.Fatalf("baseline %+v, want run %d", b, r2.ID)
	}
}
