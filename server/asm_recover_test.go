package server

import (
	"context"
	"encoding/json"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Recovery of an interrupted run from durable observations (#385 [ASM-CORE-O2]).

// asmNoNet counts every network operation and durable write a recovery could attempt: provider lookups, guard
// resolutions, dials, observation and coverage writes. A recovery must make none.
type asmNoNet struct{ n atomic.Int64 }

func (z *asmNoNet) Host(kind string) string { z.n.Add(1); return kind + ".provider.test" }
func (z *asmNoNet) CT(context.Context, string) ([]string, error) {
	z.n.Add(1)
	return nil, net.ErrClosed
}
func (z *asmNoNet) DNS(context.Context, string, string) ([]string, error) {
	z.n.Add(1)
	return nil, net.ErrClosed
}
func (z *asmNoNet) RDAP(context.Context, string, string) (*asmRDAPInfo, error) {
	z.n.Add(1)
	return nil, net.ErrClosed
}
func (z *asmNoNet) Prefixes(context.Context, uint32) ([]string, error) {
	z.n.Add(1)
	return nil, net.ErrClosed
}
func (z *asmNoNet) Origin(context.Context, netip.Addr) (*asmOriginInfo, error) {
	z.n.Add(1)
	return nil, net.ErrClosed
}
func (z *asmNoNet) Resolve(context.Context, string) (asm.Resolution, error) {
	z.n.Add(1)
	return asm.Resolution{}, net.ErrClosed
}

// install replaces every network and write hook of the runtime with a counting refusal.
func (z *asmNoNet) install(s *Server) {
	rt := s.asmRT()
	rt.lookups, rt.resolver = z, z
	rt.dial = func(context.Context, string, string) (net.Conn, error) { z.n.Add(1); return nil, net.ErrClosed }
	rt.recordObs = func(context.Context, db.ASMObservationInput) (db.ASMObservationResult, error) {
		z.n.Add(1)
		return db.ASMObservationResult{}, net.ErrClosed
	}
	rt.recordCov = func(context.Context, int64, asm.CoverageEntry) error { z.n.Add(1); return net.ErrClosed }
}

// asmStoredArtifacts reads every stored artifact of a run without touching its buffer (asmFlush would write one).
func asmStoredArtifacts(t *testing.T, s *Server, runID int64) map[string]string {
	t.Helper()
	list, err := s.m.pg.ListASMRunArtifacts(context.Background(), runID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, a := range list {
		full, err := s.m.pg.GetASMRunArtifact(context.Background(), runID, a.Name)
		if err != nil {
			t.Fatal(err)
		}
		out[a.Name] = string(full.Content)
	}
	return out
}

// asmAddBaseline stores a complete run of the schedule with one owned asset and one open finding on it.
func asmAddBaseline(t *testing.T, f *asmFixture, at time.Time) (*db.ASMRun, asm.Finding) {
	t.Helper()
	pg := f.s.m.pg
	prev, err := pg.CreateASMRun(context.Background(), db.ASMRun{ScheduleID: f.sched.ID, Status: db.ASMRunComplete, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	assets, err := asm.MarshalAssets([]asm.Asset{{Host: "old.asm-t.example", IPs: []string{"203.0.113.30"}, Ownership: asm.OwnershipOwned,
		Ports: []asm.Port{{Port: 25, Proto: "tcp", Service: "smtp"}}, FirstSeen: at, LastSeen: at}})
	if err != nil {
		t.Fatal(err)
	}
	fd := asm.Finding{ID: asm.Fingerprint("old.asm-t.example", "exposed_service", "25/tcp smtp"), Asset: "old.asm-t.example",
		Severity: asm.SeverityLow, Title: "SMTP exposed", CVE: []string{}, Status: asm.StatusNew}
	findings, err := asm.MarshalFindings([]asm.Finding{fd})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string][]byte{"assets.json": assets, "findings.json": findings} {
		if _, err := pg.PutASMRunArtifact(context.Background(), prev.ID, name, c); err != nil {
			t.Fatal(err)
		}
	}
	return prev, fd
}

// A run cut after three units, its process gone, is finished from those units' observations: partial, interrupted,
// never a baseline, the baseline carried over without a resolution or a removal, the rest not covered; no network
// operation and no write besides the run's own end; a second recovery changes nothing.
func TestASMRecoverInterruptedRunFromDurableObservations(t *testing.T) {
	a := newASMActive(t, "")
	pg := a.s.m.pg
	bg := context.Background()
	baseAt := a.clock.Now().Add(-7 * 24 * time.Hour).UTC()
	prev, fd := asmAddBaseline(t, a.asmFixture, baseAt)

	ctx, cancel := context.WithCancel(a.ctx)
	a.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)            // unit 1: dns_a
	a.mustOK(ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)               // unit 2: three port_open
	a.mustOK(ctx, "asm_service_probe", `{"host":"www.asm-t.example","port":22}`) // unit 3: service
	cancel()
	a.s.asmDropBuf(a.run) // the process died: its buffer is gone
	var lastObs time.Time
	for _, r := range a.observations() {
		if r.ObservedAt.After(lastObs) {
			lastObs = r.ObservedAt.UTC()
		}
	}
	covBefore, err := pg.ASMRunCoverage(bg, a.run)
	if err != nil {
		t.Fatal(err)
	}

	// The restart happens hours later; recovery must not stamp that time on anything it did not observe.
	a.clock.set(a.clock.Now().Add(5 * time.Hour))
	var nn asmNoNet
	nn.install(a.s)

	ended, err := a.s.asmRecoverInterrupted(bg, a.run)
	if err != nil || !ended {
		t.Fatalf("recovery: ended=%v err=%v", ended, err)
	}
	if n := nn.n.Load(); n != 0 {
		t.Fatalf("recovery made %d network operations or writes", n)
	}
	run, err := pg.GetASMRun(bg, a.run)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != db.ASMRunPartial || run.StopReason != "interrupted" || run.Complete {
		t.Fatalf("recovered run: %+v", run)
	}
	// Never a baseline: the baseline of a later run is still the earlier complete run.
	if base, err := pg.ASMBaselineOf(bg, &db.ASMRun{ScheduleID: a.sched.ID, ID: a.run + 1000}); err != nil || base == nil || base.ID != prev.ID {
		t.Fatalf("baseline after recovery: %+v %v", base, err)
	}
	if latest, err := pg.LatestCompleteASMRun(bg, a.sched.ID, 0); err != nil || latest == nil || latest.ID != prev.ID {
		t.Fatalf("latest complete run after recovery: %+v %v", latest, err)
	}

	arts := asmStoredArtifacts(t, a.s, a.run)
	for _, n := range []string{"assets.json", "findings.json", "changes.json", "summary.md", "actions.log"} {
		if _, ok := arts[n]; !ok {
			t.Errorf("no %s", n)
		}
	}
	// A run with a coverage version gets its coverage.json from the stored manifest (#379); a historical run gets none.
	if v, err := pg.ASMRunCoverageVersion(bg, a.run); err != nil {
		t.Fatal(err)
	} else if cj, ok := arts["coverage.json"]; (v != 0) != ok {
		t.Errorf("coverage version %d, coverage.json present=%v", v, ok)
	} else if ok {
		var head struct {
			RunID           int64 `json:"run_id"`
			CoverageVersion int   `json:"coverage_version"`
		}
		if err := json.Unmarshal([]byte(cj), &head); err != nil || head.RunID != a.run || head.CoverageVersion != v {
			t.Errorf("coverage.json of the recovered run: %+v %v", head, err)
		}
	}
	snap, err := asm.ParseSnapshot([]byte(arts["assets.json"]), []byte(arts["findings.json"]))
	if err != nil {
		t.Fatal(err)
	}
	byHost := map[string]asm.Asset{}
	for _, x := range snap.Assets {
		byHost[x.Host] = x
	}
	www, ok := byHost["www.asm-t.example"]
	if !ok {
		t.Fatalf("the observed asset is missing: %s", arts["assets.json"])
	}
	var ports []string
	for _, p := range www.Ports {
		ports = append(ports, p.Proto+"/"+strconv.Itoa(p.Port)+"="+p.Service)
	}
	// The three completed units: the resolution, the three open ports, the service of 22 (the others only inferred).
	if got := strings.Join(ports, ","); !strings.HasPrefix(got, "tcp/22=ssh,tcp/80=") || !strings.Contains(got, "tcp/443=") || len(www.Ports) != 3 {
		t.Errorf("ports: %s", got)
	}
	if !slices.Equal(www.IPs, []string{"203.0.113.10"}) || www.Ownership != asm.OwnershipOwned {
		t.Errorf("asset: %+v", www)
	}
	// Units that never ran: no TLS, no HTTP fingerprint.
	if www.TLS != nil || www.HTTP != nil {
		t.Errorf("a unit that did not run is in assets.json: tls=%+v http=%+v", www.TLS, www.HTTP)
	}
	if !www.LastSeen.Equal(lastObs) || www.FirstSeen.After(lastObs) {
		t.Errorf("times: first %v last %v, want last = stored %v (recovery clock %v)", www.FirstSeen, www.LastSeen, lastObs, a.clock.Now())
	}
	old, ok := byHost["old.asm-t.example"]
	if !ok || !old.LastSeen.Equal(baseAt) {
		t.Errorf("the baseline asset was not carried over unchanged: %+v", old)
	}
	if len(snap.Findings) != 1 || snap.Findings[0].ID != fd.ID || snap.Findings[0].Status == asm.StatusResolved {
		t.Errorf("findings: %+v", snap.Findings)
	}
	var ch asm.Changes
	if err := json.Unmarshal([]byte(arts["changes.json"]), &ch); err != nil {
		t.Fatal(err)
	}
	if ch.Complete || len(ch.ResolvedFindings) != 0 || len(ch.RemovedAssets) != 0 || len(ch.PendingRemoval) != 0 || len(ch.ClosedPorts) != 0 ||
		!slices.Contains(ch.NewAssets, "www.asm-t.example") {
		t.Errorf("changes: %+v", ch)
	}
	sum := arts["summary.md"]
	for _, want := range []string{"Status: partial (interrupted)", "Observations stored before the interruption: 5",
		"Last stored observation: " + lastObs.Format(time.RFC3339), "not covered", "never a\nbaseline"} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary lacks %q:\n%s", want, sum)
		}
	}
	if strings.Contains(sum, a.clock.Now().UTC().Format(time.RFC3339)) {
		t.Errorf("the summary carries the recovery clock:\n%s", sum)
	}
	// Coverage is the stored manifest, untouched: no entry for a unit that did not run, nothing turned ok.
	covAfter, err := pg.ASMRunCoverage(bg, a.run)
	if err != nil {
		t.Fatal(err)
	}
	if b1, _ := json.Marshal(covBefore); true {
		if b2, _ := json.Marshal(covAfter); string(b1) != string(b2) {
			t.Errorf("recovery changed the coverage manifest:\n%s\n%s", b1, b2)
		}
	}
	for _, e := range covAfter.Entries {
		if e.Check == "tls" || e.Check == "http" {
			t.Errorf("coverage entry for a check that never ran: %+v", e)
		}
	}

	// Idempotent: a second recovery (a second restart) finds the run ended and writes nothing.
	ended, err = a.s.asmRecoverInterrupted(bg, a.run)
	if err != nil || ended {
		t.Fatalf("second recovery: ended=%v err=%v", ended, err)
	}
	if again := asmStoredArtifacts(t, a.s, a.run); !maps.Equal(again, arts) {
		t.Errorf("the second recovery changed the artifacts")
	}
	if r2, _ := pg.GetASMRun(bg, a.run); r2.Status != run.Status || r2.StopReason != run.StopReason || !r2.FinishedAt.Equal(*run.FinishedAt) {
		t.Errorf("the second recovery changed the run: %+v", r2)
	}
	if n := nn.n.Load(); n != 0 {
		t.Fatalf("recovery made %d network operations or writes", n)
	}
}

// A target excluded after the crash is not brought back by the recovery; a target still in scope is.
func TestASMRecoveryAppliesTheCurrentScope(t *testing.T) {
	a := newASMActive(t, "")
	pg := a.s.m.pg
	bg := context.Background()
	ctx, cancel := context.WithCancel(a.ctx)
	a.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	a.mustOK(ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	a.mustOK(ctx, "asm_record_asset", `{"host":"rebind.asm-t.example"}`)
	cancel()
	a.s.asmDropBuf(a.run)
	total := len(a.observations())

	// After the crash the operator excludes www.
	scope := strings.Replace(asmActiveScope, `"domains":["secret.asm-t.example"]`, `"domains":["secret.asm-t.example","www.asm-t.example"]`, 1)
	if _, err := pg.Exec(`UPDATE asm_schedules SET scope=$1::jsonb WHERE id=$2`, scope, a.sched.ID); err != nil {
		t.Fatal(err)
	}
	var nn asmNoNet
	nn.install(a.s)
	if ended, err := a.s.asmRecoverInterrupted(bg, a.run); err != nil || !ended {
		t.Fatalf("recovery: ended=%v err=%v", ended, err)
	}
	if n := nn.n.Load(); n != 0 {
		t.Fatalf("recovery made %d network operations or writes", n)
	}
	arts := asmStoredArtifacts(t, a.s, a.run)
	if strings.Contains(arts["assets.json"], "www.asm-t.example") || strings.Contains(arts["changes.json"], "www.asm-t.example") {
		t.Errorf("an excluded target was resurrected:\n%s\n%s", arts["assets.json"], arts["changes.json"])
	}
	if !strings.Contains(arts["assets.json"], "rebind.asm-t.example") {
		t.Errorf("a target in scope was dropped:\n%s", arts["assets.json"])
	}
	if want := "(" + strconv.Itoa(total-1) + " left out: the current scope does not allow their asset)"; !strings.Contains(arts["summary.md"], want) {
		t.Errorf("summary lacks %q:\n%s", want, arts["summary.md"])
	}
}

// The restart path end to end: the next start of the schedule recovers the dead run once, as partial, and notifies
// once; a repeated recovery and a repeated notification add nothing.
func TestASMRestartRecoversARunningRunOnce(t *testing.T) {
	n := newASMNotifyFixture(t, "")
	pg := n.s.m.pg
	bg := context.Background()
	_, stale := n.run() // a running run that no process drives: its process died
	at := n.clock.Now().UTC()
	for _, in := range []db.ASMObservationInput{
		{Asset: db.ASMAssetInput{Host: "www.asm-t.example", Ownership: asm.OwnershipOwned}, Kind: "dns_a", Fields: map[string]any{"addrs": []string{"203.0.113.10"}}},
		{Asset: db.ASMAssetInput{Host: "www.asm-t.example", Ownership: asm.OwnershipOwned}, Endpoint: asmObsEndpoint(netip.MustParseAddr("203.0.113.10"), 443), Kind: "port_open", Fields: map[string]any{}},
	} {
		in.ScheduleID, in.RunID, in.Source, in.ObservedAt = n.sched.ID, stale.ID, "asm_port_scan", at
		if _, err := pg.RecordASMObservation(bg, in); err != nil {
			t.Fatal(err)
		}
	}
	n.drive(n.finishing())
	next := n.mustRun(ASMRunRequest{})
	if next.ID == stale.ID {
		t.Fatal("the stale run was reused")
	}
	got := n.reload(stale)
	if got.Status != db.ASMRunPartial || got.StopReason != "interrupted" || got.Complete {
		t.Fatalf("stale run after the restart: %+v", got)
	}
	arts := asmStoredArtifacts(t, n.s, stale.ID)
	if !strings.Contains(arts["assets.json"], `"port": 443`) && !strings.Contains(arts["assets.json"], `"port":443`) {
		t.Errorf("assets.json lacks the stored port:\n%s", arts["assets.json"])
	}
	if evs := n.events(got); len(evs) != 1 || evs[0].ASMRun == nil || evs[0].ASMRun.Status != db.ASMRunPartial {
		t.Fatalf("notifications of the recovered run: %+v", evs)
	}
	// A second restart: the run is ended, nothing changes, nothing is announced again.
	if ended, err := n.s.asmEndStaleRun(bg, got); err != nil || ended {
		t.Fatalf("second recovery: ended=%v err=%v", ended, err)
	}
	n.s.asmNotifyRunID(bg, stale.ID)
	if evs := n.events(got); len(evs) != 1 {
		t.Fatalf("%d notifications after a second recovery, want 1", len(evs))
	}
	if again := asmStoredArtifacts(t, n.s, stale.ID); !maps.Equal(again, arts) {
		t.Error("the second recovery changed the artifacts")
	}
	if r := n.reload(got); r.Status != db.ASMRunPartial || r.StopReason != "interrupted" {
		t.Fatalf("stale run after a second recovery: %+v", r)
	}
}

// A running run whose recovery cannot be done (here its frozen prefixes are unreadable) still ends, as failed with
// stop reason interrupted: never partial, never complete, so a schedule is never blocked and nothing looks covered.
func TestASMRecoveryFailureEndsTheRunAsFailed(t *testing.T) {
	f := newRunFixture(t, nil)
	pg := f.s.m.pg
	bg := context.Background()
	w := f.window
	run, err := pg.CreateASMRun(bg, db.ASMRun{ScheduleID: f.sched.ID, Status: db.ASMRunRunning, StartedAt: f.clock.Now(), WindowEnd: &w,
		OwnedPrefixes: json.RawMessage(`["not-a-prefix"]`), Counters: json.RawMessage(`{"tool_calls":2}`)})
	if err != nil {
		t.Fatal(err)
	}
	var nn asmNoNet
	nn.install(f.s)
	if ended, err := f.s.asmEndStaleRun(bg, run); err != nil || !ended {
		t.Fatalf("end: ended=%v err=%v", ended, err)
	}
	if n := nn.n.Load(); n != 0 {
		t.Fatalf("%d network operations or writes", n)
	}
	got := f.reload(run)
	if got.Status != db.ASMRunFailed || got.StopReason != "interrupted" || got.Complete {
		t.Fatalf("run: %+v", got)
	}
	if ended, err := f.s.asmEndStaleRun(bg, got); err != nil || ended {
		t.Fatalf("second end: ended=%v err=%v", ended, err)
	}
}

// A recovered run of the current coverage version (every run StartASMRun creates) gets its coverage.json from the stored
// manifest (#379): the attempts the dead process stored, available, never reinterpreted as complete.
func TestASMRecoveredRunWritesCoverageJSON(t *testing.T) {
	a := newASMActive(t, "")
	pg := a.s.m.pg
	bg := context.Background()
	if _, err := pg.Exec(`INSERT INTO asm_run_coverage_totals (run_id, attempts) VALUES ($1, 0)`, a.run); err != nil {
		t.Fatal(err) // the marker StartASMRun writes with the run
	}
	ctx, cancel := context.WithCancel(a.ctx)
	a.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	a.mustOK(ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	cancel()
	a.s.asmDropBuf(a.run)

	ended, err := a.s.asmRecoverInterrupted(bg, a.run)
	if err != nil || !ended {
		t.Fatalf("recovery: ended=%v err=%v", ended, err)
	}
	arts := asmStoredArtifacts(t, a.s, a.run)
	cj, ok := arts["coverage.json"]
	if !ok {
		t.Fatalf("no coverage.json; artifacts: %v", slices.Sorted(maps.Keys(arts)))
	}
	var doc struct {
		RunID           int64 `json:"run_id"`
		CoverageVersion int   `json:"coverage_version"`
		Available       bool  `json:"available"`
		EntriesTotal    int   `json:"entries_total"`
	}
	if err := json.Unmarshal([]byte(cj), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.RunID != a.run || doc.CoverageVersion != asm.DiffCoverageVersion || !doc.Available || doc.EntriesTotal == 0 {
		t.Fatalf("coverage.json of the recovered run: %+v\n%s", doc, cj)
	}
	if again, err := a.s.asmRecoverInterrupted(bg, a.run); err != nil || again {
		t.Fatalf("second recovery: ended=%v err=%v", again, err)
	}
	if after := asmStoredArtifacts(t, a.s, a.run); after["coverage.json"] != cj {
		t.Fatal("the second recovery changed coverage.json")
	}
}
