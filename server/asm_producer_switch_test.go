package server

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// The assets.json producer switch (#386, ADR 0022 C7): asmFinalize writes assets.json and changes.json as asm.Diff over
// the projection of the run's durable rows, read in the finalize transaction, and fails closed when that projection is
// incomplete or cannot be built. Synthetic data only: example.test, 192.0.2.0/24 and 2001:db8::/32 (the scope of
// newASMSwitchFixture); the fixture's runs have no coverage version, so the legacy rule applies, the strictest one for a
// missing fact (a complete run counts a miss and closes a port on absence alone).

// asmSwitchScan drives one complete-eligible run of the switch fixture through the real tools: discovery (CT and DNS,
// so the run can be complete), www with its ssh banner and certificate, a candidate under the seed domain and a listed
// owned literal.
func (a *asmActive) asmSwitchScan(ctx context.Context) {
	a.t.Helper()
	a.look.dns["www.example.test/A"] = []string{"192.0.2.10"}
	a.mustOK(ctx, "asm_ct_lookup", `{"domain":"example.test"}`)
	a.mustOK(ctx, "asm_dns_query", `{"name":"www.example.test"}`)
	for _, h := range []string{"www.example.test", "cand.example.test", "192.0.2.21"} {
		a.mustOK(ctx, "asm_record_asset", `{"host":"`+h+`"}`)
	}
	a.mustOK(ctx, "asm_port_scan", `{"host":"www.example.test"}`)
	a.mustOK(ctx, "asm_service_probe", `{"host":"www.example.test","port":22}`)
	a.mustOK(ctx, "asm_service_probe", `{"host":"www.example.test","port":443}`)
	a.mustOK(ctx, "asm_tls_inspect", `{"host":"www.example.test"}`)
	a.mustOK(ctx, "asm_http_fingerprint", `{"host":"www.example.test","scheme":"https"}`)
}

// asmBufferEraDiff is what asmFinalize wrote before the switch for the run's buffer against base: Diff over the
// buffer's present assets (the listed rule) and its findings.
func (a *asmActive) asmBufferEraDiff(runID int64, base []asm.Asset, opts asm.DiffOptions) asm.Result {
	a.t.Helper()
	buf, err := a.s.asmBuf(context.Background(), runID)
	if err != nil {
		a.t.Fatal(err)
	}
	buf.mu.Lock()
	cur := buf.snapshotLocked()
	present, listed := buf.presentLocked()
	buf.mu.Unlock()
	opts.Listed = asm.ListedKeys(listed)
	return asm.Diff(asm.Snapshot{Assets: base}, asm.Snapshot{Assets: present, Findings: cur.Findings}, opts)
}

// The stored assets.json and changes.json of a finalized run are Diff over the projection of its durable rows, byte for
// byte; the buffer-era output of the same run differs only by the accepted omissions (the version, issuer, subject and
// SANs the model does not hold, marked not_retained where Diff would otherwise read them as a change).
func TestASMFinalizeWritesTheProjection(t *testing.T) {
	a := newASMSwitchFixture(t)
	ctx := context.Background()
	a.asmSwitchScan(a.ctx)
	now := a.clock.Now().UTC() // finalize's clock: the fixture clock does not move by itself
	legacy := a.asmBufferEraDiff(a.run, nil, asm.DiffOptions{Complete: true, Now: now})
	if fin := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"switch"}`); fin["status"] != "complete" {
		t.Fatalf("finish: %v, want a complete run", fin)
	}

	p, err := a.s.asmProjectRun(ctx, a.sched.ID, a.run) // committed now: the same rows finalize read in its transaction
	if err != nil {
		t.Fatal(err)
	}
	want := asm.Diff(asm.Snapshot{}, asm.Snapshot{Assets: p.Assets, Findings: nil},
		asm.DiffOptions{Complete: true, Now: now, Listed: p.Listed, CandidatesUnknown: p.CandidatesUnknown})
	wantAssets, err := asm.MarshalAssets(want.Assets)
	if err != nil {
		t.Fatal(err)
	}
	wantChanges, err := asm.MarshalChanges(want.Changes)
	if err != nil {
		t.Fatal(err)
	}
	if got := a.artifact(&db.ASMRun{ID: a.run}, "assets.json"); got != string(wantAssets) {
		t.Errorf("assets.json is not Diff over the projection:\ngot  %s\nwant %s", got, wantAssets)
	}
	if got := a.artifact(&db.ASMRun{ID: a.run}, "changes.json"); got != string(wantChanges) {
		t.Errorf("changes.json is not Diff over the projection:\ngot  %s\nwant %s", got, wantChanges)
	}
	if c := parseASMCounters(a.reload(&db.ASMRun{ID: a.run}).Counters); c["assets"] != int64(len(p.Assets)) {
		t.Errorf("counter assets %d, want the projected %d", c["assets"], len(p.Assets))
	}

	// The proof that the producer switched: www carries the not_retained marker and no version or issuer, which the
	// buffer-era output of the same run had. The candidate is present and the listed-only literal is not, as before.
	stored := asmAssetsOf(t, a, a.run)
	www, ok := asmSwitchFind(stored, "www.example.test")
	if !ok || www.TLS == nil || www.TLS.Issuer != "" || !slices.Equal(www.NotRetained, []string{asm.NotRetainedVersion, asm.NotRetainedIssuer}) ||
		slices.ContainsFunc(www.Ports, func(p asm.Port) bool { return p.Version != "" }) {
		t.Errorf("stored www %+v (found %v), want the projection: TLS without issuer, no version, marked not_retained", www, ok)
	}
	lw, _ := asmSwitchFind(legacy.Assets, "www.example.test")
	if lw.TLS == nil || lw.TLS.Issuer == "" || !slices.ContainsFunc(lw.Ports, func(p asm.Port) bool { return p.Port == 22 && p.Version != "" }) || len(lw.NotRetained) != 0 {
		t.Fatalf("precondition: the buffer-era www %+v has no issuer or version to lose", lw)
	}
	if _, ok := asmSwitchFind(stored, "cand.example.test"); !ok {
		t.Error("the candidate is missing from assets.json")
	}
	if _, ok := asmSwitchFind(stored, "192.0.2.21"); ok {
		t.Error("the listed-only literal is in assets.json")
	}
	// want is byte-identical to the stored files (above); compared in memory, as the parity test does.
	all := append(slices.Clone(legacy.Assets), a.bufferOf(a.run)...)
	for _, g := range append(asmParityGaps(legacy.Assets, want.Assets), asmParityChangeGaps(legacy.Changes, want.Changes, all)...) {
		if !slices.Contains(asmProjectionAccepted, g) {
			t.Errorf("the stored artifacts differ from the buffer-era output by %q, which is not an accepted gap", g)
		}
	}
}

// Run N is the last run of a buffer-era binary: its assets.json is Diff over its buffer, with the version, issuer, SANs
// and subject the durable model does not hold. Run N+1 sees the same network and is written from the projection. The
// accepted omissions are now real differences between the two files, and none of them is a change: no new, removed,
// pending or ownership-changed asset, no opened or closed port, no version or certificate change.
func TestASMProducerSwitchAfterABufferEraBaseline(t *testing.T) {
	a := newASMSwitchFixture(t)
	ctx, pg := context.Background(), a.s.m.pg
	a.asmSwitchScan(a.ctx)
	nowN := a.clock.Now().UTC()
	legacy := a.asmBufferEraDiff(a.run, nil, asm.DiffOptions{Complete: true, Now: nowN})
	if fin := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"run N"}`); fin["status"] != "complete" {
		t.Fatalf("finish run N: %v, want a complete run", fin)
	}
	// The buffer-era binary wrote this run's assets.json from the buffer: put that file in place of the projected one.
	doc, err := asm.MarshalAssets(legacy.Assets)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.PutASMRunArtifact(ctx, a.run, "assets.json", doc); err != nil {
		t.Fatal(err)
	}
	lw, _ := asmSwitchFind(legacy.Assets, "www.example.test")
	if lw.TLS == nil || lw.TLS.Issuer == "" || len(lw.TLS.SANs) == 0 || !slices.ContainsFunc(lw.Ports, func(p asm.Port) bool { return p.Port == 22 && p.Version != "" }) ||
		lw.HTTP == nil || len(lw.HTTP.Headers) == 0 || lw.HTTP.Server == "" {
		t.Fatalf("precondition: the buffer-era baseline www %+v lacks a version, issuer, SANs, HTTP headers or server", lw)
	}

	// Run N+1, a week later, through the same tools and network.
	a.clock.set(nowN.Add(7 * 24 * time.Hour))
	a.window = a.clock.Now().Add(3 * time.Hour)
	ctx2, run2 := a.asmFixture.run()
	a.asmSwitchScan(ctx2)
	if fin := a.mustOK(ctx2, "asm_finish_run", `{"summary":"run N+1"}`); fin["status"] != "complete" {
		t.Fatalf("finish run N+1: %v, want a complete run", fin)
	}
	ch := asmChangesOf(t, a, run2.ID)
	if ch.Initial || !ch.Complete {
		t.Fatalf("run N+1 changes %+v, want a complete run against the buffer-era baseline", ch)
	}
	if len(ch.NewAssets)+len(ch.RemovedAssets)+len(ch.PendingRemoval)+len(ch.OwnershipChanges)+len(ch.OpenedPorts)+len(ch.ClosedPorts)+
		len(ch.VersionChanges)+len(ch.CertificateChanges) != 0 {
		t.Errorf("run N+1 reports spurious changes against the buffer-era baseline:\n%+v", ch)
	}
	assets := asmAssetsOf(t, a, run2.ID)
	www, ok := asmSwitchFind(assets, "www.example.test")
	if !ok || !www.FirstSeen.Equal(lw.FirstSeen) || www.MissedRuns != 0 || !slices.Equal(www.NotRetained, []string{asm.NotRetainedVersion, asm.NotRetainedIssuer}) {
		t.Errorf("run N+1 www %+v (found %v), want the baseline's first_seen %v, no miss, marked not_retained", www, ok, lw.FirstSeen)
	}
	if www.TLS == nil || len(www.TLS.SANs) != 0 || www.HTTP == nil || www.HTTP.Status != lw.HTTP.Status || len(www.HTTP.Headers) != 0 || www.HTTP.Server != "" {
		t.Errorf("run N+1 www TLS %+v HTTP %+v: want the projection (no SANs, the status without headers or server)", www.TLS, www.HTTP)
	}
	for _, h := range []string{"cand.example.test"} {
		if c, ok := asmSwitchFind(assets, h); !ok || c.MissedRuns != 0 {
			t.Errorf("run N+1 %s %+v (found %v), want present without a miss", h, c, ok)
		}
	}
	// Run N+2 reads run N+1's projected file as its baseline (the strict reader accepts the marker) and again reports
	// no change.
	a.clock.set(nowN.Add(14 * 24 * time.Hour))
	a.window = a.clock.Now().Add(3 * time.Hour)
	ctx3, run3 := a.asmFixture.run()
	a.asmSwitchScan(ctx3)
	if fin := a.mustOK(ctx3, "asm_finish_run", `{"summary":"run N+2"}`); fin["status"] != "complete" {
		t.Fatalf("finish run N+2: %v, want a complete run", fin)
	}
	ch = asmChangesOf(t, a, run3.ID)
	if ch.Initial || len(ch.NewAssets)+len(ch.RemovedAssets)+len(ch.PendingRemoval)+len(ch.OwnershipChanges)+len(ch.OpenedPorts)+len(ch.ClosedPorts)+
		len(ch.VersionChanges)+len(ch.CertificateChanges) != 0 {
		t.Errorf("run N+2 against the projected baseline reports changes:\n%+v", ch)
	}
}

// A run whose observation could not be stored is not complete (observation_missing): the projection lacks a fact the
// run made, so the run removes, closes and resolves nothing on it. Against a baseline with www's ports, the complete
// buffer-era run would have reported nothing closed; a complete projected run without the fact would close a port.
func TestASMFinalizeFailsClosedOnAMissingObservation(t *testing.T) {
	baseline := func(a *asmActive) {
		asmBaselineRun(a.t, a, []asm.Asset{{Host: "www.example.test", IPs: []string{"192.0.2.10"}, Ownership: asm.OwnershipOwned,
			Ports:     []asm.Port{{Port: 22, Proto: "tcp", Service: "ssh"}, {Port: 443, Proto: "tcp", Service: "https"}},
			FirstSeen: a.clock.Now().Add(-48 * time.Hour), LastSeen: a.clock.Now().Add(-24 * time.Hour)}})
	}
	check := func(t *testing.T, a *asmActive) {
		t.Helper()
		run := a.reload(&db.ASMRun{ID: a.run})
		if run.Status != db.ASMRunPartial || run.Complete || run.StopReason != asmObservationMissing {
			t.Errorf("run %s complete=%v stop=%q, want partial %s", run.Status, run.Complete, run.StopReason, asmObservationMissing)
		}
		ch := asmChangesOf(t, a, a.run)
		if ch.Complete || len(ch.ClosedPorts)+len(ch.RemovedAssets)+len(ch.PendingRemoval)+len(ch.ResolvedFindings) != 0 {
			t.Errorf("changes %+v, want a partial run that closes, removes and resolves nothing", ch)
		}
		// The partial run's assets.json shows what it has (as any partial run), but it is never a baseline: the next run
		// is still diffed against the complete baseline with both ports.
		if www, ok := asmSwitchFind(asmAssetsOf(t, a, a.run), "www.example.test"); !ok || www.MissedRuns != 0 {
			t.Errorf("www %+v (found %v), want present without a miss", www, ok)
		}
		next, _, err := a.s.asmBaseline(context.Background(), &asmSession{run: &db.ASMRun{ID: a.run + 1_000_000, ScheduleID: a.sched.ID}})
		if w, ok := asmSwitchFind(next.Assets, "www.example.test"); err != nil || !ok || len(w.Ports) != 2 {
			t.Errorf("the next run's baseline www %+v (found %v, %v), want the complete baseline's two ports", w, ok, err)
		}
	}

	t.Run("a write that failed", func(t *testing.T) {
		a := newASMSwitchFixture(t)
		baseline(a)
		var failed bool
		a.s.asmRT().recordObs = func(ctx context.Context, in db.ASMObservationInput) (db.ASMObservationResult, error) {
			if in.Kind == "port_open" && in.Endpoint != nil && in.Endpoint.Port == 22 {
				failed = true
				return db.ASMObservationResult{}, errors.New("injected write failure")
			}
			return a.s.m.pg.RecordASMObservation(ctx, in)
		}
		a.asmSwitchScan(a.ctx)
		if !failed {
			t.Fatal("the injected failure was not reached")
		}
		a.mustOK(a.ctx, "asm_finish_run", `{"summary":"lost write"}`)
		if c := parseASMCounters(a.reload(&db.ASMRun{ID: a.run}).Counters); c[asmObservationWriteFailures] == 0 {
			t.Errorf("counters %v, want the write failure counted", c)
		}
		check(t, a)
	})

	t.Run("a fact the cut does not have", func(t *testing.T) {
		// The buffer has www's ports, the durable rows do not (an observation that was not committed when finalize read
		// them): no failure is counted, the comparison with the buffer finds the gap.
		a := newASMSwitchFixture(t)
		baseline(a)
		a.asmSwitchScan(a.ctx)
		if _, err := a.s.m.pg.Exec(`DELETE FROM asm_observations WHERE run_id = $1 AND endpoint_key IS NOT NULL`, a.run); err != nil {
			t.Fatal(err)
		}
		a.mustOK(a.ctx, "asm_finish_run", `{"summary":"cut"}`)
		if c := parseASMCounters(a.reload(&db.ASMRun{ID: a.run}).Counters); c[asmObservationWriteFailures] != 0 {
			t.Fatalf("counters %v: the case must not count a failure", c)
		}
		check(t, a)
	})
}

func TestASMProjectionMissing(t *testing.T) {
	owned := func(host string, ports ...int) asm.Asset {
		a := asm.Asset{Host: host, Ownership: asm.OwnershipOwned}
		for _, p := range ports {
			a.Ports = append(a.Ports, asm.Port{Port: p, Proto: "tcp"})
		}
		return a
	}
	buffer := []asm.Asset{owned("www.example.test", 22, 443), owned("api.example.test"), owned("192.0.2.10", 80),
		{Host: "cand.example.test", Ownership: asm.OwnershipUnverified}, {Host: "legacy.example.test", Ownership: asm.OwnershipOwned, Ports: []asm.Port{{Port: 8080}}}}
	projected := []asm.Asset{owned("WWW.example.test", 443, 8443), owned("192.0.2.10", 80), owned("legacy.example.test", 8080)}
	got := asmProjectionMissing(buffer, projected)
	want := []string{"api.example.test", "www.example.test 22/tcp"}
	if !slices.Equal(got, want) {
		t.Errorf("missing %q, want %q (a candidate is not compared; an extra projected port is no gap; an unset proto is tcp)", got, want)
	}
	if got := asmProjectionMissing(projected, projected); len(got) != 0 {
		t.Errorf("the projection against itself: %q", got)
	}
}

// A projection that cannot be built fails the finalize closed: the model's asm_finish_run is refused and stores nothing
// (no artifact, candidate record, listing or status); the runner then fails the run with projection_unavailable, and
// its salvage writes no assets.json (neither the projection, which it cannot read, nor the buffer's copy in its place).
func TestASMFinalizeFailsClosedWithoutAProjection(t *testing.T) {
	a := newASMSwitchFixture(t)
	ctx, pg := context.Background(), a.s.m.pg
	a.asmSwitchScan(a.ctx)
	a.s.asmRT().projectTx = func(*db.ASMRunTx) (asmProjection, error) { return asmProjection{}, errors.New("injected read failure") }

	if out, ref := a.call(a.ctx, "asm_finish_run", `{"summary":"no projection"}`); ref == "" || !strings.Contains(ref, "durable inventory cannot be read") {
		t.Fatalf("asm_finish_run without a projection: %v %q, want a refusal", out, ref)
	}
	if run := a.reload(&db.ASMRun{ID: a.run}); run.Status != db.ASMRunRunning {
		t.Fatalf("run %s after a failed finalize, want running", run.Status)
	}
	for _, q := range []string{`SELECT count(*) FROM asm_candidate_runs WHERE run_id = $1`, `SELECT count(*) FROM asm_candidate_observations WHERE run_id = $1`,
		`SELECT count(*) FROM asm_listed_addresses WHERE run_id = $1`,
		`SELECT count(*) FROM asm_run_artifacts WHERE run_id = $1 AND name IN ('changes.json', 'summary.md', 'coverage.json')`} {
		if n := asmCandCount(t, pg, q, a.run); n != 0 {
			t.Errorf("%s: %d rows after a rolled back finalize", q, n)
		}
	}

	// The runner's end: the same failure fails the run.
	run := a.reload(&db.ASMRun{ID: a.run})
	a.s.finishASMRun(ctx, run, "", ctx, ctx, "", "")
	run = a.reload(run)
	if run.Status != db.ASMRunFailed || run.StopReason != asmStopProjectionUnavailable || run.Complete {
		t.Fatalf("run %s stop %q complete %v, want failed %s", run.Status, run.StopReason, run.Complete, asmStopProjectionUnavailable)
	}
	if _, err := pg.GetASMRunArtifact(ctx, run.ID, "assets.json"); !errors.Is(err, db.ErrASMNotFound) {
		t.Errorf("a run failed without its projection has an assets.json (%v)", err)
	}
	if _, err := pg.GetASMRunArtifact(ctx, run.ID, "changes.json"); !errors.Is(err, db.ErrASMNotFound) {
		t.Errorf("a failed run has a changes.json (%v)", err)
	}
	sum, err := pg.GetASMRunArtifact(ctx, run.ID, "summary.md")
	if err != nil || !strings.Contains(string(sum.Content), "There is no assets.json") {
		t.Errorf("summary.md (%v):\n%s", err, sum.Content)
	}
	if _, err := pg.GetASMRunArtifact(ctx, run.ID, "findings.json"); err != nil {
		t.Errorf("findings.json of the failed run: %v", err)
	}
}

// A finalize that fails for a reason other than the projection (here its transaction is aborted after the projection
// was read, as a failed write or commit leaves it) rolls back; the runner fails the run finalize_failed, and neither the
// runner's flush nor the salvage writes the buffer's assets.json in place of the projection that was never committed
// (#386, review S1). Another failed run (agent_error, before any finalize) keeps the buffer's copy, as before.
func TestASMFinalizeFailedRunHasNoBufferAssets(t *testing.T) {
	a := newASMSwitchFixture(t)
	ctx, pg := context.Background(), a.s.m.pg
	a.asmSwitchScan(a.ctx)
	a.s.asmRT().projectTx = func(t *db.ASMRunTx) (asmProjection, error) {
		p, err := asmProjectFrom(asmProjectionReader{observations: t.RunObservations, candidates: t.RunCandidates, listed: t.RunListed})
		if err != nil {
			return p, err
		}
		_ = t.SetCounters([]byte("{")) // invalid jsonb: the transaction is aborted, every later write fails
		return p, nil
	}
	run := a.reload(&db.ASMRun{ID: a.run})
	a.s.finishASMRun(ctx, run, "", ctx, ctx, "", "")
	run = a.reload(run)
	if run.Status != db.ASMRunFailed || run.StopReason != asmStopFinalizeFailed {
		t.Fatalf("run %s stop %q, want failed %s", run.Status, run.StopReason, asmStopFinalizeFailed)
	}
	if _, err := pg.GetASMRunArtifact(ctx, run.ID, "assets.json"); !errors.Is(err, db.ErrASMNotFound) {
		t.Errorf("a run whose finalize failed has an assets.json (%v)", err)
	}
	if _, err := pg.GetASMRunArtifact(ctx, run.ID, "changes.json"); !errors.Is(err, db.ErrASMNotFound) {
		t.Errorf("a failed run has a changes.json (%v)", err)
	}
	sum, err := pg.GetASMRunArtifact(ctx, run.ID, "summary.md")
	if err != nil || !strings.Contains(string(sum.Content), "There is no assets.json") || !strings.Contains(string(sum.Content), "finishing the run failed") {
		t.Errorf("summary.md (%v):\n%s", err, sum.Content)
	}
	if _, err := pg.GetASMRunArtifact(ctx, run.ID, "findings.json"); err != nil {
		t.Errorf("findings.json of the failed run: %v", err)
	}
	// The salvage again (a restart) still writes none.
	if err := a.s.asmSalvageArtifacts(ctx, run.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.GetASMRunArtifact(ctx, run.ID, "assets.json"); !errors.Is(err, db.ErrASMNotFound) {
		t.Errorf("the salvage wrote an assets.json for a finalize_failed run (%v)", err)
	}
	for stop, want := range map[string]bool{asmStopProjectionUnavailable: true, asmStopFinalizeFailed: true, "agent_error": false, "interrupted": false} {
		if got := asmNoBufferAssets(&db.ASMRun{Status: db.ASMRunFailed, StopReason: stop}); got != want {
			t.Errorf("asmNoBufferAssets(failed %s) = %v, want %v", stop, got, want)
		}
	}
	if asmNoBufferAssets(&db.ASMRun{Status: db.ASMRunPartial, StopReason: asmStopFinalizeFailed}) {
		t.Error("a run that is not failed is refused its assets.json")
	}
}
