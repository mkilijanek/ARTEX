package server

// Upgrade from a database that release v0.8.9m wrote, seen from the server (#393, refs #386 and #325 M8). Test-only:
// no projection, migration or assets.json behaviour is changed or assumed; each test states what the code does today.
// The database side of the same upgrade is db/asm_upgrade_v089m_test.go.
//
// The history is the one v0.8.9m leaves: runs of earlier releases that exist only as assets.json and findings.json (the
// legacy runs, which the first start imports once, source legacy_import, coverage unverified), and then the runs of this
// binary, which write the durable model and diff against the newest complete run. Every run of this binary here is
// started with StartASMRun on the production pipeline with no model (noLLM), so no model call takes part in any outcome.
// Synthetic data only: asm-t.example, 203.0.113.0/24.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

var (
	upgEpoch        = time.Date(2025, 11, 1, 2, 0, 0, 0, time.UTC)  // when www was first seen, as the oldest artifact states it
	upgRetiredFirst = time.Date(2025, 12, 1, 2, 0, 0, 0, time.UTC)  // when a later removed host was first seen
	upgOlderStart   = time.Date(2026, 11, 24, 2, 0, 0, 0, time.UTC) // the older complete legacy run
	upgBaseStart    = time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)  // the newest complete legacy run: the baseline
)

const (
	upgWWW     = "www.asm-t.example"
	upgGone    = "gone.asm-t.example"
	upgRetired = "retired.asm-t.example"
)

// upgBaseline is a v0.8.9m database before the first run of this binary: two complete legacy runs imported on the first
// start, the older one with a host the newer one no longer has (removed), the newer one with a host that has missed one
// complete run, and a finding that no check can be tied to (one of a model, written before the findings carried a check
// reference).
type upgBaseline struct {
	f       *asmFixture
	nf      *asmNetFix
	dns     *asmDNSAnswers
	older   *db.ASMRun
	base    *db.ASMRun
	finding asm.Finding
}

func newUpgBaseline(t *testing.T) *upgBaseline {
	t.Helper()
	f, nf, dns := recheckFixture(t)
	ctx := context.Background()
	f.res.mu.Lock()
	f.res.names[upgRetired] = []string{"203.0.113.23"}
	f.res.mu.Unlock()
	f.look.mu.Lock()
	f.look.ct = []string{upgWWW, upgGone, upgRetired}
	f.look.mu.Unlock()

	olderSeen, baseSeen := upgOlderStart.Add(40*time.Minute), upgBaseStart.Add(40*time.Minute)
	ports := []asm.Port{{Port: 22, Proto: "tcp", Service: "ssh", Version: "2.0-OpenSSH_9.6p1 Ubuntu"},
		{Port: 80, Proto: "tcp", Service: "http", Version: "fixture/1.0"}, {Port: 443, Proto: "tcp", Service: "https"}}
	// The certificate of the fixture's TLS listener (the standard library's test certificate), as a legacy run stored it.
	tls := &asm.TLSInfo{Fingerprint: "468174fd18ae990a0a1e10568e30f9819a8acd23224c319f4ec3eb4f6f2980d9", Issuer: "O=Acme Co",
		NotAfter: time.Date(2084, 1, 29, 16, 0, 0, 0, time.UTC)}
	www := func(seen time.Time) asm.Asset {
		return asm.Asset{Host: upgWWW, IPs: []string{"203.0.113.10"}, Ownership: asm.OwnershipOwned, Ports: slices.Clone(ports), TLS: tls,
			HTTP: &asm.HTTPInfo{Status: 200}, FirstSeen: upgEpoch, LastSeen: seen}
	}
	gone := asm.Asset{Host: upgGone, IPs: []string{"203.0.113.22"}, Ownership: asm.OwnershipOwned, FirstSeen: upgEpoch, LastSeen: olderSeen}
	retired := asm.Asset{Host: upgRetired, IPs: []string{"203.0.113.23"}, Ownership: asm.OwnershipOwned, FirstSeen: upgRetiredFirst, LastSeen: olderSeen}
	apex := asm.Asset{Host: "asm-t.example", Ownership: asm.OwnershipUnverified, FirstSeen: upgEpoch, LastSeen: baseSeen}

	b := &upgBaseline{f: f, nf: nf, dns: dns}
	b.older = legacyServerRun(t, f.s, f.sched.ID, upgOlderStart, []asm.Asset{www(olderSeen), gone, retired}, nil)
	goneMissed := gone
	goneMissed.MissedRuns = 1
	b.base = legacyServerRun(t, f.s, f.sched.ID, upgBaseStart, []asm.Asset{www(baseSeen), goneMissed, apex}, nil)
	b.finding = asm.Finding{ID: asm.Fingerprint(upgWWW, "exposed_admin_console", asm.StableDetail(443, "tcp", "/admin", "admin")), Asset: upgWWW,
		Severity: asm.SeverityHigh, Title: "Admin console", Evidence: "/admin 200", CVE: []string{}, Status: asm.StatusExisting,
		Recommendation: "Restrict it", TicketSummary: "Admin console on www"}
	doc, err := asm.MarshalFindings([]asm.Finding{b.finding})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.m.pg.PutASMRunArtifact(ctx, b.base.ID, "findings.json", doc); err != nil {
		t.Fatal(err)
	}

	// The first start of the upgraded process imports the legacy history, once.
	res := f.s.asmImportLegacySchedules(ctx, db.DefaultASMLegacyImportLimits, []int64{f.sched.ID})
	if len(res.Failed) != 0 || len(res.Imported) != 1 || res.Imported[0].Counts.RunsImported != 2 {
		t.Fatalf("the import at the first start: %+v", res)
	}
	if v := f.s.asmCoverageVersion(ctx, b.base); v != 0 {
		t.Fatalf("the legacy baseline has coverage version %d, want 0", v)
	}
	return b
}

// legacyRows is the imported observations of the schedule as text, to compare before and after a run.
func (b *upgBaseline) legacyRows() string {
	b.f.t.Helper()
	var s string
	if err := b.f.s.m.pg.QueryRow(`SELECT COALESCE(string_agg(concat_ws(',', run_id, subject_key, kind, basis, source, fields::text, evidence_ref, observed_at, recorded_at), ';' ORDER BY run_id, subject_key, kind), '')
FROM asm_observations WHERE schedule_id = $1 AND source = $2`, b.f.sched.ID, db.ASMLegacyImportSource).Scan(&s); err != nil {
		b.f.t.Fatal(err)
	}
	return s
}

// assetRow is the schedule's durable asset row: its first and last sighting.
func (b *upgBaseline) assetRow(host string) (first, last time.Time) {
	b.f.t.Helper()
	if err := b.f.s.m.pg.QueryRow(`SELECT first_seen, last_seen FROM asm_assets WHERE schedule_id = $1 AND host = $2`, b.f.sched.ID, host).Scan(&first, &last); err != nil {
		b.f.t.Fatal(err)
	}
	return first.UTC(), last.UTC()
}

func (b *upgBaseline) baselineOf(run *db.ASMRun) int64 {
	b.f.t.Helper()
	base, err := b.f.s.m.pg.ASMBaselineOf(context.Background(), run)
	if err != nil || base == nil {
		b.f.t.Fatalf("baseline of run %d: %+v %v", run.ID, base, err)
	}
	return base.ID
}

func upgFindingStatus(f *asmFixture, run *db.ASMRun, id string) (asm.FindingStatus, bool) {
	f.t.Helper()
	for _, x := range e2eFindings(f, run) {
		if x.ID == id {
			return x.Status, true
		}
	}
	return "", false
}

// upgPin runs check as a named subtest that pins what the code does today for a decision that is not taken (the same
// convention as asmSwitchGaps in asm_switch_gaps_test.go). tag names the decision, for example PINS-OPEN-386(4); check
// returns "" while the current behaviour holds and the difference otherwise. A failure here is not a regression to fix
// by itself: it says the decision was taken or the behaviour changed, and the pin and its decision are updated together.
func upgPin(t *testing.T, tag, name string, check func() string) {
	t.Helper()
	t.Run(tag+" "+name, func(t *testing.T) {
		if msg := check(); msg != "" {
			t.Errorf("%s: this pins the current behaviour pending the decision it names; update it with the decision: %s", tag, msg)
		}
	})
}

// The first run of this binary on a v0.8.9m database, with the model off and a failed re-check of a baseline host: it
// diffs against the newest complete legacy run, keeps every legacy fact and its first_seen, removes and resolves nothing
// on evidence it does not have, counts nothing as seen that the legacy import wrote, and dials only what the scope
// allows. A second identical run is the same canonical result with the same durable identities and observations.
func TestUpgradeV089mFirstRunAfterUpgradeKeepsLegacyFactsAndReplays(t *testing.T) {
	b := newUpgBaseline(t)
	f, nf, ctx, pg := b.f, b.nf, context.Background(), b.f.s.m.pg
	start := f.clock.Now()
	if base, err := pg.LatestCompleteASMRun(ctx, f.sched.ID, 0); err != nil || base == nil || base.ID != b.base.ID {
		t.Fatalf("the baseline before the run: %+v (%v), want the newest complete legacy run %d", base, err, b.base.ID)
	}
	importedBefore, identitiesBefore := b.legacyRows(), e2eIdentities(f)
	if importedBefore == "" || len(identitiesBefore) == 0 {
		t.Fatal("the import wrote nothing: the comparisons below would prove nothing")
	}
	retiredFirst, _ := b.assetRow(upgRetired)
	if !retiredFirst.Equal(upgRetiredFirst) {
		t.Fatalf("the imported first_seen of the host the newer legacy run no longer has: %v, want %v", retiredFirst, upgRetiredFirst)
	}

	b.dns.set(upgGone, asmSERVFAIL)
	run1, ch1 := recheckRun(t, f, 0, start)
	if got := b.baselineOf(run1); got != b.base.ID {
		t.Fatalf("the run diffed against run %d, want the legacy baseline %d", got, b.base.ID)
	}
	if ch1.Initial || ch1.CoverageVersion != 1 || !ch1.Complete {
		t.Errorf("changes: initial=%v coverage_version=%d complete=%v", ch1.Initial, ch1.CoverageVersion, ch1.Complete)
	}

	// Carried legacy facts: the host whose re-check failed keeps its miss count (neither reset nor incremented), is not
	// removed, and is reported as an absence that is not proven.
	gone, ok := f.assetOf(run1, upgGone)
	if !ok || gone.MissedRuns != 1 || !gone.FirstSeen.Equal(upgEpoch) || !slices.Equal(gone.IPs, []string{"203.0.113.22"}) {
		t.Errorf("gone after a failed re-check: %+v (found %v), want it carried with one missed run", gone, ok)
	}
	if len(ch1.RemovedAssets) != 0 || len(ch1.PendingRemoval) != 0 || len(ch1.ClosedPorts) != 0 {
		t.Errorf("a failed re-check changed the inventory: removed %v pending %+v closed %+v", ch1.RemovedAssets, ch1.PendingRemoval, ch1.ClosedPorts)
	}
	if got := e2eUnverified(ch1, asm.FactAsset, upgGone); !slices.Equal(got, []string{asm.AbsenceReasonFailed}) {
		t.Errorf("unverified absences of gone: %v, want [%s]", got, asm.AbsenceReasonFailed)
	}

	// The presence epoch: a host of the baseline keeps the first_seen of the legacy artifact; last_seen is this run's.
	www, ok := f.assetOf(run1, upgWWW)
	if !ok || !www.FirstSeen.Equal(upgEpoch) || !www.LastSeen.After(start) || www.MissedRuns != 0 || len(www.Ports) != 3 {
		t.Errorf("www: %+v (found %v), want the legacy first_seen %v and this run's last_seen", www, ok, upgEpoch)
	}
	if first, _ := b.assetRow(upgWWW); !first.Equal(upgEpoch) {
		t.Errorf("the durable first_seen of www is %v after the run, want %v", first, upgEpoch)
	}
	if len(ch1.OpenedPorts) != 0 || len(ch1.VersionChanges) != 0 || len(ch1.CertificateChanges) != 0 || len(ch1.OwnershipChanges) != 0 {
		t.Errorf("an unchanged host reported changes: %+v", ch1)
	}

	// A host a legacy run removed and that now returns is new to the baseline.
	back, backFound := f.assetOf(run1, upgRetired)
	// Accepted behaviour, asserted as a regression guard and not pinned: the host is new to the baseline (the legacy
	// baseline no longer has it), and the durable row keeps the first sighting of the import (first_seen only moves outwards).
	if !slices.Equal(ch1.NewAssets, []string{upgRetired}) {
		t.Errorf("new assets %v, want only the returning %s", ch1.NewAssets, upgRetired)
	}
	if first, _ := b.assetRow(upgRetired); !first.Equal(upgRetiredFirst) {
		t.Errorf("the durable first_seen of the returning asset is %v, want the imported %v", first, upgRetiredFirst)
	}
	// PINS-OPEN-386(4): update when decided. Only this is pinned: assets.json restarts the first_seen of the returning asset
	// at the run's record time, while the durable row keeps the first sighting. The open decision is the meaning of
	// first_seen (asm_switch_gaps_test.go: "first_seen of a returning asset"); the producer is the buffer.
	upgPin(t, "PINS-OPEN-386(4)", "returning asset first_seen restarts in assets.json", func() string {
		if !backFound || back.FirstSeen.Before(start) {
			return fmt.Sprintf("returning asset in assets.json: %+v (found %v), want a first_seen at this run's record time (not before %v)", back, backFound, start)
		}
		return ""
	})

	// The finding no check can be tied to is never resolved by a run with a coverage version: it stays existing and the
	// absence is unverified, not resolved.
	if st, found := upgFindingStatus(f, run1, b.finding.ID); !found || st != asm.StatusExisting || len(ch1.ResolvedFindings) != 0 {
		t.Errorf("the legacy finding: status %q (found %v), resolved %+v", st, found, ch1.ResolvedFindings)
	}
	if got := unverifiedOf(ch1, asm.FactFinding, upgWWW); len(got) != 1 || got[0].FindingID != b.finding.ID || got[0].Reason != asm.AbsenceReasonNoTarget {
		t.Errorf("unverified absences of the finding: %+v, want one with reason %s", got, asm.AbsenceReasonNoTarget)
	}

	// Nothing the import wrote changed, nothing was imported again, every legacy identity is still there, and only the
	// addresses the scope allows were resolved or dialled (a name that did not resolve is not dialled).
	if got := b.legacyRows(); got != importedBefore {
		t.Errorf("the run changed the imported observations:\n%s\n---\n%s", importedBefore, got)
	}
	again := f.s.asmImportLegacySchedules(ctx, db.DefaultASMLegacyImportLimits, b.pendingOf())
	if len(again.Imported) != 0 || len(again.Failed) != 0 {
		t.Errorf("the pass after the run imported again: %+v", again)
	}
	idsAfter := e2eIdentities(f)
	for _, id := range identitiesBefore {
		if !slices.Contains(idsAfter, id) {
			t.Errorf("durable identity %q is gone after the run", id)
		}
	}
	for _, a := range nf.addrs() {
		if !strings.HasPrefix(a, "203.0.113.10:") && !strings.HasPrefix(a, "203.0.113.23:") {
			t.Errorf("dialled %s: only the two resolving owned hosts may be dialled (all: %v)", a, nf.addrs())
		}
	}
	if c := f.counters(run1); c[asmCtrLLMCalls] != 0 || c[asmCtrDetIncomplete] != 0 {
		t.Errorf("counters %v: the run must be deterministic and complete without a model", c)
	}

	// Replay: the same inputs give the same canonical result, the same facts and the same identities; the baseline moves
	// to the run, and its own baseline is the legacy run it replaced.
	obs1 := e2eObservations(f, run1.ID)
	run2, ch2 := recheckRun(t, f, 1, start)
	if b.baselineOf(run2) != run1.ID {
		t.Errorf("the second run diffed against %d, want the first run %d", b.baselineOf(run2), run1.ID)
	}
	if got := e2eObservations(f, run2.ID); !slices.Equal(got, obs1) {
		t.Errorf("observations differ between the replays:\n%v\n---\n%v", obs1, got)
	}
	for _, n := range []string{"assets.json", "findings.json"} {
		if a, c := e2eCanonical(t, f.artifact(run1, n)), e2eCanonical(t, f.artifact(run2, n)); a != c {
			t.Errorf("canonical %s differs between the replays:\n%s\n---\n%s", n, a, c)
		}
	}
	// The canonical form drops every time, so the epoch is asserted directly on the second run's assets.json: the legacy
	// first_seen of the baseline hosts and the first run's record time of the returning one are carried unchanged.
	for _, w := range []struct {
		host string
		want time.Time
	}{{upgWWW, upgEpoch}, {upgGone, upgEpoch}, {upgRetired, back.FirstSeen}} {
		if a, ok := f.assetOf(run2, w.host); !ok || !a.FirstSeen.Equal(w.want) {
			t.Errorf("%s in the second run: first_seen %v (found %v), want %v", w.host, a.FirstSeen, ok, w.want)
		}
	}
	if len(ch2.NewAssets) != 0 || len(ch2.RemovedAssets) != 0 || len(ch2.PendingRemoval) != 0 || len(ch2.ResolvedFindings) != 0 ||
		len(ch2.OpenedPorts) != 0 || len(ch2.ClosedPorts) != 0 || !slices.Equal(e2eUnverified(ch2, asm.FactAsset, upgGone), []string{asm.AbsenceReasonFailed}) {
		t.Errorf("the replay changed the inventory: %+v", ch2)
	}
	if !slices.Equal(e2eIdentities(f), idsAfter) {
		t.Errorf("identities differ between the replays:\n%v\n---\n%v", idsAfter, e2eIdentities(f))
	}
	if got := b.legacyRows(); got != importedBefore {
		t.Errorf("the replay changed the imported observations")
	}
	if base, err := pg.LatestCompleteASMRun(ctx, f.sched.ID, 0); err != nil || base == nil || base.ID != run2.ID {
		t.Errorf("the baseline after the replay: %+v (%v), want run %d", base, err, run2.ID)
	}
}

// pendingOf is the schedules of this test the import has no marker for (the suite shares one database, so a pass names
// its schedules).
func (b *upgBaseline) pendingOf() []int64 {
	b.f.t.Helper()
	pending, err := b.f.s.m.pg.ASMLegacyImportPending(context.Background())
	if err != nil {
		b.f.t.Fatal(err)
	}
	return slices.DeleteFunc(pending, func(id int64) bool { return id != b.f.sched.ID })
}

// An authoritative NXDOMAIN of a baseline host is qualifying evidence, and the legacy run's miss counts: a host that
// missed one complete legacy run and misses this one is removed at the threshold, by this binary's first run, without a
// model. The same run leaves the host that still resolves untouched.
func TestUpgradeV089mQualifyingAbsenceCountsTheLegacyMiss(t *testing.T) {
	b := newUpgBaseline(t)
	f := b.f
	start := f.clock.Now()
	b.dns.set(upgGone, asmNXDOMAIN)
	run, ch := recheckRun(t, f, 0, start)
	if o := f.covMap(run.ID)[asm.CheckDNS+" "+upgGone]; o != string(asm.CoverageEmpty)+"/NXDOMAIN" {
		t.Fatalf("dns_resolve of gone: %q", o)
	}
	// PINS-ADR0022-C4: update when decided. A miss counted by a legacy run (no coverage version) counts toward the
	// threshold of a run with a coverage version: ADR 0022 C4 reads a legacy run under the legacy rule and C2 carries the
	// accumulated count over. This is the current behaviour, not a decision recorded for the upgrade.
	upgPin(t, "PINS-ADR0022-C4", "legacy miss counts toward a qualifying removal", func() string {
		if !slices.Equal(ch.RemovedAssets, []string{upgGone}) || len(ch.PendingRemoval) != 0 {
			return fmt.Sprintf("removed %v pending %+v, want gone removed (one legacy miss and one qualifying miss, threshold %d)", ch.RemovedAssets, ch.PendingRemoval, ch.RemovalAfterRuns)
		}
		return ""
	})
	if _, ok := f.assetOf(run, upgGone); ok {
		t.Error("gone is still in assets.json")
	}
	if www, ok := f.assetOf(run, upgWWW); !ok || www.MissedRuns != 0 || !www.FirstSeen.Equal(upgEpoch) {
		t.Errorf("www: %+v (found %v)", www, ok)
	}
	if st, found := upgFindingStatus(f, run, b.finding.ID); !found || st != asm.StatusExisting {
		t.Errorf("the legacy finding after a removal of another asset: %q (found %v)", st, found)
	}
	// The durable history of the removed host is kept: removal is a state of the inventory, not a deletion of evidence.
	if first, _ := b.assetRow(upgGone); !first.Equal(upgEpoch) {
		t.Errorf("the durable first_seen of the removed host is %v, want %v", first, upgEpoch)
	}
}

// upgWindowResolver answers like the scripted resolver and closes the run's window right after it answered for name: the
// evidence of that name is recorded, everything after it is cut.
type upgWindowResolver struct {
	*asmDNSAnswers
	name     string
	onAnswer func()
}

func (r *upgWindowResolver) Resolve(ctx context.Context, name string) (asm.Resolution, error) {
	res, err := r.asmDNSAnswers.Resolve(ctx, name)
	if name == r.name {
		r.onAnswer()
	}
	return res, err
}

// A run of this binary that is cut by the window is partial even when it holds qualifying evidence: the authoritative
// NXDOMAIN of gone is recorded before the window closes, and it is the completeness of the run that keeps gone (at one
// missed run of the legacy baseline, one qualifying miss from removal) in the inventory. The run removes and resolves
// nothing, carries every legacy asset with its miss count, never becomes the baseline, and leaves the legacy baseline the
// reference of the next run. The control is the complete run of TestUpgradeV089mQualifyingAbsenceCountsTheLegacyMiss,
// which has the same evidence and removes gone.
func TestUpgradeV089mPartialRunAfterUpgradeRemovesAndResolvesNothing(t *testing.T) {
	b := newUpgBaseline(t)
	f, ctx, pg := b.f, context.Background(), b.f.s.m.pg
	b.dns.set(upgGone, asmNXDOMAIN)
	start, rt := f.clock.Now(), f.s.asmRT()
	rt.resolver = &upgWindowResolver{asmDNSAnswers: b.dns, name: upgGone, onAnswer: func() { f.clock.set(f.window.Add(time.Second)) }}
	run := f.mustRun(ASMRunRequest{})
	rt.resolver = b.dns
	f.clock.set(start)
	if run.Status != db.ASMRunPartial || run.Complete || run.StopReason != "window_closed" {
		t.Fatalf("run: %+v counters %s", run, run.Counters)
	}
	if o := f.covMap(run.ID)[asm.CheckDNS+" "+upgGone]; o != string(asm.CoverageEmpty)+"/NXDOMAIN" {
		t.Fatalf("dns_resolve of gone: %q, want the qualifying empty/NXDOMAIN recorded before the window closed", o)
	}
	ch, _ := f.changesOf(run)
	if ch.Complete || len(ch.RemovedAssets) != 0 || len(ch.PendingRemoval) != 0 || len(ch.ResolvedFindings) != 0 || len(ch.ClosedPorts) != 0 {
		t.Errorf("a partial run changed the inventory: %+v", ch)
	}
	for _, h := range []string{upgWWW, upgGone, "asm-t.example"} {
		if _, ok := f.assetOf(run, h); !ok {
			t.Errorf("baseline asset %s is missing from the partial run", h)
		}
	}
	if gone, _ := f.assetOf(run, upgGone); gone.MissedRuns != 1 || !gone.FirstSeen.Equal(upgEpoch) {
		t.Errorf("gone after a partial run: %d missed runs, first_seen %v, want the 1 of the legacy run and %v", gone.MissedRuns, gone.FirstSeen, upgEpoch)
	}
	if got := e2eUnverified(ch, asm.FactAsset, upgGone); !slices.Equal(got, []string{asm.AbsenceReasonRunIncomplete}) {
		t.Errorf("unverified absences of gone: %v, want [%s]: qualifying evidence in a run that is not complete", got, asm.AbsenceReasonRunIncomplete)
	}
	if www, _ := f.assetOf(run, upgWWW); !www.FirstSeen.Equal(upgEpoch) {
		t.Errorf("www first_seen %v after a partial run, want %v", www.FirstSeen, upgEpoch)
	}
	if st, found := upgFindingStatus(f, run, b.finding.ID); !found || st != asm.StatusExisting {
		t.Errorf("the legacy finding after a partial run: %q (found %v)", st, found)
	}
	for _, a := range b.nf.addrs() {
		if strings.HasPrefix(a, "203.0.113.22:") {
			t.Errorf("gone was dialled although it did not resolve: %s", a)
		}
	}
	if base, err := pg.LatestCompleteASMRun(ctx, f.sched.ID, 0); err != nil || base == nil || base.ID != b.base.ID {
		t.Errorf("the baseline after a partial run: %+v (%v), want the legacy run %d", base, err, b.base.ID)
	}
}

// A start whose context is cancelled imports nothing and leaves every schedule pending; the next start imports each once,
// and a start after that has nothing left to do. An imported schedule is untouched by a later pass over the others.
func TestUpgradeV089mStartupImportCancelledThenIdempotent(t *testing.T) {
	f := newASMFixture(t, "")
	pg, ctx := f.s.m.pg, context.Background()
	second, err := pg.CreateASMSchedule(ctx, db.ASMScheduleInput{Name: f.sched.Name + "-b", Cron: "0 2 * * 1", Timezone: "UTC", WindowStart: "01:00",
		WindowEnd: "05:00", Scope: f.sched.Scope, Limits: f.sched.Limits})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE id=$1`, second.ID) })
	seen := upgBaseStart.Add(40 * time.Minute)
	history := []asm.Asset{{Host: upgWWW, IPs: []string{"203.0.113.10"}, Ownership: asm.OwnershipOwned, FirstSeen: upgEpoch, LastSeen: seen}}
	for _, sid := range []int64{f.sched.ID, second.ID} {
		legacyServerRun(t, f.s, sid, upgBaseStart, history, nil)
	}
	mine := []int64{f.sched.ID, second.ID}
	count := func(q string) (n int) {
		t.Helper()
		if err := pg.QueryRow(q, mine[0], mine[1]).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const markers = `SELECT count(*) FROM asm_legacy_imports WHERE schedule_id IN ($1, $2)`
	const observations = `SELECT count(*) FROM asm_observations WHERE schedule_id IN ($1, $2)`

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	res := f.s.asmImportLegacySchedules(cancelled, db.DefaultASMLegacyImportLimits, mine)
	if len(res.Imported) != 0 || len(res.Failed) != 2 {
		t.Fatalf("a cancelled start: %+v", res)
	}
	for _, id := range mine {
		if !errors.Is(res.Failed[id], context.Canceled) {
			t.Errorf("schedule %d: %v, want the cancellation", id, res.Failed[id])
		}
	}
	if count(markers) != 0 || count(observations) != 0 {
		t.Errorf("a cancelled start left %d markers and %d observations", count(markers), count(observations))
	}
	pending, err := pg.ASMLegacyImportPending(ctx)
	if err != nil || !slices.Contains(pending, mine[0]) || !slices.Contains(pending, mine[1]) {
		t.Errorf("pending after a cancelled start: %v (%v), want both schedules", pending, err)
	}

	res = f.s.asmImportLegacySchedules(ctx, db.DefaultASMLegacyImportLimits, mine)
	if len(res.Failed) != 0 || len(res.Imported) != 2 {
		t.Fatalf("the next start: %+v", res)
	}
	for _, r := range res.Imported {
		if r.AlreadyImported || r.Counts.RunsImported != 1 || r.Counts.Observations != 1 {
			t.Errorf("import report %+v, want one run and one observation", r)
		}
	}
	if count(markers) != 2 || count(observations) != 2 {
		t.Errorf("after the import: %d markers and %d observations, want 2 and 2", count(markers), count(observations))
	}
	state := func() string {
		var s string
		if err := pg.QueryRow(`SELECT concat_ws('|',
  (SELECT string_agg(concat_ws(',', schedule_id, asset_key, host, ownership, first_seen, last_seen), ';' ORDER BY schedule_id, asset_key) FROM asm_assets WHERE schedule_id IN ($1, $2)),
  (SELECT string_agg(concat_ws(',', schedule_id, run_id, subject_key, kind, source, fields::text, observed_at, recorded_at), ';' ORDER BY schedule_id, run_id, subject_key, kind) FROM asm_observations WHERE schedule_id IN ($1, $2)),
  (SELECT string_agg(concat_ws(',', schedule_id, counts::text, over_cap, completed_at), ';' ORDER BY schedule_id) FROM asm_legacy_imports WHERE schedule_id IN ($1, $2)),
  (SELECT string_agg(concat_ws(',', schedule_id, run_id, artifact_sha256, observations), ';' ORDER BY schedule_id, run_id) FROM asm_legacy_import_runs WHERE schedule_id IN ($1, $2)))`,
			mine[0], mine[1]).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	imported := state()
	pending, err = pg.ASMLegacyImportPending(ctx)
	if err != nil || slices.Contains(pending, mine[0]) || slices.Contains(pending, mine[1]) {
		t.Errorf("pending after the import: %v (%v), want neither schedule", pending, err)
	}
	// A later start passes the schedules again (a start does not know which are done) and changes nothing.
	again := f.s.asmImportLegacySchedules(ctx, db.DefaultASMLegacyImportLimits, mine)
	if len(again.Failed) != 0 || len(again.Imported) != 0 {
		t.Errorf("a pass over imported schedules: %+v, want nothing imported and nothing failed", again)
	}
	if got := state(); got != imported {
		t.Errorf("a later start changed the imported rows:\n%s\n---\n%s", imported, got)
	}
}

// Sources that disagree about a host, in a run of this binary, against a baseline written by v0.8.9m: the projection marks
// the conflict with every competing value and picks none, and the diff keeps the last verified value of the baseline,
// reports no change from a disagreement, and removes, closes and resolves nothing it relates to. Without the second
// source the same run does close the port and resolve the finding, so the guard is the conflict and nothing else. The
// result is the same in any order of the rows and is a file the next run reads as a baseline.
func TestUpgradeV089mConflictingSourcesKeepTheLastVerifiedBaseline(t *testing.T) {
	f := newASMFixture(t, "")
	pg, ctx := f.s.m.pg, context.Background()
	seen := upgBaseStart.Add(40 * time.Minute)
	fp := strings.Repeat("ab", 32)
	// No tls.issuer, no not_after and no port banner version: the projection never holds them (the #386 blockers "tls.issuer"
	// and "ports[].version: banner text", decision #386(3)) and Diff reads their absence as a change. This fixture avoids
	// them on purpose, so the conflict handling is tested alone; it says nothing about those two gaps.
	www := asm.Asset{Host: upgWWW, IPs: []string{"203.0.113.10"}, Ownership: asm.OwnershipOwned,
		Ports:     []asm.Port{{Port: 22, Proto: "tcp", Service: "ssh"}, {Port: 443, Proto: "tcp", Service: "https"}},
		TLS:       &asm.TLSInfo{Fingerprint: fp},
		FirstSeen: upgEpoch, LastSeen: seen}
	baseRun := legacyServerRun(t, f.s, f.sched.ID, upgBaseStart, []asm.Asset{www}, nil)
	finding := asm.Finding{ID: asm.Fingerprint(upgWWW, "exposed_admin_console", asm.StableDetail(443, "tcp", "/admin", "admin")), Asset: upgWWW,
		Severity: asm.SeverityHigh, Title: "Admin console", Evidence: "/admin 200", CVE: []string{}, Status: asm.StatusExisting}
	findings, err := asm.MarshalFindings([]asm.Finding{finding})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.PutASMRunArtifact(ctx, baseRun.ID, "findings.json", findings); err != nil {
		t.Fatal(err)
	}

	// A run of this binary: two sources of one fact, written through the durable path (side by side, 5023).
	_, run := f.run()
	at := f.clock.Now().UTC()
	ep := func() *db.ASMEndpointInput {
		return &db.ASMEndpointInput{IP: netip.MustParseAddr("203.0.113.10"), Port: 443, Transport: "tcp", Scheme: "https", VHost: upgWWW}
	}
	rec := func(source, kind string, fields map[string]any, withEndpoint bool, when time.Time) {
		in := db.ASMObservationInput{ScheduleID: f.sched.ID, RunID: run.ID, Source: source, Kind: kind, ObservedAt: when, Fields: fields,
			Asset: db.ASMAssetInput{Host: upgWWW, Ownership: asm.OwnershipOwned}}
		if withEndpoint {
			in.Endpoint = ep()
		}
		if res, err := pg.RecordASMObservation(ctx, in); err != nil || res.Replay {
			t.Fatalf("record %s/%s: %+v %v", source, kind, res, err)
		}
	}
	rec("dns", "dns_a", map[string]any{"addrs": []string{"203.0.113.10"}}, false, at)
	rec("ct_passive", "dns_a", map[string]any{"addrs": []string{"203.0.113.11"}}, false, at)
	rec("active_scan", "port_open", map[string]any{}, true, at.Add(time.Minute))
	rec("active_scan", "tls", map[string]any{"fingerprint": fp}, true, at.Add(time.Minute))
	rec("zz_rescan", "tls", map[string]any{"fingerprint": strings.Repeat("cd", 32)}, true, at.Add(2*time.Minute))

	proj, err := f.s.asmProjectRun(ctx, f.sched.ID, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	pw, ok := asmSwitchFind(proj.Assets, upgWWW)
	if !ok {
		t.Fatalf("the projection has no www: %+v", proj.Assets)
	}
	conflicts := map[string]asm.FieldConflict{}
	for _, c := range pw.Conflicts {
		conflicts[c.Field] = c
	}
	if len(conflicts) != 2 || conflicts["ips"].Projected != asm.ConflictObservedCandidates || conflicts["tls.fingerprint"].Projected != asm.ConflictWithheld {
		t.Fatalf("conflicts %+v, want ips (observed candidates) and tls.fingerprint (withheld)", pw.Conflicts)
	}
	if pw.TLS != nil && pw.TLS.Fingerprint != "" {
		t.Errorf("a conflicting fingerprint was projected: %q", pw.TLS.Fingerprint)
	}
	var sources []string
	for _, c := range conflicts["tls.fingerprint"].Candidates {
		sources = append(sources, c.Source)
	}
	if !slices.Equal(sources, []string{"active_scan", "zz_rescan"}) {
		t.Errorf("the candidates of the fingerprint come from %v, want both sources", sources)
	}

	// The baseline is a v0.8.9m-shaped file (made with the current MarshalAssets, whose single-source output equals the tag's, see the replay test): read as the run's baseline by the code that reads it.
	base, hasBase, err := f.s.asmBaseline(ctx, &asmSession{run: run})
	if err != nil || !hasBase || len(base.Assets) != 1 || len(base.Findings) != 1 {
		t.Fatalf("baseline %+v %v (%v)", base, hasBase, err)
	}
	now := at.Add(time.Hour)
	res := asm.Diff(base, asm.Snapshot{Assets: proj.Assets}, asm.DiffOptions{Complete: true, Now: now})
	got, ok := asmSwitchFind(res.Assets, upgWWW)
	if !ok || got.TLS == nil || got.TLS.Fingerprint != fp || !got.FirstSeen.Equal(upgEpoch) || got.MissedRuns != 0 {
		t.Fatalf("www after the diff: %+v (found %v), want the baseline's fingerprint and first_seen", got, ok)
	}
	if len(res.Changes.CertificateChanges) != 0 || len(res.Changes.VersionChanges) != 0 || len(res.Changes.ClosedPorts) != 0 ||
		len(res.Changes.RemovedAssets) != 0 || len(res.Changes.ResolvedFindings) != 0 {
		t.Errorf("a disagreement changed the inventory: %+v", res.Changes)
	}
	if !slices.ContainsFunc(got.Ports, func(p asm.Port) bool { return p.Port == 22 && p.Service == "ssh" }) {
		t.Errorf("port 22 was not carried over: %+v", got.Ports)
	}
	for _, c := range got.Conflicts {
		if c.Field == "tls.fingerprint" && c.Projected != asm.ConflictLastVerified {
			t.Errorf("the diffed conflict says %q, want %q", c.Projected, asm.ConflictLastVerified)
		}
	}
	if len(res.Findings) != 1 || res.Findings[0].Status != asm.StatusExisting {
		t.Errorf("findings %+v, want the finding kept as existing", res.Findings)
	}

	// Control: the same run with only the first source of each fact closes the port and resolves the finding.
	single := slices.DeleteFunc(slices.Clone(mustListObs(t, f, run.ID)), func(o db.ASMRunObservation) bool { return o.Source == "ct_passive" || o.Source == "zz_rescan" })
	ctl := asm.Diff(base, asm.Snapshot{Assets: asmProject(single).Assets}, asm.DiffOptions{Complete: true, Now: now})
	if !slices.ContainsFunc(ctl.Changes.ClosedPorts, func(p asm.PortRef) bool { return p.Port == 22 }) || len(ctl.Changes.ResolvedFindings) != 1 {
		t.Errorf("control without the second sources: closed %+v resolved %+v, want port 22 closed and the finding resolved", ctl.Changes.ClosedPorts, ctl.Changes.ResolvedFindings)
	}
	if doc, err := asm.MarshalAssets(asmProject(single).Assets); err != nil || bytes.Contains(doc, []byte(`"conflicts"`)) {
		t.Errorf("a single-source assets.json carries a conflicts key (%v): the layout of v0.8.9m must be unchanged", err)
	}

	// Replay: the rows in another order give the same bytes, and the written file is readable as a baseline again.
	all := mustListObs(t, f, run.ID)
	rev := slices.Clone(all)
	slices.Reverse(rev)
	a, err := asm.MarshalAssets(asmProject(all).Assets)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := asm.MarshalAssets(asmProject(rev).Assets); err != nil || !bytes.Equal(a, c) {
		t.Errorf("the projection depends on the order of the rows (%v):\n%s\n---\n%s", err, a, c)
	}
	written, err := asm.MarshalAssets(res.Assets)
	if err != nil {
		t.Fatal(err)
	}
	if back, err := asm.ParseSnapshot(written, nil); err != nil || len(back.Assets) != 1 || len(back.Assets[0].Conflicts) != len(got.Conflicts) {
		t.Errorf("the diffed assets.json is not readable as a baseline: %+v (%v)", back, err)
	}
}

func mustListObs(t *testing.T, f *asmFixture, runID int64) []db.ASMRunObservation {
	t.Helper()
	obs, err := f.s.m.pg.ListASMRunObservations(context.Background(), f.sched.ID, runID)
	if err != nil {
		t.Fatal(err)
	}
	return obs
}

// ---- the output of the v0.8.9m tag, replayed -------------------------------------------------------------------------

// upgReplayDir holds the inputs of four consecutive runs and the assets.json, findings.json and changes.json that the
// functions asm.Diff, asm.MarshalAssets, asm.MarshalFindings and asm.MarshalChanges of the v0.8.9m tag (commit 5f515ca4)
// produce for those hand-made inputs; its README names how they were made. This is the tag's diff and encoder, not its
// projection or asmFinalize path, and the inputs are not a recording of a run. They are synthetic (example.com, example.net,
// 192.0.2.0/24, 198.51.100.0/24, 2001:db8::/32).
const upgReplayDir = "../asm/testdata/upgrade_v089m/"

type upgReplayStep struct {
	Name            string              `json:"name"`
	Now             time.Time           `json:"now"`
	Complete        bool                `json:"complete"`
	CoverageVersion int                 `json:"coverage_version"`
	Coverage        []asm.CoverageEntry `json:"coverage"`
	ScannedPorts    map[string][]int    `json:"scanned_ports"`
	Inventory       []string            `json:"inventory"`
	Assets          []asm.Asset         `json:"assets"`
	Findings        []asm.Finding       `json:"findings"`
}

func upgReplaySteps(t *testing.T) []upgReplayStep {
	t.Helper()
	raw, err := os.ReadFile(upgReplayDir + "inputs.json")
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Steps []upgReplayStep `json:"steps"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	if len(in.Steps) != 4 {
		t.Fatalf("%d steps in the inputs, want 4", len(in.Steps))
	}
	return in.Steps
}

func upgGolden(t *testing.T, n int, step upgReplayStep, kind string) []byte {
	t.Helper()
	raw, err := os.ReadFile(fmt.Sprintf("%sstep%d_%s.%s.json", upgReplayDir, n, step.Name, kind))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.TrimRight(raw, "\n") // the files hold the bytes of the artifact; an editor may have added a line end
}

// The current Diff, given the inputs of four runs that v0.8.9m diffed (the legacy rule and the coverage-qualified rule,
// complete and partial, with an inventory), writes the very bytes the v0.8.9m tag's functions write, run after run, each against the
// artifacts of the run before it as that output stores them. No source disagrees in these runs, so the
// conflict marker (#561) must not appear: single-source output is unchanged. Restarting the replay from any stored step
// gives the same result.
func TestUpgradeV089mReplayOfTagOutputIsByteIdentical(t *testing.T) {
	steps := upgReplaySteps(t)
	replay := func(from int) {
		t.Helper()
		var base asm.Snapshot
		if from > 0 {
			prev := steps[from-1]
			var err error
			if base, err = asm.ParseSnapshot(upgGolden(t, from, prev, "assets"), upgGolden(t, from, prev, "findings")); err != nil {
				t.Fatalf("the artifacts of step %d are not readable as a baseline: %v", from, err)
			}
		}
		for i := from; i < len(steps); i++ {
			s := steps[i]
			opts := asm.DiffOptions{Complete: s.Complete, Now: s.Now, CoverageVersion: s.CoverageVersion, Inventory: s.Inventory, ScannedPorts: s.ScannedPorts}
			if s.CoverageVersion != 0 {
				m := &asm.CoverageManifest{}
				for _, e := range s.Coverage {
					if err := m.Add(e); err != nil {
						t.Fatal(err)
					}
				}
				opts.Coverage = m
			}
			r := asm.Diff(base, asm.Snapshot{Assets: s.Assets, Findings: s.Findings}, opts)
			assets, err1 := asm.MarshalAssets(r.Assets)
			findings, err2 := asm.MarshalFindings(r.Findings)
			changes, err3 := asm.MarshalChanges(r.Changes)
			if err := errors.Join(err1, err2, err3); err != nil {
				t.Fatal(err)
			}
			for kind, got := range map[string][]byte{"assets": assets, "findings": findings, "changes": changes} {
				if want := upgGolden(t, i+1, s, kind); !bytes.Equal(got, want) {
					t.Errorf("replay from step %d, step %d (%s) %s.json differs from the output of the v0.8.9m tag:\n%s\n---\n%s", from+1, i+1, s.Name, kind, want, got)
				}
			}
			if bytes.Contains(assets, []byte(`"conflicts"`)) {
				t.Errorf("step %d: a conflicts marker without a disagreement", i+1)
			}
			var err error
			if base, err = asm.ParseSnapshot(upgGolden(t, i+1, s, "assets"), upgGolden(t, i+1, s, "findings")); err != nil {
				t.Fatalf("step %d: the output of the v0.8.9m tag is not readable as a baseline: %v", i+1, err)
			}
		}
	}
	for from := range steps {
		replay(from)
	}

	// What the tag's artifacts say, so that the byte comparison above is not of four empty files: the facts of the
	// coverage-qualified runs, as v0.8.9m decided them.
	changes := func(n int) asm.Changes {
		t.Helper()
		var c asm.Changes
		if err := json.Unmarshal(upgGolden(t, n, steps[n-1], "changes"), &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	c2, c3, c4 := changes(2), changes(3), changes(4)
	if !slices.Equal(c2.NewAssets, []string{"new.example.com"}) || len(c2.PendingRemoval) != 1 || c2.PendingRemoval[0].Asset != "old.example.com" || len(c2.ResolvedFindings) != 1 ||
		len(c2.VersionChanges) != 1 || len(c2.CertificateChanges) == 0 || !slices.Equal(c2.PossiblyDecommissioned, []string{"decom.example.com"}) {
		t.Errorf("step 2 (legacy rule): %+v", c2)
	}
	if !slices.Equal(c3.RemovedAssets, []string{"old.example.com"}) || len(c3.ClosedPorts) != 1 || c3.ClosedPorts[0].Port != 80 || len(c3.ResolvedFindings) != 0 ||
		!slices.Equal(e2eUnverified(c3, asm.FactAsset, "api.example.com"), []string{asm.AbsenceReasonNoEntry}) ||
		!slices.Equal(e2eUnverified(c3, asm.FactAsset, "mail.example.com"), []string{asm.AbsenceReasonFailed}) ||
		!slices.Equal(e2eUnverified(c3, asm.FactFinding, "www.example.com"), []string{asm.AbsenceReasonNoTarget}) {
		t.Errorf("step 3 (coverage, complete): %+v", c3)
	}
	if c4.Complete || len(c4.RemovedAssets) != 0 || len(c4.ClosedPorts) != 0 || len(c4.ResolvedFindings) != 0 ||
		!slices.Equal(e2eUnverified(c4, asm.FactAsset, "api.example.com"), []string{asm.AbsenceReasonRunIncomplete}) {
		t.Errorf("step 4 (coverage, partial): %+v", c4)
	}
}
