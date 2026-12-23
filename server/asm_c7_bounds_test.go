package server

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Conformance tests of the C7 bounds and non-retained values from the server (ADR 0022 section 2.4, #386, owner
// decision of 2026-12-22). They drive the real tools of the synthetic schedule of asm_switch_gaps_test.go
// (example.test; owned 192.0.2.0/25 and 2001:db8:1::/48; candidates in 192.0.2.128/25). The assets.json producer is
// the run's buffer throughout: nothing here switches it.

func asmCandCount(t *testing.T, pg *db.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := pg.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// asmBaselineRun stores a complete run with assets.json and an empty findings.json, readable as the baseline.
func asmBaselineRun(t *testing.T, a *asmActive, assets []asm.Asset) *db.ASMRun {
	t.Helper()
	r := legacyServerRun(t, a.s, a.sched.ID, a.clock.Now().Add(-24*time.Hour), assets, nil)
	if _, err := a.s.m.pg.PutASMRunArtifact(context.Background(), r.ID, "findings.json", []byte("[]")); err != nil {
		t.Fatal(err)
	}
	return r
}

// bufferOf is the run's buffer as the live tools filled it: the input asmFinalize diffs (the legacy producer).
func (a *asmActive) bufferOf(runID int64) []asm.Asset {
	a.t.Helper()
	buf, err := a.s.asmBuf(context.Background(), runID)
	if err != nil {
		a.t.Fatal(err)
	}
	return buf.snapshot().Assets
}

// A candidate is stored at finalize as unverified metadata only: in the candidate tables with its addresses, never in
// the verified inventory, with no coverage entry, no probe and no scope effect; an owned IP literal recorded without a
// port is not evidence either (no verified or candidate row, only its listing, asm_listed.go). The projection shows the
// candidate as assets.json does.
func TestASMFinalizeStoresCandidatesAsUnverifiedMetadata(t *testing.T) {
	a := newASMSwitchFixture(t)
	ctx, pg := context.Background(), a.s.m.pg
	for _, h := range []string{"www.example.test", "cand.example.test", "192.0.2.21"} {
		a.record(h)
	}
	// Never probed: every active tool refuses the candidate.
	for _, tool := range []string{"asm_port_scan", "asm_service_probe", "asm_tls_inspect", "asm_http_fingerprint"} {
		args := `{"host":"cand.example.test"}`
		if tool == "asm_service_probe" {
			args = `{"host":"cand.example.test","port":22}`
		}
		if out, ref := a.call(a.ctx, tool, args); ref == "" {
			t.Errorf("%s on a candidate was not refused: %v", tool, out)
		}
	}
	covBefore := a.covPairs(a.run)
	if fin := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"c7"}`); fin["status"] == "" {
		t.Fatalf("finish: %v", fin)
	}
	if got := a.covPairs(a.run); !slices.Equal(got, covBefore) {
		t.Errorf("finalize changed the coverage manifest:\n%v\n%v", covBefore, got)
	}
	for _, h := range []string{"cand.example.test", "192.0.2.21"} {
		if n := asmCandCount(t, pg, `SELECT count(*) FROM asm_assets WHERE schedule_id=$1 AND host=$2`, a.sched.ID, h); n != 0 {
			t.Errorf("%s has %d verified asset rows", h, n)
		}
	}
	if n := asmCandCount(t, pg, `SELECT count(*) FROM asm_candidate_assets WHERE schedule_id=$1 AND host='192.0.2.21'`, a.sched.ID); n != 0 {
		t.Errorf("the owned IP literal became a candidate row (%d)", n)
	}
	cands, notice, err := pg.ListASMRunCandidates(ctx, a.sched.ID, a.run)
	if err != nil || notice == nil || !notice.Complete() || notice.Offered != 1 || len(cands) != 1 {
		t.Fatalf("candidates %+v notice %+v (%v), want the one candidate and a complete notice", cands, notice, err)
	}
	if c := cands[0]; c.Host != "cand.example.test" || !slices.Equal(c.IPs, []string{"192.0.2.200", "2001:db8:2::200"}) || c.ThirdParty {
		t.Errorf("stored candidate %+v", c)
	}
	// The projection (still not the producer) has the candidate as the buffer had it: unverified, no ports, no TLS or
	// HTTP; the owned literal without a port is absent and only listed (owner decisions on #386 of 2026-12-23).
	p, err := a.s.asmProjectRun(ctx, a.sched.ID, a.run)
	if err != nil {
		t.Fatal(err)
	}
	pc, ok := asmSwitchFind(p.Assets, "cand.example.test")
	if !ok || pc.Ownership != asm.OwnershipUnverified || len(pc.Ports) != 0 || pc.TLS != nil || pc.HTTP != nil || !slices.Equal(pc.IPs, cands[0].IPs) {
		t.Errorf("projected candidate %+v (found %v)", pc, ok)
	}
	if _, ok := asmSwitchFind(p.Assets, "192.0.2.21"); ok || p.CandidatesUnknown || !slices.Equal(p.Listed, []string{"192.0.2.21"}) {
		t.Errorf("projection: literal present %v, candidates unknown %v, listed %v", ok, p.CandidatesUnknown, p.Listed)
	}
	// assets.json is still the buffer's: the candidate is there as before; the listed-only literal is not a present
	// asset on the buffer path either (Q1, Q4).
	doc := a.artifact(&db.ASMRun{ID: a.run}, "assets.json")
	if !strings.Contains(doc, `"cand.example.test"`) || strings.Contains(doc, `"192.0.2.21"`) {
		t.Errorf("assets.json: want the candidate and not the listed-only literal:\n%s", doc)
	}
}

// Over the per-run cap the selection keeps the baseline's references first and records the truncation explicitly:
// in the notice, the run's counters and its summary. When the references alone exceed the cap, nothing is written and
// the record is refused. assets.json (the buffer) is unchanged in both cases.
func TestASMFinalizeCandidateCapIsExplicit(t *testing.T) {
	hosts := []string{"c1.example.test", "c2.example.test", "c3.example.test"}
	setup := func(t *testing.T) *asmActive {
		a := newASMSwitchFixture(t)
		for i, h := range hosts {
			a.res.names[h] = []string{fmt.Sprintf("192.0.2.%d", 201+i)}
		}
		a.s.asmRT().candidates = &db.ASMCandidateLimits{PerRun: 2, Observations: 4, Assets: 4}
		return a
	}
	key := func(a *asmActive, h string) string {
		k, err := asm.AssetKey(a.sched.ID, h)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}

	t.Run("truncated", func(t *testing.T) {
		a := setup(t)
		byKey := slices.Clone(hosts)
		slices.SortFunc(byKey, func(x, y string) int { return strings.Compare(key(a, x), key(a, y)) })
		ref := byKey[2] // the largest key: key order alone would drop it
		// stale is a baseline candidate the run does not record. A truncated record keeps every baseline reference, but
		// a candidate's absence from a truncated set must not, on its own, count a miss (owner decision Q-A on #386 of
		// 2026-12-23; this test asserted one miss before): it is carried unchanged on both paths.
		base := []asm.Asset{{Host: ref, IPs: []string{"192.0.2.250"}, Ownership: asm.OwnershipUnverified, FirstSeen: a.clock.Now(), LastSeen: a.clock.Now()},
			{Host: "stale.example.test", IPs: []string{"192.0.2.251"}, Ownership: asm.OwnershipUnverified, FirstSeen: a.clock.Now(), LastSeen: a.clock.Now()}}
		asmBaselineRun(t, a, base)
		for _, h := range hosts {
			a.record(h)
		}
		a.mustOK(a.ctx, "asm_finish_run", `{"summary":"cap"}`)
		cands, n, err := a.s.m.pg.ListASMRunCandidates(context.Background(), a.sched.ID, a.run)
		if err != nil || n == nil || n.Offered != 3 || n.Recorded != 2 || n.Truncated != 1 || n.Refused || n.Complete() {
			t.Fatalf("notice %+v (%v)", n, err)
		}
		var got []string
		for _, c := range cands {
			got = append(got, c.Host)
		}
		if !slices.Contains(got, ref) || !slices.Contains(got, byKey[0]) || slices.Contains(got, byKey[1]) {
			t.Errorf("recorded %v, want the baseline reference %s and the smallest key %s", got, ref, byKey[0])
		}
		c := a.asmFixture.counters(&db.ASMRun{ID: a.run})
		if c[asmCtrCandidatesTruncated] != 1 || c[asmCtrCandidatesRecorded] != 2 {
			t.Errorf("counters %v", c)
		}
		if s := a.artifact(&db.ASMRun{ID: a.run}, "summary.md"); !strings.Contains(s, "truncated 1") {
			t.Errorf("the summary does not state the truncation:\n%s", s)
		}
		// Since the producer switch (#386) assets.json is Diff over the projection, which has the stored selection only:
		// the candidate the per-run cap cut is not in it (the notice, the counters and the summary state the cut). Before
		// the switch the buffer listed all three.
		doc := a.artifact(&db.ASMRun{ID: a.run}, "assets.json")
		for _, h := range hosts {
			if want := h != byKey[1]; strings.Contains(doc, `"`+h+`"`) != want {
				t.Errorf("assets.json has %s: %v, want %v (the stored selection)", h, !want, want)
			}
		}
		p, err := a.s.asmProjectRun(context.Background(), a.sched.ID, a.run)
		if err != nil || !p.CandidatesUnknown {
			t.Fatalf("the projection of a truncated run does not say its candidates are unknown (%v)", err)
		}
		r := asm.Diff(asm.Snapshot{Assets: base}, asm.Snapshot{Assets: p.Assets}, asm.DiffOptions{Complete: true, Now: a.clock.Now(), CandidatesUnknown: p.CandidatesUnknown})
		if st, ok := asmSwitchFind(r.Assets, "stale.example.test"); !ok || st.MissedRuns != 0 || len(r.Changes.PendingRemoval) != 0 || len(r.Changes.RemovedAssets) != 0 {
			t.Errorf("projection: the stale baseline candidate of a truncated run %+v (kept %v), pending %v, removed %v: want carried, no miss",
				st, ok, r.Changes.PendingRemoval, r.Changes.RemovedAssets)
		}
		if doc := a.artifact(&db.ASMRun{ID: a.run}, "assets.json"); !strings.Contains(doc, `"stale.example.test"`) {
			t.Errorf("assets.json lost the stale candidate:\n%s", doc)
		}
	})

	// The producer (asmFinalize's Diff over the run's buffer) of a complete truncated run: a baseline candidate the run
	// does not record is carried unchanged, no miss (Q-A on #386). The fixture's run has no coverage version, so the
	// legacy rule applies: without asmFinalize's DiffOptions.CandidatesUnknown it would count its second miss and be
	// removed (N=2).
	t.Run("truncated, complete run", func(t *testing.T) {
		a := setup(t)
		base := []asm.Asset{{Host: "stale.example.test", IPs: []string{"192.0.2.251"}, Ownership: asm.OwnershipUnverified, FirstSeen: a.clock.Now(), LastSeen: a.clock.Now(), MissedRuns: 1}}
		asmBaselineRun(t, a, base)
		a.look.dns["www.example.test/A"] = []string{"192.0.2.10"}
		a.mustOK(a.ctx, "asm_ct_lookup", `{"domain":"example.test"}`)
		a.mustOK(a.ctx, "asm_dns_query", `{"name":"www.example.test"}`)
		a.record("www.example.test")
		for _, h := range hosts {
			a.record(h)
		}
		if fin := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"cap"}`); fin["status"] != "complete" {
			t.Fatalf("finish: %v, want a complete run", fin)
		}
		if _, n, err := a.s.m.pg.ListASMRunCandidates(context.Background(), a.sched.ID, a.run); err != nil || n == nil || n.Truncated != 1 {
			t.Fatalf("notice %+v (%v), want one truncated", n, err)
		}
		ch := a.artifact(&db.ASMRun{ID: a.run}, "changes.json")
		var cj asm.Changes
		if err := json.Unmarshal([]byte(ch), &cj); err != nil {
			t.Fatal(err)
		}
		if !cj.Complete || len(cj.PendingRemoval) != 0 || len(cj.RemovedAssets) != 0 {
			t.Errorf("changes.json: the stale candidate of a truncated complete run counted a miss:\n%s", ch)
		}
		var assets []asm.Asset
		if err := json.Unmarshal([]byte(a.artifact(&db.ASMRun{ID: a.run}, "assets.json")), &assets); err != nil {
			t.Fatal(err)
		}
		if st, ok := asmSwitchFind(assets, "stale.example.test"); !ok || st.MissedRuns != 1 {
			t.Errorf("assets.json: the stale candidate %+v (kept %v), want carried with missed_runs 1", st, ok)
		}
	})

	t.Run("refused", func(t *testing.T) {
		a := setup(t)
		var base []asm.Asset
		for _, h := range hosts {
			base = append(base, asm.Asset{Host: h, IPs: []string{"192.0.2.250"}, Ownership: asm.OwnershipUnverified, FirstSeen: a.clock.Now(), LastSeen: a.clock.Now()})
		}
		asmBaselineRun(t, a, base)
		for _, h := range hosts {
			a.record(h)
		}
		a.mustOK(a.ctx, "asm_finish_run", `{"summary":"refused"}`)
		cands, n, err := a.s.m.pg.ListASMRunCandidates(context.Background(), a.sched.ID, a.run)
		if err != nil || n == nil || !n.Refused || n.Recorded != 0 || len(cands) != 0 || n.Offered != 3 {
			t.Fatalf("notice %+v candidates %v (%v), want refused with nothing written", n, cands, err)
		}
		if c := a.asmFixture.counters(&db.ASMRun{ID: a.run}); c[asmCtrCandidatesRefused] != 1 {
			t.Errorf("counters %v", c)
		}
		if p, err := a.s.asmProjectRun(context.Background(), a.sched.ID, a.run); err != nil || !p.CandidatesUnknown {
			t.Errorf("the projection of a refused record does not say its candidates are unknown (%v)", err)
		}
		if s := a.artifact(&db.ASMRun{ID: a.run}, "summary.md"); !strings.Contains(s, "refused") {
			t.Errorf("the summary does not state the refusal:\n%s", s)
		}
	})

	// A refused record in a complete run (owner decision 4 on #386 of 2026-12-24): the reason is in the counters and the
	// summary, and nothing of the incomplete candidate set changes coverage or lifecycle. Every baseline candidate the
	// run recorded, which the refusal left unstored, is carried byte for byte: missed_runs neither reset (no presence or
	// coverage credit, though the run recorded and resolved it; the manifest's dns_resolve entry of a candidate earns it
	// none, #607) nor incremented, last_seen not stamped, and no new, pending or removed entry.
	t.Run("refused, complete run", func(t *testing.T) {
		a := setup(t)
		at := a.clock.Now().Add(-24 * time.Hour).UTC()
		var base []asm.Asset
		for _, h := range hosts {
			base = append(base, asm.Asset{Host: h, IPs: []string{"192.0.2.250"}, Ownership: asm.OwnershipUnverified,
				FirstSeen: at.Add(-7 * 24 * time.Hour), LastSeen: at, MissedRuns: 1})
		}
		baseRun := asmBaselineRun(t, a, base)
		baseAssets := asmAssetsOf(t, a, baseRun.ID)
		a.look.dns["www.example.test/A"] = []string{"192.0.2.10"}
		a.mustOK(a.ctx, "asm_ct_lookup", `{"domain":"example.test"}`)
		a.mustOK(a.ctx, "asm_dns_query", `{"name":"www.example.test"}`)
		a.record("www.example.test")
		for _, h := range hosts {
			a.record(h)
		}
		if fin := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"refused"}`); fin["status"] != "complete" {
			t.Fatalf("finish: %v, want a complete run", fin)
		}
		if _, n, err := a.s.m.pg.ListASMRunCandidates(context.Background(), a.sched.ID, a.run); err != nil || n == nil || !n.Refused || n.Recorded != 0 {
			t.Fatalf("notice %+v (%v), want refused with nothing written", n, err)
		}
		if c := a.asmFixture.counters(&db.ASMRun{ID: a.run}); c[asmCtrCandidatesRefused] != 1 || c[asmCtrCandidatesRecorded] != 0 {
			t.Errorf("counters %v, want candidates_refused 1 and nothing recorded", c)
		}
		if s := a.artifact(&db.ASMRun{ID: a.run}, "summary.md"); !strings.Contains(s, "refused (the baseline references more candidates than the per-run cap)") {
			t.Errorf("the summary does not state the reason of the refusal:\n%s", s)
		}
		cj := asmChangesOf(t, a, a.run)
		if !cj.Complete || len(cj.PendingRemoval) != 0 || len(cj.RemovedAssets) != 0 || len(cj.OwnershipChanges) != 0 {
			t.Errorf("changes.json of a refused record made a lifecycle change: %+v", cj)
		}
		for _, h := range hosts {
			if slices.Contains(cj.NewAssets, h) {
				t.Errorf("changes.json: the unstored candidate %s is new", h)
			}
		}
		got := asmAssetsOf(t, a, a.run)
		for _, b := range baseAssets {
			g, ok := asmSwitchFind(got, b.Host)
			if !ok || !reflect.DeepEqual(g, b) {
				t.Errorf("assets.json: the baseline candidate %s is %+v (kept %v), want it carried unchanged %+v", b.Host, g, ok, b)
			}
		}
	})
}

// first_seen (owner decision): assets.json keeps the presence epoch, the durable rows keep the historical first
// sighting. An asset removed and then back starts a new epoch on both paths; an asset present throughout keeps its
// first time on both paths; the durable row of the returning asset keeps its first sighting.
func TestASMProjectionFirstSeenRemoveAndReappear(t *testing.T) {
	a := newASMSwitchFixture(t)
	ctx, pg := context.Background(), a.s.m.pg
	a.res.names["api.example.test"] = []string{"192.0.2.11"}
	t1 := a.clock.Now().UTC()
	a.record("www.example.test")
	a.record("api.example.test")
	opts := func(now time.Time) asm.DiffOptions {
		return asm.DiffOptions{Complete: true, Now: now, RemovalAfterRuns: 1}
	}
	r1 := a.switchSides(ctx, a.run, nil, opts(t1.Add(time.Hour)))
	a.mustOK(a.ctx, "asm_finish_run", `{"summary":"run 1"}`)

	// Run 2: only api; www is removed (N=1) on both paths.
	a.clock.set(t1.Add(7 * 24 * time.Hour))
	a.window = a.clock.Now().Add(3 * time.Hour)
	ctx2, run2 := a.asmFixture.run()
	a.mustOK(ctx2, "asm_record_asset", `{"host":"api.example.test"}`)
	t2 := a.clock.Now().UTC()
	legacy2 := asm.Diff(asm.Snapshot{Assets: r1.legacy.Assets}, asm.Snapshot{Assets: a.bufferOf(run2.ID)}, opts(t2.Add(time.Hour)))
	p2, err := a.s.asmProjectRun(ctx, a.sched.ID, run2.ID)
	if err != nil {
		t.Fatal(err)
	}
	durable2 := asm.Diff(asm.Snapshot{Assets: r1.durable.Assets}, asm.Snapshot{Assets: p2.Assets}, opts(t2.Add(time.Hour)))
	for name, r := range map[string]asm.Result{"legacy": legacy2, "durable": durable2} {
		if !slices.Equal(r.Changes.RemovedAssets, []string{"www.example.test"}) {
			t.Fatalf("%s run 2: removed %v, want www", name, r.Changes.RemovedAssets)
		}
	}
	a.mustOK(ctx2, "asm_finish_run", `{"summary":"run 2"}`)

	// Run 3: www is back.
	a.clock.set(t1.Add(14 * 24 * time.Hour))
	a.window = a.clock.Now().Add(3 * time.Hour)
	ctx3, run3 := a.asmFixture.run()
	t3 := a.clock.Now().UTC()
	a.mustOK(ctx3, "asm_record_asset", `{"host":"www.example.test"}`)
	a.mustOK(ctx3, "asm_record_asset", `{"host":"api.example.test"}`)
	legacy3 := asm.Diff(asm.Snapshot{Assets: legacy2.Assets}, asm.Snapshot{Assets: a.bufferOf(run3.ID)}, opts(t3.Add(time.Hour)))
	p3, err := a.s.asmProjectRun(ctx, a.sched.ID, run3.ID)
	if err != nil {
		t.Fatal(err)
	}
	durable3 := asm.Diff(asm.Snapshot{Assets: durable2.Assets}, asm.Snapshot{Assets: p3.Assets}, opts(t3.Add(time.Hour)))
	for name, r := range map[string]asm.Result{"legacy": legacy3, "durable": durable3} {
		www, _ := asmSwitchFind(r.Assets, "www.example.test")
		api, _ := asmSwitchFind(r.Assets, "api.example.test")
		if !www.FirstSeen.Equal(t3) || !api.FirstSeen.Equal(t1) {
			t.Errorf("%s run 3: first_seen www %v (want %v, a new epoch), api %v (want %v, continuous)", name, www.FirstSeen, t3, api.FirstSeen, t1)
		}
		if !slices.Contains(r.Changes.NewAssets, "www.example.test") {
			t.Errorf("%s run 3: www is not new: %v", name, r.Changes.NewAssets)
		}
	}
	// The durable API keeps the historical first sighting.
	obs, err := pg.ListASMRunObservations(ctx, a.sched.ID, run3.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range obs {
		if o.Host == "www.example.test" && !o.AssetFirstSeen.Equal(t1) {
			t.Errorf("the durable first sighting of www is %v, want %v", o.AssetFirstSeen, t1)
		}
	}
}

// The projection marks the values it does not retain (ports[].version, tls.issuer), and Diff against a legacy
// baseline that has them reports no change; a projected asset without ports or TLS has no marker.
func TestASMProjectionMarksNotRetainedValues(t *testing.T) {
	at := time.Date(2026, 12, 8, 2, 30, 0, 0, time.UTC)
	o := db.ASMRunObservation{Host: "www.example.test", Ownership: asm.OwnershipOwned, ObservedAt: at, AssetFirstSeen: at, Basis: "observed", Source: "fixture"}
	dns := o
	dns.Kind, dns.Fields = "dns_a", map[string]any{"addrs": []any{"192.0.2.10"}}
	ep := o
	ep.EndpointKey, ep.Port, ep.Transport = strings.Repeat("e", 64), 22, "tcp"
	open := ep
	open.Kind, open.Fields = "port_open", map[string]any{}
	svc := ep
	svc.Kind, svc.Fields = "service", map[string]any{"name": "ssh"}
	tls := ep
	tls.Kind, tls.Fields = "tls", map[string]any{"fingerprint": strings.Repeat("ab", 32)}
	bare := dns
	bare.Host = "mail.example.test"
	p := asmProject([]db.ASMRunObservation{dns, open, svc, tls, bare})
	www, _ := asmSwitchFind(p.Assets, "www.example.test")
	mail, _ := asmSwitchFind(p.Assets, "mail.example.test")
	if !slices.Equal(www.NotRetained, []string{asm.NotRetainedVersion, asm.NotRetainedIssuer}) || mail.NotRetained != nil {
		t.Fatalf("markers www %v mail %v", www.NotRetained, mail.NotRetained)
	}
	base := www
	base.NotRetained = nil
	base.Ports = []asm.Port{{Port: 22, Proto: "tcp", Service: "ssh", Version: "OpenSSH_9.6"}}
	base.TLS = &asm.TLSInfo{Fingerprint: strings.Repeat("ab", 32), Issuer: "CN=Synthetic CA"}
	r := asm.Diff(asm.Snapshot{Assets: []asm.Asset{base}}, asm.Snapshot{Assets: p.Assets}, asm.DiffOptions{Complete: true, Now: at})
	if len(r.Changes.VersionChanges) != 0 || len(r.Changes.CertificateChanges) != 0 {
		t.Errorf("version changes %+v certificate changes %+v, want none", r.Changes.VersionChanges, r.Changes.CertificateChanges)
	}
}

// The projection of a run reads its candidates and says whether the record is complete; a run that has no record (a
// recovered run, or a run from before the candidate tables) has unknown candidates, and Diff with CandidatesUnknown
// never counts a baseline candidate it lacks as a miss.
func TestASMProjectionUnknownCandidatesAreNoMiss(t *testing.T) {
	a := newASMSwitchFixture(t)
	ctx := context.Background()
	a.record("www.example.test")
	p, err := a.s.asmProjectRun(ctx, a.sched.ID, a.run) // not finalized: no candidate record yet
	if err != nil || !p.CandidatesUnknown {
		t.Fatalf("a run without a candidate record: unknown %v (%v)", p.CandidatesUnknown, err)
	}
	base := []asm.Asset{{Host: "cand.example.test", IPs: []string{"192.0.2.200"}, Ownership: asm.OwnershipUnverified, FirstSeen: a.clock.Now(), LastSeen: a.clock.Now()}}
	r := asm.Diff(asm.Snapshot{Assets: base}, asm.Snapshot{Assets: p.Assets}, asm.DiffOptions{Complete: true, Now: a.clock.Now(), CandidatesUnknown: p.CandidatesUnknown})
	if c, ok := asmSwitchFind(r.Assets, "cand.example.test"); !ok || c.MissedRuns != 0 || len(r.Changes.PendingRemoval) != 0 {
		t.Errorf("the baseline candidate: %+v (kept %v), pending %v", c, ok, r.Changes.PendingRemoval)
	}
}

// Which notices leave the run's baseline candidates unknown: no record, a refused record, unstorable entries (which can
// be baseline references), or a truncated record: it kept every baseline reference (asm.SelectCandidates), but a
// candidate's absence from a truncated set must not, on its own, count a miss (owner decision Q-A on #386 of
// 2026-12-23).
func TestASMCandidatesUnknownRule(t *testing.T) {
	for name, c := range map[string]struct {
		n    *db.ASMCandidateNotice
		want bool
	}{
		"no record":       {nil, true},
		"refused":         {&db.ASMCandidateNotice{Offered: 3, Truncated: 3, Refused: true}, true},
		"unstorable":      {&db.ASMCandidateNotice{Offered: 3, Recorded: 2, Unstorable: 1}, true},
		"truncated only":  {&db.ASMCandidateNotice{Offered: 3, Recorded: 2, Truncated: 1}, true}, // Q-A (#386, 2026-12-23); false before
		"complete":        {&db.ASMCandidateNotice{Offered: 2, Recorded: 2}, false},
		"nothing offered": {&db.ASMCandidateNotice{}, false},
	} {
		if got := asmCandidatesUnknown(c.n); got != c.want {
			t.Errorf("%s: unknown %v, want %v", name, got, c.want)
		}
	}
}
