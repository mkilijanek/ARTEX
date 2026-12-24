package server

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// The four producer-switch blockers of #386, end to end (Refs #386, #393). All are closed and the producer is switched:
// asmFinalize writes assets.json and changes.json from the durable side below. The rows stay as the regression of the
// switch.
//
// TestASMProjectionParityWithLegacyProducer (asm_legacy_import_test.go) proves the gap lists over hand-built
// observations (asmObservationsOf). The cases here drive the real tools of one schedule instead, so neither side is
// written by the test:
//   - legacy: the run's buffer as the live tools filled it, through asm.Diff, which is what asmFinalize wrote as
//     assets.json and changes.json before the switch (Diff over the buffer's present assets);
//   - durable: the rows #384 committed for the same calls and the candidates finalize stores (asmWriteCandidates), read
//     back by asmProjectRun, through the same asm.Diff with the same baseline and options: what asmFinalize writes now.
//
// The mode is the legacy rule (DiffOptions.CoverageVersion 0), as in the parity test. Every gap is decided and its row
// is closed: the case shows the mismatch is gone. Three by ADR 0022 section 2.4, "C7 bounds and non-retained values"
// (owner decision of 2026-12-22); the owned IP literal by the owner decisions on #386 of 2026-12-23 (Q1 to Q5): a
// literal the run only listed is scope membership, in neither path's assets.json, and a literal is present from its
// first stored observation on both paths (asm_listed.go). A closed row that shows a mismatch again, an open row that no
// longer shows one, or a difference that is not a listed gap fails the test.
//
// Synthetic data only: example.test, 192.0.2.0/24 and 2001:db8::/32. The owned space is 192.0.2.0/25 and
// 2001:db8:1::/48, so a candidate (under the seed domain, resolving outside the owned space) stays inside 192.0.2.0/24.

// asmSwitchGap is one row: the gap string as the parity classifiers name it, whether the current code still shows it,
// and the decision it follows or waits for.
type asmSwitchGap struct {
	gap      string
	want     string // asmSwitchMismatch: open, a listed blocker; asmSwitchClosed: decided, must not show
	decision string
}

const (
	asmSwitchMismatch = "mismatch"
	asmSwitchClosed   = "closed"
)

var asmSwitchGaps = []asmSwitchGap{
	{asmGapCandidates, asmSwitchClosed, "C7 decision #386 (1): candidates are unverified metadata in their own tables, stored at finalize"},
	{asmGapIPLiteral, asmSwitchClosed, "C7 decision #386 (2026-12-23, Q1 to Q5): a listed owned IP literal is scope membership only, never a present asset; its presence epoch starts at its first stored observation, on both paths"},
	{asmGapCandidateCoverageCredit, asmSwitchClosed, "C7 decision #386 (2026-12-23): an ok dns_resolve earns a baseline candidate no coverage credit, it is carried unchanged (a rule gap of Diff on both paths, asmRuleGaps)"},
	{"ports[].version: banner text", asmSwitchClosed, "C7 decision #386 (3): not retained, marked, read as unknown"},
	{"tls.issuer", asmSwitchClosed, "C7 decision #386 (3): not retained, marked, read as unknown"},
	{"first_seen of a returning asset: the durable first sighting, not the run's record time", asmSwitchClosed,
		"C7 decision #386 (4): assets.json first_seen keeps the presence epoch, the durable rows the first sighting"},
}

const asmSwitchScope = `{"seed_domains":["example.test"],"owned_cidrs":["192.0.2.0/25","2001:db8:1::/48"]}`

// newASMSwitchFixture is a running run of a schedule over the synthetic scope, whose active tools dial fixture servers:
// www.example.test is 192.0.2.10 with an ssh banner on 22 and TLS on 443.
func newASMSwitchFixture(t *testing.T) *asmActive {
	t.Helper()
	a := newASMActiveScope(t, `{"user_agent":"ASM-agent/1.0 (+mailto:soc@example.test)","top_ports":5}`, asmSwitchScope)
	a.res.names["www.example.test"] = []string{"192.0.2.10"}
	a.res.names["cand.example.test"] = []string{"192.0.2.200", "2001:db8:2::200"}
	secure := httptest.NewTLSServer(a.web)
	t.Cleanup(secure.Close)
	a.nf.route("192.0.2.10:22", asmBannerServer(t, "SSH-2.0-OpenSSH_9.6p1\r\n"))
	a.nf.route("192.0.2.10:443", secure)
	return a
}

// asmSwitchSides is both paths of one run for one baseline: Diff over the buffer (legacy) and Diff over the projection.
// The legacy side is the buffer as asmFinalize diffs it: its present assets (the listed rule) and its listed keys; the
// durable side passes the listed keys the projection reads back.
type asmSwitchSides struct {
	buffer, projected []asm.Asset
	legacy, durable   asm.Result
}

func (a *asmActive) switchSides(ctx context.Context, runID int64, base []asm.Asset, opts asm.DiffOptions) asmSwitchSides {
	a.t.Helper()
	buf, err := a.s.asmBuf(ctx, runID)
	if err != nil {
		a.t.Fatal(err)
	}
	cur := buf.snapshot()
	buf.mu.Lock()
	present, listed := buf.presentLocked()
	buf.mu.Unlock()
	p, err := a.s.asmProjectRun(ctx, a.sched.ID, runID)
	if err != nil {
		a.t.Fatal(err)
	}
	b := asm.Snapshot{Assets: base}
	lopts, dopts := opts, opts
	lopts.Listed, dopts.Listed = asm.ListedKeys(listed), p.Listed
	return asmSwitchSides{buffer: cur.Assets, projected: p.Assets,
		legacy: asm.Diff(b, asm.Snapshot{Assets: present, Findings: cur.Findings}, lopts), durable: asm.Diff(b, asm.Snapshot{Assets: p.Assets}, dopts)}
}

// gaps classifies every difference of the two sides with the parity test's own classifiers.
func (s asmSwitchSides) gaps() []string {
	all := append(slices.Clone(s.legacy.Assets), s.buffer...)
	g := append(asmParityGaps(s.legacy.Assets, s.durable.Assets), asmParityChangeGaps(s.legacy.Changes, s.durable.Changes, all)...)
	slices.Sort(g)
	return slices.Compact(g)
}

func asmSwitchFind(as []asm.Asset, host string) (asm.Asset, bool) {
	i := slices.IndexFunc(as, func(a asm.Asset) bool { return a.Key() == host })
	if i < 0 {
		return asm.Asset{}, false
	}
	return as[i], true
}

// asmSwitchCheckRow fails unless the gaps of one comparison are exactly want plus (c) accepted omissions, and every
// gap in want is a listed blocker with a row in asmSwitchGaps.
func asmSwitchCheckRow(t *testing.T, label string, got, want []string, seen map[string]bool) {
	t.Helper()
	var blockers []string
	for _, g := range got {
		switch {
		case slices.Contains(asmProjectionBlockers, g):
			blockers = append(blockers, g)
			seen[g] = true
		case slices.Contains(asmProjectionAccepted, g):
		default:
			t.Errorf("%s: a difference that is not a listed gap: %s", label, g)
		}
	}
	want = slices.Sorted(slices.Values(want))
	if !slices.Equal(blockers, want) {
		t.Errorf("%s: blocker gaps\n  got  %q\n  want %q", label, blockers, want)
	}
}

// writeCandidates stores the run's candidates as asmFinalize does (asmWriteCandidates in the run's transaction), against
// the baseline base.
func (a *asmActive) writeCandidates(runID int64, base []asm.Asset) {
	a.t.Helper()
	buf, err := a.s.asmBuf(context.Background(), runID)
	if err != nil {
		a.t.Fatal(err)
	}
	cur := buf.snapshot().Assets
	if err := a.s.m.pg.WithASMRun(context.Background(), runID, func(tx *db.ASMRunTx) error {
		_, err := a.s.asmWriteCandidates(tx, cur, base)
		return err
	}); err != nil {
		a.t.Fatal(err)
	}
}

// writeListed stores the run's listing as asmFinalize does (asmWriteListed in the run's transaction).
func (a *asmActive) writeListed(runID int64) {
	a.t.Helper()
	if err := a.s.m.pg.WithASMRun(context.Background(), runID, func(tx *db.ASMRunTx) error {
		return a.s.asmWriteListed(tx, a.bufferOf(runID))
	}); err != nil {
		a.t.Fatal(err)
	}
}

func TestASMSwitchGapsCurrentMismatch(t *testing.T) {
	a := newASMSwitchFixture(t)
	ctx, pg := context.Background(), a.s.m.pg
	t1 := a.clock.Now().UTC()

	// Run 1: an owned host name with an ssh banner and a certificate, an unverified candidate under the seed domain, and
	// two owned IP literals without an open port.
	for _, h := range []string{"www.example.test", "cand.example.test", "192.0.2.21", "2001:db8:1::21"} {
		a.record(h)
	}
	a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.example.test"}`)
	a.mustOK(a.ctx, "asm_service_probe", `{"host":"www.example.test","port":22}`)
	a.mustOK(a.ctx, "asm_service_probe", `{"host":"www.example.test","port":443}`)
	a.mustOK(a.ctx, "asm_tls_inspect", `{"host":"www.example.test"}`)
	a.writeCandidates(a.run, nil)
	a.writeListed(a.run)
	now := a.clock.Now().UTC().Add(time.Minute) // the run's end, Diff's Now

	seen := map[string]bool{}
	first := a.switchSides(ctx, a.run, nil, asm.DiffOptions{Complete: true, Now: now})

	// Preconditions: the legacy buffer holds what the gaps are about. Without them a row would prove nothing.
	www, ok := asmSwitchFind(first.buffer, "www.example.test")
	if !ok || www.TLS == nil || www.TLS.Issuer == "" || !slices.ContainsFunc(www.Ports, func(p asm.Port) bool { return p.Port == 22 && p.Version != "" }) {
		t.Fatalf("legacy buffer: www without a port 22 version or a TLS issuer: %+v %+v", www.Ports, www.TLS)
	}

	t.Run("candidates", func(t *testing.T) {
		// Both paths: the guard classifies the host as a candidate, ownership unverified, not third-party (it is under the
		// seed domain), so assets.json carries it; changes.json does not list it as new (owner decision Q-C, variant B, on
		// #386 of 2026-12-24: a candidate never produces new_assets; before it, it did).
		for name, r := range map[string]asm.Result{"legacy": first.legacy, "durable": first.durable} {
			c, ok := asmSwitchFind(r.Assets, "cand.example.test")
			if !ok || c.Ownership != asm.OwnershipUnverified || c.ThirdParty || slices.Contains(r.Changes.NewAssets, "cand.example.test") {
				t.Errorf("%s: candidate %+v (found %v), new_assets %v", name, c, ok, r.Changes.NewAssets)
			}
		}
		// Durable: unverified metadata in the candidate tables, never a verified asset row.
		var rows, cands int
		if err := pg.QueryRow(`SELECT count(*) FROM asm_assets WHERE schedule_id=$1 AND host=$2`, a.sched.ID, "cand.example.test").Scan(&rows); err != nil || rows != 0 {
			t.Errorf("durable: %d asm_assets rows for the candidate (%v), want 0", rows, err)
		}
		if err := pg.QueryRow(`SELECT count(*) FROM asm_candidate_assets WHERE schedule_id=$1 AND host=$2`, a.sched.ID, "cand.example.test").Scan(&cands); err != nil || cands != 1 {
			t.Errorf("durable: %d candidate rows (%v), want 1", cands, err)
		}
	})

	t.Run("owned IP literal without ports", func(t *testing.T) {
		for _, lit := range []string{"192.0.2.21", "2001:db8:1::21"} {
			// Both paths (owner decisions on #386 of 2026-12-23, Q1 and Q4): record_asset lists the literal in the buffer,
			// with its own address as ips and no ports, and that listing is scope membership only: neither assets.json has
			// it and neither changes.json reports it new.
			if b, ok := asmSwitchFind(first.buffer, lit); !ok || b.Ownership != asm.OwnershipOwned || !slices.Equal(b.IPs, []string{lit}) || len(b.Ports) != 0 {
				t.Errorf("buffer: %s %+v (found %v), want the listed literal", lit, b, ok)
			}
			if l, ok := asmSwitchFind(first.legacy.Assets, lit); ok || slices.Contains(first.legacy.Changes.NewAssets, lit) {
				t.Errorf("legacy: assets.json has the listed-only %s %+v, new_assets %v", lit, l, first.legacy.Changes.NewAssets)
			}
			// Durable: no resolution observation for a literal and no port_open, so no row and no projected asset:
			// membership of the owned space alone is not evidence.
			var rows int
			if err := pg.QueryRow(`SELECT (SELECT count(*) FROM asm_assets WHERE schedule_id=$1 AND host=$2) + (SELECT count(*) FROM asm_candidate_assets WHERE schedule_id=$1 AND host=$2)`,
				a.sched.ID, lit).Scan(&rows); err != nil || rows != 0 {
				t.Errorf("durable: %d rows for %s (%v), want 0", rows, lit, err)
			}
			if _, ok := asmSwitchFind(first.durable.Assets, lit); ok || slices.Contains(first.durable.Changes.NewAssets, lit) {
				t.Errorf("durable: the projection has %s", lit)
			}
		}
	})

	t.Run("non-retained version and issuer", func(t *testing.T) {
		// Durable: the service row of port 22 holds the name only and the tls row has no issuer field; the projection
		// leaves both empty and marks them not retained.
		obs, err := pg.ListASMRunObservations(ctx, a.sched.ID, a.run)
		if err != nil {
			t.Fatal(err)
		}
		var svc, tlsRows int
		for _, o := range obs {
			switch {
			case o.Kind == "service" && o.Port == 22:
				svc++
				if _, has := o.Fields["version"]; has || o.Fields["name"] != "ssh" {
					t.Errorf("durable: service row of port 22 %v, want the name only", o.Fields)
				}
			case o.Kind == "tls":
				tlsRows++
				if _, has := o.Fields["issuer"]; has {
					t.Errorf("durable: the tls row holds an issuer: %v", o.Fields)
				}
			}
		}
		if svc != 1 || tlsRows != 1 {
			t.Fatalf("durable: %d service rows of port 22 and %d tls rows, want 1 and 1", svc, tlsRows)
		}
		// The inventory refuses an issuer outright (not allow-listed for tls): it is never stored.
		_, err = pg.RecordASMObservation(ctx, db.ASMObservationInput{ScheduleID: a.sched.ID, RunID: a.run, Source: "fixture", ObservedAt: t1,
			Asset:    db.ASMAssetInput{Host: "www.example.test", Ownership: asm.OwnershipOwned},
			Endpoint: &db.ASMEndpointInput{IP: netip.MustParseAddr("192.0.2.10"), Port: 443, Transport: "tcp"},
			Kind:     "tls", Fields: map[string]any{"fingerprint": strings.Repeat("ab", 32), "issuer": "CN=Synthetic CA"}})
		if !errors.Is(err, db.ErrASMObservationInvalid) {
			t.Errorf("an issuer field on a tls observation: %v, want ErrASMObservationInvalid", err)
		}
		pw, ok := asmSwitchFind(first.projected, "www.example.test")
		if !ok || pw.TLS == nil || pw.TLS.Issuer != "" || !slices.ContainsFunc(pw.Ports, func(p asm.Port) bool { return p.Port == 22 && p.Service == "ssh" && p.Version == "" }) ||
			!slices.Equal(pw.NotRetained, []string{asm.NotRetainedVersion, asm.NotRetainedIssuer}) {
			t.Fatalf("durable: projected www %+v %+v %v, want port 22 ssh and a TLS entry, both marked not retained", pw.Ports, pw.TLS, pw.NotRetained)
		}

		// Against a baseline that has both values (the legacy assets.json of this very run), neither path reports a
		// change.
		r := a.switchSides(ctx, a.run, first.legacy.Assets, asm.DiffOptions{Complete: true, Now: now.Add(time.Hour)})
		for name, res := range map[string]asm.Result{"legacy": r.legacy, "durable": r.durable} {
			if len(res.Changes.VersionChanges) != 0 || len(res.Changes.CertificateChanges) != 0 {
				t.Errorf("%s: version changes %+v, certificate changes %+v, want none", name, res.Changes.VersionChanges, res.Changes.CertificateChanges)
			}
		}
		// Against a baseline that has the literals (seen with a port by an earlier run), the listing of this run is neither
		// presence nor a miss on either path: both carry the baseline entries unchanged, none is pending or removed; the
		// candidate is present in both.
		withLits := slices.Clone(first.legacy.Assets)
		for _, h := range []string{"192.0.2.21", "2001:db8:1::21"} {
			withLits = append(withLits, asm.Asset{Host: h, IPs: []string{h}, Ownership: asm.OwnershipOwned, Ports: []asm.Port{{Port: 443, Proto: "tcp"}},
				FirstSeen: t1.Add(-48 * time.Hour), LastSeen: t1.Add(-24 * time.Hour), MissedRuns: 1})
		}
		r = a.switchSides(ctx, a.run, withLits, asm.DiffOptions{Complete: true, Now: now.Add(time.Hour)})
		for _, h := range []string{"192.0.2.21", "2001:db8:1::21"} {
			want, _ := asmSwitchFind(withLits, h)
			for name, res := range map[string]asm.Result{"legacy": r.legacy, "durable": r.durable} {
				got, ok := asmSwitchFind(res.Assets, h)
				if !ok || !reflect.DeepEqual(got, want) || slices.ContainsFunc(res.Changes.PendingRemoval, func(p asm.PendingRemoval) bool { return p.Asset == h }) ||
					slices.Contains(res.Changes.RemovedAssets, h) {
					t.Errorf("%s: the listed %s is %+v (found %v), want the baseline entry unchanged %+v; pending %+v removed %v", name, h, got, ok, want,
						res.Changes.PendingRemoval, res.Changes.RemovedAssets)
				}
			}
		}
		if slices.ContainsFunc(r.durable.Changes.PendingRemoval, func(p asm.PendingRemoval) bool { return p.Asset == "cand.example.test" }) {
			t.Errorf("the candidate is pending removal on the durable path: %+v", r.durable.Changes.PendingRemoval)
		}
		asmSwitchCheckRow(t, "run 1 against a baseline with the literals, complete", r.gaps(), nil, seen)
		r = a.switchSides(ctx, a.run, first.legacy.Assets, asm.DiffOptions{Complete: true, Now: now.Add(time.Hour)})
		asmSwitchCheckRow(t, "run 1 against its own legacy assets.json, complete", r.gaps(), nil, seen)
		r = a.switchSides(ctx, a.run, first.legacy.Assets, asm.DiffOptions{Complete: false, Now: now.Add(time.Hour)})
		asmSwitchCheckRow(t, "run 1 against its own legacy assets.json, partial", r.gaps(), nil, seen)
	})

	// Run 1 with an empty baseline: every present asset is new on both paths; the listed literals are on neither.
	for _, complete := range []bool{true, false} {
		r := a.switchSides(ctx, a.run, nil, asm.DiffOptions{Complete: complete, Now: now})
		asmSwitchCheckRow(t, "run 1, empty baseline, complete="+map[bool]string{true: "true", false: "false"}[complete], r.gaps(),
			nil, seen)
	}
	// asmFinalize stores the run's candidates and listing itself, once: the records written above for the comparison go
	// first.
	if _, err := pg.Exec(`DELETE FROM asm_candidate_runs WHERE run_id = $1`, a.run); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`DELETE FROM asm_candidate_observations WHERE run_id = $1`, a.run); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`DELETE FROM asm_listed_addresses WHERE run_id = $1`, a.run); err != nil {
		t.Fatal(err)
	}
	if fin := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"run 1"}`); fin["status"] == "" {
		t.Fatalf("finish run 1: %v", fin)
	}

	t.Run("returning asset first_seen", func(t *testing.T) {
		// Run 2, a week later: www comes back to a baseline it is not in (the state after its removal; the removal path
		// itself is in TestASMProjectionFirstSeenRemoveAndReappear). Both paths start a new presence epoch at the run's
		// record time; the durable row keeps the schedule's first sighting.
		a.clock.set(t1.Add(7 * 24 * time.Hour))
		a.window = a.clock.Now().Add(3 * time.Hour)
		ctx2, run2 := a.asmFixture.run()
		t2 := a.clock.Now().UTC()
		a.mustOK(ctx2, "asm_record_asset", `{"host":"www.example.test"}`)
		end := t2.Add(time.Hour)
		for _, complete := range []bool{true, false} {
			r := a.switchSides(ctx, run2.ID, nil, asm.DiffOptions{Complete: complete, Now: end})
			l, lok := asmSwitchFind(r.legacy.Assets, "www.example.test")
			d, dok := asmSwitchFind(r.durable.Assets, "www.example.test")
			if !lok || !dok || !l.FirstSeen.Equal(t2) || !d.FirstSeen.Equal(t2) {
				t.Errorf("complete=%v: first_seen legacy %v, durable %v, want %v on both", complete, l.FirstSeen, d.FirstSeen, t2)
			}
			if !reflect.DeepEqual(r.legacy.Changes, r.durable.Changes) || !slices.Contains(r.legacy.Changes.NewAssets, "www.example.test") {
				t.Errorf("complete=%v: changes differ or www is not new:\nlegacy  %+v\ndurable %+v", complete, r.legacy.Changes, r.durable.Changes)
			}
			asmSwitchCheckRow(t, "run 2, www returning", r.gaps(), nil, seen)
		}
		obs, err := pg.ListASMRunObservations(ctx, a.sched.ID, run2.ID)
		if err != nil || len(obs) == 0 {
			t.Fatalf("run 2 observations %v (%v)", obs, err)
		}
		for _, o := range obs {
			if !o.AssetFirstSeen.Equal(t1) {
				t.Errorf("the durable first sighting of %s is %v, want %v", o.Host, o.AssetFirstSeen, t1)
			}
		}
	})

	// A rule gap is the same on both paths: asmRuleGaps decides whether it still shows.
	for _, g := range asmRuleGaps() {
		seen[g] = true
	}

	// Every open row is confirmed as a current mismatch and every closed one shows none; the open rows are exactly
	// asmProjectionBlockers.
	var open []string
	for _, g := range asmSwitchGaps {
		switch g.want {
		case asmSwitchMismatch:
			open = append(open, g.gap)
			if !strings.HasPrefix(g.decision, "pending C7 decision #386") {
				t.Errorf("open row %q: decision %q", g.gap, g.decision)
			}
			if !seen[g.gap] {
				t.Errorf("row %q (%s) no longer shows a mismatch: update the row and asmProjectionBlockers together", g.gap, g.decision)
			}
		case asmSwitchClosed:
			if seen[g.gap] {
				t.Errorf("closed row %q (%s) shows a mismatch again", g.gap, g.decision)
			}
		default:
			t.Errorf("row %q: want %q", g.gap, g.want)
		}
	}
	if !slices.Equal(slices.Sorted(slices.Values(open)), slices.Sorted(slices.Values(asmProjectionBlockers))) {
		t.Errorf("open rows %q, want exactly the blockers %q", open, asmProjectionBlockers)
	}
}
