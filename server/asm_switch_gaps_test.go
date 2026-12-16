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

// The four producer-switch blockers of #386, end to end (test-only, Refs #386, #393).
//
// TestASMProjectionParityWithLegacyProducer (asm_legacy_import_test.go) proves the blocker list over hand-built
// observations (asmObservationsOf). The cases here drive the real tools of one schedule instead, so neither side is
// written by the test:
//   - legacy: the run's buffer as the live tools filled it, through asm.Diff, which is what asmFinalize writes as
//     assets.json and changes.json (asm_run.go, Diff(base, buf.snapshotLocked(), opts));
//   - durable: the rows #384 committed for the same calls, read back by asmProjectRun, through the same asm.Diff with
//     the same baseline and options.
//
// The mode is the legacy rule (DiffOptions.CoverageVersion 0), as in the parity test: under a coverage version
// diffAsset restores a cleared version unless its absence is qualified, which hides one half of gap 3 but not the
// issuer half. Every case states the current behaviour of both paths and confirms the mismatch; none is a fix. A
// mismatch that disappears, or one that is not a listed gap, fails the test, so the rows stay the exact open set until
// the owner decides the C7 semantics.
//
// Synthetic data only: example.test, 192.0.2.0/24 and 2001:db8::/32. The owned space is 192.0.2.0/25 and
// 2001:db8:1::/48, so a candidate (under the seed domain, resolving outside the owned space) stays inside 192.0.2.0/24.

// asmSwitchGap is one blocker row: the gap string as asmProjectionBlockers names it, what the current code does, and
// the owner decision it waits for.
type asmSwitchGap struct {
	gap     string
	want    string // "mismatch": the current, intended state until the decision is taken
	pending string
}

const asmSwitchMismatch = "mismatch"

var asmSwitchGaps = []asmSwitchGap{
	{asmGapCandidates, asmSwitchMismatch, "pending C7 decision #386 (1): an ownership=unverified row plus a candidate kind, or a buffer-only field"},
	{asmGapIPLiteral, asmSwitchMismatch, "pending C7 decision #386 (2): a recorded owned IP literal as observed presence, or scope only"},
	{"ports[].version: banner text", asmSwitchMismatch, "pending C7 decision #386 (3): a not-retained marker read as unknown, or a digest"},
	{"tls.issuer", asmSwitchMismatch, "pending C7 decision #386 (3): a not-retained marker read as unknown, or a digest"},
	{"first_seen of a returning asset: the durable first sighting, not the run's record time", asmSwitchMismatch,
		"pending C7 decision #386 (4): assets.json first_seen keeps the presence-epoch meaning"},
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
	p, err := a.s.asmProjectRun(ctx, a.sched.ID, runID)
	if err != nil {
		a.t.Fatal(err)
	}
	b := asm.Snapshot{Assets: base}
	return asmSwitchSides{buffer: cur.Assets, projected: p.Assets,
		legacy: asm.Diff(b, cur, opts), durable: asm.Diff(b, asm.Snapshot{Assets: p.Assets}, opts)}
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
	now := a.clock.Now().UTC().Add(time.Minute) // the run's end, Diff's Now

	seen := map[string]bool{}
	first := a.switchSides(ctx, a.run, nil, asm.DiffOptions{Complete: true, Now: now})

	// Preconditions: the legacy buffer holds what the gaps are about. Without them a row would prove nothing.
	www, ok := asmSwitchFind(first.buffer, "www.example.test")
	if !ok || www.TLS == nil || www.TLS.Issuer == "" || !slices.ContainsFunc(www.Ports, func(p asm.Port) bool { return p.Port == 22 && p.Version != "" }) {
		t.Fatalf("legacy buffer: www without a port 22 version or a TLS issuer: %+v %+v", www.Ports, www.TLS)
	}
	ssh := www.Ports[slices.IndexFunc(www.Ports, func(p asm.Port) bool { return p.Port == 22 })]

	t.Run("candidates", func(t *testing.T) {
		// Legacy: the guard classifies the host as a candidate and the buffer records it, ownership unverified, not
		// third-party (it is under the seed domain), so assets.json carries it and changes.json lists it as new.
		c, ok := asmSwitchFind(first.legacy.Assets, "cand.example.test")
		if !ok || c.Ownership != asm.OwnershipUnverified || c.ThirdParty || !slices.Contains(first.legacy.Changes.NewAssets, "cand.example.test") {
			t.Errorf("legacy: candidate %+v (found %v), new_assets %v", c, ok, first.legacy.Changes.NewAssets)
		}
		// Durable: #384 writes no row for a candidate (asm_record_asset stores an owned, allowed host only).
		var rows int
		if err := pg.QueryRow(`SELECT count(*) FROM asm_assets WHERE schedule_id=$1 AND host=$2`, a.sched.ID, "cand.example.test").Scan(&rows); err != nil || rows != 0 {
			t.Errorf("durable: %d asm_assets rows for the candidate (%v), want 0", rows, err)
		}
		if _, ok := asmSwitchFind(first.durable.Assets, "cand.example.test"); ok || slices.Contains(first.durable.Changes.NewAssets, "cand.example.test") {
			t.Errorf("durable: the projection has the candidate: %+v %v", first.durable.Assets, first.durable.Changes.NewAssets)
		}
	})

	t.Run("owned IP literal without ports", func(t *testing.T) {
		for _, lit := range []string{"192.0.2.21", "2001:db8:1::21"} {
			// Legacy: record_asset puts the literal into the buffer with its own address as ips and no ports.
			l, ok := asmSwitchFind(first.legacy.Assets, lit)
			if !ok || l.Ownership != asm.OwnershipOwned || !slices.Equal(l.IPs, []string{lit}) || len(l.Ports) != 0 || !slices.Contains(first.legacy.Changes.NewAssets, lit) {
				t.Errorf("legacy: %s %+v (found %v), new_assets %v", lit, l, ok, first.legacy.Changes.NewAssets)
			}
			// Durable: no resolution observation for a literal and no port_open, so no row and no projected asset.
			var rows int
			if err := pg.QueryRow(`SELECT count(*) FROM asm_assets WHERE schedule_id=$1 AND host=$2`, a.sched.ID, lit).Scan(&rows); err != nil || rows != 0 {
				t.Errorf("durable: %d asm_assets rows for %s (%v), want 0", rows, lit, err)
			}
			if _, ok := asmSwitchFind(first.durable.Assets, lit); ok || slices.Contains(first.durable.Changes.NewAssets, lit) {
				t.Errorf("durable: the projection has %s", lit)
			}
		}
	})

	t.Run("non-retained version and issuer", func(t *testing.T) {
		// Durable: the service row of port 22 holds the name only and the tls row has no issuer field; the projection
		// leaves both empty.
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
		// The inventory refuses an issuer outright (not allow-listed for tls), so the gap is not a writer omission only.
		_, err = pg.RecordASMObservation(ctx, db.ASMObservationInput{ScheduleID: a.sched.ID, RunID: a.run, Source: "fixture", ObservedAt: t1,
			Asset:    db.ASMAssetInput{Host: "www.example.test", Ownership: asm.OwnershipOwned},
			Endpoint: &db.ASMEndpointInput{IP: netip.MustParseAddr("192.0.2.10"), Port: 443, Transport: "tcp"},
			Kind:     "tls", Fields: map[string]any{"fingerprint": strings.Repeat("ab", 32), "issuer": "CN=Synthetic CA"}})
		if !errors.Is(err, db.ErrASMObservationInvalid) {
			t.Errorf("an issuer field on a tls observation: %v, want ErrASMObservationInvalid", err)
		}
		pw, ok := asmSwitchFind(first.projected, "www.example.test")
		if !ok || pw.TLS == nil || pw.TLS.Issuer != "" || !slices.ContainsFunc(pw.Ports, func(p asm.Port) bool { return p.Port == 22 && p.Service == "ssh" && p.Version == "" }) {
			t.Fatalf("durable: projected www %+v %+v, want port 22 ssh without a version and a TLS entry without an issuer", pw.Ports, pw.TLS)
		}

		// Against a baseline that has both values (the legacy assets.json of this very run), the legacy path reports no
		// change; the projection reports the version and the issuer as changed to empty.
		r := a.switchSides(ctx, a.run, first.legacy.Assets, asm.DiffOptions{Complete: true, Now: now.Add(time.Hour)})
		if len(r.legacy.Changes.VersionChanges) != 0 || len(r.legacy.Changes.CertificateChanges) != 0 {
			t.Errorf("legacy: version changes %+v, certificate changes %+v, want none", r.legacy.Changes.VersionChanges, r.legacy.Changes.CertificateChanges)
		}
		wantV := asm.VersionChange{Asset: "www.example.test", Port: 22, Proto: "tcp", FromService: "ssh", ToService: "ssh", FromVersion: ssh.Version}
		if !slices.Contains(r.durable.Changes.VersionChanges, wantV) {
			t.Errorf("durable: version changes %+v, want %+v", r.durable.Changes.VersionChanges, wantV)
		}
		wantC := asm.CertChange{Asset: "www.example.test", Field: "issuer", From: www.TLS.Issuer}
		if !slices.Contains(r.durable.Changes.CertificateChanges, wantC) {
			t.Errorf("durable: certificate changes %+v, want %+v", r.durable.Changes.CertificateChanges, wantC)
		}
		// The candidate and the literals, absent from the projection, are pending removal there and present in legacy.
		for _, h := range []string{"192.0.2.21", "2001:db8:1::21", "cand.example.test"} {
			if !slices.Contains(r.durable.Changes.PendingRemoval, asm.PendingRemoval{Asset: h, MissedRuns: 1}) || len(r.legacy.Changes.PendingRemoval) != 0 {
				t.Errorf("%s: pending removal durable %+v legacy %+v", h, r.durable.Changes.PendingRemoval, r.legacy.Changes.PendingRemoval)
			}
		}
		asmSwitchCheckRow(t, "run 1 against its own legacy assets.json, complete", r.gaps(),
			[]string{asmGapCandidates, asmGapIPLiteral, "ports[].version: banner text", "tls.issuer"}, seen)
		r = a.switchSides(ctx, a.run, first.legacy.Assets, asm.DiffOptions{Complete: false, Now: now.Add(time.Hour)})
		asmSwitchCheckRow(t, "run 1 against its own legacy assets.json, partial", r.gaps(),
			[]string{asmGapCandidates, asmGapIPLiteral, "ports[].version: banner text", "tls.issuer"}, seen)
	})

	// Run 1 with an empty baseline: every asset is new; the candidate, the literals, the version and the issuer differ.
	for _, complete := range []bool{true, false} {
		r := a.switchSides(ctx, a.run, nil, asm.DiffOptions{Complete: complete, Now: now})
		asmSwitchCheckRow(t, "run 1, empty baseline, complete="+map[bool]string{true: "true", false: "false"}[complete], r.gaps(),
			[]string{asmGapCandidates, asmGapIPLiteral, "ports[].version: banner text", "tls.issuer"}, seen)
	}
	if fin := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"run 1"}`); fin["status"] == "" {
		t.Fatalf("finish run 1: %v", fin)
	}

	t.Run("returning asset first_seen", func(t *testing.T) {
		// Run 2, a week later: www comes back to a baseline it is not in (the state after its removal; the removal path
		// itself is not driven here, the baseline is given empty). Legacy stamps
		// first_seen at the run's record time (the presence epoch); the projection keeps the schedule's first sighting.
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
			if !lok || !dok || !l.FirstSeen.Equal(t2) || !d.FirstSeen.Equal(t1) {
				t.Errorf("complete=%v: first_seen legacy %v (want %v), durable %v (want %v)", complete, l.FirstSeen, t2, d.FirstSeen, t1)
			}
			// changes.json is the same on both paths: the asset is new in both, only assets.json differs.
			if !reflect.DeepEqual(r.legacy.Changes, r.durable.Changes) || !slices.Contains(r.legacy.Changes.NewAssets, "www.example.test") {
				t.Errorf("complete=%v: changes differ or www is not new:\nlegacy  %+v\ndurable %+v", complete, r.legacy.Changes, r.durable.Changes)
			}
			asmSwitchCheckRow(t, "run 2, www returning", r.gaps(),
				[]string{"first_seen of a returning asset: the durable first sighting, not the run's record time"}, seen)
		}
	})

	// Every row is confirmed as a current mismatch, and the rows are exactly asmProjectionBlockers.
	var rows []string
	for _, g := range asmSwitchGaps {
		rows = append(rows, g.gap)
		if g.want != asmSwitchMismatch || !strings.HasPrefix(g.pending, "pending C7 decision #386") {
			t.Errorf("row %q: want %q pending %q", g.gap, g.want, g.pending)
		}
		if !seen[g.gap] {
			t.Errorf("row %q (%s) no longer shows a mismatch: update the row and asmProjectionBlockers together", g.gap, g.pending)
		}
	}
	if !slices.Equal(slices.Sorted(slices.Values(rows)), slices.Sorted(slices.Values(asmProjectionBlockers))) {
		t.Errorf("rows %q, want exactly the blockers %q", rows, asmProjectionBlockers)
	}
}
