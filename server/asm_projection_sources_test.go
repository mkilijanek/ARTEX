package server

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Two sources of one fact in one run (#542, ADR 0022 C7). The model keeps both rows; the projection reads both and is
// deterministic. Updated for #561 (owner contract on #561, 2026-12-19): a conflict-sensitive field (service, version,
// tls.fingerprint, tls.not_after, ips) on which the sources of one subject disagree is no longer newest-wins: it is
// withheld (ips: the union of observed candidates) and marked with every candidate. A descriptive field (http.status)
// keeps the rule observed over inferred, the newest, the smallest endpoint key, with the source in byte order only as
// the last tie-break. No source is preferred over another.

var asmSrcT0 = time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)

// asmTwoSourceRows is one endpoint of www.asm-t.example (203.0.113.10:443/tcp) on which two sources ("zeta" and
// "alpha") disagree at the same instant about tls, http and service, and a third source ("aaa", the smallest) has an
// older tls observation, which must not win.
func asmTwoSourceRows() []db.ASMRunObservation {
	base := db.ASMRunObservation{Host: "www.asm-t.example", Ownership: asm.OwnershipOwned, AssetFirstSeen: asmSrcT0, AssetLastSeen: asmSrcT0,
		EndpointKey: strings.Repeat("e", 64), IP: netip.MustParseAddr("203.0.113.10"), Port: 443, Transport: "tcp", Basis: "observed", ObservedAt: asmSrcT0}
	row := func(kind, source string, fields map[string]any, at time.Time) db.ASMRunObservation {
		r := base
		r.Kind, r.Source, r.Fields, r.ObservedAt = kind, source, fields, at
		return r
	}
	fp := func(n int) string { return fmt.Sprintf("%064x", n) }
	return []db.ASMRunObservation{
		row("port_open", "asm_port_scan", map[string]any{}, asmSrcT0),
		row("tls", "aaa", map[string]any{"fingerprint": fp(3)}, asmSrcT0.Add(-time.Hour)),
		row("tls", "zeta", map[string]any{"fingerprint": fp(2)}, asmSrcT0),
		row("tls", "alpha", map[string]any{"fingerprint": fp(1)}, asmSrcT0),
		row("http", "zeta", map[string]any{"status": float64(301)}, asmSrcT0),
		row("http", "alpha", map[string]any{"status": float64(200)}, asmSrcT0),
		row("service", "zeta", map[string]any{"name": "https"}, asmSrcT0),
		row("service", "alpha", map[string]any{"name": "http"}, asmSrcT0),
	}
}

// The output does not depend on the row order: every permutation tried gives the same assets.json bytes. #561: the
// disagreeing tls and service of the endpoint are withheld and marked (with source aaa's older fingerprint as a third
// candidate: it is a competing observation, not a winner); http.status, descriptive, goes to the exact tie's smallest
// source.
func TestASMProjectionTwoSourcesIsOrderIndependent(t *testing.T) {
	rows := asmTwoSourceRows()
	var want []byte
	for i := 0; i < len(rows); i++ {
		perm := append(append([]db.ASMRunObservation{}, rows[i:]...), rows[:i]...)
		rev := slices.Clone(perm)
		slices.Reverse(rev)
		for _, order := range [][]db.ASMRunObservation{perm, rev} {
			p := asmProject(order)
			got, err := asm.MarshalAssets(p.Assets)
			if err != nil {
				t.Fatal(err)
			}
			if want == nil {
				want = got
				a := p.Assets[0]
				if a.TLS == nil || a.TLS.Fingerprint != "" || a.HTTP == nil || a.HTTP.Status != 200 ||
					len(a.Ports) != 1 || a.Ports[0].Service != "" || len(p.Inferred) != 0 {
					t.Fatalf("projection %s, want tls and service withheld and the http status of source alpha", got)
				}
				if len(a.Conflicts) != 2 || a.Conflicts[0].Field != "ports[].service" || len(a.Conflicts[0].Candidates) != 2 ||
					a.Conflicts[1].Field != "tls.fingerprint" || len(a.Conflicts[1].Candidates) != 3 {
					t.Fatalf("conflicts %+v, want service (2 candidates) and tls.fingerprint (3 candidates)", a.Conflicts)
				}
			}
			if string(got) != string(want) {
				t.Fatalf("rotation %d: the projection depends on the row order:\n%s\n%s", i, want, got)
			}
		}
	}
}

// End to end on the database: two sources record one fact each in one run (dns_a with other addresses, tls with another
// fingerprint at the same instant), both rows are kept, the projection is the same bytes on every read, it holds both
// sources' addresses as observed candidates, and the recovery of the run writes that assets.json. #561: the
// fingerprints disagree, so tls.fingerprint is withheld and both fingerprints are candidates of its marker.
func TestASMProjectionTwoSourcesFromTheDatabase(t *testing.T) {
	f := newRunFixture(t, nil)
	pg := f.s.m.pg
	bg := context.Background()
	_, run := f.run()
	at := f.clock.Now().UTC().Truncate(time.Microsecond)
	host := db.ASMAssetInput{Host: "www.asm-t.example", Ownership: asm.OwnershipOwned}
	ep := asmObsEndpoint(netip.MustParseAddr("203.0.113.10"), 443)
	// Recorded in the opposite of the read order: the second source of each fact sorts first.
	for _, in := range []db.ASMObservationInput{
		{Asset: host, Kind: "dns_a", Source: "zz_passive_dns", Fields: map[string]any{"addrs": []string{"203.0.113.11", "203.0.113.10"}}},
		{Asset: host, Kind: "dns_a", Source: "asm_record_asset", Fields: map[string]any{"addrs": []string{"203.0.113.10"}}},
		{Asset: host, Endpoint: ep, Kind: "port_open", Source: "asm_port_scan", Fields: map[string]any{}},
		{Asset: host, Endpoint: ep, Kind: "tls", Source: "zz_tls_checker", Fields: map[string]any{"fingerprint": fmt.Sprintf("%064x", 2)}},
		{Asset: host, Endpoint: ep, Kind: "tls", Source: "asm_tls_inspect", Fields: map[string]any{"fingerprint": fmt.Sprintf("%064x", 1)}},
	} {
		in.ScheduleID, in.RunID, in.ObservedAt = f.sched.ID, run.ID, at
		if res, err := pg.RecordASMObservation(bg, in); err != nil || res.Replay {
			t.Fatalf("%s/%s: %+v %v, want a new row", in.Source, in.Kind, res, err)
		}
	}
	var stored int
	if err := pg.QueryRow(`SELECT count(*) FROM asm_observations WHERE run_id = $1`, run.ID).Scan(&stored); err != nil || stored != 5 {
		t.Fatalf("%d observations stored (%v), want 5: every source's row", stored, err)
	}
	var want string
	for i := 0; i < 5; i++ {
		p, err := f.s.asmProjectRun(bg, f.sched.ID, run.ID)
		if err != nil {
			t.Fatal(err)
		}
		b, err := asm.MarshalAssets(p.Assets)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			want = string(b)
			a := p.Assets[0]
			if !slices.Equal(a.IPs, []string{"203.0.113.10", "203.0.113.11"}) || a.TLS == nil || a.TLS.Fingerprint != "" {
				t.Fatalf("projection %s, want both sources' addresses and the fingerprint withheld", b)
			}
			if len(a.Conflicts) != 2 || a.Conflicts[0].Field != "ips" || a.Conflicts[0].Projected != asm.ConflictObservedCandidates ||
				a.Conflicts[1].Field != "tls.fingerprint" || len(a.Conflicts[1].Candidates) != 2 {
				t.Fatalf("conflicts %+v, want ips (observed candidates) and tls.fingerprint", a.Conflicts)
			}
		}
		if string(b) != want {
			t.Fatalf("read %d: the projection changed:\n%s\n%s", i, want, b)
		}
	}

	var nn asmNoNet
	nn.install(f.s)
	if ended, err := f.s.asmRecoverInterrupted(bg, run.ID); err != nil || !ended {
		t.Fatalf("recovery: ended=%v err=%v", ended, err)
	}
	assets := asmStoredArtifacts(t, f.s, run.ID)["assets.json"]
	for _, s := range []string{"203.0.113.10", "203.0.113.11", fmt.Sprintf("%064x", 1), fmt.Sprintf("%064x", 2), `"projected": "withheld"`} {
		if !strings.Contains(assets, s) {
			t.Errorf("the recovered assets.json lacks %s:\n%s", s, assets)
		}
	}
	if strings.Contains(assets, `"fingerprint"`) {
		t.Errorf("the recovered assets.json picked a fingerprint:\n%s", assets)
	}
}
