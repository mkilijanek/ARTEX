package server

import (
	"context"
	"encoding/json"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// assets.json as a projection of the durable model (#386 [ASM-CORE-M3], ADR 0022 C7).

// asmProjectedSubset is the part of an asset the durable model reproduces (asm_projection.go): the fields the
// projection is compared on. Everything else is a listed gap that stays with the buffer.
type asmProjectedSubset struct {
	Host            string
	Ownership       string
	ThirdParty      bool
	ExternalHosting bool
	IPs             []string
	Ports           []string // port/proto service
	TLSFingerprint  string
	TLSNotAfter     time.Time
	TLSProtocols    []string
	HTTPStatus      int
}

func asmSubset(a asm.Asset) asmProjectedSubset {
	s := asmProjectedSubset{Host: a.Key(), Ownership: a.Ownership, ThirdParty: a.ThirdParty, ExternalHosting: a.ExternalHosting,
		IPs: slices.Sorted(slices.Values(a.IPs))}
	for _, p := range a.Ports {
		proto := p.Proto
		if proto == "" {
			proto = "tcp"
		}
		s.Ports = append(s.Ports, strconv.Itoa(p.Port)+"/"+proto+" "+p.Service)
	}
	slices.Sort(s.Ports)
	if a.TLS != nil {
		s.TLSFingerprint, s.TLSNotAfter, s.TLSProtocols = a.TLS.Fingerprint, a.TLS.NotAfter.UTC(), a.TLS.Protocols
	}
	if a.HTTP != nil {
		s.HTTPStatus = a.HTTP.Status
	}
	return s
}

func asmSubsetJSON(t *testing.T, assets []asm.Asset) string {
	t.Helper()
	out := make([]asmProjectedSubset, 0, len(assets))
	for _, a := range assets {
		out = append(out, asmSubset(a))
	}
	slices.SortFunc(out, func(a, b asmProjectedSubset) int { return strings.Compare(a.Host, b.Host) })
	b, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// asmObservationsOf is what #384 writes for an asset as the legacy writer stored it, restricted to the stored fields:
// dns_a/dns_aaaa for a host name, port_open (and service when named) per tcp port on the first address, tls and http
// on the first port.
func asmObservationsOf(a asm.Asset, at time.Time) []db.ASMRunObservation {
	base := db.ASMRunObservation{Host: a.Key(), Ownership: a.Ownership, ThirdParty: a.ThirdParty, ExternalHosting: a.ExternalHosting,
		AssetFirstSeen: a.FirstSeen, AssetLastSeen: a.LastSeen, ObservedAt: at, Basis: "observed", Source: "fixture"}
	var out []db.ASMRunObservation
	var v4, v6 []any
	for _, s := range a.IPs {
		if netip.MustParseAddr(s).Is4() {
			v4 = append(v4, s)
		} else {
			v6 = append(v6, s)
		}
	}
	_, lit, _ := asm.NormalizeHost(a.Host)
	ip := lit
	if !lit.IsValid() {
		for kind, addrs := range map[string][]any{"dns_a": v4, "dns_aaaa": v6} {
			if len(addrs) > 0 {
				o := base
				o.Kind, o.Fields = kind, map[string]any{"addrs": addrs}
				out = append(out, o)
			}
		}
		if len(a.IPs) > 0 {
			ip = netip.MustParseAddr(a.IPs[0])
		}
	}
	ep := func(port int, kind string, fields map[string]any) db.ASMRunObservation {
		o := base
		o.EndpointKey, o.IP, o.Port, o.Transport, o.Kind, o.Fields = "ep"+strconv.Itoa(port), ip, port, "tcp", kind, fields
		return o
	}
	for _, p := range a.Ports {
		if p.Proto != "" && p.Proto != "tcp" {
			continue
		}
		out = append(out, ep(p.Port, "port_open", map[string]any{}))
		if p.Service != "" {
			out = append(out, ep(p.Port, "service", map[string]any{"name": p.Service}))
		}
	}
	if a.TLS != nil && len(a.Ports) > 0 {
		f := map[string]any{"fingerprint": a.TLS.Fingerprint}
		if !a.TLS.NotAfter.IsZero() {
			f["not_after"] = a.TLS.NotAfter.UTC().Format(time.RFC3339)
		}
		if len(a.TLS.Protocols) > 0 {
			var ps []any
			for _, p := range a.TLS.Protocols {
				ps = append(ps, p)
			}
			f["protocols"] = ps
		}
		out = append(out, ep(a.Ports[0].Port, "tls", f))
	}
	if a.HTTP != nil && len(a.Ports) > 0 {
		out = append(out, ep(a.Ports[0].Port, "http", map[string]any{"status": float64(a.HTTP.Status)}))
	}
	return out
}

// Legacy fixtures (every case of the legacy Diff golden file) round-trip semantically: the owned tcp inventory
// projected from its observations equals the fixture on every reproducible field, renders through MarshalAssets into a
// document the strict legacy reader accepts, and is byte-stable whatever the row order.
func TestASMProjectionLegacyFixturesRoundTrip(t *testing.T) {
	raw, err := os.ReadFile("../asm/testdata/diff_legacy_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name   string      `json:"name"`
		Assets []asm.Asset `json:"assets"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC)
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			var want []asm.Asset
			var obs []db.ASMRunObservation
			for _, a := range c.Assets {
				// Not in the durable model: candidates (#384 stores none), udp ports (no udp check writes them).
				if a.Ownership != asm.OwnershipOwned || a.MissedRuns > 0 {
					continue
				}
				a.Ports = slices.DeleteFunc(slices.Clone(a.Ports), func(p asm.Port) bool { return p.Proto == "udp" })
				obs = append(obs, asmObservationsOf(a, at)...)
				if _, lit, _ := asm.NormalizeHost(a.Host); lit.IsValid() {
					a.IPs = nil // a listed gap: an IP literal is not resolved, so no dns row holds its ips
				}
				want = append(want, a)
			}
			got := asmProject(obs)
			if g, w := asmSubsetJSON(t, got.Assets), asmSubsetJSON(t, want); g != w {
				t.Fatalf("projection differs from the legacy fixture:\n%s\n--- want\n%s", g, w)
			}
			doc, err := asm.MarshalAssets(got.Assets)
			if err != nil {
				t.Fatal(err)
			}
			back, err := asm.ParseSnapshot(doc, nil)
			if err != nil {
				t.Fatalf("the projected assets.json is not readable by the legacy parser: %v\n%s", err, doc)
			}
			if asmSubsetJSON(t, back.Assets) != asmSubsetJSON(t, want) {
				t.Fatal("the projected assets.json does not round-trip")
			}
			for _, a := range back.Assets {
				if a.IPs == nil || a.Ports == nil || a.FirstSeen.IsZero() || !a.LastSeen.Equal(at) || a.MissedRuns != 0 {
					t.Fatalf("asset %+v: ips/ports must be arrays, first_seen from the row, last_seen the run's observation", a)
				}
			}
			rng := rand.New(rand.NewSource(int64(len(obs))))
			for i := 0; i < 5; i++ {
				shuffled := slices.Clone(obs)
				rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
				again, err := asm.MarshalAssets(asmProject(shuffled).Assets)
				if err != nil || string(again) != string(doc) {
					t.Fatalf("the projection is not byte-stable for the same model state:\n%s\n---\n%s", again, doc)
				}
			}
		})
	}
}

// Observed and inferred stay apart: an inferred service name fills the field only when nothing observed it, and is
// listed in Inferred; a service, tls or http row without a port_open does not open a port.
func TestASMProjectionObservedOverInferred(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	mk := func(kind, basis string, port int, ip string, at time.Time, f map[string]any) db.ASMRunObservation {
		return db.ASMRunObservation{Host: "www.example.test", Ownership: asm.OwnershipOwned, AssetFirstSeen: t0, Kind: kind, Basis: basis,
			EndpointKey: ip + ":" + strconv.Itoa(port), IP: netip.MustParseAddr(ip), Port: port, Transport: "tcp", Fields: f, ObservedAt: at}
	}
	obs := []db.ASMRunObservation{
		mk("port_open", "observed", 22, "192.0.2.1", t0, nil),
		mk("service_hint", "inferred", 22, "192.0.2.1", t0.Add(2*time.Minute), map[string]any{"name": "guess"}), // newer, inferred
		mk("service", "observed", 22, "192.0.2.2", t0, map[string]any{"name": "ssh"}),
		mk("port_open", "observed", 443, "192.0.2.1", t0, nil),
		mk("service_hint", "inferred", 443, "192.0.2.1", t0, map[string]any{"name": "https"}),
		mk("http", "observed", 8080, "192.0.2.1", t0, map[string]any{"status": float64(200)}), // no port_open for 8080
	}
	p := asmProject(obs)
	if len(p.Assets) != 1 {
		t.Fatalf("%+v", p)
	}
	got := asmSubset(p.Assets[0]).Ports
	if strings.Join(got, ",") != "22/tcp ssh,443/tcp https" {
		t.Fatalf("ports %v", got)
	}
	if strings.Join(p.Inferred, ",") != "www.example.test 443/tcp service=https" {
		t.Fatalf("inferred %v", p.Inferred)
	}
	if p.Assets[0].HTTP == nil || p.Assets[0].HTTP.Status != 200 || !p.Assets[0].LastSeen.Equal(t0.Add(2*time.Minute)) {
		t.Fatalf("asset %+v", p.Assets[0])
	}
	if e := asmProject(nil); len(e.Assets) != 0 || e.Inferred != nil {
		t.Fatalf("empty run: %+v", e)
	}
}

// The projection of a run with #384 observations equals the buffer-based assets.json on every field the durable
// model stores; the fields it does not store are exactly the listed gaps.
func TestASMProjectionEqualsBufferArtifact(t *testing.T) {
	a := newASMActive(t, "")
	ctx := context.WithValue(a.ctx, asmToolUseKey{}, "toolu_proj_1")
	a.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	a.mustOK(ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	a.mustOK(ctx, "asm_service_probe", `{"host":"www.asm-t.example","port":22}`)
	a.mustOK(ctx, "asm_service_probe", `{"host":"www.asm-t.example","port":443}`)
	a.mustOK(ctx, "asm_tls_inspect", `{"host":"www.asm-t.example"}`)
	a.mustOK(ctx, "asm_http_fingerprint", `{"host":"www.asm-t.example","scheme":"http"}`)
	a.mustOK(ctx, "asm_record_asset", `{"host":"cdn.asm-t.example"}`) // a candidate: in the buffer, not in the durable model

	buf, err := asm.ParseSnapshot([]byte(a.assets()), nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.s.asmProjectRun(context.Background(), a.sched.ID, a.run)
	if err != nil {
		t.Fatal(err)
	}
	var owned []asm.Asset
	for _, x := range buf.Assets {
		if x.Ownership == asm.OwnershipOwned {
			owned = append(owned, x)
		} else if slices.ContainsFunc(p.Assets, func(y asm.Asset) bool { return y.Key() == x.Key() }) {
			t.Fatalf("the candidate %s is in the projection", x.Host)
		}
	}
	if len(owned) != 1 || len(buf.Assets) != 2 {
		t.Fatalf("buffer assets %+v", buf.Assets)
	}
	if g, w := asmSubsetJSON(t, p.Assets), asmSubsetJSON(t, owned); g != w {
		t.Fatalf("projection differs from the buffer artifact:\n%s\n--- buffer\n%s", g, w)
	}
	if strings.Join(p.Inferred, ",") != "www.asm-t.example 443/tcp service=https" {
		t.Fatalf("inferred %v", p.Inferred)
	}
	// The listed gaps: present in the buffer, absent from the durable model.
	pa, ba := p.Assets[0], owned[0]
	if !slices.ContainsFunc(ba.Ports, func(x asm.Port) bool { return x.Version != "" }) || slices.ContainsFunc(pa.Ports, func(x asm.Port) bool { return x.Version != "" }) {
		t.Fatalf("version: buffer %+v projection %+v", ba.Ports, pa.Ports)
	}
	if ba.TLS == nil || ba.TLS.Issuer == "" || pa.TLS.Issuer != "" || pa.TLS.Subject != "" || pa.TLS.SANs != nil || pa.TLS.Ciphers != nil {
		t.Fatalf("tls: buffer %+v projection %+v", ba.TLS, pa.TLS)
	}
	if ba.HTTP == nil || pa.HTTP.Title != "" || pa.HTTP.Server != "" || pa.HTTP.Headers != nil || pa.HTTP.Redirects != nil {
		t.Fatalf("http: buffer %+v projection %+v", ba.HTTP, pa.HTTP)
	}
	assets, err := a.s.asmProjectAssets(context.Background(), a.sched.ID, a.run)
	if err != nil || asmSubsetJSON(t, assets) != asmSubsetJSON(t, p.Assets) {
		t.Fatalf("asmProjectAssets: %v", err)
	}
}

// The legacy import is an explicit administrator route: refused without a token, 422 for a bad artifact with nothing
// written, idempotent otherwise.
func TestASMLegacyImportRoute(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE name LIKE 'asm-legacy-%'`) })
	w := request(http.MethodPost, "/api/asm/schedules", asmAPICreateBody("asm-legacy-one"))
	if w.Code != 201 {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	var sched db.ASMSchedule
	if err := json.Unmarshal(w.Body.Bytes(), &sched); err != nil {
		t.Fatal(err)
	}
	path := "/api/asm/schedules/" + strconv.FormatInt(sched.ID, 10) + "/legacy-import"

	r := httptest.NewRequest(http.MethodPost, path, nil)
	rw := httptest.NewRecorder()
	s.Handler().ServeHTTP(rw, r)
	if rw.Code != 401 {
		t.Fatalf("without a token = %d", rw.Code)
	}

	ctx := context.Background()
	fin := time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC)
	run, err := pg.CreateASMRun(ctx, db.ASMRun{ScheduleID: sched.ID, Status: db.ASMRunComplete, Complete: true, FinishedAt: &fin})
	if err != nil {
		t.Fatal(err)
	}
	first := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	doc, _ := asm.MarshalAssets([]asm.Asset{{Host: "www.example.test", Ownership: asm.OwnershipOwned, FirstSeen: first, LastSeen: fin}})
	if _, err := pg.PutASMRunArtifact(ctx, run.ID, "assets.json", doc); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE asm_run_artifacts SET truncated = true WHERE run_id = $1`, run.ID); err != nil {
		t.Fatal(err)
	}
	if w := request(http.MethodPost, path, ""); w.Code != 422 {
		t.Fatalf("truncated artifact = %d %s", w.Code, w.Body)
	}
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM asm_assets WHERE schedule_id = $1`, sched.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows after a refused import: %d %v", n, err)
	}
	if _, err := pg.Exec(`UPDATE asm_run_artifacts SET truncated = false WHERE run_id = $1`, run.ID); err != nil {
		t.Fatal(err)
	}
	for i, want := range []db.ASMLegacyImportResult{{RunID: run.ID, Inserted: 1}, {RunID: run.ID, Unchanged: 1}} {
		w := request(http.MethodPost, path, "")
		var got db.ASMLegacyImportResult
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got != want {
			t.Fatalf("import %d = %d %s, want %+v", i, w.Code, w.Body, want)
		}
	}
	if w := request(http.MethodPost, "/api/asm/schedules/999999999/legacy-import", ""); w.Code != 404 {
		t.Fatalf("unknown schedule = %d", w.Code)
	}
}
