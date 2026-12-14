package server

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// The one-time legacy history import seen from the server (#386 [ASM-CORE-M3], ADR 0022 C7), and the parity of the
// assets.json projection with the legacy producer.

// asmProjectionGaps is every difference between the legacy assets.json producer (asm.Diff over the run's buffer) and
// the projection of the durable model of the same run (asmProject over what #384 writes): the fields the durable model
// does not store. While this list is not empty the producer stays the legacy one (asmFinalize). The parity test fails
// when a difference appears that is not listed, and when a listed one no longer appears, so closing a gap updates this
// list (and, once it is empty, the producer can switch).
var asmProjectionGaps = []string{
	"candidates: an unverified asset has no row (#384 writes none)",
	"first_seen: stamped by asm.Diff from the baseline, not an observation",
	"http.headers", "http.redirects", "http.server", "http.title",
	"ips of an IP literal: no dns row is written for it",
	"last_seen: stamped by asm.Diff at the end of the run, not an observation",
	"missed_runs: a carried-over baseline entry is not an observation of the run",
	"ports[].version: banner text",
	"tls.ciphers", "tls.issuer", "tls.sans", "tls.subject",
	"udp ports: no udp check writes them",
}

// asmLegacyImportGaps is what the projection of an imported legacy run lacks compared with that run's assets.json, on
// top of the raw values the durable model never stores: what the artifact does not pin to an endpoint is not imported
// (db.ImportASMLegacyHistory).
var asmLegacyImportGaps = []string{
	"candidates: an unverified asset has no row (#384 writes none)",
	"http: no endpoint in the artifact",
	"ips of an IP literal: no dns row is written for it",
	"missed_runs: a carried-over baseline entry is not an observation of the run",
	"ports of a host name: no endpoint in the artifact",
	"tls: no endpoint in the artifact",
}

// asmParityGaps compares the legacy assets.json entries with the projected ones and names every difference: a listed
// gap, or "UNEXPECTED ..." for anything else.
func asmParityGaps(legacy, projected []asm.Asset) []string {
	set := map[string]bool{}
	add := func(s string) { set[s] = true }
	byKey := map[string]asm.Asset{}
	for _, p := range projected {
		byKey[p.Key()] = p
	}
	for _, l := range legacy {
		p, ok := byKey[l.Key()]
		delete(byKey, l.Key())
		switch {
		case !ok && l.Ownership != asm.OwnershipOwned:
			add("candidates: an unverified asset has no row (#384 writes none)")
			continue
		case !ok && l.MissedRuns > 0:
			add("missed_runs: a carried-over baseline entry is not an observation of the run")
			continue
		case !ok:
			add("UNEXPECTED missing asset " + l.Host)
			continue
		}
		_, lit, _ := asm.NormalizeHost(l.Host)
		if !slices.Equal(slices.Sorted(slices.Values(l.IPs)), slices.Sorted(slices.Values(p.IPs))) {
			if lit.IsValid() && len(p.IPs) == 0 {
				add("ips of an IP literal: no dns row is written for it")
			} else {
				add("UNEXPECTED ips of " + l.Host)
			}
		}
		if !l.FirstSeen.Equal(p.FirstSeen) {
			add("first_seen: stamped by asm.Diff from the baseline, not an observation")
		}
		if !l.LastSeen.Equal(p.LastSeen) {
			add("last_seen: stamped by asm.Diff at the end of the run, not an observation")
		}
		pp := map[string]asm.Port{}
		for _, x := range p.Ports {
			pp[strconv.Itoa(x.Port)+"/"+x.Proto] = x
		}
		for _, x := range l.Ports {
			proto := x.Proto
			if proto == "" {
				proto = "tcp"
			}
			y, ok := pp[strconv.Itoa(x.Port)+"/"+proto]
			delete(pp, strconv.Itoa(x.Port)+"/"+proto)
			switch {
			case !ok && len(p.Ports) == 0 && !lit.IsValid():
				add("ports of a host name: no endpoint in the artifact")
			case !ok && proto == "udp":
				add("udp ports: no udp check writes them")
			case !ok:
				add("UNEXPECTED missing port " + strconv.Itoa(x.Port) + " of " + l.Host)
			default:
				if x.Service != y.Service {
					add("UNEXPECTED service of " + l.Host)
				}
				if x.Version != "" && y.Version == "" {
					add("ports[].version: banner text")
				}
			}
		}
		for k := range pp {
			add("UNEXPECTED extra port " + k + " of " + l.Host)
		}
		switch {
		case l.TLS == nil && p.TLS != nil:
			add("UNEXPECTED tls of " + l.Host)
		case l.TLS != nil && p.TLS == nil:
			add("tls: no endpoint in the artifact")
		case l.TLS != nil:
			if l.TLS.Fingerprint != p.TLS.Fingerprint || !l.TLS.NotAfter.Equal(p.TLS.NotAfter) || !slices.Equal(l.TLS.Protocols, p.TLS.Protocols) {
				add("UNEXPECTED tls of " + l.Host)
			}
			for name, gap := range map[string]bool{"tls.issuer": l.TLS.Issuer != p.TLS.Issuer, "tls.subject": l.TLS.Subject != p.TLS.Subject,
				"tls.sans": len(l.TLS.SANs) != len(p.TLS.SANs), "tls.ciphers": len(l.TLS.Ciphers) != len(p.TLS.Ciphers)} {
				if gap {
					add(name)
				}
			}
		}
		switch {
		case l.HTTP == nil && p.HTTP != nil:
			add("UNEXPECTED http of " + l.Host)
		case l.HTTP != nil && p.HTTP == nil:
			add("http: no endpoint in the artifact")
		case l.HTTP != nil:
			if l.HTTP.Status != p.HTTP.Status {
				add("UNEXPECTED http status of " + l.Host)
			}
			for name, gap := range map[string]bool{"http.title": l.HTTP.Title != p.HTTP.Title, "http.server": l.HTTP.Server != p.HTTP.Server,
				"http.headers": len(l.HTTP.Headers) != len(p.HTTP.Headers), "http.redirects": len(l.HTTP.Redirects) != len(p.HTTP.Redirects)} {
				if gap {
					add(name)
				}
			}
		}
	}
	for k := range byKey {
		add("UNEXPECTED extra asset " + k)
	}
	return slices.Sorted(func(yield func(string) bool) {
		for k := range set {
			if !yield(k) {
				return
			}
		}
	})
}

// asmLegacyFixtures are the legacy Diff golden cases and one synthetic run that has every field the legacy producer
// writes (udp, versions, certificate and HTTP text, an IP literal, a candidate, a carried-over entry).
func asmLegacyFixtures(t *testing.T) map[string][]asm.Asset {
	t.Helper()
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
	out := map[string][]asm.Asset{}
	for _, c := range cases {
		out[c.Name] = c.Assets
	}
	first, seen := time.Date(2026, 11, 1, 2, 0, 0, 0, time.UTC), time.Date(2026, 12, 8, 2, 40, 0, 0, time.UTC)
	out["synthetic_every_field"] = []asm.Asset{
		{Host: "www.example.test", IPs: []string{"203.0.113.10", "2001:db8::10"}, Ownership: asm.OwnershipOwned,
			Ports: []asm.Port{{Port: 22, Proto: "tcp", Service: "ssh", Version: "OpenSSH_9.6"}, {Port: 443, Proto: "tcp", Service: "https"}, {Port: 161, Proto: "udp", Service: "snmp"}},
			TLS: &asm.TLSInfo{Fingerprint: strings.Repeat("ab", 32), Issuer: "CN=CA", Subject: "CN=www", SANs: []string{"www.example.test"},
				NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), Protocols: []string{"TLS1.3"}, Ciphers: []string{"TLS_AES_128_GCM_SHA256"}},
			HTTP:      &asm.HTTPInfo{Status: 200, Title: "Home", Server: "nginx", Headers: map[string]string{"x-frame-options": "DENY"}, Redirects: []string{"https://www.example.test/"}},
			FirstSeen: first, LastSeen: seen},
		{Host: "203.0.113.20", IPs: []string{"203.0.113.20"}, Ownership: asm.OwnershipOwned, Ports: []asm.Port{{Port: 8080, Proto: "tcp", Service: "http"}},
			FirstSeen: first, LastSeen: seen},
		{Host: "cdn.example.net", IPs: []string{"198.51.100.7"}, Ownership: asm.OwnershipUnverified, ThirdParty: true, FirstSeen: seen, LastSeen: seen},
		{Host: "old.example.test", IPs: []string{"203.0.113.30"}, Ownership: asm.OwnershipOwned, FirstSeen: first, LastSeen: first, MissedRuns: 1},
	}
	return out
}

// Parity of the projection with the legacy producer (ADR 0022 C7): for every legacy fixture, the projection of what the
// durable path (#384) writes for the run differs from the legacy assets.json exactly by the listed gaps, so the
// producer is not switched (#386: the model does not yet carry what the assets.json contract needs).
func TestASMProjectionParityWithLegacyProducer(t *testing.T) {
	at := time.Date(2026, 12, 8, 2, 30, 0, 0, time.UTC) // a tool's completion time, before the diff stamps the run's end
	union := map[string]bool{}
	for name, legacy := range asmLegacyFixtures(t) {
		var obs []db.ASMRunObservation
		for _, a := range legacy {
			if a.Ownership != asm.OwnershipOwned || a.MissedRuns > 0 {
				continue // #384 writes nothing for a candidate, and nothing for an entry the run did not observe
			}
			for _, o := range asmObservationsOf(a, at) {
				o.AssetFirstSeen = at // the first observation of the asset in the durable model
				obs = append(obs, o)
			}
		}
		gaps := asmParityGaps(legacy, asmProject(obs).Assets)
		for _, g := range gaps {
			if !slices.Contains(asmProjectionGaps, g) {
				t.Errorf("%s: a difference that is not a listed gap: %s", name, g)
			}
			union[g] = true
		}
	}
	for _, g := range asmProjectionGaps {
		if !union[g] {
			t.Errorf("the listed gap %q no longer appears: remove it from asmProjectionGaps (an empty list allows the producer switch)", g)
		}
	}
	if len(asmProjectionGaps) == 0 {
		t.Error("no gap is left: switch the assets.json producer to the projection (#386) and remove this guard")
	}
}

// legacyServerRun stores a finished legacy run (no coverage marker, no observation) with its assets.json.
func legacyServerRun(t *testing.T, s *Server, sid int64, started time.Time, assets []asm.Asset, raw []byte) *db.ASMRun {
	t.Helper()
	ctx := context.Background()
	fin := started.Add(time.Hour)
	r, err := s.m.pg.CreateASMRun(ctx, db.ASMRun{ScheduleID: sid, Status: db.ASMRunComplete, StartedAt: started, FinishedAt: &fin, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	if raw == nil {
		if raw, err = asm.MarshalAssets(assets); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.m.pg.PutASMRunArtifact(ctx, r.ID, "assets.json", raw); err != nil {
		t.Fatal(err)
	}
	return r
}

// The startup pass imports each pending schedule in its own transaction: a schedule with a malformed artifact is left
// for the next start while the others are imported. The projection of an imported run equals its assets.json up to the
// listed import gaps, its service names are reported as inferred, and the imported facts never qualify an absence in
// the coverage diff of a later run.
func TestASMLegacyImportStartupPassAndCoverage(t *testing.T) {
	f := newASMFixture(t, "")
	ctx := context.Background()
	pg := f.s.m.pg
	legacy := asmLegacyFixtures(t)["synthetic_every_field"]
	started := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	good := legacyServerRun(t, f.s, f.sched.ID, started, legacy, nil)

	bad, err := pg.CreateASMSchedule(ctx, db.ASMScheduleInput{Name: f.sched.Name + "-bad", Cron: "0 2 * * 1", Timezone: "UTC", WindowStart: "01:00",
		WindowEnd: "05:00", Scope: json.RawMessage(asmTestScope), Limits: json.RawMessage(`{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)"}`)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE id=$1`, bad.ID) })
	legacyServerRun(t, f.s, bad.ID, started, nil, []byte(`{"not":"an array"`))

	res := f.s.asmImportLegacySchedules(ctx, db.DefaultASMLegacyImportLimits, []int64{bad.ID, f.sched.ID})
	if len(res.Imported) != 1 || res.Imported[0].ScheduleID != f.sched.ID || res.Failed[bad.ID] == nil || len(res.Failed) != 1 {
		t.Fatalf("pass result %+v", res)
	}
	var marked int
	if err := pg.QueryRow(`SELECT count(*) FROM asm_legacy_imports WHERE schedule_id = $1`, bad.ID).Scan(&marked); err != nil || marked != 0 {
		t.Errorf("the failed schedule has %d markers (%v), want 0", marked, err)
	}
	again := f.s.asmImportLegacySchedules(ctx, db.DefaultASMLegacyImportLimits, []int64{f.sched.ID})
	if len(again.Imported) != 0 || len(again.Failed) != 0 {
		t.Errorf("a second pass imported again: %+v", again)
	}

	p, err := f.s.asmProjectRun(ctx, f.sched.ID, good.ID)
	if err != nil {
		t.Fatal(err)
	}
	gaps := asmParityGaps(legacy, p.Assets)
	if strings.Join(gaps, "\n") != strings.Join(asmLegacyImportGaps, "\n") {
		t.Errorf("import gaps:\n%s\nwant\n%s", strings.Join(gaps, "\n"), strings.Join(asmLegacyImportGaps, "\n"))
	}
	if strings.Join(p.Inferred, ",") != "203.0.113.20 8080/tcp service=http" {
		t.Errorf("inferred %v: an imported service name is never stated as observed", p.Inferred)
	}
	for _, a := range p.Assets {
		if !a.LastSeen.Equal(time.Date(2026, 12, 8, 2, 40, 0, 0, time.UTC)) || !a.FirstSeen.Equal(time.Date(2026, 11, 1, 2, 0, 0, 0, time.UTC)) {
			t.Errorf("%s: first/last seen %v %v, want the artifact's times", a.Host, a.FirstSeen, a.LastSeen)
		}
	}
	if v := f.s.asmCoverageVersion(ctx, good); v != 0 {
		t.Errorf("the imported run has coverage version %d, want 0 (legacy)", v)
	}

	// A later run with coverage: its manifest holds only what it recorded, so the imported www is an unverified absence,
	// carried over, never removed.
	_, live := f.run()
	if _, err := pg.Exec(`INSERT INTO asm_run_coverage_totals(run_id) VALUES ($1)`, live.ID); err != nil {
		t.Fatal(err)
	}
	if err := pg.RecordASMCoverage(ctx, live.ID, asm.CoverageEntry{Check: asm.CheckDNS, Target: "203.0.113.20", Outcome: asm.CoverageOK}); err != nil {
		t.Fatal(err)
	}
	buf, err := f.s.asmBuf(ctx, live.ID)
	if err != nil {
		t.Fatal(err)
	}
	opts := asm.DiffOptions{Complete: true, Now: started.Add(7 * 24 * time.Hour)}
	buf.mu.Lock()
	f.s.asmCoverageOptions(ctx, live, buf, &opts)
	buf.mu.Unlock()
	if opts.Coverage == nil || len(opts.Coverage.Entries) != 1 {
		t.Fatalf("the live run's manifest: %+v, want its one entry and nothing imported", opts.Coverage)
	}
	r := asm.Diff(asm.Snapshot{Assets: p.Assets}, asm.Snapshot{}, opts)
	if slices.Contains(r.Changes.RemovedAssets, "www.example.test") || !slices.ContainsFunc(r.Unverified, func(u asm.UnverifiedAbsence) bool {
		return u.Asset == "www.example.test" && u.Kind == asm.FactAsset
	}) {
		t.Errorf("the imported www without coverage in the live run: removed %v, unverified %+v", r.Changes.RemovedAssets, r.Unverified)
	}
}
