package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Projection divergence (asm_divergence.go; review B1, owner decision of 2026-12-24, option B). Synthetic data only:
// example.test, 192.0.2.0/25 (the scope of newASMSwitchFixture).

// The material comparison of a write refused as a conflict with the observation stored under its key: each material
// field is named; a repeat that differs only in its time or evidence reference, a field not compared, a cut sweep on
// either side and a kind not compared are no divergence. now is as a tool builds it (int, []string), stored as the
// database reads it back (float64, []any).
func TestASMMaterialChange(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	tlsStored := func(edit func(m map[string]any)) map[string]any {
		m := map[string]any{"fingerprint": fp, "not_after": "2027-03-24T03:00:00Z", "san_count": float64(1),
			"protocols": []any{"TLS1.3"}, "ciphers": []any{"TLS1.3 TLS_AES_128_GCM_SHA256"}}
		if edit != nil {
			edit(m)
		}
		return m
	}
	tlsNow := func(edit func(m map[string]any)) map[string]any {
		m := map[string]any{"fingerprint": fp, "not_after": "2027-03-24T03:00:00Z", "san_count": 1,
			"protocols": []string{"TLS1.3"}, "ciphers": []string{"TLS1.3 TLS_AES_128_GCM_SHA256"}}
		if edit != nil {
			edit(m)
		}
		return m
	}
	for _, c := range []struct {
		name, kind  string
		stored, now map[string]any
		want        []string
	}{
		{"tls: a repeat", "tls", tlsStored(nil), tlsNow(nil), nil},
		{"tls: another certificate", "tls", tlsStored(nil), tlsNow(func(m map[string]any) { m["fingerprint"] = strings.Repeat("cd", 32) }), []string{"tls.fingerprint"}},
		{"tls: the fingerprint in other case", "tls", tlsStored(nil), tlsNow(func(m map[string]any) { m["fingerprint"] = strings.ToUpper(fp) }), nil},
		{"tls: another expiry", "tls", tlsStored(nil), tlsNow(func(m map[string]any) { m["not_after"] = "2027-03-24T04:00:00Z" }), []string{"tls.not_after"}},
		{"tls: another protocol set", "tls", tlsStored(nil), tlsNow(func(m map[string]any) { m["protocols"] = []string{"TLS1.2", "TLS1.3"} }), []string{"tls.protocols"}},
		{"tls: another suite", "tls", tlsStored(nil), tlsNow(func(m map[string]any) { m["ciphers"] = []string{"TLS1.3 TLS_AES_256_GCM_SHA384"} }), []string{"tls.protocols"}},
		{"tls: the new sweep was cut", "tls", tlsStored(nil), tlsNow(func(m map[string]any) { delete(m, "protocols"); delete(m, "ciphers") }), nil},
		{"tls: the stored sweep was cut", "tls", tlsStored(func(m map[string]any) { delete(m, "protocols"); delete(m, "ciphers") }),
			tlsNow(func(m map[string]any) { m["protocols"] = []string{"TLS1.2"} }), nil},
		{"tls: another SAN count (not compared)", "tls", tlsStored(nil), tlsNow(func(m map[string]any) { m["san_count"] = 2 }), nil},
		{"http: a repeat", "http", map[string]any{"status": float64(302), "redirect_count": float64(1), "final_status": float64(200)},
			map[string]any{"status": 302, "redirect_count": 1, "final_status": 200}, nil},
		{"http: another requested status, the same final", "http", map[string]any{"status": float64(302), "redirect_count": float64(1), "final_status": float64(200)},
			map[string]any{"status": 200, "redirect_count": 0, "final_status": 200}, []string{"http.requested_status"}},
		{"http: another final status, the same requested", "http", map[string]any{"status": float64(302), "redirect_count": float64(1), "final_status": float64(200)},
			map[string]any{"status": 302, "redirect_count": 1, "final_status": 503}, []string{"http.status"}},
		{"http: both changed", "http", map[string]any{"status": float64(200), "redirect_count": float64(0), "final_status": float64(200)},
			map[string]any{"status": 503, "redirect_count": 0, "final_status": 503}, []string{"http.requested_status", "http.status"}},
		{"http: a historical row without final_status never diverges on it", "http", map[string]any{"status": float64(302), "redirect_count": float64(1)},
			map[string]any{"status": 302, "redirect_count": 1, "final_status": 503}, nil},
		{"http: final compared with final, never with the root", "http", map[string]any{"status": float64(302), "redirect_count": float64(1), "final_status": float64(302)},
			map[string]any{"status": 302, "redirect_count": 1, "final_status": 302}, nil},
		{"http: another redirect count (not compared)", "http", map[string]any{"status": float64(302), "redirect_count": float64(1)}, map[string]any{"status": 302, "redirect_count": 2}, nil},
		{"service: another name", "service", map[string]any{"name": "ssh"}, map[string]any{"name": "smtp"}, []string{"service"}},
		{"service: the name in other case", "service", map[string]any{"name": "SSH"}, map[string]any{"name": "ssh"}, nil},
		{"service_hint: another name", "service_hint", map[string]any{"name": "http"}, map[string]any{"name": "https"}, []string{"service"}},
		{"port_open (not compared)", "port_open", map[string]any{}, map[string]any{}, nil},
		{"dns_a (not compared: ips)", "dns_a", map[string]any{"addrs": []any{"192.0.2.10"}}, map[string]any{"addrs": []string{"192.0.2.11"}}, nil},
		{"http: the stored value cannot be read", "http", nil, map[string]any{"status": 200}, []string{"http: the stored value cannot be read"}},
		{"port_open: the stored value cannot be read (not compared)", "port_open", nil, map[string]any{}, nil},
	} {
		if got := asmMaterialChange(c.kind, c.stored, c.now); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// asmDivRow is a stored observation of the run, for the projection's open endpoints.
func asmDivRow(host, ownership, kind, ip string, port int, at time.Time) db.ASMRunObservation {
	a := netip.MustParseAddr(ip)
	return db.ASMRunObservation{Host: host, Ownership: ownership, AssetFirstSeen: at, AssetLastSeen: at, ObservedAt: at, Basis: "observed",
		Source: "asm_port_scan", Kind: kind, EndpointKey: ip + "|" + strconv.Itoa(port), IP: a, Port: port, Transport: "tcp", Fields: map[string]any{}}
}

// Port closure is detected per address and port, from rows through asmProject (distinct endpoints and times): a scan
// of another address of a round-robin host says nothing about the stored port; only the last scan of the stored
// address counts; a candidate is not compared; value changes are listed with the closures, sorted.
func TestASMDivergenceClosurePerAddress(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 3, 0, 0, 0, time.UTC)
	proj := asmProject([]db.ASMRunObservation{
		asmDivRow("www.example.test", asm.OwnershipOwned, "port_open", "192.0.2.10", 22, t0),
		asmDivRow("www.example.test", asm.OwnershipOwned, "port_open", "192.0.2.10", 443, t0.Add(time.Minute)),
		asmDivRow("www.example.test", asm.OwnershipOwned, "port_open", "192.0.2.11", 443, t0.Add(2*time.Minute)),
		asmDivRow("cand.example.test", asm.OwnershipUnverified, "port_open", "192.0.2.200", 22, t0),
	})
	a10, a11 := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11")
	closed22 := "www.example.test 192.0.2.10:22/tcp: open in the projection, closed in the run's last scan of the address"
	closed443 := "www.example.test 192.0.2.11:443/tcp: open in the projection, closed in the run's last scan of the address"
	b := &asmRunBuf{}
	check := func(step string, want ...string) {
		t.Helper()
		b.mu.Lock()
		got := b.divergedLocked(proj.open)
		b.mu.Unlock()
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", step, got, want)
		}
	}
	check("nothing scanned again")
	b.noteEndpointScan(a11, map[int]bool{22: false})
	check("the other address refused 22 (round-robin)")
	b.noteEndpointScan(netip.MustParseAddr("192.0.2.200"), map[int]bool{22: false})
	check("a candidate's port closed (not compared)")
	b.noteEndpointScan(netip.MustParseAddr("::ffff:192.0.2.10"), map[int]bool{22: false, 443: true})
	check("the stored address closed 22 (IPv4-mapped)", closed22)
	b.noteEndpointScan(a10, map[int]bool{22: true})
	check("the stored address reopened 22")
	b.noteEndpointScan(a11, map[int]bool{443: false})
	b.noteDiverged("www.example.test 192.0.2.10:22/tcp service: changed between two probes of asm_service_probe")
	check("a closure and a value change", "www.example.test 192.0.2.10:22/tcp service: changed between two probes of asm_service_probe", closed443)
	b.closed = true
	b.noteEndpointScan(a10, map[int]bool{22: false})
	b.noteDiverged("late")
	check("nothing is recorded once the run is finalised", "www.example.test 192.0.2.10:22/tcp service: changed between two probes of asm_service_probe", closed443)
	if s := asmSummaryDivergence([]string{"k"}, "window_closed"); !strings.Contains(s, "stop reason is window_closed, which takes precedence") {
		t.Errorf("summary section when another stop reason wins:\n%s", s)
	}
	if s := asmSummaryDivergence([]string{"k"}, asmProjectionDivergenceStop); strings.Contains(s, "takes precedence") {
		t.Errorf("summary section of a divergent run:\n%s", s)
	}

	// The summary lists at most asmDivergenceSummaryMax keys.
	keys := make([]string, asmDivergenceSummaryMax+3)
	for i := range keys {
		keys[i] = "k"
	}
	if s := asmSummaryDivergence(keys, asmProjectionDivergenceStop); !strings.Contains(s, "- ... 3 more") || strings.Count(s, "\n- k") != asmDivergenceSummaryMax {
		t.Errorf("summary section:\n%s", s)
	}
	if asmSummaryDivergence(nil, asmProjectionDivergenceStop) != "" {
		t.Error("a summary section without a divergence")
	}
}

// asmDivCertServer is a TLS listener serving h with its own self-signed certificate (another fingerprint than the
// standard library's test certificate).
func asmDivCertServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(614), Subject: pkix.Name{CommonName: "www.example.test"}, DNSNames: []string{"www.example.test"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// asmDivOutcome is what a finished run of the switch fixture stored: status, stop reason, the divergence counter, the
// summary's divergence section, and the changes that could remove, close or resolve.
type asmDivOutcome struct {
	Status, Stop string
	Complete     bool
	Diverged     int64
	Section      string
	Closed       []asm.PortRef
	Removed      []string
	Resolved     []asm.FindingRef
	Ports        []int
}

func asmDivFinish(t *testing.T, a *asmActive, ctx context.Context, runID int64) asmDivOutcome {
	t.Helper()
	a.mustOK(ctx, "asm_finish_run", `{"summary":"divergence"}`)
	run := a.reload(&db.ASMRun{ID: runID})
	sum := a.artifact(run, "summary.md")
	sec := ""
	if i := strings.Index(sum, "\n## Projection divergence"); i >= 0 {
		sec = sum[i:]
	}
	ch := asmChangesOf(t, a, runID)
	www, _ := asmSwitchFind(asmAssetsOf(t, a, runID), "www.example.test")
	var ports []int
	for _, p := range www.Ports {
		ports = append(ports, p.Port)
	}
	return asmDivOutcome{Status: run.Status, Stop: run.StopReason, Complete: run.Complete, Diverged: parseASMCounters(run.Counters)[asmCtrProjectionDivergences],
		Section: sec, Closed: ch.ClosedPorts, Removed: ch.RemovedAssets, Resolved: ch.ResolvedFindings, Ports: ports}
}

// A complete first run of the switch fixture: the baseline the divergent runs are compared with.
func asmDivBaseline(t *testing.T, a *asmActive) *db.ASMRun {
	t.Helper()
	a.asmSwitchScan(a.ctx)
	if o := asmDivFinish(t, a, a.ctx, a.run); o.Status != db.ASMRunComplete || o.Diverged != 0 {
		t.Fatalf("baseline run %+v, want complete without divergence", o)
	}
	base := a.reload(&db.ASMRun{ID: a.run})
	a.clock.set(a.clock.Now().Add(7 * 24 * time.Hour))
	a.window = a.clock.Now().Add(3 * time.Hour)
	return base
}

// asmDivAssertSafe: a divergent run is partial with stop reason projection_divergence, names exactly keys in
// summary.md, removes, closes and resolves nothing, and the baseline of a later run is still base.
func asmDivAssertSafe(t *testing.T, a *asmActive, base *db.ASMRun, runID int64, o asmDivOutcome, keys ...string) {
	t.Helper()
	var listed []string
	for _, l := range strings.Split(o.Section, "\n") {
		if k, ok := strings.CutPrefix(l, "- "); ok {
			listed = append(listed, k)
		}
	}
	if o.Status != db.ASMRunPartial || o.Complete || o.Stop != asmProjectionDivergenceStop || o.Diverged != int64(len(keys)) || !slices.Equal(listed, keys) {
		t.Errorf("run %+v (listed %q): want partial, %s, exactly %q", o, listed, asmProjectionDivergenceStop, keys)
	}
	if len(o.Closed)+len(o.Removed)+len(o.Resolved) != 0 {
		t.Errorf("a divergent run closed %v, removed %v, resolved %v", o.Closed, o.Removed, o.Resolved)
	}
	if latest, err := a.s.m.pg.LatestCompleteASMRun(context.Background(), a.sched.ID, 0); err != nil || latest == nil || latest.ID != base.ID {
		t.Errorf("the baseline after a divergent run %d is %+v (%v), want run %d", runID, latest, err, base.ID)
	}
}

// A host scanned twice in one run, its port 22 closed between the scans: the buffer drops 22, the projection keeps it
// (no durable row says it closed). The run is partial projection_divergence, not a baseline, closes nothing; its
// assets.json is still the projection (22 listed: the documented limitation, #614).
func TestASMDivergencePortClosedBetweenScans(t *testing.T) {
	a := newASMSwitchFixture(t)
	base := asmDivBaseline(t, a)
	ctx, run := a.asmFixture.run()
	a.asmSwitchScan(ctx)
	a.nf.mu.Lock()
	delete(a.nf.routes, "192.0.2.10:22")
	a.nf.mu.Unlock()
	a.mustOK(ctx, "asm_port_scan", `{"host":"www.example.test"}`)
	if www, _ := asmSwitchFind(a.bufferOf(run.ID), "www.example.test"); slices.ContainsFunc(www.Ports, func(p asm.Port) bool { return p.Port == 22 }) {
		t.Fatalf("precondition: the buffer still has 22 after the rescan: %v", www.Ports)
	}
	o := asmDivFinish(t, a, ctx, run.ID)
	asmDivAssertSafe(t, a, base, run.ID, o, "www.example.test 192.0.2.10:22/tcp: open in the projection, closed in the run's last scan of the address")
	if !slices.Contains(o.Ports, 22) {
		t.Errorf("assets.json ports %v: the projection is the producer, the buffer only detects", o.Ports)
	}
}

// A service, a certificate and an HTTP status that change between two probes of the same tool in one run.
func TestASMDivergenceValueChangedBetweenProbes(t *testing.T) {
	for name, c := range map[string]struct {
		change func(t *testing.T, a *asmActive)
		probe  string
		args   string
		keys   []string
	}{
		"service": {change: func(t *testing.T, a *asmActive) {
			a.nf.route("192.0.2.10:22", asmBannerServer(t, "220 mail.example.test ESMTP\r\n"))
		},
			probe: "asm_service_probe", args: `{"host":"www.example.test","port":22}`,
			keys: []string{"www.example.test 192.0.2.10:22/tcp service: changed between two probes of asm_service_probe"}},
		"tls": {change: func(t *testing.T, a *asmActive) { a.nf.route("192.0.2.10:443", asmDivCertServer(t, a.web)) },
			probe: "asm_tls_inspect", args: `{"host":"www.example.test"}`,
			// The new listener differs in its certificate (fingerprint and expiry) and in the suites it negotiates.
			keys: []string{"www.example.test 192.0.2.10:443/tcp tls.fingerprint: changed between two probes of asm_tls_inspect",
				"www.example.test 192.0.2.10:443/tcp tls.not_after: changed between two probes of asm_tls_inspect",
				"www.example.test 192.0.2.10:443/tcp tls.protocols: changed between two probes of asm_tls_inspect"}},
		"http": {change: func(t *testing.T, a *asmActive) {
			a.nf.route("192.0.2.10:443", httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) })))
		}, probe: "asm_http_fingerprint", args: `{"host":"www.example.test","scheme":"https"}`,
			keys: []string{"www.example.test https 192.0.2.10:443/tcp http.requested_status: changed between two probes of asm_http_fingerprint",
				"www.example.test https 192.0.2.10:443/tcp http.status: changed between two probes of asm_http_fingerprint"}},
	} {
		t.Run(name, func(t *testing.T) {
			a := newASMSwitchFixture(t)
			base := asmDivBaseline(t, a)
			ctx, run := a.asmFixture.run()
			a.asmSwitchScan(ctx)
			a.clock.set(a.clock.Now().Add(time.Minute)) // a later probe: another time, so a conflict, not a replay
			c.change(t, a)
			a.mustOK(ctx, c.probe, c.args)
			asmDivAssertSafe(t, a, base, run.ID, asmDivFinish(t, a, ctx, run.ID), c.keys...)
		})
	}
}

// The same probes repeated with the same answers, at the same time (a replay) and later (a conflict that differs only
// in its time and evidence reference): no divergence, and the run is complete.
func TestASMDivergenceIdenticalRepeatsAreNone(t *testing.T) {
	for _, later := range []bool{false, true} {
		t.Run(map[bool]string{false: "same time", true: "later"}[later], func(t *testing.T) {
			a := newASMSwitchFixture(t)
			a.asmSwitchScan(a.ctx)
			if later {
				a.clock.set(a.clock.Now().Add(time.Minute))
			}
			a.asmSwitchScan(a.ctx)
			if o := asmDivFinish(t, a, a.ctx, a.run); o.Status != db.ASMRunComplete || o.Diverged != 0 || o.Section != "" || o.Stop != "" {
				t.Errorf("run %+v: want complete without divergence", o)
			}
		})
	}
}

// Replaying the same run gives the same outcome: the same script in two fresh fixtures ends identically, and a second
// asm_finish_run of the ended run is refused and changes nothing.
func TestASMDivergenceReplayIsIdempotent(t *testing.T) {
	play := func() (asmDivOutcome, *asmActive, int64) {
		a := newASMSwitchFixture(t)
		a.asmSwitchScan(a.ctx)
		a.nf.mu.Lock()
		delete(a.nf.routes, "192.0.2.10:22")
		a.nf.mu.Unlock()
		a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.example.test"}`)
		return asmDivFinish(t, a, a.ctx, a.run), a, a.run
	}
	o1, a, runID := play()
	o2, _, _ := play()
	if !reflect.DeepEqual(o1, o2) || o1.Stop != asmProjectionDivergenceStop {
		t.Errorf("two plays of one run differ or do not diverge:\n%+v\n%+v", o1, o2)
	}
	before := asmStoredArtifacts(t, a.s, runID)
	if out, ref := a.call(a.ctx, "asm_finish_run", `{"summary":"again"}`); ref == "" {
		t.Errorf("a second asm_finish_run of an ended run was accepted: %v", out)
	}
	if after := asmStoredArtifacts(t, a.s, runID); !reflect.DeepEqual(before, after) {
		t.Error("a refused second finish changed the run's artifacts")
	}
}

// Recovery has no buffer (the process that held it died), so nothing is compared: the port that closed before the
// crash stays in the recovered assets.json, and the run is partial (interrupted), never a baseline, closes and resolves
// nothing, as every recovered run.
func TestASMDivergenceRecoveryIsPartialAndNotABaseline(t *testing.T) {
	a := newASMSwitchFixture(t)
	base := asmDivBaseline(t, a)
	ctx, run := a.asmFixture.run()
	a.asmSwitchScan(ctx)
	a.nf.mu.Lock()
	delete(a.nf.routes, "192.0.2.10:22")
	a.nf.mu.Unlock()
	a.mustOK(ctx, "asm_port_scan", `{"host":"www.example.test"}`)
	a.s.asmDropBuf(run.ID) // the process died
	if ended, err := a.s.asmRecoverInterrupted(context.Background(), run.ID); err != nil || !ended {
		t.Fatalf("recovery: ended=%v err=%v", ended, err)
	}
	r := a.reload(run)
	if r.Status != db.ASMRunPartial || r.StopReason != "interrupted" || r.Complete {
		t.Fatalf("recovered run %s %q complete=%v", r.Status, r.StopReason, r.Complete)
	}
	ch := asmChangesOf(t, a, run.ID)
	if len(ch.ClosedPorts)+len(ch.RemovedAssets)+len(ch.ResolvedFindings) != 0 {
		t.Errorf("recovered run closed %v removed %v resolved %v", ch.ClosedPorts, ch.RemovedAssets, ch.ResolvedFindings)
	}
	if latest, err := a.s.m.pg.LatestCompleteASMRun(context.Background(), a.sched.ID, 0); err != nil || latest == nil || latest.ID != base.ID {
		t.Errorf("baseline after recovery %+v (%v), want %d", latest, err, base.ID)
	}
}

// Several TLS endpoints and both HTTP schemes of one host, each probed once, nothing changed, in either order: each
// endpoint holds its own value, so the run is complete without a divergence (no false alarm).
func TestASMDivergenceSeveralEndpointsAreNone(t *testing.T) {
	for _, order := range [][]string{{"443", "8443", "https", "http"}, {"8443", "443", "http", "https"}} {
		t.Run(strings.Join(order, ","), func(t *testing.T) {
			a := newASMSwitchFixture(t)
			a.nf.route("192.0.2.10:8443", asmDivCertServer(t, a.web))
			a.nf.route("192.0.2.10:80", httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) })))
			a.asmSwitchScan(a.ctx)
			for _, step := range order {
				a.clock.set(a.clock.Now().Add(time.Minute)) // distinct times: the newest stored value is not a tie
				switch step {
				case "443", "8443":
					a.mustOK(a.ctx, "asm_tls_inspect", `{"host":"www.example.test","port":`+step+`}`)
				default:
					a.mustOK(a.ctx, "asm_http_fingerprint", `{"host":"www.example.test","scheme":"`+step+`"}`)
				}
			}
			if o := asmDivFinish(t, a, a.ctx, a.run); o.Status != db.ASMRunComplete || o.Diverged != 0 || o.Section != "" {
				t.Errorf("run %+v: want complete without divergence", o)
			}
		})
	}
}

// A real change masked by another endpoint's value (review B-2): the changed endpoint's new value equals the value the
// run stored for another endpoint of the host. It is detected per endpoint, and the run is partial, never a baseline.
func TestASMDivergenceMaskedChangeIsDetected(t *testing.T) {
	t.Run("http", func(t *testing.T) {
		a := newASMSwitchFixture(t)
		base := asmDivBaseline(t, a)
		ctx, run := a.asmFixture.run()
		a.nf.route("192.0.2.10:80", httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) })))
		a.asmSwitchScan(ctx) // https 443: 200 stored
		a.clock.set(a.clock.Now().Add(time.Minute))
		a.mustOK(ctx, "asm_http_fingerprint", `{"host":"www.example.test","scheme":"http"}`) // http 80: 404 stored
		a.clock.set(a.clock.Now().Add(time.Minute))
		a.nf.route("192.0.2.10:443", httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) })))
		a.mustOK(ctx, "asm_http_fingerprint", `{"host":"www.example.test","scheme":"https"}`) // https now 404: refused, changed
		asmDivAssertSafe(t, a, base, run.ID, asmDivFinish(t, a, ctx, run.ID),
			"www.example.test https 192.0.2.10:443/tcp http.requested_status: changed between two probes of asm_http_fingerprint",
			"www.example.test https 192.0.2.10:443/tcp http.status: changed between two probes of asm_http_fingerprint")
	})
	t.Run("tls", func(t *testing.T) {
		a := newASMSwitchFixture(t)
		base := asmDivBaseline(t, a)
		ctx, run := a.asmFixture.run()
		other := asmDivCertServer(t, a.web)
		a.nf.route("192.0.2.10:8443", other)
		a.asmSwitchScan(ctx) // 443: the standard test certificate stored
		a.clock.set(a.clock.Now().Add(time.Minute))
		a.mustOK(ctx, "asm_tls_inspect", `{"host":"www.example.test","port":8443}`) // 8443: the other certificate stored
		a.clock.set(a.clock.Now().Add(time.Minute))
		a.nf.route("192.0.2.10:443", other) // 443 rotates to 8443's certificate
		a.mustOK(ctx, "asm_tls_inspect", `{"host":"www.example.test"}`)
		asmDivAssertSafe(t, a, base, run.ID, asmDivFinish(t, a, ctx, run.ID),
			"www.example.test 192.0.2.10:443/tcp tls.fingerprint: changed between two probes of asm_tls_inspect",
			"www.example.test 192.0.2.10:443/tcp tls.not_after: changed between two probes of asm_tls_inspect",
			"www.example.test 192.0.2.10:443/tcp tls.protocols: changed between two probes of asm_tls_inspect")
	})
}

// A round-robin host (two addresses; the guard checks the first in resolver order, asm/guard.go): a refused dial on one
// address does not erase the port the run stored open on the other (review S-a), and a service that changed on one
// address is detected even when the new name is the other address's (masked across addresses, review B-2).
func TestASMDivergenceRoundRobin(t *testing.T) {
	first := func(a *asmActive, ip string) {
		other := map[string]string{"192.0.2.10": "192.0.2.11", "192.0.2.11": "192.0.2.10"}[ip]
		a.res.mu.Lock()
		a.res.names["www.example.test"] = []string{ip, other}
		a.res.mu.Unlock()
	}
	t.Run("a refused dial on the other address", func(t *testing.T) {
		a := newASMSwitchFixture(t)
		first(a, "192.0.2.10")
		a.asmSwitchScan(a.ctx) // 22 and 443 open on .10
		a.clock.set(a.clock.Now().Add(time.Minute))
		first(a, "192.0.2.11") // .11 has no listener: every port is refused there
		a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.example.test"}`)
		o := asmDivFinish(t, a, a.ctx, a.run)
		if o.Diverged != 0 || o.Section != "" || o.Stop == asmProjectionDivergenceStop {
			t.Errorf("run %+v: a scan of another address is no closure", o)
		}
		if !slices.Contains(o.Ports, 22) || !slices.Contains(o.Ports, 443) {
			t.Errorf("assets.json ports %v, want 22 and 443 (stored open on .10)", o.Ports)
		}
	})
	t.Run("the stored address closed", func(t *testing.T) {
		a := newASMSwitchFixture(t)
		base := asmDivBaseline(t, a)
		ctx, run := a.asmFixture.run()
		first(a, "192.0.2.10")
		a.asmSwitchScan(ctx)
		a.clock.set(a.clock.Now().Add(time.Minute))
		a.nf.mu.Lock()
		delete(a.nf.routes, "192.0.2.10:22")
		a.nf.mu.Unlock()
		a.mustOK(ctx, "asm_port_scan", `{"host":"www.example.test"}`)
		asmDivAssertSafe(t, a, base, run.ID, asmDivFinish(t, a, ctx, run.ID),
			"www.example.test 192.0.2.10:22/tcp: open in the projection, closed in the run's last scan of the address")
	})
	t.Run("a service masked across addresses", func(t *testing.T) {
		a := newASMSwitchFixture(t)
		base := asmDivBaseline(t, a)
		ctx, run := a.asmFixture.run()
		a.nf.route("192.0.2.11:22", asmBannerServer(t, "220 mail.example.test ESMTP\r\n"))
		first(a, "192.0.2.10")
		a.asmSwitchScan(ctx) // .10:22 ssh stored
		a.clock.set(a.clock.Now().Add(time.Minute))
		first(a, "192.0.2.11")
		a.mustOK(ctx, "asm_port_scan", `{"host":"www.example.test"}`)
		a.mustOK(ctx, "asm_service_probe", `{"host":"www.example.test","port":22}`) // .11:22 smtp stored
		a.clock.set(a.clock.Now().Add(time.Minute))
		first(a, "192.0.2.10")
		a.nf.route("192.0.2.10:22", asmBannerServer(t, "220 mail.example.test ESMTP\r\n")) // .10:22 becomes smtp
		a.mustOK(ctx, "asm_service_probe", `{"host":"www.example.test","port":22}`)
		asmDivAssertSafe(t, a, base, run.ID, asmDivFinish(t, a, ctx, run.ID),
			"www.example.test 192.0.2.10:22/tcp service: changed between two probes of asm_service_probe")
	})
}

// Same-host redirects (review B-1, owner decision D1 on #386): the stored http observation holds the requested URL's
// status and the final same-host hop's (final_status); assets.json states the final hop as http.status (the released
// meaning) and the root as http.requested_status. An ordinary redirect probed twice is no divergence.
func TestASMDivergenceSameHostRedirectIsNone(t *testing.T) {
	for name, c := range map[string]struct {
		route  func(t *testing.T, a *asmActive)
		scheme string
		root   int
	}{
		"/ to /login": {route: func(t *testing.T, a *asmActive) {
			a.nf.route("192.0.2.10:443", httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/" {
					http.Redirect(w, r, "/login", http.StatusFound)
					return
				}
				w.WriteHeader(200)
			})))
		}, scheme: "https", root: 302},
		"http to https": {route: func(t *testing.T, a *asmActive) {
			a.nf.route("192.0.2.10:80", httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://www.example.test/", http.StatusMovedPermanently)
			})))
		}, scheme: "http", root: 301},
	} {
		t.Run(name, func(t *testing.T) {
			a := newASMSwitchFixture(t)
			c.route(t, a)
			a.asmSwitchScan(a.ctx)
			for i := 0; i < 2; i++ {
				a.clock.set(a.clock.Now().Add(time.Minute))
				a.mustOK(a.ctx, "asm_http_fingerprint", `{"host":"www.example.test","scheme":"`+c.scheme+`"}`)
			}
			if www, _ := asmSwitchFind(a.bufferOf(a.run), "www.example.test"); www.HTTP == nil || www.HTTP.Status != 200 {
				t.Fatalf("precondition: the buffer's status is the final same-host hop, 200: %+v", www.HTTP)
			} else if www.HTTP.RequestedStatus != c.root {
				// The buffer (the live view and a failed run's salvaged assets.json) states the requested URL's own
				// response as requested_status, as the projection does (owner decision D1 on #386).
				t.Errorf("buffer http %+v: want requested_status %d (the root response)", www.HTTP, c.root)
			}
			if o := asmDivFinish(t, a, a.ctx, a.run); o.Status != db.ASMRunComplete || o.Diverged != 0 || o.Section != "" {
				t.Errorf("run %+v: want complete without divergence", o)
			}
			var stored [][2]int
			for _, o := range a.observations() {
				if o.Kind == "http" && o.Scheme == c.scheme {
					st, _ := o.Fields["status"].(float64)
					fin, _ := o.Fields["final_status"].(float64)
					stored = append(stored, [2]int{int(st), int(fin)})
				}
			}
			if !slices.Equal(stored, [][2]int{{c.root, 200}}) {
				t.Errorf("stored http observations of %s: %v, want root %d and final 200 once", c.scheme, stored, c.root)
			}
			www, _ := asmSwitchFind(asmAssetsOf(t, a, a.run), "www.example.test")
			if www.HTTP == nil || www.HTTP.Status != 200 || www.HTTP.RequestedStatus != c.root || slices.Contains(www.NotRetained, asm.NotRetainedHTTPStatus) {
				t.Errorf("assets.json http %+v not_retained %v: want status 200 (final same-host hop), requested_status %d", www.HTTP, www.NotRetained, c.root)
			}
		})
	}
}

// The same inputs played twice (two fresh fixtures: a scan by several tools and sources, a same-host redirect on
// http next to https, then the whole scan repeated later in the run) end identically: the same status and stop reason,
// the same divergence keys (none), and byte-identical assets.json and changes.json. Detection and the projection are
// deterministic across repeated runs.
func TestASMDivergenceRepeatedInputsAreDeterministic(t *testing.T) {
	play := func() (asmDivOutcome, string, string) {
		a := newASMSwitchFixture(t)
		a.nf.route("192.0.2.10:80", httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://www.example.test/", http.StatusMovedPermanently)
		})))
		a.asmSwitchScan(a.ctx)
		a.clock.set(a.clock.Now().Add(time.Minute))
		a.mustOK(a.ctx, "asm_http_fingerprint", `{"host":"www.example.test","scheme":"http"}`)
		a.clock.set(a.clock.Now().Add(time.Minute))
		a.asmSwitchScan(a.ctx)
		o := asmDivFinish(t, a, a.ctx, a.run)
		run := a.reload(&db.ASMRun{ID: a.run})
		return o, a.artifact(run, "assets.json"), a.artifact(run, "changes.json")
	}
	o1, as1, ch1 := play()
	o2, as2, ch2 := play()
	if !reflect.DeepEqual(o1, o2) || as1 != as2 || ch1 != ch2 {
		t.Errorf("two plays of the same inputs differ:\n%+v\n%+v\nassets equal %v, changes equal %v", o1, o2, as1 == as2, ch1 == ch2)
	}
	if o1.Status != db.ASMRunComplete || o1.Diverged != 0 {
		t.Errorf("run %+v: want complete without divergence", o1)
	}
}

// The ownership gate (review S2): a conflict of a candidate or any other asset that is not owned records nothing, even
// with a changed value; the same conflict of an owned asset is a divergence; a conflict without the stored fields fails
// closed.
func TestASMConflictDivergencesOwnership(t *testing.T) {
	ep := &db.ASMEndpointInput{IP: netip.MustParseAddr("192.0.2.200"), Port: 443, Transport: "tcp", Scheme: "https"}
	in := db.ASMObservationInput{Asset: db.ASMAssetInput{Host: "cand.example.test", Ownership: asm.OwnershipUnverified},
		Endpoint: ep, Kind: "http", Source: "asm_http_fingerprint", Fields: map[string]any{"status": 404}}
	conflict := &db.ASMObservationConflictError{Stored: map[string]any{"status": float64(200)}}
	if got := asmConflictDivergences(in, conflict); got != nil {
		t.Errorf("a candidate's changed status: %q, want nothing recorded", got)
	}
	in.Asset = db.ASMAssetInput{Host: "www.example.test", Ownership: asm.OwnershipOwned}
	want := []string{"www.example.test https 192.0.2.200:443/tcp http.requested_status: changed between two probes of asm_http_fingerprint"}
	if got := asmConflictDivergences(in, conflict); !slices.Equal(got, want) {
		t.Errorf("an owned asset's changed status: %q, want %q", got, want)
	}
	if got := asmConflictDivergences(in, db.ErrASMObservationConflict); len(got) != 1 || !strings.Contains(got[0], "the stored value cannot be read") {
		t.Errorf("a conflict without the stored fields: %q, want a divergence (fail closed)", got)
	}
	in.Fields = map[string]any{"status": 200}
	if got := asmConflictDivergences(in, conflict); got != nil {
		t.Errorf("an owned asset's repeat: %q, want none", got)
	}
}

// A divergence that cannot be recorded (the run's buffer cannot be read, review N2) is reported to the caller, which
// counts an observation write failure (observation_missing): it is never dropped silently. Nothing to record is no
// failure.
func TestASMNoteConflictFailsClosed(t *testing.T) {
	a := newASMActive(t, "")
	ses := &asmSession{run: &db.ASMRun{ID: 1 << 40}} // no such run: the buffer cannot be built
	in := db.ASMObservationInput{Asset: db.ASMAssetInput{Host: "www.asm-t.example", Ownership: asm.OwnershipOwned},
		Endpoint: &db.ASMEndpointInput{IP: netip.MustParseAddr("203.0.113.10"), Port: 443, Transport: "tcp", Scheme: "https"},
		Kind:     "http", Source: "asm_http_fingerprint", Fields: map[string]any{"status": 404}}
	conflict := &db.ASMObservationConflictError{Stored: map[string]any{"status": float64(200)}}
	if a.s.asmNoteConflict(context.Background(), ses, in, conflict) {
		t.Error("a divergence that could not be recorded was reported as recorded")
	}
	in.Fields = map[string]any{"status": 200}
	if !a.s.asmNoteConflict(context.Background(), ses, in, conflict) {
		t.Error("a repeat (nothing to record) was reported as a failure")
	}
}

// The caller's side of a divergence that cannot be recorded (review N2): asmRecordObservations counts it as an
// observation write failure, so the run ends observation_missing instead of complete. The write is refused as a
// conflict with a changed status, and the run's buffer cannot be read (not cached, and the call's context is done, so
// it cannot be rebuilt). A repeat in the same situation records nothing and counts nothing.
func TestASMNoteConflictFailureIsCountedByTheRecorder(t *testing.T) {
	a := newASMActive(t, "")
	ses := &asmSession{run: &db.ASMRun{ID: a.run, ScheduleID: a.sched.ID}}
	a.s.asmRT().recordObs = func(context.Context, db.ASMObservationInput) (db.ASMObservationResult, error) {
		return db.ASMObservationResult{}, &db.ASMObservationConflictError{Stored: map[string]any{"status": float64(200)}}
	}
	t.Cleanup(func() { a.s.asmRT().recordObs = nil })
	in := db.ASMObservationInput{Asset: db.ASMAssetInput{Host: "www.asm-t.example", Ownership: asm.OwnershipOwned},
		Endpoint: &db.ASMEndpointInput{IP: netip.MustParseAddr("203.0.113.10"), Port: 443, Transport: "tcp", Scheme: "https"},
		Kind:     "http"}
	a.s.asmDropBuf(a.run) // the buffer is not cached ...
	done, cancel := context.WithCancel(context.Background())
	cancel() // ... and cannot be rebuilt with the call's context
	if _, err := a.s.asmBuf(done, a.run); err == nil {
		t.Fatal("precondition: the run's buffer can still be read")
	}
	in.Fields = map[string]any{"status": 404}
	if got := a.s.asmRecordObservations(done, ses, "asm_http_fingerprint", a.clock.Now(), []db.ASMObservationInput{in}); got[asmObservationWriteFailures] != 1 {
		t.Errorf("a changed status that could not be recorded: counters %v, want %s 1", got, asmObservationWriteFailures)
	}
	in.Fields = map[string]any{"status": 200}
	if got := a.s.asmRecordObservations(done, ses, "asm_http_fingerprint", a.clock.Now(), []db.ASMObservationInput{in}); got != nil {
		t.Errorf("a repeat (nothing to record): counters %v, want none", got)
	}
}

// A rescan of a FILTERED host (review S1, asm_active.go: only a refused dial says a port is closed there): timeouts
// on the stored open ports are no closure, and the run is complete without a divergence; a refused dial on a stored
// open port of the same filtered scan is one.
func TestASMDivergenceFilteredRescan(t *testing.T) {
	for name, c := range map[string]struct {
		refused []string
		keys    []string
	}{
		"timeouts only": {},
		"a refused dial": {refused: []string{"203.0.113.10:2222"},
			keys: []string{"www.asm-t.example 203.0.113.10:2222/tcp: open in the projection, closed in the run's last scan of the address"}},
	} {
		t.Run(name, func(t *testing.T) {
			a := newASMActive(t, asmFilterLimits)
			a.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
			a.mustOK(a.ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`) // discovery, so the run can be complete
			a.mustOK(a.ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
			a.record("www.asm-t.example")
			a.nf.route("203.0.113.10:2222", asmBannerServer(t, "SSH-2.0-OpenSSH_9.6p1\r\n"))
			if out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`); out["complete"] != true {
				t.Fatalf("full scan: %v", out)
			}
			a.clock.set(a.clock.Now().Add(time.Minute))
			a.s.asmRT().dial = (&asmFilterDial{nf: a.nf, refused: asmSet(c.refused...)}).dial
			if out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`); out["filtered"] != true {
				t.Fatalf("precondition: the rescan is FILTERED: %v", out)
			}
			o := asmDivFinish(t, a, a.ctx, a.run)
			var listed []string
			for _, l := range strings.Split(o.Section, "\n") {
				if k, ok := strings.CutPrefix(l, "- "); ok {
					listed = append(listed, k)
				}
			}
			if !slices.Equal(listed, c.keys) || o.Diverged != int64(len(c.keys)) {
				t.Errorf("run %+v: divergence %q, want %q", o, listed, c.keys)
			}
			if c.keys == nil && (o.Status != db.ASMRunComplete || o.Stop == asmProjectionDivergenceStop) {
				t.Errorf("run %+v: want complete", o)
			}
			if c.keys != nil && (o.Status != db.ASMRunPartial || o.Stop != asmProjectionDivergenceStop) {
				t.Errorf("run %+v: want partial %s", o, asmProjectionDivergenceStop)
			}
		})
	}
}

// A value that changes and changes back within one run (X, Y, X; review N1) still counts as a divergence: the run
// observed Y and could not store it, so under option B it is not complete (conservative; ADR 0022 §2.4).
func TestASMDivergenceChangeAndBackStillCounts(t *testing.T) {
	a := newASMSwitchFixture(t)
	base := asmDivBaseline(t, a)
	ctx, run := a.asmFixture.run()
	a.asmSwitchScan(ctx) // 22: ssh stored
	a.clock.set(a.clock.Now().Add(time.Minute))
	a.nf.route("192.0.2.10:22", asmBannerServer(t, "220 mail.example.test ESMTP\r\n"))
	a.mustOK(ctx, "asm_service_probe", `{"host":"www.example.test","port":22}`) // smtp: refused, changed
	a.clock.set(a.clock.Now().Add(time.Minute))
	a.nf.route("192.0.2.10:22", asmBannerServer(t, "SSH-2.0-OpenSSH_9.6p1\r\n"))
	a.mustOK(ctx, "asm_service_probe", `{"host":"www.example.test","port":22}`) // ssh again: the stored value
	asmDivAssertSafe(t, a, base, run.ID, asmDivFinish(t, a, ctx, run.ID),
		"www.example.test 192.0.2.10:22/tcp service: changed between two probes of asm_service_probe")
}

// The http of assets.json from stored observations (owner decision D1 on #386): status is the final same-host hop,
// requested_status the requested URL's response. A historical row (no final_status) without a redirect holds the final
// status in its root; one that followed a redirect has an unknown final status, marked not retained, never the root.
// Deterministic: any row order projects the same bytes.
func TestASMProjectHTTP(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name        string
		fields      map[string]any
		status, req int
		notRetained bool
	}{
		{"a same-host redirect", map[string]any{"status": float64(302), "redirect_count": float64(1), "final_status": float64(200)}, 200, 302, false},
		{"no redirect", map[string]any{"status": float64(404), "redirect_count": float64(0), "final_status": float64(404)}, 404, 404, false},
		{"a refused cross-host redirect (the final same-host hop is the root)", map[string]any{"status": float64(302), "redirect_count": float64(0), "final_status": float64(302)}, 302, 302, false},
		{"historical, no redirect", map[string]any{"status": float64(200), "redirect_count": float64(0)}, 200, 200, false},
		{"historical, no redirect count", map[string]any{"status": float64(200)}, 200, 200, false},
		{"historical, a redirect", map[string]any{"status": float64(301), "redirect_count": float64(1)}, 0, 301, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := asmDivRow("www.example.test", asm.OwnershipOwned, "http", "192.0.2.10", 443, t0)
			o.Fields = c.fields
			p := asmProject([]db.ASMRunObservation{asmDivRow("www.example.test", asm.OwnershipOwned, "port_open", "192.0.2.10", 443, t0), o})
			if len(p.Assets) != 1 || p.Assets[0].HTTP == nil {
				t.Fatalf("projection %+v", p.Assets)
			}
			a := p.Assets[0]
			if a.HTTP.Status != c.status || a.HTTP.RequestedStatus != c.req || slices.Contains(a.NotRetained, asm.NotRetainedHTTPStatus) != c.notRetained {
				t.Errorf("http %+v not_retained %v, want status %d requested %d not retained %v", a.HTTP, a.NotRetained, c.status, c.req, c.notRetained)
			}
			doc, err := asm.MarshalAssets(p.Assets)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := asm.ParseSnapshot(doc, nil); err != nil {
				t.Errorf("the strict reader refuses the projected document: %v", err)
			}
		})
	}
	// Distinct http and https endpoints, both stored: the newest is the asset's http, the same whatever the row order.
	rows := []db.ASMRunObservation{asmDivRow("www.example.test", asm.OwnershipOwned, "port_open", "192.0.2.10", 443, t0)}
	for i, f := range []map[string]any{
		{"status": float64(301), "redirect_count": float64(1), "final_status": float64(200)},
		{"status": float64(200), "redirect_count": float64(0), "final_status": float64(200)},
	} {
		o := asmDivRow("www.example.test", asm.OwnershipOwned, "http", "192.0.2.10", 80+i*363, t0.Add(time.Duration(i)*time.Minute))
		o.Fields = f
		rows = append(rows, o)
	}
	first, err := asm.MarshalAssets(asmProject(rows).Assets)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(rows)
	again, _ := asm.MarshalAssets(asmProject(rows).Assets)
	if string(first) != string(again) || !strings.Contains(string(first), `"requested_status": 200`) {
		t.Errorf("the projection is not deterministic or not the newest endpoint's:\n%s\n%s", first, again)
	}
}

// Real changes between two probes of one endpoint (owner decision D1): the final same-host hop changes while the root
// stays a redirect, or the root stops redirecting while the final hop stays; each is its own divergence key.
// A cross-host redirect the guard refuses stores the root as the final same-host hop, and repeats raise nothing.
func TestASMDivergenceHTTPFinalAndRequested(t *testing.T) {
	redirecting := func(final int) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			w.WriteHeader(final)
		})
	}
	for name, c := range map[string]struct {
		before, after http.Handler
		key           string
	}{
		"the final hop changed":     {before: redirecting(200), after: redirecting(503), key: "http.status"},
		"the requested URL changed": {before: redirecting(200), after: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }), key: "http.requested_status"},
	} {
		t.Run(name, func(t *testing.T) {
			a := newASMSwitchFixture(t)
			base := asmDivBaseline(t, a)
			ctx, run := a.asmFixture.run()
			a.nf.route("192.0.2.10:443", httptest.NewTLSServer(c.before))
			a.asmSwitchScan(ctx)
			a.clock.set(a.clock.Now().Add(time.Minute))
			a.nf.route("192.0.2.10:443", httptest.NewTLSServer(c.after))
			a.mustOK(ctx, "asm_http_fingerprint", `{"host":"www.example.test","scheme":"https"}`)
			asmDivAssertSafe(t, a, base, run.ID, asmDivFinish(t, a, ctx, run.ID),
				"www.example.test https 192.0.2.10:443/tcp "+c.key+": changed between two probes of asm_http_fingerprint")
		})
	}
	t.Run("a refused cross-host redirect", func(t *testing.T) {
		a := newASMSwitchFixture(t)
		a.nf.route("192.0.2.10:443", httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://elsewhere.example.net/", http.StatusFound) // out of scope: the guard refuses it
		})))
		a.asmSwitchScan(a.ctx)
		a.clock.set(a.clock.Now().Add(time.Minute))
		a.mustOK(a.ctx, "asm_http_fingerprint", `{"host":"www.example.test","scheme":"https"}`)
		if o := asmDivFinish(t, a, a.ctx, a.run); o.Status != db.ASMRunComplete || o.Diverged != 0 {
			t.Errorf("run %+v: want complete without divergence", o)
		}
		www, _ := asmSwitchFind(asmAssetsOf(t, a, a.run), "www.example.test")
		if www.HTTP == nil || www.HTTP.Status != 302 || www.HTTP.RequestedStatus != 302 {
			t.Errorf("assets.json http %+v: want status 302 and requested_status 302 (the final same-host hop is the root)", www.HTTP)
		}
	})
}
