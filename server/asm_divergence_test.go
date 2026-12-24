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
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Projection divergence (asm_divergence.go; review B1, owner decision of 2026-12-24, option B). Synthetic data only:
// example.test, 192.0.2.0/25 (the scope of newASMSwitchFixture).

// asmDivBase is an owned asset as both paths hold it after one probe of each kind.
func asmDivBase() asm.Asset {
	at := time.Date(2026, 12, 24, 3, 0, 0, 0, time.UTC)
	return asm.Asset{Host: "www.example.test", IPs: []string{"192.0.2.10"}, Ownership: asm.OwnershipOwned,
		Ports: []asm.Port{{Port: 22, Proto: "tcp", Service: "ssh"}, {Port: 443, Proto: "tcp", Service: "https"}},
		TLS:   &asm.TLSInfo{Fingerprint: strings.Repeat("ab", 32), NotAfter: at.Add(90 * 24 * time.Hour), Protocols: []string{"TLS1.3"}, Ciphers: []string{"TLS1.3 TLS_AES_128_GCM_SHA256"}},
		HTTP:  &asm.HTTPInfo{Status: 200}, FirstSeen: at, LastSeen: at}
}

func asmDivClone(a asm.Asset) asm.Asset {
	a.IPs, a.Ports = slices.Clone(a.IPs), slices.Clone(a.Ports)
	if a.TLS != nil {
		t := *a.TLS
		a.TLS = &t
	}
	if a.HTTP != nil {
		h := *a.HTTP
		a.HTTP = &h
	}
	return a
}

// The comparison: each material difference is named; each accepted class (values not retained, a cut sweep, a withheld
// conflict, ips, candidates, what the projection lacks) is not, so it raises no false alarm.
func TestASMProjectionDivergenceClasses(t *testing.T) {
	for name, c := range map[string]struct {
		buffer, projected func(*asm.Asset)
		want              []string
	}{
		"identical": {},
		// Material divergences.
		"a port the last scan found closed": {buffer: func(a *asm.Asset) { a.Ports = a.Ports[1:] },
			want: []string{"www.example.test 22/tcp: open in the projection, not in the run's last scan"}},
		"a service that changed":      {buffer: func(a *asm.Asset) { a.Ports[0].Service = "smtp" }, want: []string{"www.example.test 22/tcp: service"}},
		"a certificate that changed":  {buffer: func(a *asm.Asset) { a.TLS.Fingerprint = strings.Repeat("cd", 32) }, want: []string{"www.example.test tls.fingerprint"}},
		"an expiry that changed":      {buffer: func(a *asm.Asset) { a.TLS.NotAfter = a.TLS.NotAfter.Add(time.Hour) }, want: []string{"www.example.test tls.not_after"}},
		"a sweep that changed":        {buffer: func(a *asm.Asset) { a.TLS.Protocols = []string{"TLS1.2", "TLS1.3"} }, want: []string{"www.example.test tls.protocols"}},
		"an HTTP status that changed": {buffer: func(a *asm.Asset) { a.HTTP.Status = 503 }, want: []string{"www.example.test http.status"}},
		"a fingerprint in other case": {buffer: func(a *asm.Asset) { a.TLS.Fingerprint = strings.ToUpper(a.TLS.Fingerprint) }},
		"an expiry below the second":  {buffer: func(a *asm.Asset) { a.TLS.NotAfter = a.TLS.NotAfter.Add(300 * time.Millisecond) }},
		// Accepted: values the durable model does not retain (asmProjectionAccepted).
		"accepted: ports[].version": {buffer: func(a *asm.Asset) { a.Ports[0].Version = "OpenSSH_9.6p1" }},
		"accepted: tls.issuer, tls.subject, tls.sans": {buffer: func(a *asm.Asset) {
			a.TLS.Issuer, a.TLS.Subject, a.TLS.SANs = "O=Acme", "CN=www", []string{"www.example.test"}
		}},
		"accepted: http.title, server, headers, redirects": {buffer: func(a *asm.Asset) {
			a.HTTP.Title, a.HTTP.Server, a.HTTP.Headers, a.HTTP.Redirects = "Home", "nginx", map[string]string{"x": "y"}, []string{"https://www.example.test/"}
		}},
		"accepted: a cut sweep (no protocols stored)": {projected: func(a *asm.Asset) { a.TLS.Protocols, a.TLS.Ciphers = nil, nil }},
		// Accepted: a field withheld because sources disagree (#561).
		"accepted: a withheld service": {buffer: func(a *asm.Asset) { a.Ports[0].Service = "smtp" },
			projected: func(a *asm.Asset) {
				a.Ports[0].Service = ""
				a.Conflicts = []asm.FieldConflict{{Field: "ports[].service", Port: 22, Proto: "tcp", Projected: asm.ConflictWithheld}}
			}},
		"accepted: a withheld fingerprint": {buffer: func(a *asm.Asset) { a.TLS.Fingerprint = strings.Repeat("cd", 32) },
			projected: func(a *asm.Asset) {
				a.TLS.Fingerprint = ""
				a.Conflicts = []asm.FieldConflict{{Field: "tls.fingerprint", Projected: asm.ConflictWithheld}}
			}},
		// Accepted: ips (a truncated set, D3-a, or a conflict) differ by design.
		"accepted: ips": {buffer: func(a *asm.Asset) { a.IPs = append(a.IPs, "192.0.2.11", "192.0.2.12") }},
		// Accepted: a candidate (C7) is not compared.
		"accepted: a candidate": {buffer: func(a *asm.Asset) { a.Ownership, a.Ports = asm.OwnershipUnverified, nil },
			projected: func(a *asm.Asset) { a.Ownership = asm.OwnershipUnverified }},
		// Not a divergence: what the projection lacks is observation_missing (asmProjectionMissing).
		"missing: a port":    {projected: func(a *asm.Asset) { a.Ports = a.Ports[1:] }},
		"missing: TLS":       {projected: func(a *asm.Asset) { a.TLS = nil }},
		"missing: HTTP":      {projected: func(a *asm.Asset) { a.HTTP = nil }},
		"missing: the asset": {projected: func(a *asm.Asset) { a.Host = "other.example.test" }},
		// Not a divergence: a later probe that named no service is no evidence of a change (it stores nothing).
		"a later probe without a service name": {buffer: func(a *asm.Asset) { a.Ports[0].Service = "" }},
	} {
		t.Run(name, func(t *testing.T) {
			b, p := asmDivClone(asmDivBase()), asmDivClone(asmDivBase())
			if c.buffer != nil {
				c.buffer(&b)
			}
			if c.projected != nil {
				c.projected(&p)
			}
			if got := asmProjectionDivergence([]asm.Asset{b}, []asm.Asset{p}, nil); !slices.Equal(got, c.want) {
				t.Errorf("divergence %q, want %q", got, c.want)
			}
		})
	}
	// Several endpoints of one asset: the buffer holds the last probed one, the projection the newest stored one. A buffer
	// value the run stored (another endpoint's) is no divergence; one it did not store is.
	b, p := asmDivClone(asmDivBase()), asmDivClone(asmDivBase())
	b.TLS.Fingerprint, b.TLS.NotAfter, b.HTTP.Status = strings.Repeat("cd", 32), b.TLS.NotAfter.Add(time.Hour), 404
	b.Ports[0].Service = "smtp"
	stored := map[string]asmStoredValues{}
	sv := asmStoredOf(p, nil)
	sv.tls = append(sv.tls, *b.TLS)
	sv.http = append(sv.http, 404)
	sv.addService(22, "tcp", "smtp")
	stored[p.Key()] = sv
	if got := asmProjectionDivergence([]asm.Asset{b}, []asm.Asset{p}, stored); len(got) != 0 {
		t.Errorf("values of other endpoints the run stored: divergence %q, want none", got)
	}
	if got := asmProjectionDivergence([]asm.Asset{b}, []asm.Asset{p}, nil); len(got) != 4 {
		t.Errorf("the same values not stored: divergence %q, want 4", got)
	}

	// An owned IP literal the run only listed is not in the buffer's present assets (asm.SplitListed), so it is never
	// compared; the summary lists at most asmDivergenceSummaryMax keys.
	keys := make([]string, asmDivergenceSummaryMax+3)
	for i := range keys {
		keys[i] = "k"
	}
	if s := asmSummaryDivergence(keys); !strings.Contains(s, "- ... 3 more") || strings.Count(s, "\n- k") != asmDivergenceSummaryMax {
		t.Errorf("summary section:\n%s", s)
	}
	if asmSummaryDivergence(nil) != "" {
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
	asmDivAssertSafe(t, a, base, run.ID, o, "www.example.test 22/tcp: open in the projection, not in the run's last scan")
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
			probe: "asm_service_probe", args: `{"host":"www.example.test","port":22}`, keys: []string{"www.example.test 22/tcp: service"}},
		"tls": {change: func(t *testing.T, a *asmActive) { a.nf.route("192.0.2.10:443", asmDivCertServer(t, a.web)) },
			probe: "asm_tls_inspect", args: `{"host":"www.example.test"}`,
			// The new listener differs in its certificate (fingerprint and expiry) and in the suites it negotiates.
			keys: []string{"www.example.test tls.fingerprint", "www.example.test tls.not_after", "www.example.test tls.protocols"}},
		"http": {change: func(t *testing.T, a *asmActive) {
			a.nf.route("192.0.2.10:443", httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) })))
		}, probe: "asm_http_fingerprint", args: `{"host":"www.example.test","scheme":"https"}`, keys: []string{"www.example.test http.status"}},
	} {
		t.Run(name, func(t *testing.T) {
			a := newASMSwitchFixture(t)
			base := asmDivBaseline(t, a)
			ctx, run := a.asmFixture.run()
			a.asmSwitchScan(ctx)
			c.change(t, a)
			a.mustOK(ctx, c.probe, c.args)
			asmDivAssertSafe(t, a, base, run.ID, asmDivFinish(t, a, ctx, run.ID), c.keys...)
		})
	}
}

// The same probes repeated with the same answers: replays of identical values are no divergence, and the run is
// complete.
func TestASMDivergenceIdenticalRepeatsAreNone(t *testing.T) {
	a := newASMSwitchFixture(t)
	a.asmSwitchScan(a.ctx)
	a.asmSwitchScan(a.ctx)
	if o := asmDivFinish(t, a, a.ctx, a.run); o.Status != db.ASMRunComplete || o.Diverged != 0 || o.Section != "" || o.Stop != "" {
		t.Errorf("run %+v: want complete without divergence", o)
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

// Several TLS endpoints and both HTTP schemes of one host, each probed once, nothing changed, in either order under the
// fixture's fixed clock: the buffer's last value is another endpoint's than the projection's newest, and both are
// stored, so the run is complete without a divergence (no false alarm).
func TestASMDivergenceSeveralEndpointsAreNone(t *testing.T) {
	for _, order := range [][]string{{"443", "8443", "https", "http"}, {"8443", "443", "http", "https"}} {
		t.Run(strings.Join(order, ","), func(t *testing.T) {
			a := newASMSwitchFixture(t)
			a.nf.route("192.0.2.10:8443", asmDivCertServer(t, a.web))
			a.nf.route("192.0.2.10:80", httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) })))
			a.asmSwitchScan(a.ctx)
			for _, step := range order {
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
