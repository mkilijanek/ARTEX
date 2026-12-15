package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// ---- fixture servers and the recording dialer --------------------------------------------------------------------

// asmNetFix is the injected dialer of the active tools. It maps logical addresses (the ones the guard checked) to local
// fixture listeners, refuses every other address (a closed port) and records every address it was asked for, so a test
// can assert that nothing was dialled, or that exactly the checked address was.
type asmNetFix struct {
	mu     sync.Mutex
	routes map[string]string
	dials  []string
}

func (n *asmNetFix) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	n.mu.Lock()
	n.dials = append(n.dials, addr)
	real, ok := n.routes[addr]
	n.mu.Unlock()
	if !ok {
		return nil, errors.New("connection refused")
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", real)
}

func (n *asmNetFix) route(logical string, srv *httptest.Server) {
	n.mu.Lock()
	n.routes[logical] = strings.TrimPrefix(strings.TrimPrefix(srv.URL, "http://"), "https://")
	n.mu.Unlock()
}

func (n *asmNetFix) count() int { n.mu.Lock(); defer n.mu.Unlock(); return len(n.dials) }
func (n *asmNetFix) addrs() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.dials)
}

// asmWeb is a fixture web server: it counts hits, remembers the request headers and answers by path.
type asmWeb struct {
	hits    atomic.Int64
	mu      sync.Mutex
	headers []http.Header
	mode    string // "" | "redirect-out" | "redirect-in" | "redirect-meta" | "redirect-excluded"
	clock   *asmFakeClock
}

func (w *asmWeb) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	w.hits.Add(1)
	w.mu.Lock()
	w.headers = append(w.headers, r.Header.Clone())
	mode := w.mode
	w.mu.Unlock()
	rw.Header().Set("Server", "fixture/1.0")
	rw.Header().Set("Set-Cookie", "session=SECRET")
	if mode == "api" { // a JSON API fixture with sentinels in a header value, a body key and body values
		rw.Header().Set("X-Api-Token", asmAPISentinelHeader)
		rw.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(rw, asmAPIFixtureBody)
			return
		case "/boom2":
			rw.Header().Set("Content-Type", "application/problem+json")
			rw.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprint(rw, `{"error":"`+asmAPISentinelValue+`"}`)
			return
		}
		rw.Header().Del("Content-Type")
	}
	switch r.URL.Path {
	case "/":
		switch mode {
		case "redirect-out":
			http.Redirect(rw, r, "http://cdn.asm-t.example/landing?token=abc", http.StatusFound)
			return
		case "redirect-in":
			http.Redirect(rw, r, "http://www.asm-t.example/landing", http.StatusFound)
			return
		case "redirect-meta":
			http.Redirect(rw, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			return
		case "redirect-excluded":
			http.Redirect(rw, r, "http://secret.asm-t.example/", http.StatusFound)
			return
		}
		_, _ = fmt.Fprint(rw, "<html><head><title>Fixture &amp; Home</title></head><body>hello</body></html>")
	case "/landing":
		_, _ = fmt.Fprint(rw, "<title>Landing</title>")
	case "/robots.txt":
		_, _ = fmt.Fprint(rw, "User-agent: *\n")
	case "/.well-known/security.txt":
		http.NotFound(rw, r)
	case "/.env":
		_, _ = fmt.Fprint(rw, "SECRET_KEY=do-not-store")
	case "/boom", "/boom2", "/boom3":
		rw.WriteHeader(http.StatusInternalServerError)
	case "/slow":
		w.clock.set(w.clock.Now().Add(2 * time.Second))
		_, _ = fmt.Fprint(rw, "late")
	default:
		_, _ = fmt.Fprint(rw, "ok")
	}
}

func (w *asmWeb) lastHeaders() http.Header {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.headers) == 0 {
		return http.Header{}
	}
	return w.headers[len(w.headers)-1]
}

func (w *asmWeb) setMode(m string) { w.mu.Lock(); w.mode = m; w.mu.Unlock() }

// asmBannerServer accepts connections and sends one banner line.
func asmBannerServer(t *testing.T, banner string) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte(banner))
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return &httptest.Server{URL: "http://" + ln.Addr().String()}
}

const asmActiveUA = "ASM-agent/1.0 (+mailto:soc@asm-t.example)"

type asmActive struct {
	*asmFixture
	nf    *asmNetFix
	web   *asmWeb
	cdn   *asmWeb
	ctx   context.Context
	run   int64
	limit string
}

// newASMActive builds a run whose active tools dial fixture servers: www.asm-t.example is 203.0.113.10 with ssh on 22,
// http on 80 and tls on 443. cdn.asm-t.example is 198.51.100.7 (outside the owned CIDR) with a hit counter.
func newASMActive(t *testing.T, limits string) *asmActive {
	t.Helper()
	return newASMActiveScope(t, limits, asmActiveScope)
}

const asmActiveScope = `{"seed_domains":["asm-t.example"],"owned_cidrs":["203.0.113.0/24"],"owned_asns":["AS64500"],"exclusions":{"domains":["secret.asm-t.example"],"ips":["203.0.113.99"]},"sensitive_paths":["/.env","/boom","/boom2","/boom3","/slow"],"custom_ports":[2222]}`

// newASMActiveScope is newASMActive with another scope (set before the run starts, so its prefixes are frozen).
func newASMActiveScope(t *testing.T, limits, scope string) *asmActive {
	t.Helper()
	if limits == "" {
		limits = `{"user_agent":"` + asmActiveUA + `","top_ports":5}`
	}
	f := newASMFixture(t, limits)
	_, err := f.s.m.pg.Exec(`UPDATE asm_schedules SET scope=$1::jsonb WHERE id=$2`, scope, f.sched.ID)
	if err != nil {
		t.Fatal(err)
	}
	a := &asmActive{asmFixture: f, nf: &asmNetFix{routes: map[string]string{}}, web: &asmWeb{clock: f.clock}, cdn: &asmWeb{clock: f.clock}}
	plain := httptest.NewServer(a.web)
	secure := httptest.NewTLSServer(a.web)
	cdn := httptest.NewServer(a.cdn)
	ssh := asmBannerServer(t, "SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n")
	t.Cleanup(func() { plain.Close(); secure.Close(); cdn.Close() })
	a.nf.route("203.0.113.10:80", plain)
	a.nf.route("203.0.113.10:443", secure)
	a.nf.route("203.0.113.10:22", ssh)
	a.nf.route("198.51.100.7:80", cdn)
	f.res.names["rebind.asm-t.example"] = []string{"203.0.113.20"}
	rt := f.s.asmRT()
	rt.dial = a.nf.dial
	rt.bannerTimeout = 300 * time.Millisecond
	rt.connectTimeout = time.Second
	ctx, run := f.run()
	a.ctx, a.run = ctx, run.ID
	return a
}

func (a *asmActive) record(host string) {
	a.t.Helper()
	a.mustOK(a.ctx, "asm_record_asset", fmt.Sprintf(`{"host":%q}`, host))
}

func (a *asmActive) log() string {
	a.t.Helper()
	if err := a.s.asmFlush(context.Background(), a.run); err != nil { // the run is buffered; flush to read it
		a.t.Fatal(err)
	}
	art, err := a.s.m.pg.GetASMRunArtifact(context.Background(), a.run, "actions.log")
	if err != nil {
		a.t.Fatal(err)
	}
	return string(art.Content)
}

func (a *asmActive) assets() string {
	a.t.Helper()
	if err := a.s.asmFlush(context.Background(), a.run); err != nil { // the run is buffered; flush to read it
		a.t.Fatal(err)
	}
	art, err := a.s.m.pg.GetASMRunArtifact(context.Background(), a.run, "assets.json")
	if err != nil {
		a.t.Fatal(err)
	}
	return string(art.Content)
}

// the five active calls for one host (path_check index 0 is /.env)
func asmActiveCalls(host string) map[string]string {
	return map[string]string{
		"asm_port_scan":        fmt.Sprintf(`{"host":%q}`, host),
		"asm_service_probe":    fmt.Sprintf(`{"host":%q,"port":22}`, host),
		"asm_tls_inspect":      fmt.Sprintf(`{"host":%q}`, host),
		"asm_http_fingerprint": fmt.Sprintf(`{"host":%q}`, host),
		"asm_path_check":       fmt.Sprintf(`{"host":%q,"index":0}`, host),
	}
}

// ---- scope ------------------------------------------------------------------------------------------------------

// Every refusal happens before a socket: the dialer is never asked for anything, and the cdn fixture sees no hit.
func TestASMActiveRefusesOutOfScopeExcludedAndControlPlane(t *testing.T) {
	a := newASMActive(t, "")
	a.record("www.asm-t.example")
	a.record("cdn.asm-t.example")   // under a seed domain but resolves outside the owned CIDR: candidate
	a.record("mixed.asm-t.example") // one owned and one foreign address: candidate
	a.record("meta.asm-t.example")  // resolves to 169.254.169.254
	a.record("198.51.100.7")        // a foreign IP literal: candidate
	cases := map[string]string{
		"cdn.asm-t.example":    asm.ReasonOutOfScope,
		"mixed.asm-t.example":  asm.ReasonOutOfScope,
		"198.51.100.7":         asm.ReasonOutOfScope,
		"other.example":        asm.ReasonOutOfScope, // not under a seed domain, although it resolves into the CIDR
		"meta.asm-t.example":   asm.ReasonControlPlane,
		"169.254.169.254":      asm.ReasonControlPlane,
		"127.0.0.1":            asm.ReasonControlPlane,
		"secret.asm-t.example": asm.ReasonExcluded, // excluded name
		"hidden.example":       asm.ReasonExcluded, // resolves to the excluded address
		"203.0.113.99":         asm.ReasonExcluded, // excluded address literal
		"gone.asm-t.example":   asm.ReasonResolveFailed,
		"not a host":           asm.ReasonInvalidTarget,
	}
	for host, reason := range cases {
		for tool, args := range asmActiveCalls(host) {
			a.mustRefuse(a.ctx, tool, args, reason)
		}
	}
	if n := a.nf.count(); n != 0 {
		t.Fatalf("refused targets caused %d dials: %v", n, a.nf.addrs())
	}
	if h := a.cdn.hits.Load(); h != 0 {
		t.Fatalf("out-of-scope fixture got %d hits", h)
	}
	// An owned host that this run never recorded is refused too (the results are stored on the asset).
	for tool, args := range asmActiveCalls("rebind.asm-t.example") {
		a.mustRefuse(a.ctx, tool, args, asmReasonUnknownAsst)
	}
	if a.nf.count() != 0 {
		t.Fatal("an unrecorded asset was probed")
	}
	if !strings.Contains(a.log(), "refused OUT_OF_SCOPE") || !strings.Contains(a.log(), "refused EXCLUDED") {
		t.Fatalf("refusals are not in actions.log:\n%s", a.log())
	}
}

// One resolution per tool call, and the dial goes to the address that was checked, even if the name later changes.
func TestASMActiveDialsTheCheckedAddressOnly(t *testing.T) {
	a := newASMActive(t, "")
	// The first answer (asm_record_asset) and the second (the scan) are owned; every later answer is a foreign IP.
	seq := &asmSeqResolver{inner: a.res, name: "rebind.asm-t.example", answers: [][]string{{"203.0.113.20"}, {"203.0.113.20"}, {"198.51.100.50"}, {"198.51.100.50"}}}
	a.s.asmRT().resolver = seq
	a.record("rebind.asm-t.example")
	out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"rebind.asm-t.example"}`)
	if seq.calls() != 2 {
		t.Fatalf("%d resolutions for record + scan, want 2 (one per call)", seq.calls())
	}
	if out["ip"] != "203.0.113.20" {
		t.Fatalf("scan target %v", out["ip"])
	}
	for _, d := range a.nf.addrs() {
		if !strings.HasPrefix(d, "203.0.113.20:") {
			t.Fatalf("dialled %s, not the checked address", d)
		}
	}
	n := a.nf.count()
	if n == 0 {
		t.Fatal("the scan dialled nothing")
	}
	// The next call resolves to a foreign address: refused, and nothing more is dialled.
	a.mustRefuse(a.ctx, "asm_port_scan", `{"host":"rebind.asm-t.example"}`, asm.ReasonOutOfScope)
	a.mustRefuse(a.ctx, "asm_http_fingerprint", `{"host":"rebind.asm-t.example"}`, asm.ReasonOutOfScope)
	if a.nf.count() != n {
		t.Fatalf("a rebound name was dialled: %v", a.nf.addrs()[n:])
	}
}

type asmSeqResolver struct {
	mu      sync.Mutex
	inner   *asmFakeResolver
	name    string
	answers [][]string
	n       int
}

func (r *asmSeqResolver) calls() int { r.mu.Lock(); defer r.mu.Unlock(); return r.n }
func (r *asmSeqResolver) Resolve(ctx context.Context, name string) (asm.Resolution, error) {
	r.mu.Lock()
	if name == r.name {
		i := min(r.n, len(r.answers)-1)
		r.n++
		ips := r.answers[i]
		r.mu.Unlock()
		var res asm.Resolution
		for _, s := range ips {
			res.Addrs = append(res.Addrs, netip.MustParseAddr(s))
		}
		return res, nil
	}
	r.mu.Unlock()
	return r.inner.Resolve(ctx, name)
}

// ---- the tools against the fixtures ------------------------------------------------------------------------------

func TestASMActiveToolsAgainstFixtures(t *testing.T) {
	a := newASMActive(t, "")
	a.record("www.asm-t.example")

	scan := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	// top_ports 5 is 80, 443, 22, 21, 25, plus the custom port 2222 of the scope.
	if got := fmt.Sprint(scan["open_ports"]); got != "[22 80 443]" || scan["scanned"] != float64(6) || scan["complete"] != true {
		t.Fatalf("scan %v", scan)
	}
	for _, d := range a.nf.addrs() {
		if !strings.HasPrefix(d, "203.0.113.10:") {
			t.Fatalf("scan dialled %s", d)
		}
	}
	a.mustRefuse(a.ctx, "asm_service_probe", `{"host":"www.asm-t.example","port":8080}`, asmReasonPortNotOpen)

	ssh := a.mustOK(a.ctx, "asm_service_probe", `{"host":"www.asm-t.example","port":22}`)
	if !strings.Contains(fmt.Sprint(ssh["observed"]), "OpenSSH_9.6p1") || !strings.Contains(fmt.Sprint(ssh["data_envelope"]), "Data envelope") {
		t.Fatalf("ssh probe %v", ssh)
	}
	httpP := a.mustOK(a.ctx, "asm_service_probe", `{"host":"www.asm-t.example","port":80}`)
	if httpP["mode"] != "http_head" || !strings.Contains(fmt.Sprint(httpP["observed"]), "fixture/1.0") {
		t.Fatalf("http probe %v", httpP)
	}
	tlsP := a.mustOK(a.ctx, "asm_service_probe", `{"host":"www.asm-t.example","port":443}`)
	if tlsP["mode"] != "tls_handshake" {
		t.Fatalf("tls port probe %v", tlsP)
	}

	ti := a.mustOK(a.ctx, "asm_tls_inspect", `{"host":"www.asm-t.example"}`)
	obs := fmt.Sprint(ti["observed"])
	if !strings.Contains(obs, "TLS1.3") || !strings.Contains(obs, "TLS1.2") || strings.Contains(obs, "TLS1.0") {
		t.Fatalf("tls protocols %s", obs)
	}
	if ti["trusted_for_host"] != false || ti["expired"] != false || ti["legacy_protocols_only"] != false {
		t.Fatalf("tls %v", ti)
	}

	hf := a.mustOK(a.ctx, "asm_http_fingerprint", `{"host":"www.asm-t.example","scheme":"http"}`)
	if o := fmt.Sprint(hf["observed"]); !strings.Contains(o, "Fixture \\u0026 Home") && !strings.Contains(o, "Fixture & Home") {
		t.Fatalf("title missing: %s", o)
	} else if strings.Contains(o, "SECRET") || strings.Contains(o, "Set-Cookie") {
		t.Fatalf("a cookie header was kept: %s", o)
	}
	if hf["robots_status"] != float64(200) || hf["security_txt_status"] != float64(404) {
		t.Fatalf("fixed paths %v", hf)
	}
	h := a.web.lastHeaders()
	if h.Get("User-Agent") != asmActiveUA || h.Get("Authorization") != "" || h.Get("Cookie") != "" || h.Get("Accept-Encoding") != "" {
		t.Fatalf("request headers %v", h)
	}
	pc := a.mustOK(a.ctx, "asm_path_check", `{"host":"www.asm-t.example","index":0,"scheme":"http"}`)
	if pc["status"] != float64(200) || pc["path"] != "/.env" || pc["count"] != float64(5) {
		t.Fatalf("path check %v", pc)
	}
	a.mustRefuse(a.ctx, "asm_path_check", `{"host":"www.asm-t.example","index":9}`, asmReasonBadInput)
	a.mustRefuse(a.ctx, "asm_path_check", `{"host":"www.asm-t.example"}`, asmReasonBadInput)
	if strings.Contains(a.assets(), "do-not-store") || strings.Contains(a.assets(), "SECRET") {
		t.Fatal("a response body or cookie reached assets.json")
	}
	for _, want := range []string{`"service": "ssh"`, `"title": "Fixture \u0026 Home"`, `"fingerprint"`} {
		if !strings.Contains(strings.ReplaceAll(a.assets(), `":"`, `": "`), want) && !strings.Contains(a.assets(), strings.ReplaceAll(want, `": "`, `":"`)) {
			t.Errorf("assets.json lacks %s:\n%s", want, a.assets())
		}
	}
	// One actions.log line per active call, and the probe counter.
	logs := a.log()
	for _, tool := range asmActiveToolNames {
		if !strings.Contains(logs, "tool="+tool+" ok") {
			t.Errorf("no actions.log line for %s", tool)
		}
	}
	if c := parseASMCounters(a.reload(&db.ASMRun{ID: a.run}).Counters); c["active_probes"] < 6 {
		t.Errorf("active_probes counter %v", c)
	}
}

// A redirect out of scope ends the fetch before any request to the new target; a redirect inside the scope is followed.
func TestASMActiveRedirectsAreCheckedPerHop(t *testing.T) {
	a := newASMActive(t, "")
	a.record("www.asm-t.example")
	for _, mode := range []struct{ name, left string }{{"redirect-out", asm.ReasonOutOfScope}, {"redirect-meta", asm.ReasonControlPlane}, {"redirect-excluded", asm.ReasonExcluded}} {
		a.web.setMode(mode.name)
		before := a.nf.count()
		res := a.mustOK(a.ctx, "asm_http_fingerprint", `{"host":"www.asm-t.example","scheme":"http"}`)
		if res["redirect_stopped"] != mode.left {
			t.Fatalf("%s: %v", mode.name, res)
		}
		if got := a.nf.count() - before; got != 1 {
			t.Fatalf("%s: %d dials, want only the first request: %v", mode.name, got, a.nf.addrs())
		}
		if _, ok := res["robots_status"]; ok && res["robots_status"] != float64(0) {
			t.Fatalf("%s: the fetch went on after leaving scope: %v", mode.name, res)
		}
	}
	if h := a.cdn.hits.Load(); h != 0 {
		t.Fatalf("the out-of-scope redirect target got %d hits", h)
	}
	for _, d := range a.nf.addrs() {
		if !strings.HasPrefix(d, "203.0.113.10:") {
			t.Fatalf("dialled %s", d)
		}
	}
	if !strings.Contains(a.log(), "skipped: left scope OUT_OF_SCOPE") {
		t.Fatalf("no 'left scope' line:\n%s", a.log())
	}
	if strings.Contains(a.log(), "token=abc") {
		t.Fatal("a query string reached actions.log")
	}
	a.web.setMode("redirect-in")
	res := a.mustOK(a.ctx, "asm_http_fingerprint", `{"host":"www.asm-t.example","scheme":"http"}`)
	if _, ok := res["redirect_stopped"]; ok || !strings.Contains(fmt.Sprint(res["observed"]), "Landing") {
		t.Fatalf("an in-scope redirect was not followed: %v", res)
	}
}

// ---- stop conditions, window, rate ---------------------------------------------------------------------------------

func TestASMActive5xxStormStopsTheHostForTheRun(t *testing.T) {
	a := newASMActive(t, "")
	a.record("www.asm-t.example")
	a.record("203.0.113.10") // the same machine by its address
	for i, idx := range []int{1, 2, 3} {
		out := a.mustOK(a.ctx, "asm_path_check", fmt.Sprintf(`{"host":"www.asm-t.example","index":%d,"scheme":"http"}`, idx))
		if out["status"] != float64(500) {
			t.Fatalf("path %d: %v", idx, out)
		}
		if _, stopped := out["breaker"]; stopped != (i == 2) {
			t.Fatalf("path %d: breaker note %v", idx, out["breaker"])
		}
	}
	hits := a.web.hits.Load()
	n := a.nf.count()
	a.mustRefuse(a.ctx, "asm_path_check", `{"host":"www.asm-t.example","index":0,"scheme":"http"}`, asm.ReasonHostStopped)
	for tool, args := range asmActiveCalls("www.asm-t.example") {
		a.mustRefuse(a.ctx, tool, args, asm.ReasonHostStopped)
	}
	// The stop is keyed by the checked address: the IP literal and the name are one host.
	for tool, args := range asmActiveCalls("203.0.113.10") {
		a.mustRefuse(a.ctx, tool, args, asm.ReasonHostStopped)
	}
	if a.web.hits.Load() != hits || a.nf.count() != n {
		t.Fatal("a stopped host was probed again")
	}
	if !strings.Contains(a.log(), "consecutive_5xx") {
		t.Fatalf("the stop is not in actions.log:\n%s", a.log())
	}
}

func TestASMActiveSlowHostStopsTheHost(t *testing.T) {
	a := newASMActive(t, "")
	a.record("www.asm-t.example")
	// Three quick answers set the latency baseline; /slow moves the clock by two seconds.
	for _, idx := range []int{0, 0, 0} {
		a.mustOK(a.ctx, "asm_path_check", fmt.Sprintf(`{"host":"www.asm-t.example","index":%d,"scheme":"http"}`, idx))
	}
	out := a.mustOK(a.ctx, "asm_path_check", `{"host":"www.asm-t.example","index":4,"scheme":"http"}`)
	if !strings.Contains(fmt.Sprint(out["breaker"]), "latency") {
		t.Fatalf("slow answer did not stop the host: %v", out)
	}
	a.mustRefuse(a.ctx, "asm_path_check", `{"host":"www.asm-t.example","index":0,"scheme":"http"}`, asm.ReasonHostStopped)
}

func TestASMActiveRefusesAfterTheWindow(t *testing.T) {
	a := newASMActive(t, "")
	a.record("www.asm-t.example")
	a.clock.set(a.window.Add(time.Second))
	for tool, args := range asmActiveCalls("www.asm-t.example") {
		a.mustRefuse(a.ctx, tool, args, asm.ReasonWindowClosed)
	}
	if a.nf.count() != 0 {
		t.Fatalf("dials after the window: %v", a.nf.addrs())
	}
}

func TestASMActiveStopsAScanWhenTheWindowCloses(t *testing.T) {
	a := newASMActive(t, `{"user_agent":"`+asmActiveUA+`","top_ports":5,"max_conns_per_host":1,"rps_per_host":1}`)
	a.record("www.asm-t.example")
	a.clock.set(a.window.Add(-1500 * time.Millisecond)) // the second rate wait (1 s) crosses the end of the window
	out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if out["stopped_early"] != asm.ReasonWindowClosed || out["complete"] != false {
		t.Fatalf("scan did not stop at the window: %v", out)
	}
	if out["window_left_seconds"] != float64(0) { // #338: the scan ended at or after window_end
		t.Fatalf("window_left_seconds %v after the window closed, want 0", out["window_left_seconds"])
	}
}

func TestASMActiveRateLimit(t *testing.T) {
	// One request per second and one connection at a time: six ports need five waits of one second.
	a := newASMActive(t, `{"user_agent":"`+asmActiveUA+`","top_ports":5,"max_conns_per_host":1,"rps_per_host":1}`)
	a.record("www.asm-t.example")
	start := a.clock.Now()
	out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if out["complete"] != true {
		t.Fatalf("scan %v", out)
	}
	if el := a.clock.Now().Sub(start); el < 5*time.Second || el > 6*time.Second {
		t.Fatalf("a six-port scan at 1 rps advanced the clock by %s, want about 5s", el)
	}
}

func TestASMActiveRateWaitTimeout(t *testing.T) {
	// 0.05 requests per second: the next slot is 20 s away, longer than the wait a call accepts (15 s).
	a := newASMActive(t, `{"user_agent":"`+asmActiveUA+`","top_ports":5,"max_conns_per_host":1,"rps_per_host":0.05,"rps_global":1}`)
	a.record("www.asm-t.example")
	a.mustOK(a.ctx, "asm_path_check", `{"host":"www.asm-t.example","index":0,"scheme":"http"}`)
	hits := a.web.hits.Load()
	a.mustRefuse(a.ctx, "asm_path_check", `{"host":"www.asm-t.example","index":0,"scheme":"http"}`, asm.ReasonRateWaitTimeout)
	if a.web.hits.Load() != hits {
		t.Fatal("a rate-limited probe was sent")
	}
	// A scan returns what it did before the limit: here nothing, the bucket is spent.
	out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if out["stopped_early"] != asm.ReasonRateWaitTimeout || out["complete"] != false {
		t.Fatalf("scan %v", out)
	}
}

// ---- interrupted calls (#331 S1) ---------------------------------------------------------------------------------

// asmCutDial wraps the fixture dialer: once armed, the dial of addr announces itself with onCut and then waits until
// the scan context is done, like a connect that is still in flight when the window closes or the run is stopped.
type asmCutDial struct {
	nf    *asmNetFix
	addr  string
	armed atomic.Bool
	onCut func()
}

func (c *asmCutDial) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if c.armed.Load() && addr == c.addr {
		if c.onCut != nil {
			c.onCut()
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return c.nf.dial(ctx, network, addr)
}

func (a *asmActive) openPorts(host string) []int {
	a.t.Helper()
	snap, err := asm.ParseSnapshot([]byte(a.assets()), nil)
	if err != nil {
		a.t.Fatal(err)
	}
	var out []int
	for _, as := range snap.Assets {
		if as.Key() == host {
			for _, p := range as.Ports {
				out = append(out, p.Port)
			}
		}
	}
	return out
}

func (a *asmActive) counters() asmCounters {
	a.t.Helper()
	r, err := a.s.m.pg.GetASMRun(context.Background(), a.run)
	if err != nil {
		a.t.Fatal(err)
	}
	return parseASMCounters(r.Counters)
}

func (a *asmActive) scanLines() []string {
	var out []string
	for _, l := range strings.Split(a.log(), "\n") {
		if strings.Contains(l, "tool=asm_port_scan") {
			out = append(out, l)
		}
	}
	return out
}

// asmScannedOf reads x from "scanned=x/y" of an actions.log line.
func asmScannedOf(t *testing.T, line string) (x, y int) {
	t.Helper()
	i := strings.Index(line, "scanned=")
	if i < 0 {
		t.Fatalf("no scanned= in %q", line)
	}
	if _, err := fmt.Sscanf(line[i:], "scanned=%d/%d", &x, &y); err != nil {
		t.Fatalf("scanned= in %q: %v", line, err)
	}
	return x, y
}

// newASMCutScan builds a run whose host is already scanned once (ssh on 22 and http on 80 are known open), then arms
// the dial of 22 to hang until the scan context is done.
func newASMCutScan(t *testing.T) (*asmActive, *asmCutDial) {
	a := newASMActive(t, "")
	a.record("www.asm-t.example")
	out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if out["complete"] != true {
		t.Fatalf("first scan: %v", out)
	}
	if got := a.openPorts("www.asm-t.example"); !slices.Contains(got, 22) || !slices.Contains(got, 80) {
		t.Fatalf("known ports after the first scan: %v", got)
	}
	cd := &asmCutDial{nf: a.nf, addr: "203.0.113.10:22"}
	a.s.asmRT().dial = cd.dial
	a.s.asmRT().connectTimeout = time.Minute // the cut must come from the context, not from the connect timeout
	cd.armed.Store(true)
	return a, cd
}

func TestASMInterruptedExecutingCallIsLogged(t *testing.T) {
	a, _ := newASMCutScan(t)
	before := a.counters()
	// The run's deadline passes while the dial of port 22 is in flight.
	ctx, cancel := context.WithTimeout(a.ctx, 2*time.Second)
	defer cancel()
	out, ref := a.call(ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if ref != "" || out == nil { // the model still gets the result of the scan
		t.Fatalf("result after the cut: %v %q", out, ref)
	}
	lines := a.scanLines()
	if len(lines) != 2 {
		t.Fatalf("want the first scan and one more line, got %q", lines)
	}
	cut := lines[1]
	if !strings.Contains(cut, "tool=asm_port_scan interrupted WINDOW_CLOSED host=www.asm-t.example") {
		t.Fatalf("line: %q", cut)
	}
	if x, y := asmScannedOf(t, cut); x >= y {
		t.Fatalf("a cut scan reports %d/%d", x, y)
	}
	if strings.Contains(lines[0], "interrupted") {
		t.Fatalf("the completed first call is marked interrupted: %q", lines[0])
	}
	after := a.counters()
	if after["interrupted"] != 1 || after["interrupted"]-before["interrupted"] != 1 {
		t.Fatalf("interrupted counter: %v", after)
	}
	if after["active_probes"]-before["active_probes"] != 1 || after["tool_calls"]-before["tool_calls"] != 1 {
		t.Fatalf("counters moved by more than one call: before %v after %v", before, after)
	}
	if got := a.openPorts("www.asm-t.example"); !slices.Contains(got, 80) {
		t.Fatalf("a port found before the cut was not stored: %v", got)
	}
}

func TestASMPortScanCutDialKeepsKnownPort(t *testing.T) {
	a, _ := newASMCutScan(t)
	ctx, cancel := context.WithTimeout(a.ctx, 2*time.Second)
	defer cancel()
	a.mustOK(ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if got := a.openPorts("www.asm-t.example"); !slices.Contains(got, 22) {
		t.Fatalf("the known port 22 was dropped by a cut dial: %v", got)
	}
	lines := a.scanLines()
	x, y := asmScannedOf(t, lines[len(lines)-1])
	if x >= y {
		t.Fatalf("scanned %d/%d: the cut dial counted as scanned", x, y)
	}

	// Contrast: a dial that really fails (not cut) still removes a port that is no longer open.
	a.s.asmRT().dial = a.nf.dial
	delete(a.nf.routes, "203.0.113.10:22")
	out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if out["complete"] != true {
		t.Fatalf("scan: %v", out)
	}
	if got := a.openPorts("www.asm-t.example"); slices.Contains(got, 22) {
		t.Fatalf("a completed refused dial kept port 22: %v", got)
	}
}

func TestASMScanNotCutIsNotInterrupted(t *testing.T) {
	a := newASMActive(t, "")
	a.record("www.asm-t.example")
	// A deadline far away, never reached: the call completes and is an ordinary ok.
	ctx, cancel := context.WithTimeout(a.ctx, time.Hour)
	defer cancel()
	a.mustOK(ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	// A context cancelled only after the call returned changes nothing.
	cancel()
	for _, l := range a.scanLines() {
		if strings.Contains(l, "interrupted") || !strings.Contains(l, "tool=asm_port_scan ok ") {
			t.Fatalf("line of a completed call: %q", l)
		}
	}
	if c := a.counters(); c["interrupted"] != 0 || c["active_probes"] != 1 {
		t.Fatalf("counters: %v", c)
	}
}

// ---- filtered hosts (#330 S4) ------------------------------------------------------------------------------------

// asmFilterLimits scans the whole asmTopPorts (top_ports 1000 is clamped to it) at the highest per-host rate.
const asmFilterLimits = `{"user_agent":"` + asmActiveUA + `","rps_per_host":10,"rps_global":20}`

// asmFilterDial answers every dial without waiting: an address in open goes to the fixture dialer, one in refused fails
// with ECONNREFUSED (a RST), one in other fails with an unreachable network, and every other address times out at once
// (a host that drops the SYN). It records every address it was asked for, in order.
type asmFilterDial struct {
	nf      *asmNetFix
	mu      sync.Mutex
	open    map[string]bool
	refused map[string]bool
	other   map[string]bool
	dials   []string
}

func (d *asmFilterDial) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dials = append(d.dials, addr)
	o, r, x := d.open[addr], d.refused[addr], d.other[addr]
	d.mu.Unlock()
	switch {
	case o:
		return d.nf.dial(ctx, network, addr)
	case r:
		return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	case x:
		return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}
	}
	return nil, &net.OpError{Op: "dial", Net: network, Err: context.DeadlineExceeded}
}

func (d *asmFilterDial) addrs() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.dials)
}

// asmFilterAddrs is "ip:port" (or "[ip]:port") for each port.
func asmFilterAddrs(ip string, ports ...int) []string {
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		out = append(out, net.JoinHostPort(ip, fmt.Sprint(p)))
	}
	return out
}

func asmSet(addrs ...string) map[string]bool {
	m := map[string]bool{}
	for _, a := range addrs {
		m[a] = true
	}
	return m
}

// assertFilteredScan checks a scan that stopped FILTERED after exactly the first k top ports plus the custom port 2222.
func assertFilteredScan(t *testing.T, ip string, k int, out map[string]any, dials []string) {
	t.Helper()
	if out["stopped_early"] != asmStopFiltered || out["filtered"] != true || out["complete"] != false {
		t.Fatalf("result: %v", out)
	}
	if v, ok := out["window_left_seconds"].(float64); !ok || v < 0 { // #338: every scan result carries it
		t.Fatalf("window_left_seconds %v", out["window_left_seconds"])
	}
	if out["scanned"] != float64(k+1) || out["total_ports"] != float64(len(asmTopPorts)) {
		t.Fatalf("scanned %v of %v, want %d of %d", out["scanned"], out["total_ports"], k+1, len(asmTopPorts))
	}
	if len(dials) != k+1 {
		t.Fatalf("%d dials, want %d top ports plus the custom port: %v", len(dials), k, dials)
	}
	got := slices.Clone(dials[:k])
	want := asmFilterAddrs(ip, asmTopPorts[:k]...)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("the first %d dials are %v, want the first %d top ports %v", k, dials[:k], k, want)
	}
	// 2222 is in asmTopPorts too (far after k), and it is the scope's custom port: it is still probed, last.
	if dials[k] != net.JoinHostPort(ip, "2222") {
		t.Fatalf("last dial %s, want the custom port 2222", dials[k])
	}
}

// AC4: every port times out. The scan stops after exactly K = 16 top ports (no env: the default), still probes the
// custom port, says FILTERED, counts filtered_hosts, and removes no known port on a timeout (only on a RST).
func TestASMPortScanFilteredStopsEarly(t *testing.T) {
	a := newASMActive(t, asmFilterLimits)
	a.record("www.asm-t.example")
	a.nf.route("203.0.113.10:2222", asmBannerServer(t, "SSH-2.0-OpenSSH_9.6p1\r\n"))
	// A full scan first: 80 is open among the first K, so the rule is off; 22, 80, 443 and 2222 become known.
	out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if out["complete"] != true || out["filtered"] != nil || out["stopped_early"] != nil {
		t.Fatalf("full scan: %v", out)
	}
	if got := a.openPorts("www.asm-t.example"); !slices.Equal(got, []int{22, 80, 443, 2222}) {
		t.Fatalf("known ports: %v", got)
	}
	before := a.counters()

	fd := &asmFilterDial{nf: a.nf, refused: asmSet("203.0.113.10:2222")}
	a.s.asmRT().dial = fd.dial
	out = a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	assertFilteredScan(t, "203.0.113.10", asmFilteredProbeDefault, out, fd.addrs())

	// 22, 80 and 443 are among the first K and timed out: kept. The custom port 2222 answered RST: removed.
	if got := a.openPorts("www.asm-t.example"); !slices.Equal(got, []int{22, 80, 443}) {
		t.Fatalf("known ports after the FILTERED scan: %v", got)
	}
	lines := a.scanLines()
	last := lines[len(lines)-1]
	if !strings.Contains(last, "tool=asm_port_scan ok host=www.asm-t.example") || !strings.Contains(last, "scanned=17/128") || !strings.HasSuffix(strings.TrimSpace(last), "stopped=FILTERED") {
		t.Fatalf("line: %q", last)
	}
	after := a.counters()
	if after["filtered_hosts"]-before["filtered_hosts"] != 1 || after["interrupted"] != 0 || after["active_probes"]-before["active_probes"] != 1 {
		t.Fatalf("counters: before %v after %v", before, after)
	}
}

// Exactly K-1 timeouts and then a RST (or an open port, or another error) among the first K: the host is scanned in
// full, with today's reconcile.
func TestASMPortScanRSTDisablesFiltered(t *testing.T) {
	a := newASMActive(t, asmFilterLimits)
	a.record("www.asm-t.example")
	k := asmFilteredProbeDefault
	ip := "203.0.113.10"
	cases := map[string]*asmFilterDial{
		"RST at the K-th port":    {nf: a.nf, refused: asmSet(asmFilterAddrs(ip, asmTopPorts[k-1])...)},
		"open first port":         {nf: a.nf, open: asmSet(ip + ":80")},
		"unreachable at port K-2": {nf: a.nf, other: asmSet(asmFilterAddrs(ip, asmTopPorts[k-2])...)},
	}
	for name, fd := range cases {
		a.s.asmRT().dial = fd.dial
		out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
		if out["complete"] != true || out["filtered"] != nil || out["stopped_early"] != nil {
			t.Fatalf("%s: %v", name, out)
		}
		if n := len(fd.addrs()); n != len(asmTopPorts) {
			t.Fatalf("%s: %d dials, want the full %d", name, n, len(asmTopPorts))
		}
	}
	if c := a.counters(); c["filtered_hosts"] != 0 {
		t.Fatalf("counters: %v", c)
	}
	for _, l := range a.scanLines() {
		if strings.Contains(l, "FILTERED") {
			t.Fatalf("line: %q", l)
		}
	}
}

// A dial cut by the scan context (window end) is not a timeout: the cut scan is interrupted, never FILTERED.
func TestASMPortScanCancelIsNotTimeout(t *testing.T) {
	a := newASMActive(t, asmFilterLimits)
	a.record("www.asm-t.example")
	a.s.asmRT().connectTimeout = time.Minute // only the context can end a dial
	a.s.asmRT().dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: ctx.Err()}
	}
	ctx, cancel := context.WithTimeout(a.ctx, time.Second)
	defer cancel()
	out, ref := a.call(ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if ref != "" || out == nil {
		t.Fatalf("result: %v %q", out, ref)
	}
	if out["filtered"] != nil || out["stopped_early"] == asmStopFiltered || out["scanned"] != float64(0) {
		t.Fatalf("a cut scan: %v", out)
	}
	lines := a.scanLines()
	if len(lines) != 1 || !strings.Contains(lines[0], "tool=asm_port_scan interrupted ") || strings.Contains(lines[0], "FILTERED") {
		t.Fatalf("lines: %q", lines)
	}
	if c := a.counters(); c["filtered_hosts"] != 0 || c["interrupted"] != 1 {
		t.Fatalf("counters: %v", c)
	}
}

// ARTEX_ASM_FILTERED_PROBE=0 scans in full, and a full scan keeps today's reconcile: known ports that now time out are
// dropped as closed. Another K is honoured.
func TestASMPortScanFilteredProbeEnv(t *testing.T) {
	a := newASMActive(t, asmFilterLimits)
	a.record("www.asm-t.example")
	a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if got := a.openPorts("www.asm-t.example"); !slices.Equal(got, []int{22, 80, 443}) {
		t.Fatalf("known ports: %v", got)
	}

	t.Setenv("ARTEX_ASM_FILTERED_PROBE", "0")
	fd := &asmFilterDial{nf: a.nf}
	a.s.asmRT().dial = fd.dial
	out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if out["complete"] != true || out["filtered"] != nil || len(fd.addrs()) != len(asmTopPorts) {
		t.Fatalf("off: %v after %d dials", out, len(fd.addrs()))
	}
	if got := a.openPorts("www.asm-t.example"); len(got) != 0 {
		t.Fatalf("a full scan kept ports that time out: %v", got)
	}

	t.Setenv("ARTEX_ASM_FILTERED_PROBE", "4")
	fd = &asmFilterDial{nf: a.nf}
	a.s.asmRT().dial = fd.dial
	out = a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	assertFilteredScan(t, "203.0.113.10", 4, out, fd.addrs())
	if c := a.counters(); c["filtered_hosts"] != 1 {
		t.Fatalf("counters: %v", c)
	}
}

// With no more than K top ports there is nothing to skip: every port times out and the scan is complete, not FILTERED.
func TestASMPortScanFilteredNeedsPortsToSkip(t *testing.T) {
	a := newASMActive(t, `{"user_agent":"`+asmActiveUA+`","top_ports":16,"rps_per_host":10,"rps_global":20}`)
	a.record("www.asm-t.example")
	fd := &asmFilterDial{nf: a.nf}
	a.s.asmRT().dial = fd.dial
	out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if out["complete"] != true || out["filtered"] != nil || out["stopped_early"] != nil || len(fd.addrs()) != 17 {
		t.Fatalf("result %v after %d dials", out, len(fd.addrs()))
	}
}

// An IPv6 host behaves the same: K top ports, then the custom port, dialled to the checked [address]:port.
func TestASMPortScanFilteredIPv6(t *testing.T) {
	scope := strings.Replace(asmActiveScope, `"owned_cidrs":["203.0.113.0/24"]`, `"owned_cidrs":["203.0.113.0/24","2001:db8::/32"]`, 1)
	a := newASMActiveScope(t, asmFilterLimits, scope)
	a.res.names["v6.asm-t.example"] = []string{"2001:db8::10"}
	a.record("v6.asm-t.example")
	fd := &asmFilterDial{nf: a.nf}
	a.s.asmRT().dial = fd.dial
	out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"v6.asm-t.example"}`)
	if out["ip"] != "2001:db8::10" {
		t.Fatalf("ip: %v", out["ip"])
	}
	assertFilteredScan(t, "2001:db8::10", asmFilteredProbeDefault, out, fd.addrs())
	if c := a.counters(); c["filtered_hosts"] != 1 {
		t.Fatalf("counters: %v", c)
	}
}

// The dial classification, the K rule and the env value as pure functions.
func TestASMFilteredRulePure(t *testing.T) {
	opErr := func(err error) error { return &net.OpError{Op: "dial", Net: "tcp", Err: err} }
	cut := context.DeadlineExceeded
	cases := []struct {
		name         string
		err, scanErr error
		want         asmDialClass
	}{
		{"connected", nil, nil, asmDialOpen},
		{"connected as the scan ended", nil, cut, asmDialOpen},
		{"attempt deadline", opErr(context.DeadlineExceeded), nil, asmDialTimeout},
		{"i/o timeout", opErr(asmTimeoutErr{}), nil, asmDialTimeout},
		{"RST", opErr(os.NewSyscallError("connect", syscall.ECONNREFUSED)), nil, asmDialRefused},
		{"unreachable", opErr(os.NewSyscallError("connect", syscall.EHOSTUNREACH)), nil, asmDialOther},
		{"plain error", errors.New("connection refused"), nil, asmDialOther},
		{"window deadline", opErr(context.DeadlineExceeded), cut, asmDialCut},
		{"stop", opErr(context.Canceled), context.Canceled, asmDialCut},
		{"RST as the scan ended", opErr(os.NewSyscallError("connect", syscall.ECONNREFUSED)), cut, asmDialCut},
	}
	for _, c := range cases {
		if got := asmClassifyDial(c.err, c.scanErr); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}

	first := asmTopPorts[:16]
	all := func(c asmDialClass, n int) map[int]asmDialClass {
		m := map[int]asmDialClass{}
		for _, p := range first[:n] {
			m[p] = c
		}
		return m
	}
	if !asmFilteredStop(first, all(asmDialTimeout, 16)) {
		t.Error("16 timeouts of 16 do not stop")
	}
	if asmFilteredStop(first, all(asmDialTimeout, 15)) {
		t.Error("15 timeouts (one probe did not complete) stop")
	}
	for _, c := range []asmDialClass{asmDialOpen, asmDialRefused, asmDialOther} {
		m := all(asmDialTimeout, 16)
		m[first[15]] = c
		if asmFilteredStop(first, m) {
			t.Errorf("class %v among the first K stops", c)
		}
	}
	if asmFilteredStop(nil, nil) {
		t.Error("no probe stops")
	}
	sc := &asm.Scope{CustomPorts: []int{2222, 80, 0, 70000, 2222, 8443}}
	if got := asmCustomPortsAfter(sc, first); !slices.Equal(got, []int{2222, 8443}) {
		t.Errorf("custom ports after the stop: %v", got)
	}

	for v, want := range map[string]int{"": 16, "0": 0, "8": 8, " 32 ": 32, "128": 128, "500": 128, "-1": 16, "x": 16} {
		if got := asmParseFilteredProbe(v); got != want {
			t.Errorf("ARTEX_ASM_FILTERED_PROBE=%q: %d, want %d", v, got, want)
		}
	}
}

type asmTimeoutErr struct{}

func (asmTimeoutErr) Error() string   { return "i/o timeout" }
func (asmTimeoutErr) Timeout() bool   { return true }
func (asmTimeoutErr) Temporary() bool { return true }

// summary.md names the filtered hosts only when there are any; otherwise it is unchanged.
func TestASMSummaryFilteredHostsLine(t *testing.T) {
	ses := &asmSession{run: &db.ASMRun{ID: 7}, sched: &db.ASMSchedule{Name: "nightly"}}
	now := time.Date(2026, 12, 8, 4, 0, 0, 0, time.UTC)
	base := asmSummary(ses, "complete", "", now, true, asm.Result{}, asmCounters{"tool_calls": 3}, "", nil)
	if strings.Contains(base, "Filtered hosts") {
		t.Fatalf("summary without filtered hosts:\n%s", base)
	}
	got := asmSummary(ses, "complete", "", now, true, asm.Result{}, asmCounters{"tool_calls": 3, "filtered_hosts": 2}, "", nil)
	line := "- Filtered hosts (partial port scan): 2\n"
	if !strings.Contains(got, line) || strings.Replace(got, line, "", 1) != base {
		t.Fatalf("summary:\n%s", got)
	}
}
