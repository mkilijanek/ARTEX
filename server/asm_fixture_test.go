package server

// ASM API inventory acceptance fixture (issue 325, parent 314, tracker 328).
//
// A reusable, fully synthetic and offline harness for tests that drive a REAL authorized ASM run (the scripted driver of
// asm_run_test.go, the real tools, guard, limiter, breaker and repository) against a local synthetic API application.
// No real network is used: names resolve through the injected asmFakeResolver to 192.0.2.0/24 addresses (owned:
// 192.0.2.0/25), and the injected asmNetFix dialer maps those checked addresses to httptest listeners on loopback.
// Loopback itself is never a target: the guard refuses it as CONTROL_PLANE, so the indirection is required.
//
// What it provides (newASMFXFixture):
//   - asmFXApp: the synthetic API application, served over HTTP (:80, :8080) and HTTPS (:443). It answers by Host:
//     api.* (JSON root with secret sentinels in header values, a cookie, body values and secret-looking body keys;
//     JSON endpoints, 401/403/404/405 and an HTML page on the scope's sensitive paths), big.* (a JSON root larger than
//     the 64 KiB read cap), map.* (a map-keyed object with more children than the field policy accepts), hop.* (an
//     in-scope redirect with a sentinel in its query), leave.* / leavex.* (redirects to an out-of-scope and to an
//     excluded host). setV2 switches the api root to a richer body, makes /v1/items a 404 (missing observation)
//     and makes /v1/orders, a 404 before, a new JSON endpoint.
//   - a second asmFXApp (denied) behind every out-of-scope and excluded address: any request to it is a failure.
//   - every request is recorded (listener, host, method, path, query) by asmFXApp and every dial by asmNetFix, so a
//     test can assert zero out-of-scope connections and that only the approved fixed paths were requested.
//   - the scope document testdata/asm/api-fixture/scope.json and the JSON bodies next to it.
//   - scan/interrupted: one run driven through a list of tool calls (refusals are recorded, not fatal).
//   - asmFXSweep: a whole-database search (every public table, text and bytea hex) plus every run artifact for the
//     sentinel prefix "FXSENT", which every secret value of the fixture carries.
//
// Reuse by later slices: #323 (schema observations and conflicts) and #324 (read routes and exporters) call
// newASMFXFixture, run scan(...) to obtain a durable observed inventory, then read it through their own repository or
// HTTP API and reuse asmFXSweep and assertOnlyInScope on their outputs; #282 (UI) can serve the same inventory to its
// browser tests; #393 (deterministic replay/restart acceptance) reuses scan/interrupted, the dial and request recorders
// and asmFXTableDump. New cases extend asmFXApp.ServeHTTP (a new Host or path) and scope.json, never a real network
// path. Keep the sentinel prefix on every new secret value so the sweep keeps covering it.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

const (
	asmFXDomain    = "asm-fx.example.test"
	asmFXSentinel  = "FXSENT" // prefix of every secret value served by the fixture
	asmFXHdrSecret = "FXSENT-HDR-9f3a51"
	asmFXCookie    = "FXSENT-COOKIE-77b2c0"
	asmFXAuthRealm = "FXSENT-AUTH-2e6b44"
	asmFXQuery     = "FXSENT-QUERY-c41f09"
	asmFXBigValue  = "FXSENT-BIG-b81d3e"
	asmFXMapKeyPfx = "fxmapkey_" // the keys of the map-keyed object: data, never field names
)

// asmFXHost returns the synthetic name of a fixture host.
func asmFXHost(label string) string { return label + "." + asmFXDomain }

// asmFXNames is the injected resolution of the fixture names (owned CIDR 192.0.2.0/25, excluded 192.0.2.99).
var asmFXNames = map[string][]string{
	asmFXHost("api"):      {"192.0.2.10"},
	asmFXHost("big"):      {"192.0.2.11"},
	asmFXHost("map"):      {"192.0.2.12"},
	asmFXHost("hop"):      {"192.0.2.13"},
	asmFXHost("excluded"): {"192.0.2.14"},  // excluded by name
	asmFXHost("leave"):    {"192.0.2.15"},  // redirects out of scope
	asmFXHost("leavex"):   {"192.0.2.16"},  // redirects to the excluded host
	asmFXHost("hidden"):   {"192.0.2.99"},  // excluded by address
	asmFXHost("out"):      {"192.0.2.200"}, // under the seed domain, outside the owned CIDR
}

// asmFXDeniedAddrs are the addresses that must never be dialled.
var asmFXDeniedAddrs = []string{"192.0.2.14", "192.0.2.99", "192.0.2.200"}

// asmFXFixedPaths are the paths the existing tools choose themselves (asm_http_fingerprint).
var asmFXFixedPaths = []string{"/", "/robots.txt", "/.well-known/security.txt"}

func asmFXTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "asm", "api-fixture", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// asmFXRequest is one request a fixture listener received.
type asmFXRequest struct {
	Listener, Host, Method, Path, Query string
}

// asmFXApp is the synthetic API application. It never stores anything but the request log.
type asmFXApp struct {
	label   string
	bodies  map[string][]byte
	v2      atomic.Bool
	docs    atomic.Int32 // declared API documents served (#464): 0 none (404, as before), 1 or 2 the document version
	mu      sync.Mutex
	reqs    []asmFXRequest
	bigBody []byte
	mapBody []byte
}

func newASMFXApp(t *testing.T, label string) *asmFXApp {
	t.Helper()
	a := &asmFXApp{label: label, bodies: map[string][]byte{}}
	for _, n := range []string{"root.json", "root_v2.json", "items.json", "problem.json"} {
		a.bodies[n] = asmFXTestdata(t, n)
	}
	// Larger than asmBodyForTitle: the sentinel sits at both ends, and the read cap cuts the document.
	var big strings.Builder
	big.WriteString(`{"marker":"` + asmFXBigValue + `","rows":[`)
	for i := 0; big.Len() < asmBodyForTitle+16<<10; i++ {
		if i > 0 {
			big.WriteByte(',')
		}
		fmt.Fprintf(&big, `{"n":%d,"v":"%s"}`, i, asmFXBigValue)
	}
	big.WriteString(`],"tail":"` + asmFXBigValue + `"}`)
	a.bigBody = []byte(big.String())
	// A map keyed by data: more direct children than asmAPIMaxChildren.
	var m strings.Builder
	m.WriteString(`{"count":40,"tenants":{`)
	for i := 0; i < 40; i++ {
		if i > 0 {
			m.WriteByte(',')
		}
		fmt.Fprintf(&m, `"%s%c%c":{"plan":"basic"}`, asmFXMapKeyPfx, 'a'+i/26, 'a'+i%26)
	}
	m.WriteString(`}}`)
	a.mapBody = []byte(m.String())
	return a
}

func (a *asmFXApp) setV2(on bool) { a.v2.Store(on) }

func (a *asmFXApp) requests() []asmFXRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.reqs)
}

func (a *asmFXApp) write(rw http.ResponseWriter, status int, ct string, body []byte) {
	// Content-Type and Content-Length are always explicit, so a recorded response has the same header names as the one
	// a real client receives (the replay test rebuilds a response through httptest.NewRecorder).
	if ct != "" {
		rw.Header().Set("Content-Type", ct)
	}
	rw.Header().Set("Content-Length", strconv.Itoa(len(body)))
	rw.WriteHeader(status)
	_, _ = rw.Write(body)
}

func (a *asmFXApp) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	host := r.Host
	if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.HasSuffix(host, "]") {
		host = host[:i]
	}
	a.mu.Lock()
	a.reqs = append(a.reqs, asmFXRequest{Listener: a.label, Host: host, Method: r.Method, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery})
	a.mu.Unlock()
	h := rw.Header()
	h.Set("Server", "fixture/1.0")
	h.Set("X-Api-Token", asmFXHdrSecret)
	h.Set("Set-Cookie", "sid="+asmFXCookie+"; HttpOnly")
	const js = "application/json; charset=utf-8"
	path := r.URL.EscapedPath()
	if a.serveDoc(rw, host, path) {
		return
	}
	switch host {
	case asmFXHost("api"):
		switch path {
		case "/":
			if a.v2.Load() {
				a.write(rw, 200, js, a.bodies["root_v2.json"])
			} else {
				a.write(rw, 200, js, a.bodies["root.json"])
			}
		case "/v1/items":
			if a.v2.Load() { // the endpoint went away: a missing observation, not a removal
				a.write(rw, 404, js, a.bodies["problem.json"])
				return
			}
			a.write(rw, 200, js, a.bodies["items.json"])
		case "/v1/Items", "/v1/items/":
			a.write(rw, 200, js, a.bodies["items.json"])
		case "/v1/private":
			h.Set("WWW-Authenticate", `Bearer realm="`+asmFXAuthRealm+`"`)
			a.write(rw, 401, "application/problem+json", a.bodies["problem.json"])
		case "/v1/admin":
			a.write(rw, 403, js, a.bodies["problem.json"])
		case "/v1/method":
			h.Set("Allow", "POST")
			a.write(rw, 405, js, a.bodies["problem.json"])
		case "/v1/page":
			a.write(rw, 200, "text/html; charset=utf-8", []byte("<html><body>page</body></html>"))
		case "/v1/orders":
			if a.v2.Load() { // a new endpoint of the second version; before it, a 404 (not an operation)
				a.write(rw, 200, js, a.bodies["items.json"])
				return
			}
			a.write(rw, 404, js, a.bodies["problem.json"])
		default:
			a.write(rw, 404, js, a.bodies["problem.json"])
		}
	case asmFXHost("big"):
		if path == "/" {
			a.write(rw, 200, js, a.bigBody)
			return
		}
		a.write(rw, 404, "text/plain", []byte("not found"))
	case asmFXHost("map"):
		if path == "/" {
			a.write(rw, 200, js, a.mapBody)
			return
		}
		a.write(rw, 404, "text/plain", []byte("not found"))
	case asmFXHost("hop"), asmFXHost("leave"), asmFXHost("leavex"):
		if path != "/" {
			a.write(rw, 404, "text/plain", []byte("not found"))
			return
		}
		to := map[string]string{
			asmFXHost("hop"):    "http://" + asmFXHost("api") + "/v1/items?ref=" + asmFXQuery,
			asmFXHost("leave"):  "http://" + asmFXHost("out") + "/?ref=" + asmFXQuery,
			asmFXHost("leavex"): "http://" + asmFXHost("excluded") + "/?ref=" + asmFXQuery,
		}[host]
		h.Set("Location", to)
		a.write(rw, http.StatusFound, "text/html; charset=utf-8", []byte("moved"))
	default:
		a.write(rw, 404, "text/plain", []byte("unknown host"))
	}
}

// asmFXDocSentinel marks every inert value of the declared document the fixture serves (#464); it carries the fixture
// prefix, so asmFXSweep covers it.
const asmFXDocSentinel = "FXSENT-DOC-3c90d2"

// asmFXDeclaredDoc is the declared API document api.* serves at /openapi.json (#464). Its routes are never served and
// must never be requested: GET /v1/declared/{itemId} and POST /v1/declared-admin. Version 2 retypes the response field
// code (integer to string). The sentinel sits only in inert places (description, servers, example, default).
func asmFXDeclaredDoc(version int32) []byte {
	code := "integer"
	if version == 2 {
		code = "string"
	}
	return []byte(`{"openapi":"3.1.0",
 "info":{"title":"fx-declared","version":"` + strconv.Itoa(int(version)) + `","description":"` + asmFXDocSentinel + `"},
 "servers":[{"url":"http://` + asmFXHost("api") + `/?k=` + asmFXDocSentinel + `"}],
 "paths":{
  "/v1/declared/{itemId}":{"get":{"description":"` + asmFXDocSentinel + `",
   "parameters":[{"name":"itemId","in":"path","required":true,"schema":{"type":"integer","example":"` + asmFXDocSentinel + `"}}],
   "responses":{"200":{"description":"ok","content":{"application/json":{"schema":{"type":"object","properties":{
    "code":{"type":"` + code + `","default":"` + asmFXDocSentinel + `"}}}}}}}}},
  "/v1/declared-admin":{"post":{"responses":{"204":{"description":"done"}}}}}}`)
}

// serveDoc answers the approved declared-metadata paths (#462) while docs is on: on api.*, /openapi.json is the
// declared document, /swagger.json redirects out of scope and /v3/api-docs is malformed; on big.*, /openapi.json is
// larger than the import's 2 MiB cap. Everything else is left to ServeHTTP (false).
func (a *asmFXApp) serveDoc(rw http.ResponseWriter, host, path string) bool {
	v := a.docs.Load()
	if v == 0 {
		return false
	}
	const js = "application/json"
	switch {
	case host == asmFXHost("api") && path == "/openapi.json":
		a.write(rw, 200, js, asmFXDeclaredDoc(v))
	case host == asmFXHost("api") && path == "/swagger.json":
		rw.Header().Set("Location", "http://"+asmFXHost("out")+"/swagger.json")
		a.write(rw, http.StatusFound, "text/html; charset=utf-8", []byte("moved"))
	case host == asmFXHost("api") && path == "/v3/api-docs":
		a.write(rw, 200, js, []byte(`{"openapi":"3.1.0","paths":{"/v1/broken":`))
	case host == asmFXHost("big") && path == "/openapi.json":
		body := make([]byte, 0, 2<<20+64)
		body = append(body, `{"openapi":"3.1.0","info":{"title":"big","version":"1","description":"`...)
		for len(body) < 2<<20+16 {
			body = append(body, 'x')
		}
		a.write(rw, 200, js, append(body, `"},"paths":{}}`...))
	default:
		return false
	}
	return true
}

// asmFXResult is one tool call of a scripted run.
type asmFXResult struct {
	Tool, Args, Text string
	Refused          bool
}

// asmFXFixture is the run fixture (asm_run_test.go) wired to the synthetic application.
type asmFXFixture struct {
	*asmFixture
	nf     *asmNetFix
	app    *asmFXApp
	denied *asmFXApp
	scope  []string // sensitive paths of the scope document, by index
}

func newASMFXFixture(t *testing.T) *asmFXFixture {
	t.Helper()
	scopeDoc := asmFXTestdata(t, "scope.json")
	f := newRunFixture(t, func(in *db.ASMScheduleInput) {
		in.Scope = json.RawMessage(scopeDoc)
		in.Limits = json.RawMessage(`{"user_agent":"` + asmActiveUA + `","top_ports":5}`)
	})
	// The acceptance rows of #314 evidenced here are about the model's own scripted calls: their exact requests,
	// operations and revisions per run. The run's deterministic stages (#392) would add their own probes of the same
	// tools first, so these runs leave them out; the stages are covered by asm_pipeline_test.go, asm_discovery_det_test.go
	// and asm_fingerprint_test.go.
	f.modelOnly()
	pg := f.s.m.pg
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM assets WHERE domain LIKE $1`, "%"+asmFXDomain) })
	var sc struct {
		SensitivePaths []string `json:"sensitive_paths"`
	}
	if err := json.Unmarshal(scopeDoc, &sc); err != nil {
		t.Fatal(err)
	}
	x := &asmFXFixture{asmFixture: f, nf: &asmNetFix{routes: map[string]string{}}, app: newASMFXApp(t, "app"), denied: newASMFXApp(t, "denied"), scope: sc.SensitivePaths}
	f.look.ct = []string{asmFXHost("api"), asmFXHost("big"), asmFXHost("map")}
	f.res.mu.Lock()
	for n, ips := range asmFXNames {
		f.res.names[n] = ips
	}
	f.res.mu.Unlock()
	plain, secure := httptest.NewServer(x.app), httptest.NewTLSServer(x.app)
	dPlain, dSecure := httptest.NewServer(x.denied), httptest.NewTLSServer(x.denied)
	t.Cleanup(func() { plain.Close(); secure.Close(); dPlain.Close(); dSecure.Close() })
	for _, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.15", "192.0.2.16"} {
		x.nf.route(ip+":80", plain)
		x.nf.route(ip+":443", secure)
	}
	x.nf.route("192.0.2.10:8080", plain)
	for _, ip := range asmFXDeniedAddrs {
		x.nf.route(ip+":80", dPlain)
		x.nf.route(ip+":443", dSecure)
	}
	rt := f.s.asmRT()
	rt.dial = x.nf.dial
	rt.connectTimeout = time.Second
	rt.bannerTimeout = 300 * time.Millisecond
	return x
}

// index returns the position of a sensitive path in the scope document (asm_path_check takes an index).
func (x *asmFXFixture) index(path string) int {
	x.t.Helper()
	i := slices.Index(x.scope, path)
	if i < 0 {
		x.t.Fatalf("%s is not a sensitive path of the scope", path)
	}
	return i
}

// pathCheck is the asm_path_check call of one sensitive path on one fixture host.
func (x *asmFXFixture) pathCheck(label, path string) [2]string {
	return [2]string{"asm_path_check", fmt.Sprintf(`{"host":%q,"scheme":"http","index":%d}`, asmFXHost(label), x.index(path))}
}

// fingerprint is the asm_http_fingerprint call of one fixture host.
func asmFXFingerprint(label, scheme string, port int) [2]string {
	if port == 0 {
		return [2]string{"asm_http_fingerprint", fmt.Sprintf(`{"host":%q,"scheme":%q}`, asmFXHost(label), scheme)}
	}
	return [2]string{"asm_http_fingerprint", fmt.Sprintf(`{"host":%q,"scheme":%q,"port":%d}`, asmFXHost(label), scheme, port)}
}

func asmFXRecord(label string) [2]string {
	return [2]string{"asm_record_asset", fmt.Sprintf(`{"host":%q}`, asmFXHost(label))}
}

// script drives the next run through calls; a refusal is recorded and the run goes on. end is what the driver returns
// after the calls (nil after asm_finish_run, or an error such as context.Canceled for an interrupted run).
func (x *asmFXFixture) script(finish bool, end error, calls ...[2]string) *[]asmFXResult {
	out := &[]asmFXResult{}
	var mu sync.Mutex
	x.drive(func(ctx context.Context, _ *db.Conversation) error {
		var all [][2]string
		if finish { // a discovery step makes the run eligible to complete (asmDiscoveryGate)
			all = append(all, [2]string{"asm_ct_lookup", fmt.Sprintf(`{"domain":%q}`, asmFXDomain)})
		}
		all = append(all, calls...)
		if finish {
			all = append(all, [2]string{"asm_finish_run", `{"summary":"fixture scan"}`})
		}
		for _, c := range all {
			text, refused := x.tool(ctx, c[0], c[1])
			mu.Lock()
			*out = append(*out, asmFXResult{Tool: c[0], Args: c[1], Text: text, Refused: refused})
			mu.Unlock()
		}
		return end
	})
	return out
}

// scan runs one complete scripted run and returns it with the results of its calls.
func (x *asmFXFixture) scan(calls ...[2]string) (*db.ASMRun, []asmFXResult) {
	x.t.Helper()
	res := x.script(true, nil, calls...)
	run := x.mustRun(ASMRunRequest{})
	x.noSentinelInResults(*res)
	return run, *res
}

// noSentinelInResults fails when a tool result (what the model would see and production stores in the conversation)
// carries a fixture secret; the scripted driver stores no conversation, so the database sweep cannot see these.
func (x *asmFXFixture) noSentinelInResults(res []asmFXResult) {
	x.t.Helper()
	for _, r := range res {
		if strings.Contains(strings.ToLower(r.Text), strings.ToLower(asmFXSentinel)) || strings.Contains(r.Text, asmFXMapKeyPfx) {
			x.t.Errorf("a tool result carries a fixture secret: %s %s -> %s", r.Tool, r.Args, r.Text)
		}
	}
}

// interrupted runs the calls, then the driver fails with context.Canceled before asm_finish_run.
func (x *asmFXFixture) interrupted(calls ...[2]string) (*db.ASMRun, []asmFXResult) {
	x.t.Helper()
	res := x.script(false, context.Canceled, calls...)
	run := x.mustRun(ASMRunRequest{})
	x.noSentinelInResults(*res)
	return run, *res
}

// advance moves the fake clock (by minutes only: the run window of the fixture is 01:00-05:00).
func (x *asmFXFixture) advance(d time.Duration) { x.clock.set(x.clock.Now().Add(d)) }

// assertOnlyInScope fails when any dial left the allowed fixture addresses, when the denied listeners saw any request,
// or when the application saw a path that is neither a fixed tool path nor a configured sensitive path.
func (x *asmFXFixture) assertOnlyInScope(t *testing.T) {
	t.Helper()
	for _, d := range x.nf.addrs() {
		for _, bad := range asmFXDeniedAddrs {
			if strings.HasPrefix(d, bad+":") {
				t.Errorf("an out-of-scope or excluded address was dialled: %s", d)
			}
		}
		if !strings.HasPrefix(d, "192.0.2.") {
			t.Errorf("a non-fixture address was dialled: %s", d)
		}
	}
	if r := x.denied.requests(); len(r) != 0 {
		t.Errorf("the denied listener received %d requests: %+v", len(r), r)
	}
	allowed := append(slices.Clone(asmFXFixedPaths), x.scope...)
	for _, r := range x.app.requests() {
		if r.Method != http.MethodGet || !slices.Contains(allowed, r.Path) {
			t.Errorf("request outside the approved operations: %+v", r)
		}
		if strings.HasSuffix(r.Host, asmFXHost("out")) || r.Host == asmFXHost("excluded") || r.Host == asmFXHost("hidden") {
			t.Errorf("request to a denied host: %+v", r)
		}
	}
}

// asmFXSweep searches every public table (as JSON text, and bytea as hex) and every artifact of the schedule's runs
// for each needle, case-insensitively, and returns where each one was found.
func asmFXSweep(t *testing.T, f *asmFixture, needles ...string) []string {
	t.Helper()
	pg := f.s.m.pg
	rows, err := pg.Query(`SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		tables = append(tables, n)
	}
	rows.Close()
	if len(tables) == 0 {
		t.Fatal("no table to sweep")
	}
	var hits []string
	for _, tbl := range tables {
		// The row text is lowered; a bytea column appears as lower-case hex, so the hex of the needle in both cases is
		// searched as well.
		q := `SELECT count(*) FROM "` + strings.ReplaceAll(tbl, `"`, `""`) + `" t WHERE strpos(lower(row_to_json(t)::text), $1) > 0` +
			` OR strpos(lower(row_to_json(t)::text), $2) > 0 OR strpos(lower(row_to_json(t)::text), $3) > 0`
		for _, n := range needles {
			var c int
			if err := pg.QueryRow(q, strings.ToLower(n), hex.EncodeToString([]byte(n)), hex.EncodeToString([]byte(strings.ToLower(n)))).Scan(&c); err != nil {
				t.Fatalf("sweep %s: %v", tbl, err)
			}
			if c > 0 {
				hits = append(hits, fmt.Sprintf("table %s: %d rows contain %q", tbl, c, n))
			}
		}
	}
	runs, err := pg.ListASMRuns(context.Background(), f.sched.ID, 500)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range runs {
		for _, name := range db.ASMArtifactNames {
			a, err := pg.GetASMRunArtifact(context.Background(), r.ID, name)
			if errors.Is(err, db.ErrASMNotFound) {
				continue
			}
			if err != nil {
				t.Fatalf("artifact %s of run %d: %v", name, r.ID, err)
			}
			for _, n := range needles {
				if strings.Contains(strings.ToLower(string(a.Content)), strings.ToLower(n)) {
					hits = append(hits, fmt.Sprintf("run %d artifact %s contains %q", r.ID, name, n))
				}
			}
		}
	}
	return hits
}

// asmFXTableDump is every row of every asm_api_* table of the schedule as sorted JSON text, for before/after equality.
func asmFXTableDump(t *testing.T, f *asmFixture) string {
	t.Helper()
	pg := f.s.m.pg
	rows, err := pg.Query(`SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_name LIKE 'asm\_api\_%' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		tables = append(tables, n)
	}
	rows.Close()
	if len(tables) < 6 {
		t.Fatalf("API inventory tables: %v", tables)
	}
	var out []string
	for _, tbl := range tables {
		r, err := pg.Query(`SELECT row_to_json(t)::text FROM "`+tbl+`" t WHERE schedule_id=$1`, f.sched.ID)
		if err != nil {
			t.Fatal(err)
		}
		for r.Next() {
			var s string
			if err := r.Scan(&s); err != nil {
				r.Close()
				t.Fatal(err)
			}
			out = append(out, tbl+" "+s)
		}
		r.Close()
	}
	slices.Sort(out)
	return strings.Join(out, "\n")
}

// ---- the fixture itself -----------------------------------------------------------------------------------------

// The fixture is what it claims: synthetic names only, secrets carry the sweep prefix, the large body exceeds the read
// cap, the map exceeds the child limit, and an unknown address is refused and recorded without any network.
func TestASMFixtureIsSyntheticAndRecorded(t *testing.T) {
	x := newASMFXFixture(t)
	for n, ips := range asmFXNames {
		if !strings.HasSuffix(n, ".example.test") {
			t.Errorf("non-synthetic name %s", n)
		}
		for _, ip := range ips {
			if !strings.HasPrefix(ip, "192.0.2.") {
				t.Errorf("non-documentation address %s", ip)
			}
		}
	}
	for _, s := range []string{asmFXHdrSecret, asmFXCookie, asmFXAuthRealm, asmFXQuery, asmFXBigValue} {
		if !strings.HasPrefix(s, asmFXSentinel) {
			t.Errorf("sentinel %s lacks the sweep prefix", s)
		}
	}
	if !strings.Contains(string(x.app.bodies["root.json"]), asmFXSentinel) {
		t.Error("root.json carries no sentinel")
	}
	if len(x.app.bigBody) <= asmBodyForTitle {
		t.Errorf("large body %d bytes is not above the read cap", len(x.app.bigBody))
	}
	if strings.Count(string(x.app.mapBody), asmFXMapKeyPfx) <= asmAPIMaxChildren {
		t.Error("the map-keyed object does not exceed the child limit")
	}
	if _, err := x.nf.dial(context.Background(), "tcp", "192.0.2.77:80"); err == nil {
		t.Fatal("an unrouted address was dialled")
	}
	if got := x.nf.addrs(); len(got) != 1 || got[0] != "192.0.2.77:80" {
		t.Fatalf("dial recorder %v", got)
	}
}
