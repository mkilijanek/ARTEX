package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
)

// GHSA-rp7j (part B, #842): the web-search Test button takes the proxy from the
// request. Saved search keys (Brave/Tavily) are only sent through the saved
// web-search proxy; the deepseek backend uses the active LLM profile and only
// that profile's own proxy; a proxy typed into the form is validated, must not
// point at loopback, private, link-local, metadata or ARTEX control-plane
// addresses, and is dialled at the address that was checked. Failures carry a
// fixed code and message, never the probe's error text or the submitted proxy.

// countingProxy is a loopback forward proxy that refuses every request (so no
// traffic leaves the host) and counts how often it was reached. A hit means the
// search request, carrying whatever key it was given, was routed through it.
func countingProxy(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &hits
}

func webSearchTest(t *testing.T, s *Server, body map[string]any) map[string]any {
	t.Helper()
	return postJSON(t, s.testWebSearch, "/api/settings/web-search/test", body)
}

func wsCode(resp map[string]any) string {
	c, _ := resp["code"].(string)
	return c
}

// probeRecorder replaces the probe for one test and records the config it got,
// so allowed routes are checked without any network traffic.
type probeRecorder struct {
	mu   sync.Mutex
	cfgs []actool.WebSearchConfig
}

func recordProbe(t *testing.T) *probeRecorder {
	t.Helper()
	rec := &probeRecorder{}
	prev := webSearchProbe
	webSearchProbe = func(_ context.Context, cfg actool.WebSearchConfig, _ string, _ int) ([]actool.SearchResult, error) {
		rec.mu.Lock()
		rec.cfgs = append(rec.cfgs, cfg)
		rec.mu.Unlock()
		return nil, errors.New("recorded")
	}
	t.Cleanup(func() { webSearchProbe = prev })
	return rec
}

func (r *probeRecorder) calls() []actool.WebSearchConfig {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]actool.WebSearchConfig(nil), r.cfgs...)
}

// fakeResolve maps names to addresses for typed-proxy checks; unknown names fail.
func fakeResolve(t *testing.T, names map[string][]string) {
	t.Helper()
	prev := webSearchProxyLookup
	webSearchProxyLookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range names[host] {
			out = append(out, netip.MustParseAddr(a))
		}
		if len(out) == 0 {
			return nil, errors.New("no such host")
		}
		return out, nil
	}
	t.Cleanup(func() { webSearchProxyLookup = prev })
}

// Regression: a stored key must not follow a proxy typed into the test form.
func TestWebSearchTestStoredKeyNotSentThroughRequestProxy(t *testing.T) {
	saved, savedHits := countingProxy(t)
	other, otherHits := countingProxy(t)
	for _, backend := range []string{"brave-free", "tavily"} {
		t.Run(backend, func(t *testing.T) {
			savedHits.Store(0)
			otherHits.Store(0)
			s := &Server{m: &Manager{webSearchBackend: backend, braveKey: "stored-brave-fixture", tavilyKey: "stored-tavily-fixture", webSearchProxy: saved}, dbCaptured: true}
			resp := webSearchTest(t, s, map[string]any{"web_search_proxy": other})
			if otherHits.Load() != 0 || savedHits.Load() != 0 || resp["ok"] != false || wsCode(resp) != "key_withheld" {
				t.Fatalf("stored key routed through a request proxy: other=%d saved=%d resp=%v", otherHits.Load(), savedHits.Load(), resp)
			}
		})
	}
}

// Bypass class: any request proxy that differs from the saved one, even if it
// points at the same listener, does not get the stored key.
func TestWebSearchTestRouteVariantsWithheld(t *testing.T) {
	saved, savedHits := countingProxy(t)
	host := strings.TrimPrefix(saved, "http://")
	variants := []string{
		"HTTP://" + host,
		saved + "/",
		"http://user:pass@" + host,
		"socks5://" + host,
		"https://" + host,
		"http://localhost:" + strings.Split(host, ":")[1],
	}
	for _, v := range variants {
		t.Run(v, func(t *testing.T) {
			savedHits.Store(0)
			s := &Server{m: &Manager{webSearchBackend: "brave-free", braveKey: "stored-brave-fixture", webSearchProxy: saved}, dbCaptured: true}
			resp := webSearchTest(t, s, map[string]any{"web_search_proxy": v})
			if savedHits.Load() != 0 || resp["ok"] != false || wsCode(resp) != "key_withheld" {
				t.Fatalf("stored key sent through variant %q: hits=%d resp=%v", v, savedHits.Load(), resp)
			}
		})
	}
}

// Empty request proxy ("test direct") differs from a saved proxy, too. Not part
// of the pre-fix run: unfixed code would send this request off the host.
func TestWebSearchTestDirectRouteWithheld(t *testing.T) {
	saved, savedHits := countingProxy(t)
	s := &Server{m: &Manager{webSearchBackend: "tavily", tavilyKey: "stored-tavily-fixture", webSearchProxy: saved}, dbCaptured: true}
	resp := webSearchTest(t, s, map[string]any{"web_search_proxy": ""})
	if resp["ok"] != false || savedHits.Load() != 0 || wsCode(resp) != "key_withheld" {
		t.Fatalf("stored key used on the direct route while a proxy is saved: %v", resp)
	}
}

// A malformed request proxy is refused before any connection, for every
// backend, and the submitted value is not echoed. Not in the pre-fix run.
func TestWebSearchTestRejectsInvalidProxy(t *testing.T) {
	rec := recordProbe(t)
	for _, p := range []string{"ftp://127.0.0.1:1", "127.0.0.1:3128", "http://", "socks4://127.0.0.1:1", "javascript:alert(1)", "//127.0.0.1:3128", "http://user:pass@", "http://u:secret-marker@"} {
		for _, backend := range []string{"ddgs", "brave-free", "tavily"} {
			s := &Server{m: &Manager{webSearchBackend: backend, braveKey: "stored-brave-fixture", tavilyKey: "stored-tavily-fixture"}, dbCaptured: true}
			resp := webSearchTest(t, s, map[string]any{"web_search_proxy": p, "brave_search_api_key": "typed-fixture", "tavily_search_api_key": "typed-fixture"})
			msg, _ := resp["error"].(string)
			// The message is the fixed text, whatever was submitted.
			if resp["ok"] != false || wsCode(resp) != "invalid_proxy" || msg != ErrInvalidWebSearchProxy.Error() {
				t.Errorf("%s via %q: want invalid_proxy without the value, got %v", backend, p, resp)
			}
		}
	}
	if n := len(rec.calls()); n != 0 {
		t.Fatalf("probe ran %d times for invalid proxies", n)
	}
}

// Typed (unsaved) proxies on loopback are refused before any connection; the
// loopback listener is never reached. Safe for the pre-fix run (loopback only).
func TestWebSearchTestTypedLoopbackProxyRefused(t *testing.T) {
	srv, srvHits := countingProxy(t)
	port := srv[strings.LastIndex(srv, ":")+1:]
	for _, typed := range []string{
		srv,
		"http://localhost:" + port,
		"http://[::ffff:127.0.0.1]:" + port,
		"socks5://127.0.0.1:" + port,
		"http://127.0.0.2:" + port,
		"http://0.0.0.0:" + port,
	} {
		for _, body := range []map[string]any{
			{"web_search_backend": "ddgs"},
			{"web_search_backend": "brave-free", "brave_search_api_key": "typed-fixture"},
		} {
			body["web_search_proxy"] = typed
			s := &Server{m: &Manager{webSearchBackend: "ddgs"}, dbCaptured: true}
			resp := webSearchTest(t, s, body)
			if resp["ok"] != false || wsCode(resp) != "proxy_refused" {
				t.Errorf("typed loopback proxy %q (%v): want proxy_refused, got %v", typed, body["web_search_backend"], resp)
			}
		}
	}
	if srvHits.Load() != 0 {
		t.Fatalf("loopback proxy reached %d times", srvHits.Load())
	}
}

// Typed proxies that resolve to internal destinations are refused; the probe is
// never called. Names resolve through the test resolver only.
func TestWebSearchTestTypedProxyGuard(t *testing.T) {
	rec := recordProbe(t)
	fakeResolve(t, map[string][]string{
		"metadata.example":     {"169.254.169.254"},
		"rebind.example":       {"203.0.113.7", "127.0.0.1"},
		"artex-runner":         {"172.18.0.5"},
		"ula.example":          {"fd00::5"},
		"cgnat.example":        {"100.64.1.2"},
		"public.example":       {"203.0.113.7"},
		"mapped.example":       {"::ffff:10.0.0.1"},
		"nat64.example":        {"64:ff9b::a9fe:a9fe"},
		"azure-wire.example":   {"168.63.129.16"},
		"alibaba-meta.example": {"100.100.100.200"},
	})
	refused := []string{
		"http://169.254.169.254:80",
		"http://metadata.example:80",
		"http://rebind.example:3128",
		"http://artex-runner:8789",
		"http://10.0.0.1:3128",
		"http://192.168.1.1:3128",
		"http://172.16.0.1:3128",
		"http://[fd00::1]:3128",
		"http://ula.example:3128",
		"http://cgnat.example:3128",
		"http://mapped.example:3128",
		"http://nat64.example:80",
		"http://azure-wire.example:80",
		"http://alibaba-meta.example:80",
		"http://[fe80::1]:3128",
		"http://224.0.0.1:3128",
		"http://unresolvable.example:3128",
		"https://10.0.0.1:443",
		"socks5://192.168.0.1:1080",
	}
	for _, typed := range refused {
		s := &Server{m: &Manager{webSearchBackend: "ddgs"}, dbCaptured: true}
		resp := webSearchTest(t, s, map[string]any{"web_search_proxy": typed})
		if resp["ok"] != false || wsCode(resp) != "proxy_refused" {
			t.Errorf("typed proxy %q: want proxy_refused, got %v", typed, resp)
		}
		if msg, _ := resp["error"].(string); strings.Contains(msg, typed) {
			t.Errorf("typed proxy %q echoed: %q", typed, msg)
		}
	}
	// ARTEX's own database endpoint on a public address is a control-plane address.
	s := &Server{m: &Manager{webSearchBackend: "ddgs"}, dbCaptured: true, dbEndpoints: []agent.DBEndpoint{{Host: "203.0.113.50", Port: 5432}}}
	if resp := webSearchTest(t, s, map[string]any{"web_search_proxy": "http://203.0.113.50:5432"}); wsCode(resp) != "proxy_refused" {
		t.Errorf("database endpoint as proxy: %v", resp)
	}
	// Without the captured control-plane list the guard fails closed.
	s = &Server{m: &Manager{webSearchBackend: "ddgs"}}
	if resp := webSearchTest(t, s, map[string]any{"web_search_proxy": "http://public.example:3128"}); wsCode(resp) != "proxy_refused" {
		t.Errorf("uncaptured control plane: %v", resp)
	}
	if n := len(rec.calls()); n != 0 {
		t.Fatalf("probe ran %d times for refused proxies", n)
	}
}

// Legitimate uses: a typed key or a keyless backend through a public typed proxy
// (dialled at the checked address for http/socks5; https keeps its name, so TLS
// verifies it), and the saved route with the saved keys.
func TestWebSearchTestAllowedRoutes(t *testing.T) {
	rec := recordProbe(t)
	fakeResolve(t, map[string][]string{"public.example": {"203.0.113.7"}, "v6.example": {"2001:db8::7"}})
	saved := "http://saved-proxy.example:3128"
	for _, tc := range []struct {
		name                            string
		body                            map[string]any
		backend, stored                 string
		wantProxy, wantBrave, wantTavly string
	}{
		{"saved route saved brave key", map[string]any{"web_search_proxy": saved}, "brave-free", saved, saved, "stored-brave-fixture", ""},
		{"saved route padded", map[string]any{"web_search_proxy": "  " + saved + " "}, "tavily", saved, saved, "", "stored-tavily-fixture"},
		{"typed brave key public proxy pinned", map[string]any{"web_search_proxy": "http://public.example:3128", "brave_search_api_key": "typed-fixture"}, "brave-free", saved, "http://203.0.113.7:3128", "typed-fixture", ""},
		{"typed tavily key userinfo kept", map[string]any{"web_search_proxy": "http://u:p@public.example:3128", "tavily_search_api_key": "typed-fixture"}, "tavily", saved, "http://u:p@203.0.113.7:3128", "", "typed-fixture"},
		{"keyless ddgs socks5 pinned", map[string]any{"web_search_proxy": "socks5://public.example"}, "ddgs", saved, "socks5://203.0.113.7:1080", "", ""},
		{"keyless ddgs v6 pinned", map[string]any{"web_search_proxy": "http://v6.example:8080"}, "ddgs", saved, "http://[2001:db8::7]:8080", "", ""},
		{"https proxy keeps its name", map[string]any{"web_search_proxy": "https://public.example:8443"}, "ddgs", saved, "https://public.example:8443", "", ""},
		{"public literal", map[string]any{"web_search_proxy": "http://203.0.113.9:3128"}, "ddgs", saved, "http://203.0.113.9:3128", "", ""},
		{"direct without saved proxy", map[string]any{"web_search_proxy": ""}, "ddgs", "", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(rec.calls())
			m := &Manager{webSearchBackend: tc.backend, braveKey: "stored-brave-fixture", tavilyKey: "stored-tavily-fixture", webSearchProxy: tc.stored}
			s := &Server{m: m, dbCaptured: true}
			resp := webSearchTest(t, s, tc.body)
			calls := rec.calls()
			if len(calls) != before+1 {
				t.Fatalf("probe not called once: %v", resp)
			}
			c := calls[len(calls)-1]
			if c.Proxy != tc.wantProxy {
				t.Fatalf("proxy %q, want %q", c.Proxy, tc.wantProxy)
			}
			if tc.backend == "brave-free" && c.BraveAPIKey != tc.wantBrave {
				t.Fatalf("brave key %q, want %q", c.BraveAPIKey, tc.wantBrave)
			}
			if tc.backend == "tavily" && c.TavilyAPIKey != tc.wantTavly {
				t.Fatalf("tavily key %q, want %q", c.TavilyAPIKey, tc.wantTavly)
			}
			if resp["ok"] != false || wsCode(resp) == "" {
				t.Fatalf("probe failure not classified: %v", resp)
			}
		})
	}
}

// The probe's own error text (which may echo a proxy response or URL) never
// reaches the response; only a fixed code and message do.
func TestWebSearchTestErrorsAreNotReflected(t *testing.T) {
	const marker = "reflect-marker-9f3c"
	px := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("HTTP/1.1 403 " + marker + "\r\nContent-Length: 0\r\n\r\n"))
	}))
	t.Cleanup(px.Close)
	saved := "http://user:pw-" + marker + "@" + strings.TrimPrefix(px.URL, "http://")
	s := &Server{m: &Manager{webSearchBackend: "brave-free", braveKey: "stored-brave-fixture", webSearchProxy: saved}, dbCaptured: true}
	resp := webSearchTest(t, s, map[string]any{"web_search_proxy": saved})
	msg, _ := resp["error"].(string)
	if resp["ok"] != false || strings.Contains(msg, marker) || strings.Contains(msg, "127.0.0.1") || strings.Contains(msg, "api.search.brave.com") {
		t.Fatalf("probe error reflected: %v", resp)
	}
	if wsCode(resp) == "" {
		t.Fatalf("no fixed error code: %v", resp)
	}
	// The backend field only echoes known backend names.
	resp = webSearchTest(t, s, map[string]any{"web_search_backend": "<" + marker + ">", "web_search_proxy": saved})
	if b, _ := resp["backend"].(string); strings.Contains(b, marker) {
		t.Fatalf("backend echoed: %v", resp)
	}
}

// Saving the web-search proxy validates it and fails closed; nothing is stored.
func TestSetWebSearchRejectsInvalidProxy(t *testing.T) {
	for _, p := range []string{"127.0.0.1:3128", "ftp://x:1", "http://", "socks4://h:1"} {
		m := &Manager{} // nil pg: a value that is not refused first would panic on persistence
		var err error
		func() {
			defer func() {
				if r := recover(); r != nil {
					err = errors.New("persisted before validation")
				}
			}()
			err = m.SetWebSearch(true, "ddgs", nil, nil, &p)
		}()
		if !errors.Is(err, ErrInvalidWebSearchProxy) {
			t.Errorf("SetWebSearch(%q) = %v, want ErrInvalidWebSearchProxy", p, err)
		}
		if m.webSearchProxy != "" || m.webSearchOn {
			t.Errorf("SetWebSearch(%q) applied state", p)
		}
	}
}

// Upgrade/restore compatibility: a proxy value stored by an earlier version that
// does not parse disables web search instead of silently going direct.
func TestWebSearchOptsInvalidStoredProxyDisables(t *testing.T) {
	for _, p := range []string{"127.0.0.1:3128", "proxy.example:8080", "ftp://x:1"} {
		m := &Manager{webSearchOn: true, webSearchBackend: "ddgs", webSearchProxy: p}
		if o := m.WebSearchOpts(); o.Enabled {
			t.Errorf("stored proxy %q: web search stays enabled (proxy %q)", p, o.Proxy)
		}
	}
	for _, p := range []string{"", "http://proxy.example:8080", "socks5://127.0.0.1:1080"} {
		m := &Manager{webSearchOn: true, webSearchBackend: "ddgs", webSearchProxy: p}
		if o := m.WebSearchOpts(); !o.Enabled || o.Proxy != p {
			t.Errorf("valid stored proxy %q: %+v", p, o)
		}
	}
}

func deepSeekProfile(t *testing.T, proxy string) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("requires isolated PostgreSQL")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	previous, err := pg.ActiveProfile()
	if err != nil {
		t.Fatal(err)
	}
	id, err := pg.SaveProfile(&db.LLMProfile{Name: t.Name(), Format: "anthropic", Model: "fixture", BaseURL: "https://deepseek.invalid/anthropic", APIKey: "profile-fixture-key", Proxy: proxy})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if previous != nil {
			_ = pg.SetActiveProfile(previous.ID)
		}
		_, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)
	})
	if err := pg.SetActiveProfile(id); err != nil {
		t.Fatal(err)
	}
	return pg
}

// deepseek uses the active profile key only on that profile's own proxy: never
// through the web-search proxy and never through a proxy typed into the form.
func TestWebSearchTestDeepSeekUsesProfileRoute(t *testing.T) {
	profProxy, profHits := countingProxy(t)
	wsProxy, wsHits := countingProxy(t)
	other, otherHits := countingProxy(t)
	pg := deepSeekProfile(t, profProxy)
	s := &Server{m: &Manager{pg: pg, webSearchBackend: deepSeekWebSearchBackend, webSearchProxy: wsProxy}, dbCaptured: true}
	for _, reqProxy := range []string{other, wsProxy, "", profProxy} {
		profHits.Store(0)
		wsHits.Store(0)
		otherHits.Store(0)
		resp := webSearchTest(t, s, map[string]any{"web_search_proxy": reqProxy})
		if wsHits.Load() != 0 || otherHits.Load() != 0 || profHits.Load() == 0 {
			t.Fatalf("request proxy %q: profile=%d web-search=%d other=%d resp=%v", reqProxy, profHits.Load(), wsHits.Load(), otherHits.Load(), resp)
		}
	}
}

// At runtime the deepseek backend also uses the profile's own proxy.
func TestWebSearchOptsDeepSeekUsesProfileProxy(t *testing.T) {
	pg := deepSeekProfile(t, "http://profile-proxy.example:3128")
	m := &Manager{pg: pg, webSearchOn: true, webSearchBackend: deepSeekWebSearchBackend, webSearchProxy: "http://web-search-proxy.example:3128"}
	o := m.WebSearchOpts()
	if o.Proxy != "http://profile-proxy.example:3128" || o.DeepSeekAPIKey != "profile-fixture-key" {
		t.Fatalf("deepseek runtime route: proxy=%q", o.Proxy)
	}
}

// Concurrent tests while the saved proxy changes: a proxy that is never saved
// never receives a stored key, whatever the interleaving (run with -race).
func TestWebSearchTestConcurrentRouteChanges(t *testing.T) {
	a, _ := countingProxy(t)
	b, _ := countingProxy(t)
	never, neverHits := countingProxy(t)
	m := &Manager{webSearchBackend: "brave-free", braveKey: "stored-brave-fixture", webSearchProxy: a}
	s := &Server{m: m, dbCaptured: true}
	stop := make(chan struct{})
	var flip sync.WaitGroup
	flip.Add(1)
	go func() {
		defer flip.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			p := a
			if i%2 == 1 {
				p = b
			}
			m.mu.Lock()
			m.webSearchProxy = p
			m.mu.Unlock()
		}
	}()
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			reqProxy := []string{a, b, never}[i%3]
			if resp := webSearchTest(t, s, map[string]any{"web_search_proxy": reqProxy}); resp == nil {
				t.Errorf("request %d: empty response", i)
			}
		}(i)
	}
	wg.Wait()
	close(stop)
	flip.Wait()
	if n := neverHits.Load(); n != 0 {
		t.Fatalf("stored key routed through a never-saved proxy %d times", n)
	}
}
