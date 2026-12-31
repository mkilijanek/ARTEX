package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// GHSA-rp7j (part B, #842): the web-search Test button takes the proxy from the
// request. A saved search key (Brave/Tavily) or the active LLM profile key
// (deepseek backend) is only sent through the proxy it was saved with; a request
// proxy is validated like the global proxy before any connection is made.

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

// Regression: a stored key must not follow a proxy typed into the test form.
func TestWebSearchTestStoredKeyNotSentThroughRequestProxy(t *testing.T) {
	saved, savedHits := countingProxy(t)
	other, otherHits := countingProxy(t)
	for _, backend := range []string{"brave-free", "tavily"} {
		t.Run(backend, func(t *testing.T) {
			savedHits.Store(0)
			otherHits.Store(0)
			s := &Server{m: &Manager{webSearchBackend: backend, braveKey: "stored-brave-fixture", tavilyKey: "stored-tavily-fixture", webSearchProxy: saved}}
			resp := webSearchTest(t, s, map[string]any{"web_search_proxy": other})
			if otherHits.Load() != 0 || savedHits.Load() != 0 || resp["ok"] != false {
				t.Fatalf("stored key routed through a request proxy: other=%d saved=%d resp=%v", otherHits.Load(), savedHits.Load(), resp)
			}
			if msg, _ := resp["error"].(string); !strings.Contains(msg, "saved key") {
				t.Fatalf("withheld key not explained: %v", resp)
			}
		})
	}
}

// The deepseek backend borrows the active LLM profile key; a request proxy that is
// not the saved web-search proxy must be refused before the profile is read.
func TestWebSearchTestDeepSeekProfileKeyNotSentThroughRequestProxy(t *testing.T) {
	saved, savedHits := countingProxy(t)
	other, otherHits := countingProxy(t)
	// pg is nil on purpose: reading the profile on this path would panic.
	s := &Server{m: &Manager{webSearchBackend: deepSeekWebSearchBackend, webSearchProxy: saved}}
	var resp map[string]any
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("profile credentials resolved for a request proxy: %v", r)
			}
		}()
		resp = webSearchTest(t, s, map[string]any{"web_search_proxy": other})
	}()
	if otherHits.Load() != 0 || savedHits.Load() != 0 || resp["ok"] != false {
		t.Fatalf("profile key routed through a request proxy: other=%d saved=%d resp=%v", otherHits.Load(), savedHits.Load(), resp)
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
			s := &Server{m: &Manager{webSearchBackend: "brave-free", braveKey: "stored-brave-fixture", webSearchProxy: saved}}
			resp := webSearchTest(t, s, map[string]any{"web_search_proxy": v})
			msg, _ := resp["error"].(string)
			if savedHits.Load() != 0 || resp["ok"] != false || !strings.Contains(msg, "saved key") {
				t.Fatalf("stored key sent through variant %q: hits=%d resp=%v", v, savedHits.Load(), resp)
			}
		})
	}
}

// Empty request proxy ("test direct") differs from a saved proxy, too. Not part
// of the pre-fix run: unfixed code would send this request off the host.
func TestWebSearchTestDirectRouteWithheld(t *testing.T) {
	saved, savedHits := countingProxy(t)
	s := &Server{m: &Manager{webSearchBackend: "tavily", tavilyKey: "stored-tavily-fixture", webSearchProxy: saved}}
	resp := webSearchTest(t, s, map[string]any{"web_search_proxy": ""})
	if msg, _ := resp["error"].(string); resp["ok"] != false || savedHits.Load() != 0 || !strings.Contains(msg, "saved key") {
		t.Fatalf("stored key used on the direct route while a proxy is saved: %v", resp)
	}
}

// A malformed request proxy is refused before any connection, for every backend.
func TestWebSearchTestRejectsInvalidProxy(t *testing.T) {
	_, hits := countingProxy(t)
	for _, p := range []string{"ftp://127.0.0.1:1", "127.0.0.1:3128", "http://", "socks4://127.0.0.1:1", "javascript:alert(1)", "//127.0.0.1:3128", "http://user:pass@"} {
		for _, backend := range []string{"ddgs", "brave-free", "tavily"} {
			s := &Server{m: &Manager{webSearchBackend: backend, braveKey: "stored-brave-fixture", tavilyKey: "stored-tavily-fixture"}}
			resp := webSearchTest(t, s, map[string]any{"web_search_proxy": p, "brave_search_api_key": "typed-fixture", "tavily_search_api_key": "typed-fixture"})
			msg, _ := resp["error"].(string)
			if resp["ok"] != false || !strings.Contains(msg, "proxy") {
				t.Errorf("%s via %q: want proxy refusal, got %v", backend, p, resp)
			}
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("proxy contacted %d times", hits.Load())
	}
}

// Legitimate uses keep working: the saved route with the saved key, a key typed
// into the form through any valid proxy, and keyless backends through any valid
// proxy. Each case reaches its proxy exactly once.
func TestWebSearchTestAllowedRoutes(t *testing.T) {
	saved, savedHits := countingProxy(t)
	other, otherHits := countingProxy(t)
	for _, tc := range []struct {
		name, backend, reqProxy, braveKey, tavilyKey string
		wantSaved, wantOther                         bool
	}{
		{"saved route saved brave key", "brave-free", saved, "", "", true, false},
		{"saved route padded", "tavily", "  " + saved + " ", "", "", true, false},
		{"typed brave key other proxy", "brave-free", other, "typed-fixture", "", false, true},
		{"typed tavily key other proxy", "tavily", other, "", "typed-fixture", false, true},
		{"keyless ddgs other proxy", "ddgs", other, "", "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			savedHits.Store(0)
			otherHits.Store(0)
			s := &Server{m: &Manager{webSearchBackend: tc.backend, braveKey: "stored-brave-fixture", tavilyKey: "stored-tavily-fixture", webSearchProxy: saved}}
			resp := webSearchTest(t, s, map[string]any{"web_search_proxy": tc.reqProxy, "brave_search_api_key": tc.braveKey, "tavily_search_api_key": tc.tavilyKey})
			if (savedHits.Load() > 0) != tc.wantSaved || (otherHits.Load() > 0) != tc.wantOther {
				t.Fatalf("hits saved=%d other=%d, want reached %v/%v; resp=%v", savedHits.Load(), otherHits.Load(), tc.wantSaved, tc.wantOther, resp)
			}
		})
	}
}

// deepseek on the saved route still uses the active profile (needs PostgreSQL).
func TestWebSearchTestDeepSeekSavedRoute(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("requires isolated PostgreSQL")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	previous, err := pg.ActiveProfile()
	if err != nil {
		t.Fatal(err)
	}
	id, err := pg.SaveProfile(&db.LLMProfile{Name: t.Name(), Format: "anthropic", Model: "fixture", BaseURL: "https://deepseek.invalid/anthropic", APIKey: "profile-fixture-key"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if previous != nil {
			_ = pg.SetActiveProfile(previous.ID)
		}
		_, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)
	}()
	if err := pg.SetActiveProfile(id); err != nil {
		t.Fatal(err)
	}
	saved, savedHits := countingProxy(t)
	s := &Server{m: &Manager{pg: pg, webSearchBackend: deepSeekWebSearchBackend, webSearchProxy: saved}}
	resp := webSearchTest(t, s, map[string]any{"web_search_proxy": saved})
	if savedHits.Load() == 0 {
		t.Fatalf("saved route not used for deepseek: hits=%d resp=%v", savedHits.Load(), resp)
	}
}

// Concurrent tests while the saved proxy changes: a proxy that is never saved
// never receives a stored key, whatever the interleaving (run with -race).
func TestWebSearchTestConcurrentRouteChanges(t *testing.T) {
	a, _ := countingProxy(t)
	b, _ := countingProxy(t)
	never, neverHits := countingProxy(t)
	m := &Manager{webSearchBackend: "brave-free", braveKey: "stored-brave-fixture", webSearchProxy: a}
	s := &Server{m: m}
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
			resp := webSearchTest(t, s, map[string]any{"web_search_proxy": reqProxy})
			if resp == nil {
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
