//go:build unix

package agent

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
)

// withLLMPolicy registers cp/extra for one test and restores the previous registration.
func withLLMPolicy(t *testing.T, cp ControlPlane, extra []DBEndpoint) {
	t.Helper()
	prev := currentLLMPolicy()
	SetLLMEgressPolicy(cp, extra)
	t.Cleanup(func() {
		llmPolicyMu.Lock()
		llmPolicy = prev
		llmPolicyMu.Unlock()
	})
}

func staticResolver(m map[string][]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, s := range m[host] {
			out = append(out, netip.MustParseAddr(s))
		}
		if len(out) == 0 {
			return nil, errors.New("no such host")
		}
		return out, nil
	}
}

func noIfaces() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil }

func isControlPlane(err error) bool {
	var te *TargetError
	return errors.As(err, &te) && te.Code == TargetControlPlane
}

// The bypass class, table-driven: every spelling of a metadata address or of an ARTEX port on
// the panel's own addresses is refused for base URL and proxy alike; local LLMs on other ports
// and LAN hosts are allowed.
func TestCheckLLMEndpointTable(t *testing.T) {
	withLLMPolicy(t, ControlPlane{
		ListenAddr: ":8787", RecordingProxyAddr: "127.0.0.1:8080",
		DBEndpoints: []DBEndpoint{{"db.internal", 5432}}, DBCaptured: true,
		InterfaceAddrs: noIfaces,
		Resolver: staticResolver(map[string][]string{
			"db.internal": {"10.9.0.5"}, "meta.test": {"169.254.169.254"}, "mixed.test": {"203.0.113.9", "127.0.0.1"},
			"lan-llm.test": {"10.1.2.3"}, "artex-runner": {"172.18.0.4"}, "localhost": {"127.0.0.1", "::1"},
		}),
	}, []DBEndpoint{{"artex-runner", 8789}, {"127.0.0.1", 8789}})

	refused := []string{
		"http://169.254.169.254/latest/meta-data",
		"http://169.254.170.2/v2/credentials",
		"http://[fd00:ec2::254]/",
		"http://[::ffff:169.254.169.254]/",
		"http://[fe80::1]/",
		"http://100.100.100.200/",
		"http://168.63.129.16/",
		"http://meta.test/",
		"http://127.0.0.1:8787/api",
		"http://localhost:8787/",
		"http://[::1]:8787/",
		"http://0.0.0.0:8787/",
		"http://127.1.2.3:8787/",
		"http://192.0.2.7:8787/", // an interface address of the panel
		"http://127.0.0.1:8080/", // recording proxy
		"http://127.0.0.1:5432/", // database port on a local address
		"http://db.internal:5432/",
		"http://10.9.0.5:5432/",
		"http://artex-runner:8789/",
		"http://172.18.0.4:8789/",
		"http://127.0.0.1:8789/",  // egress forwarder
		"http://mixed.test:8787/", // any resolved address denied -> refused
		"https://127.0.0.1:8787/",
	}
	for _, u := range refused {
		if err := CheckLLMEndpoint(context.Background(), u, ""); !isControlPlane(err) {
			t.Errorf("base %s: got %v, want control-plane refusal", u, err)
		}
		if err := CheckLLMEndpoint(context.Background(), "", u); !isControlPlane(err) {
			t.Errorf("proxy %s: got %v, want control-plane refusal", u, err)
		}
	}
	if err := CheckLLMEndpoint(context.Background(), "", "socks5://127.0.0.1:8787"); !isControlPlane(err) {
		t.Errorf("socks5 proxy on the listen port: %v", err)
	}
	for _, u := range []string{"ftp://127.0.0.1/", "http://:80/", "gopher://x/"} {
		if err := CheckLLMEndpoint(context.Background(), u, ""); err == nil {
			t.Errorf("%s: accepted", u)
		}
	}
	allowed := []string{
		"http://127.0.0.1:11434/v1", // documented Ollama default
		"http://localhost:11434/v1",
		"http://10.1.2.3:8000/v1",
		"http://lan-llm.test:11434/v1",
		"http://192.168.1.20:1234/v1",
		"https://api.openai.com/v1", // does not resolve in this table: the dial checks again
		"http://10.9.0.5:11434/",    // the database host on another port
	}
	for _, u := range allowed {
		if err := CheckLLMEndpoint(context.Background(), u, ""); err != nil {
			t.Errorf("base %s: %v", u, err)
		}
	}
	if err := CheckLLMEndpoint(context.Background(), "http://127.0.0.1:11434/v1", "http://10.1.2.3:3128"); err != nil {
		t.Errorf("LAN proxy: %v", err)
	}
}

// Fail closed: no registered policy, or a control plane without captured database endpoints.
func TestLLMGuardFailsClosed(t *testing.T) {
	prev := currentLLMPolicy()
	t.Cleanup(func() { llmPolicyMu.Lock(); llmPolicy = prev; llmPolicyMu.Unlock() })
	llmPolicyMu.Lock()
	llmPolicy = llmEgressPolicy{}
	llmPolicyMu.Unlock()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	t.Cleanup(srv.Close)
	cl, err := NewLLMHTTPClient("", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Get(srv.URL); err == nil || hits.Load() != 0 {
		t.Fatalf("unregistered policy dialled: err=%v hits=%d", err, hits.Load())
	}
	SetLLMEgressPolicy(ControlPlane{DBCaptured: false, InterfaceAddrs: noIfaces}, nil)
	if _, err := cl.Get(srv.URL); err == nil || hits.Load() != 0 {
		t.Fatalf("uncaptured control plane dialled: err=%v hits=%d", err, hits.Load())
	}
	if err := CheckLLMEndpoint(context.Background(), srv.URL, ""); err == nil {
		t.Fatal("check passed without a policy")
	}
}

// Rebinding: the name resolves to a public address at check time and to the listen port's
// loopback address when the dial resolves it. The dial checks what it dials, so nothing connects.
func TestLLMGuardDialRebinding(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	t.Cleanup(srv.Close)
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	var calls atomic.Int32
	withLLMPolicy(t, ControlPlane{ListenAddr: "127.0.0.1:" + port, DBCaptured: true, InterfaceAddrs: noIfaces,
		Resolver: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host != "rebind.test" {
				return nil, errors.New("no such host")
			}
			if calls.Add(1) == 1 {
				return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}}, nil)
	u := "http://rebind.test:" + port + "/v1/models"
	if err := CheckLLMEndpoint(context.Background(), u, ""); err != nil {
		t.Fatalf("first answer is public, check must pass: %v", err)
	}
	cl, _ := NewLLMHTTPClient("", 0)
	_, err := cl.Get(u)
	if !isControlPlane(err) || hits.Load() != 0 {
		t.Fatalf("rebinding answer dialled: err=%v hits=%d", err, hits.Load())
	}
}

// Through a proxy: the proxy address is dialled through the guard, and the target is checked
// before the request leaves (the proxy would resolve it itself).
func TestLLMGuardProxyAndTarget(t *testing.T) {
	var proxyHits, cpHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proxyHits.Add(1) }))
	t.Cleanup(proxy.Close)
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { cpHits.Add(1) }))
	t.Cleanup(cp.Close)
	cpHP := strings.TrimPrefix(cp.URL, "http://")
	withLLMPolicy(t, ControlPlane{ListenAddr: cpHP, DBCaptured: true, InterfaceAddrs: noIfaces}, nil)

	// proxy at the control-plane port
	cl, _ := NewLLMHTTPClient(cp.URL, 0)
	if _, err := cl.Get("http://203.0.113.10/v1/models"); !isControlPlane(err) || cpHits.Load() != 0 {
		t.Fatalf("proxy on control plane: err=%v hits=%d", err, cpHits.Load())
	}
	// allowed proxy, control-plane target: refused before the proxy sees it
	cl, _ = NewLLMHTTPClient(proxy.URL, 0)
	if _, err := cl.Get(cp.URL + "/v1/models"); !isControlPlane(err) || proxyHits.Load() != 0 {
		t.Fatalf("control-plane target through proxy: err=%v proxyHits=%d", err, proxyHits.Load())
	}
	if _, err := cl.Get("http://169.254.169.254/latest"); !isControlPlane(err) || proxyHits.Load() != 0 {
		t.Fatalf("metadata target through proxy: err=%v proxyHits=%d", err, proxyHits.Load())
	}
	// allowed proxy, allowed target: the proxy is used
	if _, err := cl.Get("http://203.0.113.10/v1/models"); err != nil || proxyHits.Load() != 1 {
		t.Fatalf("allowed proxy: err=%v proxyHits=%d", err, proxyHits.Load())
	}
	if _, err := NewLLMHTTPClient("ftp://x", 0); err == nil {
		t.Fatal("ftp proxy accepted")
	}
}

// The provider client of a Config (runtime, test, legacy save) dials through the guard.
func TestProviderClientUsesLLMGuard(t *testing.T) {
	var hits atomic.Int32
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	t.Cleanup(cp.Close)
	withLLMPolicy(t, ControlPlane{ListenAddr: strings.TrimPrefix(cp.URL, "http://"), DBCaptured: true, InterfaceAddrs: noIfaces}, nil)
	for _, c := range []Config{
		ConfigFrom("openai", "m", cp.URL+"/v1", "k", ""),
		ConfigFrom("ollama", "m", cp.URL+"/v1", "", ""),
		ConfigFrom("anthropic", "m", "http://203.0.113.10", "k", cp.URL),
		ConfigFromEndpoint("openai", "m", cp.URL+"/v1/chat/completions", "k", "", EndpointFixed),
	} {
		c.Stream = false
		if _, _, err := TestConnection(context.Background(), c); err == nil {
			t.Fatalf("%s %s: no error", c.Format, c.BaseURL)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("control-plane canary reached %d times", hits.Load())
	}
}

// Concurrent re-registration and checks (the server re-registers when the global proxy changes).
func TestLLMGuardConcurrentPolicy(t *testing.T) {
	withLLMPolicy(t, ControlPlane{ListenAddr: ":8787", DBCaptured: true, InterfaceAddrs: noIfaces}, nil)
	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				SetLLMEgressPolicy(ControlPlane{ListenAddr: ":8787", DBCaptured: true, InterfaceAddrs: noIfaces}, []DBEndpoint{{"127.0.0.1", 8789}})
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if !isControlPlane(CheckLLMEndpoint(context.Background(), "http://127.0.0.1:8787/", "")) {
					bad.Add(1)
				}
				if CheckLLMEndpoint(context.Background(), "http://127.0.0.1:11434/v1", "") != nil {
					bad.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d wrong decisions under concurrent registration", bad.Load())
	}
}
