package agent

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// GHSA-vh6w-8q8w-qc48: an LLM proxy that cannot be used is reported without its URL.
func TestLLMProxyErrorsDoNotQuoteTheURL(t *testing.T) {
	for _, raw := range []string{
		"http://sweepuser:sweeppw@[::1",
		"http://sweepuser:sweeppw@proxy.example:%zz",
		"sweepuser:sweeppw@proxy.example:3128",
		"ftp://sweepuser:sweeppw@proxy.example",
	} {
		client, err := quotaAwareHTTPClient(raw, "", "")
		if err == nil {
			var resp *http.Response
			if resp, err = client.Get("http://127.0.0.1:9/v1"); err == nil {
				resp.Body.Close()
			}
		}
		if err == nil {
			t.Errorf("%q accepted", raw)
		} else if strings.Contains(err.Error(), "sweep") {
			t.Errorf("%q: error quotes the URL: %v", raw, err)
		}
	}
}

// A provider with an unusable proxy is built, so that nothing takes its place, and sends nothing:
// neither directly to the endpoint nor to what url.Parse reads as the proxy's host.
func TestProviderWithAnUnusableProxyRefusesEveryRequest(t *testing.T) {
	var direct, dialled atomic.Int64
	endpoint := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { direct.Add(1) }))
	defer endpoint.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			dialled.Add(1)
			c.Close()
		}
	}()
	at := l.Addr().String()
	for _, proxy := range []string{
		"http://" + at + "/synthpw@proxy.example", // ambiguous "@"
		"proxy.internal:3128",                     // no scheme
		at,                                        // no scheme, unparseable
		"ftp://" + at,
		"http://" + at + "/p",
		"http://" + at + "?x=1",
		"http://" + at + "#f",
	} {
		cfg := ConfigFromEndpoint("ollama", "m", endpoint.URL, "", proxy, "")
		if _, err := cfg.NewProvider(); err != nil {
			t.Errorf("%q: no provider, a caller would use another: %v", proxy, err)
		}
		if _, _, err := TestConnection(context.Background(), cfg); err == nil || strings.Contains(err.Error(), "synthpw") {
			t.Errorf("%q: request error = %v", proxy, err)
		}
		if direct.Load() != 0 || dialled.Load() != 0 {
			t.Fatalf("%q: %d direct requests, %d connections to the misread host", proxy, direct.Load(), dialled.Load())
		}
	}
}

// The early check refuses an ambiguous proxy without asking the resolver for its misread host,
// which is a part of the credentials.
func TestCheckLLMEndpointDoesNotResolveAnAmbiguousProxy(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	withLLMPolicy(t, ControlPlane{DBCaptured: true, InterfaceAddrs: noIfaces,
		Resolver: func(_ context.Context, host string) ([]netip.Addr, error) {
			mu.Lock()
			asked = append(asked, host)
			mu.Unlock()
			return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
		}}, nil)
	for _, proxy := range []string{
		"http://synthuser:1234/x@proxy.example",
		"http://synthtoken/x@proxy.example",
		"synthtoken:3128",
		"http://proxy.example/p",
	} {
		asked = nil
		err := CheckLLMEndpoint(context.Background(), "http://llm.example/v1", proxy)
		if err == nil || strings.Contains(err.Error(), "synth") {
			t.Errorf("%q: %v", proxy, err)
		}
		for _, h := range asked {
			// A value with no "@" names its host plainly; only an ambiguous one is misread.
			if strings.HasPrefix(h, "synth") || (h == "proxy.example" && strings.Contains(proxy, "@")) {
				t.Errorf("%q: the resolver was asked for %q", proxy, h)
			}
		}
	}
	asked = nil
	if err := CheckLLMEndpoint(context.Background(), "http://llm.example/v1", "http://u:p@proxy.example:3128/"); err != nil {
		t.Errorf("a usable proxy: %v", err)
	}
}
