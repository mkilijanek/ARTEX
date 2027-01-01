//go:build unix

package agent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// #1021 class, LLM side: no spelling of the unspecified address reaches a control-plane port,
// directly, by name or through a proxy. The canary listens on both loopback families, which is
// where Linux delivers a dial to 0.0.0.0 and [::].
func TestLLMGuardRefusesUnspecifiedSpellingsOfControlPlanePorts(t *testing.T) {
	var hits, proxyHits atomic.Int32
	canary := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) })
	var l4, l6 net.Listener
	var port string
	for i := 0; l6 == nil && i < 20; i++ {
		var err error
		if l4, err = net.Listen("tcp4", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		_, port, _ = net.SplitHostPort(l4.Addr().String())
		if l6, err = net.Listen("tcp6", "[::1]:"+port); err != nil {
			_ = l4.Close()
		}
	}
	if l6 == nil {
		t.Fatal("no port free on both loopback families")
	}
	for _, l := range []net.Listener{l4, l6} {
		s := &http.Server{Handler: canary}
		go func() { _ = s.Serve(l) }()
		t.Cleanup(func() { _ = s.Close() })
	}
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { proxyHits.Add(1) }))
	t.Cleanup(proxy.Close)

	n, err := net.LookupPort("tcp", port)
	if err != nil {
		t.Fatal(err)
	}
	p := uint16(n)
	resolver := staticResolver(map[string][]string{"zero.test": {"0.0.0.0"}, "zero6.test": {"::"}})
	classes := map[string]struct {
		cp    ControlPlane
		extra []DBEndpoint
	}{
		"listen":           {cp: ControlPlane{ListenAddr: ":" + port}},
		"recording proxy":  {cp: ControlPlane{RecordingProxyAddr: "127.0.0.1:" + port}},
		"database":         {cp: ControlPlane{DBEndpoints: []DBEndpoint{{"db.internal", p}}}},
		"runner":           {extra: []DBEndpoint{{"artex-runner", p}}},
		"egress forwarder": {extra: []DBEndpoint{{"127.0.0.1", p}}},
	}
	// Spellings the guard reads as an address: refused as control plane by the early check,
	// the dial and the proxied request.
	spellings := []string{"0.0.0.0", "[::]", "[::ffff:0.0.0.0]", "[::0.0.0.0]", "0.0.0.5", "[64:ff9b::]",
		"0", "0x0", "000.0.0.0", "0.0", "zero.test", "zero6.test"}
	for name, c := range classes {
		t.Run(name, func(t *testing.T) {
			c.cp.DBCaptured, c.cp.InterfaceAddrs, c.cp.Resolver = true, noIfaces, resolver
			withLLMPolicy(t, c.cp, c.extra)
			direct, err := NewLLMHTTPClient("", 0)
			if err != nil {
				t.Fatal(err)
			}
			viaProxy, err := NewLLMHTTPClient(proxy.URL, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range spellings {
				u := "http://" + h + ":" + port + "/v1/models"
				if err := CheckLLMEndpoint(context.Background(), u, ""); !isControlPlane(err) {
					t.Errorf("check base %s: got %v", u, err)
				}
				if err := CheckLLMEndpoint(context.Background(), "", u); !isControlPlane(err) {
					t.Errorf("check proxy %s: got %v", u, err)
				}
				for via, cl := range map[string]*http.Client{"direct": direct, "proxied": viaProxy} {
					resp, err := cl.Get(u)
					if err == nil {
						_ = resp.Body.Close()
					}
					var te *TargetError
					if !errors.As(err, &te) || te.Code != TargetControlPlane {
						t.Errorf("%s %s: got %v", via, u, err)
					}
				}
			}
		})
	}
	if hits.Load() != 0 || proxyHits.Load() != 0 {
		t.Fatalf("reached: canary=%d proxy=%d", hits.Load(), proxyHits.Load())
	}
}
