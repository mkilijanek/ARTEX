package server

import (
	"net/netip"
	"net/url"
	"slices"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// A port outside 1..65535 (or not a number) is malformed input: it has no scan key, earns no closure, raises no
// divergence and yields no HTTP observation, as an unparsable port did before (CodeQL go/incorrect-integer-conversion
// on asmScanKey).
func TestASMPortBoundsAreFailClosed(t *testing.T) {
	for _, s := range []string{"0", "65536", "-1", "abc", "", "99999999999999999999"} {
		if n, ok := asmParsePort(s); ok {
			t.Errorf("asmParsePort(%q) = %d, true; want refused", s, n)
		}
	}
	for s, want := range map[string]int{"1": 1, "443": 443, "65535": 65535} {
		if n, ok := asmParsePort(s); !ok || n != want {
			t.Errorf("asmParsePort(%q) = %d, %v; want %d", s, n, ok, want)
		}
	}

	ip := netip.MustParseAddr("192.0.2.1")
	for _, p := range []int{0, 65536, -1} {
		if k, ok := asmScanKey(ip, p, "tcp"); ok || k != "" {
			t.Errorf("asmScanKey(port %d) = %q, %v; want no key", p, k, ok)
		}
	}
	if k, ok := asmScanKey(ip, 443, "tcp"); !ok || k != "192.0.2.1:443/tcp" {
		t.Errorf("asmScanKey(443) = %q, %v", k, ok)
	}

	// Closures: only the valid port is recorded and compared; a malformed one is neither scanned nor closed.
	b := &asmRunBuf{}
	b.noteEndpointScan(ip, map[int]bool{0: false, 65536: false, -1: false, 443: false})
	if len(b.lastScan) != 1 {
		t.Fatalf("lastScan = %v; want only the valid port", b.lastScan)
	}
	b.mu.Lock()
	got := b.divergedLocked([]asmOpenEndpoint{
		{asset: "a.example.test", ip: ip, port: 65536, proto: "tcp"},
		{asset: "a.example.test", ip: ip, port: -1, proto: "tcp"},
		{asset: "a.example.test", ip: ip, port: 443, proto: "tcp"},
	})
	b.mu.Unlock()
	want := []string{"a.example.test 192.0.2.1:443/tcp: open in the projection, closed in the run's last scan of the address"}
	if !slices.Equal(got, want) {
		t.Fatalf("divergences = %q; want %q", got, want)
	}
	if s := asmDivEndpoint(&db.ASMEndpointInput{IP: ip, Port: 65536, Transport: "tcp"}); s != "" {
		t.Errorf("asmDivEndpoint(65536) = %q; want empty", s)
	}

	// URL ports: an out-of-range port is not dialled as a number and gives no HTTP observation.
	for host, want := range map[string]int{"h.example.test:65536": 0, "h.example.test:0": 0, "h.example.test:8443": 8443} {
		if got := asmURLPort(&url.URL{Scheme: "https", Host: host}); got != want {
			t.Errorf("asmURLPort(%s) = %d; want %d", host, got, want)
		}
	}
	root := &asmHTTPResp{Status: 200}
	asset := db.ASMAssetInput{Host: "h.example.test"}
	if obs := asmHTTPObservation(asset, ip, &url.URL{Scheme: "https", Host: "h.example.test:65536"}, root, root, 1); obs != nil {
		t.Errorf("observation for port 65536: %+v", obs)
	}
	obs := asmHTTPObservation(asset, ip, &url.URL{Scheme: "https", Host: "h.example.test:8443"}, root, root, 1)
	if len(obs) != 1 || obs[0].Endpoint == nil || obs[0].Endpoint.Port != 8443 {
		t.Fatalf("observation for port 8443: %+v", obs)
	}
}
