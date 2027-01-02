package agent

import (
	"flag"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
)

// testTB is the part of testing.TB the hook uses. The shipped binary must not link the
// testing package (TestShippedBinaryDependsOnNoTestPackage), so the hook cannot name it.
type testTB interface {
	Helper()
	Cleanup(func())
	Fatalf(format string, args ...any)
}

// inTestBinary reports whether this process is a go test binary: only testing.Init
// registers the test.* flags, and a shipped binary never calls it.
func inTestBinary() bool { return flag.Lookup("test.v") != nil }

// The never-list of panel tools (loopback, the panel's own subnets and gateways) has no
// production switch: no setting, environment variable or API turns it off. A test whose
// fixture listens on loopback names that one listener with AllowLocalForTest; only the
// exact address and port are exempt, every other loopback port stays refused, and the
// exemption exists only in a test binary (inTestBinary). TestNeverTestHookIsTestOnly
// fails when a non-test file references it.
var (
	localAllowMu sync.Mutex
	localAllow   = map[netip.AddrPort]int{}
)

// AllowLocalForTest exempts the listener at ap from the panel never-list until t ends.
func AllowLocalForTest(t testTB, ap netip.AddrPort) {
	t.Helper()
	if !inTestBinary() {
		panic("agent.AllowLocalForTest outside a test binary")
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	localAllowMu.Lock()
	localAllow[ap]++
	localAllowMu.Unlock()
	t.Cleanup(func() {
		localAllowMu.Lock()
		defer localAllowMu.Unlock()
		if localAllow[ap]--; localAllow[ap] <= 0 {
			delete(localAllow, ap)
		}
	})
}

// AllowLocalURLForTest is AllowLocalForTest for the listener a URL such as an httptest
// server's names.
func AllowLocalURLForTest(t testTB, rawURL string) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("AllowLocalURLForTest: %v", err)
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		t.Fatalf("AllowLocalURLForTest: %q has no address literal", rawURL)
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatalf("AllowLocalURLForTest: %q has no port", rawURL)
	}
	AllowLocalForTest(t, netip.AddrPortFrom(ip, uint16(n)))
}

func localAllowedForTest(addr netip.Addr, port uint16) bool {
	if !inTestBinary() {
		return false
	}
	localAllowMu.Lock()
	defer localAllowMu.Unlock()
	return localAllow[netip.AddrPortFrom(addr.Unmap(), port)] > 0
}
