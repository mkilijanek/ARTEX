package sandbox

import (
	"fmt"
	"net/netip"
	"testing"
)

// AllowedAddrs makes ResolveAndCheck's decision over addresses the caller resolved (#794).
func TestAllowedAddrs(t *testing.T) {
	p, err := NewEgressPolicy("7", []string{"in.test"}, []string{"10.9.0.0/16", "192.0.2.7/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := func(s ...string) []netip.Addr {
		var out []netip.Addr
		for _, x := range s {
			out = append(out, netip.MustParseAddr(x))
		}
		return out
	}
	for _, tc := range []struct {
		host  string
		addrs []netip.Addr
		want  string // "" = refused
	}{
		{"192.0.2.7", nil, "[192.0.2.7]"},
		{"192.0.2.8", nil, ""},          // a literal outside the CIDRs
		{"10.9.1.1", nil, "[10.9.1.1]"}, // a private literal inside an explicit CIDR
		{"127.0.0.1", nil, ""},
		{"out.test", a("198.51.100.1"), ""},                              // a name outside the domains
		{"www.in.test", a("198.51.100.1", "10.1.1.1"), "[198.51.100.1]"}, // a private address of an in-scope name is dropped
		{"in.test", a("10.9.3.3", "127.0.0.1"), "[10.9.3.3]"},            // unless an explicit CIDR admits it
		{"in.test", a("127.0.0.1", "169.254.169.254", "::1"), ""},        // only denied addresses
		{"in.test", nil, "[]"},                                           // unresolved here (remote-resolving proxy): by name
		{"[192.0.2.7]", nil, "[192.0.2.7]"},
		{"", nil, ""},
	} {
		got, err := p.AllowedAddrs(tc.host, tc.addrs)
		switch {
		case tc.want == "" && err == nil:
			t.Errorf("%s %v: admitted %v", tc.host, tc.addrs, got)
		case tc.want != "" && err != nil:
			t.Errorf("%s %v: refused: %v", tc.host, tc.addrs, err)
		case tc.want != "" && fmt.Sprint(got) != tc.want:
			t.Errorf("%s %v: got %v, want %s", tc.host, tc.addrs, got, tc.want)
		}
	}
}
