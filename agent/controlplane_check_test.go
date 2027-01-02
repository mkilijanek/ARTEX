package agent

import (
	"context"
	"net/netip"
	"testing"
)

// ControlPlaneDenied is the check of the web-search Test button's typed proxy
// (server/websearch_test_route.go), a dial from the panel, so the panel never-list applies to
// it. The route's own public-address filter admits every destination refused here.
func TestControlPlaneDeniedAppliesThePanelNeverList(t *testing.T) {
	cp := ControlPlane{ListenAddr: ":8787", DBCaptured: true,
		InterfaceAddrs: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
		},
		InterfacePrefixes: func() ([]netip.Prefix, error) {
			return []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, nil
		}}
	for addr, want := range map[string]bool{
		"203.0.113.10:3128": true, // the panel's public address on another port
		"203.0.113.20:3128": true, // a neighbour on the panel's public subnet
		"203.0.113.20:8787": true,
		"240.0.0.1:3128":    true, // reserved space, 240.0.0.0/4
		"255.255.255.254:1": true,
		"198.51.100.5:3128": false, // an unrelated public proxy
	} {
		ap := netip.MustParseAddrPort(addr)
		got, err := ControlPlaneDenied(context.Background(), cp, ap.Addr().String(), ap.Port(), []netip.Addr{ap.Addr()})
		if err != nil || got != want {
			t.Errorf("%s: denied=%v err=%v, want denied=%v", addr, got, err, want)
		}
	}
}
