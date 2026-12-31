package agent

import (
	"net/netip"
	"testing"

	"github.com/mkilijanek/artex/ipembed"
)

// WebFetch refuses every shared cloud metadata endpoint (ipembed.MetadataPrefixes), in
// v4-mapped, SIIT and NAT64 spellings too, on any port, and keeps its wider link-local
// ranges. A provider added to the shared list reaches WebFetch without an edit here.
func TestWebFetchDenylistCoversSharedMetadataList(t *testing.T) {
	d := &denylist{ports: map[uint16]bool{}, pairs: map[netip.AddrPort]bool{}, dbNames: map[string]map[uint16]bool{}}
	for _, p := range ipembed.MetadataPrefixes() {
		a := p.Addr()
		spellings := []netip.Addr{a}
		if a.Is4() {
			v4 := a.As4()
			spellings = append(spellings,
				netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: v4[0], 13: v4[1], 14: v4[2], 15: v4[3]}),
				netip.AddrFrom16([16]byte{8: 0xff, 9: 0xff, 12: v4[0], 13: v4[1], 14: v4[2], 15: v4[3]}),
				netip.AddrFrom16([16]byte{0x00, 0x64, 0xff, 0x9b, 12: v4[0], 13: v4[1], 14: v4[2], 15: v4[3]}),
			)
		}
		for _, s := range spellings {
			for _, port := range []uint16{80, 443, 8080} {
				if !d.check(s, port) {
					t.Errorf("WebFetch denylist admits metadata %s (%s) on port %d", s, a, port)
				}
			}
		}
	}
	for _, s := range []string{"169.254.1.1", "fe80::1"} {
		if !d.check(netip.MustParseAddr(s), 80) {
			t.Errorf("WebFetch denylist admits link-local %s", s)
		}
	}
	for _, s := range []string{"fd20:ce::253", "fd12:3456::1", "203.0.113.10"} {
		if d.check(netip.MustParseAddr(s), 80) {
			t.Errorf("WebFetch denylist refuses ordinary target %s", s)
		}
	}
}
