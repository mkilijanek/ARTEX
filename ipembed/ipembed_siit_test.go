package ipembed

import (
	"net/netip"
	"slices"
	"testing"
)

// SIIT IPv4-translated addresses ::ffff:0:a.b.c.d (::ffff:0:0:0/96, RFC 6145 / RFC 7915
// §6.2, the prefix RFC 2765 defined) are distinct from v4-mapped ::ffff:a.b.c.d
// (::ffff:0:0/96, handled by Unmap). A translator maps both to the embedded IPv4, so
// Forms must return it for every deny check.
func TestFormsIncludesSIITTranslatedIPv4(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"::ffff:0:a9fe:a9fe", "169.254.169.254"},
		{"::ffff:0:7f00:1", "127.0.0.1"},
		{"::ffff:0:a00:5", "10.0.0.5"},
		{"::ffff:0:cb00:710a", "203.0.113.10"},
	} {
		got := Forms(netip.MustParseAddr(c.in))
		if !slices.Contains(got, netip.MustParseAddr(c.want)) {
			t.Errorf("Forms(%s) = %v, want it to include %s", c.in, got, c.want)
		}
	}
}

// Neighbours of the SIIT prefix are not read as an embedding, and the v4-mapped form
// still unmaps to exactly the IPv4 address.
func TestFormsSIITPrefixIsExact(t *testing.T) {
	for _, s := range []string{"::fffe:0:a9fe:a9fe", "::1:ffff:0:a9fe:a9fe", "::ffff:1:a9fe:a9fe", "2001:db8::ffff:0:a9fe:a9fe"} {
		got := Forms(netip.MustParseAddr(s))
		if slices.Contains(got, netip.MustParseAddr("169.254.169.254")) {
			t.Errorf("Forms(%s) = %v reads an embedded 169.254.169.254 outside ::ffff:0:0:0/96", s, got)
		}
	}
	if got := Forms(netip.MustParseAddr("::ffff:169.254.169.254")); len(got) != 1 || got[0] != netip.MustParseAddr("169.254.169.254") {
		t.Errorf("Forms(v4-mapped) = %v, want [169.254.169.254]", got)
	}
}
