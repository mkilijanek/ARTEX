package db

import (
	"net/netip"
	"net/url"
	"testing"
)

// GHSA-73vq: every IPv6 spelling that carries an IPv4 address must expose that
// IPv4 address to block rules, or a block rule written for the IPv4 address is
// bypassed by the IPv6 spelling. The encoders below are written independently of
// EgressIPForms so a regression in any one embedding fails its own row.

// rfc6052 embeds v4 under a /n prefix (RFC 6052 §2.2): bits 64-71 (byte 8) are
// always zero, the address skips them.
func rfc6052(prefix string, n int, v4 netip.Addr) netip.Addr {
	b := netip.MustParseAddr(prefix).As16()
	a := v4.As4()
	pos := n / 8
	for _, x := range a {
		if pos == 8 {
			pos++
		}
		b[pos] = x
		pos++
	}
	return netip.AddrFrom16(b)
}

func sixToFour(v4 netip.Addr) netip.Addr {
	b := [16]byte{0x20, 0x02}
	a := v4.As4()
	copy(b[2:6], a[:])
	b[15] = 1
	return netip.AddrFrom16(b)
}

func compatible(v4 netip.Addr) netip.Addr {
	var b [16]byte
	a := v4.As4()
	copy(b[12:], a[:])
	return netip.AddrFrom16(b)
}

func mapped(v4 netip.Addr) netip.Addr {
	b := [16]byte{10: 0xff, 11: 0xff}
	a := v4.As4()
	copy(b[12:], a[:])
	return netip.AddrFrom16(b)
}

// teredoServer / teredoClient: 2001:0::/32, server IPv4 in bits 32-63, client
// IPv4 obfuscated (bitwise NOT) in bits 96-127 (RFC 4380 §4).
func teredoServer(v4 netip.Addr) netip.Addr {
	b := [16]byte{0x20, 0x01}
	a := v4.As4()
	copy(b[4:8], a[:])
	b[12], b[13], b[14], b[15] = 0xfc, 0x00, 0x8e, 0xf4 // client 3.255.113.11
	return netip.AddrFrom16(b)
}

func teredoClient(v4 netip.Addr) netip.Addr {
	b := [16]byte{0x20, 0x01, 4: 203, 5: 0, 6: 113, 7: 1}
	a := v4.As4()
	for i := range a {
		b[12+i] = ^a[i]
	}
	return netip.AddrFrom16(b)
}

func isatap(v4 netip.Addr) netip.Addr {
	b := [16]byte{0x20, 0x01, 0x0d, 0xb8, 8: 0x00, 9: 0x00, 10: 0x5e, 11: 0xfe}
	a := v4.As4()
	copy(b[12:], a[:])
	return netip.AddrFrom16(b)
}

type v4Embedding struct {
	name string
	enc  func(netip.Addr) netip.Addr
}

var v4Embeddings = []v4Embedding{
	{"v4-mapped ::ffff:0:0/96", mapped},
	{"IPv4-compatible ::/96", compatible},
	{"NAT64 well-known 64:ff9b::/96", func(a netip.Addr) netip.Addr { return rfc6052("64:ff9b::", 96, a) }},
	{"NAT64 local-use 64:ff9b:1::/48 as /48", func(a netip.Addr) netip.Addr { return rfc6052("64:ff9b:1::", 48, a) }},
	{"NAT64 local-use 64:ff9b:1::/48 as /56", func(a netip.Addr) netip.Addr { return rfc6052("64:ff9b:1::", 56, a) }},
	{"NAT64 local-use 64:ff9b:1::/48 as /64", func(a netip.Addr) netip.Addr { return rfc6052("64:ff9b:1::", 64, a) }},
	{"NAT64 local-use 64:ff9b:1::/48 as /96", func(a netip.Addr) netip.Addr { return rfc6052("64:ff9b:1::", 96, a) }},
	{"NAT64 local-use 64:ff9b:1:ffff::/64 (top of /48) as /96", func(a netip.Addr) netip.Addr { return rfc6052("64:ff9b:1:ffff::", 96, a) }},
	{"6to4 2002::/16", sixToFour},
	{"Teredo server 2001::/32", teredoServer},
	{"Teredo client 2001::/32", teredoClient},
	{"ISATAP ::0:5efe:a.b.c.d", isatap},
}

var embeddedV4Samples = []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "203.0.113.10", "0.0.0.0", "255.255.255.255"}

func hasForm(forms []netip.Addr, want netip.Addr) bool {
	for _, f := range forms {
		if f == want {
			return true
		}
	}
	return false
}

// Correct behaviour and reintroduction guard: each embedding, each sample, exposes the IPv4 address.
func TestEgressIPFormsExposeEveryEmbeddedIPv4(t *testing.T) {
	for _, e := range v4Embeddings {
		for _, s := range embeddedV4Samples {
			v4 := netip.MustParseAddr(s)
			v6 := e.enc(v4)
			t.Run(e.name+"/"+v6.String(), func(t *testing.T) {
				if forms := EgressIPForms(v6); !hasForm(forms, v4) {
					t.Fatalf("EgressIPForms(%s) = %v, missing embedded %s", v6, forms, v4)
				}
			})
		}
	}
}

// Boundary addresses just outside each embedding prefix carry no IPv4 form, and the
// address itself is always the first form.
func TestEgressIPFormsBoundaries(t *testing.T) {
	cases := []struct {
		addr string
		want []string // forms after the address itself
	}{
		{"64:ff9a:ffff:ffff:ffff:ffff:7f00:1", nil}, // just below 64:ff9b::/32
		{"64:ff9c::7f00:1", nil},                    // just above 64:ff9b::/32
		{"2001:1::7f00:1", nil},                     // just above Teredo 2001::/32
		{"2003::7f00:1", nil},                       // just above 6to4 2002::/16
		{"2001:db8::7f00:1", nil},                   // documentation, no embedding
		{"::1:0:0:7f00:1", nil},                     // not ::/96
		{"2001:db8::1:5efe:7f00:1", nil},            // not an ISATAP interface id
		{"2002:7f00:1::1", []string{"127.0.0.1"}},   // 6to4 lower edge content
		{"2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", []string{"255.255.255.255"}},
		{"::", []string{"0.0.0.0"}},
		{"::1", []string{"0.0.0.1"}},
		{"203.0.113.10", nil},
		{"::ffff:203.0.113.10", nil}, // unmapped to the IPv4 itself
	}
	for _, c := range cases {
		t.Run(c.addr, func(t *testing.T) {
			ip := netip.MustParseAddr(c.addr)
			forms := EgressIPForms(ip)
			if len(forms) == 0 || forms[0] != ip.Unmap() {
				t.Fatalf("EgressIPForms(%s) = %v, first form must be the address itself", ip, forms)
			}
			if len(forms)-1 != len(c.want) {
				t.Fatalf("EgressIPForms(%s) = %v, want extra forms %v", ip, forms, c.want)
			}
			for _, w := range c.want {
				if !hasForm(forms, netip.MustParseAddr(w)) {
					t.Fatalf("EgressIPForms(%s) = %v, missing %s", ip, forms, w)
				}
			}
		})
	}
	if forms := EgressIPForms(netip.Addr{}); forms != nil {
		t.Fatalf("invalid address: %v", forms)
	}
}

// Regression (GHSA-73vq): a block rule naming an IPv4 address or range also blocks
// every IPv6 spelling that embeds it, whether the IPv6 address is the URL host or a
// resolved address. Allow rules never widen through an embedding (fail closed), but
// an allow rule naming the IPv6 address or a range containing it admits it.
func TestEgressRulesSeeEveryIPv4Embedding(t *testing.T) {
	blocked := netip.MustParseAddr("169.254.169.254")
	blockRules := []AssetInterceptRule{
		egressRule("exact_ip", "169.254.169.254"),
		egressRule("cidr", "169.254.0.0/16"),
		egressRule("fuzzy_ip", "169.254"),
	}
	for _, e := range v4Embeddings {
		v6 := e.enc(blocked)
		literal := &url.URL{Scheme: "http", Host: "[" + v6.String() + "]", Path: "/"}
		named := &url.URL{Scheme: "http", Host: "lab.example", Path: "/"}
		for _, r := range blockRules {
			t.Run("block/"+e.name+"/"+r.Kind+"/literal", func(t *testing.T) {
				if d := EvaluateEgress([]AssetInterceptRule{r}, nil, literal, nil); d.Allowed || d.Code != EgressBlocked {
					t.Fatalf("%s %q vs %s: %+v, want %s", r.Kind, r.Pattern, v6, d, EgressBlocked)
				}
			})
			t.Run("block/"+e.name+"/"+r.Kind+"/resolved", func(t *testing.T) {
				if d := EvaluateEgress([]AssetInterceptRule{r}, nil, named, []netip.Addr{v6}); d.Allowed || d.Code != EgressBlocked {
					t.Fatalf("%s %q vs resolved %s: %+v, want %s", r.Kind, r.Pattern, v6, d, EgressBlocked)
				}
			})
		}
		if e.name == "v4-mapped ::ffff:0:0/96" {
			// A v4-mapped address is the IPv4 address itself: IPv4 allow rules admit it.
			t.Run("allow/"+e.name+"/is the ipv4 address", func(t *testing.T) {
				for _, r := range blockRules {
					if d := EvaluateEgress(nil, []AssetInterceptRule{r}, literal, nil); !d.Allowed {
						t.Fatalf("allow %s %q refused %s: %+v", r.Kind, r.Pattern, v6, d)
					}
				}
			})
			continue
		}
		t.Run("allow/"+e.name+"/ipv4 rule does not admit the embedding", func(t *testing.T) {
			for _, r := range blockRules {
				if d := EvaluateEgress(nil, []AssetInterceptRule{r}, literal, nil); d.Allowed {
					t.Fatalf("allow %s %q admitted %s: %+v", r.Kind, r.Pattern, v6, d)
				}
			}
		})
		t.Run("allow/"+e.name+"/ipv6 rule admits it", func(t *testing.T) {
			for _, r := range []AssetInterceptRule{egressRule("exact_ip", v6.String()), egressRule("cidr", netip.PrefixFrom(v6, 64).Masked().String())} {
				d := EvaluateEgress(nil, []AssetInterceptRule{r}, named, []netip.Addr{v6})
				if !d.Allowed || len(d.AllowedIPs) != 1 || d.AllowedIPs[0] != v6 {
					t.Fatalf("allow %s %q vs %s: %+v", r.Kind, r.Pattern, v6, d)
				}
			}
		})
	}
	// A block rule for another IPv4 address leaves the embedding alone.
	other := []AssetInterceptRule{egressRule("exact_ip", "203.0.113.10"), egressRule("cidr", "198.51.100.0/24")}
	for _, e := range v4Embeddings {
		v6 := e.enc(blocked)
		u := &url.URL{Scheme: "http", Host: "[" + v6.String() + "]", Path: "/"}
		if d := EvaluateEgress(other, nil, u, nil); !d.Allowed {
			t.Fatalf("%s: unrelated block rule refused %s: %+v", e.name, v6, d)
		}
	}
}
