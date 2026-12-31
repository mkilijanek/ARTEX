package sandbox

import (
	"context"
	"net/netip"
	"testing"
)

// GHSA-x658-jhf8-jxvx: a scope CIDR never opens the never-list (cloud metadata,
// link-local, unspecified, multicast/reserved), in any spelling of the address, in
// any enforcement point. The scope here covers everything an operator (or an agent)
// could write.
var neverScopes = []string{"0.0.0.0/0", "::/0", "169.254.0.0/16", "0.0.0.0/8", "64:ff9b::/96", "2002::/16", "::/96"}

var neverCases = []string{
	"169.254.169.254",             // AWS/GCP/Azure IMDS
	"169.254.170.2",               // ECS task metadata
	"100.100.100.200",             // Alibaba metadata
	"168.63.129.16",               // Azure wireserver
	"0.0.0.0",                     // unspecified: reaches the dialling host
	"0.1.2.3",                     // 0.0.0.0/8
	"224.0.0.1",                   // multicast
	"255.255.255.255",             // broadcast / reserved
	"::",                          // unspecified
	"fe80::1",                     // IPv6 link-local
	"fd00:ec2::254",               // AWS IPv6 IMDS
	"fd20:ce::254",                // GCP IPv6 metadata (shared ipembed list)
	"::ffff:169.254.169.254",      // v4-mapped
	"64:ff9b::a9fe:a9fe",          // NAT64 of IMDS
	"2002:a9fe:a9fe::1",           // 6to4 of IMDS
	"::a9fe:a9fe",                 // IPv4-compatible IMDS
	"2001:0:cb00:7101::5601:5601", // Teredo client of IMDS
}

func TestEgressPolicyNeverListBeatsScope(t *testing.T) {
	p, err := NewEgressPolicy("x658", []string{"in.test"}, neverScopes, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range neverCases {
		addr := netip.MustParseAddr(s)
		ctx := WithResolver(context.Background(), func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{addr}, nil
		})
		if got, err := p.AllowedAddrs(s, nil); err == nil {
			t.Errorf("AllowedAddrs literal %s admitted: %v", s, got)
		}
		if got, err := p.AllowedAddrs("in.test", []netip.Addr{addr}); err == nil {
			t.Errorf("AllowedAddrs in.test -> %s admitted: %v", s, got)
		}
		if got, err := p.ResolveAndCheck(ctx, s); err == nil {
			t.Errorf("ResolveAndCheck literal %s admitted: %v", s, got)
		}
		if got, err := p.ResolveAndCheck(ctx, "in.test"); err == nil {
			t.Errorf("ResolveAndCheck in.test -> %s admitted: %v", s, got)
		}
		host := s
		if addr.Is6() {
			host = "[" + s + "]"
		}
		if err := p.CheckURL(ctx, "http://"+host+"/"); err == nil {
			t.Errorf("CheckURL literal %s admitted", s)
		}
		if err := p.CheckURL(ctx, "http://in.test/"); err == nil {
			t.Errorf("CheckURL in.test -> %s admitted", s)
		}
	}
	// Legitimate: a public address under the same scope.
	if _, err := p.AllowedAddrs("203.0.113.10", nil); err != nil {
		t.Fatalf("public in-scope address refused: %v", err)
	}
}
