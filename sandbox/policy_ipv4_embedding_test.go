package sandbox

import (
	"context"
	"net/netip"
	"testing"
)

// GHSA-73vq part (a), default configuration: the worker hard-deny refuses every IPv6
// address that is not in the task scope CIDRs, so no IPv4-embedding spelling (NAT64,
// 6to4, Teredo, ISATAP, IPv4-compatible) is admitted, even when the embedded IPv4
// address itself is in scope. A v4-mapped address is the IPv4 address.
func TestEgressPolicyRefusesEveryIPv4Embedding(t *testing.T) {
	p, err := NewEgressPolicy("7", []string{"in.test"}, []string{"192.0.2.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	embeddings := []string{
		"64:ff9b::7f00:1",             // NAT64 well-known /96 of 127.0.0.1
		"64:ff9b:1::a9fe:a9fe",        // NAT64 local-use as /96 of 169.254.169.254
		"64:ff9b:1:a9fe:a9:fe00::",    // NAT64 local-use as /48
		"64:ff9b:1::c000:207",         // NAT64 local-use of in-scope 192.0.2.7
		"2002:7f00:1::1",              // 6to4
		"2001:0:cb00:7101::5601:5601", // Teredo client
		"2001:db8::5efe:a9fe:a9fe",    // ISATAP
		"::7f00:1",                    // IPv4-compatible
	}
	for _, s := range embeddings {
		addr := netip.MustParseAddr(s)
		t.Run(s, func(t *testing.T) {
			if !isDefaultDeniedAddr(addr) {
				t.Fatalf("%s is not default-denied", addr)
			}
			if got, err := p.AllowedAddrs(s, nil); err == nil {
				t.Fatalf("literal %s admitted: %v", s, got)
			}
			if got, err := p.AllowedAddrs("in.test", []netip.Addr{addr}); err == nil {
				t.Fatalf("in.test -> %s admitted: %v", s, got)
			}
			ctx := WithResolver(context.Background(), func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{addr}, nil
			})
			if err := p.CheckURL(ctx, "http://in.test/"); err == nil {
				t.Fatalf("CheckURL in.test -> %s admitted", s)
			}
			if _, err := p.ResolveAndCheck(ctx, "in.test"); err == nil {
				t.Fatalf("ResolveAndCheck in.test -> %s admitted", s)
			}
		})
	}
	// Legitimate: the in-scope IPv4 address itself and its v4-mapped spelling.
	for _, s := range []string{"192.0.2.7", "::ffff:192.0.2.7"} {
		if _, err := p.AllowedAddrs(s, nil); err != nil {
			t.Fatalf("in-scope %s refused: %v", s, err)
		}
	}
}

// GHSA-73vq part (a), optional configuration: an IPv6 scope CIDR that covers a
// translation prefix (an IPv6-only network reaching IPv4 through NAT64) admits public
// IPv4 through it, but not a default-denied IPv4 address (loopback, metadata, private)
// unless that IPv4 address is in scope itself.
func TestEgressPolicyScopedTranslationPrefixKeepsHardDeny(t *testing.T) {
	scopes := []string{"64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "2001:db8::/32", "::/96", "::/0", "10.0.0.0/8"}
	p, err := NewEgressPolicy("7", []string{"in.test"}, scopes, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		addr  string
		allow bool
	}{
		{"64:ff9b::a9fe:a9fe", false},          // metadata via NAT64 well-known
		{"64:ff9b::7f00:1", false},             // loopback via NAT64 well-known
		{"64:ff9b:1::a9fe:a9fe", false},        // metadata via local-use /96
		{"64:ff9b:1:a9fe:a9:fe00::", false},    // metadata via local-use /48
		{"64:ff9b:1:7f:0:1::", false},          // loopback via local-use /56
		{"2002:a9fe:a9fe::1", false},           // 6to4
		{"2001:0:cb00:7101::5601:5601", false}, // Teredo client 169.254.169.254
		{"2001:0:7f00:1::fc00:8ef4", false},    // Teredo server 127.0.0.1
		{"2001:db8::5efe:7f00:1", false},       // ISATAP
		{"::a9fe:a9fe", false},                 // IPv4-compatible
		{"64:ff9b::c0a8:101", false},           // private 192.168.1.1, not in scope
		{"64:ff9b::cb00:710a", true},           // public 203.0.113.10 via NAT64
		// Local-use NAT64 (RFC 8215) may be deployed at /48, /56, /64 or /96 and the policy
		// cannot know which: every reading must be allowed, so a public IPv4 address whose
		// other readings fall in 0.0.0.0/8 or private space is refused (fail closed; #870).
		{"64:ff9b:1::cb00:710a", false},      // /96 reading public, /48 /56 /64 readings 0.0.0.x
		{"64:ff9b:1:cb0a:0:100::", false},    // /48 reading 203.10.0.1, /56 reading 10.0.1.0 (not scoped here)
		{"64:ff9b:1:cb00:71:a00:0:0", false}, // /48 reading 203.0.113.10, /96 reading 0.0.0.0
		{"2002:cb00:710a::1", true},          // public via 6to4
		{"64:ff9b::a00:1", true},             // 10.0.0.1: the IPv4 itself is in scope
		{"2001:4860:4860::8888", true},       // plain public IPv6 under ::/0
	}
	for _, c := range cases {
		addr := netip.MustParseAddr(c.addr)
		t.Run(c.addr, func(t *testing.T) {
			ctx := WithResolver(context.Background(), func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{addr}, nil
			})
			_, errLit := p.AllowedAddrs(c.addr, nil)
			_, errRes := p.ResolveAndCheck(ctx, "in.test")
			errURL := p.CheckURL(ctx, "http://in.test/")
			errLitURL := p.CheckURL(ctx, "http://["+c.addr+"]/")
			got, errAA := p.AllowedAddrs("in.test", []netip.Addr{addr})
			for name, err := range map[string]error{"AllowedAddrs literal": errLit, "ResolveAndCheck": errRes, "CheckURL name": errURL, "CheckURL literal": errLitURL} {
				if (err == nil) != c.allow {
					t.Errorf("%s(%s): err=%v, want allowed=%v", name, c.addr, err, c.allow)
				}
			}
			if c.allow != (errAA == nil && len(got) == 1) {
				t.Errorf("AllowedAddrs(in.test -> %s) = %v, %v; want allowed=%v", c.addr, got, errAA, c.allow)
			}
		})
	}
}
