package asm

import (
	"context"
	"testing"
)

// An operator exclusion (IP or CIDR) and the never-dial control-plane ranges must hold
// for an address that carries the IPv4 inside an IPv6 translation prefix (NAT64 incl.
// local-use, 6to4, Teredo, ISATAP, IPv4-compatible; see ipembed.Forms): a translator
// delivers the probe to that IPv4 host. "Any form" applies only to these deny checks;
// ownership is never widened by an embedded form.

const embeddedScopeYAML = `
seed_domains: [example.test]
owned_cidrs:
  - 198.51.100.0/24
  - 2001:db8::/32
  - 64:ff9b:1::/48
  - 2002:c633:6400::/40
exclusions:
  cidrs: [198.51.100.0/25]
  ips: [198.51.100.200]
`

func embeddedScope(t *testing.T) *Scope {
	t.Helper()
	s, err := ParseScope([]byte(embeddedScopeYAML), ScopeOptions{})
	if err != nil {
		t.Fatalf("ParseScope: %v", err)
	}
	return s
}

func TestIsExcludedAddrChecksEmbeddedIPv4(t *testing.T) {
	s := embeddedScope(t)
	for _, a := range []string{
		"198.51.100.5", "::ffff:198.51.100.5", // the plain forms already worked
		"64:ff9b:1:c633:64:500::",     // local-use NAT64 /48 layout of 198.51.100.5 (excluded CIDR)
		"64:ff9b:1::c633:64c8",        // local-use NAT64 /96 layout of 198.51.100.200 (excluded IP)
		"64:ff9b::c633:6405",          // well-known NAT64
		"2002:c633:6405::1",           // 6to4
		"2001:db8::5efe:c633:6405",    // ISATAP under an owned /64
		"::c633:64c8",                 // IPv4-compatible
		"2001:0:c633:6405::ffff:ffff", // Teredo server 198.51.100.5
	} {
		if !s.IsExcludedAddr(addrs(a)[0]) {
			t.Errorf("IsExcludedAddr(%s) = false; the embedded IPv4 is excluded", a)
		}
	}
	for _, a := range []string{"198.51.100.130", "2001:db8::1", "64:ff9b:1:c633:64:820a:c633:6482", "2002:c633:6482::1"} {
		if s.IsExcludedAddr(addrs(a)[0]) {
			t.Errorf("IsExcludedAddr(%s) = true; nothing in it is excluded", a)
		}
	}
}

// Ownership is not widened: an owned IPv4 does not make its NAT64 or 6to4 form owned.
func TestIsOwnedAddrIgnoresEmbeddedIPv4(t *testing.T) {
	s := embeddedScope(t)
	for _, a := range []string{"64:ff9b::c633:6482", "::ffff:0:c633:6482", "2001:0:c633:6482::1"} {
		if s.IsOwnedAddr(addrs(a)[0]) {
			t.Errorf("IsOwnedAddr(%s) = true; an embedded owned IPv4 must not make the address owned", a)
		}
	}
}

// End to end through Guard.Check, the decision every active ASM action dials by.
func TestGuardRefusesExcludedAndControlPlaneEmbeddedIPv4(t *testing.T) {
	s := embeddedScope(t)
	r := newFakeResolver(map[string]Resolution{
		"nat64.example.test":  res("64:ff9b:1:c633:64:500::"),
		"sixto4.example.test": res("2002:c633:6405::1"),
		"ok.example.test":     res("2001:db8::10"),
	})
	g := NewGuard(s, r)
	for _, c := range []struct{ host, reason string }{
		{"64:ff9b:1:c633:64:500::", ReasonExcluded},
		{"64:ff9b:1::c633:64c8", ReasonExcluded},
		{"2002:c633:6405::1", ReasonExcluded},
		{"nat64.example.test", ReasonExcluded},
		{"sixto4.example.test", ReasonExcluded},
		{"64:ff9b:1::a9fe:a9fe", ReasonControlPlane},   // metadata 169.254.169.254 via owned local-use NAT64
		{"64:ff9b:1:7f00:0:100::", ReasonControlPlane}, // loopback 127.0.0.1, /48 layout
	} {
		d := g.Check(context.Background(), c.host)
		if d.Allowed || d.Reason != c.reason {
			t.Errorf("Check(%s) = allowed=%v reason=%q, want refused with %q", c.host, d.Allowed, d.Reason, c.reason)
		}
	}
	for _, h := range []string{"2001:db8::10", "ok.example.test", "198.51.100.130", "2002:c633:6482::1", "64:ff9b:1:c633:64:820a:c633:6482"} {
		if d := g.Check(context.Background(), h); !d.Allowed {
			t.Errorf("Check(%s) refused with %q; an owned, non-excluded target must stay allowed", h, d.Reason)
		}
	}
}
