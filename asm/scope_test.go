package asm

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const goodScope = `
seed_domains: [Example.COM, "corp.example.org."]
owned_cidrs: [203.0.113.0/24, 2001:db8:1::/48]
owned_asns: [AS64500, 64501, as64502]
exclusions:
  domains: [legacy.example.com]
  cidrs: [203.0.113.128/25]
  ips: ["2001:db8:1::dead", "198.51.100.7"]
custom_ports: [8080, 8443, 8080]
wordlist: [www, Mail, api, www]
sensitive_paths: [/.git/config, /.env, /backup.zip]
`

func TestParseScopeGood(t *testing.T) {
	s, err := ParseScope([]byte(goodScope), ScopeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"example.com", "corp.example.org"}; !reflect.DeepEqual(s.SeedDomains, want) {
		t.Errorf("seeds %v", s.SeedDomains)
	}
	if len(s.OwnedCIDRs) != 2 || s.OwnedCIDRs[0] != netip.MustParsePrefix("203.0.113.0/24") {
		t.Errorf("cidrs %v", s.OwnedCIDRs)
	}
	if want := []uint32{64500, 64501, 64502}; !reflect.DeepEqual(s.OwnedASNs, want) {
		t.Errorf("asns %v", s.OwnedASNs)
	}
	if !reflect.DeepEqual(s.CustomPorts, []int{8080, 8443}) {
		t.Errorf("ports %v (duplicates must collapse)", s.CustomPorts)
	}
	if !reflect.DeepEqual(s.Wordlist, []string{"www", "mail", "api"}) {
		t.Errorf("wordlist %v", s.Wordlist)
	}
	if len(s.Exclusions.IPs) != 2 || len(s.Exclusions.CIDRs) != 1 || len(s.Exclusions.Domains) != 1 {
		t.Errorf("exclusions %+v", s.Exclusions)
	}
}

func TestParseScopeErrors(t *testing.T) {
	tests := []struct {
		name, yaml, wantSub string
		opts                ScopeOptions
	}{
		{"empty", ``, "empty scope", ScopeOptions{}},
		{"only exclusions", "exclusions:\n  domains: [a.example.com]\n", "empty scope", ScopeOptions{}},
		{"unknown key", "seed_domains: [example.com]\nrate: 5\n", "field rate not found", ScopeOptions{}},
		{"not yaml", "seed_domains: [", "scope:", ScopeOptions{}},
		{"two docs", "seed_domains: [example.com]\n---\nseed_domains: [evil.com]\n", "multiple YAML documents", ScopeOptions{}},
		{"single label seed", "seed_domains: [com]\n", "at least 2 labels", ScopeOptions{}},
		{"wildcard seed", "seed_domains: ['*.example.com']\n", "wildcards", ScopeOptions{}},
		{"scheme in seed", "seed_domains: ['https://example.com']\n", "not a valid ASCII domain", ScopeOptions{}},
		{"unicode seed", "seed_domains: ['bücher.example']\n", "not a valid ASCII domain", ScopeOptions{}},
		{"ip as seed", "seed_domains: ['203.0.113.5']\n", "IP address", ScopeOptions{}},
		{"bad cidr", "owned_cidrs: [203.0.113.0/33]\n", "not a CIDR", ScopeOptions{}},
		{"bare ip as cidr", "owned_cidrs: [203.0.113.1]\n", "not a CIDR", ScopeOptions{}},
		{"mapped cidr", "owned_cidrs: ['::ffff:203.0.113.0/120']\n", "IPv4-mapped", ScopeOptions{}},
		{"everything", "owned_cidrs: [0.0.0.0/0]\n", "can never be owned", ScopeOptions{AllowPrivate: true}},
		{"v6 everything", "owned_cidrs: ['::/0']\n", "can never be owned", ScopeOptions{AllowPrivate: true}},
		{"loopback", "owned_cidrs: [127.0.0.0/8]\n", "can never be owned", ScopeOptions{AllowPrivate: true}},
		{"metadata", "owned_cidrs: [169.254.169.254/32]\n", "can never be owned", ScopeOptions{AllowPrivate: true}},
		{"v6 link local", "owned_cidrs: ['fe80::/10']\n", "can never be owned", ScopeOptions{AllowPrivate: true}},
		{"private unconfirmed", "owned_cidrs: [10.0.0.0/8]\n", "needs operator confirmation", ScopeOptions{}},
		{"cgnat unconfirmed", "owned_cidrs: [100.64.1.0/24]\n", "needs operator confirmation", ScopeOptions{}},
		{"ula unconfirmed", "owned_cidrs: ['fd00::/8']\n", "needs operator confirmation", ScopeOptions{}},
		{"bad asn", "owned_asns: [ASX]\n", "not an ASN", ScopeOptions{}},
		{"zero asn", "owned_asns: [0]\n", "not an ASN", ScopeOptions{}},
		{"asn too big", "owned_asns: [4294967296]\n", "not an ASN", ScopeOptions{}},
		{"bad exclusion ip", "seed_domains: [example.com]\nexclusions:\n  ips: [nope]\n", "not an IP", ScopeOptions{}},
		{"port zero", "seed_domains: [example.com]\ncustom_ports: [0]\n", "not a TCP port", ScopeOptions{}},
		{"port big", "seed_domains: [example.com]\ncustom_ports: [70000]\n", "not a TCP port", ScopeOptions{}},
		{"bad label", "seed_domains: [example.com]\nwordlist: ['a.b']\n", "not a DNS label", ScopeOptions{}},
		{"path no slash", "seed_domains: [example.com]\nsensitive_paths: [.env]\n", "must start with /", ScopeOptions{}},
		{"path query", "seed_domains: [example.com]\nsensitive_paths: ['/a?b=1']\n", "forbidden character", ScopeOptions{}},
		{"path dotdot", "seed_domains: [example.com]\nsensitive_paths: ['/a/../b']\n", "dot segments", ScopeOptions{}},
		{"path crlf", "seed_domains: [example.com]\nsensitive_paths: [\"/a\\r\\nX: y\"]\n", "forbidden character", ScopeOptions{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseScope([]byte(tc.yaml), tc.opts)
			if err == nil {
				t.Fatalf("want error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("error %q does not contain %q", err, tc.wantSub)
			}
		})
	}
}

func TestParseScopeAllowPrivateConfirmed(t *testing.T) {
	s, err := ParseScope([]byte("owned_cidrs: [10.1.0.0/16, 'fd00:1::/32']\n"), ScopeOptions{AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	if !s.IsOwnedAddr(netip.MustParseAddr("10.1.2.3")) {
		t.Error("10.1.2.3 should be owned after confirmation")
	}
}

func TestParseScopeReportsAllErrors(t *testing.T) {
	_, err := ParseScope([]byte("seed_domains: [com]\nowned_cidrs: [nope]\ncustom_ports: [0]\n"), ScopeOptions{})
	if err == nil {
		t.Fatal("want error")
	}
	for _, sub := range []string{"seed_domains", "owned_cidrs", "custom_ports"} {
		if !strings.Contains(err.Error(), sub) {
			t.Errorf("error %q lacks %q", err, sub)
		}
	}
}

func TestParseScopeSizeCap(t *testing.T) {
	if _, err := ParseScope([]byte(strings.Repeat("#", maxScopeBytes+1)), ScopeOptions{}); err == nil {
		t.Fatal("oversized scope accepted")
	}
}

func TestScopeValidateAgainstLimits(t *testing.T) {
	s, err := ParseScope([]byte("seed_domains: [example.com]\nwordlist: [a, b, c]\n"), ScopeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	l := DefaultLimits(testUA)
	l.WordlistMax = 3
	if err := s.ValidateAgainst(l); err != nil {
		t.Errorf("3 <= 3: %v", err)
	}
	l.WordlistMax = 2
	if err := s.ValidateAgainst(l); err == nil {
		t.Error("3 > 2 accepted")
	}
}

func TestWithOwnedPrefixes(t *testing.T) {
	s, _ := ParseScope([]byte("seed_domains: [example.com]\nowned_asns: [64500]\n"), ScopeOptions{})
	n, err := s.WithOwnedPrefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.77/24")})
	if err != nil {
		t.Fatal(err)
	}
	if !n.IsOwnedAddr(netip.MustParseAddr("192.0.2.5")) || s.IsOwnedAddr(netip.MustParseAddr("192.0.2.5")) {
		t.Error("prefix must be added to the copy only")
	}
	for _, bad := range []string{"10.0.0.0/8", "127.0.0.0/8", "0.0.0.0/0"} {
		if _, err := s.WithOwnedPrefixes([]netip.Prefix{netip.MustParsePrefix(bad)}); err == nil {
			t.Errorf("%s accepted as an ASN prefix", bad)
		}
	}
}

func TestParseASN(t *testing.T) {
	for in, want := range map[string]uint32{"AS1": 1, "as65000": 65000, " 4200000000 ": 4200000000} {
		got, err := ParseASN(in)
		if err != nil || got != want {
			t.Errorf("ParseASN(%q) = %d, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "AS", "ASN1", "-1", "1.5"} {
		if _, err := ParseASN(in); err == nil {
			t.Errorf("ParseASN(%q) accepted", in)
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"WWW.Example.COM.", "www.example.com", true},
		{"[2001:DB8::1]", "2001:db8::1", true},
		{"::ffff:203.0.113.5", "203.0.113.5", true},
		{"fe80::1%eth0", "fe80::1", true},
		{"203.0.113.5", "203.0.113.5", true},
		{"", "", false},
		{"exa mple.com", "", false},
		{"a..b", "", false},
		{"-a.com", "", false},
		{"*.example.com", "", false},
	}
	for _, tc := range tests {
		got, _, ok := NormalizeHost(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("NormalizeHost(%q) = %q, %v; want %q, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func FuzzParseScope(f *testing.F) {
	f.Add([]byte(goodScope))
	f.Add([]byte("owned_cidrs: [0.0.0.0/0]"))
	f.Add([]byte("&a [*a]"))
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := ParseScope(data, ScopeOptions{})
		if err != nil {
			return
		}
		// Invariant: nothing that parses may own a forbidden address.
		for _, p := range s.OwnedCIDRs {
			for _, r := range forbiddenRanges {
				if p.Overlaps(r) {
					t.Fatalf("owned %s overlaps forbidden %s", p, r)
				}
			}
		}
	})
}
