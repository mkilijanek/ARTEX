package asm

import (
	"strings"
	"testing"
)

func TestScopeSeedIPs(t *testing.T) {
	base := "owned_cidrs: [203.0.113.0/24]\nexclusions:\n  ips: [203.0.113.9]\n"
	s, err := ParseScope([]byte(base+"seed_ips: [203.0.113.5, ' 203.0.113.6 ', '::ffff:203.0.113.5', 203.0.113.5]\n"), ScopeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.SeedIPs) != 2 || s.SeedIPs[0].String() != "203.0.113.5" || s.SeedIPs[1].String() != "203.0.113.6" {
		t.Fatalf("seed ips = %v", s.SeedIPs)
	}
	for bad, why := range map[string]string{
		"198.51.100.1": "not inside owned_cidrs", "203.0.113.9": "is excluded", "not-an-ip": "not an IP address", "203.0.113.0/28": "not an IP address",
		"10.0.0.1": "not a public", "'::ffff:10.0.0.1'": "not a public", "127.0.0.1": "not a public", "'::1'": "not a public", "169.254.169.254": "not a public",
		"'fe80::1'": "not a public", "0.0.0.0": "not a public", "224.0.0.1": "not a public",
		strings.Repeat("203.0.113.5, ", maxScopeListItems) + "203.0.113.6": "max 5000",
	} {
		if _, err := ParseScope([]byte(base+"seed_ips: ["+bad+"]\n"), ScopeOptions{}); err == nil || !strings.Contains(err.Error(), "seed_ips") || !strings.Contains(err.Error(), why) {
			t.Errorf("%.40s: %v, want %q", bad, err, why)
		}
	}
	// An owned ASN proves no address at save, and a confirmed private range does not make its addresses seeds.
	for own, opt := range map[string]ScopeOptions{"owned_asns: [AS64500]\nseed_ips: [203.0.113.5]\n": {}, "owned_cidrs: [10.0.0.0/24]\nseed_ips: [10.0.0.1]\n": {AllowPrivate: true}} {
		if _, err := ParseScope([]byte(own), opt); err == nil || !strings.Contains(err.Error(), "seed_ips") {
			t.Errorf("%q accepted: %v", own, err)
		}
	}

	// The stored form round-trips. A scope without seed_ips keeps the stored form and the revision it had before the key
	// existed; one with seed_ips has its own revision, in any order.
	js, err := s.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	s2, err := ParseScope(js, ScopeOptions{})
	if err != nil || len(s2.SeedIPs) != 2 {
		t.Fatalf("round trip: %v %v", s2, err)
	}
	plain, err := ParseScope([]byte(base), ScopeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pj, err := plain.CanonicalJSON()
	if want := `{"seed_domains":[],"owned_cidrs":["203.0.113.0/24"],"owned_asns":[],"exclusions":{"domains":[],"cidrs":[],"ips":["203.0.113.9"]},"custom_ports":[],"sensitive_paths":[]}`; err != nil || string(pj) != want {
		t.Fatalf("stored form of a scope without seed_ips: %s %v, want %s", pj, err, want)
	}
	rev := func(sc *Scope) string {
		t.Helper()
		k, err := APIScopeRevision(sc)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	before, err := apiKey(APIInventoryKeyVersion, "scope", []string(nil), []string{"203.0.113.0/24"}, []uint32(nil),
		[]string(nil), []string{}, []string{"203.0.113.9"}, []int(nil), []string(nil), []string(nil))
	if err != nil || rev(plain) != before {
		t.Fatalf("a scope without seed_ips changed its revision (%v)", err)
	}
	swapped, err := ParseScope([]byte(base+"seed_ips: [203.0.113.6, 203.0.113.5]\n"), ScopeOptions{})
	if err != nil || rev(swapped) != rev(s) || rev(s) == before {
		t.Fatalf("revision of seed_ips: swapped %v, plain %v (%v)", rev(swapped) == rev(s), rev(s) != before, err)
	}

	// Only the listed addresses become work, nothing from the range.
	if items := SeedDiscovery(s); len(items) != 2 || items[0].Target != "203.0.113.5" || items[1].Target != "203.0.113.6" {
		t.Fatalf("discovery items = %v", items)
	}
}
