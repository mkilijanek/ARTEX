package sandbox

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

// GHSA-2356-2275-mcx4: operator block rules win over the allow scope in every
// enforcement point, in every spelling of the host and address.

func denyPolicy(t *testing.T) *EgressPolicy {
	t.Helper()
	cidrs := []string{"198.51.100.0/24", "2001:db8::/32"}
	for _, r := range [][2]string{
		{"exact_domain", "Bad.Example.Test."},
		{"fuzzy_domain", ".deep.example.test"},
		{"domain_suffix", "*.suf.example.test"},
		{"exact_domain", "bücher.example.test"},
		{"exact_ip", "198.51.100.7"},
		{"cidr", "198.51.100.128/25"},
		{"fuzzy_ip", "198.51.100.6"},
		{"exact_url", "https://url.example.test:8443/admin"},
		{"fuzzy_url", "path.example.test/secret"},
		{"exact_url", "/admin"}, // path-only: WebFetch only, nothing for the proxy
	} {
		cidrs = append(cidrs, DenyRuleEntries(r[0], r[1])...)
	}
	p, err := NewEgressPolicy("2356", []string{"example.test"}, cidrs, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	p.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if strings.HasPrefix(host, "multi.") {
			return []netip.Addr{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("198.51.100.7")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}
	return p
}

var denyCases = []struct {
	host string
	want bool
}{
	{"ok.example.test", true},
	{"example.test", true},
	{"bad.example.test", false},
	{"BAD.EXAMPLE.TEST.", false},
	{"ｂａｄ.example.test", false},           // full-width letters map to bad.example.test
	{"bad。example.test", false},           // ideographic full stop
	{"xn--bcher-kva.example.test", false}, // punycode of bücher
	{"BÜCHER.example.test", false},
	{"sub.bad.example.test", true}, // exact rule: only the host
	{"deep.example.test", false},
	{"x.y.deep.example.test", false},
	{"notdeep.example.test", true},
	{"suf.example.test", false},
	{"a.suf.example.test", false},
	{"url.example.test", false}, // a URL rule blocks its host for the proxy
	{"path.example.test", false},
	{"x.path.example.test", false}, // a host/path URL rule also covers subdomains, as in WebFetch
	{"x.url.example.test", true},   // a scheme URL rule names its host only
	{"admin.example.test", true},
	{"multi.example.test", false}, // one answer is blocked: the name is refused
	{"198.51.100.5", true},
	{"198.51.100.7", false},
	{"::ffff:198.51.100.7", false},
	{"198.51.100.6", false},      // fuzzy_ip 198.51.100.6
	{"198.51.100.60", true},      // ... on an octet boundary only
	{"198.51.100.200", false},    // cidr
	{"2002:c633:6407::1", false}, // 6to4 of 198.51.100.7
	{"2001:db8::1", true},
	{"\xff.example.test", false}, // cannot be normalised: refused
}

func TestEgressPolicyBlockRulesAllEnforcementPoints(t *testing.T) {
	p := denyPolicy(t)
	ctx := context.Background()
	for _, tc := range denyCases {
		host := tc.host
		lit, isIP := netip.ParseAddr(host)
		urlHost := host
		if isIP == nil && lit.Is6() {
			urlHost = "[" + host + "]"
		}
		var addrs []netip.Addr
		if isIP != nil {
			addrs, _ = p.Resolver(ctx, host)
		}
		if _, err := p.AllowedAddrs(host, addrs); (err == nil) != tc.want {
			t.Errorf("AllowedAddrs(%q) err=%v, want allowed=%v", host, err, tc.want)
		}
		if _, err := p.ResolveAndCheck(ctx, host); (err == nil) != tc.want {
			t.Errorf("ResolveAndCheck(%q) err=%v, want allowed=%v", host, err, tc.want)
		}
		if strings.ContainsRune(host, 0xff) {
			continue // not a URL host
		}
		if err := p.CheckURL(ctx, "https://"+urlHost+"/"); (err == nil) != tc.want {
			t.Errorf("CheckURL(%q) err=%v, want allowed=%v", host, err, tc.want)
		}
	}
}

func TestDenyRuleEntries(t *testing.T) {
	for _, tc := range []struct {
		kind, pattern string
		want          []string
	}{
		{"exact_domain", "bad.example.test", []string{"!exact_domain=bad.example.test"}},
		{"domain_suffix", "*.x.test", []string{"!fuzzy_domain=x.test"}},
		{"exact_url", "https://h.test/a,b", []string{"!exact_domain=h.test"}},
		{"fuzzy_url", "http://[2001:db8::1]:8080/x", []string{"!exact_ip=2001%3Adb8%3A%3A1"}},
		{"exact_url", "/admin", nil},
		{"fuzzy_url", "token=", nil},
		{"fuzzy_url", "evil.test", []string{"!fuzzy_domain=evil.test"}},
		{"exact_url", "evil.test/admin", []string{"!fuzzy_domain=evil.test"}},
		{"exact_ip", "not-an-ip", nil},
		{"cidr", "10.0.0.0/33", nil},
		{"exact_domain", "  ", nil},
		{"unknown_kind", "x.test", nil},
	} {
		got := DenyRuleEntries(tc.kind, tc.pattern)
		if strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Errorf("DenyRuleEntries(%q, %q)=%q, want %q", tc.kind, tc.pattern, got, tc.want)
		}
		for _, e := range got {
			if strings.Contains(e, ",") {
				t.Errorf("entry %q would split ARTEX_SCOPE_CIDRS", e)
			}
		}
	}
	// A malformed entry is a policy error (the proxy does not start), never ignored.
	for _, bad := range []string{"!", "!exact_domain", "!nope=x.test", "!exact_ip=zz", "!cidr=1.2.3.4/40", "!exact_domain=%zz"} {
		if _, err := NewEgressPolicy("t", nil, []string{bad}, nil); err == nil {
			t.Errorf("NewEgressPolicy accepted malformed block entry %q", bad)
		}
	}
}

// The rules ride in the CIDR list: the env round trip keeps them, the container
// fingerprint changes with them, and a proxy that predates them refuses the list
// (its parser reads every entry as an address or prefix).
func TestDenyEntriesEnvRoundTripFingerprintAndLegacyFailClosed(t *testing.T) {
	cidrs := append([]string{"198.51.100.0/24"}, DenyRuleEntries("exact_domain", "bad.example.test")...)
	cidrs = append(cidrs, DenyRuleEntries("exact_url", "https://h.test/a,b?c=d")...)
	p, err := NewEgressPolicy("t", []string{"example.test"}, ParseCSV(strings.Join(cidrs, ",")), nil)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := p.AllowedAddrs("bad.example.test", nil); err == nil {
		t.Fatal("block rule lost in the ARTEX_SCOPE_CIDRS round trip")
	}
	if scopeFingerprint(nil, cidrs) == scopeFingerprint(nil, cidrs[:1]) {
		t.Fatal("scope fingerprint does not change with block rules: a running proxy would keep the old rules")
	}
	legacyParse := func(raw string) error { // the CIDR loop of NewEgressPolicy before GHSA-2356
		if strings.Contains(raw, "/") {
			_, err := netip.ParsePrefix(raw)
			return err
		}
		_, err := netip.ParseAddr(raw)
		return err
	}
	for _, e := range cidrs[1:] {
		if legacyParse(e) == nil {
			t.Errorf("a legacy proxy would accept %q and run without the rule", e)
		}
	}
}

// The egress proxy additionally refuses its own loopback and networks, and refuses
// everything when it cannot read them (GHSA-x658).
func TestEgressPolicyProxyNeverAndLocalNetworks(t *testing.T) {
	p, err := NewEgressPolicy("t", []string{"in.test"}, []string{"0.0.0.0/0", "::/0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Never = ProxyNeverPrefixes()
	p.LocalNever = func() ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("172.30.0.0/16"), netip.MustParsePrefix("10.99.0.0/24")}, nil
	}
	for _, s := range []string{"127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "172.30.0.1", "172.30.5.6", "10.99.0.1", "2002:ac1e:1::1"} {
		if _, err := p.AllowedAddrs(s, nil); err == nil {
			t.Errorf("proxy policy admitted %s", s)
		}
		addr := netip.MustParseAddr(s)
		ctx := WithResolver(context.Background(), func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{addr}, nil })
		if _, err := p.ResolveAndCheck(ctx, "in.test"); err == nil {
			t.Errorf("proxy policy admitted in.test -> %s", s)
		}
	}
	for _, s := range []string{"203.0.113.10", "10.99.1.1", "172.31.0.1"} {
		if _, err := p.AllowedAddrs(s, nil); err != nil {
			t.Errorf("proxy policy refused in-scope %s: %v", s, err)
		}
	}
	// A name answering a never-listed and a public address is pinned to the public one.
	ctx := WithResolver(context.Background(), func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.10")}, nil
	})
	if got, err := p.ResolveAndCheck(ctx, "in.test"); err != nil || got != netip.MustParseAddr("203.0.113.10") {
		t.Errorf("ResolveAndCheck pinned %v (%v), want 203.0.113.10", got, err)
	}
	p.LocalNever = func() ([]netip.Prefix, error) { return nil, errors.New("no interfaces") }
	if _, err := p.AllowedAddrs("203.0.113.10", nil); err == nil {
		t.Error("an unreadable interface list did not refuse")
	}
	if pf, err := InterfacePrefixes(); err != nil || len(pf) == 0 {
		t.Errorf("InterfacePrefixes() = %v, %v", pf, err)
	}
}

// A policy is shared by every connection the proxy serves.
func TestEgressPolicyBlockAndNeverConcurrentUse(t *testing.T) {
	p := denyPolicy(t)
	p.Never = ProxyNeverPrefixes()
	p.LocalNever = InterfacePrefixes
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, tc := range denyCases {
				_, _ = p.ResolveAndCheck(context.Background(), tc.host)
				_, _ = p.AllowedAddrs(tc.host, nil)
			}
		}()
	}
	wg.Wait()
}
