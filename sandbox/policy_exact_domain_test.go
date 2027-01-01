package sandbox

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

// GHSA-rh6h-27q3-r5hw (#869): an exact scope domain admits the host itself and
// nothing below or beside it; a suffix scope domain keeps admitting subdomains.

const (
	exactHost  = "app.example.test"
	suffixHost = "corp.example.test"
)

func exactPolicy(t *testing.T, domains []string) *EgressPolicy {
	t.Helper()
	p, err := NewEgressPolicy("rh6h", domains, nil, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	// Every name answers a public documentation address: no lookup leaves the process.
	p.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}
	return p
}

// exactDomainCases is the bypass class: names a suffix reading of an exact entry admits.
var exactDomainCases = []struct {
	host string
	want bool
}{
	{exactHost, true},
	{"APP.Example.TEST", true},
	{exactHost + ".", true},
	{"sub." + exactHost, false},
	{"a.b." + exactHost, false},
	{"www." + exactHost + ".", false},
	{"evil" + exactHost, false},
	{"evil-" + exactHost, false},
	{exactHost + ".evil.test", false},
	{"example.test", false}, // the parent of an exact entry is not in scope either
	{suffixHost, true},
	{"sub." + suffixHost, true},
	{"a.b." + suffixHost, true},
	{"evil" + suffixHost, false},
	{"=" + exactHost, false},
	{"x.=" + exactHost, false},
}

// Every enforcement point (egress proxy dial, panel URL check, caller-resolved
// check) gives an exact entry the same exact meaning.
func TestEgressPolicyExactDomainAllEnforcementPoints(t *testing.T) {
	p := exactPolicy(t, []string{ExactDomainEntry(exactHost), suffixHost})
	ctx := context.Background()
	for _, tc := range exactDomainCases {
		if got := p.domainAllowed(tc.host); got != tc.want {
			t.Errorf("domainAllowed(%q)=%v, want %v", tc.host, got, tc.want)
		}
		if _, err := p.ResolveAndCheck(ctx, tc.host); (err == nil) != tc.want {
			t.Errorf("ResolveAndCheck(%q) err=%v, want allowed=%v", tc.host, err, tc.want)
		}
		if err := p.CheckURL(ctx, "https://"+tc.host+"/"); (err == nil) != tc.want {
			t.Errorf("CheckURL(%q) err=%v, want allowed=%v", tc.host, err, tc.want)
		}
		if _, err := p.AllowedAddrs(tc.host, nil); (err == nil) != tc.want {
			t.Errorf("AllowedAddrs(%q) err=%v, want allowed=%v", tc.host, err, tc.want)
		}
	}
}

func TestExactDomainEntryParsing(t *testing.T) {
	for in, want := range map[string]string{
		"App.Example.Test.":   "=app.example.test",
		"  app.example.test ": "=app.example.test",
		"":                    "",
		" . ":                 "",
	} {
		if got := ExactDomainEntry(in); got != want {
			t.Errorf("ExactDomainEntry(%q)=%q, want %q", in, got, want)
		}
	}
	p := exactPolicy(t, []string{"=App.Example.Test.", " = ", "=", "*.wild.example.test", ".dot.example.test", "plain.example.test"})
	if len(p.ExactDomains) != 1 || p.ExactDomains[0] != exactHost {
		t.Fatalf("ExactDomains=%v, want [%s]", p.ExactDomains, exactHost)
	}
	// Suffix parsing is unchanged; an exact entry never lands among the suffixes.
	if want := []string{"wild.example.test", "dot.example.test", "plain.example.test"}; strings.Join(p.Domains, ",") != strings.Join(want, ",") {
		t.Fatalf("Domains=%v, want %v", p.Domains, want)
	}
	// An exact entry and a suffix entry for the same name: the suffix still covers subdomains.
	both := exactPolicy(t, []string{ExactDomainEntry(exactHost), exactHost})
	if !both.domainAllowed("sub." + exactHost) {
		t.Fatal("a suffix entry next to an exact entry for the same name lost its subdomains")
	}
}

// The egress proxy container gets the scope through ARTEX_SCOPE_DOMAINS (a CSV
// built in ensureTask) and recreates the proxy when the scope fingerprint changes.
func TestExactDomainEnvRoundTripAndFingerprint(t *testing.T) {
	domains := []string{ExactDomainEntry(exactHost), suffixHost}
	env := strings.Join(domains, ",")  // as ensureTask writes ARTEX_SCOPE_DOMAINS
	p := exactPolicy(t, ParseCSV(env)) // as cmd/artex-egress-proxy reads it
	for _, tc := range exactDomainCases {
		if got := p.domainAllowed(tc.host); got != tc.want {
			t.Errorf("after env round trip: domainAllowed(%q)=%v, want %v", tc.host, got, tc.want)
		}
	}
	exact := scopeFingerprint([]string{ExactDomainEntry(exactHost)}, nil)
	suffix := scopeFingerprint([]string{exactHost}, nil)
	if exact == suffix {
		t.Fatalf("scope fingerprint %q does not change with exactness: the running proxy would keep the old scope", exact)
	}
}

// An egress proxy image built before exact entries existed reads "=host" as a
// suffix. It must deny, not admit: the names that suffix matches carry "=", and
// the pure-Go resolver of the CGO_ENABLED=0 image refuses them before any query.
func TestExactDomainEntryFailsClosedOnLegacyProxy(t *testing.T) {
	entry := ExactDomainEntry(exactHost)
	legacyAllowed := func(host string) bool { // domainAllowed before GHSA-rh6h-27q3-r5hw
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		s := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(entry), "*."), "."), ".")
		return h != "" && (h == s || strings.HasSuffix(h, "."+s))
	}
	for _, tc := range exactDomainCases {
		if legacyAllowed(tc.host) && !strings.Contains(tc.host, ExactDomainPrefix) {
			t.Errorf("legacy proxy admits %q for %q", tc.host, entry)
		}
	}
	r := &net.Resolver{PreferGo: true}
	for _, h := range []string{entry, "x." + entry} {
		if !legacyAllowed(h) {
			continue
		}
		if addrs, err := r.LookupNetIP(context.Background(), "ip", h); err == nil {
			t.Errorf("pure-Go resolver resolved %q to %v: a legacy proxy would admit it", h, addrs)
		}
	}
}

// The policy is shared read-only by every connection the proxy serves.
func TestExactDomainPolicyConcurrentUse(t *testing.T) {
	p := exactPolicy(t, []string{ExactDomainEntry(exactHost), suffixHost})
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, tc := range exactDomainCases {
				if got := p.domainAllowed(tc.host); got != tc.want {
					t.Errorf("concurrent domainAllowed(%q)=%v, want %v", tc.host, got, tc.want)
				}
				_, _ = p.ResolveAndCheck(context.Background(), tc.host)
			}
		}()
	}
	wg.Wait()
}
