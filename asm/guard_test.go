package asm

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"testing"
	"time"
)

func testScope(t *testing.T) *Scope {
	t.Helper()
	s, err := ParseScope([]byte(`
seed_domains: [example.com]
owned_cidrs: [203.0.113.0/24, "2001:db8:1::/48"]
exclusions:
  domains: [secret.example.com]
  cidrs: [203.0.113.128/25]
  ips: ["2001:db8:1::dead"]
`), ScopeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestGuardCheck(t *testing.T) {
	r := newFakeResolver(map[string]Resolution{
		"www.example.com":    res("203.0.113.10"),
		"v6.example.com":     res("2001:db8:1::5"),
		"dual.example.com":   res("203.0.113.11", "2001:db8:1::6"),
		"mapped.example.com": res("::ffff:203.0.113.12"),
		// CNAME to a foreign (CDN) address: the resolver follows the alias
		// and reports the foreign IP.
		"cdn.example.com": {CNAMEs: []string{"d111.cloudfront.example.net"}, Addrs: addrs("198.51.100.20")},
		// Mixed owned and foreign A records: not all inside owned CIDRs.
		"mixed.example.com":  res("203.0.113.13", "198.51.100.21"),
		"mixed6.example.com": res("2001:db8:1::7", "2001:db8:ffff::1"),
		// Exclusion beats ownership: name excluded although IP is owned.
		"secret.example.com":     res("203.0.113.14"),
		"sub.secret.example.com": res("203.0.113.15"),
		// IP excluded although the name is owned.
		"inexcl.example.com":  res("203.0.113.200"),
		"inexcl6.example.com": res("2001:db8:1::dead"),
		// Owned name aliasing an excluded name.
		"alias.example.com": {CNAMEs: []string{"secret.example.com"}, Addrs: addrs("203.0.113.16")},
		// Outside seed domain but IP in owned range: still not owned.
		"other.test": res("203.0.113.17"),
		// Control plane address.
		"meta.example.com":    res("169.254.169.254"),
		"loop.example.com":    res("127.0.0.1"),
		"mixmeta.example.com": res("203.0.113.18", "169.254.169.254"),
		"empty.example.com":   {},
	})
	g := NewGuard(testScope(t), r)

	tests := []struct {
		host      string
		wantClass Class
		wantAllow bool
		wantRsn   string
		wantDial  string
	}{
		{"www.example.com", ClassOwned, true, "", "203.0.113.10"},
		{"WWW.Example.com.", ClassOwned, true, "", "203.0.113.10"},
		{"v6.example.com", ClassOwned, true, "", "2001:db8:1::5"},
		{"dual.example.com", ClassOwned, true, "", "203.0.113.11"},
		{"mapped.example.com", ClassOwned, true, "", "203.0.113.12"},
		{"cdn.example.com", ClassCandidate, false, ReasonOutOfScope, ""},
		{"mixed.example.com", ClassCandidate, false, ReasonOutOfScope, ""},
		{"mixed6.example.com", ClassCandidate, false, ReasonOutOfScope, ""},
		{"secret.example.com", ClassExcluded, false, ReasonExcluded, ""},
		{"sub.secret.example.com", ClassExcluded, false, ReasonExcluded, ""},
		{"inexcl.example.com", ClassExcluded, false, ReasonExcluded, ""},
		{"inexcl6.example.com", ClassExcluded, false, ReasonExcluded, ""},
		{"alias.example.com", ClassExcluded, false, ReasonExcluded, ""},
		{"other.test", ClassCandidate, false, ReasonOutOfScope, ""},
		{"meta.example.com", ClassCandidate, false, ReasonControlPlane, ""},
		{"loop.example.com", ClassCandidate, false, ReasonControlPlane, ""},
		{"mixmeta.example.com", ClassCandidate, false, ReasonControlPlane, ""},
		{"empty.example.com", ClassCandidate, false, ReasonResolveFailed, ""},
		{"nxdomain.example.com", ClassCandidate, false, ReasonResolveFailed, ""},
		// IP literals.
		{"203.0.113.50", ClassOwned, true, "", "203.0.113.50"},
		{"203.0.113.129", ClassExcluded, false, ReasonExcluded, ""},
		{"198.51.100.1", ClassCandidate, false, ReasonOutOfScope, ""},
		{"[2001:db8:1::99]", ClassOwned, true, "", "2001:db8:1::99"},
		{"2001:db8:1::dead", ClassExcluded, false, ReasonExcluded, ""},
		{"::ffff:203.0.113.129", ClassExcluded, false, ReasonExcluded, ""}, // mapped form cannot dodge a v4 exclusion
		{"::ffff:203.0.113.60", ClassOwned, true, "", "203.0.113.60"},
		{"169.254.169.254", ClassCandidate, false, ReasonControlPlane, ""},
		{"::1", ClassCandidate, false, ReasonControlPlane, ""},
		{"fe80::1%eth0", ClassCandidate, false, ReasonControlPlane, ""},
		// Garbage.
		{"", ClassCandidate, false, ReasonInvalidTarget, ""},
		{"exa mple.com", ClassCandidate, false, ReasonInvalidTarget, ""},
	}
	for _, tc := range tests {
		t.Run(tc.host, func(t *testing.T) {
			d := g.Check(context.Background(), tc.host)
			if d.Class != tc.wantClass || d.Allowed != tc.wantAllow || d.Reason != tc.wantRsn {
				t.Fatalf("got class=%s allowed=%v reason=%q, want %s %v %q (decision %+v)",
					d.Class, d.Allowed, d.Reason, tc.wantClass, tc.wantAllow, tc.wantRsn, d)
			}
			if tc.wantAllow {
				if d.Checked != netip.MustParseAddr(tc.wantDial) {
					t.Errorf("checked %v, want %s", d.Checked, tc.wantDial)
				}
				if (d.Err() != nil) || d.DialAddr("443") == "" {
					t.Error("allowed decision must have no error and a dial address")
				}
			} else {
				if d.Checked.IsValid() {
					t.Errorf("denied decision carries a dial address %v", d.Checked)
				}
				err := d.Err()
				var de *DenyError
				if !errors.Is(err, ErrOutOfScope) || !errors.As(err, &de) || de.Reason != tc.wantRsn {
					t.Errorf("Err() = %v", err)
				}
			}
		})
	}
}

func TestGuardDialAddr(t *testing.T) {
	g := NewGuard(testScope(t), newFakeResolver(map[string]Resolution{"v6.example.com": res("2001:db8:1::5")}))
	d := g.Check(context.Background(), "v6.example.com")
	if got := d.DialAddr("443"); got != "[2001:db8:1::5]:443" {
		t.Errorf("DialAddr = %q", got)
	}
}

func TestGuardResolvesOnce(t *testing.T) {
	r := newFakeResolver(map[string]Resolution{"www.example.com": res("203.0.113.10")})
	g := NewGuard(testScope(t), r)
	d := g.Check(context.Background(), "www.example.com")
	_ = d.DialAddr("80")
	if r.calls["www.example.com"] != 1 {
		t.Errorf("resolved %d times, want exactly 1", r.calls["www.example.com"])
	}
}

func TestGuardExcludedNameIsNeverResolved(t *testing.T) {
	r := newFakeResolver(map[string]Resolution{"secret.example.com": res("203.0.113.14")})
	g := NewGuard(testScope(t), r)
	if d := g.Check(context.Background(), "secret.example.com"); d.Reason != ReasonExcluded {
		t.Fatalf("got %+v", d)
	}
	if n := r.calls["secret.example.com"]; n != 0 {
		t.Errorf("an excluded name caused %d DNS queries", n)
	}
}

// DNS rebinding: the guard returns the address it validated; a second lookup
// that would now answer with a foreign IP is irrelevant because callers dial
// Decision.Checked only. This pins that contract.
func TestGuardPinnedAddressSurvivesRebinding(t *testing.T) {
	r := newFakeResolver(map[string]Resolution{"www.example.com": res("203.0.113.10")})
	g := NewGuard(testScope(t), r)
	d := g.Check(context.Background(), "www.example.com")
	r.mu.Lock()
	r.table["www.example.com"] = res("169.254.169.254") // attacker flips the record
	r.mu.Unlock()
	if d.Checked != netip.MustParseAddr("203.0.113.10") || d.DialAddr("80") != "203.0.113.10:80" {
		t.Fatalf("pinned address moved: %+v", d)
	}
	// A fresh Check sees the new record and refuses it.
	if d2 := g.Check(context.Background(), "www.example.com"); d2.Allowed {
		t.Fatalf("rebound record accepted: %+v", d2)
	}
}

func TestGuardWindowClosed(t *testing.T) {
	clk := newFakeClock()
	end := clk.Now().Add(time.Hour)
	r := newFakeResolver(map[string]Resolution{"www.example.com": res("203.0.113.10")})
	g := NewGuard(testScope(t), r, WithClock(clk), WithWindowEnd(end))
	if d := g.Check(context.Background(), "www.example.com"); !d.Allowed {
		t.Fatalf("inside window: %+v", d)
	}
	clk.Advance(time.Hour) // exactly at the end: closed
	d := g.Check(context.Background(), "www.example.com")
	if d.Allowed || d.Reason != ReasonWindowClosed {
		t.Fatalf("at window end: %+v", d)
	}
	if r.calls["www.example.com"] != 1 {
		t.Error("a closed window must not cause a lookup")
	}
}

func TestClassifyPure(t *testing.T) {
	s := testScope(t)
	tests := []struct {
		name   string
		host   string
		cnames []string
		addrs  []netip.Addr
		want   Class
	}{
		{"owned", "a.example.com", nil, addrs("203.0.113.1"), ClassOwned},
		{"seed itself", "example.com", nil, addrs("203.0.113.1"), ClassOwned},
		{"lookalike suffix", "badexample.com", nil, addrs("203.0.113.1"), ClassCandidate},
		{"lookalike prefix", "example.com.evil.test", nil, addrs("203.0.113.1"), ClassCandidate},
		{"no addrs", "a.example.com", nil, nil, ClassCandidate},
		{"excluded ip wins over owned name", "a.example.com", nil, addrs("203.0.113.1", "203.0.113.130"), ClassExcluded},
		{"excluded cname", "a.example.com", []string{"x.secret.example.com"}, addrs("203.0.113.1"), ClassExcluded},
		{"foreign cname ok when ips owned", "a.example.com", []string{"x.vendor.test"}, addrs("203.0.113.1"), ClassOwned},
	}
	for _, tc := range tests {
		if got := s.Classify(tc.host, tc.cnames, tc.addrs); got != tc.want {
			t.Errorf("%s: got %s want %s", tc.name, got, tc.want)
		}
	}
}

func TestClassOwnership(t *testing.T) {
	if ClassOwned.Ownership() != "owned" || ClassCandidate.Ownership() != "unverified" || ClassExcluded.Ownership() != "unverified" {
		t.Error("ownership strings")
	}
}

func TestCheckRedirect(t *testing.T) {
	r := newFakeResolver(map[string]Resolution{
		"www.example.com":    res("203.0.113.10"),
		"api.example.com":    res("203.0.113.11"),
		"cdn.example.com":    res("198.51.100.20"),
		"secret.example.com": res("203.0.113.14"),
		"evil.test":          res("198.51.100.99"),
		"rebind.example.com": res("169.254.169.254"),
	})
	g := NewGuard(testScope(t), r)
	base, _ := url.Parse("https://www.example.com/start")

	tests := []struct {
		name, loc string
		want      bool
		reason    string
		wantURL   string
	}{
		{"relative path", "/login", true, "", "https://www.example.com/login"},
		{"relative host-less", "next?x=1", true, "", "https://www.example.com/next?x=1"},
		{"same scope other host", "https://api.example.com/v1", true, "", "https://api.example.com/v1"},
		{"scheme-relative in scope", "//api.example.com/x", true, "", "https://api.example.com/x"},
		{"leaves scope to foreign host", "https://evil.test/", false, ReasonOutOfScope, ""},
		{"leaves scope to CDN", "https://cdn.example.com/a", false, ReasonOutOfScope, ""},
		{"to excluded host", "https://secret.example.com/", false, ReasonExcluded, ""},
		{"to IP literal outside", "http://198.51.100.1/", false, ReasonOutOfScope, ""},
		{"to metadata IP", "http://169.254.169.254/latest/meta-data", false, ReasonControlPlane, ""},
		{"to rebound name", "https://rebind.example.com/", false, ReasonControlPlane, ""},
		{"userinfo with password", "https://user:pw@www.example.com/", false, ReasonInvalidTarget, ""},
		{"userinfo lookalike", "https://evil.test@www.example.com/", false, ReasonInvalidTarget, ""},
		{"userinfo empty password", "https://admin:@www.example.com/", false, ReasonInvalidTarget, ""},
		{"ftp", "ftp://api.example.com/", false, reasonUnsupportedHop, ""},
		{"javascript", "javascript:alert(1)", false, reasonUnsupportedHop, ""},
		{"empty host", "https:///x", false, ReasonInvalidTarget, ""},
		{"bad url", "http://[::1", false, ReasonInvalidTarget, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d, u := g.CheckRedirect(context.Background(), base, tc.loc)
			if d.Allowed != tc.want || d.Reason != tc.reason {
				t.Fatalf("got %+v", d)
			}
			if tc.want {
				if u == nil || u.String() != tc.wantURL {
					t.Errorf("url %v want %s", u, tc.wantURL)
				}
			} else if u != nil {
				t.Errorf("refused hop returned url %v", u)
			}
		})
	}
}

// A chain that starts in scope and leaves it is cut at the first foreign hop.
func TestRedirectChainLeavingScope(t *testing.T) {
	r := newFakeResolver(map[string]Resolution{
		"www.example.com": res("203.0.113.10"),
		"api.example.com": res("203.0.113.11"),
		"evil.test":       res("198.51.100.99"),
	})
	g := NewGuard(testScope(t), r)
	chain := []string{"https://api.example.com/a", "https://evil.test/b", "https://www.example.com/c"}
	cur, _ := url.Parse("https://www.example.com/")
	followed := 0
	for _, loc := range chain {
		d, u := g.CheckRedirect(context.Background(), cur, loc)
		if !d.Allowed {
			break
		}
		cur = u
		followed++
	}
	if followed != 1 || cur.Host != "api.example.com" {
		t.Fatalf("followed %d hops, stopped at %s", followed, cur)
	}
}

// The guard keeps the first 64 entries of a resolution and classifies only those; what it cut is counted per family
// (distinct, normalized, not among the kept addresses) so that a caller can report its set as incomplete (owner decision
// D3-a on #386). The count does not change the classification.
func TestGuardCountsTheAddressesItCut(t *testing.T) {
	var ss []string
	for i := 1; i <= 60; i++ {
		ss = append(ss, fmt.Sprintf("203.0.113.%d", i))
	}
	ss = append(ss, "2001:db8:1::1", "2001:db8:1::2", "2001:db8:1::3", "2001:db8:1::4") // entries 61..64: kept
	// Past the cut: a duplicate of a kept address, an IPv4-mapped form of a kept one, two new IPv4 (one twice), three
	// new IPv6.
	ss = append(ss, "203.0.113.5", "::ffff:203.0.113.6", "203.0.113.61", "203.0.113.62", "203.0.113.62",
		"2001:db8:1::5", "2001:db8:1::6", "2001:db8:1::7")
	g := NewGuard(testScope(t), newFakeResolver(map[string]Resolution{"big.example.com": res(ss...)}))
	d := g.Check(context.Background(), "big.example.com")
	if len(d.Addrs) != 64 || d.CutV4 != 2 || d.CutV6 != 3 {
		t.Errorf("%d addresses, cut %d IPv4 and %d IPv6; want 64, 2 and 3", len(d.Addrs), d.CutV4, d.CutV6)
	}
	if d.Class != ClassOwned || !d.Allowed {
		t.Errorf("class %s allowed %v, want owned and allowed", d.Class, d.Allowed)
	}
	small := NewGuard(testScope(t), newFakeResolver(map[string]Resolution{"www.example.com": res("203.0.113.10", "203.0.113.10")})).
		Check(context.Background(), "www.example.com")
	if small.CutV4 != 0 || small.CutV6 != 0 {
		t.Errorf("a short answer counts a cut: %d/%d", small.CutV4, small.CutV6)
	}
}
