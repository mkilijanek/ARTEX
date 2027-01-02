package agent

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// #889 / GHSA-9v26: behind any proxy the proxy resolves the destination NAME itself, so the address a rule judged is
// not the address reached. An IP-based allow rule (or a scope CIDR a resolved address needs) is name-only there, and
// the call is refused with a fixed code instead. Domain and url rules are name-based and keep working, a literal
// address is sent as it is and stays enforceable, and nothing about the block rules or the denylist changes.

const codeProxyIPScope = "TARGET_PROXY_IP_SCOPE"

func proxyScopeResolver() *fakeResolver {
	return newFakeResolver(map[string][]string{
		"api.vendor.test":   {"203.0.113.10"},
		"other.vendor.test": {"198.51.100.4"},
		"meta.vendor.test":  {"169.254.169.254"},
	})
}

// Every proxy the guard knows goes through checkURL: the configured proxy (per-tool, recording, global) is the
// fetch's proxy argument here. The stand-in proxy answers PROXIED and records what it was asked for.
func TestProxiedNameWithIPOnlyAllowRuleIsRefused(t *testing.T) {
	ipKinds := []struct{ kind, pattern string }{
		{"cidr", "203.0.113.0/24"},
		{"exact_ip", "203.0.113.10"},
		{"fuzzy_ip", "203.0.113"},
	}
	for _, c := range ipKinds {
		t.Run(c.kind+" allow rule, name target, through a proxy", func(t *testing.T) {
			px := newStandInProxy(t)
			setTestTargetPolicy(t, staticRules(nil, []db.AssetInterceptRule{rule(c.kind, c.pattern)}), testControlPlane("1", proxyScopeResolver()), false)
			logs := captureLog(t)
			requireDecision(t, fetchURLs(t, policyRI, px.URL(), "http://api.vendor.test/ok")[0], codeProxyIPScope)
			if n := len(px.Seen()); n != 0 {
				t.Fatalf("the proxy was asked for a destination only an IP rule admitted: %+v", px.Seen())
			}
			if line := logs.String(); !strings.Contains(line, logPolicyDecision+codeProxyIPScope) || strings.Contains(line, "api.vendor.test") || strings.Contains(line, "203.0.113") {
				t.Fatalf("decision log line missing or not content-free: %q", line)
			}
		})
	}
	t.Run("the refusal text is fixed and names no host, address or rule", func(t *testing.T) {
		px := newStandInProxy(t)
		setTestTargetPolicy(t, staticRules(nil, []db.AssetInterceptRule{rule("cidr", "203.0.113.0/24")}), testControlPlane("1", proxyScopeResolver()), false)
		got := fetchURLs(t, policyRI, px.URL(), "http://api.vendor.test/ok")[0]
		for _, leak := range []string{"api.vendor.test", "203.0.113", "cidr"} {
			if strings.Contains(got.Text, leak) {
				t.Fatalf("the refusal carries %q: %q", leak, truncateForLog(got.Text))
			}
		}
	})
}

// Allowed use: name-based rules work through a proxy, as does a destination without allow rules, a literal address
// and a direct call that an IP rule admits (the dial is pinned there).
func TestProxiedNameWithNameBasedRulesStillWorks(t *testing.T) {
	cases := []struct {
		name  string
		allow []db.AssetInterceptRule
		url   string
	}{
		{"exact_domain", []db.AssetInterceptRule{rule("exact_domain", "api.vendor.test")}, "http://api.vendor.test/ok"},
		{"fuzzy_domain", []db.AssetInterceptRule{rule("fuzzy_domain", "vendor.test")}, "http://api.vendor.test/ok"},
		{"exact_url", []db.AssetInterceptRule{rule("exact_url", "http://api.vendor.test/ok")}, "http://api.vendor.test/ok"},
		{"fuzzy_url", []db.AssetInterceptRule{rule("fuzzy_url", "http://api.vendor.test/")}, "http://api.vendor.test/ok"},
		{"a domain rule next to an IP rule: the name rule admits it", []db.AssetInterceptRule{rule("cidr", "203.0.113.0/24"), rule("exact_domain", "api.vendor.test")}, "http://api.vendor.test/ok"},
		{"no allow rules", nil, "http://api.vendor.test/ok"},
		{"a literal address an IP rule admits", []db.AssetInterceptRule{rule("cidr", "203.0.113.0/24")}, "http://203.0.113.10/ok"},
		{"a literal address an exact_ip rule admits", []db.AssetInterceptRule{rule("exact_ip", "203.0.113.10")}, "http://203.0.113.10/ok"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			px := newStandInProxy(t)
			setTestTargetPolicy(t, staticRules(nil, c.allow), testControlPlane("1", proxyScopeResolver()), false)
			requireFetched(t, fetchURLs(t, policyRI, px.URL(), c.url)[0], "PROXIED")
			if len(px.Seen()) != 1 {
				t.Fatalf("the proxy saw %+v", px.Seen())
			}
		})
	}
	t.Run("direct call: an IP rule admits the name and the dial is pinned to its address", func(t *testing.T) {
		lab := newLabTarget(t, "127.0.0.2:0", false)
		res := newFakeResolver(map[string][]string{"lab.vendor.test": {"127.0.0.2"}})
		setTestTargetPolicy(t, staticRules(nil, []db.AssetInterceptRule{rule("cidr", "127.0.0.2/32")}), testControlPlane("1", res), false)
		requireFetched(t, fetchURLs(t, policyRI, "", "http://lab.vendor.test:"+lab.port+"/ok")[0], "lab-ok")
		requireHits(t, "lab", lab, 1)
	})
}

// A redirect hop is a destination like the first URL: a hop to a name that only an IP rule admits is refused behind
// a proxy and the proxy is not asked for it.
func TestProxiedRedirectHopWithIPOnlyAllowRuleIsRefused(t *testing.T) {
	a := newLabTarget(t, "127.0.0.2:0", false)
	px := newStandInProxy(t, a)
	setTestTargetPolicy(t, staticRules(nil, []db.AssetInterceptRule{rule("cidr", "127.0.0.2/32"), rule("cidr", "203.0.113.0/24")}), testControlPlane("1", proxyScopeResolver()), false)
	out := fetchURLs(t, policyRI, px.URL(), redirectTo(a, "http://api.vendor.test/next"))
	requireDecision(t, out[0], codeProxyIPScope)
	if px.SawURL("http://api.vendor.test/next") {
		t.Fatalf("the proxy was asked for the hop: %+v", px.Seen())
	}
}

// Cross-checks: the new refusal never replaces a block rule or the control-plane denylist (#961), which run first.
func TestProxyIPScopeKeepsBlockRulesAndTheDenylist(t *testing.T) {
	ipAllow := []db.AssetInterceptRule{rule("cidr", "203.0.113.0/24"), rule("cidr", "169.254.0.0/16")}
	t.Run("a block rule on the name still reports TARGET_BLOCKED", func(t *testing.T) {
		px := newStandInProxy(t)
		setTestTargetPolicy(t, staticRules([]db.AssetInterceptRule{rule("exact_domain", "api.vendor.test")}, ipAllow), testControlPlane("1", proxyScopeResolver()), false)
		requireDecision(t, fetchURLs(t, policyRI, px.URL(), "http://api.vendor.test/ok")[0], codeBlocked)
	})
	t.Run("an IP block rule on the resolved address still reports TARGET_BLOCKED", func(t *testing.T) {
		px := newStandInProxy(t)
		setTestTargetPolicy(t, staticRules([]db.AssetInterceptRule{rule("cidr", "203.0.113.0/24")}, ipAllow), testControlPlane("1", proxyScopeResolver()), false)
		requireDecision(t, fetchURLs(t, policyRI, px.URL(), "http://api.vendor.test/ok")[0], codeBlocked)
	})
	t.Run("a name that resolves to the metadata range still reports TARGET_CONTROL_PLANE", func(t *testing.T) {
		px := newStandInProxy(t)
		setTestTargetPolicy(t, staticRules(nil, ipAllow), testControlPlane("1", proxyScopeResolver()), false)
		requireDecision(t, fetchURLs(t, policyRI, px.URL(), "http://meta.vendor.test/latest")[0], codeControlPlane)
	})
	t.Run("a block rule wins over a literal the IP rule admits", func(t *testing.T) {
		px := newStandInProxy(t)
		setTestTargetPolicy(t, staticRules([]db.AssetInterceptRule{rule("exact_ip", "203.0.113.10")}, ipAllow), testControlPlane("1", proxyScopeResolver()), false)
		requireDecision(t, fetchURLs(t, policyRI, px.URL(), "http://203.0.113.10/ok")[0], codeBlocked)
	})
}

// #944: in required mode the scope still decides before any name is resolved. Behind a proxy an out-of-scope name is
// refused by the scope with no lookup and the proxy is not asked; the new refusal does not move that order.
func TestProxyIPScopeRequiredModeKeepsScopeBeforeDNS(t *testing.T) {
	table := map[string][]string{"secret-label.exfil.test": {"203.0.113.10"}, domainLabHost: {"203.0.113.11"}, "localhost": {"127.0.0.1"}}
	ctx, log := scopeBeforeDNSCtx(t, []string{domainLabHost}, []string{"127.0.0.1/32"}, table)
	px := newStandInProxy(t)
	out := runWebFetchCtx(t, ctx, px.URL(), "http://secret-label.exfil.test/")
	requireRefusedWith(t, out, SandboxEgressDenied)
	if n := log.count("secret-label.exfil.test"); n != 0 {
		t.Fatalf("out-of-scope name resolved %d time(s)", n)
	}
	if len(px.Seen()) != 0 {
		t.Fatalf("proxy saw %+v", px.Seen())
	}
	t.Run("in-scope name with a public address still works through the proxy", func(t *testing.T) {
		requireFetched(t, runWebFetchCtx(t, ctx, px.URL(), "http://"+domainLabHost+"/ok"), "PROXIED")
	})
}

// The task scope admits a name by its domains, which is name-based and keeps working through a proxy, in required
// mode and with the sandbox off. A literal address in a scope CIDR is sent as it is and stays enforceable. (Residual,
// open for the owner: the scope's address filter, which lifts the default denial of a private address for a scope
// CIDR, is applied to the local resolution only behind a proxy.)
func TestProxyScopeDomainNamesKeepWorking(t *testing.T) {
	t.Run("required mode", func(t *testing.T) {
		table := map[string][]string{domainLabHost: {"203.0.113.11"}, "localhost": {"127.0.0.1"}}
		ctx, _ := scopeBeforeDNSCtx(t, []string{domainLabHost}, []string{"127.0.0.1/32"}, table)
		px := newStandInProxy(t)
		requireFetched(t, runWebFetchCtx(t, ctx, px.URL(), "http://"+domainLabHost+"/ok"), "PROXIED")
	})
	t.Run("sandbox off, task scope", func(t *testing.T) {
		withScope(t, []string{"in.test"}, []string{"10.0.0.0/8"}, nil)
		px := newStandInProxy(t)
		scopeGuard(t, map[string][]string{"in.test": {"203.0.113.7"}, "out.test": {"203.0.113.8"}})
		g := NewTargetGuard(px.URL(), false)
		for name, ctx := range map[string]context.Context{"task": taskCtx(), "retest": retestCtx()} {
			for _, u := range []string{"http://in.test/", "http://10.9.9.9/"} { // a scope-domain name; a literal inside the scope CIDR
				pu, _ := url.Parse(u)
				if _, err := g.Check(ctx, pu); err != nil {
					t.Fatalf("%s %s: refused behind a proxy: %v", name, u, err)
				}
			}
			for _, u := range []string{"http://out.test/", "http://198.51.100.5/"} { // outside the scope: still refused
				pu, _ := url.Parse(u)
				_, err := g.Check(ctx, pu)
				wantCode(t, err, TaskScopeDenied)
			}
		}
	})
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var te *TargetError
	if !errors.As(err, &te) || te.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}
