package db

import "testing"

// The asset gate (insert_assets / add_intent) must judge a host the way egress dials
// it: an IDNA-equivalent, upper-case, trailing-dot or alternative IP spelling of a
// blocked target is the same target (#842, GHSA-3vq4-8vww-6v2r). The table covers
// both sides: a non-canonical candidate against a canonical rule, and a
// non-canonical rule against a canonical candidate.
func TestAssetGateCanonicalEquivalence(t *testing.T) {
	rule := func(kind, pattern string) []AssetInterceptRule {
		return []AssetInterceptRule{{Kind: kind, Pattern: pattern, Enabled: true}}
	}
	type tc struct {
		name               string
		block              []AssetInterceptRule
		domains, ips, urls []string
		wantBlocked        bool
	}
	cases := []tc{
		// seeded-style fuzzy_domain suffix rules
		{"fuzzy .gov ideographic full stop", rule("fuzzy_domain", ".gov"), []string{"agency\u3002gov"}, nil, nil, true},
		{"fuzzy .gov fullwidth full stop", rule("fuzzy_domain", ".gov"), []string{"agency\uff0egov"}, nil, nil, true},
		{"fuzzy .gov halfwidth ideographic stop", rule("fuzzy_domain", ".gov"), []string{"agency\uff61gov"}, nil, nil, true},
		{"fuzzy .gov fullwidth letters", rule("fuzzy_domain", ".gov"), []string{"agency.\uff47\uff4f\uff56"}, nil, nil, true},
		{"fuzzy .edu upper case", rule("fuzzy_domain", ".edu"), []string{"WWW.UNIV.EDU"}, nil, nil, true},
		{"fuzzy .gov trailing dot", rule("fuzzy_domain", ".gov"), []string{"agency.gov."}, nil, nil, true},
		{"fuzzy .gov in url host ideographic", rule("fuzzy_domain", ".gov"), nil, nil, []string{"https://agency\u3002gov/login"}, true},
		{"fuzzy_url .gov in url host fullwidth", rule("fuzzy_url", ".gov/"), nil, nil, []string{"https://agency\uff0egov/x"}, true},
		{"fuzzy rule pattern in fullwidth", rule("fuzzy_domain", "\uff0egov"), []string{"agency.gov"}, nil, nil, true},
		// exact_domain
		{"exact domain trailing dot candidate", rule("exact_domain", "blocked.example"), []string{"blocked.example."}, nil, nil, true},
		{"exact domain trailing dot rule", rule("exact_domain", "blocked.example."), []string{"blocked.example"}, nil, nil, true},
		{"exact domain IDN rule vs punycode candidate", rule("exact_domain", "b\u00fccher.example"), []string{"xn--bcher-kva.example"}, nil, nil, true},
		{"exact domain punycode rule vs IDN candidate", rule("exact_domain", "xn--bcher-kva.example"), []string{"B\u00dcCHER.example"}, nil, nil, true},
		// IP spellings
		{"exact_ip v4-mapped rule", rule("exact_ip", "::ffff:127.0.0.1"), nil, []string{"127.0.0.1"}, nil, true},
		{"exact_ip upper-case v6 rule", rule("exact_ip", "2001:DB8::1"), nil, []string{"2001:db8::1"}, nil, true},
		{"exact_ip expanded v6 rule", rule("exact_ip", "2001:db8:0:0:0:0:0:1"), nil, []string{"2001:db8::1"}, nil, true},
		{"exact_ip expanded v6 candidate", rule("exact_ip", "2001:db8::1"), nil, []string{"2001:0DB8:0000::0001"}, nil, true},
		{"exact_ip legacy v4 host as domain", rule("exact_ip", "127.0.0.1"), []string{"127.1"}, nil, nil, true},
		{"cidr vs v4-mapped candidate", rule("cidr", "10.0.0.0/8"), nil, []string{"::ffff:10.1.2.3"}, nil, true},
		{"cidr vs url host decimal ip", rule("cidr", "127.0.0.0/8"), nil, nil, []string{"http://2130706433/"}, true},
		{"fuzzy_ip upper-case rule", rule("fuzzy_ip", "2001:DB8:"), nil, []string{"2001:db8::5"}, nil, true},
		// negatives: legitimate targets stay allowed
		{"neg: lookalike not .gov", rule("fuzzy_domain", ".gov"), []string{"gov-news.example.com"}, nil, nil, false},
		{"neg: different host", rule("exact_domain", "blocked.example"), []string{"allowed.example"}, nil, nil, false},
		{"neg: different ip", rule("exact_ip", "::ffff:127.0.0.1"), nil, []string{"127.0.0.2"}, nil, false},
		{"neg: cidr outside", rule("cidr", "10.0.0.0/8"), nil, []string{"11.0.0.1"}, nil, false},
		{"neg: ordinary domain", rule("fuzzy_domain", ".edu"), []string{"shop.example.com"}, nil, nil, false},
	}
	for _, c := range cases {
		d := EvaluateAssetGate(c.block, nil, c.domains, c.ips, c.urls)
		if d.Allowed == c.wantBlocked {
			t.Errorf("%s: allowed=%v, want blocked=%v (reason %q)", c.name, d.Allowed, c.wantBlocked, d.Reason)
		}
	}
}

// TestAssetGateAllowRulesCanonical: an equivalent spelling of an allowed target is
// allowed, a non-equivalent one is not; and a host that cannot be canonicalised is
// refused whenever any rule is enabled (fail closed).
func TestAssetGateAllowRulesCanonical(t *testing.T) {
	allow := []AssetInterceptRule{{Kind: "exact_domain", Pattern: "scope.example", Enabled: true}}
	for _, d := range []string{"SCOPE.example", "scope.example.", "scope\u3002example"} {
		if got := EvaluateAssetGate(nil, allow, []string{d}, nil, nil); !got.Allowed {
			t.Errorf("equivalent spelling %q refused: %s", d, got.Reason)
		}
	}
	if got := EvaluateAssetGate(nil, allow, []string{"other.example"}, nil, nil); got.Allowed {
		t.Error("non-allowed host allowed")
	}
	block := []AssetInterceptRule{{Kind: "fuzzy_domain", Pattern: ".gov", Enabled: true}}
	for _, d := range []string{"bad\u3002\u3002gov", "x\u2488gov"} { // empty label / IDNA-rejected
		if got := EvaluateAssetGate(block, nil, []string{d}, nil, nil); got.Allowed {
			t.Errorf("uncanonicalisable host %q allowed with block rules enabled", d)
		}
	}
	// No enabled rule: the gate is inert, as before.
	if got := EvaluateAssetGate(nil, nil, []string{"bad\u3002\u3002gov"}, nil, nil); !got.Allowed {
		t.Errorf("inert gate refused: %s", got.Reason)
	}
}
