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
		// legacy IPv4 spellings in the IP field (inet_aton: short, decimal, hex, octal)
		{"exact_ip ip field short form", rule("exact_ip", "127.0.0.1"), nil, []string{"127.1"}, nil, true},
		{"exact_ip ip field decimal", rule("exact_ip", "127.0.0.1"), nil, []string{"2130706433"}, nil, true},
		{"exact_ip ip field hex short", rule("exact_ip", "127.0.0.1"), nil, []string{"0x7f.1"}, nil, true},
		{"exact_ip ip field octal", rule("exact_ip", "127.0.0.1"), nil, []string{"0177.0.0.1"}, nil, true},
		{"exact_ip ip field hex whole", rule("exact_ip", "127.0.0.1"), nil, []string{"0x7F000001"}, nil, true},
		{"cidr ip field short form", rule("cidr", "10.0.0.0/8"), nil, []string{"10.1"}, nil, true},
		{"cidr ip field octal", rule("cidr", "10.0.0.0/8"), nil, []string{"012.0.0.1"}, nil, true},
		{"cidr ip field decimal", rule("cidr", "169.254.0.0/16"), nil, []string{"2852039166"}, nil, true},
		{"fuzzy_ip ip field short form", rule("fuzzy_ip", "127.0.0."), nil, []string{"127.1"}, nil, true},
		// review probes: legacy IPv4 in the IP field
		{"cidr ip field hex dotted", rule("cidr", "10.0.0.0/8"), nil, []string{"0xa.0.0.1"}, nil, true},
		// review probes: URLs net/url cannot parse or reads without a host
		{"fuzzy .gov percent-encoded dot in url host", rule("fuzzy_domain", ".gov"), nil, nil, []string{"http://whitehouse%2Egov/"}, true},
		{"fuzzy_url .gov percent-encoded dot in url host", rule("fuzzy_url", ".gov/"), nil, nil, []string{"http://whitehouse%2Egov/"}, true},
		{"fuzzy .gov scheme-less ideographic url", rule("fuzzy_domain", ".gov"), nil, nil, []string{"whitehouse\u3002gov/x"}, true},
		{"fuzzy .gov scheme-less url", rule("fuzzy_domain", ".gov"), nil, nil, []string{"whitehouse.gov/x"}, true},
		{"fuzzy .gov backslash url", rule("fuzzy_domain", ".gov"), nil, nil, []string{"http:\\\\whitehouse.gov\\x"}, true},
		{"fuzzy .gov userinfo and port", rule("fuzzy_domain", ".gov"), nil, nil, []string{"https://u:p@Agency.GOV.:8443/x"}, true},
		{"exact_ip url host percent-encoded", rule("exact_ip", "127.0.0.1"), nil, nil, []string{"http://127%2E0%2E0%2E1/"}, true},
		{"neg: url to ordinary host", rule("fuzzy_domain", ".gov"), nil, nil, []string{"https://shop.example.com/gov/x"}, false},
		// IPv4 embedded in IPv6 (ipembed.Forms) is seen by block rules
		{"cidr vs NAT64", rule("cidr", "169.254.0.0/16"), nil, []string{"64:ff9b::a9fe:a9fe"}, nil, true},
		{"exact_ip vs 6to4", rule("exact_ip", "10.1.2.3"), nil, []string{"2002:a01:203::1"}, nil, true},
		{"exact_ip vs IPv4-compatible", rule("exact_ip", "127.0.0.1"), nil, []string{"::127.0.0.1"}, nil, true},
		{"cidr vs NAT64 url host", rule("cidr", "10.0.0.0/8"), nil, nil, []string{"http://[64:ff9b::a01:203]/"}, true},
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
	// IP fields: a legacy IPv4 spelling is judged as its address by an allow rule; a
	// value that is not an address is refused while rules are enabled (fail closed);
	// an IPv4 embedded in an IPv6 candidate never satisfies an allow rule.
	allowIP := []AssetInterceptRule{{Kind: "cidr", Pattern: "203.0.113.0/24", Enabled: true}}
	// #961 semantics: an allow rule sees an address in its own reading only. The
	// inet_aton (octal/hex/short) reading of a value is not its own reading, so it
	// cannot satisfy an allow rule (it could be dialled as a different address), while
	// a block rule still sees it.
	for _, v := range []string{"0313.0.0161.7", "0xcb.0x0.0x71.0x7", "3405803783"} {
		if got := EvaluateAssetGate(nil, allowIP, nil, []string{v}, nil); got.Allowed {
			t.Errorf("inet_aton spelling %q of an allowed address satisfied the allow rule", v)
		}
		if got := EvaluateAssetGate(nil, allowIP, nil, []string{v}, []string{"http://" + v + "/"}); got.Allowed {
			t.Errorf("inet_aton spelling %q of an allowed address satisfied the allow rule via URL", v)
		}
		blockIP := []AssetInterceptRule{{Kind: "cidr", Pattern: "203.0.113.0/24", Enabled: true}}
		if got := EvaluateAssetGate(blockIP, nil, nil, []string{v}, nil); got.Allowed {
			t.Errorf("inet_aton spelling %q of a blocked address passed the block rule", v)
		}
	}
	// A leading-zero spelling is 10.0.0.1 to a decimal reader and 8.0.0.1 to getaddrinfo
	// (octal): it has no own reading, so no allow rule admits it by any field, while the
	// plain spelling is allowed and a block rule still sees the octal reading.
	for _, allow := range []AssetInterceptRule{
		{Kind: "cidr", Pattern: "10.0.0.0/8", Enabled: true},
		{Kind: "exact_ip", Pattern: "10.0.0.1", Enabled: true},
		{Kind: "fuzzy_ip", Pattern: "10.0.0.", Enabled: true},
	} {
		rs := []AssetInterceptRule{allow}
		if got := EvaluateAssetGate(nil, rs, nil, []string{"010.0.0.1"}, nil); got.Allowed {
			t.Errorf("%s allow: ambiguous 010.0.0.1 admitted via the ip field", allow.Kind)
		}
		if got := EvaluateAssetGate(nil, rs, []string{"010.0.0.1"}, nil, nil); got.Allowed {
			t.Errorf("%s allow: ambiguous 010.0.0.1 admitted via the domain field", allow.Kind)
		}
		if got := EvaluateAssetGate(nil, rs, nil, nil, []string{"http://010.0.0.1/"}); got.Allowed {
			t.Errorf("%s allow: ambiguous 010.0.0.1 admitted via a URL host", allow.Kind)
		}
		if got := EvaluateAssetGate(nil, rs, nil, []string{"10.0.0.1"}, nil); !got.Allowed {
			t.Errorf("%s allow: plain 10.0.0.1 refused: %s", allow.Kind, got.Reason)
		}
	}
	if got := EvaluateAssetGate([]AssetInterceptRule{{Kind: "cidr", Pattern: "8.0.0.0/8", Enabled: true}}, nil, nil, []string{"010.0.0.1"}, nil); got.Allowed {
		t.Error("block 8.0.0.0/8 missed the octal reading of 010.0.0.1")
	}
	for _, v := range []string{"203.0.113.7", "::ffff:203.0.113.7", "[::ffff:203.0.113.7]"} {
		if got := EvaluateAssetGate(nil, allowIP, nil, []string{v}, nil); !got.Allowed {
			t.Errorf("own reading %q of an allowed address refused: %s", v, got.Reason)
		}
	}
	for _, bad := range []string{"127.0.0.1.evil", "0x7g.1", "1.2.3.4.5", "999.1.1.1"} {
		if got := EvaluateAssetGate(rulesBlockLoopback, nil, nil, []string{bad}, nil); got.Allowed {
			t.Errorf("unparseable IP field %q allowed with block rules enabled", bad)
		}
		if got := EvaluateAssetGate(nil, allowIP, nil, []string{bad}, nil); got.Allowed {
			t.Errorf("unparseable IP field %q allowed with allow rules enabled", bad)
		}
	}
	// a URL candidate with no readable host is refused while rules are enabled
	for _, u := range []string{"http://%zz/", "http://@/x", "http://[::1/", "///"} {
		if got := EvaluateAssetGate(block, nil, nil, nil, []string{u}); got.Allowed {
			t.Errorf("URL without a readable host %q allowed with block rules enabled", u)
		}
	}
	if got := EvaluateAssetGate(nil, allowIP, nil, []string{"64:ff9b::cb00:7107"}, nil); got.Allowed {
		t.Error("NAT64 form of an allowed IPv4 satisfied the allow rule")
	}
	// No enabled rule: the gate is inert, as before.
	if got := EvaluateAssetGate(nil, nil, []string{"bad\u3002\u3002gov"}, nil, nil); !got.Allowed {
		t.Errorf("inert gate refused: %s", got.Reason)
	}
}

var rulesBlockLoopback = []AssetInterceptRule{{Kind: "cidr", Pattern: "127.0.0.0/8", Enabled: true}}
