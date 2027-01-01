package db

import "testing"

func allowRule(kind, pattern string) []AssetInterceptRule {
	return []AssetInterceptRule{{Kind: kind, Pattern: pattern, Enabled: true}}
}

type gateRow struct {
	name               string
	rules              []AssetInterceptRule
	domains, ips, urls []string
}

// An allow rule is judged on the host a URL dials: userinfo, path and query never
// satisfy it, and every dialable field of an asset needs its own match.
func TestAssetGateAllowJudgesEachDialledDestination(t *testing.T) {
	ip, net10 := allowRule("exact_ip", "10.0.0.1"), allowRule("cidr", "10.0.0.0/8")
	fz := allowRule("fuzzy_url", "10.0.0.1")
	own, foreign := []string{"10.0.0.1"}, []string{"http://8.8.8.8/"}
	refused := []gateRow{
		{"fuzzy_url userinfo", fz, nil, nil, []string{"http://10.0.0.1@evil.example/"}},
		{"fuzzy_url path", fz, nil, nil, []string{"http://8.8.8.8/10.0.0.1"}},
		{"fuzzy_url path, name host", fz, nil, nil, []string{"http://evil.example/10.0.0.1"}},
		{"fuzzy_url query", fz, nil, nil, []string{"http://evil.example/?u=10.0.0.1"}},
		{"fuzzy_url path-only pattern", allowRule("fuzzy_url", "/admin"), nil, nil, []string{"http://evil.example/admin"}},
		{"fuzzy_url userinfo with host and path", allowRule("fuzzy_url", "scope.example/app"), nil, nil, []string{"http://scope.example@evil.example/app"}},
		{"ip field + foreign url", ip, nil, own, foreign},
		{"cidr ip field + foreign url", net10, nil, own, foreign},
		{"ip field + foreign name url", net10, nil, own, []string{"http://evil.example/"}},
		{"ip field + fullwidth foreign url", net10, nil, own, []string{"http://\uff18.8.8.8/"}},
		{"allowed url + foreign ip field", net10, nil, []string{"8.8.8.8"}, []string{"http://10.0.0.1/"}},
		{"allowed url + foreign domain", net10, []string{"evil.example"}, nil, []string{"http://10.0.0.1/"}},
		{"allowed domain + foreign domain", allowRule("exact_domain", "scope.example"), []string{"scope.example", "evil.example"}, nil, nil},
		{"allowed domain + unverified ip", allowRule("exact_domain", "scope.example"), nil, []string{"8.8.8.8"}, []string{"http://scope.example/"}},
		{"exact_url userinfo names the allowed url", allowRule("exact_url", "http://10.0.0.1/"), nil, nil, []string{"http://10.0.0.1/@evil.example"}},
	}
	for _, c := range refused {
		if d := EvaluateAssetGate(nil, c.rules, c.domains, c.ips, c.urls); d.Allowed {
			t.Errorf("%s: admitted", c.name)
		}
	}
	admitted := []gateRow{
		{"userinfo on the allowed host", ip, nil, nil, []string{"http://u:p@10.0.0.1/"}},
		{"exact_url ignores userinfo", allowRule("exact_url", "http://10.0.0.1/a"), nil, nil, []string{"http://u@10.0.0.1/a"}},
		{"url and matching ip field", net10, nil, []string{"10.0.0.2"}, []string{"http://10.0.0.1/"}},
		{"name url and ip both allowed", append(allowRule("exact_domain", "scope.example"), net10...), nil, own, []string{"http://scope.example/"}},
		{"name url with its domain field", allowRule("fuzzy_url", "scope.example"), []string{"scope.example"}, nil, []string{"http://scope.example/x"}},
		{"path narrows a fuzzy_url rule", allowRule("fuzzy_url", "scope.example/app"), nil, nil, []string{"https://scope.example/app/x"}},
		{"trailing slash pattern", allowRule("fuzzy_url", "scope.example/"), nil, nil, []string{"https://scope.example"}},
		// Host substring semantics are unchanged (owner question Q-FUZZY-URL, open).
		{"fuzzy_url host substring", fz, nil, nil, []string{"http://10.0.0.10/"}},
		{"trailing-dot literal", net10, nil, nil, []string{"http://10.0.0.1./"}},
		{"fullwidth literal", net10, nil, nil, []string{"http://\uff11\uff10.0.0.1/"}},
		{"scheme-less name with port", allowRule("exact_domain", "scope.example"), nil, nil, []string{"scope.example:8443/x"}},
	}
	for _, c := range admitted {
		if d := EvaluateAssetGate(nil, c.rules, c.domains, c.ips, c.urls); !d.Allowed {
			t.Errorf("%s: refused: %s", c.name, d.Reason)
		}
	}
	if d := EvaluateAssetGate(nil, allowRule("fuzzy_url", "scope.example/app"), nil, nil, []string{"https://scope.example/other"}); d.Allowed {
		t.Error("fuzzy_url rule with a path admitted another path")
	}
}

// Malformed and local-host candidates are refused under any rule, before matching.
func TestAssetGateMalformedAndUnspecifiedRefused(t *testing.T) {
	block10, block127 := allowRule("cidr", "10.0.0.0/8"), allowRule("cidr", "127.0.0.0/8")
	for _, u := range []string{
		"http:10.0.0.1", "HTTP:10.0.0.1/", "http:/10.0.0.1", "\x01http://10.0.0.1/", "\x00http://10.0.0.1/",
		"\ufeffhttp://10.0.0.1/", "http://10.0.0.1/\x01", "http://10.0.0.1:x/", "http://a@b@10.0.0.1/", "http://[::1]x/",
	} {
		if d := EvaluateAssetGate(block10, nil, nil, nil, []string{u}); d.Allowed {
			t.Errorf("block 10/8 passed %q", u)
		}
		if d := EvaluateAssetGate(nil, allowRule("fuzzy_url", "http"), nil, nil, []string{u}); d.Allowed {
			t.Errorf("allow admitted %q", u)
		}
	}
	if d := EvaluateAssetGate(block10, nil, nil, []string{"\x0110.0.0.1"}, nil); d.Allowed {
		t.Error("control character in the ip field passed")
	}
	for _, h := range []string{"0.0.0.0", "0", "[::]", "0x.0.0.1", "[::ffff:0.0.0.0]"} {
		for name, rules := range map[string][]AssetInterceptRule{"block": block127, "unrelated block": block10} {
			if d := EvaluateAssetGate(rules, nil, nil, nil, []string{"http://" + h + "/"}); d.Allowed {
				t.Errorf("%s: url host %s passed", name, h)
			}
		}
		if d := EvaluateAssetGate(nil, allowRule("cidr", "0.0.0.0/0"), nil, []string{h}, nil); d.Allowed {
			t.Errorf("allow 0/0 admitted ip field %s", h)
		}
	}
	for _, u := range []string{"http://10.1.0.1/", "http://[::1]/", "scope.example:8443/x", "http://scope.example/a b", "//scope.example/x"} {
		if d := EvaluateAssetGate(allowRule("cidr", "192.0.2.0/24"), nil, nil, nil, []string{u}); !d.Allowed {
			t.Errorf("ordinary URL %q refused: %s", u, d.Reason)
		}
	}
	if d := EvaluateAssetGate(nil, nil, nil, nil, []string{"http:10.0.0.1"}); !d.Allowed {
		t.Error("gate without rules is no longer inert")
	}
}

// A persisted asset's root_domain is not a dialled destination.
func TestAssetDialDomainsSkipRootDomain(t *testing.T) {
	a := &Asset{Type: "subdomain", Domain: "www.scope.example", RootDomain: "scope.example"}
	domains, ips, urls := a.interceptCandidates()
	if d := EvaluateAssetGate(nil, allowRule("exact_domain", "www.scope.example"), a.dialDomains(domains), ips, urls); !d.Allowed {
		t.Errorf("subdomain asset refused because of its root domain: %s", d.Reason)
	}
}
