package db

import "testing"

// An allow rule must never admit an address other than the one that is dialled, and a
// block rule must not be evaded by another spelling of its target (#842). Egress reads
// "010.0.0.1" as 8.0.0.1 (octal) and "0x0a.0.0.1", "10.1" and "167772161" as 10.0.0.1.
func TestAssetGateAllowOnlyDialledAddress(t *testing.T) {
	allow := func(kind, pattern string) []AssetInterceptRule {
		return []AssetInterceptRule{{Kind: kind, Pattern: pattern, Enabled: true}}
	}
	plain := [][2]string{{"cidr", "10.0.0.0/8"}, {"exact_ip", "10.0.0.1"}, {"fuzzy_ip", "10.0.0."}}
	for _, c := range []struct{ spelling, textPattern string }{
		{"010.0.0.1", "10.0.0.1"},
		{"010.0.0.1.", "10.0.0.1"},
		{"0x0a.0.0.1", "0x0a.0.0.1"},
		{"10.1", "10.1"},
		{"167772161", "167772161"},
	} {
		u := []string{"http://" + c.spelling + "/"}
		// The raw text of the URL must not satisfy an allow rule on its own.
		if d := EvaluateAssetGate(nil, allow("fuzzy_url", c.textPattern), nil, nil, u); d.Allowed {
			t.Errorf("fuzzy_url allow %q admitted http://%s/", c.textPattern, c.spelling)
		}
		// Nor may another field of the same asset carry the URL past the allow rules.
		for _, r := range plain {
			if d := EvaluateAssetGate(nil, allow(r[0], r[1]), nil, []string{"10.0.0.1"}, u); d.Allowed {
				t.Errorf("%s allow: http://%s/ admitted beside an allowed ip field", r[0], c.spelling)
			}
			if d := EvaluateAssetGate(nil, allow(r[0], r[1]), []string{c.spelling}, []string{"10.0.0.1"}, nil); d.Allowed {
				t.Errorf("%s allow: domain %s admitted beside an allowed ip field", r[0], c.spelling)
			}
		}
	}
	// A v4-mapped literal is canonicalised: it is judged as 10.0.0.1, never by its text.
	mapped := []string{"http://[::ffff:10.0.0.1]/"}
	if d := EvaluateAssetGate(nil, allow("fuzzy_url", "::ffff:"), nil, nil, mapped); d.Allowed {
		t.Error("fuzzy_url allow matched the text of a v4-mapped literal instead of its address")
	}
	for _, r := range append(plain, [2]string{"exact_url", "http://10.0.0.1/"}, [2]string{"fuzzy_url", "10.0.0.1"}) {
		if d := EvaluateAssetGate(nil, allow(r[0], r[1]), nil, nil, mapped); !d.Allowed {
			t.Errorf("%s allow: v4-mapped form of the allowed address refused: %s", r[0], d.Reason)
		}
		if d := EvaluateAssetGate(nil, allow(r[0], r[1]), nil, nil, []string{"http://10.0.0.1/"}); !d.Allowed {
			t.Errorf("%s allow: plain address refused: %s", r[0], d.Reason)
		}
	}
	if d := EvaluateAssetGate(nil, allow("cidr", "192.0.2.0/24"), nil, nil, mapped); d.Allowed {
		t.Error("v4-mapped literal outside the allowed range admitted")
	}
	// A trailing dot is the same address and does not make the other fields unusable.
	if d := EvaluateAssetGate(nil, allow("cidr", "10.0.0.0/8"), nil, []string{"10.0.0.1"}, []string{"http://10.0.0.1./"}); !d.Allowed {
		t.Errorf("trailing-dot address refused beside the same ip field: %s", d.Reason)
	}
	// Names keep matching on the text as written (a scheme-less exact_url rule).
	if d := EvaluateAssetGate(nil, allow("exact_url", "scope.example/login"), nil, nil, []string{"scope.example/login"}); !d.Allowed {
		t.Errorf("scheme-less exact_url allow rule refused its own URL: %s", d.Reason)
	}
}

func TestAssetGateBlockAlternateSpellings(t *testing.T) {
	block := []AssetInterceptRule{{Kind: "exact_url", Pattern: "http://10.0.0.1/", Enabled: true}}
	// "010.0.0.1" is 10.0.0.1 to a decimal reader and 8.0.0.1 to getaddrinfo: with any
	// rule enabled it is refused, whichever address the rule names.
	for _, h := range []string{"010.0.0.1", "010.0.0.1.", "\uff10\uff11\uff10.0.0.1", "0x0a.0.0.1", "10.1", "167772161", "[::ffff:10.0.0.1]"} {
		if d := EvaluateAssetGate(block, nil, nil, nil, []string{"http://" + h + "/"}); d.Allowed {
			t.Errorf("block exact_url http://10.0.0.1/ passed http://%s/", h)
		}
	}
	if d := EvaluateAssetGate(block, nil, nil, []string{"10.0.0.2"}, []string{"http://10.0.0.2/"}); !d.Allowed {
		t.Errorf("unrelated plain address refused: %s", d.Reason)
	}
}

// A backslash before "@" in the authority names one host to a WHATWG parser and another
// to curl: it is refused, never judged by one of the two readings.
func TestAssetGateBackslashUserinfoRefused(t *testing.T) {
	rules := []AssetInterceptRule{{Kind: "exact_domain", Pattern: "scope.example", Enabled: true}}
	u := []string{"http://scope.example\\@other.example/"}
	if d := EvaluateAssetGate(nil, rules, nil, nil, u); d.Allowed {
		t.Error("allow rule admitted an ambiguous authority")
	}
	blockOther := []AssetInterceptRule{{Kind: "exact_domain", Pattern: "other.example", Enabled: true}}
	if d := EvaluateAssetGate(blockOther, nil, nil, nil, u); d.Allowed {
		t.Error("block rule evaded by an ambiguous authority")
	}
	if d := EvaluateAssetGate(nil, rules, nil, nil, []string{"http://scope.example\\a/b"}); !d.Allowed {
		t.Errorf("backslash path without userinfo refused: %s", d.Reason)
	}
}
