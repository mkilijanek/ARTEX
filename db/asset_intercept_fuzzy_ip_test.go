package db

import "testing"

// GHSA-5m26-hpxm-c3jq: a fuzzy_ip rule is an address prefix on octet (IPv4) or
// group (IPv6) boundaries, or one whole address, compared on parsed addresses, not
// a substring of whatever spelling the candidate was written in.
func TestFuzzyIPRuleMatchesParsedAddresses(t *testing.T) {
	cases := []struct {
		pattern, ip string
		want        bool
	}{
		// One whole address: every spelling of it, nothing else.
		{"::1", "::1", true},
		{"::1", "0:0:0:0:0:0:0:1", true},
		{"::1", "0000::1", true},
		{"::1", "::0001", true},
		{"::1", "[::1]", true},
		{"::1", "2001:db8::1", false}, // substring "::1", a different host
		{"::1", "::10", false},
		{"10.0.0.1", "10.0.0.1", true},
		{"10.0.0.1", "010.000.000.001", true}, // leading zeros
		{"10.0.0.1", "::ffff:10.0.0.1", true}, // v4-mapped
		{"10.0.0.1", "64:ff9b::a00:1", true},  // NAT64 form of 10.0.0.1 (block rule)
		{"10.0.0.1", "012.0.0.1", true},       // inet_aton (octal) reading is 10.0.0.1: a block rule sees it
		{"8.0.0.1", "010.0.0.1", true},        // inet_aton reads 010 as octal 8: a block rule sees it
		{"10.0.0.1", "10.0.0.10", false},      // substring, a different host
		{"10.0.0.1", "110.0.0.1", false},
		{"10.0.0.1", "210.0.0.123", false},
		{"2001:DB8::1", "2001:db8:0:0::1", true},
		// A prefix on octet / group boundaries (the documented "10.1" means 10.1.x.x).
		{"10.1", "10.1.2.3", true},
		{"10.1.", "10.1.2.3", true},
		{"10.1", "10.10.2.3", false},
		{"10.1", "110.1.2.3", false},
		{"10", "10.200.0.1", true},
		{"192.168.1", "192.168.1.77", true},
		{"192.168.1", "192.168.10.7", false},
		{"2001:db8", "2001:db8::5", true},
		{"2001:db8:", "2001:0db8:0::5", true},
		{"2001:db8", "2001:db80::5", false},
		{"fd00", "FD00:1::1", true},
		{"10", "10:0:0:1::5", true}, // a bare token is a first octet and a first group, as before
		{"10", "100.0.0.1", false},
		{"10.0:1", "10.0.0.1", false}, // mixed separators: no address
		// Not an address on either side: nothing.
		{"10.0.0.1", "not-an-ip", false},
		{"bogus", "10.0.0.1", false},
	}
	// An allow rule compares the candidate in its own reading only: an alternative
	// spelling cannot widen it.
	allow := []AssetInterceptRule{{Enabled: true, Kind: "fuzzy_ip", Pattern: "8.0.0.1"}}
	if d := EvaluateAssetGate(nil, allow, nil, []string{"010.0.0.1"}, nil); d.Allowed {
		t.Error("allow rule 8.0.0.1 admitted 010.0.0.1 (decimal reading 10.0.0.1)")
	}
	if d := EvaluateAssetGate(nil, []AssetInterceptRule{{Enabled: true, Kind: "fuzzy_ip", Pattern: "10.1"}}, nil, []string{"10.1.0.7"}, nil); !d.Allowed {
		t.Errorf("allow rule 10.1 refused 10.1.0.7: %s", d.Reason)
	}
	if d := EvaluateAssetGate(nil, []AssetInterceptRule{{Enabled: true, Kind: "fuzzy_ip", Pattern: "10.0.0.1"}}, nil, []string{"64:ff9b::a00:1"}, nil); d.Allowed {
		t.Error("allow rule 10.0.0.1 admitted its NAT64 form")
	}
	for _, c := range cases {
		rule := AssetInterceptRule{Enabled: true, Kind: "fuzzy_ip", Pattern: c.pattern}
		_, _, got := MatchAssetInterceptRules([]AssetInterceptRule{rule}, nil, []string{c.ip}, nil)
		if got != c.want {
			t.Errorf("fuzzy_ip %q vs ip %q: match=%v, want %v", c.pattern, c.ip, got, c.want)
		}
	}
}
