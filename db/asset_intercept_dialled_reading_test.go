package db

import "testing"

// An allow rule admits an address only in the reading a resolver dials: "010.0.0.1" is 8.0.0.1
// (octal) to inet_aton and 10.0.0.1 to the loose parser, so it must not satisfy an allow rule for
// 10.0.0.1 or 10.0.0.0/8 (follow-up to GHSA-5m26). Block rules still see both readings.
func TestAllowRuleNeverAdmitsAnAddressWhoseDialledReadingDiffers(t *testing.T) {
	allow := func(kind, pat string) []AssetInterceptRule {
		return []AssetInterceptRule{{Enabled: true, Action: "allow", Kind: kind, Pattern: pat}}
	}
	for _, r := range [][2]string{{"fuzzy_ip", "10.0.0.1"}, {"fuzzy_ip", "10.0"}, {"fuzzy_ip", "10"}, {"exact_ip", "10.0.0.1"}, {"cidr", "10.0.0.0/8"}} {
		for _, spelling := range []string{"010.0.0.1", "0x0a.0.0.1", "10.0.1", "167772161", "012.0.0.1"} {
			if d := EvaluateAssetGate(nil, allow(r[0], r[1]), nil, []string{spelling}, nil); d.Allowed {
				t.Errorf("allow %s %s admitted ip %q", r[0], r[1], spelling)
			}
			// the same text as a domain or URL host candidate
			if d := EvaluateAssetGate(nil, allow(r[0], r[1]), []string{spelling}, nil, []string{"http://" + spelling + "/"}); d.Allowed {
				t.Errorf("allow %s %s admitted domain/url %q", r[0], r[1], spelling)
			}
		}
		// Allowed use: the plain spellings still match.
		for _, ok := range []string{"10.0.0.1", "[10.0.0.1]", "::ffff:10.0.0.1"} {
			if (r[0] == "exact_ip" || r[0] == "cidr") && ok != "10.0.0.1" {
				continue
			}
			if d := EvaluateAssetGate(nil, allow(r[0], r[1]), nil, []string{ok}, nil); !d.Allowed {
				t.Errorf("allow %s %s refused %q: %s", r[0], r[1], ok, d.Reason)
			}
		}
	}
	// Block rules read every spelling.
	blk := []AssetInterceptRule{{Enabled: true, Kind: "fuzzy_ip", Pattern: "8.0.0.1"}, {Enabled: true, Kind: "fuzzy_ip", Pattern: "10.0.0.1"}}
	if d := EvaluateAssetGate(blk, nil, nil, []string{"010.0.0.1"}, nil); d.Allowed {
		t.Error("a block rule missed an alternative spelling")
	}
}
