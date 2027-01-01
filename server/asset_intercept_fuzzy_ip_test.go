package server

import "testing"

// GHSA-5m26 (#937): a fuzzy_ip rule that is neither an address nor a prefix of whole
// octets/groups would match nothing; it is refused when saved.
func TestAssetInterceptRuleFuzzyIPValidation(t *testing.T) {
	for pattern, ok := range map[string]bool{
		"203.0.113.":  true, // the editor's placeholder
		"10.1":        true,
		"10.0.0.1":    true,
		"2001:db8:":   true,
		"::1":         true,
		"10":          true,
		".1":          false,
		":1":          false,
		"10.0:1":      false,
		"256.1":       false,
		"example.com": false,
	} {
		req := assetInterceptRuleReq{Kind: "fuzzy_ip", Pattern: pattern}
		if err := validateAssetInterceptRuleReq(&req); (err == nil) != ok {
			t.Errorf("fuzzy_ip %q: err=%v, want accepted=%v", pattern, err, ok)
		}
	}
}
