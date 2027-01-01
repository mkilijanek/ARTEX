package agent

import "testing"

// A redirect hop to a never-listed loopback address is refused, even from a listener the test
// allowance admits (GHSA-x658-jhf8-jxvx). Written by the independent reviewer of PR #1015.
func TestWebFetchRedirectToNeverListedLoopback(t *testing.T) {
	a := newLabTarget(t, "127.0.0.1:0", false) // exempted by its exact addr:port
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", nil), false)
	for _, to := range []string{"http://127.0.0.1:9/x", "http://127.1.2.3:9/x", "http://[::1]:9/x", "http://0.0.0.0:9/x", "http://localhost:9/x"} {
		requireDecision(t, fetchURLs(t, policyRI, "", redirectTo(a, to))[0], codeControlPlane)
	}
}
