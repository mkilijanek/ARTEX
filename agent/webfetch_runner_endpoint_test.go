package agent

import (
	"slices"
	"testing"
)

// GHSA-x658-jhf8-jxvx (#900): the sandbox runner API is control plane. WebFetch (and
// the custom HTTP tool, which shares the guard) refuses it by name and by address on
// its port, whatever the rules; the runner host on another port stays reachable.
func TestWebFetchPolicyRefusesTheRunnerEndpoint(t *testing.T) {
	res := newFakeResolver(map[string][]string{"localhost": {"127.0.0.1"}, "artex-runner": {"10.66.0.9"}, "runner.lab": {"10.66.0.9"}})
	cp := testControlPlane("1", res)
	cp.RunnerEndpoints = RunnerEndpoints("http://runner.lab:9911")
	setTestTargetPolicy(t, staticRules(nil, nil), cp, false)
	px := newStandInProxy(t) // records, never forwards
	refused := []string{
		"http://runner.lab:9911/v1/health",   // configured runner by name
		"http://10.66.0.9:9911/",             // ... by its address
		"http://artex-runner:8789/v1/health", // the default runner endpoint is always covered
		"http://10.66.0.9:8789/",
		"http://127.0.0.1:9911/", // the runner port on a local address
	}
	allowed := []string{"http://runner.lab:8080/", "http://203.0.113.5/ok"}
	out := fetchURLs(t, policyRI, px.URL(), append(append([]string{}, refused...), allowed...)...)
	for i, u := range refused {
		t.Run(u, func(t *testing.T) {
			requireDecision(t, out[i], codeControlPlane)
			if px.SawURL(u) {
				t.Fatalf("the proxy was asked to reach %s", u)
			}
		})
	}
	for i, u := range allowed {
		t.Run(u, func(t *testing.T) { requireFetched(t, out[len(refused)+i], "PROXIED") })
	}
}

func TestRunnerEndpoints(t *testing.T) {
	for raw, want := range map[string][]DBEndpoint{
		"":                           {{Host: "artex-runner", Port: 8789}},
		"http://artex-runner:8789":   {{Host: "artex-runner", Port: 8789}},
		"https://runner.example":     {{Host: "runner.example", Port: 443}, {Host: "artex-runner", Port: 8789}},
		"http://[fd00::5]:9000/base": {{Host: "fd00::5", Port: 9000}, {Host: "artex-runner", Port: 8789}},
		"::not a url":                {{Host: "artex-runner", Port: 8789}},
	} {
		if got := RunnerEndpoints(raw); !slices.Equal(got, want) {
			t.Errorf("RunnerEndpoints(%q)=%v, want %v", raw, got, want)
		}
	}
}
