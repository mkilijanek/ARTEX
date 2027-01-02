//go:build unix

package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"sync/atomic"
	"testing"
)

// The panel never-list (GHSA-x658-jhf8-jxvx) belongs to the panel tools only. The LLM
// endpoint guard keeps loopback and LAN endpoints, such as a local Ollama, on every port that
// is not ARTEX's own. No AllowLocalForTest here: the allowance would hide a never-list that
// leaked into the LLM guard.
func TestLLMGuardAllowsLoopbackAndLANEndpoints(t *testing.T) {
	var hits atomic.Int32
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	t.Cleanup(llm.Close)
	withLLMPolicy(t, ControlPlane{ListenAddr: ":1", DBCaptured: true, InterfaceAddrs: noIfaces,
		InterfacePrefixes: func() ([]netip.Prefix, error) {
			return []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}, nil
		}}, nil)

	cl, err := NewLLMHTTPClient("", 0)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := cl.Get(llm.URL + "/v1/models")
	if err != nil || hits.Load() != 1 {
		t.Fatalf("loopback LLM endpoint: err=%v hits=%d", err, hits.Load())
	}
	_ = resp.Body.Close()
	c := ConfigFrom("ollama", "m", llm.URL+"/v1", "", "")
	c.Stream = false
	// The stub's empty answer is no completion; only that the request arrived matters.
	_, _, err = TestConnection(context.Background(), c)
	if errors.Is(err, ErrPolicyRefused) || hits.Load() < 2 {
		t.Fatalf("provider to a loopback LLM: err=%v hits=%d", err, hits.Load())
	}
	for _, u := range []string{"http://127.0.0.1:11434/v1", "http://[::1]:11434/v1", "http://10.77.0.1:11434/v1", "http://10.77.0.77:8000/v1"} {
		if err := CheckLLMEndpoint(context.Background(), u, ""); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

// The same listener: a panel tool refuses it, the LLM guard reaches it. Unreadable interface
// subnets stop the panel tools (fail closed) and do not concern the LLM guard.
func TestPanelNeverListIsNotPartOfTheLLMGuard(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		prefixes func() ([]netip.Prefix, error)
		panel    string
	}{
		"readable":   {func() ([]netip.Prefix, error) { return nil, nil }, TargetControlPlane},
		"unreadable": {func() ([]netip.Prefix, error) { return nil, errors.New("no netlink") }, TargetUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			cp := testControlPlane("1", nil)
			cp.InterfacePrefixes = c.prefixes
			setTestTargetPolicy(t, staticRules(nil, nil), cp, false)
			withLLMPolicy(t, cp, nil)
			var te *TargetError
			if err := checkPanelDest(t, chatCtx(), srv.URL); !asTargetError(err, &te) || te.Code != c.panel {
				t.Errorf("panel tool: want %s, got %v", c.panel, err)
			}
			if err := CheckLLMEndpoint(context.Background(), u.String(), ""); err != nil {
				t.Errorf("LLM guard: %v", err)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("listener reached %d times", hits.Load())
	}
}
