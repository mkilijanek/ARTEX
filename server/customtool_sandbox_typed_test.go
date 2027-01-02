package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// #658: the http tool reports every refusal of either authorization layer as its typed code
// (not "request failed: other"), decides each redirect hop for its own name and never reuses
// one name's approval for another. Synthetic loopback servers and test resolvers only.

const otherDomainTarget = "other.lab.test"

// runHTTPSpecPolicy is runHTTPSpecResolved with block rules and ARTEX's listen port.
func runHTTPSpecPolicy(t *testing.T, ctx context.Context, block []db.AssetInterceptRule, listenPort string, guardTable, sandboxTable map[string][]string, spec map[string]any) (string, bool) {
	t.Helper()
	agent.SetTargetPolicy(credStaticRules(block, nil), agent.ControlPlane{DBCaptured: true,
		ListenAddr:     ":" + listenPort,
		Resolver:       staticResolver(guardTable),
		InterfaceAddrs: func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("10.77.0.5")}, nil },
	}, false)
	t.Cleanup(func() { agent.SetTargetPolicy(nil, agent.ControlPlane{}, false) })
	ctx = sandbox.WithResolver(ctx, staticResolver(sandboxTable))
	raw, _ := json.Marshal(spec)
	res, err := (&Server{}).runHTTPTool(ctx, raw, map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	return res.Flatten(), res.IsError
}

func requireTypedRefusal(t *testing.T, text string, isErr bool, code string) {
	t.Helper()
	if !isErr || !strings.HasPrefix(text, code+": ") {
		t.Fatalf("want a typed refusal %q, got isError=%v text=%q", code, isErr, text)
	}
	if strings.Contains(text, "request failed") {
		t.Fatalf("typed refusal collapsed into a transport error: %q", text)
	}
}

// Target-policy refusal: a block rule on the in-scope domain.
func TestSandboxHTTPToolTargetPolicyRefusalTyped(t *testing.T) {
	sandboxRequired(t)
	srv, hits := canaryServer(t, "127.0.0.1", nil)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	table := map[string][]string{domainTarget: {"127.0.0.1"}}
	ctx := sandboxCtx([]string{domainTarget}, []string{"127.0.0.1/32"})

	text, isErr := runHTTPSpecPolicy(t, ctx, []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: domainTarget}}, "1",
		table, table, map[string]any{"method": "GET", "url": "http://" + domainTarget + ":" + port + "/ok"})
	requireTypedRefusal(t, text, isErr, db.EgressBlocked)
	if hits.Load() != 0 {
		t.Fatalf("blocked server hits = %d", hits.Load())
	}
}

// Denylist refusal: the in-scope domain resolves to a local address on ARTEX's own port.
func TestSandboxHTTPToolDenylistRefusalTyped(t *testing.T) {
	sandboxRequired(t)
	srv, hits := canaryServer(t, "127.0.0.1", nil)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	table := map[string][]string{domainTarget: {"127.0.0.1"}}
	ctx := sandboxCtx([]string{domainTarget}, []string{"127.0.0.1/32"})

	text, isErr := runHTTPSpecPolicy(t, ctx, nil, port, table, table, map[string]any{"method": "GET", "url": "http://" + domainTarget + ":" + port + "/ok"})
	requireTypedRefusal(t, text, isErr, agent.TargetControlPlane)
	if hits.Load() != 0 {
		t.Fatalf("control-plane server hits = %d", hits.Load())
	}
}

// Name-address intersection empty: the sandbox pins the name to an address the target
// policy did not check for it.
func TestSandboxHTTPToolMismatchRefusalTyped(t *testing.T) {
	sandboxRequired(t)
	srv, hits := canaryServer(t, "127.0.0.1", nil)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	agent.AllowLocalForTest(t, netip.MustParseAddrPort("127.0.0.2:"+port)) // the address the target policy checks for the name
	ctx := sandboxCtx([]string{domainTarget}, []string{"127.0.0.0/24"})

	text, isErr := runHTTPSpecPolicy(t, ctx, nil, "1",
		map[string][]string{domainTarget: {"127.0.0.2"}},
		map[string][]string{domainTarget: {"127.0.0.1"}},
		map[string]any{"method": "GET", "url": "http://" + domainTarget + ":" + port + "/ok"})
	requireTypedRefusal(t, text, isErr, agent.TargetSandboxMismatch)
	if hits.Load() != 0 {
		t.Fatalf("unchecked address hits = %d", hits.Load())
	}
}

// Sandbox-scope refusal of a redirect hop: typed, with the hop, and without the sandbox's
// detail (it names the host and its addresses).
func TestSandboxHTTPToolRedirectSandboxRefusalTyped(t *testing.T) {
	sandboxRequired(t)
	outside, outsideHits := canaryServer(t, "127.0.0.2", nil)
	_, outPort, _ := net.SplitHostPort(outside.Listener.Addr().String())
	inScope, inHits := canaryServer(t, "127.0.0.1", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+otherDomainTarget+":"+outPort+"/stolen", http.StatusFound)
	})
	_, inPort, _ := net.SplitHostPort(inScope.Listener.Addr().String())
	table := map[string][]string{domainTarget: {"127.0.0.1"}, otherDomainTarget: {"127.0.0.2"}}
	ctx := sandboxCtx([]string{domainTarget}, []string{"127.0.0.0/24"})

	text, isErr := runHTTPSpecPolicy(t, ctx, nil, "1", table, table, map[string]any{"method": "GET", "url": "http://" + domainTarget + ":" + inPort + "/start"})
	requireTypedRefusal(t, text, isErr, agent.SandboxEgressDenied)
	if strings.Contains(text, otherDomainTarget) || strings.Contains(text, "127.0.0.2") {
		t.Fatalf("sandbox refusal leaked the destination: %q", text)
	}
	if inHits.Load() != 1 || outsideHits.Load() != 0 {
		t.Fatalf("hits in=%d outside=%d, want 1/0", inHits.Load(), outsideHits.Load())
	}
}

// Cross-authority across a redirect: the sandbox pins B to A's checked address. A's
// approval does not authorise B: typed mismatch, and A's server sees only the first hop.
func TestSandboxHTTPToolRedirectNoCrossAuthorityReuse(t *testing.T) {
	sandboxRequired(t)
	var port string
	a, aHits := canaryServer(t, "127.0.0.1", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+otherDomainTarget+":"+port+"/stolen", http.StatusFound)
	})
	_, port, _ = net.SplitHostPort(a.Listener.Addr().String())
	agent.AllowLocalForTest(t, netip.MustParseAddrPort("127.0.0.2:"+port))
	ctx := sandboxCtx([]string{domainTarget, otherDomainTarget}, []string{"127.0.0.0/24"})

	text, isErr := runHTTPSpecPolicy(t, ctx, nil, "1",
		map[string][]string{domainTarget: {"127.0.0.1"}, otherDomainTarget: {"127.0.0.2"}},
		map[string][]string{domainTarget: {"127.0.0.1"}, otherDomainTarget: {"127.0.0.1"}},
		map[string]any{"method": "GET", "url": "http://" + domainTarget + ":" + port + "/start"})
	requireTypedRefusal(t, text, isErr, agent.TargetSandboxMismatch)
	if aHits.Load() != 1 {
		t.Fatalf("A's server hits = %d, want 1 (the second authority must not reach it)", aHits.Load())
	}
}

// errClass backstop: a policy refusal under net/http's wrapping is its own class.
func TestErrClassPolicyRefused(t *testing.T) {
	te := &agent.TargetError{Code: agent.TargetSandboxMismatch, Reason: "x"}
	wrapped := &url.Error{Op: "Get", URL: "http://h/", Err: &net.OpError{Op: "proxyconnect", Net: "tcp", Err: te}}
	if got := errClass(wrapped); got != "policy_refused" {
		t.Fatalf("errClass(wrapped TargetError) = %q, want policy_refused", got)
	}
	if !errors.Is(wrapped, agent.ErrPolicyRefused) {
		t.Fatal("errors.Is(wrapped, ErrPolicyRefused) = false")
	}
	if got := errClass(&url.Error{Op: "Get", URL: "http://h/", Err: errors.New("boom")}); got != "other" {
		t.Fatalf("errClass(plain) = %q, want other", got)
	}
}
