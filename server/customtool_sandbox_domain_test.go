package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/sandbox"
)

// In ARTEX_SANDBOX=required mode the http tool's sandbox dialer pins a scoped NAME to the
// address the egress policy resolved and hands that address to TargetGuard.DialContext.
// The guard must accept it when the target policy checked the same name and address, and
// refuse an address it did not check. The other sandbox http tool tests use IP literals.

const domainTarget = "target.lab.test"

func staticResolver(table map[string][]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		answers, ok := table[host]
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		out := make([]netip.Addr, 0, len(answers))
		for _, a := range answers {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
}

// runHTTPSpecResolved is runHTTPSpec with a target-policy resolver (guardTable) and a
// sandbox egress-policy resolver (sandboxTable) for names.
func runHTTPSpecResolved(t *testing.T, ctx context.Context, guardTable, sandboxTable map[string][]string, spec map[string]any) (string, bool) {
	t.Helper()
	agent.SetTargetPolicy(credStaticRules(nil, nil), agent.ControlPlane{DBCaptured: true,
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

// A scoped domain resolving to a scoped address is fetched (direct, no proxy).
func TestSandboxHTTPToolAllowsInScopeDomain(t *testing.T) {
	sandboxRequired(t)
	srv, hits := canaryServer(t, "127.0.0.1", nil)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	table := map[string][]string{domainTarget: {"127.0.0.1"}}
	ctx := sandboxCtx([]string{domainTarget}, []string{"127.0.0.1/32"})

	text, isErr := runHTTPSpecResolved(t, ctx, table, table, map[string]any{"method": "GET", "url": "http://" + domainTarget + ":" + port + "/ok"})
	if isErr || !strings.Contains(text, "CANARY_BODY") {
		t.Fatalf("in-scope domain refused: isError=%v text=%q", isErr, text)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("in-scope server hits = %d, want 1", n)
	}
}

// The sandbox policy's answer for a scoped name is not an address the target policy
// checked: the dial is refused. The security property is that the unchecked address gets
// no connection; the checked one gets none either, because the dial uses only an address
// both policies approved for the name.
func TestSandboxHTTPToolDomainSandboxAnswerNotCheckedIsRefused(t *testing.T) {
	sandboxRequired(t)
	checked, checkedHits := canaryServer(t, "127.0.0.1", nil)
	_, port, _ := net.SplitHostPort(checked.Listener.Addr().String())
	ln, err := net.Listen("tcp", "127.0.0.2:"+port)
	if err != nil {
		t.Skipf("cannot bind 127.0.0.2:%s for the unchecked address: %v", port, err)
	}
	otherHits := new(atomic.Int32)
	other := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otherHits.Add(1)
		_, _ = w.Write([]byte("UNCHECKED_BODY"))
	}))
	other.Listener = ln
	other.Start()
	t.Cleanup(other.Close)
	agent.AllowLocalURLForTest(t, other.URL)
	ctx := sandboxCtx([]string{domainTarget}, []string{"127.0.0.0/24"})

	text, isErr := runHTTPSpecResolved(t, ctx,
		map[string][]string{domainTarget: {"127.0.0.1"}},
		map[string][]string{domainTarget: {"127.0.0.2"}},
		map[string]any{"method": "GET", "url": "http://" + domainTarget + ":" + port + "/ok"})
	if !isErr || !strings.HasPrefix(text, agent.TargetSandboxMismatch+": ") {
		t.Fatalf("a dial to an address the target policy did not check was not refused with %s: %q", agent.TargetSandboxMismatch, text)
	}
	if checkedHits.Load() != 0 || otherHits.Load() != 0 {
		t.Fatalf("hits checked=%d unchecked=%d, want 0/0", checkedHits.Load(), otherHits.Load())
	}
}

// ARTEX_SANDBOX=off: a domain target goes through the target policy alone, as before.
func TestHTTPToolSandboxOffDomainUnchanged(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(nil)
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	srv, hits := canaryServer(t, "127.0.0.1", nil)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	table := map[string][]string{domainTarget: {"127.0.0.1"}}

	text, isErr := runHTTPSpecResolved(t, context.Background(), table, nil, map[string]any{"method": "GET", "url": "http://" + domainTarget + ":" + port + "/ok"})
	if isErr || !strings.Contains(text, "CANARY_BODY") {
		t.Fatalf("sandbox-off domain call changed: isError=%v text=%q", isErr, text)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("server hits = %d, want 1", n)
	}
}
