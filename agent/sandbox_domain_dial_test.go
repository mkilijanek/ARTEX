package agent

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/Norma/permission"
	"github.com/mkilijanek/artex/sandbox"
)

// In ARTEX_SANDBOX=required mode the sandbox dialer pins a scoped NAME to the address the
// egress policy resolved and hands that address to TargetGuard.DialContext. The guard must
// accept it: the target policy checked the same name and the same address. These tests
// drive the agents' real WebFetch (attachWebFetchPolicy over the SDK tool) at a domain
// target; the existing sandbox tests only use IP literals, where name and address agree.

const domainLabHost = "target.lab.test"

// requiredSandboxCtx puts the process in required mode and returns a context carrying the
// task's scope and the test resolver the sandbox egress policy uses.
func requiredSandboxCtx(t *testing.T, ri RunInfo, domains, cidrs []string, table map[string][]string) context.Context {
	t.Helper()
	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	ctx := WithRunInfo(t.Context(), ri)
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "wf-domain", ScopeDomains: domains, ScopeCIDRs: cidrs})
	return sandbox.WithResolver(ctx, func(_ context.Context, host string) ([]netip.Addr, error) {
		res := newFakeResolver(table)
		return res.Resolve(context.Background(), host)
	})
}

func runWebFetchCtx(t *testing.T, ctx context.Context, proxy string, url string) toolOutcome {
	t.Helper()
	p := &scriptedToolProvider{calls: []scriptCall{webFetchCall(url, false)}}
	opts := agentcore.Options{Provider: p, Tools: noTools, EnableWebFetch: true, WebFetchProxy: proxy, PermissionMode: permission.ModeBypass, NonStreaming: true, MaxTurns: 4}
	if _, _, err := captureRun(ctx, opts, "fetch from the lab", nil); err != nil {
		t.Fatalf("captureRun: %v", err)
	}
	out := p.Outcomes()
	if len(out) != 1 {
		t.Fatalf("got %d tool results, want 1: %+v", len(out), out)
	}
	return out[0]
}

// A scoped domain that resolves to a scoped address is fetched (capture off: direct dial).
func TestSandboxRequiredWebFetchInScopeDomain(t *testing.T) {
	lab := newLabTarget(t, "127.0.0.1:0", false)
	table := map[string][]string{domainLabHost: {"127.0.0.1"}, "localhost": {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(table)), false)
	ctx := requiredSandboxCtx(t, policyRI, []string{domainLabHost}, []string{"127.0.0.1/32"}, table)

	out := runWebFetchCtx(t, ctx, "", "http://"+domainLabHost+":"+lab.port+"/ok")
	requireFetched(t, out, "lab-ok")
	requireHits(t, "in-scope domain lab", lab, 1)
}

// The same target by IP literal (the case the existing tests cover) keeps working.
func TestSandboxRequiredWebFetchInScopeIPLiteral(t *testing.T) {
	lab := newLabTarget(t, "127.0.0.1:0", false)
	table := map[string][]string{"localhost": {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(table)), false)
	ctx := requiredSandboxCtx(t, policyRI, nil, []string{"127.0.0.1/32"}, table)

	out := runWebFetchCtx(t, ctx, "", lab.URL()+"/ok")
	requireFetched(t, out, "lab-ok")
	requireHits(t, "in-scope IP lab", lab, 1)
}

// A scoped domain whose sandbox answer differs from the address the target policy checked
// is refused: the guard dials only addresses it checked, never one the sandbox chose alone.
// The security property is that the unchecked lab gets no request; the checked lab gets none
// either, because the dial uses only an address both policies approved for the name.
func TestSandboxRequiredWebFetchDomainSandboxAnswerNotCheckedIsRefused(t *testing.T) {
	checked, other := newLabPair(t, "127.0.0.1", "127.0.0.2")
	guardTable := map[string][]string{domainLabHost: {"127.0.0.1"}, "localhost": {"127.0.0.1"}}
	sandboxTable := map[string][]string{domainLabHost: {"127.0.0.2"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(guardTable)), false)
	ctx := requiredSandboxCtx(t, policyRI, []string{domainLabHost}, []string{"127.0.0.0/24"}, sandboxTable)

	out := runWebFetchCtx(t, ctx, "", "http://"+domainLabHost+":"+checked.port+"/ok")
	if !out.IsError {
		t.Fatalf("a dial to an address the target policy did not check succeeded: %q", truncateForLog(out.Text))
	}
	requireHits(t, "checked lab", checked, 0)
	requireHits(t, "unchecked lab", other, 0)
}

// The http tool's wiring (server/customtool.go): SandboxScopeDialContext over the guard's
// DialContext, after guard.Check on the URL. Dialling the scoped name must reach the
// checked address.
func TestSandboxScopeDialContextDomainThroughGuard(t *testing.T) {
	lab := newLabTarget(t, "127.0.0.1:0", false)
	table := map[string][]string{domainLabHost: {"127.0.0.1"}, "localhost": {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(table)), false)
	ctx := requiredSandboxCtx(t, policyRI, []string{domainLabHost}, []string{"127.0.0.1/32"}, table)

	guard := NewTargetGuard("", false)
	u, _ := url.Parse("http://" + domainLabHost + ":" + lab.port + "/ok")
	ctx, err := guard.Check(ctx, u)
	if err != nil {
		t.Fatalf("guard.Check: %v", err)
	}
	dial := SandboxScopeDialContext("http tool", SandboxEgressPolicy(ctx), guard.DialContext)
	conn, err := dial(ctx, "tcp", net.JoinHostPort(domainLabHost, lab.port))
	if err != nil {
		t.Fatalf("dial in-scope domain: %v", err)
	}
	_ = conn.Close()
	// The lab counts a connection when its server goroutine returns from Accept, which can
	// happen after the client's dial has already completed; wait for that, then require
	// exactly one connection.
	deadline := time.Now().Add(5 * time.Second)
	for lab.Conns() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := lab.Conns(); n != 1 {
		t.Fatalf("lab connections = %d, want 1", n)
	}
}

// ARTEX_SANDBOX=off: WebFetch reaches a domain target through the target policy alone.
func TestSandboxOffWebFetchDomainUnchanged(t *testing.T) {
	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(nil)
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	lab := newLabTarget(t, "127.0.0.1:0", false)
	table := map[string][]string{domainLabHost: {"127.0.0.1"}, "localhost": {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(table)), false)

	out := runWebFetchCtx(t, WithRunInfo(t.Context(), policyRI), "", "http://"+domainLabHost+":"+lab.port+"/ok")
	requireFetched(t, out, "lab-ok")
	requireHits(t, "domain lab", lab, 1)
}

// A WebFetch proxy configured by NAME is matched by that name, and only the address the
// sandbox pinned for it is dialled.
func TestSandboxRequiredWebFetchNamedProxy(t *testing.T) {
	lab := newLabTarget(t, "127.0.0.1:0", false)
	px := newStandInProxy(t, lab)
	_, pxPort, _ := net.SplitHostPort(strings.TrimPrefix(px.URL(), "http://"))
	table := map[string][]string{domainLabHost: {"127.0.0.1"}, "proxy.lab.test": {"127.0.0.1"}, "localhost": {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(table)), false)
	ctx := requiredSandboxCtx(t, policyRI, []string{domainLabHost, "proxy.lab.test"}, []string{"127.0.0.1/32"}, table)

	out := runWebFetchCtx(t, ctx, "http://proxy.lab.test:"+pxPort, "http://"+domainLabHost+":"+lab.port+"/ok")
	requireFetched(t, out, "PROXIED")
	if len(px.Seen()) != 1 {
		t.Fatalf("named proxy saw %d requests, want 1", len(px.Seen()))
	}
}
