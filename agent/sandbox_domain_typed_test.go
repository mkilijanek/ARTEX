package agent

import (
	"errors"
	"net"
	"net/url"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// #658 owner decisions: both authorization layers (the task's sandbox egress scope and the
// egress target policy) decide every hop for its own name, neither layer's approval is reused
// for another name or another layer's answer, and every refusal reaches the model as a typed
// code, not as a generic connection error. Synthetic loopback labs and test resolvers only.

const otherLabHost = "other.lab.test"

func requireRefusedWith(t *testing.T, out toolOutcome, code string) {
	t.Helper()
	if !out.IsError || !strings.Contains(out.Text, code) {
		t.Fatalf("want a refusal with %s, got is_error=%v text=%q", code, out.IsError, truncateForLog(out.Text))
	}
}

func requireTargetError(t *testing.T, err error, code string) {
	t.Helper()
	var te *TargetError
	if !errors.As(err, &te) || te.Code != code {
		t.Fatalf("want *TargetError %s, got %T %v", code, err, err)
	}
	if !errors.Is(err, ErrPolicyRefused) {
		t.Fatalf("errors.Is(%v, ErrPolicyRefused) = false", err)
	}
}

// Each redirect hop is decided for its own name: A (127.0.0.1) redirects to B (127.0.0.2),
// both layers agree on both names, and the second hop reaches B's address, not A's.
func TestSandboxRequiredWebFetchRedirectDecidesEachName(t *testing.T) {
	a, b := newLabPair(t, "127.0.0.1", "127.0.0.2")
	table := map[string][]string{domainLabHost: {"127.0.0.1"}, otherLabHost: {"127.0.0.2"}, "localhost": {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(table)), false)
	ctx := requiredSandboxCtx(t, policyRI, []string{domainLabHost, otherLabHost}, []string{"127.0.0.0/24"}, table)

	start := "http://" + domainLabHost + ":" + a.port + "/redir?to=" + url.QueryEscape("http://"+otherLabHost+":"+b.port+"/ok")
	out := runWebFetchCtx(t, ctx, "", start)
	requireFetched(t, out, "lab-ok")
	requireHits(t, "first hop lab", a, 1)
	requireHits(t, "second hop lab", b, 1)
}

// Cross-authority: the sandbox pins B to the address the target policy checked for A. That
// address is in checked[A], never in checked[B]: the dial is refused with the typed mismatch
// code and B's request reaches neither address.
func TestSandboxRequiredWebFetchRedirectNoCrossAuthorityReuse(t *testing.T) {
	a, b := newLabPair(t, "127.0.0.1", "127.0.0.2")
	guardTable := map[string][]string{domainLabHost: {"127.0.0.1"}, otherLabHost: {"127.0.0.2"}, "localhost": {"127.0.0.1"}}
	sandboxTable := map[string][]string{domainLabHost: {"127.0.0.1"}, otherLabHost: {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(guardTable)), false)
	ctx := requiredSandboxCtx(t, policyRI, []string{domainLabHost, otherLabHost}, []string{"127.0.0.0/24"}, sandboxTable)

	start := "http://" + domainLabHost + ":" + a.port + "/redir?to=" + url.QueryEscape("http://"+otherLabHost+":"+a.port+"/stolen")
	out := runWebFetchCtx(t, ctx, "", start)
	requireRefusedWith(t, out, TargetSandboxMismatch)
	requireHits(t, "A's address (only the first hop)", a, 1)
	requireHits(t, "B's checked address", b, 0)
}

// The sandbox scope decides a redirect hop at dial time: B passes the target policy but is
// outside the task scope. Typed SANDBOX_EGRESS_DENIED, and B gets nothing.
func TestSandboxRequiredWebFetchRedirectOutOfSandboxScopeTyped(t *testing.T) {
	a, b := newLabPair(t, "127.0.0.1", "127.0.0.2")
	table := map[string][]string{domainLabHost: {"127.0.0.1"}, otherLabHost: {"127.0.0.2"}, "localhost": {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(table)), false)
	ctx := requiredSandboxCtx(t, policyRI, []string{domainLabHost}, []string{"127.0.0.0/24"}, table)

	start := "http://" + domainLabHost + ":" + a.port + "/redir?to=" + url.QueryEscape("http://"+otherLabHost+":"+b.port+"/ok")
	out := runWebFetchCtx(t, ctx, "", start)
	requireRefusedWith(t, out, SandboxEgressDenied)
	if !strings.Contains(out.Text, "redirect hop 1") {
		t.Fatalf("sandbox redirect refusal lost its hop: %q", truncateForLog(out.Text))
	}
	if strings.Contains(out.Text, "127.0.0.2") {
		t.Fatalf("the sandbox refusal leaked the resolved address: %q", truncateForLog(out.Text))
	}
	requireHits(t, "first hop lab", a, 1)
	requireHits(t, "out-of-scope lab", b, 0)
}

// The target policy decides a redirect hop for its own name: B is in the sandbox scope but
// blocked by a rule. Typed block code with the hop number; B gets nothing.
func TestSandboxRequiredWebFetchRedirectTargetPolicyBlockTyped(t *testing.T) {
	a, b := newLabPair(t, "127.0.0.1", "127.0.0.2")
	table := map[string][]string{domainLabHost: {"127.0.0.1"}, otherLabHost: {"127.0.0.2"}, "localhost": {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules([]db.AssetInterceptRule{rule("exact_domain", otherLabHost)}, nil), testControlPlane("1", newFakeResolver(table)), false)
	ctx := requiredSandboxCtx(t, policyRI, []string{domainLabHost, otherLabHost}, []string{"127.0.0.0/24"}, table)

	start := "http://" + domainLabHost + ":" + a.port + "/redir?to=" + url.QueryEscape("http://"+otherLabHost+":"+b.port+"/ok")
	out := runWebFetchCtx(t, ctx, "", start)
	requireRefusedWith(t, out, codeBlocked)
	if !strings.Contains(out.Text, "redirect hop 1") {
		t.Fatalf("block refusal lost its hop: %q", truncateForLog(out.Text))
	}
	requireHits(t, "first hop lab", a, 1)
	requireHits(t, "blocked lab", b, 0)
}

// The denylist still applies to a scoped domain in required mode: a name resolving to a
// local address on ARTEX's own port is refused with TARGET_CONTROL_PLANE.
func TestSandboxRequiredWebFetchDomainDenylistTyped(t *testing.T) {
	lab := newLabTarget(t, "127.0.0.1:0", false)
	table := map[string][]string{domainLabHost: {"127.0.0.1"}, "localhost": {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane(lab.port, newFakeResolver(table)), false)
	ctx := requiredSandboxCtx(t, policyRI, []string{domainLabHost}, []string{"127.0.0.1/32"}, table)

	out := runWebFetchCtx(t, ctx, "", "http://"+domainLabHost+":"+lab.port+"/ok")
	requireRefusedWith(t, out, codeControlPlane)
	if n := lab.settledConns(t); n != 0 {
		t.Fatalf("control-plane lab got %d connections", n)
	}
}

// The intersection-empty case (see TestSandboxRequiredWebFetchDomainSandboxAnswerNotCheckedIsRefused)
// reports its own typed code.
func TestSandboxRequiredWebFetchMismatchTyped(t *testing.T) {
	checked, other := newLabPair(t, "127.0.0.1", "127.0.0.2")
	guardTable := map[string][]string{domainLabHost: {"127.0.0.1"}, "localhost": {"127.0.0.1"}}
	sandboxTable := map[string][]string{domainLabHost: {"127.0.0.2"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(guardTable)), false)
	ctx := requiredSandboxCtx(t, policyRI, []string{domainLabHost}, []string{"127.0.0.0/24"}, sandboxTable)

	out := runWebFetchCtx(t, ctx, "", "http://"+domainLabHost+":"+checked.port+"/ok")
	requireRefusedWith(t, out, TargetSandboxMismatch)
	if nc, no := checked.settledConns(t), other.settledConns(t); nc != 0 || no != 0 {
		t.Fatalf("connections checked=%d unchecked=%d, want 0/0", nc, no)
	}
}

// Connections are not reused across hops: a same-name redirect dials (and is decided) again.
func TestSandboxRequiredWebFetchRedirectDialsAgain(t *testing.T) {
	lab := newLabTarget(t, "127.0.0.1:0", false)
	table := map[string][]string{domainLabHost: {"127.0.0.1"}, "localhost": {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(table)), false)
	ctx := requiredSandboxCtx(t, policyRI, []string{domainLabHost}, []string{"127.0.0.1/32"}, table)

	out := runWebFetchCtx(t, ctx, "", "http://"+domainLabHost+":"+lab.port+"/chain/1")
	requireFetched(t, out, "chain-end")
	if n := lab.settledConns(t); n != 2 {
		t.Fatalf("lab connections = %d, want 2 (one dial per hop, no keep-alive reuse)", n)
	}
}

// The guard's dial hook on its own: without the sandbox name the pinned address of a checked
// NAME is refused as before #658 (fail closed); a name nobody checked is refused; a checked
// name with another address is the typed mismatch. Nothing is dialled in any case.
func TestTargetGuardSandboxNameFailsClosed(t *testing.T) {
	lab := newLabTarget(t, "127.0.0.1:0", false)
	table := map[string][]string{domainLabHost: {"127.0.0.1"}, "localhost": {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(table)), false)
	guard := NewTargetGuard("", false)
	u, _ := url.Parse("http://" + domainLabHost + ":" + lab.port + "/ok")
	ctx, err := guard.Check(WithRunInfo(t.Context(), policyRI), u)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	pinned := net.JoinHostPort("127.0.0.1", lab.port)

	_, err = guard.DialContext(ctx, "tcp", pinned)
	requireTargetError(t, err, TargetUnavailable)

	_, err = guard.DialContext(withSandboxDialName(ctx, otherLabHost), "tcp", pinned)
	requireTargetError(t, err, TargetUnavailable)

	_, err = guard.DialContext(withSandboxDialName(ctx, domainLabHost), "tcp", net.JoinHostPort("127.0.0.2", lab.port))
	requireTargetError(t, err, TargetSandboxMismatch)

	// A different port of the checked name is a different authority.
	_, err = guard.DialContext(withSandboxDialName(ctx, domainLabHost), "tcp", net.JoinHostPort("127.0.0.1", "1"))
	requireTargetError(t, err, TargetUnavailable)

	_, err = guard.DialContext(withSandboxDialName(ctx, domainLabHost), "tcp", net.JoinHostPort(domainLabHost, lab.port))
	requireTargetError(t, err, TargetUnavailable)

	if n := lab.settledConns(t); n != 0 {
		t.Fatalf("lab connections = %d, want 0", n)
	}
	conn, err := guard.DialContext(withSandboxDialName(ctx, domainLabHost), "tcp", pinned)
	if err != nil {
		t.Fatalf("both layers agree, dial refused: %v", err)
	}
	_ = conn.Close()
}

// Through a proxy the sandbox dialer only ever sees the proxy, so a redirect hop's own
// destination must still get the sandbox scope's decision in CheckRedirect: a hop outside
// the task scope is refused with SANDBOX_EGRESS_DENIED and never reaches the proxy.
func TestSandboxRequiredWebFetchProxiedRedirectOutOfScopeTyped(t *testing.T) {
	a := newLabTarget(t, "127.0.0.1:0", false)
	b := newLabTarget(t, "127.0.0.2:0", false)
	px := newStandInProxy(t, a, b)
	_, pxPort, _ := net.SplitHostPort(px.Addr())
	table := map[string][]string{"proxy.lab.test": {"127.0.0.1"}, "localhost": {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(table)), false)
	ctx := requiredSandboxCtx(t, policyRI, []string{"proxy.lab.test"}, []string{"127.0.0.1/32"}, table)

	out := runWebFetchCtx(t, ctx, "http://proxy.lab.test:"+pxPort, redirectTo(a, b.URL()+"/ok"))
	requireRefusedWith(t, out, SandboxEgressDenied)
	if !strings.Contains(out.Text, "redirect hop 1") {
		t.Fatalf("sandbox redirect refusal lost its hop: %q", truncateForLog(out.Text))
	}
	requireHits(t, "first hop lab", a, 1)
	requireHits(t, "out-of-scope lab behind the proxy", b, 0)
	if n := len(px.Seen()); n != 1 {
		t.Fatalf("proxy saw %d requests, want 1 (the first hop only)", n)
	}
}
