package agent

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/artex/sandbox"
)

// admitSwitch is a SandboxRunInfo.Admit that refuses once refuse is set and counts the
// calls it admitted that were not released yet.
type admitSwitch struct {
	refuse atomic.Bool
	held   atomic.Int32
	calls  atomic.Int32
}

func (a *admitSwitch) admit(context.Context) (func(), error) {
	a.calls.Add(1)
	if a.refuse.Load() {
		return nil, errors.New("task 7 is being deleted")
	}
	a.held.Add(1)
	return func() { a.held.Add(-1) }, nil
}

// #774: work whose sandbox context outlives the check made when it was built (a finding
// retest) is admitted again on every exec; a refusal stops the call before the runner and is
// not runner unavailability. The admission is held for the runner call and released after.
func TestSandboxAdmitGatesEveryExec(t *testing.T) {
	gate := &admitSwitch{}
	var heldDuringExec int32
	runner := &admitRunner{onExec: func() { heldDuringExec = gate.held.Load() }}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "retest-7", ScopeDomains: []string{"example.test"}, Admit: gate.admit})

	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatalf("admitted exec: %v", err)
	}
	if runner.calls != 1 || heldDuringExec != 1 || gate.held.Load() != 0 {
		t.Fatalf("runner calls=%d held during=%d after=%d", runner.calls, heldDuringExec, gate.held.Load())
	}
	gate.refuse.Store(true)
	_, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil)
	if err == nil || !strings.Contains(err.Error(), "is being deleted") || sandbox.IsUnavailable(err) {
		t.Fatalf("refused exec: err=%v", err)
	}
	if runner.calls != 1 {
		t.Fatalf("a refused exec reached the runner")
	}
}

// The panel-side WebFetch of such a context checks the same admission: a refused context
// gets an egress policy that allows no host, even one in its scope.
func TestSandboxAdmitGatesTheWebFetchEgressPolicy(t *testing.T) {
	gate := &admitSwitch{}
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "retest-7", ScopeDomains: []string{"example.test"}, Admit: gate.admit})
	ctx = sandbox.WithResolver(ctx, func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	})
	if err := SandboxEgressPolicy(ctx).CheckURL(ctx, "http://example.test/"); err != nil {
		t.Fatalf("admitted, in scope: %v", err)
	}
	if err := SandboxEgressPolicy(ctx).CheckURL(ctx, "http://other.test/"); err == nil {
		t.Fatal("admitted context allowed a host outside its scope")
	}
	if gate.held.Load() != 0 {
		t.Fatalf("policy build kept %d admissions", gate.held.Load())
	}
	gate.refuse.Store(true)
	if err := SandboxEgressPolicy(ctx).CheckURL(ctx, "http://example.test/"); err == nil {
		t.Fatal("refused context still allows its scope")
	}
}

// The real WebFetch tool (gate, dialer) of a refused context fetches nothing.
func TestSandboxRequiredWebFetchRefusedWhenAdmitRefuses(t *testing.T) {
	lab := newLabTarget(t, "127.0.0.1:0", false)
	table := map[string][]string{domainLabHost: {"127.0.0.1"}, "localhost": {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(table)), false)
	gate := &admitSwitch{}
	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	ctx := WithRunInfo(t.Context(), policyRI)
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "retest-7", ScopeDomains: []string{domainLabHost}, ScopeCIDRs: []string{"127.0.0.1/32"}, Admit: gate.admit})
	ctx = sandbox.WithResolver(ctx, func(_ context.Context, host string) ([]netip.Addr, error) {
		return newFakeResolver(table).Resolve(context.Background(), host)
	})

	requireFetched(t, runWebFetchCtx(t, ctx, "", "http://"+domainLabHost+":"+lab.port+"/ok"), "lab-ok")
	requireHits(t, "admitted lab", lab, 1)
	gate.refuse.Store(true)
	if out := runWebFetchCtx(t, ctx, "", "http://"+domainLabHost+":"+lab.port+"/ok"); !out.IsError {
		t.Fatalf("refused context fetched: %q", truncateForLog(out.Text))
	}
	requireHits(t, "refused lab", lab, 1)
}

type admitRunner struct {
	calls  int
	onExec func()
}

func (r *admitRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.calls++
	if r.onExec != nil {
		r.onExec()
	}
	return sandbox.ExecResponse{}, nil
}

// A retest-shaped context (its own runner key, its task's scope, Admit set) keeps the
// redirect rule: a hop out of the task's scope is refused and gets no request.
func TestSandboxRequiredWebFetchAdmittedRedirectOutOfScopeIsRefused(t *testing.T) {
	a, b := newLabPair(t, "127.0.0.1", "127.0.0.2")
	table := map[string][]string{domainLabHost: {"127.0.0.1"}, otherLabHost: {"127.0.0.2"}, "localhost": {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(table)), false)
	gate := &admitSwitch{}
	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	ctx := WithRunInfo(t.Context(), policyRI)
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "retest-7", ScopeDomains: []string{domainLabHost}, ScopeCIDRs: []string{"127.0.0.0/24"}, Admit: gate.admit})
	ctx = sandbox.WithResolver(ctx, func(_ context.Context, host string) ([]netip.Addr, error) {
		return newFakeResolver(table).Resolve(context.Background(), host)
	})

	start := "http://" + domainLabHost + ":" + a.port + "/redir?to=" + url.QueryEscape("http://"+otherLabHost+":"+b.port+"/ok")
	out := runWebFetchCtx(t, ctx, "", start)
	requireRefusedWith(t, out, SandboxEgressDenied)
	requireHits(t, "first hop lab", a, 1)
	requireHits(t, "out-of-scope lab", b, 0)
	if gate.calls.Load() == 0 || gate.held.Load() != 0 {
		t.Fatalf("admission calls=%d held=%d", gate.calls.Load(), gate.held.Load())
	}
}
