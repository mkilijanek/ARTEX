package agent

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/artex/sandbox"
)

// A rule added while a round or an intent runs binds the next request of that same context
// (GHSA-2356-2275-mcx4 follow-up): the scope is read again for every exec and every panel-side
// check, a failed read refuses the call, and a stale snapshot is never the fallback.

type scopeBox struct {
	mu      sync.Mutex
	cidrs   []string
	domains []string
	err     error
	reads   int
}

func (s *scopeBox) set(domains, cidrs []string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.domains, s.cidrs, s.err = domains, cidrs, err
}

func (s *scopeBox) rescope(context.Context) ([]string, []string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	return append([]string(nil), s.domains...), append([]string(nil), s.cidrs...), s.err
}

type captureRunner struct {
	mu   sync.Mutex
	reqs []sandbox.ExecRequest
}

func (r *captureRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = append(r.reqs, req)
	return sandbox.ExecResponse{}, nil
}

func (r *captureRunner) all() []sandbox.ExecRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]sandbox.ExecRequest(nil), r.reqs...)
}

func useRunner(t *testing.T, r SandboxRunner) {
	t.Helper()
	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: r})
	t.Cleanup(func() { SetSandboxExecutor(prev) })
}

func TestRescopeReachesTheRunnerOnTheNextExec(t *testing.T) {
	box := &scopeBox{}
	box.set([]string{"example.test"}, []string{"192.0.2.0/24"}, nil)
	runner := &captureRunner{}
	useRunner(t, runner)
	// The context is built once, as at the start of an intent; its own lists are stale at once.
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "7", ScopeDomains: []string{"example.test"}, ScopeCIDRs: []string{"192.0.2.0/24"}, Rescope: box.rescope})

	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	box.set([]string{"example.test"}, []string{"192.0.2.0/24", "!exact_domain=bad.example"}, nil) // the operator adds a block rule mid-intent
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	got := runner.all()
	if len(got) != 2 {
		t.Fatalf("runner saw %d execs", len(got))
	}
	if len(got[0].ScopeCIDRs) != 1 || len(got[1].ScopeCIDRs) != 2 || got[1].ScopeCIDRs[1] != "!exact_domain=bad.example" {
		t.Fatalf("the rule added mid-intent did not reach the next exec: %v then %v", got[0].ScopeCIDRs, got[1].ScopeCIDRs)
	}
	if got[0].ScopeEpoch == "" || got[0].ScopeEpoch != got[1].ScopeEpoch || got[0].ScopeStamp <= 0 || got[1].ScopeStamp <= got[0].ScopeStamp {
		t.Fatalf("scope stamps must increase with every read: %d then %d", got[0].ScopeStamp, got[1].ScopeStamp)
	}
}

// No silent fallback: when the scope cannot be read the exec is refused (the runner is not
// called, the task is not paused as "runner unavailable"), and the next readable scope applies.
func TestRescopeFailureRefusesTheExecAndNeverFallsBackToTheSnapshot(t *testing.T) {
	box := &scopeBox{}
	box.set([]string{"example.test"}, []string{"192.0.2.0/24"}, nil)
	runner := &captureRunner{}
	useRunner(t, runner)
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "7", ScopeDomains: []string{"example.test"}, ScopeCIDRs: []string{"192.0.2.0/24"}, Rescope: box.rescope})

	box.set(nil, nil, errors.New("database down"))
	_, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil)
	if err == nil || sandbox.IsUnavailable(err) {
		t.Fatalf("want a scope refusal, got %v", err)
	}
	if n := len(runner.all()); n != 0 {
		t.Fatalf("a refused exec reached the runner %d times", n)
	}
	box.set([]string{"example.test"}, []string{"198.51.100.0/24"}, nil)
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	if got := runner.all(); len(got) != 1 || got[0].ScopeCIDRs[0] != "198.51.100.0/24" {
		t.Fatalf("the recovered read was not what the runner got: %v", got)
	}
}

// Panel side, required mode: the real WebFetch tool of a context whose rule was added after the
// context was built refuses the next fetch with SANDBOX_EGRESS_DENIED, and refuses it likewise
// when the scope cannot be read. The target is not hit again.
func TestRescopeBindsRequiredModeWebFetchMidIntent(t *testing.T) {
	lab := newLabTarget(t, "127.0.0.1:0", false)
	table := map[string][]string{domainLabHost: {"127.0.0.1"}, "localhost": {"127.0.0.1"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(table)), false)
	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	box := &scopeBox{}
	box.set([]string{domainLabHost}, []string{"127.0.0.1/32"}, nil)
	ctx := WithRunInfo(t.Context(), policyRI)
	ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "retest-7", ScopeDomains: []string{domainLabHost}, ScopeCIDRs: []string{"127.0.0.1/32"}, Rescope: box.rescope})
	ctx = sandbox.WithResolver(ctx, func(_ context.Context, host string) ([]netip.Addr, error) {
		return newFakeResolver(table).Resolve(context.Background(), host)
	})
	u := "http://" + domainLabHost + ":" + lab.port + "/ok"

	requireFetched(t, runWebFetchCtx(t, ctx, "", u), "lab-ok")
	requireHits(t, "before the rule", lab, 1)

	box.set([]string{domainLabHost}, []string{"127.0.0.1/32", "!exact_domain=" + domainLabHost}, nil)
	requireRefusedWith(t, runWebFetchCtx(t, ctx, "", u), SandboxEgressDenied)
	requireHits(t, "after the rule", lab, 1)

	box.set(nil, nil, errors.New("database down"))
	requireRefusedWith(t, runWebFetchCtx(t, ctx, "", u), SandboxEgressDenied)
	requireHits(t, "after an unreadable scope", lab, 1)

	box.set([]string{domainLabHost}, []string{"127.0.0.1/32"}, nil) // the rule is removed again: the fresh read applies
	requireFetched(t, runWebFetchCtx(t, ctx, "", u), "lab-ok")
	requireHits(t, "after the rule was removed", lab, 2)
}

// Concurrency: execs racing with rule changes. Whatever the interleaving, a higher stamp never
// carries an older read than a lower one, which is what lets the runner refuse a late arrival.
func TestRescopeStampsFollowReadOrderUnderConcurrency(t *testing.T) {
	var version atomic.Int64
	box := &scopeBox{}
	runner := &captureRunner{}
	useRunner(t, runner)
	rescope := func(ctx context.Context) ([]string, []string, error) {
		v := version.Load()
		return nil, []string{"192.0.2.0/24", "!exact_domain=v" + strconv.FormatInt(v, 10) + ".example"}, nil
	}
	_ = box
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "7", Rescope: rescope})
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				version.Add(1)
			}
		}
	}()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	reqs := runner.all()
	sort.Slice(reqs, func(i, j int) bool { return reqs[i].ScopeStamp < reqs[j].ScopeStamp })
	last := int64(-1)
	seen := map[int64]bool{}
	for _, r := range reqs {
		if seen[r.ScopeStamp] {
			t.Fatalf("stamp %d issued twice", r.ScopeStamp)
		}
		seen[r.ScopeStamp] = true
		v, err := strconv.ParseInt(r.ScopeCIDRs[1][len("!exact_domain=v"):len(r.ScopeCIDRs[1])-len(".example")], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if v < last {
			t.Fatalf("stamp %d carries read version %d, older than %d of a lower stamp", r.ScopeStamp, v, last)
		}
		last = v
	}
	if len(reqs) != 400 {
		t.Fatalf("got %d requests", len(reqs))
	}
}

// The per-task read locks do not outlive their reads.
func TestScopeReadLocksDoNotAccumulate(t *testing.T) {
	for i := range 200 {
		ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: strconv.Itoa(i), Rescope: func(context.Context) ([]string, []string, error) { return nil, nil, nil }})
		info, _ := SandboxRunInfoFromContext(ctx)
		info.current(ctx)
	}
	scopeReads.mu.Lock()
	defer scopeReads.mu.Unlock()
	if n := len(scopeReads.m); n != 0 {
		t.Fatalf("%d read locks left behind", n)
	}
}

// No entropy, no ordering: the epoch cannot be drawn, so it is an error and current refuses the call.
func TestScopeEpochFailureRefusesInsteadOfDroppingTheOrdering(t *testing.T) {
	if _, err := newScopeEpoch(func([]byte) (int, error) { return 0, errors.New("no entropy") }); err == nil {
		t.Fatal("an epoch was produced without randomness")
	}
	prev := scopeEpochErr
	scopeEpochErr = errors.New("scope read ordering unavailable")
	t.Cleanup(func() { scopeEpochErr = prev })
	runner := &captureRunner{}
	useRunner(t, runner)
	box := &scopeBox{}
	box.set(nil, []string{"192.0.2.0/24"}, nil)
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "7", Rescope: box.rescope})
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err == nil || len(runner.all()) != 0 {
		t.Fatalf("exec ran without ordering: err=%v runner=%d", err, len(runner.all()))
	}
}
