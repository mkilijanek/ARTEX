package agent

import (
	"context"
	"fmt"
	"net/url"
	"testing"
)

// #889: outside ARTEX_SANDBOX=required mode a task-bound run checks a user-supplied per-tool proxy against its
// task_scope, as the sandbox dialer does for the proxy address in required mode (ResolveAndCheck). Until now the
// proxy got the denylist and the block rules only.

func checkedProxyGuard(t *testing.T, proxy string, table map[string][]string) *TargetGuard {
	t.Helper()
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", newFakeResolver(table)), false)
	return NewCheckedProxyTargetGuard(proxy)
}

func TestCheckedProxyIsCheckedAgainstTheTaskScope(t *testing.T) {
	const target = "http://192.0.2.5/x" // a literal inside every scope below
	table := map[string][]string{
		"proxy.in.test":  {"192.0.2.50"},
		"proxy.out.test": {"192.0.2.51"},
		"proxy.mix.test": {"192.0.2.52", "10.9.9.9"},
	}
	cases := []struct {
		name    string
		proxy   string
		domains []string
		cidrs   []string
		loadErr error
		ok      bool
	}{
		{"literal proxy inside the scope CIDR", "http://192.0.2.60:3128", nil, []string{"192.0.2.0/24"}, nil, true},
		{"literal proxy outside the scope CIDR", "http://198.51.100.60:3128", nil, []string{"192.0.2.0/24"}, nil, false},
		{"named proxy in the scope domains", "http://proxy.in.test:3128", []string{"in.test"}, []string{"192.0.2.0/24"}, nil, true},
		{"named proxy outside the scope domains", "http://proxy.out.test:3128", []string{"in.test"}, []string{"192.0.2.0/24"}, nil, false},
		{"socks5 proxy outside the scope", "socks5://198.51.100.61:1080", nil, []string{"192.0.2.0/24"}, nil, false},
		{"unreadable scope admits nothing", "http://192.0.2.60:3128", nil, []string{"192.0.2.0/24"}, fmt.Errorf("db down"), false},
	}
	for _, c := range cases {
		for name, ctx := range map[string]context.Context{"task": taskCtx(), "retest": retestCtx()} {
			t.Run(c.name+"/"+name, func(t *testing.T) {
				withScope(t, c.domains, c.cidrs, c.loadErr)
				g := checkedProxyGuard(t, c.proxy, table)
				pu, _ := url.Parse(target)
				_, err := g.Check(ctx, pu)
				if c.ok && err != nil {
					t.Fatalf("a proxy the scope admits was refused: %v", err)
				}
				if !c.ok {
					wantCode(t, err, TaskScopeDenied)
				}
			})
		}
	}
	t.Run("a run bound to no task has no scope", func(t *testing.T) {
		withScope(t, nil, []string{"192.0.2.0/24"}, nil)
		g := checkedProxyGuard(t, "http://198.51.100.60:3128", table)
		pu, _ := url.Parse("http://203.0.113.5/x")
		if _, err := g.Check(chatCtx(), pu); err != nil {
			t.Fatalf("a chat session's proxy was refused: %v", err)
		}
	})
	t.Run("only the proxy addresses the scope admits are dialled", func(t *testing.T) {
		withScope(t, []string{"mix.test"}, []string{"192.0.2.0/24"}, nil)
		g := checkedProxyGuard(t, "http://proxy.mix.test:3128", table)
		pu, _ := url.Parse(target)
		ctx, err := g.Check(taskCtx(), pu)
		if err != nil {
			t.Fatal(err)
		}
		st := stateFrom(ctx)
		st.mu.Lock()
		got := fmt.Sprint(st.checked["proxy.mix.test:3128"])
		st.mu.Unlock()
		if got != "[192.0.2.52]" {
			t.Fatalf("proxy pin = %s, want only the address inside the scope", got)
		}
	})
	t.Run("the destination's own scope check is unchanged", func(t *testing.T) {
		withScope(t, nil, []string{"192.0.2.0/24"}, nil)
		g := checkedProxyGuard(t, "http://192.0.2.60:3128", table)
		pu, _ := url.Parse("http://198.51.100.5/x")
		_, err := g.Check(taskCtx(), pu)
		wantCode(t, err, TaskScopeDenied)
	})
}

// The recording and environment proxies are ARTEX's own and are not judged by the task scope (required mode's sandbox
// dialer does check them; see the PR body). A configured non-checked proxy keeps its behaviour.
func TestTrustedProxyIsNotJudgedByTheTaskScope(t *testing.T) {
	withScope(t, nil, []string{"192.0.2.0/24"}, nil)
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", nil), false)
	g := NewTargetGuard("http://127.0.0.1:3128", false)
	pu, _ := url.Parse("http://192.0.2.5/x")
	if _, err := g.Check(taskCtx(), pu); err != nil {
		t.Fatalf("the recording proxy was judged by the scope: %v", err)
	}
}
