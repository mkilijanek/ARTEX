package server

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// #889 / GHSA-9v26 and the off-mode proxy scope, through the custom http tool.

const codeProxyIPScope = "TARGET_PROXY_IP_SCOPE"

func runHTTPOn(t *testing.T, s *Server, ctx context.Context, spec map[string]any, params map[string]any) toolOut {
	t.Helper()
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	var tc *actool.ToolContext
	res, err := s.runHTTPTool(ctx, raw, params, tc)
	if err != nil {
		t.Fatalf("runHTTPTool returned a Go error: %v", err)
	}
	return toolOut{Text: res.Flatten(), IsError: res.IsError}
}

func vendorResolver() *credResolver {
	return newCredResolver(map[string][]string{"localhost": {"127.0.0.1"}, "api.vendor.test": {"203.0.113.10"}})
}

func TestCustomHTTPToolProxyWithIPOnlyAllowRuleIsRefused(t *testing.T) {
	ipAllow := []db.AssetInterceptRule{credRule("cidr", "203.0.113.0/24")}
	t.Run("per-tool proxy: refused, the proxy sees nothing", func(t *testing.T) {
		px := newCredProxy(t)
		setCredPolicy(t, credStaticRules(nil, ipAllow), "1", vendorResolver())
		got := callHTTPTool(t, credRI, map[string]any{"method": "GET", "url": "http://api.vendor.test/x", "proxy": px.URL()}, nil)
		requireRefusal(t, got, codeProxyIPScope)
		if n := len(px.Seen()); n != 0 {
			t.Fatalf("the proxy received %d request(s)", n)
		}
	})
	t.Run("the global proxy through use_recording_proxy with capture off: the same rule", func(t *testing.T) {
		px := newCredProxy(t)
		setCredPolicy(t, credStaticRules(nil, ipAllow), "1", vendorResolver())
		s := &Server{m: &Manager{globalProxy: px.URL()}} // ProxyAddr() is the global proxy while capture is off
		got := runHTTPOn(t, s, agent.WithRunInfo(t.Context(), credRI), map[string]any{"method": "GET", "url": "http://api.vendor.test/x", "use_recording_proxy": true}, nil)
		requireRefusal(t, got, codeProxyIPScope)
		if n := len(px.Seen()); n != 0 {
			t.Fatalf("the proxy received %d request(s)", n)
		}
	})
	t.Run("a templated-host tool with stored credentials: no header reaches the proxy", func(t *testing.T) {
		px := newCredProxy(t)
		setCredPolicy(t, credStaticRules(nil, ipAllow), "1", vendorResolver())
		spec := map[string]any{"method": "GET", "url": "http://{host}/x", "headers": map[string]string{"Authorization": "Bearer " + boundaryMarker}, "proxy": px.URL()}
		got := callHTTPTool(t, credRI, spec, map[string]any{"host": "api.vendor.test"})
		requireRefusal(t, got, codeProxyIPScope)
		if n := len(px.Seen()); n != 0 {
			t.Fatalf("the proxy received %d request(s): %+v", n, px.Seen())
		}
	})
}

func TestCustomHTTPToolProxyWithNameRulesStillWorks(t *testing.T) {
	nameAllow := []db.AssetInterceptRule{credRule("exact_domain", "api.vendor.test")}
	px := newCredProxy(t)
	setCredPolicy(t, credStaticRules(nil, nameAllow), "1", vendorResolver())
	requireRan(t, callHTTPTool(t, credRI, map[string]any{"method": "GET", "url": "http://api.vendor.test/x", "proxy": px.URL()}, nil))
	if len(px.Seen()) != 1 {
		t.Fatalf("the proxy saw %+v", px.Seen())
	}
	t.Run("no allow rules", func(t *testing.T) {
		px := newCredProxy(t)
		setCredPolicy(t, credStaticRules(nil, nil), "1", vendorResolver())
		requireRan(t, callHTTPTool(t, credRI, map[string]any{"method": "GET", "url": "http://api.vendor.test/x", "proxy": px.URL()}, nil))
	})
	t.Run("a literal address an IP rule admits", func(t *testing.T) {
		px := newCredProxy(t)
		setCredPolicy(t, credStaticRules(nil, []db.AssetInterceptRule{credRule("cidr", "203.0.113.0/24")}), "1", vendorResolver())
		requireRan(t, callHTTPTool(t, credRI, map[string]any{"method": "GET", "url": "http://203.0.113.10/x", "proxy": px.URL()}, nil))
	})
	t.Run("a block rule still wins over a name rule", func(t *testing.T) {
		px := newCredProxy(t)
		setCredPolicy(t, credStaticRules([]db.AssetInterceptRule{credRule("exact_domain", "api.vendor.test")}, nameAllow), "1", vendorResolver())
		requireRefusal(t, callHTTPTool(t, credRI, map[string]any{"method": "GET", "url": "http://api.vendor.test/x", "proxy": px.URL()}, nil), credCodeBlocked)
		if len(px.Seen()) != 0 {
			t.Fatalf("the proxy saw %+v", px.Seen())
		}
	})
}

// ---------- the per-tool proxy and the task scope outside required mode ----------

func withTaskScope(t *testing.T, domains, cidrs []string, err error) {
	t.Helper()
	agent.SetTaskScopeLoader(func(context.Context, int64) ([]string, []string, error) { return domains, cidrs, err })
}

func TestCustomHTTPToolProxyIsCheckedAgainstTheTaskScopeInOffMode(t *testing.T) {
	lab := newCredLab(t, "127.0.0.2:0", false)
	px := newCredProxy(t) // on 127.0.0.1
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	spec := map[string]any{"method": "GET", "url": lab.URL() + "/echo", "proxy": px.URL()}
	retest := func() context.Context {
		return agent.WithRulesTaskID(agent.WithRunInfo(t.Context(), agent.RunInfo{SessionID: "conv-1"}), 7)
	}
	run := func(ctx context.Context) toolOut { return runHTTPOn(t, &Server{}, ctx, spec, nil) }
	task := agent.WithRunInfo(t.Context(), credRI)

	t.Run("proxy outside the task scope: refused, nothing sent to it", func(t *testing.T) {
		withTaskScope(t, nil, []string{"127.0.0.2/32"}, nil) // the target is in scope, the proxy (127.0.0.1) is not
		for name, ctx := range map[string]context.Context{"task": task, "retest": retest()} {
			requireRefusal(t, run(ctx), agent.TaskScopeDenied)
			if n := len(px.Seen()); n != 0 {
				t.Fatalf("%s: the proxy received %d request(s)", name, n)
			}
		}
	})
	t.Run("unreadable scope: refused", func(t *testing.T) {
		withTaskScope(t, nil, nil, context.DeadlineExceeded)
		requireRefusal(t, run(task), agent.TaskScopeDenied)
	})
	t.Run("proxy and target in scope: runs (allowed use)", func(t *testing.T) {
		withTaskScope(t, nil, []string{"127.0.0.0/24"}, nil)
		requireRan(t, run(task))
		requireRan(t, run(retest()))
		if len(px.Seen()) != 2 {
			t.Fatalf("the proxy saw %+v", px.Seen())
		}
	})
	t.Run("a chat session bound to no task has no scope (unchanged)", func(t *testing.T) {
		withTaskScope(t, nil, nil, nil)
		requireRan(t, run(agent.WithRunInfo(t.Context(), agent.RunInfo{SessionID: "chat-1"})))
	})
	t.Run("concurrent calls with an in-scope and an out-of-scope proxy (-race)", func(t *testing.T) {
		withTaskScope(t, nil, []string{"127.0.0.2/32", "127.0.0.1/32"}, nil)
		// The never-list refuses loopback first; exempt this one address (nothing listens there) so the task scope is
		// what has to refuse it.
		agent.AllowLocalURLForTest(t, "http://127.0.0.3:9")
		var wg sync.WaitGroup
		for i := range 24 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if i%2 == 0 {
					if got := run(task); got.IsError {
						t.Errorf("in-scope call refused: %q", credTrunc(got.Text))
					}
					return
				}
				// 127.0.0.3 is outside the scope: an unreachable proxy there must be refused by the scope, not dialled.
				bad := map[string]any{"method": "GET", "url": lab.URL() + "/echo", "proxy": "http://127.0.0.3:9"}
				if got := runHTTPOn(t, &Server{}, task, bad, nil); !got.IsError || !strings.Contains(got.Text, agent.TaskScopeDenied) {
					t.Errorf("out-of-scope proxy not refused by the scope: %q", credTrunc(got.Text))
				}
			}()
		}
		wg.Wait()
	})
}

// ---------- the environment proxy (read once per process: a child process) ----------

func TestCustomHTTPToolEnvProxyWithIPOnlyAllowRule(t *testing.T) {
	for _, mode := range []string{"off", "required"} {
		t.Run(mode, func(t *testing.T) {
			px := newCredProxy(t)
			lab := newCredLab(t, "127.0.0.2:0", false)
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCustomHTTPToolEnvProxyChild$", "-test.count=1", "-test.v")
			cmd.Env = append(credFilterEnv(os.Environ(), "ARTEX_PG_DSN", "ARTEX_CONFIG", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"),
				"ARTEX_LAB_CHILD=envproxy-"+mode, "ARTEX_CONFIG=/nonexistent/artex.json", "CRED_LAB_URL="+lab.URL(),
				"HTTP_PROXY="+px.URL(), "http_proxy="+px.URL(), "NO_PROXY=", "no_proxy=")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("child failed: %v\n%s", err, credTail(string(out), 900))
			}
			if !strings.Contains(string(out), "--- PASS: TestCustomHTTPToolEnvProxyChild") { // a skipped child proves nothing
				t.Fatalf("the child did not run\n%s", credTail(string(out), 900))
			}
			if mode == "off" && len(px.Seen()) != 0 {
				t.Fatalf("the environment proxy received %d request(s) for a destination only an IP rule admitted", len(px.Seen()))
			}
			if mode == "required" && len(lab.Hits()) != 1 {
				t.Fatalf("required mode: the direct call did not reach the lab: %d hit(s)", len(lab.Hits()))
			}
		})
	}
}

// TestCustomHTTPToolEnvProxyChild is the body of the cases above; it runs only when the parent re-executes the test
// binary with HTTP_PROXY set.
func TestCustomHTTPToolEnvProxyChild(t *testing.T) {
	mode := os.Getenv("ARTEX_LAB_CHILD")
	if !strings.HasPrefix(mode, "envproxy-") {
		t.Skip("helper process for TestCustomHTTPToolEnvProxyWithIPOnlyAllowRule")
	}
	labURL := os.Getenv("CRED_LAB_URL")
	port := labURL[strings.LastIndex(labURL, ":")+1:]
	agent.AllowLocalURLForTest(t, labURL) // the parent's exemption does not reach this process
	res := newCredResolver(map[string][]string{"lab.vendor.test": {"127.0.0.2"}})
	setCredPolicy(t, credStaticRules(nil, []db.AssetInterceptRule{credRule("cidr", "127.0.0.2/32")}), "1", res)
	spec := map[string]any{"method": "GET", "url": "http://lab.vendor.test:" + port + "/echo"}
	switch mode {
	case "envproxy-off":
		requireRefusal(t, callHTTPTool(t, credRI, spec, nil), codeProxyIPScope)
	case "envproxy-required":
		sandboxRequired(t)
		ctx := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{TaskID: "envproxy", ScopeDomains: []string{"lab.vendor.test"}, ScopeCIDRs: []string{"127.0.0.2/32"}})
		ctx = agent.WithRunInfo(sandbox.WithResolver(ctx, res.Resolve), credRI)
		requireRan(t, runHTTPOn(t, &Server{}, ctx, spec, nil))
	}
}
