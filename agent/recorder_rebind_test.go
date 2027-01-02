package agent

import (
	"context"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const recorderLabHost = "rebind.test"

// recorderStub stands at the recorder's address and notes every request that reaches it.
type recorderStub struct {
	url string
	mu  sync.Mutex
	got []string
}

func (s *recorderStub) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.got...)
}

func newRecorderStub(t *testing.T) *recorderStub {
	t.Helper()
	s := &recorderStub{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.got = append(s.got, r.URL.String())
		s.mu.Unlock()
		if r.URL.Path == "/redirect-to-name" {
			http.Redirect(w, r, "http://"+recorderLabHost+"/next", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("recorder-ok"))
	}))
	t.Cleanup(srv.Close)
	s.url = srv.URL
	return s
}

// setRecorderPolicy registers rec as the in-panel recorder, with its upstream verified remote
// or not, and a resolver that answers the lab name with a public address.
func setRecorderPolicy(t *testing.T, rec *recorderStub, remote, globalProxySet bool) {
	t.Helper()
	cp := testControlPlane("1", newFakeResolver(map[string][]string{recorderLabHost: {"203.0.113.10"}, "localhost": {"127.0.0.1"}}))
	cp.RecorderURL, cp.RecorderUpstreamRemote = rec.url, remote
	setTestTargetPolicy(t, staticRules(nil, nil), cp, globalProxySet)
}

func TestRecorderNameWebFetchRefusedInEveryMode(t *testing.T) {
	rec := newRecorderStub(t)
	setRecorderPolicy(t, rec, false, false)
	for mode, ctx := range map[string]context.Context{"chat": chatCtx(), "task": taskCtx(), "retest": retestCtx()} {
		out := runWebFetchCtx(t, ctx, rec.url, "http://"+recorderLabHost+"/x")
		if !out.IsError || !strings.Contains(out.Text, TargetRecorderName) {
			t.Errorf("%s: %q", mode, out.Text)
		}
	}
	if got := rec.seen(); len(got) != 0 {
		t.Fatalf("the recorder was reached: %v", got)
	}
}

func TestRecorderNameWebFetchRefusedInRequiredMode(t *testing.T) {
	rec := newRecorderStub(t)
	setRecorderPolicy(t, rec, false, false)
	table := map[string][]string{recorderLabHost: {"203.0.113.10"}}
	ctx := requiredSandboxCtx(t, policyRI, []string{recorderLabHost}, []string{"203.0.113.10/32"}, table)
	out := runWebFetchCtx(t, ctx, rec.url, "http://"+recorderLabHost+"/x")
	if !out.IsError || !strings.Contains(out.Text, TargetRecorderName) {
		t.Fatalf("%q", out.Text)
	}
	if got := rec.seen(); len(got) != 0 {
		t.Fatalf("the recorder was reached: %v", got)
	}
}

// Allowed use: IP literals, names with a verified remote upstream, and another proxy or none.
func TestRecorderNameAllowedPaths(t *testing.T) {
	rec := newRecorderStub(t)
	setRecorderPolicy(t, rec, false, false)
	out := runWebFetchCtx(t, chatCtx(), rec.url, "http://203.0.113.7/literal")
	if out.IsError || len(rec.seen()) != 1 {
		t.Fatalf("IP literal through the recorder: %q %v", out.Text, rec.seen())
	}
	out = runWebFetchCtx(t, chatCtx(), rec.url, "http://127.0.0.1:1/")
	if !out.IsError || !strings.Contains(out.Text, TargetControlPlane) || len(rec.seen()) != 1 {
		t.Fatalf("loopback literal: %q %v", out.Text, rec.seen())
	}
	for _, proxy := range []string{"", "http://203.0.113.9:3128"} {
		if err := checkRecorderDest(NewTargetGuard(proxy, false), "http://"+recorderLabHost+"/"); err != nil {
			t.Errorf("proxy %q is not the recorder: %v", proxy, err)
		}
	}
	setRecorderPolicy(t, rec, true, true)
	out = runWebFetchCtx(t, chatCtx(), rec.url, "http://"+recorderLabHost+"/named")
	if out.IsError || len(rec.seen()) != 2 {
		t.Fatalf("name with a verified remote upstream: %q %v", out.Text, rec.seen())
	}
}

func checkRecorderDest(g *TargetGuard, raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	_, err = g.Check(chatCtx(), u)
	return err
}

func TestRecorderNameRedirectHop(t *testing.T) {
	rec := newRecorderStub(t)
	setRecorderPolicy(t, rec, false, false)
	out := runWebFetchCtx(t, chatCtx(), rec.url, "http://203.0.113.7/redirect-to-name")
	if !out.IsError || !strings.Contains(out.Text, TargetRecorderName) {
		t.Fatalf("%q", out.Text)
	}
	if got := rec.seen(); len(got) != 1 {
		t.Fatalf("recorder requests: %v", got)
	}
}

// The environment proxy of a request counts as well when it is the recorder.
func TestRecorderNameEnvironmentProxy(t *testing.T) {
	rec := newRecorderStub(t)
	setRecorderPolicy(t, rec, false, false)
	g := NewTargetGuard("", true)
	u, _ := url.Parse(rec.url)
	ctx := context.Background()
	if !g.recorderResolvesNames(ctx, proxyDialKey(u)) || g.recorderResolvesNames(ctx, "") || g.recorderResolvesNames(ctx, "proxy.test:3128") {
		t.Fatal("environment proxy")
	}
}

func TestGlobalProxyRemote(t *testing.T) {
	res := newFakeResolver(map[string][]string{
		"remote.test": {"203.0.113.9"}, "loop.test": {"127.0.0.1"}, "loop6.test": {"::1"}, "iface.test": {"10.77.0.5"},
		"mixed.test": {"203.0.113.9", "127.0.0.2"},
	})
	cp := testControlPlane("1", res)
	for proxy, want := range map[string]bool{
		"http://203.0.113.9:3128":          true,
		"socks5://u:p@remote.test:1080":    true,
		"https://remote.test":              true,
		"http://10.77.0.9:3128":            true, // a neighbour on the panel's subnet is another host (documented residual)
		"":                                 false,
		"unread-global-proxy-setting":      false,
		"remote.test:3128":                 false, // no scheme
		"http://":                          false,
		"http://127.0.0.1:3128":            false,
		"http://127.9.9.9:3128":            false,
		"http://2130706433:3128":           false,
		"http://127.1:3128":                false,
		"http://[::1]:3128":                false,
		"http://[::ffff:127.0.0.1]:3128":   false,
		"http://0.0.0.0:3128":              false,
		"http://[::]:3128":                 false,
		"http://0.1.2.3:3128":              false,
		"http://10.77.0.5:3128":            false, // an address on a panel interface
		"http://[::ffff:10.77.0.5]:3128":   false,
		"http://loop.test:3128":            false,
		"http://loop6.test:3128":           false,
		"http://iface.test:3128":           false,
		"http://mixed.test:3128":           false,
		"http://unresolvable.invalid:3128": false,
	} {
		if got := GlobalProxyRemote(context.Background(), cp, proxy); got != want {
			t.Errorf("%q: %v, want %v", proxy, got, want)
		}
	}
	cp.InterfaceAddrs = func() ([]netip.Addr, error) { return nil, os.ErrPermission }
	if GlobalProxyRemote(context.Background(), cp, "http://203.0.113.9:3128") {
		t.Error("unreadable interfaces must keep the restriction")
	}
}

// With the recorder out of the path (capture off) a name works, and the dial goes only to the
// address that was checked (dialPinned), not to what the name resolves to next.
func TestRecorderNameCaptureOffDialsTheCheckedAddress(t *testing.T) {
	first, second := newLabPair(t, "127.0.0.1", "127.0.0.2")
	res := newFakeResolver(map[string][]string{"localhost": {"127.0.0.1"}})
	res.seq[recorderLabHost] = [][]string{{"127.0.0.1"}, {"127.0.0.2"}}
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", res), false)
	AllowLocalForTest(t, netip.MustParseAddrPort(net.JoinHostPort("127.0.0.1", first.port)))

	g := NewTargetGuard("", false)
	u, _ := url.Parse("http://" + recorderLabHost + ":" + first.port + "/ok")
	ctx, err := g.Check(chatCtx(), u)
	if err != nil {
		t.Fatal(err)
	}
	c, err := g.DialContext(ctx, "tcp", net.JoinHostPort(recorderLabHost, first.port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := c.RemoteAddr().String(); got != net.JoinHostPort("127.0.0.1", first.port) {
		t.Fatalf("dialled %s", got)
	}
	requireHits(t, "the rebound address", second, 0)
}

// Guard: nothing turns the refusal off. The flag that lifts it is written only by the policy
// registration (from GlobalProxyRemote) and cleared by DistrustGlobalProxy, and the code that
// decides reads no setting or environment variable.
func TestRecorderNameRefusalHasNoSwitch(t *testing.T) {
	for _, k := range []string{"ARTEX_ALLOW_RECORDER_NAMES", "ARTEX_RECORDER_UPSTREAM_REMOTE", "ARTEX_SANDBOX"} {
		t.Setenv(k, "off")
	}
	rec := newRecorderStub(t)
	setRecorderPolicy(t, rec, false, true)
	if err := checkRecorderDest(NewTargetGuard(rec.url, false), "http://"+recorderLabHost+"/"); err == nil || !strings.Contains(err.Error(), TargetRecorderName) {
		t.Fatalf("%v", err)
	}

	src, err := os.ReadFile("recorder_rebind.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"Getenv", "LookupEnv", "GetSetting", "GetBool", "flag."} {
		if strings.Contains(string(src), banned) {
			t.Errorf("recorder_rebind.go reads %s", banned)
		}
	}
	writes := map[string][]string{} // file -> the expressions assigned to the flag
	fset := token.NewFileSet()
	err = filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == "web" || n == "node_modules" || n == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.AssignStmt:
				for i, l := range v.Lhs {
					if sel, ok := l.(*ast.SelectorExpr); ok && sel.Sel.Name == "RecorderUpstreamRemote" {
						rhs := v.Rhs[min(i, len(v.Rhs)-1)]
						writes[filepath.ToSlash(path)] = append(writes[filepath.ToSlash(path)], exprSource(fset, rhs))
					}
				}
			case *ast.KeyValueExpr:
				if id, ok := v.Key.(*ast.Ident); ok && id.Name == "RecorderUpstreamRemote" {
					writes[filepath.ToSlash(path)] = append(writes[filepath.ToSlash(path)], exprSource(fset, v.Value))
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"../server/target_policy.go":  {"agent.GlobalProxyRemote(context.Background(), cp, m.GlobalProxy())"},
		"../agent/recorder_rebind.go": {"false"},
	}
	if !reflect.DeepEqual(writes, want) {
		t.Fatalf("writers of RecorderUpstreamRemote: %q", writes)
	}
}

func exprSource(fset *token.FileSet, e ast.Expr) string {
	var b strings.Builder
	if err := printer.Fprint(&b, fset, e); err != nil {
		return err.Error()
	}
	return b.String()
}
