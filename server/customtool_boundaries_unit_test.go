//go:build unix

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
	"github.com/mkilijanek/artex/sandbox"
)

// ---------- a scripted intercept policy ----------

// stubPolicy is a testToolPolicy: rules are substrings of the match input mapped to an action; it records what it
// was shown, so a test can compare it with what the run sent.
type stubPolicy struct {
	mu                        sync.Mutex
	rules                     map[string]string // substring -> action
	readyErr                  error
	matchErrAfter, matchCalls int   // MatchCall fails from its (matchErrAfter+1)th call on
	matchErr                  error // MatchCall fails (a reload that failed after Ready)
	enabled                   bool
	judge                     *intercept.Decision
	askOK                     bool

	matched, judged, logged, asked []string
	seenInputs                     []string // every rendering the rules were matched against
}

func (p *stubPolicy) Ready() error              { return p.readyErr }
func (p *stubPolicy) IsToolEnabled(string) bool { return p.enabled }
func (p *stubPolicy) MatchCall(tools []string, inputs [][]byte) (intercept.Decision, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.matchCalls++
	if p.matchErr != nil && p.matchCalls > p.matchErrAfter {
		return intercept.Decision{}, false, p.matchErr
	}
	p.matched = append(p.matched, tools[0]+" "+string(inputs[0]))
	for _, in := range inputs {
		p.seenInputs = append(p.seenInputs, string(in))
	}
	for sub, action := range p.rules {
		for _, in := range inputs {
			if strings.Contains(string(in), sub) {
				return intercept.Decision{Action: action, Message: "stub rule " + sub, RuleName: "stub:" + sub, RuleID: 1}, true, nil
			}
		}
	}
	return intercept.Decision{}, false, nil
}
func (p *stubPolicy) Judge(_ context.Context, tool string, in json.RawMessage) (intercept.Decision, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.judged = append(p.judged, tool+" "+string(in))
	if p.judge == nil {
		return intercept.Decision{}, false
	}
	return *p.judge, true
}
func (p *stubPolicy) Log(_ context.Context, _ int64, _ intercept.Decision, tool string, in []byte, status string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.logged = append(p.logged, status+" "+tool+" "+string(in))
}
func (p *stubPolicy) HandleAsk(_ context.Context, _ int64, _ intercept.Decision, tool string, in []byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, tool+" "+string(in))
	return p.askOK
}

func stubTestToolPolicy(t *testing.T, p testToolPolicy) {
	t.Helper()
	prev := testToolPolicyOf
	testToolPolicyOf = func(*Server) testToolPolicy { return p }
	t.Cleanup(func() { testToolPolicyOf = prev })
}

func dbLessServer(t *testing.T) *Server {
	return &Server{m: &Manager{pg: &db.DB{}, dir: t.TempDir()}}
}

// ---------- GHSA-vcw6 / GHSA-m27c ----------

// The rules see every part of the request the http run sends, rendered as it is sent; the lab receives exactly that.
func TestTestEndpointGateSeesWhatTheRunSends(t *testing.T) {
	lab := newCredLab(t, "127.0.0.2:0", false)
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	p := &stubPolicy{}
	stubTestToolPolicy(t, p)
	exec := map[string]any{"method": "put", "url": lab.URL() + "/echo?q={q}", "headers": map[string]string{"X-Sig": "s-{q}"}, "body": "b={q}&<x>"}
	got := postToolTestOn(t, dbLessServer(t), "http", exec, map[string]any{"q": "v1"})
	requireRan(t, got)
	hits := lab.Hits()
	if len(hits) != 1 || len(p.matched) != 1 {
		t.Fatalf("hits=%d matched=%d", len(hits), len(p.matched))
	}
	m := p.matched[0]
	var in struct {
		Method, URL, Body string
		Headers           map[string]string
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(m, "WebFetch ")), &in); err != nil || !strings.HasPrefix(m, "WebFetch ") {
		t.Fatalf("match input %q: %v", m, err)
	}
	h := hits[0]
	if in.Method != h.Method || !strings.HasSuffix(in.URL, h.URI) || in.Body != h.Body || in.Headers["X-Sig"] != h.Header.Get("X-Sig") {
		t.Fatalf("the rules saw %+v, the lab got %s %s %q X-Sig=%q", in, h.Method, h.URI, h.Body, h.Header.Get("X-Sig"))
	}
	if !strings.Contains(m, "&<x>") {
		t.Fatalf("the match input is HTML-escaped, rules written against the typed text would miss: %q", m)
	}
}

// Each field of the request is covered on its own (the reintroduction guard for a URL-only check), and deny writes a
// denied audit row that carries no header value or url credential.
func TestTestEndpointGateDeniesEveryField(t *testing.T) {
	lab := newCredLab(t, "127.0.0.2:0", false)
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	base := func() map[string]any {
		return map[string]any{"method": "GET", "url": "http://svc:" + boundaryMarker + "@" + lab.Host() + "/echo", "headers": map[string]string{"Authorization": "Bearer " + boundaryMarker}}
	}
	cases := []struct {
		name, rule string
		edit       func(map[string]any)
	}{
		{"url", "/deny-path", func(e map[string]any) { e["url"] = lab.URL() + "/deny-path" }},
		{"body", "deny-body", func(e map[string]any) { e["method"], e["body"] = "POST", "deny-body" }},
		{"header value", "deny-header", func(e map[string]any) { e["headers"] = map[string]string{"X-A": "deny-header"} }},
		{"header value from a parameter", "deny-param", func(e map[string]any) { e["headers"] = map[string]string{"X-A": "{v}"} }},
		{"method", `"method":"DELETE"`, func(e map[string]any) { e["method"] = "Delete" }},
		{"proxy", "deny-proxy.test", func(e map[string]any) { e["proxy"] = "http://deny-proxy.test:3128" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lab.Reset()
			p := &stubPolicy{rules: map[string]string{c.rule: "deny"}}
			stubTestToolPolicy(t, p)
			e := base()
			c.edit(e)
			got := postToolTestOn(t, dbLessServer(t), "http", e, map[string]any{"v": "deny-param"})
			if !got.IsError || !strings.Contains(got.Text, "intercept") {
				t.Fatalf("want an intercept refusal, got %q", credTrunc(got.Text))
			}
			requireNoHits(t, "the lab", lab)
			if len(p.logged) != 1 || !strings.HasPrefix(p.logged[0], "denied "+testToolAuditName+" ") || len(p.matched) != 1 || !strings.HasPrefix(p.matched[0], "WebFetch ") {
				t.Fatalf("audit rows %q", p.logged)
			}
			if strings.Contains(p.logged[0], boundaryMarker) {
				t.Fatalf("the audit row carries a stored credential: %q", p.logged[0])
			}
		})
	}
}

func TestTestEndpointGateCommandAndScript(t *testing.T) {
	dir := t.TempDir()
	t.Run("command is matched as Bash with the rendered command", func(t *testing.T) {
		flag := filepath.Join(dir, "c1")
		p := &stubPolicy{rules: map[string]string{"touch " + flag: "deny"}}
		stubTestToolPolicy(t, p)
		got := postToolTestOn(t, dbLessServer(t), "command", map[string]any{"command": "touch " + flag + " {a}"}, map[string]any{"a": "x'y"})
		if !got.IsError || !strings.Contains(got.Text, "intercept") || len(p.matched) != 1 || !strings.HasPrefix(p.matched[0], "Bash ") {
			t.Fatalf("got %q matched %q", credTrunc(got.Text), p.matched)
		}
		// The rules see the command as it runs: the parameter shell-quoted (JSON-escaped in the input).
		if !strings.Contains(p.matched[0], `'x'\\''y'`) {
			t.Fatalf("the rules did not see the rendered command: %q", p.matched[0])
		}
		if _, err := os.Stat(flag); err == nil {
			t.Fatal("the refused command ran")
		}
	})
	t.Run("script is matched as Bash with its code", func(t *testing.T) {
		p := &stubPolicy{rules: map[string]string{"deny-script": "deny"}}
		stubTestToolPolicy(t, p)
		got := postToolTestOn(t, dbLessServer(t), "script", map[string]any{"code": "print('deny-script')"}, nil)
		if !got.IsError || !strings.Contains(got.Text, "intercept") || len(p.matched) != 1 || !strings.HasPrefix(p.matched[0], "Bash ") {
			t.Fatalf("got %q matched %q", credTrunc(got.Text), p.matched)
		}
	})
	t.Run("shell kind runs nothing and is not gated", func(t *testing.T) {
		p := &stubPolicy{}
		stubTestToolPolicy(t, p)
		got := postToolTestOn(t, dbLessServer(t), "shell", map[string]any{}, nil)
		if !got.IsError || len(p.matched) != 0 {
			t.Fatalf("got %q matched %q", credTrunc(got.Text), p.matched)
		}
	})
}

func TestTestEndpointGateDecisions(t *testing.T) {
	lab := newCredLab(t, "127.0.0.2:0", false)
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	exec := map[string]any{"method": "GET", "url": lab.URL() + "/echo", "headers": map[string]string{"X-K": boundaryMarker}}
	run := func(t *testing.T, p *stubPolicy) toolOut {
		t.Helper()
		lab.Reset()
		stubTestToolPolicy(t, p)
		return postToolTestOn(t, dbLessServer(t), "http", exec, nil)
	}
	t.Run("rules unavailable: refused (fail closed), nothing sent", func(t *testing.T) {
		got := run(t, &stubPolicy{readyErr: errors.New("db down")})
		if !got.IsError || !strings.Contains(got.Text, "intercept rules are unavailable") {
			t.Fatalf("got %q", credTrunc(got.Text))
		}
		requireNoHits(t, "the lab", lab)
	})
	t.Run("no interceptor: refused (fail closed)", func(t *testing.T) {
		lab.Reset()
		got := postToolTestOn(t, dbLessServer(t), "http", exec, nil) // testToolPolicyOf is the production one here
		if !got.IsError || !strings.Contains(got.Text, "intercept rules are unavailable") {
			t.Fatalf("got %q", credTrunc(got.Text))
		}
		requireNoHits(t, "the lab", lab)
	})
	t.Run("ask, not approved: refused, nothing sent; the approval shows no credential", func(t *testing.T) {
		p := &stubPolicy{rules: map[string]string{"/echo": "ask"}}
		got := run(t, p)
		if !got.IsError || !strings.Contains(got.Text, "approval not granted") || len(p.asked) != 1 || strings.Contains(p.asked[0], boundaryMarker) {
			t.Fatalf("got %q asked %q", credTrunc(got.Text), p.asked)
		}
		requireNoHits(t, "the lab", lab)
	})
	t.Run("ask, approved: runs", func(t *testing.T) {
		p := &stubPolicy{rules: map[string]string{"/echo": "ask"}, askOK: true}
		requireRan(t, run(t, p))
		if len(lab.Hits()) != 1 {
			t.Fatal("the approved test did not run")
		}
	})
	t.Run("allow rule: runs and is logged", func(t *testing.T) {
		p := &stubPolicy{rules: map[string]string{"/echo": "allow"}}
		requireRan(t, run(t, p))
		if len(p.logged) != 1 || !strings.HasPrefix(p.logged[0], "allowed ") {
			t.Fatalf("logged %q", p.logged)
		}
	})
	t.Run("no rule, judge enabled for the tool: judge decides on the masked input", func(t *testing.T) {
		p := &stubPolicy{enabled: true, judge: &intercept.Decision{Action: "deny", Message: "judge"}}
		got := run(t, p)
		if !got.IsError || len(p.judged) != 1 || strings.Contains(p.judged[0], boundaryMarker) {
			t.Fatalf("got %q judged %q", credTrunc(got.Text), p.judged)
		}
		requireNoHits(t, "the lab", lab)
	})
	t.Run("no rule, tool not enabled for the judge: runs, and the run is still recorded (masked)", func(t *testing.T) {
		p := &stubPolicy{judge: &intercept.Decision{Action: "deny"}}
		requireRan(t, run(t, p))
		if len(p.judged) != 0 {
			t.Fatal("the judge ran for a tool outside the intercept-enabled list")
		}
		if len(p.logged) != 1 || !strings.HasPrefix(p.logged[0], "allowed "+testToolAuditName+" ") || strings.Contains(p.logged[0], boundaryMarker) {
			t.Fatalf("audit rows %q", p.logged)
		}
	})
	t.Run("unknown action: refused", func(t *testing.T) {
		got := run(t, &stubPolicy{rules: map[string]string{"/echo": "maybe"}})
		if !got.IsError {
			t.Fatal("an unknown decision ran the test")
		}
		requireNoHits(t, "the lab", lab)
	})
}

// With ARTEX_SANDBOX=required the test endpoint has no task sandbox context: a command does not reach a runner and
// does not fall back to the panel, a script is refused, and an http spec has no egress scope (#842 open trace item).
func TestTestEndpointRequiredModeRunsNothing(t *testing.T) {
	sandboxRequired(t)
	stubTestToolPolicy(t, &stubPolicy{})
	ran := false
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: recordingRunner(func() { ran = true })})
	dir := t.TempDir()
	for _, c := range []struct {
		kind string
		exec map[string]any
	}{
		{"command", map[string]any{"command": "touch " + filepath.Join(dir, "cmd")}},
		{"script", map[string]any{"code": "open(" + strconvQuote(filepath.Join(dir, "py")) + ",'w')"}},
	} {
		got := postToolTestOn(t, dbLessServer(t), c.kind, c.exec, nil)
		if !got.IsError {
			t.Fatalf("%s ran in required mode: %q", c.kind, credTrunc(got.Text))
		}
	}
	if ran {
		t.Fatal("a runner was called without a task context")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("a test run left files: %v", ents)
	}
	canary, hits := canaryServer(t, "127.0.0.1", nil)
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	got := postToolTestOn(t, dbLessServer(t), "http", map[string]any{"method": "GET", "url": canary.URL + "/x"}, nil)
	if !got.IsError || hits.Load() != 0 {
		t.Fatalf("http ran in required mode without a scope: %q hits=%d", credTrunc(got.Text), hits.Load())
	}
}

func strconvQuote(s string) string { b, _ := json.Marshal(s); return string(b) }

// recordingRunner is a sandbox runner that only records that it was called.
type recordingRunner func()

func (f recordingRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	f()
	return sandbox.ExecResponse{Stdout: "RAN"}, nil
}

// ---------- GHSA-269j: more proxy shapes ----------

func TestCustomHTTPToolProxyShapes(t *testing.T) {
	lab := newCredLab(t, "127.0.0.2:0", false)
	res := newCredResolver(map[string][]string{"meta.test": {"169.254.169.254"}, "iface.test": {"10.77.0.5"}, "blocked.test": {"127.0.0.9"}})
	ctl := "47123"
	agent.AllowLocalForTest(t, netip.MustParseAddrPort("127.0.0.9:3128")) // a block rule, not the never-list, must be what refuses it
	setCredPolicy(t, credStaticRules([]db.AssetInterceptRule{credRule("exact_ip", "127.0.0.9")}, nil), ctl, res)
	cases := []struct{ name, proxy, code string }{
		{"metadata address literal", "http://169.254.169.254:80", agent.TargetControlPlane},
		{"name resolving to metadata", "http://meta.test:8080", agent.TargetControlPlane},
		{"local interface on the control port", "http://iface.test:" + ctl, agent.TargetControlPlane},
		{"IPv4-mapped IPv6 loopback on the control port", "http://[::ffff:127.0.0.1]:" + ctl, agent.TargetControlPlane},
		{"socks5 on the control port", "socks5://127.0.0.1:" + ctl, agent.TargetControlPlane},
		{"block rule on the proxy address", "http://blocked.test:3128", db.EgressBlocked},
		{"unresolvable name", "http://nowhere.test:3128", agent.TargetUnresolved},
		{"no host", "http://:3128", agent.TargetInvalid},
		{"unparseable", "http://[::1", agent.TargetInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lab.Reset()
			spec := map[string]any{"method": "GET", "url": lab.URL() + "/echo", "proxy": c.proxy}
			requireRefusal(t, callHTTPTool(t, agent.RunInfo{SessionID: "chat-1"}, spec, nil), c.code)
			requireNoHits(t, "the target (no direct fallback)", lab)
		})
	}
}

// A proxy name is dialled only at the address the check compared: a second, different answer is never used.
func TestCustomHTTPToolProxyDialIsPinned(t *testing.T) {
	legit := newCredProxy(t)
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(legit.URL(), "http://"))
	res := newCredResolver(map[string][]string{"proxy.test": {host}})
	res.seq["proxy.test"] = [][]string{{host}, {"169.254.169.254"}}
	lab := newCredLab(t, "127.0.0.2:0", false)
	setCredPolicy(t, credStaticRules(nil, nil), "1", res)
	got := callHTTPTool(t, agent.RunInfo{SessionID: "chat-1"}, map[string]any{"method": "GET", "url": lab.URL() + "/echo", "proxy": "http://proxy.test:" + port}, nil)
	requireRan(t, got)
	if len(legit.Seen()) != 1 || res.Calls("proxy.test") != 1 {
		t.Fatalf("seen=%d lookups=%d (the dial must reuse the checked answer)", len(legit.Seen()), res.Calls("proxy.test"))
	}
}

// ---------- GHSA-92gq: masking and restoring ----------

func TestMaskHTTPExec(t *testing.T) {
	raw := json.RawMessage(`{"method":"GET","url":"https://u:` + boundaryMarker + `@{host}/p?x=1","Headers":{"Authorization":"Bearer ` + boundaryMarker + `","X-Empty":""},"proxy":"http://pu:` + boundaryMarker + `@proxy.test:3128","URL":"http://` + boundaryMarker + `@legacy.test/","timeout_ms":5}`)
	out := string(maskHTTPExec(raw))
	if strings.Contains(out, boundaryMarker) {
		t.Fatalf("masked exec still carries the credential: %s", out)
	}
	for _, want := range []string{`https://********@{host}/p?x=1`, `http://********@proxy.test:3128`, `"timeout_ms":5`, `"X-Empty":""`} {
		if !strings.Contains(out, want) {
			t.Fatalf("masked exec lost %s: %s", want, out)
		}
	}
	if got := string(maskHTTPExec(json.RawMessage(`{"url":"https://h.test/a@b"}`))); !strings.Contains(got, "https://h.test/a@b") {
		t.Fatalf("an @ in the path is not userinfo: %s", got)
	}
}

func TestRestoreMaskedHTTPExec(t *testing.T) {
	stored := json.RawMessage(`{"method":"GET","url":"https://u:` + boundaryMarker + `@api.test/v1","headers":{"Authorization":"Bearer ` + boundaryMarker + `"},"proxy":"http://pu:pw@proxy.test:3128"}`)
	masked := maskHTTPExec(stored)
	t.Run("unchanged destination: restored", func(t *testing.T) {
		var m map[string]any
		_ = json.Unmarshal(masked, &m)
		m["url"] = "https://********@api.test/v2" // a path change keeps the destination
		in, _ := json.Marshal(m)
		out, err := restoreMaskedHTTPExec(in, stored)
		if err != nil {
			t.Fatal(err)
		}
		var spec httpExec
		_ = json.Unmarshal(out, &spec)
		if spec.URL != "https://u:"+boundaryMarker+"@api.test/v2" || spec.Headers["Authorization"] != "Bearer "+boundaryMarker || spec.Proxy != "http://pu:pw@proxy.test:3128" {
			t.Fatalf("restored %+v", spec)
		}
	})
	// The GHSA-xwvc class: a masked credential is never carried to another destination.
	for _, c := range []struct{ name, field, value string }{
		{"host changed", "url", "https://********@evil.test/v1"},
		{"port changed", "url", "https://********@api.test:8443/v1"},
		{"scheme changed", "url", "http://********@api.test/v1"},
		{"host templated", "url", "https://********@{host}/v1"},
		{"proxy changed", "proxy", "http://********@evil.test:3128"},
		{"proxy removed", "proxy", ""},
	} {
		t.Run(c.name+": refused", func(t *testing.T) {
			var m map[string]any
			_ = json.Unmarshal(masked, &m)
			m[c.field] = c.value
			in, _ := json.Marshal(m)
			if _, err := restoreMaskedHTTPExec(in, stored); !errors.Is(err, errMaskedSecret) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	t.Run("recording proxy switched on: refused", func(t *testing.T) {
		var m map[string]any
		_ = json.Unmarshal(masked, &m)
		m["use_recording_proxy"] = true
		in, _ := json.Marshal(m)
		if _, err := restoreMaskedHTTPExec(in, stored); !errors.Is(err, errMaskedSecret) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("masked query value: restored from the stored parameter of that name", func(t *testing.T) {
		st := json.RawMessage(`{"url":"https://api.test/v1?api_key=` + boundaryMarker + `&q={q}"}`)
		m := maskHTTPExec(st)
		if strings.Contains(string(m), boundaryMarker) {
			t.Fatalf("query secret not masked: %s", m)
		}
		out, err := restoreMaskedHTTPExec(m, st)
		if err != nil || !strings.Contains(string(out), "api_key="+boundaryMarker) {
			t.Fatalf("out=%s err=%v", out, err)
		}
		moved := json.RawMessage(strings.Replace(string(m), "api.test", "evil.test", 1))
		if _, err := restoreMaskedHTTPExec(moved, st); !errors.Is(err, errMaskedSecret) {
			t.Fatalf("a masked query secret followed a host change: %v", err)
		}
		renamed := json.RawMessage(strings.Replace(string(m), "api_key=", "token=", 1))
		if _, err := restoreMaskedHTTPExec(renamed, st); !errors.Is(err, errMaskedSecret) {
			t.Fatalf("a masked query secret moved to another parameter: %v", err)
		}
	})
	t.Run("masked header with no stored value: refused", func(t *testing.T) {
		in := json.RawMessage(`{"url":"https://********@api.test/v1","headers":{"X-New":"********"},"proxy":"http://********@proxy.test:3128"}`)
		if _, err := restoreMaskedHTTPExec(in, stored); !errors.Is(err, errMaskedSecret) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("no stored tool: refused", func(t *testing.T) {
		if _, err := restoreMaskedHTTPExec(masked, nil); !errors.Is(err, errMaskedSecret) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("nothing masked: unchanged", func(t *testing.T) {
		in := json.RawMessage(`{"url":"https://evil.test/","headers":{"A":"b"}}`)
		out, err := restoreMaskedHTTPExec(in, stored)
		if err != nil || string(out) != string(in) {
			t.Fatalf("out=%s err=%v", out, err)
		}
	})
}

// The test endpoint restores masked credentials only from a saved tool named by key; without one it refuses.
func TestTestEndpointMaskedCredentialWithoutKey(t *testing.T) {
	stubTestToolPolicy(t, &stubPolicy{})
	got := postToolTestOn(t, dbLessServer(t), "http", map[string]any{"method": "GET", "url": "http://********@127.0.0.2/echo"}, nil)
	if !got.IsError || !strings.Contains(got.Text, "masked credential") {
		t.Fatalf("got %q", credTrunc(got.Text))
	}
}

// ---------- concurrency of the gate ----------

func TestTestEndpointGateConcurrent(t *testing.T) {
	lab := newCredLab(t, "127.0.0.2:0", false)
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	p := &stubPolicy{rules: map[string]string{"deny-me": "deny"}}
	stubTestToolPolicy(t, p)
	s := dbLessServer(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var bad []string
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := "ok"
			if i%2 == 0 {
				body = "deny-me"
			}
			got := postToolTestOn(t, s, "http", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "body": body}, nil)
			if (body == "deny-me") != got.IsError {
				mu.Lock()
				bad = append(bad, body+": "+credTrunc(got.Text))
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if len(bad) != 0 {
		t.Fatalf("wrong decisions: %q", bad)
	}
	for _, h := range lab.Hits() {
		if h.Body == "deny-me" {
			t.Fatal("a denied body reached the lab")
		}
	}
	if len(lab.Hits()) != 12 {
		t.Fatalf("hits = %d, want 12", len(lab.Hits()))
	}
}

// The record of a test run is an administrator's: an analyst gets it redacted, cannot decide its approval, and the
// chat bridge does not offer it (the record holds the command, script or request body).
func TestTestRunRecordIsAdminOnly(t *testing.T) {
	if !isPlatformApprovalTool(testToolAuditName) {
		t.Fatal("test runs are not in the admin-only approval set")
	}
	analyst := httptestRequestAs(db.RoleAnalyst)
	p := &db.InterceptPending{ToolName: testToolAuditName, ToolInput: json.RawMessage(`{"command":"secret-cmd"}`)}
	if !redactPending(analyst, p) || strings.Contains(string(p.ToolInput), "secret-cmd") {
		t.Fatalf("an analyst reads the test run: %s", p.ToolInput)
	}
	admin := httptestRequestAs(db.RoleAdmin)
	p = &db.InterceptPending{ToolName: testToolAuditName, ToolInput: json.RawMessage(`{"command":"secret-cmd"}`)}
	if redactPending(admin, p) {
		t.Fatal("the administrator's own record is redacted for the administrator")
	}
}

func httptestRequestAs(role string) *http.Request {
	r, _ := http.NewRequest(http.MethodGet, "/api/intercept/history", nil)
	return r.WithContext(withPrincipal(r.Context(), &Principal{ID: 2, Username: "u", Role: role}))
}
