package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// #889 follow-up: an agent's custom tool call is judged by the intercept rules on the operation it will run, whatever
// the intercept-enabled list says, and the rules see the structured fields of an http call. These tests use the real
// interceptor with the seeded built-in rules (PostgreSQL); a database that is not configured is a SKIP.

// customToolCall builds the custom tool the way the agent's tool list does and calls it as an agent would.
func customToolCall(t *testing.T, s *Server, ctx context.Context, key, kind string, exec any, schema map[string]any, params map[string]any) toolOut {
	t.Helper()
	execRaw, err := json.Marshal(exec)
	if err != nil {
		t.Fatal(err)
	}
	schemaRaw, _ := json.Marshal(schema)
	tool := s.buildCustomTool(&db.Tool{Key: key, Kind: kind, Exec: execRaw, Schema: schemaRaw, Enabled: true})
	in, _ := json.Marshal(params)
	res, err := tool.Call(ctx, in, nil)
	if err != nil {
		t.Fatalf("Call returned a Go error: %v", err)
	}
	return toolOut{Text: res.Flatten(), IsError: res.IsError}
}

func gateSchema(names ...string) map[string]any {
	props := map[string]any{}
	for _, n := range names {
		props[n] = map[string]any{"type": "string"}
	}
	return map[string]any{"type": "object", "properties": props}
}

func requireIntercepted(t *testing.T, got toolOut) {
	t.Helper()
	if !got.IsError || !strings.Contains(got.Text, "intercepted by the platform") {
		t.Fatalf("want an intercept refusal, got is_error=%v text=%q", got.IsError, credTrunc(got.Text))
	}
}

func agentGateServer(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	pg := openBoundaryPG(t)
	ic := intercept.New(pg)
	// The custom tool's key is not on the intercept-enabled list: the list is irrelevant to the gate.
	if ic.IsToolEnabled("ctg_tool") {
		t.Fatal("the test tool's key is on the intercept-enabled list")
	}
	return &Server{m: &Manager{pg: pg, dir: t.TempDir(), interceptor: ic}}, pg
}

// The built-in DELETE rule matches a structured DELETE: the method of an http custom tool, in its spellings, and from
// a parameter. On the unfixed code the call went out (the rule is written for scripts and the tool is not listed).
func TestAgentHTTPCallStructuredDeleteIsIntercepted(t *testing.T) {
	s, _ := agentGateServer(t)
	lab := newCredLab(t, "127.0.0.2:0", false)
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	ctx := agent.WithRunInfo(t.Context(), credRI)
	for _, c := range []struct{ name, method string }{{"upper", "DELETE"}, {"lower", "delete"}, {"mixed with spaces", " Delete "}} {
		t.Run(c.name, func(t *testing.T) {
			lab.Reset()
			exec := map[string]any{"method": c.method, "url": lab.URL() + "/echo"}
			got := customToolCall(t, s, ctx, "ctg_tool", "http", exec, gateSchema("m"), map[string]any{"m": "DELETE"})
			requireIntercepted(t, got)
			requireNoHits(t, "the lab", lab)
		})
	}
	t.Run("a DELETE with a stored body and header is refused too", func(t *testing.T) {
		lab.Reset()
		exec := map[string]any{"method": "DELETE", "url": lab.URL() + "/echo", "headers": map[string]string{"X-K": boundaryMarker}, "body": "{}"}
		requireIntercepted(t, customToolCall(t, s, ctx, "ctg_tool", "http", exec, gateSchema("m"), nil))
		requireNoHits(t, "the lab", lab)
	})
	t.Run("other methods run (allowed use)", func(t *testing.T) {
		for _, m := range []string{"GET", "POST", "PUT", "PATCH"} {
			lab.Reset()
			requireRan(t, customToolCall(t, s, ctx, "ctg_tool", "http", map[string]any{"method": m, "url": lab.URL() + "/echo"}, gateSchema("m"), nil))
			if len(lab.Hits()) != 1 {
				t.Fatalf("%s: lab got %d request(s)", m, len(lab.Hits()))
			}
		}
	})
}

// The rules match the decoded text of each field, and the fields are judged as rendered (a parameter's value is in
// them, a template's literal text is in them): a marker only in the url, a header, the body or a stored part of the
// template is refused with nothing sent. Command tools: the template's own text is judged, not only the parameters.
func TestAgentCustomCallJudgesTheRenderedOperationForEveryField(t *testing.T) {
	s, pg := agentGateServer(t)
	addBoundaryRule(t, pg, `ctg-deny-rendered`)
	s.m.interceptor.Invalidate() // the rule was added after the interceptor cached the rules
	lab := newCredLab(t, "127.0.0.2:0", false)
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	ctx := agent.WithRunInfo(t.Context(), credRI)
	httpCases := []struct {
		name string
		exec map[string]any
	}{
		{"stored part of the url", map[string]any{"method": "GET", "url": lab.URL() + "/echo?q=ctg-deny-rendered"}},
		{"stored header", map[string]any{"method": "GET", "url": lab.URL() + "/echo", "headers": map[string]string{"X-A": "ctg-deny-rendered"}}},
		{"stored body", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "body": "ctg-deny-rendered"}},
		{"parameter rendered into the body", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "body": "x={v}"}},
		{"parameter rendered into a header", map[string]any{"method": "GET", "url": lab.URL() + "/echo", "headers": map[string]string{"X-A": "{v}"}}},
		{"seeded rule: a delete-style path", map[string]any{"method": "GET", "url": lab.URL() + "/delete-all"}},
		{"seeded SQL rule with a newline in the body", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "body": "DROP\nTABLE users"}},
	}
	for _, c := range httpCases {
		t.Run("http: "+c.name, func(t *testing.T) {
			lab.Reset()
			got := customToolCall(t, s, ctx, "ctg_tool", "http", c.exec, gateSchema("v"), map[string]any{"v": "ctg-deny-rendered"})
			requireIntercepted(t, got)
			requireNoHits(t, "the lab", lab)
		})
	}
	t.Run("http: a clean call runs", func(t *testing.T) {
		lab.Reset()
		requireRan(t, customToolCall(t, s, ctx, "ctg_tool", "http", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "body": "x={v}"}, gateSchema("v"), map[string]any{"v": "fine"}))
		if len(lab.Hits()) != 1 {
			t.Fatalf("lab got %d request(s)", len(lab.Hits()))
		}
	})
	dir := t.TempDir()
	// A command tool starts a process on the server: a task-bound run is refused it with the sandbox off (#794), so
	// its calls are made from a conversation bound to no task.
	ctx = agent.WithRunInfo(t.Context(), agent.RunInfo{SessionID: "chat-1"})
	t.Run("command: the template's own text is judged", func(t *testing.T) {
		flag := filepath.Join(dir, "ran")
		exec := map[string]any{"command": "touch " + flag + " # ctg-deny-rendered {x}"}
		requireIntercepted(t, customToolCall(t, s, ctx, "ctg_tool", "command", exec, gateSchema("x"), map[string]any{"x": "harmless"}))
		if _, err := os.Stat(flag); err == nil {
			t.Fatal("the refused command ran")
		}
	})
	t.Run("command: the seeded rm -rf rule sees the rendered command", func(t *testing.T) {
		victim := filepath.Join(dir, "victim")
		if err := os.MkdirAll(filepath.Join(victim, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
		requireIntercepted(t, customToolCall(t, s, ctx, "ctg_tool", "command", map[string]any{"command": "rm -rf {d}"}, gateSchema("d"), map[string]any{"d": victim}))
		if _, err := os.Stat(victim); err != nil {
			t.Fatalf("the refused command deleted the directory: %v", err)
		}
	})
	t.Run("command: a clean command runs", func(t *testing.T) {
		flag := filepath.Join(dir, "ok")
		requireRan(t, customToolCall(t, s, ctx, "ctg_tool", "command", map[string]any{"command": "touch {f}"}, gateSchema("f"), map[string]any{"f": flag}))
		if _, err := os.Stat(flag); err != nil {
			t.Fatalf("the allowed command did not run: %v", err)
		}
	})
}

// The refusal and the audit: a denied call leaves a row under the tool's own key that carries no stored credential,
// and the same call through the test endpoint is still refused (the endpoint's gate is unchanged).
func TestAgentCustomCallDenyIsRecordedWithoutCredentials(t *testing.T) {
	s, pg := agentGateServer(t)
	lab := newCredLab(t, "127.0.0.2:0", false)
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	ctx := agent.WithRunInfo(t.Context(), credRI)
	key := "ctg_audit_tool"
	var before int
	_ = pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE tool_name=$1`, key).Scan(&before)
	exec := map[string]any{"method": "DELETE", "url": "http://svc:" + boundaryMarker + "@" + lab.Host() + "/echo", "headers": map[string]string{"X-K": boundaryMarker}, "body": boundaryMarker}
	requireIntercepted(t, customToolCall(t, s, ctx, key, "http", exec, gateSchema("m"), nil))
	var after, leaked int
	_ = pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE tool_name=$1`, key).Scan(&after)
	_ = pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE tool_name=$1 AND tool_input::text LIKE '%' || $2 || '%'`, key, boundaryMarker).Scan(&leaked)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE tool_name=$1`, key) })
	if after-before != 1 {
		t.Fatalf("denied calls recorded: %d, want 1", after-before)
	}
	if leaked != 0 {
		t.Fatalf("%d audit row(s) carry a stored credential", leaked)
	}
	requireNoHits(t, "the lab", lab)
	t.Run("the test endpoint still refuses the same structured DELETE", func(t *testing.T) {
		got := postToolTestOn(t, s, "http", map[string]any{"method": "DELETE", "url": lab.URL() + "/echo"}, nil)
		if !got.IsError || !strings.Contains(got.Text, "intercept") {
			t.Fatalf("want an intercept refusal, got %q", credTrunc(got.Text))
		}
		requireNoHits(t, "the lab", lab)
	})
}

// Concurrent calls of one tool, half refused and half allowed, through one interceptor (run with -race).
func TestAgentCustomCallGateConcurrent(t *testing.T) {
	s, _ := agentGateServer(t)
	lab := newCredLab(t, "127.0.0.2:0", false)
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	ctx := agent.WithRunInfo(t.Context(), credRI)
	var wg sync.WaitGroup
	for i := range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			method := "GET"
			if i%2 == 0 {
				method = "DELETE"
			}
			got := customToolCall(t, s, ctx, "ctg_tool", "http", map[string]any{"method": method, "url": lab.URL() + "/echo"}, gateSchema("m"), nil)
			if method == "DELETE" && (!got.IsError || !strings.Contains(got.Text, "intercepted by the platform")) {
				t.Errorf("DELETE not refused: %q", credTrunc(got.Text))
			}
			if method == "GET" && got.IsError {
				t.Errorf("GET refused: %q", credTrunc(got.Text))
			}
		}()
	}
	wg.Wait()
	if n := len(lab.Hits()); n != 12 {
		t.Fatalf("lab got %d request(s), want the 12 GETs only", n)
	}
}

// The editor's test endpoint follows the same rules: the built-in DELETE rule matches a structured DELETE there too.
func TestTestEndpointStructuredDeleteIsMatchedByTheBuiltinRule(t *testing.T) {
	s, _ := agentGateServer(t)
	lab := newCredLab(t, "127.0.0.2:0", false)
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	for _, m := range []string{"DELETE", "delete"} {
		lab.Reset()
		got := postToolTestOn(t, s, "http", map[string]any{"method": m, "url": lab.URL() + "/echo"}, nil)
		if !got.IsError || !strings.Contains(got.Text, "intercept") {
			t.Fatalf("%s: want an intercept refusal, got %q", m, credTrunc(got.Text))
		}
		requireNoHits(t, "the lab", lab)
	}
	lab.Reset()
	requireRan(t, postToolTestOn(t, s, "http", map[string]any{"method": "PUT", "url": lab.URL() + "/echo"}, nil))
}

// A method override makes an origin treat a POST as a DELETE: the built-in DELETE rule matches the effective method
// (override headers, _method in the query or a form body, a method key in a JSON body), on the agent path and the test
// endpoint, and nothing is sent. Other encodings stay outside (docs/SANDBOX.md).
func TestAgentHTTPCallMethodOverrideIsIntercepted(t *testing.T) {
	s, _ := agentGateServer(t)
	lab := newCredLab(t, "127.0.0.2:0", false)
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)
	ctx := agent.WithRunInfo(t.Context(), credRI)
	cases := []struct {
		name string
		exec map[string]any
	}{
		{"X-HTTP-Method-Override", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "headers": map[string]string{"X-HTTP-Method-Override": "DELETE"}}},
		{"x-method-override, lower case", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "headers": map[string]string{"x-method-override": "delete"}}},
		{"_method in the query", map[string]any{"method": "POST", "url": lab.URL() + "/echo?_method=DELETE"}},
		{"_method in a form body", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "body": "a=1&_method=DELETE"}},
		{"method in a JSON body", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "body": `{"method":"DELETE"}`}},
		{"override through a parameter", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "headers": map[string]string{"X-HTTP-Method-Override": "{m}"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lab.Reset()
			requireIntercepted(t, customToolCall(t, s, ctx, "ctg_tool", "http", c.exec, gateSchema("m"), map[string]any{"m": "DELETE"}))
			requireNoHits(t, "the lab", lab)
			lab.Reset()
			got := postToolTestOn(t, s, "http", c.exec, map[string]any{"m": "DELETE"})
			if !got.IsError || !strings.Contains(got.Text, "intercept") {
				t.Fatalf("test endpoint: want an intercept refusal, got %q", credTrunc(got.Text))
			}
			requireNoHits(t, "the lab", lab)
		})
	}
	t.Run("an override to another method runs (allowed use)", func(t *testing.T) {
		lab.Reset()
		requireRan(t, customToolCall(t, s, ctx, "ctg_tool", "http", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "headers": map[string]string{"X-HTTP-Method-Override": "PUT"}}, gateSchema("m"), nil))
		if len(lab.Hits()) != 1 {
			t.Fatalf("lab got %d request(s)", len(lab.Hits()))
		}
	})
}

// gateRule adds an intercept rule for one test.
func gateRule(t *testing.T, s *Server, pg *db.DB, action, pattern string, priority int) {
	t.Helper()
	r, err := pg.CreateInterceptRule(uniq("ctg-"+action), "tool_input", "regex", pattern, action, "", priority, true, true, 1, "deny")
	if err != nil {
		t.Fatal(err)
	}
	s.m.interceptor.Invalidate()
	t.Cleanup(func() {
		_ = pg.DeleteInterceptRule(r.ID)
		s.m.interceptor.Invalidate()
	})
}

// A fail-closed decision on the call's own input is not the one on the rendered command, although both carry no
// rule id and the same name: an approval of the first does not run the second. The key is a shell name, so the
// guard's view is decoded too.
func TestAgentCustomCallFailClosedDecisionIsNeverAlreadyEnforced(t *testing.T) {
	s, pg := agentGateServer(t)
	gateRule(t, s, pg, "ask", `ZZ_NEVER_ZZ`, 1000001)
	gateRule(t, s, pg, "deny", `\bcurl\b`, 1000000)
	in := json.RawMessage(`{"command":"$X"}`)
	gd, gm := s.m.interceptor.Match("shell_open", in)
	if !gm || gd.RuleID != 0 || gd.Action != "ask" || !s.m.interceptor.IsToolEnabled("shell_open") {
		t.Fatalf("the guard's view is not a fail-closed ask, so the test proves nothing: %+v %v", gd, gm)
	}
	exec := json.RawMessage(`{"command":"curl http://t.invalid/a; $TOOL"}`)
	if got := s.gateCustomCall(context.Background(), "shell_open", "command", in, exec, map[string]any{"command": "$X"}); got == "" {
		t.Fatal("the rendered command ran on the approval of the call's own input")
	}
}

// The gate decodes a command template like Bash: an unquoted $OPTS of a program a rule restricts is refused,
// although the rule's text is not in the template; a literal command is not.
func TestAgentCustomCommandTemplateIsDecoded(t *testing.T) {
	s, pg := agentGateServer(t)
	gateRule(t, s, pg, "deny", `ctgzz\s+-x`, 1000000)
	call := func(command string) string {
		exec, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		return s.gateCustomCall(context.Background(), "ctg_tool", "command", json.RawMessage(`{}`), exec, map[string]any{})
	}
	if got := call(`ctgzz $OPTS ./a`); !strings.Contains(got, "expanded outside quotes") {
		t.Errorf("unquoted $OPTS: refusal %q", got)
	}
	if got := call(`ctgzz -v ./a`); got != "" {
		t.Errorf("literal command refused: %q", got)
	}
}

// A deny rule that matches the rendered command refuses it although a higher ask rule could not evaluate it: no
// approval is asked for, so none can let the command run.
func TestAgentCustomCallDenyBeatsAFailClosedAsk(t *testing.T) {
	s, pg := agentGateServer(t)
	gateRule(t, s, pg, "ask", `ZZ_NEVER_ZZ`, 1000001)
	gateRule(t, s, pg, "deny", `\bcurl\b`, 1000000)
	before, err := pg.ListPendingIntercepts()
	if err != nil {
		t.Fatal(err)
	}
	exec := json.RawMessage(`{"command":"curl http://t.invalid/a; $TOOL"}`)
	got := s.gateCustomCall(context.Background(), "my_tool", "command", json.RawMessage(`{}`), exec, map[string]any{})
	if got == "" || strings.Contains(got, "manual approval") || !strings.Contains(got, "ctg-deny") {
		t.Fatalf("want the deny rule's refusal, got %q", got)
	}
	after, err := pg.ListPendingIntercepts()
	if err != nil || len(after) != len(before) {
		t.Fatalf("an approval was asked for: %d pending, was %d (%v)", len(after), len(before), err)
	}
}

// The gate's verdicts on a command template: a deny that only the decoded command matches wins over a raw allow
// ranked below it, and a fail-closed deny is refused without asking, on the agent's call and on the test endpoint.
func TestCustomToolGatesDecodedAndFailClosedDeny(t *testing.T) {
	s, pg := agentGateServer(t)
	gateRule(t, s, pg, "deny", `ctgrm\s+-rf`, 1000001)
	gateRule(t, s, pg, "allow", `ctgallow`, 1000000)
	for _, command := range []string{`ctgallow; ctg""rm -r""f ./d`, `ctgallow; $TOOL -rf ./d`} {
		exec, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		before, err := pg.ListPendingIntercepts()
		if err != nil {
			t.Fatal(err)
		}
		got := s.gateCustomCall(context.Background(), "my_tool", "command", json.RawMessage(`{}`), exec, map[string]any{})
		if got == "" || strings.Contains(got, "manual approval") {
			t.Errorf("gate %q: %q", command, got)
		}
		test, err := s.gateTestTool(context.Background(), "command", exec, map[string]any{})
		if err != nil || test == "" || strings.Contains(test, "manual approval") {
			t.Errorf("test endpoint %q: %q %v", command, test, err)
		}
		if after, err := pg.ListPendingIntercepts(); err != nil || len(after) != len(before) {
			t.Errorf("%q: an approval was asked for (%v)", command, err)
		}
	}
}

// The guard decides on the call's own input; the gate decides again on the rendered operation. An approval of the
// input, by a real rule, never runs the rendered command: not for a shell-named key, whose input the guard decodes,
// nor for another one whose input the same rule matches.
func TestAgentCustomCallApprovalOfTheInputDoesNotCoverTheRendering(t *testing.T) {
	s, pg := agentGateServer(t)
	gateRule(t, s, pg, "ask", `ctgsame`, 1000000)
	own := uniq("ctg_own")
	if err := pg.CreateCustomTool(&db.Tool{Key: own, Kind: "command", Description: "d", Exec: json.RawMessage(`{"command":"x"}`), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, own) })
	s.m.interceptor.Invalidate()
	for _, c := range []struct{ key, in string }{
		{"shell_open", `{"command":"ctg\"\"same"}`},
		{own, `{"command":"ctgsame"}`},
	} {
		if d, ok := s.m.interceptor.Match(c.key, json.RawMessage(c.in)); !ok || d.Action != "ask" || d.RuleID == 0 || !s.m.interceptor.IsToolEnabled(c.key) {
			t.Fatalf("%s: the guard's view is not the real ask, so the test proves nothing: %+v %v", c.key, d, ok)
		}
		exec := json.RawMessage(`{"command":"ctgsame --rendered"}`)
		// Nobody answers the gate's own approval: it times out and denies.
		got := s.gateCustomCall(context.Background(), c.key, "command", json.RawMessage(c.in), exec, map[string]any{})
		if !strings.Contains(got, "manual approval not granted") {
			t.Errorf("%s: the rendered command ran on the approval of the input: %q", c.key, got)
		}
	}
}

// The test endpoint asks about the rendered operation, every time: one approval does not cover another rendering.
func TestTestEndpointApprovalIsOfTheRenderedOperation(t *testing.T) {
	p := &stubPolicy{rules: map[string]string{"ctg-run": "ask"}, askOK: true}
	s := stubGateServer(t, p)
	exec := json.RawMessage(`{"command":"ctg-run {v}"}`)
	for _, v := range []string{"first", "second"} {
		if got, err := s.gateTestTool(context.Background(), "command", exec, map[string]any{"v": v}); err != nil || got != "" {
			t.Fatalf("%s: %q %v", v, got, err)
		}
	}
	if len(p.asked) != 2 || !strings.Contains(p.asked[0], "first") || !strings.Contains(p.asked[1], "second") || !strings.Contains(p.asked[1], "ctg-run") {
		t.Fatalf("approval records: %q", p.asked)
	}
}
