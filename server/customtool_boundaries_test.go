//go:build unix

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// Regression tests for the custom HTTP tool boundaries of #842 (GHSA-92gq-pmwq-3qcw,
// GHSA-269j-vw7c-5qj4, GHSA-vcw6-3v7p-m2p3 / GHSA-m27c-jrv3-rc79). Everything stays on loopback with synthetic
// markers; names are resolved by the injected resolver of setCredPolicy.

const boundaryMarker = "CTB-MARKER-7f3e"

// ---------- GHSA-92gq: URL userinfo is a stored credential ----------

// A url template whose host is a parameter may carry a stored credential only to a host a task allow rule matches.
// Before the fix the rule looked at stored headers only, so a credential in the url userinfo went to any host.
func TestCustomHTTPTemplatedHostUserinfoIsACredential(t *testing.T) {
	b := newCredLab(t, "127.0.0.2:0", false)
	loader := func(_ context.Context, taskID int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		if taskID == 7 {
			return nil, []db.AssetInterceptRule{credRule("exact_ip", "127.0.0.2")}, nil
		}
		return nil, nil, nil
	}
	setCredPolicy(t, loader, "1", nil)
	params := map[string]any{"host": "127.0.0.2:" + b.port}
	// The bypass class: every way a template can put userinfo in front of a templated host.
	cases := []struct{ name, url string }{
		{"user and password", "http://svc:" + boundaryMarker + "@{host}/echo"},
		{"bare token as user", "http://" + boundaryMarker + "@{host}/echo"},
		{"percent-encoded password", "http://svc:%43" + boundaryMarker + "@{host}/echo"},
		{"empty password", "http://" + boundaryMarker + ":@{host}/echo"},
	}
	for _, c := range cases {
		spec := httpSpec(c.url, nil)
		t.Run(c.name+": no task allow rule: refused, nothing sent", func(t *testing.T) {
			b.Reset()
			requireRefusal(t, callHTTPTool(t, agent.RunInfo{TaskID: 8, ExplorationID: 1}, spec, params), credCodeTemplatedOrigin)
			requireNoHits(t, "the templated host", b)
		})
		t.Run(c.name+": chat session: refused, nothing sent", func(t *testing.T) {
			b.Reset()
			requireRefusal(t, callHTTPTool(t, agent.RunInfo{SessionID: "chat-1"}, spec, params), credCodeTemplatedOrigin)
			requireNoHits(t, "the templated host", b)
		})
		t.Run(c.name+": matching task allow rule: credential sent", func(t *testing.T) {
			b.Reset()
			requireRan(t, callHTTPTool(t, credRI, spec, params))
			hits := b.Hits()
			if len(hits) != 1 || !strings.HasPrefix(hits[0].Header.Get("Authorization"), "Basic ") {
				t.Fatalf("the allowed host did not receive the userinfo credential: %+v", hits)
			}
		})
	}
	t.Run("userinfo supplied through the host parameter: refused in a chat session", func(t *testing.T) {
		b.Reset()
		p := map[string]any{"host": "svc:" + boundaryMarker + "@127.0.0.2:" + b.port}
		requireRefusal(t, callHTTPTool(t, agent.RunInfo{SessionID: "chat-1"}, httpSpec("http://{host}/echo", nil), p), credCodeTemplatedOrigin)
		requireNoHits(t, "the templated host", b)
	})
	t.Run("fixed host with userinfo: still sent (legitimate use)", func(t *testing.T) {
		b.Reset()
		spec := httpSpec("http://svc:"+boundaryMarker+"@127.0.0.2:"+b.port+"/{path}", nil)
		requireRan(t, callHTTPTool(t, agent.RunInfo{SessionID: "chat-1"}, spec, map[string]any{"path": "echo"}))
		hits := b.Hits()
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("svc:"+boundaryMarker))
		if len(hits) != 1 || hits[0].Header.Get("Authorization") != want {
			t.Fatalf("fixed-host userinfo was not sent: %+v", hits)
		}
	})
	t.Run("templated host without any credential: runs (unchanged)", func(t *testing.T) {
		b.Reset()
		requireRan(t, callHTTPTool(t, agent.RunInfo{SessionID: "chat-1"}, httpSpec("http://{host}/echo", nil), params))
		if hits := b.Hits(); len(hits) != 1 || hits[0].Header.Get("Authorization") != "" {
			t.Fatalf("credential-free templated request did not run cleanly: %+v", hits)
		}
	})
}

// GHSA-8wjf: a stored body or a secret-named query parameter with a literal value is a stored credential too; a
// templated host gets it only when a task allow rule matches.
func TestCustomHTTPTemplatedHostStoredSecrets(t *testing.T) {
	b := newCredLab(t, "127.0.0.2:0", false)
	loader := func(_ context.Context, taskID int64) ([]db.AssetInterceptRule, []db.AssetInterceptRule, error) {
		if taskID == 7 {
			return nil, []db.AssetInterceptRule{credRule("exact_ip", "127.0.0.2")}, nil
		}
		return nil, nil, nil
	}
	setCredPolicy(t, loader, "1", nil)
	params := map[string]any{"host": "127.0.0.2:" + b.port, "q": "v"}
	secret := []struct {
		name string
		spec map[string]any
	}{
		{"stored body", map[string]any{"method": "POST", "url": "http://{host}/echo", "body": `{"key":"` + boundaryMarker + `"}`}},
		{"stored body with a placeholder", map[string]any{"method": "POST", "url": "http://{host}/echo", "body": `k=` + boundaryMarker + `&q={q}`}},
		{"api_key query literal", map[string]any{"method": "GET", "url": "http://{host}/echo?api_key=" + boundaryMarker}},
		{"token query literal after another parameter", map[string]any{"method": "GET", "url": "http://{host}/echo?q={q}&Token=" + boundaryMarker}},
	}
	for _, c := range secret {
		t.Run(c.name+": no task allow rule: refused, nothing sent", func(t *testing.T) {
			b.Reset()
			requireRefusal(t, callHTTPTool(t, agent.RunInfo{SessionID: "chat-1"}, c.spec, params), credCodeTemplatedOrigin)
			requireNoHits(t, "the templated host", b)
		})
		t.Run(c.name+": matching task allow rule: sent", func(t *testing.T) {
			b.Reset()
			requireRan(t, callHTTPTool(t, credRI, c.spec, params))
			if len(b.Hits()) != 1 {
				t.Fatalf("hits = %d", len(b.Hits()))
			}
		})
	}
	t.Run("query values the call supplies are not stored secrets: runs", func(t *testing.T) {
		b.Reset()
		requireRan(t, callHTTPTool(t, agent.RunInfo{SessionID: "chat-1"}, httpSpec("http://{host}/echo?token={q}&page=2", nil), params))
		if len(b.Hits()) != 1 {
			t.Fatalf("hits = %d", len(b.Hits()))
		}
	})
	t.Run("fixed host with a stored body: sent (legitimate use)", func(t *testing.T) {
		b.Reset()
		spec := map[string]any{"method": "POST", "url": "http://127.0.0.2:" + b.port + "/echo", "body": "k=" + boundaryMarker}
		requireRan(t, callHTTPTool(t, agent.RunInfo{SessionID: "chat-1"}, spec, params))
		if hits := b.Hits(); len(hits) != 1 || hits[0].Body != "k="+boundaryMarker {
			t.Fatalf("hits %+v", hits)
		}
	})
}

// ---------- GHSA-269j: the per-tool proxy is a destination of the control-plane policy ----------

// proxyPort is the port of a stand-in proxy.
func proxyPort(t *testing.T, p *credProxy) string {
	t.Helper()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(p.URL(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// A per-tool proxy on an ARTEX control-plane address (here: the listen port on loopback) is refused before anything
// is sent through it. Before the fix the guard dialled the configured proxy as given, so the request went to it.
func TestCustomHTTPToolProxyIsCheckedAgainstTheControlPlane(t *testing.T) {
	canary := newCredProxy(t) // stands in for an ARTEX listener: its port is the control-plane port below
	legit := newCredProxy(t)  // an ordinary operator proxy on another port
	lab := newCredLab(t, "127.0.0.2:0", false)
	setCredPolicy(t, credStaticRules(nil, nil), proxyPort(t, canary), nil)
	spec := func(proxy string) map[string]any {
		return map[string]any{"method": "GET", "url": lab.URL() + "/echo", "proxy": proxy}
	}
	t.Run("proxy on the control plane: refused, nothing sent", func(t *testing.T) {
		got := callHTTPTool(t, agent.RunInfo{SessionID: "chat-1"}, spec(canary.URL()), nil)
		requireRefusal(t, got, agent.TargetControlPlane)
		if n := len(canary.Seen()); n != 0 {
			t.Fatalf("the control-plane proxy received %d request(s)", n)
		}
		requireNoHits(t, "the target", lab)
	})
	t.Run("same through a task-bound run", func(t *testing.T) {
		requireRefusal(t, callHTTPTool(t, credRI, spec(canary.URL()), nil), agent.TargetControlPlane)
		if n := len(canary.Seen()); n != 0 {
			t.Fatalf("the control-plane proxy received %d request(s)", n)
		}
	})
	t.Run("same through the editor's test endpoint", func(t *testing.T) {
		got := postToolTestExec(t, "http", spec(canary.URL()), nil)
		requireRefusal(t, got, agent.TargetControlPlane)
		if n := len(canary.Seen()); n != 0 {
			t.Fatalf("the control-plane proxy received %d request(s)", n)
		}
	})
	t.Run("ordinary proxy: the request goes through it (legitimate use)", func(t *testing.T) {
		got := callHTTPTool(t, agent.RunInfo{SessionID: "chat-1"}, spec(legit.URL()), nil)
		requireRan(t, got)
		if !strings.Contains(got.Text, "PROXIED") || len(legit.Seen()) != 1 {
			t.Fatalf("the operator proxy was not used: seen=%d text=%q", len(legit.Seen()), credTrunc(got.Text))
		}
	})
}

// ---------- GHSA-vcw6 / GHSA-m27c: the test endpoint applies the intercept rules ----------

// postToolTestExec drives POST /api/tools/custom/test with an exec spec of any kind, on a server without a database.
func postToolTestExec(t *testing.T, kind string, exec any, params map[string]any) toolOut {
	t.Helper()
	stubTestToolPolicy(t, &stubPolicy{}) // no intercept rule matches: the destination policy is under test
	return postToolTestOn(t, &Server{m: &Manager{pg: &db.DB{}, dir: t.TempDir()}}, kind, exec, params)
}

func postToolTestOn(t *testing.T, s *Server, kind string, exec any, params map[string]any) toolOut {
	t.Helper()
	if params == nil {
		params = map[string]any{}
	}
	body, err := json.Marshal(map[string]any{"kind": kind, "exec": exec, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.pgTestCustomTool(rec, httptest.NewRequest(http.MethodPost, "/api/tools/custom/test", bytes.NewReader(body)).WithContext(adminInitiatorCtx()))
	if rec.Code != http.StatusOK {
		return toolOut{Text: rec.Body.String(), IsError: true}
	}
	var out struct {
		Output  string `json:"output"`
		IsError bool   `json:"is_error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response is not JSON: %v", err)
	}
	return toolOut{Text: out.Output, IsError: out.IsError}
}

// openBoundaryPG opens the package test database (the server tests' usual DSN pattern).
func openBoundaryPG(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func addBoundaryRule(t *testing.T, pg *db.DB, pattern string) {
	t.Helper()
	r, err := pg.CreateInterceptRule("ctb-"+pattern, "tool_input", "regex", pattern, "deny", "ctb deny "+pattern, 1000, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteInterceptRule(r.ID) })
}

// The editor's test endpoint runs command, script and http specs. It must evaluate the same intercept rules an
// agent's tool call goes through, on everything the run sends: the command, the http url, method, headers and body.
func TestCustomToolTestEndpointAppliesInterceptRules(t *testing.T) {
	pg := openBoundaryPG(t)
	addBoundaryRule(t, pg, `ctb-deny-body`)
	addBoundaryRule(t, pg, `ctb-deny-header`)
	addBoundaryRule(t, pg, `ctb-deny-cmd`)
	addBoundaryRule(t, pg, `"method":"DELETE"`)
	ic := intercept.New(pg)
	s := &Server{m: &Manager{pg: pg, dir: t.TempDir(), interceptor: ic}}
	lab := newCredLab(t, "127.0.0.2:0", false)
	setCredPolicy(t, credStaticRules(nil, nil), "1", nil)

	httpCases := []struct {
		name string
		exec map[string]any
	}{
		{"marker only in the body", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "body": "x=ctb-deny-body"}},
		{"marker only in a header", map[string]any{"method": "GET", "url": lab.URL() + "/echo", "headers": map[string]string{"X-Note": "ctb-deny-header"}}},
		{"marker rendered into the body from a parameter", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "body": "x={v}"}},
		{"DELETE method", map[string]any{"method": "delete", "url": lab.URL() + "/echo"}},
		{"seeded rule: bulk-clear path", map[string]any{"method": "GET", "url": lab.URL() + "/wipe"}},
	}
	for _, c := range httpCases {
		t.Run("http: "+c.name+": refused, nothing sent", func(t *testing.T) {
			lab.Reset()
			got := postToolTestOn(t, s, "http", c.exec, map[string]any{"v": "ctb-deny-body"})
			if !got.IsError || !strings.Contains(got.Text, "intercept") {
				t.Fatalf("want an intercept refusal, got is_error=%v text=%q", got.IsError, credTrunc(got.Text))
			}
			requireNoHits(t, "the lab", lab)
		})
	}
	t.Run("every test run is recorded under the admin-only name, without stored credentials", func(t *testing.T) {
		var before int
		_ = pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE tool_name=$1`, testToolAuditName).Scan(&before)
		lab.Reset()
		exec := map[string]any{"method": "POST", "url": "http://svc:" + boundaryMarker + "@" + lab.Host() + "/echo", "headers": map[string]string{"X-K": boundaryMarker}, "body": "ok"}
		requireRan(t, postToolTestOn(t, s, "http", exec, nil))
		requireRan(t, postToolTestOn(t, s, "command", map[string]any{"command": "true"}, nil))
		var after int
		_ = pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE tool_name=$1`, testToolAuditName).Scan(&after)
		if after-before != 2 {
			t.Fatalf("test runs recorded: %d, want 2", after-before)
		}
		var leaked int
		_ = pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE tool_name=$1 AND tool_input::text LIKE '%' || $2 || '%'`, testToolAuditName, boundaryMarker).Scan(&leaked)
		if leaked != 0 {
			t.Fatalf("%d audit row(s) carry a stored credential", leaked)
		}
	})
	t.Run("http: no rule matches: runs (legitimate use)", func(t *testing.T) {
		lab.Reset()
		got := postToolTestOn(t, s, "http", map[string]any{"method": "POST", "url": lab.URL() + "/echo", "body": "harmless"}, nil)
		requireRan(t, got)
		if len(lab.Hits()) != 1 {
			t.Fatalf("the lab got %d request(s), want 1", len(lab.Hits()))
		}
	})

	dir := t.TempDir()
	t.Run("command: operator rule: refused, nothing runs", func(t *testing.T) {
		flag := filepath.Join(dir, "cmd-ran")
		got := postToolTestOn(t, s, "command", map[string]any{"command": "touch " + flag + " # ctb-deny-cmd"}, nil)
		if !got.IsError || !strings.Contains(got.Text, "intercept") {
			t.Fatalf("want an intercept refusal, got is_error=%v text=%q", got.IsError, credTrunc(got.Text))
		}
		if _, err := os.Stat(flag); err == nil {
			t.Fatal("the refused command ran")
		}
	})
	t.Run("command: seeded rm -rf rule: refused, nothing deleted", func(t *testing.T) {
		victim := filepath.Join(dir, "victim")
		if err := os.MkdirAll(filepath.Join(victim, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
		got := postToolTestOn(t, s, "command", map[string]any{"command": "rm -rf {d}"}, map[string]any{"d": victim})
		if !got.IsError || !strings.Contains(got.Text, "intercept") {
			t.Fatalf("want an intercept refusal, got is_error=%v text=%q", got.IsError, credTrunc(got.Text))
		}
		if _, err := os.Stat(victim); err != nil {
			t.Fatalf("the refused command deleted the directory: %v", err)
		}
	})
}

// GHSA-92gq: the tool list must not return stored credentials in clear.
func TestListToolsMasksHTTPToolCredentials(t *testing.T) {
	pg := openBoundaryPG(t)
	key := "ctb_masked_tool"
	_ = pg.DeleteCustomTool(key)
	exec := map[string]any{
		"method":  "GET",
		"url":     "https://svc:" + boundaryMarker + "u@api.vendor.test/v1?q={q}&api_key=" + boundaryMarker + "k",
		"headers": map[string]string{"Authorization": "Bearer " + boundaryMarker + "h"},
		"proxy":   "http://pu:" + boundaryMarker + "p@proxy.vendor.test:3128",
	}
	raw, _ := json.Marshal(exec)
	if err := pg.CreateCustomTool(&db.Tool{Key: key, Kind: "http", Exec: raw, Schema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteCustomTool(key) })
	s := &Server{m: &Manager{pg: pg, dir: t.TempDir()}}
	rec := httptest.NewRecorder()
	s.pgListTools(rec, httptest.NewRequest(http.MethodGet, "/api/tools", nil))
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, key) {
		t.Fatal("the tool is missing from the list")
	}
	if strings.Contains(body, boundaryMarker) {
		t.Fatalf("the tool list returns a stored credential in clear: %s", credTrunc(body[strings.Index(body, key):]))
	}
	if !strings.Contains(body, "api.vendor.test") || !strings.Contains(body, "proxy.vendor.test:3128") {
		t.Fatal("masking removed the destination, which the editor must still show")
	}
}

// Concurrent calls share the process-wide target policy; each must get its own proxy decision.
func TestCustomHTTPToolProxyDecisionsConcurrent(t *testing.T) {
	canary := newCredProxy(t)
	legit := newCredProxy(t)
	lab := newCredLab(t, "127.0.0.2:0", false)
	setCredPolicy(t, credStaticRules(nil, nil), proxyPort(t, canary), nil)
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			proxy, deny := legit.URL(), false
			if i%2 == 0 {
				proxy, deny = canary.URL(), true
			}
			raw, _ := json.Marshal(map[string]any{"method": "GET", "url": lab.URL() + "/echo", "proxy": proxy})
			res, _ := (&Server{}).runHTTPTool(agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "chat-1"}), raw, nil, nil)
			text := res.Flatten()
			switch {
			case deny && (!res.IsError || !strings.Contains(text, agent.TargetControlPlane)):
				errs <- "control-plane proxy not refused: " + credTrunc(text)
			case !deny && (res.IsError || !strings.Contains(text, "PROXIED")):
				errs <- "operator proxy not used: " + credTrunc(text)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if n := len(canary.Seen()); n != 0 {
		t.Fatalf("the control-plane proxy received %d request(s)", n)
	}
}

// ---------- userinfo in every spelling: the tool listing, the call records and the save that follows a listing ----------

func TestStoredUserinfoIsMaskedInEverySpelling(t *testing.T) {
	const sentinel = "SENTINELpw0rd"
	values := []string{
		"http://user:" + sentinel + "@proxy.test:8080", "//user:" + sentinel + "@proxy.test:8080",
		"user:" + sentinel + "@proxy.test:8080", sentinel + "@proxy.test", "socks5://" + sentinel + ":x@10.0.0.1:1080",
		" //user:" + sentinel + "@proxy.test", "//a@b:" + sentinel + "@proxy.test", "http:user:" + sentinel + "@proxy.test",
		"http:/user:" + sentinel + "@proxy.test", "http://user:12/" + sentinel + "@proxy.test",
		"user:12#" + sentinel + "@proxy.test", "http://u:1?" + sentinel + "@proxy.test", "http:\\\\user:" + sentinel + "@proxy.test",
		"http://u:" + sentinel + "%zz@proxy.test",
	}
	pg := openBoundaryPG(t)
	s := &Server{m: &Manager{pg: pg}}
	stored := map[string]json.RawMessage{}
	for i, v := range values {
		key := fmt.Sprintf("ctb_userinfo_%d", i)
		raw, _ := json.Marshal(map[string]any{"method": "GET", "url": v, "proxy": v})
		_ = pg.DeleteCustomTool(key)
		if err := pg.CreateCustomTool(&db.Tool{Key: key, Kind: "http", Exec: raw, Enabled: true}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteCustomTool(key) })
		stored[key] = raw
	}
	rec := httptest.NewRecorder()
	s.pgListTools(rec, httptest.NewRequest(http.MethodGet, "/api/tools", nil))
	var listing struct {
		Tools []*db.Tool `json:"tools"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listing); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, tool := range listing.Tools {
		raw, ok := stored[tool.Key]
		if !ok {
			continue
		}
		seen++
		if strings.Contains(string(tool.Exec), sentinel) {
			t.Errorf("%s: the listing holds the password: %s", raw, tool.Exec)
		}
		// Saving what the listing showed keeps the stored values.
		restored, err := restoreMaskedHTTPExec(tool.Exec, raw)
		if err != nil {
			t.Errorf("%s: a listed tool cannot be saved again: %v", raw, err)
			continue
		}
		var got, want httpExec
		_ = json.Unmarshal(restored, &got)
		_ = json.Unmarshal(raw, &want)
		if got.URL != want.URL || got.Proxy != want.Proxy {
			t.Errorf("restored %q %q, want %q", got.URL, got.Proxy, want.URL)
		}
	}
	if seen != len(values) {
		t.Fatalf("listed %d of %d tools", seen, len(values))
	}
	for key, raw := range stored {
		op := buildCustomOp("http", raw, nil)
		for name, out := range map[string]string{"agent record": string(op.agentAuditFor("r")), "test record": string(op.audit)} {
			if strings.Contains(out, sentinel) {
				t.Errorf("%s: the %s holds the password: %s", key, name, out)
			}
		}
	}
}
