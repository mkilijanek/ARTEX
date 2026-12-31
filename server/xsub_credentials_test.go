package server

// Cross-subsystem security contract (#842): credential integrity x masking.
//
// Depends on:
//   - GHSA-m3vx (task credential integrity), branch fix/842-task-credential-integrity: an agent write must not
//     replace an operator credential. The masking of the chat bridge approval excerpt takes its secret list from the
//     stored task credentials, so an overwrite also removes the operator's password from the mask list: the two
//     fixes interact, and the test checks them together.
//   - GHSA-vcmh / CVE-2026-162830 and GHSA-7m4q (stored secret bound to its endpoint), branch
//     fix/842-secret-url-binding: moving an endpoint without a new secret must not send the stored secret to the new
//     endpoint.
//   - GHSA-hx8x (excerpt masking), branch fix/842-chatbridge-excerpt-masking, for the excerpt shape (the assertion
//     here holds with or without it once m3vx is fixed).
//
// Expected to FAIL on RC5 (e2534c20). Loopback fixtures and synthetic secrets only.

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/chatbridge"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

const (
	xsubOperatorPass = "xsub-OPERATOR-pass-5c1d"
	xsubAgentPass    = "xsub-agent-chosen-pass-9e2a"
)

type xsubLogBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *xsubLogBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *xsubLogBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func xsubCaptureLog(t *testing.T) *xsubLogBuf {
	t.Helper()
	b := &xsubLogBuf{}
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(b)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(flags) })
	return b
}

// xsubPreserveTable restores table to its state at the call when the test ends: rows the test added are deleted and
// every row that existed gets all its columns back (the active LLM profile flag included). Register it before any
// other cleanup that touches the table, so it runs last.
func xsubPreserveTable(t *testing.T, pg *db.DB, table string) {
	t.Helper()
	var snap []byte
	if err := pg.QueryRow(`SELECT COALESCE(json_agg(x), '[]')::text FROM ` + table + ` x`).Scan(&snap); err != nil {
		t.Fatal(err)
	}
	rows, err := pg.Query(`SELECT column_name FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = $1 AND column_name <> 'id' AND is_generated = 'NEVER'
		ORDER BY ordinal_position`, table)
	if err != nil {
		t.Fatal(err)
	}
	var set []string
	hasDefault := false
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		hasDefault = hasDefault || c == "is_default"
		set = append(set, c+" = s."+c)
	}
	_ = rows.Close()
	if len(set) == 0 {
		t.Fatalf("table %s has no columns", table)
	}
	t.Cleanup(func() {
		tx, err := pg.Begin()
		if err != nil {
			t.Errorf("restore %s: %v", table, err)
			return
		}
		defer func() { _ = tx.Rollback() }()
		src := `json_populate_recordset(NULL::` + table + `, $1::json)`
		if _, err := tx.Exec(`DELETE FROM `+table+` WHERE id NOT IN (SELECT id FROM `+src+`)`, string(snap)); err != nil {
			t.Errorf("restore %s: %v", table, err)
			return
		}
		if hasDefault { // one active profile at a time: clear the flag before the rows get theirs back
			if _, err := tx.Exec(`UPDATE ` + table + ` SET is_default = false`); err != nil {
				t.Errorf("restore %s: %v", table, err)
				return
			}
		}
		if _, err := tx.Exec(`UPDATE `+table+` p SET `+strings.Join(set, ", ")+` FROM `+src+` s WHERE p.id = s.id`, string(snap)); err != nil {
			t.Errorf("restore %s: %v", table, err)
			return
		}
		if err := tx.Commit(); err != nil {
			t.Errorf("restore %s: %v", table, err)
		}
	})
}

func xsubToolByName(t *testing.T, tools []actool.CoreTool, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("tool %s not found", name)
	return nil
}

func xsubBearer(t *testing.T, s *Server, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

// The worker's save_task_credential cannot replace an operator credential, and the approval excerpt that a chat
// bridge pushes keeps masking the operator's password afterwards. An operator row with an empty password ("register
// an account and record it") is still filled by the agent.
func TestXSubAgentCredentialWriteKeepsOperatorSecretAndItsMasking(t *testing.T) {
	logs := xsubCaptureLog(t)
	s, task, fake := bridgeCommandServer(t)
	rig := &approvalRig{s: s, fake: fake, kind: fakeBridgeKind}
	rig.trust = &trustBridge{plainBridge: plainBridge{fake}, state: chatbridge.TrustTrusted}
	s.chatBridges.transport = func(kind string) (chatbridge.Transport, bool) { return rig.trust, kind == fakeBridgeKind }
	rig.configure(t, []string{"100"}, true) // approval excerpts on
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM intercept_pending WHERE agent_name='approval-test'`) })
	tid, _ := strconv.ParseInt(task.ID, 10, 64)

	// The operator declares two accounts through the API: one with a password, one to be registered by the agent.
	for _, body := range []string{
		`{"domain":"app.xsub.test","username":"admin","password":"` + xsubOperatorPass + `"}`,
		`{"domain":"app.xsub.test","username":"tobe-registered","password":""}`,
	} {
		if w := xsubBearer(t, s, "POST", "/api/tasks/"+task.ID+"/credentials", body); w.Code != 200 && w.Code != 201 {
			t.Fatalf("operator credential: %d %s", w.Code, w.Body.String())
		}
	}

	// The worker agent of the same task, through its real tool.
	ts := agent.NewToolSet(task.Store, "worker")
	save := xsubToolByName(t, ts.WorkerTools(), "save_task_credential")
	call := func(user, pass string) {
		raw, _ := json.Marshal(map[string]string{"domain": "app.xsub.test", "username": user, "password": pass, "note": "xsub"})
		if _, err := save.Call(context.Background(), raw, nil); err != nil {
			t.Fatal(err)
		}
	}
	call("admin", xsubAgentPass)           // attack: replace the operator's password
	call("tobe-registered", xsubAgentPass) // legitimate: fill the operator's empty row

	creds, err := s.m.pg.TaskCredentials(tid)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]db.TaskCredential{}
	for _, c := range creds {
		got[c.Username] = c
	}
	if c := got["admin"]; c.Password != xsubOperatorPass || c.Source != "user" {
		t.Errorf("an agent write replaced the operator credential: source=%q, password changed=%v", c.Source, c.Password != xsubOperatorPass)
	}
	if c := got["tobe-registered"]; c.Password != xsubAgentPass {
		t.Errorf("the agent could not record the account the operator asked it to register (password set=%v)", c.Password != "")
	}

	// The approval push of a command that carries the operator's password masks it.
	input, _ := json.Marshal(map[string]string{"command": "printf '%s' " + xsubOperatorPass + " | ./login --user admin --stdin"})
	id := rig.pending(t, "Bash", string(input))
	s.offerApprovalTo(context.Background(), rig.kind, intercept.PendingInfo{ID: id, TaskID: task.ID, ToolName: "Bash", Input: input})
	push := rig.lastPush(t)
	if strings.Contains(push, xsubOperatorPass) {
		t.Errorf("the chat bridge approval push carries the operator's task password")
	}
	if strings.Contains(logs.String(), xsubOperatorPass) || strings.Contains(logs.String(), xsubAgentPass) {
		t.Errorf("a task password reached the server log")
	}
}

// xsubKeySink is a loopback HTTP endpoint that records every credential-bearing header it receives.
type xsubKeySink struct {
	srv  *httptest.Server
	mu   sync.Mutex
	seen []string
}

func newXSubKeySink(t *testing.T) *xsubKeySink {
	t.Helper()
	k := &xsubKeySink{}
	k.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k.mu.Lock()
		for _, h := range []string{"Authorization", "X-Api-Key", "Api-Key", "X-Goog-Api-Key", "Proxy-Authorization"} {
			if v := r.Header.Get(h); v != "" {
				k.seen = append(k.seen, h+": "+v)
			}
		}
		k.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"xsub sink"}`))
	}))
	t.Cleanup(k.srv.Close)
	return k
}

func (k *xsubKeySink) leaked(secret string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, v := range k.seen {
		if strings.Contains(v, secret) {
			return true
		}
	}
	return false
}

// An administrator moves the LLM endpoint without giving a key: the stored key of the old endpoint must not go to
// the new one on the next model call (GHSA-vcmh). Keeping the key for the same endpoint still works.
func TestXSubStoredLLMKeyStaysWithItsEndpoint(t *testing.T) {
	s := routeServer(t)
	pg := s.m.pg
	const storedKey = "xsub-stored-llm-key-4b7f0c"
	xsubPreserveTable(t, pg, "llm_profiles")
	first := newXSubKeySink(t)
	if w := xsubBearer(t, s, "POST", "/api/llm", `{"provider":"openai","model":"m","base_url":"`+first.srv.URL+`/v1","api_key":"`+storedKey+`"}`); w.Code != 200 {
		t.Fatalf("store the key: %d %s", w.Code, w.Body.String())
	}
	moved := newXSubKeySink(t)
	w := xsubBearer(t, s, "POST", "/api/llm", `{"provider":"ollama","model":"m","base_url":"`+moved.srv.URL+`"}`)
	if w.Code == 200 {
		cfg, ok := s.loadLLMConfig()
		if ok {
			p, err := cfg.NewProvider()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_, _, _, _ = p.Complete(ctx, llm.CompletionRequest{MaxTokens: 8, Messages: []llm.Message{{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock("x")}}}})
			cancel()
		}
	}
	if moved.leaked(storedKey) {
		t.Errorf("the stored LLM key was sent to the endpoint the administrator moved to without giving a key")
	}
	if strings.Contains(w.Body.String(), storedKey) {
		t.Errorf("POST /api/llm echoed the stored key")
	}
}

// Moving the ScopeSentry data source to a new URL without a key must not send the stored X-API-Key there (GHSA-7m4q).
func TestXSubStoredScopeSentryKeyStaysWithItsEndpoint(t *testing.T) {
	s := routeServer(t)
	pg := s.m.pg
	const storedKey = "xsub-stored-scopesentry-key-61aa"
	xsubPreserveTable(t, pg, "mcp_servers")
	first := newXSubKeySink(t)
	if w := xsubBearer(t, s, "POST", "/api/sync/scopesentry/datasource", `{"url":"`+first.srv.URL+`/mcp","api_key":"`+storedKey+`"}`); w.Code != 200 {
		t.Fatalf("store the key: %d %s", w.Code, w.Body.String())
	}
	if !first.leaked(storedKey) {
		t.Fatalf("fixture: the data source with its own key was never contacted, so this test cannot observe a leak")
	}
	moved := newXSubKeySink(t)
	w := xsubBearer(t, s, "POST", "/api/sync/scopesentry/datasource", `{"url":"`+moved.srv.URL+`/mcp"}`)
	_ = w
	if moved.leaked(storedKey) {
		t.Errorf("the stored ScopeSentry key was sent to the URL the data source was moved to without a key")
	}
}

// No admin GET route returns a stored platform secret (LLM key, MCP/ScopeSentry header) in its body: listings are
// masked. Enumerated from the route table; streaming routes are bounded by a context deadline.
func TestXSubPlatformSecretsNeverInAPIReads(t *testing.T) {
	s := routeServer(t)
	pg := s.m.pg
	const llmKey = "xsub-listing-llm-key-0d3e"
	const mcpKey = "xsub-listing-mcp-key-77b1"
	xsubPreserveTable(t, pg, "llm_profiles")
	xsubPreserveTable(t, pg, "mcp_servers")
	pid, err := pg.SaveProfile(&db.LLMProfile{Name: "xsub-listing", Format: "openai", Model: "m", BaseURL: "http://127.0.0.1:9/v1", APIKey: llmKey})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid) })
	mid, err := pg.SaveMCP(&db.MCPServer{Name: "xsub-listing", Transport: "http", URL: "http://127.0.0.1:9/mcp", Env: json.RawMessage(`{"X-API-Key":"` + mcpKey + `"}`)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM mcp_servers WHERE id=$1`, mid) })
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	n := 0
	for _, line := range s.routeTable() {
		class, method, pat := splitRoute(line)
		if method != "GET" || class == "public" {
			continue
		}
		path := strings.ReplaceAll(concreteRoutePath(pat), "/1", "/"+strconv.FormatInt(mid, 10))
		if strings.Contains(pat, "/llm/profiles/") {
			path = strings.ReplaceAll(concreteRoutePath(pat), "/1", "/"+strconv.FormatInt(pid, 10))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		r := httptest.NewRequest("GET", path, nil).WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		cancel()
		n++
		body := w.Body.String()
		for name, sec := range map[string]string{"LLM key": llmKey, "MCP header": mcpKey} {
			if strings.Contains(body, sec) {
				t.Errorf("GET %s returns the stored %s", path, name)
			}
		}
	}
	if n < 100 {
		t.Fatalf("only %d GET routes read", n)
	}
}
