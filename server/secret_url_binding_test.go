//go:build unix

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
)

// GHSA-7m4q / GHSA-vcmh (#842): a stored secret is only ever sent to the destination it was
// stored for. Changing the destination without re-entering the secret is refused (MCP,
// ScopeSentry, key-requiring LLM formats) or drops the stored secret (keyless Ollama switch).

const bindMarker = "synthetic-bound-secret-5d21"

// headerCanary is a loopback endpoint that counts requests carrying the marker in any header.
func headerCanary(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var leaked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, vs := range r.Header {
			for _, v := range vs {
				if strings.Contains(v, bindMarker) {
					leaked.Add(1)
				}
			}
		}
		http.Error(w, "canary", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	return srv, &leaked
}

func postHandler(t *testing.T, h http.HandlerFunc, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func envValue(m *db.MCPServer, key string) string {
	return jsonStrMap(m.Env)[key]
}

// The ScopeSentry datasource endpoint must not pair the stored X-API-Key with a new origin.
func TestScopeSentryDatasourceKeyBoundToOrigin(t *testing.T) {
	e := newPlatEnv(t)
	if old, _ := e.s.findMCPByName(scopeSentryMCPName); old != nil {
		_ = e.m.pg.DeleteMCP(old.ID)
	}
	stored, _ := headerCanary(t)
	other, otherLeaks := headerCanary(t)
	id, err := e.m.pg.SaveMCP(&db.MCPServer{Name: scopeSentryMCPName, Transport: "http", URL: stored.URL + "/mcp",
		Env: json.RawMessage(`{"X-API-Key":"` + bindMarker + `"}`), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.m.pg.DeleteMCP(id) })
	row := func() *db.MCPServer { return e.mcpNamed(scopeSentryMCPName) }

	// new origin, no key: refused before anything is written or dialled
	rec := postHandler(t, e.s.syncSSDatasource, "/api/sync/scopesentry/datasource", map[string]any{"url": other.URL + "/mcp"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("new origin without api_key: status %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), bindMarker) {
		t.Fatal("error leaks the stored key")
	}
	if otherLeaks.Load() != 0 {
		t.Fatalf("stored key sent to the new origin %d times", otherLeaks.Load())
	}
	if r := row(); r.URL != stored.URL+"/mcp" || envValue(r, "X-API-Key") != bindMarker {
		t.Fatalf("refused request changed the row: url=%s", r.URL)
	}

	// same origin, other path: the stored key stays (unrelated edit)
	rec = postHandler(t, e.s.syncSSDatasource, "/api/sync/scopesentry/datasource", map[string]any{"url": stored.URL + "/mcp2"})
	if rec.Code != http.StatusOK {
		t.Fatalf("same origin: status %d body=%s", rec.Code, rec.Body.String())
	}
	if r := row(); r.URL != stored.URL+"/mcp2" || envValue(r, "X-API-Key") != bindMarker {
		t.Fatalf("same-origin edit lost the key or url: url=%s", r.URL)
	}

	// no url at all (placeholder / status refresh): unchanged
	rec = postHandler(t, e.s.syncSSDatasource, "/api/sync/scopesentry/datasource", map[string]any{})
	if rec.Code != http.StatusOK || envValue(row(), "X-API-Key") != bindMarker {
		t.Fatalf("empty body: status %d", rec.Code)
	}

	// new origin with the key re-entered: allowed, the new key is the one stored
	rec = postHandler(t, e.s.syncSSDatasource, "/api/sync/scopesentry/datasource", map[string]any{"url": other.URL + "/mcp", "api_key": "re-entered-key"})
	if rec.Code != http.StatusOK {
		t.Fatalf("re-entered key: status %d body=%s", rec.Code, rec.Body.String())
	}
	if r := row(); r.URL != other.URL+"/mcp" || envValue(r, "X-API-Key") != "re-entered-key" {
		t.Fatalf("re-entered key not stored: url=%s", r.URL)
	}
	if otherLeaks.Load() != 0 {
		t.Fatalf("old key reached the new origin")
	}
}

// Combination: another http MCP row with a stored header renamed to ScopeSentry through
// POST /api/mcp (allowed: same destination), then moved by the datasource endpoint.
func TestScopeSentryRenamedRowKeyBoundToOrigin(t *testing.T) {
	e := newPlatEnv(t)
	if old, _ := e.s.findMCPByName(scopeSentryMCPName); old != nil {
		_ = e.m.pg.DeleteMCP(old.ID)
	}
	stored, _ := headerCanary(t)
	other, otherLeaks := headerCanary(t)
	name := uniq("bind-rename")
	rec := postMCP(t, e.s, map[string]any{"name": name, "transport": "http", "url": stored.URL + "/mcp", "enabled": false,
		"env": map[string]string{"Authorization": "Bearer " + bindMarker}})
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	id := e.mcpNamed(name).ID
	t.Cleanup(func() { _ = e.m.pg.DeleteMCP(id) })
	rec = postMCP(t, e.s, map[string]any{"id": id, "name": scopeSentryMCPName, "transport": "http", "url": stored.URL + "/mcp", "enabled": false})
	if rec.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body.String())
	}
	rec = postHandler(t, e.s.syncSSDatasource, "/api/sync/scopesentry/datasource", map[string]any{"url": other.URL + "/mcp"})
	if rec.Code != http.StatusBadRequest || otherLeaks.Load() != 0 {
		t.Fatalf("renamed row moved without a key: status %d leaks=%d", rec.Code, otherLeaks.Load())
	}
	if r := e.mcpNamed(scopeSentryMCPName); r.URL != stored.URL+"/mcp" {
		t.Fatalf("refused request changed the url: %s", r.URL)
	}
}

// POST /api/mcp: a kept (null / omitted) env value never follows a change of destination.
func TestMCPSaveKeptSecretBoundToDestination(t *testing.T) {
	e := newPlatEnv(t)
	name := uniq("bind-mcp")
	const urlA = "http://127.0.0.1:9/mcp"
	rec := postMCP(t, e.s, map[string]any{"name": name, "transport": "http", "url": urlA, "enabled": false,
		"env": map[string]string{"X-Api-Key": bindMarker, "X-Empty": ""}})
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	id := e.mcpNamed(name).ID
	t.Cleanup(func() { _ = e.m.pg.DeleteMCP(id) })
	unchanged := func(step string) {
		t.Helper()
		r := e.mcpNamed(name)
		if r.URL != urlA || r.Transport != "http" || envValue(r, "X-Api-Key") != bindMarker {
			t.Fatalf("%s: refused save changed the row: transport=%s url=%s", step, r.Transport, r.URL)
		}
	}

	refused := []struct {
		name string
		body map[string]any
	}{
		{"other host, env omitted", map[string]any{"transport": "http", "url": "http://127.0.0.2:9/mcp"}},
		{"other host, env null", map[string]any{"transport": "http", "url": "http://127.0.0.2:9/mcp", "env": nil}},
		{"other host, key kept by null", map[string]any{"transport": "http", "url": "http://127.0.0.2:9/mcp", "env": map[string]any{"X-Api-Key": nil}}},
		{"other port", map[string]any{"transport": "http", "url": "http://127.0.0.1:10/mcp", "env": map[string]any{"X-Api-Key": nil}}},
		{"other scheme", map[string]any{"transport": "http", "url": "https://127.0.0.1:9/mcp", "env": map[string]any{"X-Api-Key": nil}}},
		{"userinfo host swap", map[string]any{"transport": "http", "url": "http://127.0.0.1:9@127.0.0.2/mcp", "env": map[string]any{"X-Api-Key": nil}}},
		{"empty url", map[string]any{"transport": "http", "url": "", "env": map[string]any{"X-Api-Key": nil}}},
		{"http to sse", map[string]any{"transport": "sse", "url": urlA, "env": map[string]any{"X-Api-Key": nil}}},
		{"http to stdio", map[string]any{"transport": "stdio", "command": "true", "env": map[string]any{"X-Api-Key": nil}}},
		{"other host, one key replaced one kept", map[string]any{"transport": "http", "url": "http://127.0.0.2:9/mcp", "env": map[string]any{"X-Api-Key": nil, "X-Other": "new"}}},
	}
	for _, c := range refused {
		body := map[string]any{"id": id, "name": name, "enabled": false}
		for k, v := range c.body {
			body[k] = v
		}
		rec := postMCP(t, e.s, body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status %d body=%s", c.name, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), bindMarker) {
			t.Fatalf("%s: error leaks the value", c.name)
		}
		unchanged(c.name)
	}

	// allowed: same origin with another path and an equivalent spelling of the origin
	for _, u := range []string{"http://127.0.0.1:9/other", "HTTP://127.0.0.1:9/mcp"} {
		rec = postMCP(t, e.s, map[string]any{"id": id, "name": name, "transport": "http", "url": u, "enabled": false,
			"env": map[string]any{"X-Api-Key": nil, "X-Empty": nil}})
		if rec.Code != http.StatusOK || envValue(e.mcpNamed(name), "X-Api-Key") != bindMarker {
			t.Fatalf("same origin %s: status %d body=%s", u, rec.Code, rec.Body.String())
		}
	}
	// allowed: new destination with every secret re-entered (an empty stored value may be kept)
	rec = postMCP(t, e.s, map[string]any{"id": id, "name": name, "transport": "http", "url": "http://127.0.0.2:9/mcp", "enabled": false,
		"env": map[string]any{"X-Api-Key": "re-entered", "X-Empty": nil}})
	if rec.Code != http.StatusOK {
		t.Fatalf("re-entered: status %d body=%s", rec.Code, rec.Body.String())
	}
	if r := e.mcpNamed(name); r.URL != "http://127.0.0.2:9/mcp" || envValue(r, "X-Api-Key") != "re-entered" {
		t.Fatalf("re-entered not stored: %s", r.URL)
	}
	// allowed: new destination dropping the secret
	rec = postMCP(t, e.s, map[string]any{"id": id, "name": name, "transport": "http", "url": "http://127.0.0.3:9/mcp", "enabled": false, "env": map[string]any{}})
	if rec.Code != http.StatusOK {
		t.Fatalf("drop: status %d body=%s", rec.Code, rec.Body.String())
	}
}

// stdio: the process environment is bound to the command and its arguments.
func TestMCPSaveStdioSecretBoundToCommand(t *testing.T) {
	e := newPlatEnv(t)
	name := uniq("bind-stdio")
	rec := postMCP(t, e.s, map[string]any{"name": name, "transport": "stdio", "command": "true", "args": []string{"--a"}, "enabled": false,
		"env": map[string]string{"API_TOKEN": bindMarker}})
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	id := e.mcpNamed(name).ID
	t.Cleanup(func() { _ = e.m.pg.DeleteMCP(id) })
	for _, c := range []map[string]any{
		{"command": "false", "args": []string{"--a"}},
		{"command": "true", "args": []string{"--b"}},
		{"command": "true"},
	} {
		body := map[string]any{"id": id, "name": name, "transport": "stdio", "enabled": false}
		for k, v := range c {
			body[k] = v
		}
		if rec := postMCP(t, e.s, body); rec.Code != http.StatusBadRequest {
			t.Fatalf("%v: status %d body=%s", c, rec.Code, rec.Body.String())
		}
		if r := e.mcpNamed(name); r.Command != "true" || envValue(r, "API_TOKEN") != bindMarker {
			t.Fatalf("%v: refused save changed the row", c)
		}
	}
	// toggle with the same command and args keeps the secret
	rec = postMCP(t, e.s, map[string]any{"id": id, "name": name, "transport": "stdio", "command": "true", "args": []string{"--a"}, "enabled": true})
	if rec.Code != http.StatusOK || envValue(e.mcpNamed(name), "API_TOKEN") != bindMarker {
		t.Fatalf("toggle: %d %s", rec.Code, rec.Body.String())
	}
}

// llmEnv is a server with a Postgres manager and a fresh "default" LLM profile holding the marker
// key for baseA (openai format). It returns the profile id.
func llmBindEnv(t *testing.T) (*Server, *Manager) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.cfgMu.Lock()
	s.llmCfg = agent.Config{}
	s.cfgMu.Unlock()
	return s, m
}

func defaultProfileID(t *testing.T, m *Manager) int64 {
	t.Helper()
	ps, err := m.pg.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		if p.Name == "default" {
			return p.ID
		}
	}
	return 0
}

func seedDefaultProfile(t *testing.T, m *Manager, format, baseURL, key string) int64 {
	t.Helper()
	id, err := m.pg.SaveProfile(&db.LLMProfile{ID: defaultProfileID(t, m), Name: "default", Format: format, Model: "m", BaseURL: baseURL, APIKey: key, Streaming: false})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetActiveProfile(id); err != nil {
		t.Fatal(err)
	}
	return id
}

// POST /api/llm switching the default profile to a keyless format on another base URL must drop
// the stored key (not carry it to the new endpoint); a follow-up connection test, the stored row
// and the reloaded active config all prove the key is gone.
func TestLegacyLLMKeyBoundToEndpoint(t *testing.T) {
	s, m := llmBindEnv(t)
	stored, _ := headerCanary(t)
	other, otherLeaks := headerCanary(t)
	pid := seedDefaultProfile(t, m, "openai", stored.URL+"/v1", bindMarker)

	rec := postHandler(t, s.setLLM, "/api/llm", map[string]any{"provider": "ollama", "model": "m", "base_url": other.URL + "/v1"})
	if rec.Code != http.StatusOK {
		t.Fatalf("switch to ollama: status %d body=%s", rec.Code, rec.Body.String())
	}
	p, err := m.pg.ProfileByID(pid)
	if err != nil || p == nil {
		t.Fatalf("profile: %v", err)
	}
	if p.APIKey != "" || p.APIKeyHint != "" {
		t.Fatalf("stored key survived the endpoint change (base=%s format=%s)", p.BaseURL, p.Format)
	}
	if cfg, ok, _ := s.readActiveLLMConfig(); !ok || cfg.APIKey != "" || cfg.BaseURL != other.URL+"/v1" {
		t.Fatalf("active config after switch: ok=%v base=%s keySet=%v", ok, cfg.BaseURL, cfg.APIKey != "")
	}
	// test endpoint, by profile id and with the new base typed into the form
	for _, body := range []map[string]any{
		{"profile_id": pid, "streaming": false},
		{"profile_id": pid, "provider": "ollama", "model": "m", "base_url": other.URL + "/v1", "streaming": false},
		{"profile_id": pid, "provider": "openai", "model": "m", "base_url": other.URL + "/v1", "streaming": false},
	} {
		postHandler(t, s.testLLM, "/api/llm/test", body)
	}
	if otherLeaks.Load() != 0 {
		t.Fatalf("stored key reached the new endpoint %d times", otherLeaks.Load())
	}
}

// Combination: another stored profile renamed to "default" through POST /api/llm/profiles (same
// endpoint, allowed), then moved by the legacy endpoint to a keyless format on another base.
func TestLegacyLLMRenamedProfileKeyBoundToEndpoint(t *testing.T) {
	s, m := llmBindEnv(t)
	stored, _ := headerCanary(t)
	other, otherLeaks := headerCanary(t)
	// keep exactly one "default": park an existing one under another name for this test
	if old := defaultProfileID(t, m); old != 0 {
		if _, err := m.pg.Exec("UPDATE llm_profiles SET name=$1 WHERE id=$2", uniq("parked-default"), old); err != nil {
			t.Fatal(err)
		}
	}
	pid, err := m.pg.SaveProfile(&db.LLMProfile{Name: uniq("bind-other"), Format: "openai", Model: "m", BaseURL: stored.URL + "/v1", APIKey: bindMarker})
	if err != nil {
		t.Fatal(err)
	}
	if rec := postHandler(t, s.pgSaveProfile, "/api/llm/profiles", map[string]any{"id": pid, "name": "default", "format": "openai", "model": "m", "base_url": stored.URL + "/v1", "streaming": false}); rec.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body.String())
	}
	if p, _ := m.pg.ProfileByID(pid); p == nil || p.APIKey != bindMarker {
		t.Fatal("same-endpoint rename lost the key")
	}
	if err := m.pg.SetActiveProfile(pid); err != nil {
		t.Fatal(err)
	}
	if rec := postHandler(t, s.setLLM, "/api/llm", map[string]any{"provider": "ollama", "model": "m", "base_url": other.URL + "/v1"}); rec.Code != http.StatusOK {
		t.Fatalf("switch: %d %s", rec.Code, rec.Body.String())
	}
	p, _ := m.pg.ProfileByID(pid)
	if p == nil || p.APIKey != "" || p.APIKeyHint != "" {
		t.Fatal("renamed profile kept its key on the new endpoint")
	}
	postHandler(t, s.testLLM, "/api/llm/test", map[string]any{"profile_id": pid, "streaming": false})
	if otherLeaks.Load() != 0 {
		t.Fatalf("stored key reached the new endpoint %d times", otherLeaks.Load())
	}
}

// Legitimate uses keep working: an Ollama gateway keeps its key on a same-endpoint edit, and a
// key-requiring format moved without a key is still a 400 that changes nothing.
func TestLegacyLLMSameEndpointKeepsKey(t *testing.T) {
	s, m := llmBindEnv(t)
	gw, _ := headerCanary(t)
	other, otherLeaks := headerCanary(t)
	pid := seedDefaultProfile(t, m, "ollama", gw.URL+"/v1", bindMarker)

	rec := postHandler(t, s.setLLM, "/api/llm", map[string]any{"provider": "ollama", "model": "m2", "base_url": gw.URL + "/v1"})
	if rec.Code != http.StatusOK {
		t.Fatalf("same endpoint: status %d body=%s", rec.Code, rec.Body.String())
	}
	if p, _ := m.pg.ProfileByID(pid); p == nil || p.APIKey != bindMarker || p.Model != "m2" {
		t.Fatalf("same-endpoint edit lost the gateway key")
	}

	rec = postHandler(t, s.setLLM, "/api/llm", map[string]any{"provider": "openai", "model": "m", "base_url": other.URL + "/v1"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("key-requiring format on a new endpoint without key: status %d", rec.Code)
	}
	if p, _ := m.pg.ProfileByID(pid); p == nil || p.APIKey != bindMarker || p.BaseURL != gw.URL+"/v1" {
		t.Fatalf("refused save changed the row")
	}

	// new endpoint with a key typed in: that key is stored for it
	rec = postHandler(t, s.setLLM, "/api/llm", map[string]any{"provider": "openai", "model": "m", "base_url": other.URL + "/v1", "api_key": "typed-key"})
	if rec.Code != http.StatusOK {
		t.Fatalf("typed key: status %d body=%s", rec.Code, rec.Body.String())
	}
	if p, _ := m.pg.ProfileByID(pid); p == nil || p.APIKey != "typed-key" {
		t.Fatalf("typed key not stored")
	}
	if otherLeaks.Load() != 0 {
		t.Fatalf("old key reached the new endpoint")
	}
}

// Concurrent saves of the default profile: the stored marker key is only ever observed together
// with the endpoint it was entered for, whatever the interleaving of POST /api/llm (keyless switch
// to another base) and POST /api/llm/profiles (marker key for base A).
func TestLLMKeyEndpointBindingConcurrent(t *testing.T) {
	s, m := llmBindEnv(t)
	baseA := "http://127.0.0.1:9/v1"
	baseB := "http://127.0.0.2:9/v1"
	pid := seedDefaultProfile(t, m, "openai", baseA, bindMarker)

	var writers, reader sync.WaitGroup
	var bad atomic.Int32
	stop := make(chan struct{})
	writers.Add(2)
	go func() {
		defer writers.Done()
		for i := 0; i < 15; i++ {
			postHandler(t, s.pgSaveProfile, "/api/llm/profiles", map[string]any{"id": pid, "name": "default", "format": "openai", "model": "m", "base_url": baseA, "api_key": bindMarker, "streaming": false})
		}
	}()
	go func() {
		defer writers.Done()
		for i := 0; i < 15; i++ {
			postHandler(t, s.setLLM, "/api/llm", map[string]any{"provider": "ollama", "model": "m", "base_url": baseB})
		}
	}()
	reader.Add(1)
	go func() {
		defer reader.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if p, err := m.pg.ProfileByID(pid); err == nil && p != nil && p.APIKey == bindMarker && (p.BaseURL != baseA || p.Format != "openai") {
				bad.Add(1)
			}
		}
	}()
	writers.Wait()
	close(stop)
	reader.Wait()
	if p, _ := m.pg.ProfileByID(pid); p != nil && p.APIKey == bindMarker && p.BaseURL != baseA {
		bad.Add(1)
	}
	if bad.Load() != 0 {
		t.Fatalf("marker key observed with a different endpoint %d times", bad.Load())
	}
}

// Table of the bypass class: any spelling that reaches another scheme, host or port is a
// different origin; equivalent spellings of the same origin are not.
func TestSameOriginTable(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"https://h.example/mcp", "https://h.example/other?q=1", true},
		{"https://h.example/mcp", "HTTPS://H.EXAMPLE/mcp", true},
		{"https://h.example/mcp", "https://h.example:443/mcp", true},
		{"http://h.example/mcp", "http://h.example:80/mcp", true},
		{"http://[::1]:8080/a", "http://[::1]:8080/b", true},
		{"https://h.example:8443/x", "https://h.example:8443/x", true},
		{"", "", true}, // unchanged
		{"https://h.example/mcp", "http://h.example/mcp", false},
		{"https://h.example/mcp", "https://h.example:8443/mcp", false},
		{"https://h.example/mcp", "https://h.example.evil.test/mcp", false},
		{"https://h.example/mcp", "https://evil.test/mcp", false},
		{"https://h.example/mcp", "https://h.example@evil.test/mcp", false},
		{"https://h.example/mcp", "https://user@h.example/mcp", false},
		{"https://h.example/mcp", "", false},
		{"", "https://h.example/mcp", false},
		{"https://h.example/mcp", "h.example/mcp", false},
		{"https://h.example/mcp", "ftp://h.example/mcp", false},
		{"https://h.example/mcp", "://bad", false},
		{"http://127.0.0.1:9/", "http://127.0.0.2:9/", false},
		{"http://[::1]:9/", "http://[::2]:9/", false},
	} {
		if got := sameSecretOrigin(c.a, c.b); got != c.want {
			t.Errorf("sameSecretOrigin(%q,%q)=%v want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestSameMCPDestinationTable(t *testing.T) {
	h := func(tr, u string) *db.MCPServer { return &db.MCPServer{Transport: tr, URL: u} }
	sd := func(cmd, args string) *db.MCPServer {
		return &db.MCPServer{Transport: "stdio", Command: cmd, Args: json.RawMessage(args)}
	}
	for _, c := range []struct {
		name string
		a, b *db.MCPServer
		want bool
	}{
		{"same http origin", h("http", "https://a/x"), h("http", "https://a/y"), true},
		{"http to sse same url", h("http", "https://a/x"), h("sse", "https://a/x"), false},
		{"http to stdio", h("http", "https://a/x"), sd("true", ""), false},
		{"other host", h("sse", "https://a/x"), h("sse", "https://b/x"), false},
		{"stdio same", sd("npx", `["-y","pkg"]`), sd("npx", `["-y","pkg"]`), true},
		{"stdio null and empty args", sd("true", `null`), sd("true", `[]`), true},
		{"stdio other command", sd("npx", `["-y","pkg"]`), sd("sh", `["-y","pkg"]`), false},
		{"stdio other args", sd("npx", `["-y","pkg"]`), sd("npx", `["-y","other"]`), false},
		{"stdio bad args", sd("npx", `["-y"]`), sd("npx", `{"x":1}`), false},
	} {
		if got := sameMCPDestination(c.a, c.b); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestKeptMCPSecrets(t *testing.T) {
	stored := &db.MCPServer{Env: json.RawMessage(`{"A":"a-old","B":"b-old","E":""}`)}
	for _, c := range []struct {
		req  string
		want string
	}{
		{``, "A,B"},
		{`null`, "A,B"},
		{`{"A":null}`, "A"},
		{`{"A":"new","B":null,"E":null}`, "B"},
		{`{"A":"new","B":"new"}`, ""},
		{`{"E":null}`, ""},
		{`{}`, ""},
	} {
		if got := strings.Join(keptMCPSecrets(json.RawMessage(c.req), stored), ","); got != c.want {
			t.Errorf("keptMCPSecrets(%s)=%q want %q", c.req, got, c.want)
		}
	}
	if got := keptMCPSecrets(nil, nil); len(got) != 0 {
		t.Errorf("new row keeps %v", got)
	}
}

func TestBindStoredLLMKey(t *testing.T) {
	prev := &db.LLMProfile{Format: "openai", BaseURL: "https://a.example/v1", APIKey: "k"}
	for _, c := range []struct {
		name      string
		next      db.LLMProfile
		wantKey   string
		wantClear bool
	}{
		{"same endpoint keeps", db.LLMProfile{Format: "openai", BaseURL: "https://a.example/v1"}, "k", false},
		{"other base clears", db.LLMProfile{Format: "openai", BaseURL: "https://b.example/v1"}, "", true},
		{"ollama switch clears", db.LLMProfile{Format: "ollama", BaseURL: "https://a.example/v1"}, "", true},
		{"proxy change clears", db.LLMProfile{Format: "openai", BaseURL: "https://a.example/v1", Proxy: "http://p:1"}, "", true},
		{"fixed mode clears", db.LLMProfile{Format: "openai", BaseURL: "https://a.example/v1", EndpointMode: agent.EndpointFixed}, "", true},
		{"typed key wins", db.LLMProfile{Format: "openai", BaseURL: "https://b.example/v1", APIKey: "typed"}, "typed", false},
	} {
		n := c.next
		bindStoredLLMKey(&n, prev)
		if n.APIKey != c.wantKey || n.ClearAPIKey != c.wantClear {
			t.Errorf("%s: key=%q clear=%v", c.name, n.APIKey, n.ClearAPIKey)
		}
	}
	n := db.LLMProfile{Format: "openai", BaseURL: "https://a.example/v1"}
	bindStoredLLMKey(&n, &db.LLMProfile{Format: "openai", BaseURL: "https://a.example/v1"})
	if n.APIKey != "" || !n.ClearAPIKey {
		t.Errorf("keyless stored row: key=%q clear=%v", n.APIKey, n.ClearAPIKey)
	}
	n = db.LLMProfile{Format: "openai"}
	bindStoredLLMKey(&n, nil)
	if n.ClearAPIKey {
		t.Error("new profile marked for clearing")
	}
}
