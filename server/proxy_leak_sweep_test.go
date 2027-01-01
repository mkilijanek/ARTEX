package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// GHSA-vh6w-8q8w-qc48: proxy secrets never come back in an error, and an unreadable stored proxy is
// never cleared or bypassed. Every credential here is synthetic.

func assertNoProxySentinel(t *testing.T, what, body string) {
	t.Helper()
	for _, s := range []string{"synthuser", "synthpw"} {
		if strings.Contains(body, s) {
			t.Errorf("%s returned %q: %.300s", what, s, body)
		}
	}
}

func TestWebSearchTestNeverReturnsTheStoredProxyPassword(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	_, _, _, _, prev := s.m.WebSearch()
	set := func(v string) {
		s.m.mu.Lock()
		s.m.webSearchProxy = v
		s.m.mu.Unlock()
	}
	t.Cleanup(func() { set(prev) })
	for _, stored := range []string{
		"ftp://synthuser:synthpw@proxy.example",
		"http://synthuser:synthpw@:3128",
		"synthuser:synthpw@proxy.example:3128",
		"http://synthuser:synthpw/x@proxy.example",
	} {
		set(stored)
		var shown map[string]any
		w := request("GET", "/api/settings", "")
		assertNoProxySentinel(t, "GET /api/settings", w.Body.String())
		_ = json.Unmarshal(w.Body.Bytes(), &shown)
		if shown["web_search_proxy"] == "" {
			t.Errorf("%q is shown as unset", stored)
		}
		body, _ := json.Marshal(map[string]any{"web_search_proxy": shown["web_search_proxy"]})
		assertNoProxySentinel(t, "web-search test of "+stored, request("POST", "/api/settings/web-search/test", string(body)).Body.String())
		w = request("PUT", "/api/settings", string(body))
		assertNoProxySentinel(t, "save of "+stored, w.Body.String())
		if _, _, _, _, got := s.m.WebSearch(); got != stored {
			t.Errorf("saving the form back changed %q to %q (%d)", stored, got, w.Code)
		}
	}
}

func TestUnreadableLLMProxySurvivesSaveAndIsNotBypassed(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	var hits atomic.Int64
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"m-1"}]}`))
	}))
	t.Cleanup(llm.Close)
	const stored = "127.0.0.1:3128" // url.Parse refuses it
	pid, err := s.m.pg.SaveProfile(&db.LLMProfile{Name: "leak-sweep", Format: "ollama", BaseURL: llm.URL, Proxy: stored, Model: "m-1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid) })

	var list struct {
		Profiles []map[string]any `json:"profiles"`
	}
	w := request("GET", "/api/llm/profiles", "")
	_ = json.Unmarshal(w.Body.Bytes(), &list)
	shown := "not listed"
	for _, p := range list.Profiles {
		if p["name"] == "leak-sweep" {
			shown, _ = p["proxy"].(string)
		}
	}
	if shown != "__masked__" {
		t.Errorf("unreadable profile proxy shown as %q", shown)
	}
	w = request("POST", "/api/llm/profiles", fmt.Sprintf(`{"id":%d,"name":"leak-sweep","format":"ollama","base_url":%q,"model":"m-2","proxy":%q}`, pid, llm.URL, shown))
	p, err := s.m.pg.ProfileByID(pid)
	if err != nil || p == nil {
		t.Fatal(err)
	}
	if p.Proxy != stored {
		t.Errorf("saving the form back changed the proxy to %q (%d %s)", p.Proxy, w.Code, w.Body.String())
	}
	for _, body := range []string{
		fmt.Sprintf(`{"provider":"ollama","base_url":%q,"profile_id":%d,"proxy":%q}`, llm.URL, pid, shown),
		fmt.Sprintf(`{"provider":"ollama","base_url":%q,"proxy":"ftp://proxy.example"}`, llm.URL),
	} {
		w = request("POST", "/api/llm/models", body)
		if !strings.Contains(w.Body.String(), `"ok":false`) {
			t.Errorf("model listing with an unusable proxy was not refused: %s", w.Body.String())
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("the endpoint was reached directly %d times", n)
	}
	// Allowed use: without a proxy the listing reaches the endpoint.
	w = request("POST", "/api/llm/models", fmt.Sprintf(`{"provider":"ollama","base_url":%q}`, llm.URL))
	if !strings.Contains(w.Body.String(), "m-1") {
		t.Errorf("direct listing: %s", w.Body.String())
	}
}

func TestUnreadableCurrentLLMProxyIsNotCleared(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	const stored = "proxy.internal:3128"
	s.cfgMu.Lock()
	prev := s.llmCfg.Proxy
	s.llmCfg.Proxy = stored
	s.cfgMu.Unlock()
	t.Cleanup(func() { s.cfgMu.Lock(); s.llmCfg.Proxy = prev; s.cfgMu.Unlock() })
	var out map[string]any
	_ = json.Unmarshal(request("GET", "/api/llm", "").Body.Bytes(), &out)
	body, _ := json.Marshal(map[string]any{"provider": "ollama", "model": "m", "proxy": out["proxy"]})
	w := request("POST", "/api/llm", string(body))
	s.cfgMu.Lock()
	got := s.llmCfg.Proxy
	s.cfgMu.Unlock()
	if w.Code != 400 || got != stored {
		t.Errorf("POST /api/llm with the shown proxy: %d, proxy now %q: %s", w.Code, got, w.Body.String())
	}
}

func TestLLMErrorsNeverReturnProxyUserinfo(t *testing.T) {
	_, _, request := trafficEvidenceServer(t)
	for _, proxy := range []string{
		"http://synthuser:1234/x@proxy.example",
		"synthuser:synthpw@proxy.example:3128",
		"ftp://synthuser:synthpw@proxy.example",
		"http://synthuser:synthpw@127.0.0.1:1",
	} {
		for _, path := range []string{"/api/llm/test", "/api/llm/models", "/api/llm"} {
			body := fmt.Sprintf(`{"provider":"openai","model":"m","api_key":"k","base_url":"http://llm.invalid/v1","proxy":%q}`, proxy)
			assertNoProxySentinel(t, path+" with "+proxy, request("POST", path, body).Body.String())
		}
	}
}

func TestReportExportScrubsEveryStoredProxySecret(t *testing.T) {
	e := newExportEnv(t, "rx_allproxy")
	x := e.buildSecretFixture()
	const (
		searchPw  = "synth-search-pw-0123"
		globalPw  = "synth-global-pw-4567"
		token     = "synth-token-only-89ab"
		tokenLLM  = "synth-llm-token-cdef"
		brokenPw  = "synth-broken-pw-2468"
		encodedPw = "synth%2Dencoded%2Dpw" // a non-canonical encoding, as stored
	)
	e.exec(`INSERT INTO settings(key,value) VALUES ('web_search_proxy',$1) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`,
		"http://searcher:"+searchPw+"@proxy.example:3128")
	e.exec(`INSERT INTO settings(key,value) VALUES ('global_proxy',$1) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`,
		(&url.URL{Scheme: "http", User: url.UserPassword("globaluser", globalPw), Host: "proxy.example:3128"}).String())
	e.exec(`UPDATE llm_profiles SET proxy=$1 WHERE name='synthetic'`, "http://"+tokenLLM+"@proxy.example:3128")
	e.exec(`INSERT INTO llm_profiles(name,format,model,proxy) VALUES ('tok','openai','m',$1)`, "http://"+token+":@proxy.example:3128")
	e.exec(`INSERT INTO llm_profiles(name,format,model,proxy) VALUES ('amb','openai','m',$1)`, "http://u:"+brokenPw+"/x@proxy.example")
	e.exec(`INSERT INTO llm_profiles(name,format,model,proxy) VALUES ('enc','openai','m',$1)`, "http://u:"+encodedPw+"@proxy.example")
	secrets := []string{searchPw, globalPw, token, tokenLLM, brokenPw, encodedPw}
	e.act(x.task, x.intent, "work#1", "tool_use", "Bash", "ap1", mustJSONObject(map[string]string{"command": "echo " + strings.Join(secrets, " ; echo ")}), false)
	for _, query := range []string{"activity=linked", "activity=full"} {
		assertAbsent(t, e.mustExport(x.taskID, query), "proxy secret "+query, secrets)
	}
}
