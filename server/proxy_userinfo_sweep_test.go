package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// GHSA-vh6w-8q8w-qc48 sibling paths: the LLM proxy (GET /api/llm, the LLM profiles) and the
// web-search proxy (GET /api/settings) are shown masked, the masked value sent back keeps the
// stored credentials, and the mask on another address is refused on every write and test path.

const sweepProxy = "http://sweepuser:sweeppw@proxy.sweep.example:3128"
const sweepMasked = "http://__masked__@proxy.sweep.example:3128"
const sweepElsewhere = "http://__masked__@other.sweep.example:3128"

func noSweepCreds(t *testing.T, what, body string) {
	t.Helper()
	if strings.Contains(body, "sweeppw") || strings.Contains(body, "sweepuser") {
		t.Errorf("%s returned the proxy credentials: %.300s", what, body)
	}
}

func TestLLMProxyMasked(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	s.cfgMu.Lock()
	prev := s.llmCfg.Proxy
	s.llmCfg.Proxy = sweepProxy
	s.cfgMu.Unlock()
	t.Cleanup(func() { s.cfgMu.Lock(); s.llmCfg.Proxy = prev; s.cfgMu.Unlock() })

	w := request("GET", "/api/llm", "")
	noSweepCreds(t, "GET /api/llm", w.Body.String())
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out["proxy"] != sweepMasked {
		t.Errorf("GET /api/llm proxy = %v, want %s", out["proxy"], sweepMasked)
	}
	// Writes and tests that receive the mask on another address refuse it before anything else.
	if w := request("POST", "/api/llm", `{"provider":"openai","model":"m","api_key":"k","proxy":"`+sweepElsewhere+`"}`); w.Code != 400 {
		t.Errorf("POST /api/llm with the mask elsewhere: %d %s", w.Code, w.Body.String())
	}
	for _, path := range []string{"/api/llm/test", "/api/llm/models"} {
		w := request("POST", path, `{"provider":"openai","model":"m","api_key":"k","proxy":"`+sweepElsewhere+`"}`)
		if !strings.Contains(w.Body.String(), "masked") {
			t.Errorf("POST %s with the mask elsewhere was not refused: %d %s", path, w.Code, w.Body.String())
		}
		noSweepCreds(t, "POST "+path, w.Body.String())
	}
	s.cfgMu.Lock()
	if s.llmCfg.Proxy != sweepProxy {
		t.Errorf("the LLM proxy changed: %q", s.llmCfg.Proxy)
	}
	s.cfgMu.Unlock()
}

func TestLLMProfileProxyMasked(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	pid, err := pg.SaveProfile(&db.LLMProfile{Name: "sweep-profile", Format: "openai", BaseURL: "https://llm.sweep.example/v1", Proxy: sweepProxy, Model: "m-1", APIKey: "k-1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid) })
	w := request("GET", "/api/llm/profiles", "")
	noSweepCreds(t, "GET /api/llm/profiles", w.Body.String())
	if !strings.Contains(w.Body.String(), sweepMasked) {
		t.Errorf("the profile list does not show the masked proxy: %.300s", w.Body.String())
	}
	save := func(proxy string) int {
		body := fmt.Sprintf(`{"id":%d,"name":"sweep-profile","format":"openai","base_url":"https://llm.sweep.example/v1","model":"m-1","proxy":%q}`, pid, proxy)
		return request("POST", "/api/llm/profiles", body).Code
	}
	stored := func() string {
		p, err := pg.ProfileByID(pid)
		if err != nil || p == nil {
			t.Fatal(err)
		}
		return p.Proxy
	}
	if code := save(sweepMasked); code != 200 || stored() != sweepProxy {
		t.Fatalf("saving the profile with the masked proxy: %d, stored %q", code, stored())
	}
	if code := save(sweepElsewhere); code != 400 || stored() != sweepProxy {
		t.Fatalf("the mask on another address: %d, stored %q", code, stored())
	}
	// Testing the stored profile from its form (masked proxy) uses the stored proxy; the mask
	// elsewhere is refused.
	w = request("POST", "/api/llm/test", fmt.Sprintf(`{"profile_id":%d,"proxy":%q}`, pid, sweepElsewhere))
	if !strings.Contains(w.Body.String(), "masked") {
		t.Errorf("profile test with the mask elsewhere: %d %s", w.Code, w.Body.String())
	}
	w = request("POST", "/api/llm/models", fmt.Sprintf(`{"provider":"openai","base_url":"https://llm.sweep.example/v1","profile_id":%d,"proxy":%q}`, pid, sweepElsewhere))
	if !strings.Contains(w.Body.String(), "masked") {
		t.Errorf("model listing with the mask elsewhere: %d %s", w.Code, w.Body.String())
	}
	// A new profile cannot take the mask: there is nothing stored to keep.
	if w := request("POST", "/api/llm/profiles", `{"name":"sweep-new","format":"openai","model":"m","api_key":"k","proxy":"`+sweepMasked+`"}`); w.Code != 400 {
		t.Errorf("new profile with a masked proxy: %d %s", w.Code, w.Body.String())
	}
}

func TestWebSearchProxyMasked(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	on, backend, _, _, prev := s.m.WebSearch()
	t.Cleanup(func() { _ = s.m.SetWebSearch(on, backend, nil, nil, &prev) })
	p := sweepProxy
	if err := s.m.SetWebSearch(on, backend, nil, nil, &p); err != nil {
		t.Fatal(err)
	}
	current := func() string { _, _, _, _, px := s.m.WebSearch(); return px }
	w := request("GET", "/api/settings", "")
	noSweepCreds(t, "GET /api/settings", w.Body.String())
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out["web_search_proxy"] != sweepMasked {
		t.Errorf("web_search_proxy = %v, want %s", out["web_search_proxy"], sweepMasked)
	}
	if w := request("PUT", "/api/settings", `{"web_search_proxy":"`+sweepMasked+`"}`); w.Code != 200 || current() != sweepProxy {
		t.Fatalf("masked round trip: %d, stored %q", w.Code, current())
	}
	if w := request("PUT", "/api/settings", `{"web_search_proxy":"`+sweepElsewhere+`"}`); w.Code != 400 || current() != sweepProxy {
		t.Fatalf("mask elsewhere: %d, stored %q", w.Code, current())
	}
	w = request("POST", "/api/settings/web-search/test", `{"web_search_proxy":"`+sweepElsewhere+`"}`)
	if !strings.Contains(w.Body.String(), "masked") {
		t.Errorf("web-search test with the mask elsewhere: %d %s", w.Code, w.Body.String())
	}
	noSweepCreds(t, "web-search test", w.Body.String())
	if w := request("PUT", "/api/settings", `{"web_search_proxy":"http://u2:p2@proxy.sweep.example:3128"}`); w.Code != 200 || current() != "http://u2:p2@proxy.sweep.example:3128" {
		t.Fatalf("new credentials: %d %q", w.Code, current())
	}
}
