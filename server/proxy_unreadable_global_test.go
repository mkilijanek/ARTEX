package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// GHSA-vh6w-8q8w-qc48: an unreadable stored global proxy is shown as a placeholder, and saving the
// form back keeps it instead of clearing it (traffic would then go direct).
func TestUnreadableGlobalProxySurvivesSettingsRoundTrip(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	set := func(v string) {
		s.m.mu.Lock()
		s.m.globalProxy = v
		s.m.mu.Unlock()
	}
	prev := s.m.GlobalProxy()
	t.Cleanup(func() { set(prev) })
	shown := func() string {
		w := request("GET", "/api/settings", "")
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if strings.Contains(w.Body.String(), "synthuser") {
			t.Errorf("GET /api/settings returned the userinfo")
		}
		v, _ := out["global_proxy"].(string)
		return v
	}
	for _, stored := range []string{"proxy.internal:3128", "http://synthuser:1234/x@proxy.example:3128"} {
		set(stored)
		if got := shown(); got != "__masked__" {
			t.Errorf("%q shown as %q", stored, got)
		}
		w := request("PUT", "/api/settings", `{"global_proxy":"`+shown()+`"}`)
		if w.Code != 200 || s.m.GlobalProxy() != stored {
			t.Errorf("round trip of %q: %d, stored %q", stored, w.Code, s.m.GlobalProxy())
		}
		if w := request("GET", "/api/traffic", ""); strings.Contains(w.Body.String(), "synthuser") {
			t.Errorf("GET /api/traffic returned the userinfo")
		}
	}
	set("")
	if w := request("PUT", "/api/settings", `{"global_proxy":"__masked__"}`); w.Code != 400 || s.m.GlobalProxy() != "" {
		t.Errorf("placeholder with nothing stored: %d, stored %q", w.Code, s.m.GlobalProxy())
	}
	// A new value that cannot be shown safely is not accepted.
	set("http://proxy.example:3128")
	if w := request("PUT", "/api/settings", `{"global_proxy":"http://synthuser:1234/x@proxy.example:3128"}`); w.Code != 400 || s.m.GlobalProxy() != "http://proxy.example:3128" {
		t.Errorf("ambiguous new value: %d, stored %q", w.Code, s.m.GlobalProxy())
	}
	// Allowed use: an explicit empty submit clears.
	if w := request("PUT", "/api/settings", `{"global_proxy":""}`); w.Code != 200 || s.m.GlobalProxy() != "" {
		t.Errorf("explicit clear: %d, stored %q", w.Code, s.m.GlobalProxy())
	}
}
