package server

import (
	"bytes"
	"encoding/json"
	"log"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// GHSA-vh6w-8q8w-qc48: who sees which proxy address on GET /api/traffic.
func TestTrafficStatusProxyByRole(t *testing.T) {
	s := trafficProxyServer(t)
	for _, c := range []struct {
		capture   bool
		role      string
		wantProxy string
		wantCreds bool
	}{
		{false, db.RoleAdmin, "http://proxy.canary.example:3128", true},
		{false, db.RoleAnalyst, "", false},
		{false, "", "", false},
		{false, "operator", "", false},
		{true, db.RoleAdmin, "http://127.0.0.1:18789", false},
		{true, db.RoleAnalyst, "http://127.0.0.1:18789", false},
	} {
		if err := s.m.SetTrafficEnabled(c.capture); err != nil {
			t.Fatal(err)
		}
		out, _ := trafficStatusAs(t, s, c.role)
		if got, _ := out["proxy"].(string); got != c.wantProxy {
			t.Errorf("capture=%v role=%q: proxy %q, want %q", c.capture, c.role, got, c.wantProxy)
		}
		if got, _ := out["proxy_has_credentials"].(bool); got != c.wantCreds {
			t.Errorf("capture=%v role=%q: proxy_has_credentials %v, want %v", c.capture, c.role, got, c.wantCreds)
		}
	}
	// A global proxy without credentials is shown to an administrator unchanged.
	if err := s.m.SetTrafficEnabled(false); err != nil {
		t.Fatal(err)
	}
	if err := s.m.SetGlobalProxy("socks5://proxy.canary.example:1080"); err != nil {
		t.Fatal(err)
	}
	out, _ := trafficStatusAs(t, s, db.RoleAdmin)
	if out["proxy"] != "socks5://proxy.canary.example:1080" || out["proxy_has_credentials"] != false {
		t.Errorf("credential-free proxy: %v / %v", out["proxy"], out["proxy_has_credentials"])
	}
}

// GHSA-vh6w: GET /api/settings shows the global proxy with masked credentials; PUT keeps the stored
// credentials when the masked value comes back, refuses the mask on another address, and never
// quotes a submitted URL in its error.
func TestSettingsGlobalProxyMasked(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	prev := s.m.GlobalProxy()
	t.Cleanup(func() { _ = s.m.SetGlobalProxy(prev) })
	if err := s.m.SetGlobalProxy(canaryProxy); err != nil {
		t.Fatal(err)
	}
	const masked = "http://__masked__@proxy.canary.example:3128"
	get := func() string {
		t.Helper()
		w := request("GET", "/api/settings", "")
		if w.Code != 200 {
			t.Fatalf("GET /api/settings: %d %s", w.Code, w.Body.String())
		}
		for _, secret := range []string{"canarypw", "canaryuser"} {
			if strings.Contains(w.Body.String(), secret) {
				t.Fatalf("GET /api/settings returned %q: %s", secret, w.Body.String())
			}
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		got, _ := out["global_proxy"].(string)
		return got
	}
	if got := get(); got != masked {
		t.Fatalf("global_proxy shown as %q, want %q", got, masked)
	}
	// The settings page saves what it showed: the credentials stay.
	if w := request("PUT", "/api/settings", `{"global_proxy":"`+masked+`"}`); w.Code != 200 {
		t.Fatalf("PUT masked: %d %s", w.Code, w.Body.String())
	}
	if s.m.GlobalProxy() != canaryProxy {
		t.Fatalf("stored proxy after a masked round trip: %q", s.m.GlobalProxy())
	}
	// The mask on another address is refused: the credentials never move to another host, and the
	// placeholder never becomes a credential.
	for _, body := range []string{
		`{"global_proxy":"http://__masked__@other.canary.example:3128"}`,
		`{"global_proxy":"socks5://__masked__@proxy.canary.example:3128"}`,
		`{"global_proxy":"http://__masked__:x@proxy.canary.example:3128"}`,
	} {
		if w := request("PUT", "/api/settings", body); w.Code != 400 {
			t.Errorf("%s: %d %s, want 400", body, w.Code, w.Body.String())
		}
		if s.m.GlobalProxy() != canaryProxy {
			t.Fatalf("%s changed the stored proxy to %q", body, s.m.GlobalProxy())
		}
	}
	// Invalid URLs with credentials: 400, and the body never quotes them.
	for _, raw := range []string{"http://canaryuser:canarypw@", "canaryuser:canarypw@proxy.canary.example:3128", "http://canaryuser:canarypw@[::1"} {
		w := request("PUT", "/api/settings", `{"global_proxy":"`+raw+`"}`)
		if w.Code != 400 || strings.Contains(w.Body.String(), "canarypw") || strings.Contains(w.Body.String(), "canaryuser") {
			t.Errorf("%q: %d %s", raw, w.Code, w.Body.String())
		}
	}
	// New credentials typed in are stored as given; clearing still works.
	if w := request("PUT", "/api/settings", `{"global_proxy":"http://u2:p2@proxy.canary.example:3128"}`); w.Code != 200 || s.m.GlobalProxy() != "http://u2:p2@proxy.canary.example:3128" {
		t.Fatalf("new credentials: %d %q", w.Code, s.m.GlobalProxy())
	}
	if w := request("PUT", "/api/settings", `{"global_proxy":""}`); w.Code != 200 || s.m.GlobalProxy() != "" || get() != "" {
		t.Fatalf("clear: %d %q", w.Code, s.m.GlobalProxy())
	}
	// A credential-free proxy is shown as stored.
	if w := request("PUT", "/api/settings", `{"global_proxy":"socks5://proxy.canary.example:1080"}`); w.Code != 200 || get() != "socks5://proxy.canary.example:1080" {
		t.Fatalf("credential-free proxy: %d %q", w.Code, get())
	}
}

// GHSA-vh6w: a stored global proxy that cannot be applied at start is logged without its URL.
func TestInvalidStoredGlobalProxyIsLoggedWithoutCredentials(t *testing.T) {
	m := egressManager(t)
	if err := m.pg.SetSetting(settingGlobalProxy, "http://canaryuser:canarypw@[::1"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.SetSetting(settingGlobalProxy, "") })
	prevLog := log.Writer()
	var buf bytes.Buffer
	var mu sync.Mutex
	log.SetOutput(writerFunc(func(p []byte) (int, error) { mu.Lock(); defer mu.Unlock(); return buf.Write(p) }))
	t.Cleanup(func() { log.SetOutput(prevLog) })
	m2, err := NewManager(t.TempDir(), "127.0.0.1:0", testDSN())
	if err != nil {
		t.Fatal(err)
	}
	m2.Close()
	mu.Lock()
	out := buf.String()
	mu.Unlock()
	if !strings.Contains(out, "[proxy]") || !strings.Contains(out, "invalid") {
		t.Fatalf("the invalid stored proxy was not reported: %s", out)
	}
	if strings.Contains(out, "canarypw") || strings.Contains(out, "canaryuser") {
		t.Fatalf("the log quotes the proxy credentials: %s", out)
	}
}
