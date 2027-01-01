package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/db/dbtest"
	"github.com/mkilijanek/artex/traffic"
)

// An invalid or ambiguous stored global proxy (an older version, a restore) fails closed: nothing is
// dialled, neither the targets directly nor whatever url.Parse reads as the proxy's host.

// countingListener stands for the host an ambiguous value would be mis-read as.
func countingListener(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var n atomic.Int64
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			c.Close()
		}
	}()
	return l.Addr().String(), &n
}

func TestStartupWithABadStoredGlobalProxyFailsClosed(t *testing.T) {
	misread, dialled := countingListener(t)
	var direct atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		direct.Add(1)
		_, _ = w.Write([]byte("reached"))
	}))
	t.Cleanup(origin.Close)
	through := func(proxy string) (int, error) {
		pu, err := url.Parse(proxy)
		if err != nil || proxy == "" {
			pu = nil // what a client does with no usable proxy: it connects directly
		}
		c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
		resp, err := c.Get(origin.URL)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, nil
	}
	for i, row := range []struct {
		stored    string
		readFails bool // the value is fine, but reading it at startup fails
	}{
		{stored: "127.0.0.1:3128"}, // url.Parse refuses it
		{stored: "ftp://synthuser:synthpw@proxy.example"},
		{stored: "http://" + misread + "/synthpw@proxy.example"}, // url.Parse reads the userinfo as the host
		{stored: "http://synthuser:synthpw@" + misread, readFails: true},
	} {
		stored := row.stored
		tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), fmt.Sprintf("pfc%d", i))
		pg, err := db.Open(tmp.DSN)
		if err != nil {
			t.Fatal(err)
		}
		if err := pg.SetSetting(settingGlobalProxy, stored); err != nil {
			t.Fatal(err)
		}
		pg.Close()

		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		l.Close()
		read := readGlobalProxySetting
		if row.readFails {
			readGlobalProxySetting = func(*db.DB) (string, bool, error) { return "", false, errors.New("injected read failure") }
			t.Cleanup(func() { readGlobalProxySetting = read })
		}
		m, err := NewManager(t.TempDir(), addr, tmp.DSN) // the server starts
		readGlobalProxySetting = read
		if err != nil {
			t.Fatalf("%q: %v", stored, err)
		}
		t.Cleanup(func() { m.Close() })
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if c, err := net.Dial("tcp", addr); err == nil {
				c.Close()
				break
			}
			if time.Now().After(end) {
				t.Fatal("the recording proxy did not start")
			}
		}
		// The server later installs its own dial check; without the start-up one the refusal
		// below is the proxy's alone.
		m.traffic.SetDialCheck(nil)
		// Capture on: the recorder refuses.
		if code, err := through("http://" + addr); err == nil && code == http.StatusOK {
			t.Errorf("%q: a captured request succeeded", stored)
		}
		// Capture off: what WebFetch and custom tools are given is not usable, and not "direct".
		if got := m.ProxyAddr(); got == "" || got == stored {
			t.Errorf("%q: ProxyAddr = %q", stored, got)
		} else if code, err := through(got); err == nil && code == http.StatusOK {
			t.Errorf("%q: a request through ProxyAddr succeeded", stored)
		}
		s := &Server{m: m}
		if tr, _, _ := s.httpProxyTransport(httpExec{UseRecordingProxy: true}); tr == nil {
			t.Errorf("%q: a custom tool would connect directly", stored)
		}
		// Tools: the forwarder refuses.
		if err := m.StartEgressForwarder("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if code, err := through(m.ToolProxyAddr()); err == nil && code == http.StatusOK {
			t.Errorf("%q: a tool request succeeded", stored)
		}
		if direct.Load() != 0 || dialled.Load() != 0 {
			t.Fatalf("%q: %d direct connections, %d to the misread host", stored, direct.Load(), dialled.Load())
		}
		if m.GlobalProxyError() == "" {
			t.Errorf("%q: no visible error", stored)
		}
		if kept, _, err := m.pg.GetSetting(settingGlobalProxy); err != nil || kept != stored {
			t.Errorf("the stored value changed to %q (%v)", kept, err)
		}
		if !row.readFails {
			if m.GlobalProxy() != stored {
				t.Errorf("the loaded value changed to %q", m.GlobalProxy())
			}
			continue
		}
		unreadSettingRoundTrip(t, m, tmp.DSN, stored)
	}
}

// unreadSettingRoundTrip: saving the settings form back after a failed read must not overwrite the
// stored proxy; a new value, or a restart that reads it, ends the refusal.
func unreadSettingRoundTrip(t *testing.T, m *Manager, dsn, stored string) {
	t.Helper()
	request := settingsRequester(t, m)
	var shown struct {
		Proxy string `json:"global_proxy"`
		Error string `json:"global_proxy_error"`
	}
	_ = json.Unmarshal(request("GET", "/api/settings", "").Body.Bytes(), &shown)
	if shown.Proxy != "__masked__" || shown.Error != traffic.ErrUnusableUpstream.Error() {
		t.Errorf("settings show %q, error %q", shown.Proxy, shown.Error)
	}
	row := func() string {
		v, _, err := m.pg.GetSetting(settingGlobalProxy)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if w := request("PUT", "/api/settings", `{"global_proxy":"__masked__"}`); w.Code != 200 || row() != stored || m.GlobalProxyError() == "" {
		t.Errorf("saving the form back: %d, stored %q", w.Code, row())
	}
	// A restart that can read the setting uses it.
	again, err := NewManager(t.TempDir(), "", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if again.GlobalProxy() != stored || again.GlobalProxyError() != "" {
		t.Errorf("after a restart: error %q", again.GlobalProxyError())
	}
	const fresh = "http://proxy.example:3128"
	if w := request("PUT", "/api/settings", `{"global_proxy":"`+fresh+`"}`); w.Code != 200 || row() != fresh || m.GlobalProxyError() != "" {
		t.Errorf("entering a new value: %d, stored %q", w.Code, row())
	}
}

func TestBadGlobalProxyIsVisibleAndCanBeFixed(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	prev := s.m.GlobalProxy()
	t.Cleanup(func() { _ = s.m.SetGlobalProxy(prev) })
	shown := func() string {
		var out map[string]any
		w := request("GET", "/api/settings", "")
		if strings.Contains(w.Body.String(), "synthpw") {
			t.Errorf("settings returned the password")
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		v, _ := out["global_proxy_error"].(string)
		return v
	}
	s.m.mu.Lock()
	s.m.globalProxy = "ftp://synthuser:synthpw@proxy.example"
	s.m.mu.Unlock()
	if shown() == "" {
		t.Error("an unusable stored proxy is not reported")
	}
	if w := request("PUT", "/api/settings", `{"global_proxy":"http://proxy.example:3128"}`); w.Code != 200 || shown() != "" {
		t.Errorf("fixing it: %d %q", w.Code, shown())
	}
	if w := request("PUT", "/api/settings", `{"global_proxy":""}`); w.Code != 200 || shown() != "" || s.m.ProxyAddr() != "" {
		t.Errorf("an explicit clear: %d %q", w.Code, shown())
	}
}

func TestLLMProfileSaveRefusesAnAmbiguousProxy(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	s.cfgMu.Lock()
	prevLLM := s.llmCfg.Proxy
	s.llmCfg.Proxy = "" // the test database is shared: start from no stored proxy
	s.cfgMu.Unlock()
	t.Cleanup(func() { s.cfgMu.Lock(); s.llmCfg.Proxy = prevLLM; s.cfgMu.Unlock() })
	const good = "http://proxy.example:3128"
	pid, err := s.m.pg.SaveProfile(&db.LLMProfile{Name: "failclosed", Format: "ollama", Proxy: good, Model: "m"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1 OR name LIKE 'failclosed%'`, pid)
	})
	stored := func() string {
		p, err := s.m.pg.ProfileByID(pid)
		if err != nil || p == nil {
			t.Fatal(err)
		}
		return p.Proxy
	}
	for _, bad := range []string{"http://synthuser:1234/x@proxy.example", "proxy.example:3128", "ftp://proxy.example", "http://proxy.example/p"} {
		w := request("POST", "/api/llm/profiles", fmt.Sprintf(`{"id":%d,"name":"failclosed","format":"ollama","model":"m","proxy":%q}`, pid, bad))
		if w.Code != 400 || stored() != good || strings.Contains(w.Body.String(), "synthuser") {
			t.Errorf("saving %q: %d, stored %q", bad, w.Code, stored())
		}
		if w := request("POST", "/api/llm/profiles", fmt.Sprintf(`{"name":"failclosed-new","format":"ollama","model":"m","proxy":%q}`, bad)); w.Code != 400 {
			t.Errorf("new profile with %q: %d", bad, w.Code)
		}
		if w := request("POST", "/api/llm", fmt.Sprintf(`{"provider":"ollama","model":"m","proxy":%q}`, bad)); w.Code != 400 {
			t.Errorf("POST /api/llm with %q: %d", bad, w.Code)
		}
	}
	// A value stored before is never changed by saving its form back: the LLM endpoint guard
	// (GHSA-pm4x) refuses the save until the proxy is corrected. A good value is then saved.
	if _, err := s.m.pg.Exec(`UPDATE llm_profiles SET proxy='proxy.internal:3128' WHERE id=$1`, pid); err != nil {
		t.Fatal(err)
	}
	var list struct {
		Profiles []map[string]any `json:"profiles"`
	}
	_ = json.Unmarshal(request("GET", "/api/llm/profiles", "").Body.Bytes(), &list)
	for _, p := range list.Profiles {
		if p["name"] == "failclosed" {
			w := request("POST", "/api/llm/profiles", fmt.Sprintf(`{"id":%d,"name":"failclosed","format":"ollama","model":"m2","proxy":%q}`, pid, p["proxy"]))
			if w.Code != 400 || stored() != "proxy.internal:3128" {
				t.Errorf("saving the form back: %d, stored %q", w.Code, stored())
			}
		}
	}
	if w := request("POST", "/api/llm/profiles", fmt.Sprintf(`{"id":%d,"name":"failclosed","format":"ollama","model":"m","proxy":%q}`, pid, good)); w.Code != 200 || stored() != good {
		t.Errorf("a good value: %d, stored %q", w.Code, stored())
	}
}

// settingsRequester serves m and sends requests as its administrator.
func settingsRequester(t *testing.T, m *Manager) func(method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.archiveWG.Wait()
	<-s.side.done
	s.startWG.Wait()
	if err := seedTestAdmin(m.pg); err != nil {
		t.Fatal(err)
	}
	token, err := signAdminJWT(s)
	if err != nil {
		t.Fatal(err)
	}
	return func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
}

// A failed read of the web search proxy is not "unset" either: search would go out directly.
func TestStartupWithAnUnreadableWebSearchProxyFailsClosed(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "pfcws")
	pg, err := db.Open(tmp.DSN)
	if err != nil {
		t.Fatal(err)
	}
	const stored = "http://synthuser:synthpw@127.0.0.1:9"
	for k, v := range map[string]string{settingWebSearchProxy: stored, settingWebSearchBackend: "brave-free", settingBraveKey: "synthkey"} {
		if err := pg.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := pg.SetBool(settingWebSearchOn, true); err != nil {
		t.Fatal(err)
	}
	pg.Close()

	read := readWebSearchProxySetting
	t.Cleanup(func() { readWebSearchProxySetting = read })
	readWebSearchProxySetting = func(*db.DB) (string, bool, error) { return "", false, errors.New("injected read failure") }
	m, err := NewManager(t.TempDir(), "", tmp.DSN) // the server starts
	readWebSearchProxySetting = read
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if o := m.WebSearchOpts(); o.Enabled {
		t.Errorf("web search is enabled with proxy %q", o.Proxy)
	}
	row := func() string {
		v, _, err := m.pg.GetSetting(settingWebSearchProxy)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	request := settingsRequester(t, m)
	var shown struct {
		Proxy string `json:"web_search_proxy"`
		Error string `json:"web_search_proxy_error"`
	}
	_ = json.Unmarshal(request("GET", "/api/settings", "").Body.Bytes(), &shown)
	if shown.Proxy != "__masked__" || shown.Error == "" {
		t.Errorf("settings show %q, error %q", shown.Proxy, shown.Error)
	}
	if w := request("PUT", "/api/settings", `{"web_search_proxy":"__masked__"}`); w.Code != 200 || row() != stored || m.WebSearchOpts().Enabled {
		t.Errorf("saving the form back: %d, stored %q", w.Code, row())
	}
	w := request("POST", "/api/settings/web-search/test", `{"web_search_backend":"brave-free","web_search_proxy":"__masked__"}`)
	if !strings.Contains(w.Body.String(), wsCodeInvalidProxy) {
		t.Errorf("testing the form as shown: %d %s", w.Code, w.Body.String())
	}
	// A restart that can read the setting uses it.
	again, err := NewManager(t.TempDir(), "", tmp.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if o := again.WebSearchOpts(); !o.Enabled || o.Proxy != stored {
		t.Errorf("after a restart: enabled %v, proxy %q", o.Enabled, o.Proxy)
	}
	const fresh = "http://proxy.example:3128"
	if w := request("PUT", "/api/settings", `{"web_search_proxy":"`+fresh+`"}`); w.Code != 200 || row() != fresh {
		t.Errorf("entering a new value: %d, stored %q", w.Code, row())
	}
	if o := m.WebSearchOpts(); !o.Enabled || o.Proxy != fresh {
		t.Errorf("a new value: enabled %v, proxy %q", o.Enabled, o.Proxy)
	}
	// An explicit clear is the one way to a direct connection.
	if w := request("PUT", "/api/settings", `{"web_search_proxy":""}`); w.Code != 200 || row() != "" || !m.WebSearchOpts().Enabled {
		t.Errorf("an explicit clear: %d, stored %q", w.Code, row())
	}
}

// The recording proxy must not listen before the stored global proxy is applied: a request served
// in that window would leave directly.
func TestRecorderListensOnlyAfterTheGlobalProxyIsApplied(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "pfcwin")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	read := readGlobalProxySetting
	t.Cleanup(func() { readGlobalProxySetting = read })
	var listened atomic.Bool
	readGlobalProxySetting = func(*db.DB) (string, bool, error) {
		for end := time.Now().Add(500 * time.Millisecond); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if c, err := net.Dial("tcp", addr); err == nil {
				c.Close()
				listened.Store(true)
			}
		}
		return "ftp://proxy.example", true, nil
	}
	m, err := NewManager(t.TempDir(), addr, tmp.DSN)
	readGlobalProxySetting = read
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if listened.Load() {
		t.Error("the recording proxy listened while the global proxy was still being read")
	}
}
