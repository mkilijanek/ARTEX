package server

import (
	"encoding/json"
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
	for i, stored := range []string{
		"127.0.0.1:3128", // url.Parse refuses it
		"ftp://synthuser:synthpw@proxy.example",
		"http://" + misread + "/synthpw@proxy.example", // url.Parse reads the userinfo as the host
	} {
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
		m, err := NewManager(t.TempDir(), addr, tmp.DSN) // the server starts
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
		if m.GlobalProxy() != stored {
			t.Errorf("the stored value changed to %q", m.GlobalProxy())
		}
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
