package server

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/artex/traffic"
)

// GHSA-mrm4-399q-c43x: the global egress proxy is read before the recorder
// starts, and a failed read stops startup instead of sending traffic direct.
func TestLoadGlobalProxy(t *testing.T) {
	cases := []struct {
		name  string
		v     string
		ok    bool
		err   error
		want  string
		fails bool
	}{
		{"not set", "", false, nil, "", false},
		{"set", "  http://proxy.invalid:3128 ", true, nil, "http://proxy.invalid:3128", false},
		{"cleared", "", true, nil, "", false},
		{"read error", "", false, errors.New("synthetic: connection reset"), "", true},
	}
	for _, c := range cases {
		got, err := loadGlobalProxy(func(key string) (string, bool, error) {
			if key != settingGlobalProxy {
				t.Fatalf("read %q, want %q", key, settingGlobalProxy)
			}
			return c.v, c.ok, c.err
		})
		if (err != nil) != c.fails || got != c.want {
			t.Errorf("%s: loadGlobalProxy = %q, %v; want %q, error=%v", c.name, got, err, c.want, c.fails)
		}
	}
}

// TestApplyRecorderUpstreamInvalidFailsClosed: an invalid saved proxy, applied
// before the recorder serves anything, makes it refuse requests rather than
// dial the target directly, and the log does not carry the saved value.
func TestApplyRecorderUpstreamInvalidFailsClosed(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "direct")
	}))
	defer target.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic"), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	logs := captureLog(t, func() { applyRecorderUpstream(tr, "ftp://user:SYNTH-PROXY-SECRET@proxy.invalid:21") })
	go func() { _ = tr.Start() }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("recorder did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	pu, _ := url.Parse("http://" + addr)
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
	if resp, err := c.Get(target.URL + "/x"); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("request succeeded through a recorder whose saved global proxy is invalid")
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("the target was dialed directly %d time(s)", hits.Load())
	}
	if !strings.Contains(logs, "global egress proxy is invalid") || strings.Contains(logs, "SYNTH-PROXY-SECRET") {
		t.Fatalf("log = %q", logs)
	}
}
