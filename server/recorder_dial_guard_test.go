package server

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/traffic"
)

// EXTRA recorder-rebind (#842): before installRecorderDialCheck the recorder
// refuses every direct dial; after it, it applies the control-plane denylist,
// so ARTEX's own listener is refused while another local target is reached.
func TestRecorderDialGuardInstalledByTargetPolicy(t *testing.T) {
	var cpHits, labHits atomic.Int32
	cpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { cpHits.Add(1) }))
	defer cpSrv.Close()
	lab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		labHits.Add(1)
		_, _ = io.WriteString(w, "lab")
	}))
	defer lab.Close()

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
	tr.SetDialCheck(traffic.DenyAllDials) // as NewManager does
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
	status := func(u string) int {
		resp, err := c.Get(u)
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if code := status(lab.URL + "/before"); code == http.StatusOK || labHits.Load() != 0 {
		t.Fatalf("before the policy is registered a direct dial went through (status %d)", code)
	}

	// What registerTargetPolicy registers, without its other global hooks
	// (task scope loader, refusal recorder), which need a database.
	agent.SetTargetPolicy(nil, agent.ControlPlane{ListenAddr: cpSrv.Listener.Addr().String(), RecordingProxyAddr: addr, DBCaptured: true}, false)
	t.Cleanup(func() { agent.SetTargetPolicy(nil, agent.ControlPlane{}, false); agent.ResetRecorderDialCache() })
	installRecorderDialCheck(&Manager{traffic: tr})

	if code := status(cpSrv.URL + "/control-plane"); code == http.StatusOK || cpHits.Load() != 0 {
		t.Fatalf("the ARTEX listener was reached through the recorder (status %d, hits %d)", code, cpHits.Load())
	}
	if code := status(lab.URL + "/after"); code != http.StatusOK || labHits.Load() != 1 {
		t.Fatalf("a local lab target outside the denylist: status %d, hits %d", code, labHits.Load())
	}
}
