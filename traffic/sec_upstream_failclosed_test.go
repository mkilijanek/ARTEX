package traffic

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// GHSA-mrm4-399q-c43x: a global egress proxy that is configured but cannot be
// applied must not leave the recorder dialing targets directly (which would
// disclose the real source address). Loopback fixtures only.
func TestInvalidUpstreamProxyFailsClosed(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "direct")
	}))
	defer target.Close()
	tr, addr := startRecordingProxy(t)
	pu, _ := url.Parse("http://" + addr)
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
	get := func() int {
		resp, err := c.Get(target.URL + "/x")
		if err != nil {
			return 0
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if err := tr.SetUpstreamProxy("ftp://synthetic.invalid:21"); err == nil {
		t.Fatal("an invalid upstream proxy was accepted")
	}
	if code := get(); code == http.StatusOK || hits.Load() != 0 {
		t.Fatalf("with an invalid global proxy the recorder dialed the target directly (status %d, hits %d)", code, hits.Load())
	}
	// Clearing the global proxy on purpose restores direct dialing.
	if err := tr.SetUpstreamProxy(""); err != nil {
		t.Fatal(err)
	}
	if code := get(); code != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("after clearing the proxy: status %d, hits %d", code, hits.Load())
	}
}

// TestInvalidUpstreamProxyFailsClosedEveryPath covers the intercepted and
// tunneled paths as well (#872's recorderTargets).
func TestInvalidUpstreamProxyFailsClosedEveryPath(t *testing.T) {
	targets := newRecorderTargets(t)
	tr, addr := startRecordingProxy(t)
	if err := tr.SetUpstreamProxy("ftp://synthetic.invalid:21"); err == nil {
		t.Fatal("an invalid upstream proxy was accepted")
	}
	for _, kind := range recorderKinds {
		if code, _, err := targets.do(t, tr, addr, kind); err == nil && code == http.StatusOK {
			t.Errorf("%s: request succeeded with an invalid global proxy", kind)
		}
	}
	if n := targets.hits(); n != 0 {
		t.Fatalf("targets were dialed directly %d time(s)", n)
	}
}
