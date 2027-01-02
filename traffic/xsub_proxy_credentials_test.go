package traffic

// Cross-subsystem security contract (#842): recorder TLS x upstream proxy credentials.
//
// Depends on: CVE-2026-162809 / GHSA-6p7p-3gxm-pc52 (#868), branch fix/868-recorder-upstream-tls. Expected to FAIL on
// RC5 (e2534c20) for the recording proxy; the egress Forwarder already verifies and is the control.
//
// The contract: every panel component that forwards through the global https:// egress proxy (the recording proxy
// that records agent traffic, and the egress Forwarder) sends that proxy nothing (no CONNECT, no request, no
// Proxy-Authorization) unless its certificate verifies, on every path out (plain HTTP, intercepted HTTPS), and never
// falls back to a direct connection. The recorder's deliberate target-side TLS laxity must not extend to the proxy hop.
//
// Fixtures: an https proxy on loopback with httptest's certificate (not in the system roots), loopback targets,
// synthetic credentials.

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	xsubProxyUser = "xsub-proxy-user"
	xsubProxyPass = "xsub-proxy-pass-3a9d"
)

// xsubUntrustedProxy is an https:// forward proxy whose certificate no client trusts. It records every request that
// gets past the TLS handshake.
type xsubUntrustedProxy struct {
	srv   *httptest.Server
	mu    sync.Mutex
	reqs  []string
	auths []string
}

func newXSubUntrustedProxy(t *testing.T) *xsubUntrustedProxy {
	t.Helper()
	p := &xsubUntrustedProxy{}
	p.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.reqs = append(p.reqs, r.Method+" "+r.Host)
		if a := r.Header.Get("Proxy-Authorization"); a != "" {
			p.auths = append(p.auths, a)
		}
		p.mu.Unlock()
		http.Error(w, "xsub untrusted proxy", http.StatusBadGateway)
	}))
	p.srv.StartTLS()
	t.Cleanup(p.srv.Close)
	return p
}

func (p *xsubUntrustedProxy) url() string {
	u := &url.URL{Scheme: "https", Host: p.srv.Listener.Addr().String(), User: url.UserPassword(xsubProxyUser, xsubProxyPass)}
	return u.String()
}

func (p *xsubUntrustedProxy) assertUntouched(t *testing.T, where string) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.reqs) != 0 || len(p.auths) != 0 {
		t.Errorf("%s: the untrusted https upstream proxy received %d request(s) %q and %d Proxy-Authorization header(s); want none",
			where, len(p.reqs), p.reqs, len(p.auths))
	}
}

func xsubTargets(t *testing.T) (plain, secure *httptest.Server, hits *atomic.Int32) {
	t.Helper()
	hits = &atomic.Int32{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); _, _ = io.WriteString(w, "xsub target") })
	plain = httptest.NewServer(h)
	secure = httptest.NewTLSServer(h)
	t.Cleanup(func() { plain.Close(); secure.Close() })
	return plain, secure, hits
}

func xsubViaProxy(proxyAddr, target string) (int, error) {
	pu, _ := url.Parse("http://" + proxyAddr)
	c := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(pu), DisableKeepAlives: true,
		// The client trusts whatever the component presents for the target: only the proxy hop is under test.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test client, loopback target only
	}}
	resp, err := c.Get(target)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	return resp.StatusCode, nil
}

func TestXSubNoComponentSendsProxyCredentialsToAnUnverifiedProxy(t *testing.T) {
	plain, secure, hits := xsubTargets(t)
	targets := map[string]string{
		"plain http":       plain.URL + "/p",
		"intercepted tls":  strings.Replace(secure.URL, "127.0.0.1", "localhost", 1) + "/s",
		"tls (ip literal)": secure.URL + "/s",
	}

	t.Run("recording proxy", func(t *testing.T) {
		up := newXSubUntrustedProxy(t)
		tr, addr := startRecordingProxy(t)
		if err := tr.SetUpstreamProxy(up.url()); err != nil {
			t.Fatal(err)
		}
		for name, target := range targets {
			if code, err := xsubViaProxy(addr, target); err == nil && code == http.StatusOK {
				t.Errorf("%s: request succeeded through an unverified https upstream proxy", name)
			}
		}
		up.assertUntouched(t, "recording proxy")
	})

	t.Run("egress forwarder", func(t *testing.T) {
		up := newXSubUntrustedProxy(t)
		f, err := NewForwarder("127.0.0.1:0", func() string { return up.url() })
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Listen(); err != nil {
			t.Fatal(err)
		}
		go func() { _ = f.Serve() }()
		t.Cleanup(func() { _ = f.Close() })
		for name, target := range targets {
			if code, err := xsubViaProxy(f.Addr(), target); err == nil && code == http.StatusOK {
				t.Errorf("%s: request succeeded through an unverified https upstream proxy", name)
			}
		}
		up.assertUntouched(t, "egress forwarder")
	})

	if n := hits.Load(); n != 0 {
		t.Errorf("the targets received %d request(s): a component fell back to a direct connection", n)
	}
}
