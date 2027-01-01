package traffic

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// GHSA-q37j-63cc-cr7p: go-mitmproxy v1.9.2 dials one upstream connection per
// client connection, for the host of the first plain-HTTP request, and sends
// every later plain-HTTP request of that client connection over it. A
// keep-alive client shares one proxy connection across plain-HTTP hosts, so a
// request for host B, with B's Cookie and Authorization, went to host A.
// Loopback fixtures, synthetic markers only.
func TestPlainHTTPKeepAliveDoesNotCrossHosts(t *testing.T) {
	type seen struct{ path, cookie, auth string }
	var mu sync.Mutex
	got := map[string][]seen{}
	server := func(name string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			got[name] = append(got[name], seen{r.URL.Path, r.Header.Get("Cookie"), r.Header.Get("Authorization")})
			mu.Unlock()
			_, _ = io.WriteString(w, name)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	a, b := server("a"), server("b")
	tr, addr := startRecordingProxy(t)
	pu, _ := url.Parse("http://" + addr)
	tp := &http.Transport{Proxy: http.ProxyURL(pu), MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1}
	t.Cleanup(tp.CloseIdleConnections)
	c := &http.Client{Timeout: 15 * time.Second, Transport: tp}

	do := func(u string, hdr map[string]string) string {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return string(raw)
	}
	if out := do(a.URL+"/first", nil); out != "a" {
		t.Fatalf("first request answered %q, want a", out)
	}
	hdr := map[string]string{"Cookie": "session=SYNTH-B-MARKER", "Authorization": "Bearer SYNTH-B-TOKEN"}
	out := do(b.URL+"/second", hdr)
	// A third request back to a on the same proxy connection must reach a.
	if out3 := do(a.URL+"/third", nil); out3 != "a" {
		t.Errorf("third request answered %q, want a", out3)
	}

	// The request on the separate client is recorded like any other.
	if !waitRecorded(t, tr, b.URL+"/second") {
		t.Error("the request for host b was not recorded")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, r := range got["a"] {
		if r.path == "/second" || strings.Contains(r.cookie, "SYNTH-B") || strings.Contains(r.auth, "SYNTH-B") {
			t.Fatalf("host a received the request meant for host b: %+v", r)
		}
	}
	if out != "b" || len(got["b"]) != 1 || got["b"][0].cookie != hdr["Cookie"] || got["b"][0].auth != hdr["Authorization"] {
		t.Fatalf("second request answered %q; host b received %+v, want it once with its headers", out, got["b"])
	}
}

// TestOtherUpstream is the decision table: only a plain-HTTP request for
// another host:port than the connection's upstream takes the separate client.
func TestOtherUpstream(t *testing.T) {
	for _, c := range []struct {
		name, method, rawURL string
		upstream             string // ServerConn.Address; "" = none dialled yet
		tls                  bool
		want                 bool
	}{
		{"other host", http.MethodGet, "http://b.example/x", "a.example:80", false, true},
		{"other port", http.MethodGet, "http://a.example:8080/x", "a.example:80", false, true},
		{"other IPv6 host", http.MethodGet, "http://[::2]/x", "[::1]:80", false, true},
		{"sibling subdomain", http.MethodGet, "http://x.a.example/x", "a.example:80", false, true},
		{"same host, default port", http.MethodGet, "http://a.example/x", "a.example:80", false, false},
		{"same host, explicit port", http.MethodPost, "http://a.example:8080/x", "a.example:8080", false, false},
		{"same host, other case and trailing dot", http.MethodGet, "http://A.Example./x", "a.example:80", false, false},
		{"first request, nothing dialled", http.MethodGet, "http://b.example/x", "", false, false},
		{"inside a TLS tunnel", http.MethodGet, "https://b.example/x", "a.example:443", true, false},
		{"CONNECT", http.MethodConnect, "//b.example:443", "a.example:80", false, false},
	} {
		u, err := url.Parse(c.rawURL)
		if err != nil {
			t.Fatal(err)
		}
		cc := &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{Tls: c.tls}}
		if c.upstream != "" {
			cc.ServerConn = &mproxy.ServerConn{Address: c.upstream}
		}
		f := &mproxy.Flow{Request: &mproxy.Request{Method: c.method, URL: u, Header: http.Header{}}, ConnContext: cc}
		(&sink{t: &Traffic{}}).Requestheaders(f)
		if f.UseSeparateClient != c.want {
			t.Errorf("%s: UseSeparateClient = %v, want %v", c.name, f.UseSeparateClient, c.want)
		}
	}
	if otherUpstream(nil) || otherUpstream(&mproxy.Flow{}) {
		t.Error("incomplete flow must not take the separate client")
	}
}
