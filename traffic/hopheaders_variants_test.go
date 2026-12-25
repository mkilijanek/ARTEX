package traffic

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// wireLog records every header and trailer value a synthetic target received,
// keyed by path, so a test can look for the credential anywhere in them.
type wireLog struct {
	mu   sync.Mutex
	seen map[string]string
	h2   map[string]bool
}

func (l *wireLog) handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body) // trailers are only populated after the body
	var b strings.Builder
	for k, vs := range r.Header {
		for _, v := range vs {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	for k, vs := range r.Trailer {
		for _, v := range vs {
			fmt.Fprintf(&b, "trailer %s: %s\n", k, v)
		}
	}
	fmt.Fprintf(&b, "body: %s\n", body)
	l.mu.Lock()
	if l.seen == nil {
		l.seen, l.h2 = map[string]string{}, map[string]bool{}
	}
	l.seen[r.URL.Path] = b.String()
	l.h2[r.URL.Path] = r.ProtoMajor == 2
	l.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, "ok")
}

func (l *wireLog) get(path string) (string, bool, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	s, ok := l.seen[path]
	return s, l.h2[path], ok
}

// TestRecordingProxyStripsProxyCredentialsHTTP2 covers intercepted HTTPS where
// the client negotiates h2 with the proxy and the proxy speaks h2 upstream.
// Proxy-Authorization is not a connection-specific header in HTTP/2, so h2
// carries it; the addon hook must still drop it, duplicated values included.
func TestRecordingProxyStripsProxyCredentialsHTTP2(t *testing.T) {
	var log wireLog
	target := httptest.NewUnstartedServer(http.HandlerFunc(log.handler))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	tr, addr := startRecordingProxy(t)
	base := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)

	pu, err := url.Parse("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{
		Proxy:             http.ProxyURL(pu),
		TLSClientConfig:   &tls.Config{RootCAs: proxyCAPool(t, tr), MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
	}, Timeout: 10 * time.Second}
	defer client.CloseIdleConnections()
	req, err := http.NewRequest(http.MethodGet, base+"/h2", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer synthetic-end-to-end-token")
	req.Header.Add("Proxy-Authorization", synthProxyAuth)
	req.Header.Add("Proxy-Authorization", "Bearer "+synthProxyCred)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("h2 through the proxy: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("h2 through the proxy: status %d", resp.StatusCode)
	}
	if resp.ProtoMajor != 2 {
		t.Fatalf("client and proxy did not negotiate h2 (got %s); the test would not cover h2", resp.Proto)
	}
	seen, upstreamH2, ok := log.get("/h2")
	if !ok {
		t.Fatal("target never received /h2")
	}
	if !upstreamH2 {
		t.Errorf("proxy did not speak h2 to the target")
	}
	if strings.Contains(seen, synthProxyCred) || strings.Contains(strings.ToLower(seen), "proxy-authorization") {
		t.Errorf("target saw the proxy credential over h2:\n%s", seen)
	}
	if !strings.Contains(seen, "Bearer synthetic-end-to-end-token") {
		t.Errorf("target lost the end-to-end Authorization over h2:\n%s", seen)
	}
	heads := storedReqHeads(t, tr)
	if len(heads) != 1 {
		t.Fatalf("recorded %d exchanges, want 1", len(heads))
	}
	var ids []string
	for id, head := range heads {
		ids = append(ids, id)
		assertHeadClean(t, "req_head "+id, head)
	}
	assertExportsClean(t, tr, "localhost", ids)
}

// TestRecordingProxyRawHeaderVariants sends hand-written plain-HTTP requests to
// the proxy so header spelling is not normalized by a Go client first: casing,
// duplicates, Connection nominating the credential, a plain-HTTP WebSocket
// handshake (the WS exception on the attack path), an obs-fold continuation, a
// space before the colon, and a chunked body whose trailer repeats the
// credential. Whatever the proxy answers, the target and the store must never
// see the credential.
func TestRecordingProxyRawHeaderVariants(t *testing.T) {
	var log wireLog
	target := httptest.NewServer(http.HandlerFunc(log.handler))
	defer target.Close()
	tr, addr := startRecordingProxy(t)
	host := strings.TrimPrefix(target.URL, "http://")

	variants := []struct{ path, headers, body string }{
		{"/lower-dup", "proxy-authorization: " + synthProxyAuth + "\r\nPROXY-AUTHORIZATION: Bearer " + synthProxyCred + "\r\n", ""},
		{"/conn-nominated", "Connection: proxy-authorization, keep-alive\r\nProxy-Authorization: " + synthProxyAuth + "\r\n", ""},
		{"/ws-plain", "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: c3ludGhldGljLWtleS0xNg==\r\nProxy-Authorization: " + synthProxyAuth + "\r\n", ""},
		{"/ws-plain-two-conn", "Connection: Upgrade\r\nConnection: X-Smuggle\r\nUpgrade: websocket\r\nProxy-Authorization: " + synthProxyAuth + "\r\n", ""},
		{"/obs-fold", "Proxy-Authorization: Basic\r\n " + synthProxyCred + "\r\n", ""},
		{"/space-colon", "Proxy-Authorization : " + synthProxyAuth + "\r\n", ""},
		{"/chunked-trailer", "Proxy-Authorization: " + synthProxyAuth + "\r\nTransfer-Encoding: chunked\r\nTrailer: Proxy-Authorization\r\nTe: trailers\r\n",
			"5\r\nhello\r\n0\r\nProxy-Authorization: " + synthProxyAuth + "\r\n\r\n"},
	}
	status := map[string]int{}
	for _, v := range variants {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "%s http://%s%s HTTP/1.1\r\nHost: %s\r\n%s\r\n%s",
			map[bool]string{true: "POST", false: "GET"}[v.body != ""], host, v.path, host, v.headers, v.body)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err == nil {
			status[v.path] = resp.StatusCode
			resp.Body.Close()
		}
		c.Close()
	}
	t.Logf("proxy status per variant: %v", status)

	for _, v := range variants {
		seen, _, ok := log.get(v.path)
		if !ok {
			continue // rejected by the proxy: nothing reached the target
		}
		if strings.Contains(seen, synthProxyCred) || strings.Contains(strings.ToLower(seen), "proxy-authorization") {
			t.Errorf("%s: target saw the proxy credential:\n%s", v.path, seen)
		}
		if v.path == "/chunked-trailer" && !strings.Contains(seen, "body: hello") {
			t.Errorf("%s: chunked body did not arrive intact:\n%s", v.path, seen)
		}
	}
	for _, p := range []string{"/lower-dup", "/conn-nominated", "/chunked-trailer"} {
		if _, _, ok := log.get(p); !ok {
			t.Errorf("%s: never reached the target (status %d); a legitimate request was lost", p, status[p])
		}
	}
	var ids []string
	for id, head := range storedReqHeads(t, tr) {
		ids = append(ids, id)
		assertHeadClean(t, "req_head "+id, head)
	}
	if len(ids) == 0 {
		t.Fatal("nothing was recorded")
	}
	assertExportsClean(t, tr, "127.0.0.1", ids)
}
