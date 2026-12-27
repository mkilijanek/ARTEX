package traffic

import (
	"bufio"
	"crypto/sha1" //nolint:gosec // RFC 6455 Sec-WebSocket-Accept is defined over SHA-1
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// wsHandshakeThroughProxy sends a WebSocket handshake with the extra header
// lines through an intercepted TLS tunnel of the recording proxy and returns
// the response status and the headers the target received.
func wsHandshakeThroughProxy(t *testing.T, extra string) (int, http.Header) {
	t.Helper()
	seen := make(chan http.Header, 1)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || !strings.EqualFold(r.Header.Get("Connection"), "Upgrade") {
			http.Error(w, "not a websocket handshake", http.StatusBadRequest)
			return
		}
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
			base64.StdEncoding.EncodeToString(sum[:]))
		_ = rw.Flush()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.Copy(io.Discard, conn)
	}))
	t.Cleanup(target.Close)
	tr, addr := startRecordingProxy(t)
	targetHost := strings.Replace(strings.TrimPrefix(target.URL, "https://"), "127.0.0.1", "localhost", 1)

	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetHost, targetHost)
	resp, err := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: resp=%v err=%v", resp, err)
	}
	tc := tls.Client(raw, &tls.Config{RootCAs: proxyCAPool(t, tr), ServerName: "localhost", NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(tc, "GET /ws HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: c3ludGhldGljLWtleS0xNg==\r\n%s\r\n",
		targetHost, extra)
	resp, err = http.ReadResponse(bufio.NewReader(tc), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("WebSocket handshake through the proxy: %v", err)
	}
	select {
	case h := <-seen:
		return resp.StatusCode, h
	case <-time.After(5 * time.Second):
		t.Fatal("target never saw the WebSocket handshake")
	}
	return 0, nil
}

// TestRecordingProxyWebSocketStripsConnectionNamedHeaders (review F2): a header
// named in a second Connection line of a WebSocket handshake is hop-by-hop and
// must not reach the target, while the handshake itself still succeeds.
func TestRecordingProxyWebSocketStripsConnectionNamedHeaders(t *testing.T) {
	status, h := wsHandshakeThroughProxy(t, "Connection: X-Hop\r\nX-Hop: v\r\nProxy-Authorization: "+synthProxyAuth+"\r\n")
	if status != http.StatusSwitchingProtocols {
		t.Fatalf("WebSocket handshake through the proxy: status %d, want 101", status)
	}
	if v := h.Values("X-Hop"); len(v) > 0 {
		t.Errorf("target saw the Connection-named X-Hop on the WebSocket handshake: %q", v)
	}
	if v := h.Values("Proxy-Authorization"); len(v) > 0 {
		t.Errorf("target saw Proxy-Authorization on the WebSocket handshake: %q", v)
	}
	if got := h.Get("Upgrade"); !strings.EqualFold(got, "websocket") {
		t.Errorf("target saw Upgrade %q, want websocket", got)
	}
	if got := h.Values("Connection"); len(got) != 1 || !strings.EqualFold(got[0], "Upgrade") {
		t.Errorf("target saw Connection %q, want exactly [Upgrade]", got)
	}
}

func TestStripForwardHeadersWebSocketConnectionNamed(t *testing.T) {
	h := http.Header{}
	h.Add("Connection", "Upgrade")
	h.Add("Connection", "X-Hop, connection, upgrade")
	h.Set("Upgrade", "websocket")
	h.Set("X-Hop", "v")
	h.Set("Sec-WebSocket-Key", "k")
	stripForwardHeaders(h)
	if h.Get("X-Hop") != "" {
		t.Errorf("Connection-named X-Hop kept on a WebSocket handshake: %v", h)
	}
	if got := h.Values("Connection"); len(got) != 1 || got[0] != "Upgrade" {
		t.Errorf("Connection = %q, want [Upgrade]", got)
	}
	if h.Get("Upgrade") != "websocket" || h.Get("Sec-WebSocket-Key") != "k" {
		t.Errorf("WebSocket handshake headers lost: %v", h)
	}
}

// TestStripForwardHeadersTETrailers (review F3) mirrors httputil.ReverseProxy:
// "TE: trailers" is forwarded as exactly that, any other TE is dropped.
func TestStripForwardHeadersTETrailers(t *testing.T) {
	for _, c := range []struct {
		te   []string
		want string
	}{
		{[]string{"trailers"}, "trailers"},
		{[]string{"gzip, Trailers"}, "trailers"},
		{[]string{"gzip", "trailers"}, "trailers"},
		{[]string{"gzip"}, ""},
		{[]string{"trailersx"}, ""},
		{nil, ""},
	} {
		for _, ws := range []bool{false, true} {
			h := http.Header{}
			if ws {
				h.Set("Connection", "Upgrade")
				h.Set("Upgrade", "websocket")
			}
			for _, v := range c.te {
				h.Add("Te", v)
			}
			stripForwardHeaders(h)
			got := h.Values("Te")
			if c.want == "" && len(got) != 0 || c.want != "" && (len(got) != 1 || got[0] != c.want) {
				t.Errorf("TE %q (websocket=%v): forwarded %q, want %q", c.te, ws, got, c.want)
			}
		}
	}
}

// TestRecordingProxyForwardsTETrailers (review F3) checks the wire on plain
// HTTP and inside an intercepted TLS tunnel: the target sees "TE: trailers"
// when the client offered it, and no TE when the client sent only "gzip".
func TestRecordingProxyForwardsTETrailers(t *testing.T) {
	var log headerLog
	plain := httptest.NewServer(http.HandlerFunc(log.handler))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(log.handler))
	defer secure.Close()
	tr, addr := startRecordingProxy(t)
	pu, err := url.Parse("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{
		Proxy:             http.ProxyURL(pu),
		TLSClientConfig:   &tls.Config{RootCAs: proxyCAPool(t, tr), MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}, Timeout: 10 * time.Second}
	base := map[string]string{
		"plain": plain.URL,
		"https": strings.Replace(secure.URL, "127.0.0.1", "localhost", 1),
	}
	for name, u := range base {
		for te, want := range map[string]string{"trailers": "trailers", "gzip": ""} {
			path := "/" + name + "-" + te
			req, err := http.NewRequest(http.MethodGet, u+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Te", te)
			req.Header.Set("Proxy-Authorization", synthProxyAuth)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s through the proxy: %v", path, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s through the proxy: status %d", path, resp.StatusCode)
			}
			h := log.get(t, path)
			got := h.Values("Te")
			if want == "" && len(got) != 0 || want != "" && (len(got) != 1 || got[0] != want) {
				t.Errorf("%s: target saw TE %q, want %q", path, got, want)
			}
			if v := h.Values("Proxy-Authorization"); len(v) > 0 {
				t.Errorf("%s: target saw Proxy-Authorization %q", path, v)
			}
		}
	}
}
