package traffic

import (
	"bufio"
	"context"
	"crypto/sha1" //nolint:gosec // RFC 6455 Sec-WebSocket-Accept is defined over SHA-1
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/httphead"
)

// Synthetic credential only: base64("synth:secret").
const (
	synthProxyUser = "synth"
	synthProxyPass = "secret"
	synthProxyCred = "c3ludGg6c2VjcmV0"
	synthProxyAuth = "Basic " + synthProxyCred
)

// startRecordingProxy runs the real recording proxy on a free loopback port and
// returns it with its address.
func startRecordingProxy(t *testing.T) (*Traffic, string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = tr.Start() }()
	t.Cleanup(func() { tr.Close() })
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			return tr, addr
		}
		if time.Now().After(deadline) {
			t.Fatalf("recording proxy did not start on %s: %v", addr, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// proxyCAPool trusts the recording proxy's own (per-test) MITM CA, so the
// client verifies the certificate the proxy presents for the target.
func proxyCAPool(t *testing.T, tr *Traffic) *x509.CertPool {
	t.Helper()
	pem, err := os.ReadFile(tr.CACertPath())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("recording proxy CA certificate did not parse")
	}
	return pool
}

// headerLog collects the request headers a synthetic target received.
type headerLog struct {
	mu   sync.Mutex
	seen map[string]http.Header
}

func (l *headerLog) handler(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	if l.seen == nil {
		l.seen = map[string]http.Header{}
	}
	l.seen[r.URL.Path] = r.Header.Clone()
	l.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, "ok")
}

func (l *headerLog) get(t *testing.T, path string) http.Header {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	h, ok := l.seen[path]
	if !ok {
		t.Fatalf("target never received %s", path)
	}
	return h
}

// assertNoHopHeaders fails if h still carries a proxy credential or any
// hop-by-hop header the client sent.
func assertNoHopHeaders(t *testing.T, where string, h http.Header) {
	t.Helper()
	for _, k := range []string{"Proxy-Authorization", "Proxy-Connection", "Proxy-Authenticate", "Keep-Alive", "X-Hop"} {
		if v := h.Values(k); len(v) > 0 {
			t.Errorf("%s: %s reached it: %q", where, k, v)
		}
	}
	for _, v := range h.Values("Connection") {
		if strings.Contains(strings.ToLower(v), "x-hop") {
			t.Errorf("%s: Connection still names X-Hop: %q", where, v)
		}
	}
}

// assertEndToEndHeaders checks the end-to-end headers the client set arrived
// unchanged.
func assertEndToEndHeaders(t *testing.T, where string, h http.Header) {
	t.Helper()
	for k, want := range map[string]string{
		"Authorization": "Bearer synthetic-end-to-end-token",
		"Cookie":        "session=synthetic-cookie",
		"X-Custom":      "synthetic-custom",
	} {
		if got := h.Get(k); got != want {
			t.Errorf("%s: %s = %q, want %q", where, k, got, want)
		}
	}
}

func setEndToEndAndHopHeaders(h http.Header) {
	h.Set("Authorization", "Bearer synthetic-end-to-end-token")
	h.Set("Cookie", "session=synthetic-cookie")
	h.Set("X-Custom", "synthetic-custom")
	h.Set("Proxy-Connection", "keep-alive")
	h.Set("Keep-Alive", "timeout=5")
	h.Set("Connection", "X-Hop")
	h.Set("X-Hop", "synthetic-hop-value")
}

func storedReqHeads(t *testing.T, tr *Traffic) map[string]string {
	t.Helper()
	rows, err := tr.DB().Query(`SELECT e.id,b.req_head FROM exchanges e JOIN exchange_bodies b ON b.id=e.id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, head string
		if err := rows.Scan(&id, &head); err != nil {
			t.Fatal(err)
		}
		out[id] = head
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// assertHeadClean fails if a stored or served head still carries proxy
// authentication material. Under the evidence policy (B1, #656) the other
// hop-by-hop headers are evidence and may stay; see assertHopEvidenceKept.
func assertHeadClean(t *testing.T, where, head string) {
	t.Helper()
	if strings.Contains(head, synthProxyCred) {
		t.Errorf("%s contains the synthetic proxy credential", where)
	}
	// A header value may name Proxy-Authorization (Connection, Trailer) and is
	// evidence; a line carrying the header itself is not.
	for _, line := range strings.FieldsFunc(head, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if name, _, ok := strings.Cut(line, ":"); ok && httphead.IsEvidenceRemoved(name) {
			t.Errorf("%s still has a %s line", where, strings.TrimSpace(name))
		}
	}
}

// assertHopEvidenceKept checks that a stored head kept the hop-by-hop headers
// setEndToEndAndHopHeaders set, and the end-to-end header Connection names:
// evidence is the observed request, not the forwarded one.
func assertHopEvidenceKept(t *testing.T, where, head string) {
	t.Helper()
	h := headLinesToHeader(head)
	for k, want := range map[string]string{
		"Proxy-Connection": "keep-alive",
		"Keep-Alive":       "timeout=5",
		"Connection":       "X-Hop",
		"X-Hop":            "synthetic-hop-value",
	} {
		if got := h.Get(k); got != want {
			t.Errorf("%s: evidence header %s = %q, want %q", where, k, got, want)
		}
	}
}

// assertExportsClean checks every read path that hands a stored request head
// on: the full-text index, Get (the traffic UI), ReadEvidence (finding evidence
// and its export) and ExportHosts (the traffic archive).
func assertExportsClean(t *testing.T, tr *Traffic, host string, ids []string) {
	t.Helper()
	if tr.fts {
		rows, err := tr.query("", "", synthProxyCred, 0, 10)
		if err != nil {
			t.Fatalf("full-text search: %v", err)
		}
		if len(rows) != 0 {
			t.Errorf("full-text search for the proxy credential hit %d rows, want 0", len(rows))
		}
	}
	for _, id := range ids {
		req, _, err := tr.Get(id)
		if err != nil {
			t.Fatalf("Get(%s): %v", id, err)
		}
		assertHeadClean(t, "Get "+id, req)
	}
	err := tr.ReadEvidence(context.Background(), ids, func(e EvidenceExchange) error {
		assertHeadClean(t, "evidence "+e.ID, e.ReqHead)
		return nil
	})
	if err != nil {
		t.Fatalf("ReadEvidence: %v", err)
	}
	dir := t.TempDir()
	if _, err := tr.ExportHosts([]string{host}, dir); err != nil {
		t.Fatalf("ExportHosts: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), synthProxyCred) {
		t.Errorf("traffic archive export contains the proxy credential")
	}
}

// TestRecordingProxyStripsProxyCredentialsPlainHTTP covers #656 on the plain-HTTP
// path, where the client's Proxy-Authorization rides on the forwarded request
// itself: once from proxy URL userinfo, once as an explicit header.
func TestRecordingProxyStripsProxyCredentialsPlainHTTP(t *testing.T) {
	var log headerLog
	target := httptest.NewServer(http.HandlerFunc(log.handler))
	defer target.Close()
	tr, addr := startRecordingProxy(t)

	send := func(proxyURL, path string, explicit bool) {
		t.Helper()
		pu, err := url.Parse(proxyURL)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}, Timeout: 10 * time.Second}
		req, err := http.NewRequest(http.MethodGet, target.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		setEndToEndAndHopHeaders(req.Header)
		if explicit {
			req.Header.Set("Proxy-Authorization", synthProxyAuth)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s through the proxy: %v", path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s through the proxy: status %d", path, resp.StatusCode)
		}
	}
	send("http://"+synthProxyUser+":"+synthProxyPass+"@"+addr, "/userinfo", false)
	send("http://"+addr, "/explicit", true)

	for _, path := range []string{"/userinfo", "/explicit"} {
		h := log.get(t, path)
		assertNoHopHeaders(t, "target "+path, h)
		assertEndToEndHeaders(t, "target "+path, h)
	}

	heads := storedReqHeads(t, tr)
	if len(heads) != 2 {
		t.Fatalf("recorded %d exchanges, want 2", len(heads))
	}
	var ids []string
	for id, head := range heads {
		ids = append(ids, id)
		assertHeadClean(t, "req_head "+id, head)
		// B1: the stored head is the observed request, so the hop-by-hop
		// headers the target never saw are still evidence here.
		assertHopEvidenceKept(t, "req_head "+id, head)
		for _, want := range []string{
			"Authorization: Bearer synthetic-end-to-end-token\n",
			"Cookie: session=synthetic-cookie\n",
			"X-Custom: synthetic-custom\n",
		} {
			if !strings.Contains(head, want) {
				t.Errorf("req_head %s lost end-to-end header %q:\n%s", id, want, head)
			}
		}
	}
	if tr.fts {
		// Positive control: request heads are indexed, so a miss above means
		// the credential is absent, not that heads are not searched.
		rows, err := tr.query("", "", "synthetic-end-to-end-token", 0, 10)
		if err != nil || len(rows) != 2 {
			t.Fatalf("full-text search for the end-to-end Authorization value: rows=%d err=%v, want 2", len(rows), err)
		}
	}
	assertExportsClean(t, tr, "127.0.0.1", ids)
}

// TestRecordingProxyStripsProxyCredentialsHTTPS covers the intercepted HTTPS
// path: credentials on the CONNECT request (from proxy URL userinfo) and an
// explicit Proxy-Authorization on the inner request reach neither the target
// nor the store.
func TestRecordingProxyStripsProxyCredentialsHTTPS(t *testing.T) {
	var log headerLog
	target := httptest.NewTLSServer(http.HandlerFunc(log.handler))
	defer target.Close()
	tr, addr := startRecordingProxy(t)
	// The MITM leaf certificate carries the target name as a DNS name only, so
	// the client addresses the loopback target as localhost to verify it.
	base := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)

	pu, err := url.Parse("http://" + synthProxyUser + ":" + synthProxyPass + "@" + addr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{
		Proxy:             http.ProxyURL(pu),
		TLSClientConfig:   &tls.Config{RootCAs: proxyCAPool(t, tr), MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}, Timeout: 10 * time.Second}
	for _, path := range []string{"/connect-only", "/inner-explicit"} {
		req, err := http.NewRequest(http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		setEndToEndAndHopHeaders(req.Header)
		if path == "/inner-explicit" {
			req.Header.Set("Proxy-Authorization", synthProxyAuth)
		}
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
		assertNoHopHeaders(t, "target "+path, h)
		assertEndToEndHeaders(t, "target "+path, h)
	}

	heads := storedReqHeads(t, tr)
	if len(heads) != 2 {
		t.Fatalf("recorded %d exchanges, want 2 (the CONNECT itself is never recorded)", len(heads))
	}
	var ids []string
	for id, head := range heads {
		ids = append(ids, id)
		assertHeadClean(t, "req_head "+id, head)
		if !strings.Contains(head, "Authorization: Bearer synthetic-end-to-end-token\n") {
			t.Errorf("req_head %s lost the end-to-end Authorization:\n%s", id, head)
		}
	}
	assertExportsClean(t, tr, "localhost", ids)
}

// TestRecordingProxyKeepsWebSocketHandshake guards the one place the strip must
// hold back: go-mitmproxy relays a WebSocket handshake from the same header map
// the addon sees, so Connection and Upgrade must survive while the proxy
// credential still goes.
func TestRecordingProxyKeepsWebSocketHandshake(t *testing.T) {
	seen := make(chan http.Header, 1)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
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
	defer target.Close()
	tr, addr := startRecordingProxy(t)
	targetHost := strings.Replace(strings.TrimPrefix(target.URL, "https://"), "127.0.0.1", "localhost", 1)

	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", targetHost, targetHost, synthProxyAuth)
	br := bufio.NewReader(raw)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: resp=%v err=%v", resp, err)
	}
	tc := tls.Client(raw, &tls.Config{RootCAs: proxyCAPool(t, tr), ServerName: "localhost", NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(tc, "GET /ws HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: c3ludGhldGljLWtleS0xNg==\r\nProxy-Authorization: %s\r\n\r\n",
		targetHost, synthProxyAuth)
	resp, err = http.ReadResponse(bufio.NewReader(tc), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("WebSocket handshake through the proxy: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("WebSocket handshake through the proxy: status %d, want 101", resp.StatusCode)
	}
	select {
	case h := <-seen:
		if v := h.Values("Proxy-Authorization"); len(v) > 0 {
			t.Errorf("target saw Proxy-Authorization on the WebSocket handshake: %q", v)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("target never saw the WebSocket handshake")
	}
}

// TestRecordStripsHopHeadersWithoutHook checks the store filter on its own: a
// flow that never went through Requestheaders still records no proxy
// credential, while end-to-end headers and the other hop-by-hop headers stay
// as evidence.
func TestRecordStripsHopHeadersWithoutHook(t *testing.T) {
	tr, _ := openTraffic(t)
	f := newFlow("api.example.com", "GET", "/v1/data", nil, []byte(`{"ok":true}`))
	setEndToEndAndHopHeaders(f.Request.Header)
	f.Request.Header.Set("Proxy-Authorization", synthProxyAuth)
	tr.record(f)

	id := onlyExchangeID(t, tr)
	head := storedReqHeads(t, tr)[id]
	assertHeadClean(t, "req_head", head)
	assertHopEvidenceKept(t, "req_head", head)
	assertEndToEndHeaders(t, "req_head", headLinesToHeader(head))
	assertExportsClean(t, tr, "api.example.com", []string{id})
}

// TestRecordExternalStripsLowercaseProxyCredential covers browser-extension
// ingest, whose header names arrive lowercase.
func TestRecordExternalStripsLowercaseProxyCredential(t *testing.T) {
	tr, _ := openTraffic(t)
	err := tr.RecordExternal(ExternalExchange{
		Method: "GET",
		URL:    "https://ext.example.com/page",
		Status: 200,
		RequestHeaders: map[string]string{
			"proxy-authorization": synthProxyAuth,
			"proxy-connection":    "keep-alive",
			"connection":          "x-hop",
			"x-hop":               "synthetic-hop-value",
			"authorization":       "Bearer synthetic-end-to-end-token",
		},
		ResponseHeaders: map[string]string{"content-type": "text/plain"},
		ResponseBody:    "ok",
	})
	if err != nil {
		t.Fatal(err)
	}
	id := onlyExchangeID(t, tr)
	head := storedReqHeads(t, tr)[id]
	assertHeadClean(t, "external req_head", head)
	if !strings.Contains(head, "authorization: Bearer synthetic-end-to-end-token\n") {
		t.Errorf("external req_head lost the end-to-end Authorization:\n%s", head)
	}
	assertExportsClean(t, tr, "ext.example.com", []string{id})
}

// TestReadPathsSanitizeStoredHeads covers rows written before #656: a req_head
// already holding a proxy credential is filtered on the way out (Get,
// ReadEvidence, ExportHosts), and an archive carrying one is filtered on import.
func TestReadPathsSanitizeStoredHeads(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("old.example.com", "GET", "/x", nil, []byte("ok")))
	id := onlyExchangeID(t, tr)
	dirty := "GET /x HTTP/1.1\nHost: old.example.com\nProxy-Authorization: " + synthProxyAuth + "\nAuthorization: Bearer synthetic-end-to-end-token\n"
	if _, err := tr.DB().Exec(`UPDATE exchange_bodies SET req_head=? WHERE id=?`, dirty, id); err != nil {
		t.Fatal(err)
	}
	req, _, err := tr.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	assertHeadClean(t, "Get", req)
	if !strings.Contains(req, "Authorization: Bearer synthetic-end-to-end-token\n") {
		t.Errorf("Get lost the end-to-end Authorization:\n%s", req)
	}
	if err := tr.ReadEvidence(context.Background(), []string{id}, func(e EvidenceExchange) error {
		assertHeadClean(t, "evidence", e.ReqHead)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := tr.ExportHosts([]string{"old.example.com"}, dir); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), synthProxyCred) {
		t.Fatal("archive export of a pre-#656 row contains the proxy credential")
	}

	// Import an archive that still carries the credential.
	archived := strings.Replace(string(raw), `"req_head":"GET /x HTTP/1.1\nHost: old.example.com\n`,
		`"req_head":"GET /x HTTP/1.1\nHost: old.example.com\nProxy-Authorization: `+synthProxyAuth+`\n`, 1)
	if !strings.Contains(archived, synthProxyCred) {
		t.Fatalf("could not plant the credential in the archive: %s", raw)
	}
	if err := os.WriteFile(filepath.Join(dir, "traffic.json"), []byte(archived), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh, _ := openTraffic(t)
	if n, err := fresh.ImportArchive(dir); err != nil || n != 1 {
		t.Fatalf("ImportArchive: n=%d err=%v", n, err)
	}
	var stored string
	if err := fresh.DB().QueryRow(`SELECT req_head FROM exchange_bodies WHERE id=?`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	assertHeadClean(t, "imported req_head", stored)
	if fresh.fts {
		// ex_fts is contentless (content=''), so its content column reads back
		// NULL and a LIKE over it can never match: ask the index itself.
		hits, err := fresh.query("", "", synthProxyCred, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(hits) != 0 {
			t.Fatalf("imported full-text index holds the proxy credential in %d rows", len(hits))
		}
		if hits, err := fresh.query("", "", "synthetic-end-to-end-token", 0, 10); err != nil || len(hits) != 1 {
			t.Fatalf("positive control: full-text search for the end-to-end token: rows=%d err=%v, want 1", len(hits), err)
		}
	}
}

func TestSanitizeRequestHead(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{
			name: "drops only the proxy credential; hop-by-hop and Connection-named headers are evidence",
			in:   "GET / HTTP/1.1\nHost: h\nproxy-authorization: " + synthProxyAuth + "\nConnection: X-Hop, keep-alive\nx-hop: v\nKeep-Alive: 5\nAuthorization: Bearer t\nCookie: c=1\n",
			want: "GET / HTTP/1.1\nHost: h\nConnection: X-Hop, keep-alive\nx-hop: v\nKeep-Alive: 5\nAuthorization: Bearer t\nCookie: c=1\n",
		},
		{
			name: "keeps CRLF and a legacy body after the blank line",
			in:   "POST / HTTP/1.1\r\nProxy-Authorization: " + synthProxyAuth + "\r\nX-Custom: v\r\n\r\nProxy-Authorization: body text\n",
			want: "POST / HTTP/1.1\r\nX-Custom: v\r\n\r\nProxy-Authorization: body text\n",
		},
		{
			name: "leaves a clean head untouched",
			in:   "GET / HTTP/1.1\nHost: h\nX-Custom: v\n",
			want: "GET / HTTP/1.1\nHost: h\nX-Custom: v\n",
		},
	}
	for _, c := range cases {
		if got := sanitizeRequestHead(c.in); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

func TestStripForwardHeadersKeepsWebSocketHandshake(t *testing.T) {
	h := http.Header{}
	h.Set("Connection", "Upgrade")
	h.Set("Upgrade", "websocket")
	h.Set("Proxy-Authorization", synthProxyAuth)
	h.Set("Proxy-Connection", "keep-alive")
	h.Set("Sec-WebSocket-Key", "k")
	stripForwardHeaders(h)
	if h.Get("Connection") != "Upgrade" || h.Get("Upgrade") != "websocket" || h.Get("Sec-WebSocket-Key") != "k" {
		t.Fatalf("WebSocket handshake headers lost: %v", h)
	}
	if h.Get("Proxy-Authorization") != "" || h.Get("Proxy-Connection") != "" {
		t.Fatalf("proxy headers kept on a WebSocket handshake: %v", h)
	}
}

// headLinesToHeader parses the "Name: value" lines of a stored head.
func headLinesToHeader(head string) http.Header {
	h := http.Header{}
	for _, line := range strings.Split(head, "\n")[1:] {
		if k, v, ok := strings.Cut(line, ": "); ok {
			h.Add(k, v)
		}
	}
	return h
}
