package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/traffic"
)

// dialRecorder lets the transport dial only want and records every address it was asked for,
// so a test sees a malformed proxy host (such as "http:") without leaking a DNS lookup.
type dialRecorder struct {
	want string
	mu   sync.Mutex
	got  []string
}

func (d *dialRecorder) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.got = append(d.got, addr)
	d.mu.Unlock()
	if addr != d.want {
		return nil, fmt.Errorf("test dialer: refusing %q (only the proxy %q is allowed)", addr, d.want)
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, addr)
}

func (d *dialRecorder) check(t *testing.T) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.got) == 0 {
		t.Fatal("the transport dialled nothing")
	}
	for _, a := range d.got {
		if a != d.want {
			t.Errorf("dialled %q, want only the proxy %q", a, d.want)
		}
		if strings.HasPrefix(a, "http:") {
			t.Errorf("dialled %q: the proxy host is the scheme name (http://http://…)", a)
		}
	}
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

// #643: capture on, a use_recording_proxy request goes through the real recording proxy
// (proxy URL http://<addr>, not http://http://<addr>) and is recorded.
func TestHTTPToolRecordingProxyURLCaptureOn(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "backend-ok")
	}))
	defer backend.Close()

	addr := freeLoopbackAddr(t)
	tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic"), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	go tr.Start()
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("recording proxy did not start on %s: %v", addr, err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	s := &Server{m: &Manager{traffic: tr, trafficOn: true}}
	ht, proxyStr, err := s.httpProxyTransport(httpExec{UseRecordingProxy: true})
	if err != nil {
		t.Fatalf("httpProxyTransport: %v", err)
	}
	if ht == nil || proxyStr != "http://"+addr {
		t.Fatalf("proxy = %q (transport %v), want http://%s", proxyStr, ht != nil, addr)
	}
	d := &dialRecorder{want: addr}
	ht.DialContext = d.dial
	ht.DisableKeepAlives = true
	before, _ := tr.Count()
	resp, err := (&http.Client{Transport: ht, Timeout: 10 * time.Second}).Get(backend.URL + "/via-recording-proxy")
	if err != nil {
		t.Fatalf("GET through the recording proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "backend-ok" {
		t.Fatalf("body = %q", body)
	}
	d.check(t)
	for {
		if n, _ := tr.Count(); n > before {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the request was not recorded by the recording proxy")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// #643: capture off, use_recording_proxy uses the global proxy as is.
func TestHTTPToolRecordingProxyURLCaptureOffUsesGlobalProxy(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.String()) // absolute-form: a proxied request
		mu.Unlock()
		io.WriteString(w, "proxied")
	}))
	defer proxy.Close()

	s := &Server{m: &Manager{globalProxy: proxy.URL}}
	ht, proxyStr, err := s.httpProxyTransport(httpExec{UseRecordingProxy: true})
	if err != nil {
		t.Fatalf("httpProxyTransport: %v", err)
	}
	if proxyStr != proxy.URL {
		t.Fatalf("proxy = %q, want the global proxy %q", proxyStr, proxy.URL)
	}
	d := &dialRecorder{want: strings.TrimPrefix(proxy.URL, "http://")}
	ht.DialContext = d.dial
	ht.DisableKeepAlives = true
	resp, err := (&http.Client{Transport: ht, Timeout: 10 * time.Second}).Get("http://example.invalid/through-global")
	if err != nil {
		t.Fatalf("GET through the global proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "proxied" {
		t.Fatalf("body = %q", body)
	}
	d.check(t)
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen[0] != "http://example.invalid/through-global" {
		t.Fatalf("proxy saw %q, want the absolute target URL", seen)
	}
}

// #643: an empty or malformed proxy address is refused; the tool never falls back to a direct connection.
func TestHTTPToolRecordingProxyURLMalformedIsRefused(t *testing.T) {
	for _, addr := range []string{
		"",
		"   ",
		"127.0.0.1:8080",               // bare host:port: ProxyAddr is always a URL
		"http://http://127.0.0.1:8080", // the #643 double scheme
		"http://127.0.0.1",             // no port
		"http://:8080",                 // no host
		"https://127.0.0.1:8080",
		"socks5://127.0.0.1:1080",
		"http://127.0.0.1:8080/path",
		"http://127.0.0.1:8080/?q=1",
		"http://[::1",
	} {
		s := &Server{m: &Manager{globalProxy: addr}}
		ht, proxyStr, err := s.httpProxyTransport(httpExec{UseRecordingProxy: true, Proxy: "http://127.0.0.1:9"})
		if err == nil || ht != nil || proxyStr != "" {
			t.Errorf("ProxyAddr %q: transport=%v proxy=%q err=%v, want a refusal", addr, ht != nil, proxyStr, err)
		}
	}
}
