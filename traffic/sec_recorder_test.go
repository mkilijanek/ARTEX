package traffic

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// Regression tests for GHSA-gxx4-23m5-fg37 (a target could switch off its own
// recording) and GHSA-q9px-hg3x-8mwp (the recorder kept every SSE event of a
// stream in memory). Loopback fixtures and synthetic data only.

// startRecorderWith runs the real recording proxy on a free loopback port with
// extra addons registered after the recorder's own, before it starts serving.
func startRecorderWith(t *testing.T, addons ...mproxy.Addon) (*Traffic, string) {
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
	for _, a := range addons {
		tr.proxy.AddAddon(a)
	}
	go func() { _ = tr.Start() }()
	t.Cleanup(func() { tr.Close() })
	waitListening(t, addr)
	return tr, addr
}

// recorderClient trusts only the recorder's MITM CA, so an HTTPS request the
// recorder tunnels instead of intercepting fails certificate verification.
func recorderClient(t *testing.T, tr *Traffic, addr string) *http.Client {
	t.Helper()
	pool := proxyCAPool(t, tr)
	pu, _ := url.Parse("http://" + addr)
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		Proxy:             http.ProxyURL(pu),
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		DisableKeepAlives: true,
	}}
}

// byName rewrites an httptest URL to name the target "localhost": the MITM
// leaf names the target by DNS name only.
func byName(raw string) string { return strings.Replace(raw, "127.0.0.1", "localhost", 1) }

func recordedCount(t *testing.T, tr *Traffic, u string) int {
	t.Helper()
	var n int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE url=?`, u).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func waitRecorded(t *testing.T, tr *Traffic, u string) bool {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if recordedCount(t, tr, u) > 0 {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// TestMalformedTargetResponseDoesNotStopRecording: one garbage status line
// from a target must not make the recorder tunnel that hostname, on that port
// or any other, unrecorded.
func TestMalformedTargetResponseDoesNotStopRecording(t *testing.T) {
	// Garbage status lines, including ones whose quoted text names HTTP/2 or a
	// protocol error (G1 review on #933): none may open a passthrough window.
	triggers := map[string]string{
		"/trigger":   "HTTP/1.1 banana\r\n\r\n",
		"/trigger-2": "HTTP2 protocol error\r\n\r\n",
		"/trigger-3": "HTTP/1.1 http2 PROTOCOL_ERROR head request\r\n\r\n",
	}
	var broken atomic.Bool
	var sent sync.Map
	portA := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if line, ok := triggers[r.URL.Path]; ok {
			if _, done := sent.LoadOrStore(r.URL.Path, true); !done {
				if hj, ok := w.(http.Hijacker); ok {
					if c, _, err := hj.Hijack(); err == nil {
						broken.Store(true)
						_, _ = io.WriteString(c, line)
						_ = c.Close()
						return
					}
				}
			}
		}
		_, _ = io.WriteString(w, "a:"+r.URL.Path)
	}))
	defer portA.Close()
	portB := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "b:"+r.URL.Path)
	}))
	defer portB.Close()

	tr, addr := startRecorderWith(t)
	c := recorderClient(t, tr, addr)

	for path := range triggers {
		if resp, err := c.Get(byName(portA.URL) + path); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("malformed target reply %s: status %d, want 502", path, resp.StatusCode)
			}
		}
	}
	if st := tr.Maintenance().Passthrough; st.ArmedTotal != 0 || len(st.Active) != 0 {
		t.Fatalf("a garbage target reply opened a passthrough window: %+v", st)
	}
	if !broken.Load() {
		t.Fatal("the target never sent the malformed reply")
	}
	for _, u := range []string{
		byName(portA.URL) + "/after-1",
		byName(portA.URL) + "/after-2",
		byName(portB.URL) + "/other-port",
	} {
		resp, err := c.Get(u)
		if err != nil {
			// The client trusts only the recorder's CA for "localhost": the
			// target's own certificate (issued for example.com) showing up here
			// means the connection was tunneled past the recorder.
			t.Fatalf("GET %s: %v (tunneled unrecorded?)", u, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status %d", u, resp.StatusCode)
		}
		if !waitRecorded(t, tr, u) {
			t.Errorf("GET %s went through but was not recorded: the target switched off its own recording", u)
		}
	}
}

// sseProbe is a test addon registered after the recorder's sink. Its reader
// is the outermost one of a streamed response, so when the client has read
// the stream to its end it can see what the flow still retains.
type sseProbe struct {
	mproxy.BaseAddon
	mu       sync.Mutex
	retained map[string]int // request path -> SSE events still held by the flow at stream end, -1 if no SSE state
}

func (p *sseProbe) StreamResponseModifier(f *mproxy.Flow, in io.Reader) io.Reader {
	return &probeReader{in: in, done: func() {
		n := -1 // the library's SSE parser never engaged: no event list, no parse buffer
		if f.SSE != nil {
			n = len(f.SSE.Events)
		}
		p.mu.Lock()
		if p.retained == nil {
			p.retained = map[string]int{}
		}
		p.retained[f.Request.URL.Path] = n
		p.mu.Unlock()
	}}
}

func (p *sseProbe) get(path string) (int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n, ok := p.retained[path]
	return n, ok
}

type probeReader struct {
	in   io.Reader
	once sync.Once
	done func()
}

func (r *probeReader) Read(b []byte) (int, error) {
	n, err := r.in.Read(b)
	if err != nil {
		r.once.Do(r.done)
	}
	return n, err
}

// sseServer streams n events with the given delimiter.
func sseServer(n int, delim string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		fl, _ := w.(http.Flusher)
		for i := 0; i < n; i++ {
			fmt.Fprintf(w, "id: %d%sdata: synthetic-event-%d%s", i, delim[:len(delim)/2], i, delim)
			if fl != nil && i%100 == 0 {
				fl.Flush()
			}
		}
	})
}

// TestSSEStreamRetainsNoEvents: the recorder must not hold the events of an
// SSE stream it relays (the stream is not recorded), so a long stream costs
// no memory that grows with its length. The stream itself must be relayed in
// full, with its content type, over both plain HTTP and an intercepted HTTPS
// connection, LF- and CRLF-delimited.
func TestSSEStreamRetainsNoEvents(t *testing.T) {
	const events = 5000
	plainLF := httptest.NewServer(sseServer(events, "\n\n"))
	defer plainLF.Close()
	tlsLF := httptest.NewTLSServer(sseServer(events, "\n\n"))
	defer tlsLF.Close()
	tlsCRLF := httptest.NewTLSServer(sseServer(events, "\r\n\r\n"))
	defer tlsCRLF.Close()

	probe := &sseProbe{}
	tr, addr := startRecorderWith(t, probe)
	c := recorderClient(t, tr, addr)
	c.Timeout = 60 * time.Second

	for _, tc := range []struct{ name, url string }{
		{"plain-lf", plainLF.URL + "/plain-lf"},
		{"mitm-lf", byName(tlsLF.URL) + "/mitm-lf"},
		{"mitm-crlf", byName(tlsCRLF.URL) + "/mitm-crlf"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := c.Get(tc.url)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
				t.Errorf("client saw Content-Type %q, want text/event-stream", ct)
			}
			last := fmt.Sprintf("data: synthetic-event-%d", events-1)
			if got := strings.Count(string(body), "data: synthetic-event-"); got != events || !strings.Contains(string(body), last) {
				t.Fatalf("client got %d of %d events", got, events)
			}
			u, _ := url.Parse(tc.url)
			var n int
			var ok bool
			deadline := time.Now().Add(5 * time.Second)
			for !ok && time.Now().Before(deadline) {
				if n, ok = probe.get(u.Path); !ok {
					time.Sleep(10 * time.Millisecond)
				}
			}
			if !ok {
				t.Fatal("the probe addon never saw the end of the stream")
			}
			// go-mitmproxy's SSE parser keeps every event (SSEData.Events) and
			// buffers undelimited input without bound (it splits on "\n\n" only,
			// so a CRLF stream is one ever-growing event). It must not engage.
			if n != -1 {
				t.Errorf("go-mitmproxy's SSE parser engaged on the stream (it held %d events at stream end); it must not, it retains the whole stream", n)
			}
		})
	}
}

// TestPassthroughWindowOnRealRecorder: a passthrough window tunnels only its
// host:port, each tunneled connection shows up in the maintenance status, and
// the target is recorded again once the window closes.
func TestPassthroughWindowOnRealRecorder(t *testing.T) {
	clock := fakeClock(t)
	withArms(t, 3) // the bounded-window mechanism, kept behind the switch
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok:"+r.URL.Path) })
	portA := httptest.NewTLSServer(handler)
	defer portA.Close()
	portB := httptest.NewTLSServer(handler)
	defer portB.Close()
	tr, addr := startRecorderWith(t)
	c := recorderClient(t, tr, addr)

	a, _ := url.Parse(byName(portA.URL))
	tr.maybePassthrough(flowFor(a.String()+"/broken"), errH2)

	// Port A is tunneled: the client sees the target's own certificate.
	if resp, err := c.Get(a.String() + "/in-window"); err == nil {
		resp.Body.Close()
		t.Fatal("port A inside its window was intercepted; want tunneled")
	}
	// Port B of the same hostname is still intercepted and recorded.
	ub := byName(portB.URL) + "/other-port"
	if resp, err := c.Get(ub); err != nil {
		t.Fatalf("GET %s: %v", ub, err)
	} else {
		resp.Body.Close()
	}
	if !waitRecorded(t, tr, ub) {
		t.Fatalf("%s not recorded", ub)
	}
	st := tr.Maintenance().Passthrough
	if st == nil || len(st.Active) != 1 || st.Active[0].Target != "localhost:"+a.Port() || st.Active[0].Tunneled < 1 || st.TunneledTotal < 1 {
		t.Fatalf("maintenance passthrough status = %+v", st)
	}

	clock.Add(int64(passthroughTTL))
	ua := a.String() + "/after-window"
	resp, err := c.Get(ua)
	if err != nil {
		t.Fatalf("GET %s after the window: %v", ua, err)
	}
	resp.Body.Close()
	if !waitRecorded(t, tr, ua) {
		t.Fatalf("%s not recorded after the window closed", ua)
	}
	if st := tr.Maintenance().Passthrough; len(st.Active) != 0 {
		t.Fatalf("window still reported active: %+v", st.Active)
	}
}

// TestSSEStreamsConcurrentKeepTheirHeaders: parallel event streams each get
// their own Content-Type back (it is held per flow), and an ordinary response
// is still recorded with its content type.
func TestSSEStreamsConcurrentKeepTheirHeaders(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/page" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<p>synthetic</p>")
			return
		}
		w.Header().Set("Content-Type", "text/event-stream; charset="+strings.TrimPrefix(r.URL.Path, "/s"))
		for i := 0; i < 200; i++ {
			fmt.Fprintf(w, "data: %s-%d\n\n", r.URL.Path, i)
		}
	}))
	defer srv.Close()
	probe := &sseProbe{}
	tr, addr := startRecorderWith(t, probe)
	c := recorderClient(t, tr, addr)
	base := byName(srv.URL)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			path := fmt.Sprintf("/s%d", i)
			resp, err := c.Get(base + path)
			if err != nil {
				t.Errorf("GET %s: %v", path, err)
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if ct, want := resp.Header.Get("Content-Type"), fmt.Sprintf("text/event-stream; charset=%d", i); ct != want {
				t.Errorf("%s: Content-Type %q, want %q", path, ct, want)
			}
			if n := strings.Count(string(body), "data: "+path+"-"); n != 200 {
				t.Errorf("%s: %d events, want 200", path, n)
			}
		}(i)
	}
	wg.Wait()

	page := base + "/page"
	resp, err := c.Get(page)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !waitRecorded(t, tr, page) {
		t.Fatal("ordinary response not recorded")
	}
	var ct string
	if err := tr.DB().QueryRow(`SELECT content_type FROM exchanges WHERE url=?`, page).Scan(&ct); err != nil || ct != "text/html; charset=utf-8" {
		t.Fatalf("recorded content type %q (%v)", ct, err)
	}
}

// TestSinkSSEMessageEvicts: if go-mitmproxy's parser engages anyway (a library
// change), the recorder's hook keeps no event on the flow.
func TestSinkSSEMessageEvicts(t *testing.T) {
	f := &mproxy.Flow{SSE: &mproxy.SSEData{Events: []*mproxy.SSEEvent{{Data: "a"}, {Data: "b"}}}}
	(&sink{}).SSEMessage(f)
	if len(f.SSE.Events) != 0 {
		t.Fatalf("%d events retained", len(f.SSE.Events))
	}
	(&sink{}).SSEMessage(&mproxy.Flow{}) // no SSE state: no panic
}
