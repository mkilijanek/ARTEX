package traffic

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"golang.org/x/net/http2"
)

func TestHostOnly(t *testing.T) {
	cases := map[string]string{
		"example.com:443": "example.com",
		"example.com":     "example.com",
		"10.0.0.1:8080":   "10.0.0.1",
	}
	for in, want := range cases {
		if got := hostOnly(in); got != want {
			t.Errorf("hostOnly(%q)=%q want %q", in, got, want)
		}
	}
}

func TestPassKey(t *testing.T) {
	cases := []struct{ in, scheme, want string }{
		{"example.com:443", "https", "example.com:443"},
		{"example.com", "https", "example.com:443"},
		{"Example.COM.:443", "https", "example.com:443"},
		{"example.com", "http", "example.com:80"},
		{"example.com:8443", "https", "example.com:8443"},
		{"[::1]:443", "https", "[::1]:443"},
		{"[::1]", "https", "[::1]:443"},
		{"::1", "https", "[::1]:443"},
	}
	for _, c := range cases {
		if got := passKey(c.in, c.scheme); got != c.want {
			t.Errorf("passKey(%q,%q)=%q want %q", c.in, c.scheme, got, c.want)
		}
	}
}

// TestProxyCausedErr: only failures the interception layer may have caused
// open a passthrough window. Anything else, a garbage reply from the target
// above all (GHSA-gxx4-23m5-fg37: "malformed" used to count as proxy-caused),
// keeps the target intercepted and recorded.
func TestProxyCausedErr(t *testing.T) {
	proxy := map[string]string{
		"protocol error: received DATA on a HEAD request": "head_response_body",
		"http2: server sent GOAWAY":                       "http2",
		"stream error: stream ID 1; PROTOCOL_ERROR":       "protocol_error",
	}
	target := []string{
		"dial tcp 1.2.3.4:443: connect: connection refused",
		"read: connection reset by peer",
		"context deadline exceeded",
		"malformed HTTP response",
		`net/http: HTTP/1.x transport connection broken: malformed HTTP status code "banana"`,
		"malformed MIME header line: x",
		"unexpected EOF",
		"tls: first record does not look like a TLS handshake",
		// Target-controlled text quoted inside Go's parse errors (G1 review on
		// #933): a target answering with these bytes must not open a window.
		`malformed HTTP response "HTTP2 protocol error"`,
		`malformed HTTP status code "http2"`,
		`net/http: HTTP/1.x transport connection broken: malformed HTTP response "HTTP/2 PROTOCOL_ERROR head request"`,
		`malformed HTTP version "HTTP/2"`,
		`unsupported transfer encoding: "http2"`,
		`bad Content-Length "protocol error"`,
		`net/http: invalid header field name "http2-protocol_error"`,
		"MALFORMED http2 protocol error",
		"`http2` protocol error",
		// A GOAWAY quotes the server's debug data: target-sent, never a window.
		`http2: server sent GOAWAY and closed the connection; LastStreamID=1, ErrCode=PROTOCOL_ERROR, debug="x"`,
	}
	for s, want := range proxy {
		if got := passReason(errors.New(s)); got != want {
			t.Errorf("passReason(%q)=%q want %q", s, got, want)
		}
		if !proxyCausedErr(errors.New(s)) {
			t.Errorf("expected proxy-caused: %q", s)
		}
	}
	for _, s := range target {
		if proxyCausedErr(errors.New(s)) {
			t.Errorf("expected NOT proxy-caused: %q", s)
		}
	}
	if proxyCausedErr(nil) {
		t.Error("nil error must not be proxy-caused")
	}
	// The HTTP/2 error types decide, also when wrapped.
	typed := map[error]string{
		http2.StreamError{StreamID: 1, Code: http2.ErrCodeProtocol}:                                        "protocol_error",
		http2.StreamError{StreamID: 1, Code: http2.ErrCodeInternal}:                                        "http2",
		http2.ConnectionError(http2.ErrCodeProtocol):                                                       "protocol_error",
		http2.ConnectionError(http2.ErrCodeFlowControl):                                                    "http2",
		fmt.Errorf("Get %s: %w", "https://t.test/", http2.ConnectionError(http2.ErrCodeProtocol)):          "protocol_error",
		&url.Error{Op: "Get", URL: "https://t.test/", Err: http2.StreamError{Code: http2.ErrCodeProtocol}}: "protocol_error",
	}
	for err, want := range typed {
		if got := passReason(err); got != want {
			t.Errorf("passReason(%T %v)=%q want %q", err, err, got, want)
		}
	}
	// Wrapped the way go-mitmproxy's client returns them: the quoted request
	// URL does not count, the target's quoted bytes do.
	for _, c := range []struct {
		err  error
		want string
	}{
		{&url.Error{Op: "Get", URL: "https://t.test/", Err: errors.New("http2: client conn is closed")}, "http2"},
		{&url.Error{Op: "Get", URL: "https://t.test/", Err: errors.New(`net/http: HTTP/1.x transport connection broken: malformed HTTP response "HTTP2 protocol error"`)}, ""},
		{&url.Error{Op: "Get", URL: "https://t.test/", Err: errors.New(`malformed HTTP status code "http2"`)}, ""},
		{&url.Error{Op: "Get", URL: `https://t.test/"x"`, Err: errors.New("connection refused")}, ""},
	} {
		if got := passReason(c.err); got != c.want {
			t.Errorf("passReason(%v)=%q want %q", c.err, got, c.want)
		}
	}
	// A typed GOAWAY carries the server's debug data, quoted in its text.
	if got := passReason(http2.GoAwayError{ErrCode: http2.ErrCodeProtocol, DebugData: "x"}); got != "" {
		t.Errorf("GOAWAY opened a window: %q", got)
	}
}

func flowFor(raw string) *mproxy.Flow {
	u, err := url.Parse(raw)
	if err != nil {
		panic(err)
	}
	return &mproxy.Flow{Request: &mproxy.Request{URL: u}}
}

// fakeClock replaces passNow for one test.
func fakeClock(t *testing.T) *atomic.Int64 {
	t.Helper()
	var now atomic.Int64
	now.Store(time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC).UnixNano())
	prev := passNow
	passNow = func() time.Time { return time.Unix(0, now.Load()) }
	t.Cleanup(func() { passNow = prev })
	return &now
}

var errH2 = errors.New("http2: server sent GOAWAY and closed the connection")

// TestMaybePassthroughWindowIsPerHostPortAndExpires replaces the old
// TestMaybePassthroughFlagsHostOnce, which asserted the faulty behaviour
// (a hostname flagged on every port, for the life of the process).
func TestMaybePassthroughWindowIsPerHostPortAndExpires(t *testing.T) {
	clock := fakeClock(t)
	withArms(t, 3) // the bounded-window mechanism, kept behind the switch
	tr := &Traffic{}

	// Target-caused error: no window.
	tr.maybePassthrough(flowFor("https://target.test/"), errors.New("connection refused"))
	tr.maybePassthrough(flowFor("https://target.test/"), errors.New(`malformed HTTP status code "x"`))
	if tr.tunnelUnrecorded("target.test:443") {
		t.Fatal("a target-caused error must not open a passthrough window")
	}
	// Plain HTTP cannot be tunneled: no window, nothing reported.
	tr.maybePassthrough(flowFor("http://target.test/"), errH2)
	if st := tr.passthroughStatus(); st.ArmedTotal != 0 || len(st.Active) != 0 {
		t.Fatalf("plain HTTP failure opened a window: %+v", st)
	}

	tr.maybePassthrough(flowFor("https://target.test/x"), errH2)
	if !tr.tunnelUnrecorded("target.test:443") {
		t.Fatal("a proxy-caused error must open a window for its host:port")
	}
	if !tr.tunnelUnrecorded("TARGET.test.:443") {
		t.Fatal("the window must match the canonical host:port")
	}
	for _, other := range []string{"target.test:8443", "target.test:80", "other.test:443", "sub.target.test:443"} {
		if tr.tunnelUnrecorded(other) {
			t.Errorf("window for target.test:443 also tunnels %s", other)
		}
	}

	st := tr.passthroughStatus()
	if st.ArmedTotal != 1 || st.TunneledTotal != 2 || len(st.Active) != 1 {
		t.Fatalf("status = %+v, want one window, two tunneled connections", st)
	}
	a := st.Active[0]
	if a.Target != "target.test:443" || a.Reason != "http2" || a.Until == nil || a.Arms != 1 || a.Tunneled != 2 || a.Explicit {
		t.Fatalf("active entry = %+v", a)
	}
	if got := a.Until.Sub(a.Since); got != passthroughTTL {
		t.Fatalf("window length %v, want %v", got, passthroughTTL)
	}

	// The window closes on its own.
	clock.Add(int64(passthroughTTL))
	if tr.tunnelUnrecorded("target.test:443") {
		t.Fatal("the window must close after passthroughTTL")
	}
	if st := tr.passthroughStatus(); len(st.Active) != 0 || st.TunneledTotal != 2 {
		t.Fatalf("status after expiry = %+v", st)
	}
}

// TestPassthroughWindowsAreCapped: a target re-arming the fallback gets at
// most maxPassthroughArms windows, then stays intercepted.
func TestPassthroughWindowsAreCapped(t *testing.T) {
	clock := fakeClock(t)
	withArms(t, 3) // the bounded-window mechanism, kept behind the switch
	tr := &Traffic{}
	f := flowFor("https://target.test:8443/")
	for i := 1; i <= maxPassthroughArms; i++ {
		tr.maybePassthrough(f, errH2)
		// A second failure inside an open window neither re-arms nor extends it.
		tr.maybePassthrough(f, errH2)
		if !tr.tunnelUnrecorded("target.test:8443") {
			t.Fatalf("window %d did not open", i)
		}
		clock.Add(int64(passthroughTTL))
	}
	tr.maybePassthrough(f, errH2)
	if tr.tunnelUnrecorded("target.test:8443") {
		t.Fatalf("a window opened beyond maxPassthroughArms=%d", maxPassthroughArms)
	}
	st := tr.passthroughStatus()
	if st.ArmedTotal != int64(maxPassthroughArms) || st.RefusedTotal != 1 {
		t.Fatalf("status = %+v, want armed=%d refused=1", st, maxPassthroughArms)
	}
}

// TestPassthroughTableFullFailsClosed: when the table is full a new target
// stays intercepted.
func TestPassthroughTableFullFailsClosed(t *testing.T) {
	fakeClock(t)
	withArms(t, 3) // the bounded-window mechanism, kept behind the switch
	prev := maxPassthroughTargets
	maxPassthroughTargets = 2
	t.Cleanup(func() { maxPassthroughTargets = prev })
	tr := &Traffic{}
	for _, h := range []string{"a.test", "b.test", "c.test"} {
		tr.maybePassthrough(flowFor("https://"+h+"/"), errH2)
	}
	if !tr.tunnelUnrecorded("a.test:443") || !tr.tunnelUnrecorded("b.test:443") {
		t.Fatal("the first two targets should have windows")
	}
	if tr.tunnelUnrecorded("c.test:443") {
		t.Fatal("a target beyond maxPassthroughTargets must stay intercepted")
	}
	if st := tr.passthroughStatus(); st.RefusedTotal != 1 {
		t.Fatalf("refused = %d, want 1", st.RefusedTotal)
	}
}

// TestExplicitPassthroughIsReported: an explicit entry tunnels the hostname
// and every such connection is counted and listed.
func TestExplicitPassthroughIsReported(t *testing.T) {
	tr := &Traffic{}
	tr.pass.Store("pinned.test", struct{}{})
	if !tr.tunnelUnrecorded("pinned.test:443") || !tr.tunnelUnrecorded("pinned.test:8443") {
		t.Fatal("explicit entry must tunnel")
	}
	st := tr.passthroughStatus()
	if st.TunneledTotal != 2 || len(st.Active) != 1 || !st.Active[0].Explicit || st.Active[0].Tunneled != 2 || st.Active[0].Until != nil {
		t.Fatalf("status = %+v", st)
	}
}

// TestPassthroughStatusCarriesNoTargetText: the reason is a class, never the
// error text, which the target controls.
func TestPassthroughStatusCarriesNoTargetText(t *testing.T) {
	fakeClock(t)
	withArms(t, 3) // the bounded-window mechanism, kept behind the switch
	tr := &Traffic{}
	tr.maybePassthrough(flowFor("https://t.test/"), errors.New("http2: <script>MARKER</script>"))
	st := tr.passthroughStatus()
	if len(st.Active) != 1 || strings.Contains(fmt.Sprintf("%+v", st), "MARKER") {
		t.Fatalf("status = %+v", st)
	}
}

// TestPassthroughConcurrent exercises the windows from many goroutines, as the
// proxy does (one goroutine per connection), under -race.
func TestPassthroughConcurrent(t *testing.T) {
	fakeClock(t)
	withArms(t, 3) // the bounded-window mechanism, kept behind the switch
	tr := &Traffic{}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				host := fmt.Sprintf("h%d.test", i%8)
				tr.maybePassthrough(flowFor("https://"+host+"/"), errH2)
				tr.tunnelUnrecorded(host + ":443")
				_ = tr.passthroughStatus()
			}
		}()
	}
	wg.Wait()
	st := tr.passthroughStatus()
	if st.ArmedTotal != 8 || len(st.Active) != 8 {
		t.Fatalf("status = armed %d active %d, want 8 and 8 (one window per host:port)", st.ArmedTotal, len(st.Active))
	}
	for _, a := range st.Active {
		if a.Arms != 1 {
			t.Errorf("%s armed %d times inside one window", a.Target, a.Arms)
		}
	}
}

// withArms sets maxPassthroughArms for one test.
func withArms(t *testing.T, n int) {
	t.Helper()
	prev := maxPassthroughArms
	maxPassthroughArms = n
	t.Cleanup(func() { maxPassthroughArms = prev })
}

// TestPassthroughDisabled: automatic passthrough is off by default
// (maxPassthroughArms=0, owner decision, option B): no window ever opens, each
// failure is counted as refused and the target stays recorded.
func TestPassthroughDisabled(t *testing.T) {
	fakeClock(t)
	if maxPassthroughArms != 0 {
		t.Fatalf("maxPassthroughArms = %d, want 0 (no automatic passthrough)", maxPassthroughArms)
	}
	tr := &Traffic{}
	tr.maybePassthrough(flowFor("https://t.test/"), errH2)
	if tr.tunnelUnrecorded("t.test:443") {
		t.Fatal("a window opened with automatic passthrough disabled")
	}
	if st := tr.passthroughStatus(); st.ArmedTotal != 0 || st.RefusedTotal != 1 || len(st.Active) != 0 {
		t.Fatalf("status = %+v", st)
	}
}
