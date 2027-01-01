package traffic

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// EXTRA recorder-rebind (#842): the recorder dialed every target name it was
// given directly, with no check of the address it resolved to, so a name that
// passed WebFetch's check and then resolved to a control-plane or metadata
// address was reached from the panel. Its own listener is such an address.
func TestRecorderRefusesControlPlaneAddress(t *testing.T) {
	tr, addr := startRecordingProxy(t)
	_, port, _ := net.SplitHostPort(addr)
	target := "http://localhost:" + port + "/loop-canary"
	pu, _ := url.Parse("http://" + addr)
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
	resp, err := c.Get(target)
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	time.Sleep(300 * time.Millisecond)
	if n := recordedCount(t, tr, target); n != 0 {
		t.Fatalf("the recorder reached its own listener (a control-plane address) and recorded the answer (%d exchange(s))", n)
	}
	if err == nil && resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want 502 (refused at the dial)", resp.StatusCode)
	}
}

// fakeGuardResolver maps names to addresses for the guard leg; set before the
// recorder starts, restored after it closed.
func fakeGuardResolver(t *testing.T, m map[string][]netip.Addr) {
	t.Helper()
	prev := guardResolve
	guardResolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		if ips, ok := m[host]; ok {
			return ips, nil
		}
		return nil, errors.New("synthetic resolver: no such host")
	}
	t.Cleanup(func() { guardResolve = prev })
}

type canary struct {
	srv  *httptest.Server
	hits atomic.Int32
	port string
}

func newCanary(t *testing.T, tlsSrv bool) *canary {
	t.Helper()
	c := &canary{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.hits.Add(1)
		_, _ = io.WriteString(w, "canary")
	})
	if tlsSrv {
		c.srv = httptest.NewTLSServer(h)
	} else {
		c.srv = httptest.NewServer(h)
	}
	t.Cleanup(c.srv.Close)
	_, c.port, _ = net.SplitHostPort(c.srv.Listener.Addr().String())
	return c
}

// denyPorts is an installed check that denies loopback on the given ports,
// standing in for the control-plane denylist (agent.RecorderDialDenied).
func denyPorts(ports ...string) DialCheck {
	return func(_ context.Context, _ string, ip netip.Addr, port uint16) (bool, error) {
		for _, p := range ports {
			if strconv.Itoa(int(port)) == p && ip.IsLoopback() {
				return true, nil
			}
		}
		return false, nil
	}
}

// TestGuardRefusesRebindOnEveryPath: a name that resolves, at the recorder's
// dial, to a denied address is refused on the plain-HTTP, intercepted HTTPS,
// transparent tunnel and separate-client paths; the canary is never reached.
func TestGuardRefusesRebindOnEveryPath(t *testing.T) {
	plain := newCanary(t, false)
	secure := newCanary(t, true)
	other := newCanary(t, false) // an allowed loopback target
	loop := netip.MustParseAddr("127.0.0.1")
	fakeGuardResolver(t, map[string][]netip.Addr{"rebind.test": {loop}, "ok.test": {loop}})
	tr, addr := startRecorderWith(t)
	tr.SetDialCheck(denyPorts(plain.port, secure.port))
	pu, _ := url.Parse("http://" + addr)

	get := func(c *http.Client, u string) int {
		resp, err := c.Get(u)
		if err != nil {
			return 0
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	oneShot := recorderClient(t, tr, addr)
	// A tunneled connection presents the canary's own certificate: this client
	// trusts it, so a tunnel refusal is told apart from a handshake failure.
	tunRoots := x509.NewCertPool()
	tunRoots.AddCert(secure.srv.Certificate())
	tunClient := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(pu), DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: tunRoots, ServerName: "example.com"},
	}}
	tunnelGet := func() int {
		tr.pass.Store("rebind.test", struct{}{})
		defer tr.pass.Delete("rebind.test")
		return get(tunClient, "https://rebind.test:"+secure.port+"/x")
	}

	// Positive control: without the check the same names are reachable through
	// the leg, so the refusals below come from the check, not from the setup.
	tr.SetDialCheck(nil)
	if get(oneShot, "http://rebind.test:"+plain.port+"/control") != http.StatusOK ||
		get(oneShot, "https://rebind.test:"+secure.port+"/control") != http.StatusOK ||
		tunnelGet() != http.StatusOK {
		t.Fatal("positive control failed: the canaries are not reachable through the guard leg")
	}
	plain.hits.Store(0)
	secure.hits.Store(0)
	tr.SetDialCheck(denyPorts(plain.port, secure.port))

	t.Run("plain", func(t *testing.T) {
		if code := get(oneShot, "http://rebind.test:"+plain.port+"/x"); code == http.StatusOK {
			t.Fatal("plain request reached a denied address")
		}
	})
	t.Run("mitm", func(t *testing.T) {
		if code := get(oneShot, "https://rebind.test:"+secure.port+"/x"); code == http.StatusOK {
			t.Fatal("intercepted request reached a denied address")
		}
	})
	t.Run("tunnel", func(t *testing.T) {
		if code := tunnelGet(); code == http.StatusOK {
			t.Fatal("tunneled request reached a denied address")
		}
	})
	t.Run("separate-client", func(t *testing.T) {
		tp := &http.Transport{Proxy: http.ProxyURL(pu), MaxConnsPerHost: 1}
		defer tp.CloseIdleConnections()
		ka := &http.Client{Timeout: 10 * time.Second, Transport: tp}
		if code := get(ka, "http://ok.test:"+other.port+"/first"); code != http.StatusOK {
			t.Fatalf("allowed loopback target: status %d", code)
		}
		if code := get(ka, "http://rebind.test:"+plain.port+"/second"); code == http.StatusOK {
			t.Fatal("separate-client request reached a denied address")
		}
	})
	if n := plain.hits.Load() + secure.hits.Load(); n != 0 {
		t.Fatalf("denied canaries were reached %d time(s)", n)
	}
	if other.hits.Load() != 1 {
		t.Fatalf("allowed target hits = %d, want 1", other.hits.Load())
	}
	if !waitRecorded(t, tr, "http://ok.test:"+other.port+"/first") {
		t.Fatal("allowed loopback target not recorded")
	}
}

// TestGuardDialsOnlyCheckedAddresses: of the addresses a name resolves to, a
// denied one (here cloud metadata, the built-in floor) is skipped without a
// dial and the allowed one is used.
func TestGuardDialsOnlyCheckedAddresses(t *testing.T) {
	c := newCanary(t, false)
	fakeGuardResolver(t, map[string][]netip.Addr{"multi.test": {netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("127.0.0.1")}})
	tr := &Traffic{addr: "127.0.0.1:1"}
	conn, err := tr.guardDial(context.Background(), "tcp", "multi.test:"+c.port)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := conn.RemoteAddr().String(); got != "127.0.0.1:"+c.port {
		t.Fatalf("dialed %s, want the checked loopback address", got)
	}
	// Literal denied addresses and the recorder's own port are refused.
	for _, a := range []string{"169.254.169.254:80", "[fe80::1]:80", "127.0.0.1:1", "[::1]:1"} {
		if c, err := tr.guardDial(context.Background(), "tcp", a); err == nil {
			c.Close()
			t.Errorf("%s was dialed", a)
		} else if !errors.Is(err, errDialDenied) {
			t.Errorf("%s: %v, want the denial", a, err)
		}
	}
	// An installed check that errs refuses (fail closed).
	tr.SetDialCheck(DenyAllDials)
	if c, err := tr.guardDial(context.Background(), "tcp", "127.0.0.1:"+c.port); err == nil {
		c.Close()
		t.Fatal("DenyAllDials let a dial through")
	}
}

// TestGuardLegRequiresTicket: no other local process can use the leg.
func TestGuardLegRequiresTicket(t *testing.T) {
	c := newCanary(t, false)
	tr, _ := startRecorderWith(t)
	u, err := tr.guardLeg()
	if err != nil {
		t.Fatal(err)
	}
	bare := &url.URL{Scheme: "http", Host: u.Host}
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(bare), DisableKeepAlives: true}}
	resp, err := cl.Get(c.srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired || c.hits.Load() != 0 {
		t.Fatalf("leg without ticket: status %d, canary hits %d; want 407 and 0", resp.StatusCode, c.hits.Load())
	}
}

// TestGuardCheckSwapConcurrent installs checks while requests run (-race).
func TestGuardCheckSwapConcurrent(t *testing.T) {
	c := newCanary(t, false)
	tr, addr := startRecorderWith(t)
	cl := recorderClient(t, tr, addr)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if i%2 == 0 {
				tr.SetDialCheck(denyPorts(c.port))
			} else {
				tr.SetDialCheck(nil)
			}
		}
	}()
	for i := 0; i < 20; i++ {
		if resp, err := cl.Get(c.srv.URL + "/" + strconv.Itoa(i)); err == nil {
			resp.Body.Close()
		}
	}
	close(stop)
	wg.Wait()
}

// TestGuardKeptWhenProxyClearedMidRequest: guardedUpstream saw a global proxy,
// which was cleared before recorderUpstream read it again. The nil that yields
// must not reach go-mitmproxy, which would dial the target directly, unchecked.
func TestGuardKeptWhenProxyClearedMidRequest(t *testing.T) {
	plain := newCanary(t, false)
	secure := newCanary(t, true)
	loop := netip.MustParseAddr("127.0.0.1")
	fakeGuardResolver(t, map[string][]netip.Addr{"cleared.test": {loop}})
	prev := upstreamFor
	upstreamFor = func(tr *Traffic, req *http.Request) (*url.URL, error) {
		_ = tr.SetUpstreamProxy("")
		return tr.recorderUpstream(req)
	}
	t.Cleanup(func() { upstreamFor = prev }) // runs after the recorder closed
	tr, addr := startRecorderWith(t)
	if err := tr.SetUpstreamProxy("http://192.0.2.1:3128"); err != nil {
		t.Fatal(err)
	}
	var checked atomic.Int32
	deny := denyPorts(plain.port, secure.port)
	tr.SetDialCheck(func(ctx context.Context, host string, ip netip.Addr, port uint16) (bool, error) {
		checked.Add(1)
		return deny(ctx, host, ip, port)
	})
	c := recorderClient(t, tr, addr)
	// 127.0.0.1 by name and by literal: neither may be dialed around the check.
	for _, u := range []string{
		"http://127.0.0.1:" + plain.port + "/x",
		"http://cleared.test:" + plain.port + "/x",
		"https://127.0.0.1:" + secure.port + "/x",
	} {
		if err := tr.SetUpstreamProxy("http://192.0.2.1:3128"); err != nil {
			t.Fatal(err)
		}
		before := checked.Load()
		if resp, err := c.Get(u); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				t.Errorf("%s: reached a denied address", u)
			}
		}
		if checked.Load() == before {
			t.Errorf("%s: the dial check never ran", u)
		}
	}
	if n := plain.hits.Load() + secure.hits.Load(); n != 0 {
		t.Fatalf("denied canaries were reached %d time(s)", n)
	}
}

// TestUpstreamRuleNeverDirect: whatever the global proxy is, and while it is
// switched concurrently, the rule gives go-mitmproxy a URL or an error, never
// the (nil, nil) that means "dial directly".
func TestUpstreamRuleNeverDirect(t *testing.T) {
	tr, _ := startRecorderWith(t)
	check := func(state string) {
		t.Helper()
		if u, err := tr.guardedUpstream(nil); u == nil && err == nil {
			t.Fatalf("%s: direct dial outside the guard", state)
		}
	}
	for _, raw := range []string{"", "http://192.0.2.1:3128", "socks5://192.0.2.1:1080", "https://192.0.2.1:8443", "ftp://192.0.2.1"} {
		_ = tr.SetUpstreamProxy(raw) // the invalid value is refused and blocks
		check(raw)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = tr.SetUpstreamProxy([]string{"http://192.0.2.1:3128", ""}[i%2])
		}
	}()
	defer func() { close(stop); wg.Wait() }()
	for i := 0; i < 200000; i++ {
		check("switching")
	}
}

// TestGuardRefusesWhenProxyTurnsUnusableMidRequest: an invalid proxy set while
// a request is between the rule's two reads blocks that request too. So does a
// proxy that is set again by then: neither is a reason to dial directly.
func TestGuardRefusesWhenProxyTurnsUnusableMidRequest(t *testing.T) {
	invalid := func(tr *Traffic) (*url.URL, error) {
		_ = tr.SetUpstreamProxy("ftp://192.0.2.1")
		return tr.recorderUpstream(nil)
	}
	for name, between := range map[string]func(*Traffic) (*url.URL, error){
		"invalid": invalid,
		"invalid then valid": func(tr *Traffic) (*url.URL, error) {
			u, err := invalid(tr)
			_ = tr.SetUpstreamProxy("http://192.0.2.2:3128")
			return u, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			target := newCanary(t, false)
			prev := upstreamFor
			t.Cleanup(func() { upstreamFor = prev }) // runs after the recorder closed
			upstreamFor = func(tr *Traffic, _ *http.Request) (*url.URL, error) { return between(tr) }
			tr, addr := startRecorderWith(t)
			if err := tr.SetUpstreamProxy("http://192.0.2.1:3128"); err != nil {
				t.Fatal(err)
			}
			if u, err := tr.guardedUpstream(nil); u != nil || !errors.Is(err, errUpstreamUnusable) {
				t.Fatalf("rule gave %v, %v; want the refusal", u, err)
			}
			if err := tr.SetUpstreamProxy("http://192.0.2.1:3128"); err != nil {
				t.Fatal(err)
			}
			if resp, err := recorderClient(t, tr, addr).Get(target.srv.URL + "/x"); err == nil {
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					t.Error("request answered by the target")
				}
			}
			if n := target.hits.Load(); n != 0 {
				t.Fatalf("target dialed directly %d time(s)", n)
			}
		})
	}
}

// TestUpstreamRuleKeepsBlockedWhileSwitching: switching between a proxy and an
// invalid value never yields the guard leg: no proxy was ever cleared.
func TestUpstreamRuleKeepsBlockedWhileSwitching(t *testing.T) {
	tr, _ := startRecorderWith(t)
	leg, err := tr.guardLeg()
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.SetUpstreamProxy("http://192.0.2.1:3128"); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = tr.SetUpstreamProxy([]string{"ftp://192.0.2.1", "http://192.0.2.1:3128"}[i%2])
		}
	}()
	defer func() { close(stop); wg.Wait() }()
	for i := 0; i < 200000; i++ {
		if u, _ := tr.guardedUpstream(nil); u == leg {
			t.Fatal("guard leg used while a proxy was configured or unusable")
		}
	}
}
