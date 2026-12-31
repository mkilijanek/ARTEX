package traffic

// CVE-2026-162809 (#868): the recording proxy must verify the TLS certificate
// of an https:// global egress proxy before it sends that proxy anything —
// no CONNECT, no request, no Proxy-Authorization — while the target-side TLS
// policy of the recorder stays as it was. Loopback fixtures only: ephemeral
// certificates and synthetic credentials, no external traffic.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mlog "github.com/sirupsen/logrus"
)

// Synthetic upstream-proxy credentials, never real ones.
const (
	upUser = "synthetic-upstream-user"
	upPass = "synthetic-upstream-pass-7f3e"
)

// testPKI is a throwaway CA and the leaf certificates the fixtures present.
type testPKI struct {
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	roots  *x509.CertPool
	serial int64
}

func newTestPKI(t *testing.T, name string) *testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return &testPKI{ca: ca, caKey: key, roots: roots, serial: 1}
}

// leaf issues a server certificate for the given IPs/DNS names, valid in [from, to].
func (p *testPKI) leaf(t *testing.T, ips []net.IP, dns []string, from, to time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p.serial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(p.serial),
		Subject:      pkix.Name{CommonName: "synthetic upstream proxy"},
		NotBefore:    from,
		NotAfter:     to,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  ips,
		DNSNames:     dns,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

var loopbackIP = []net.IP{net.ParseIP("127.0.0.1")}

// tlsUpstream is an https:// forward proxy fixture. Its listener completes the
// TLS handshake itself and counts what happens after it: a client that refuses
// the certificate never gets past the handshake, so handshakes and appBytes
// stay zero and the proxy logic (upstreamProxy.serve) never sees a request.
type tlsUpstream struct {
	*upstreamProxy
	ln         net.Listener
	handshakes atomic.Int32 // completed TLS handshakes
	appBytes   atomic.Int64 // application bytes read after a completed handshake
}

func newTLSUpstream(t *testing.T, cert tls.Certificate, user, pass string) *tlsUpstream {
	t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &tlsUpstream{upstreamProxy: &upstreamProxy{}}
	if user != "" {
		u.want = "Basic " + basicCred(user, pass)
	}
	u.ln = &handshakeListener{Listener: inner, cfg: &tls.Config{Certificates: []tls.Certificate{cert}}, up: u}
	srv := &http.Server{Handler: http.HandlerFunc(u.serve), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(u.ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return u
}

func basicCred(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

func (u *tlsUpstream) url(user, pass string) string {
	v := &url.URL{Scheme: "https", Host: u.ln.Addr().String()}
	if user != "" {
		v.User = url.UserPassword(user, pass)
	}
	return v.String()
}

// untouched fails the test if the fixture got past a TLS handshake or saw a request.
func (u *tlsUpstream) untouched(t *testing.T, where string) {
	t.Helper()
	auths, reqs := u.seen()
	if n := u.handshakes.Load(); n != 0 {
		t.Errorf("%s: the upstream proxy completed %d TLS handshake(s); want 0", where, n)
	}
	if n := u.appBytes.Load(); n != 0 {
		t.Errorf("%s: the upstream proxy received %d application byte(s) after a handshake; want 0", where, n)
	}
	if len(reqs) != 0 || len(auths) != 0 {
		t.Errorf("%s: the upstream proxy received requests %q with Proxy-Authorization %q; want none", where, reqs, auths)
	}
}

type handshakeListener struct {
	net.Listener
	cfg *tls.Config
	up  *tlsUpstream
}

func (l *handshakeListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		tc := tls.Server(c, l.cfg)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = tc.HandshakeContext(ctx)
		cancel()
		if err != nil {
			_ = c.Close()
			continue
		}
		l.up.handshakes.Add(1)
		return &countingConn{Conn: tc, n: &l.up.appBytes}, nil
	}
}

type countingConn struct {
	net.Conn
	n *atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// hitCounter is a target that counts the requests reaching it.
type hitCounter struct{ n atomic.Int32 }

func (h *hitCounter) handler(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.n.Add(1)
		fmt.Fprintf(w, "%s:%s:auth=%q", body, r.URL.Path, r.Header.Get("Proxy-Authorization"))
	})
}

// recorderTargets are the three ways a request leaves the recording proxy:
// plain HTTP forwarding, an intercepted (MITM) HTTPS CONNECT and a transparent
// CONNECT tunnel for a host marked passthrough.
type recorderTargets struct {
	plain, mitm, tunnel          *httptest.Server
	plainHits, mitmHits, tunHits *hitCounter
	tunnelRoots                  *x509.CertPool
}

func newRecorderTargets(t *testing.T) *recorderTargets {
	t.Helper()
	rt := &recorderTargets{plainHits: &hitCounter{}, mitmHits: &hitCounter{}, tunHits: &hitCounter{}}
	rt.plain = httptest.NewServer(rt.plainHits.handler("plain"))
	// The MITM target's certificate is trusted by nobody: the recorder's
	// target-side policy (no verification of targets) must keep reaching it.
	rt.mitm = httptest.NewTLSServer(rt.mitmHits.handler("mitm"))
	rt.tunnel = httptest.NewTLSServer(rt.tunHits.handler("tunnel"))
	rt.tunnelRoots = x509.NewCertPool()
	rt.tunnelRoots.AddCert(rt.tunnel.Certificate())
	t.Cleanup(func() { rt.plain.Close(); rt.mitm.Close(); rt.tunnel.Close() })
	return rt
}

func (rt *recorderTargets) hits() int32 {
	return rt.plainHits.n.Load() + rt.mitmHits.n.Load() + rt.tunHits.n.Load()
}

// do sends one request of the given kind through the recorder at addr and
// returns the status and body, or an error.
func (rt *recorderTargets) do(t *testing.T, tr *Traffic, addr, kind string) (int, string, error) {
	t.Helper()
	pu, _ := url.Parse("http://" + addr)
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	var target string
	switch kind {
	case "plain":
		target = rt.plain.URL + "/plain"
	case "mitm":
		tc.RootCAs = proxyCAPool(t, tr)
		// The MITM leaf names the target by DNS name only.
		target = strings.Replace(rt.mitm.URL, "127.0.0.1", "localhost", 1) + "/mitm"
	case "tunnel":
		tc.RootCAs = rt.tunnelRoots
		host := strings.TrimPrefix(rt.tunnel.URL, "https://")
		tr.pass.Store(hostOnly(host), struct{}{})
		target = rt.tunnel.URL + "/tunnel"
	default:
		t.Fatalf("unknown kind %q", kind)
	}
	c := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(pu), TLSClientConfig: tc, DisableKeepAlives: true,
	}}
	resp, err := c.Get(target)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), nil
}

var recorderKinds = []string{"plain", "mitm", "tunnel"}

// captureLogs sends the standard logger and go-mitmproxy's logrus output to a
// buffer for the rest of the test.
func captureLogs(t *testing.T) *lockedBuf {
	t.Helper()
	b := &lockedBuf{}
	prevStd, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(b)
	prevRus := mlog.StandardLogger().Out
	mlog.SetOutput(b)
	t.Cleanup(func() {
		log.SetOutput(prevStd)
		log.SetFlags(prevFlags)
		mlog.SetOutput(prevRus)
	})
	return b
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func assertNoSecrets(t *testing.T, where, s string, secrets ...string) {
	t.Helper()
	for _, sec := range secrets {
		if sec != "" && strings.Contains(s, sec) {
			t.Errorf("%s contains a secret (%d bytes)", where, len(sec))
		}
	}
}

// TestRecorderRefusesUnverifiedHTTPSUpstreamProxy is the #868 safety
// assertion: an https:// global egress proxy whose certificate does not verify
// (unknown issuer, wrong name, expired) gets nothing — no completed handshake,
// no CONNECT, no request, no credentials — and the target gets nothing either,
// on every path out of the recorder, with no direct fallback.
func TestRecorderRefusesUnverifiedHTTPSUpstreamProxy(t *testing.T) {
	trusted := newTestPKI(t, "trusted test CA")
	stranger := newTestPKI(t, "unknown test CA")
	now := time.Now()
	certs := map[string]tls.Certificate{
		"unknown-issuer": stranger.leaf(t, loopbackIP, nil, now.Add(-time.Hour), now.Add(time.Hour)),
		"wrong-name":     trusted.leaf(t, []net.IP{net.ParseIP("192.0.2.7")}, []string{"proxy.invalid"}, now.Add(-time.Hour), now.Add(time.Hour)),
		"expired":        trusted.leaf(t, loopbackIP, nil, now.Add(-48*time.Hour), now.Add(-24*time.Hour)),
	}
	for name, cert := range certs {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)
			up := newTLSUpstream(t, cert, upUser, upPass)
			targets := newRecorderTargets(t)
			tr, addr := startRecordingProxy(t)
			trustUpstreamRoots(tr, trusted.roots)
			if err := tr.SetUpstreamProxy(up.url(upUser, upPass)); err != nil {
				t.Fatal(err)
			}
			for _, kind := range recorderKinds {
				code, body, err := targets.do(t, tr, addr, kind)
				if err == nil && code == http.StatusOK {
					t.Errorf("%s: request succeeded through an unverified https upstream proxy: %q", kind, body)
				}
				assertNoSecrets(t, kind+" response", body, upPass, basicCred(upUser, upPass))
			}
			up.untouched(t, name)
			if n := targets.hits(); n != 0 {
				t.Errorf("%s: targets received %d request(s) — a direct fallback or an unverified upstream; want 0", name, n)
			}
			assertNoSecrets(t, "logs", logs.String(), upPass, basicCred(upUser, upPass))
		})
	}
}

// trustUpstreamRoots makes the recorder's relay verify an https:// upstream
// proxy against roots instead of the system roots (test fixtures only).
func trustUpstreamRoots(tr *Traffic, roots *x509.CertPool) { tr.upstreamRoots = roots }

// TestRecorderUsesVerifiedHTTPSUpstreamProxy: a correctly trusted https://
// proxy carries every path out of the recorder, with the proxy's own
// credentials (never the relay ticket), and the target-side policy is
// unchanged — the MITM target's certificate is trusted by nobody and is still
// reached.
func TestRecorderUsesVerifiedHTTPSUpstreamProxy(t *testing.T) {
	logs := captureLogs(t)
	pki := newTestPKI(t, "trusted test CA")
	now := time.Now()
	up := newTLSUpstream(t, pki.leaf(t, loopbackIP, nil, now.Add(-time.Hour), now.Add(time.Hour)), upUser, upPass)
	targets := newRecorderTargets(t)
	tr, addr := startRecordingProxy(t)
	trustUpstreamRoots(tr, pki.roots)
	if err := tr.SetUpstreamProxy(up.url(upUser, upPass)); err != nil {
		t.Fatal(err)
	}
	for _, kind := range recorderKinds {
		code, body, err := targets.do(t, tr, addr, kind)
		if err != nil || code != http.StatusOK || !strings.HasPrefix(body, kind+":/"+kind+":") {
			t.Fatalf("%s through a trusted https upstream proxy: code=%d body=%q err=%v", kind, code, body, err)
		}
		if strings.Contains(body, "Basic") {
			t.Errorf("%s: a Proxy-Authorization reached the target: %q", kind, body)
		}
	}
	auths, reqs := up.seen()
	if len(reqs) != len(recorderKinds) {
		t.Fatalf("upstream saw %q, want one CONNECT per path", reqs)
	}
	want := "Basic " + basicCred(upUser, upPass)
	for i, a := range auths {
		if a != want {
			t.Errorf("request %q carried Proxy-Authorization %q, want the configured proxy credentials", reqs[i], a)
		}
		if !strings.HasPrefix(reqs[i], "CONNECT ") {
			t.Errorf("upstream request %q, want CONNECT", reqs[i])
		}
	}
	if n := targets.hits(); n != int32(len(recorderKinds)) {
		t.Errorf("targets received %d requests, want %d", n, len(recorderKinds))
	}
	assertNoSecrets(t, "logs", logs.String(), upPass, basicCred(upUser, upPass), relayTicket(tr))
}

// relayTicket is the recorder relay's ticket, "" before the relay started.
func relayTicket(tr *Traffic) string {
	if tr.relayURL == nil {
		return ""
	}
	p, _ := tr.relayURL.User.Password()
	return p
}

// TestRecorderUpstreamSwitchKeepsNoStaleTrustOrCredentials walks the global
// proxy through https (trusted) → http → https (untrusted) → https (trusted,
// new credentials) → socks5 → none, checking after each switch which proxy
// got the next request and with which credentials. A switch away from https
// leaves the relay with nothing to dial.
func TestRecorderUpstreamSwitchKeepsNoStaleTrustOrCredentials(t *testing.T) {
	pki := newTestPKI(t, "trusted test CA")
	stranger := newTestPKI(t, "unknown test CA")
	now := time.Now()
	good := pki.leaf(t, loopbackIP, nil, now.Add(-time.Hour), now.Add(time.Hour))
	httpsA := newTLSUpstream(t, good, "", "") // accepts any credentials; each request's are checked below
	httpB := newUpstreamProxy(t, "user-b", "pass-b")
	httpsC := newTLSUpstream(t, stranger.leaf(t, loopbackIP, nil, now.Add(-time.Hour), now.Add(time.Hour)), "user-c", "pass-c")
	socks := newSocks5(t, "user-s", "pass-s")
	targets := newRecorderTargets(t)
	tr, addr := startRecordingProxy(t)
	trustUpstreamRoots(tr, pki.roots)

	set := func(raw string) {
		t.Helper()
		if err := tr.SetUpstreamProxy(raw); err != nil {
			t.Fatal(err)
		}
	}
	ok := func(step string) {
		t.Helper()
		code, body, err := targets.do(t, tr, addr, "plain")
		if err != nil || code != http.StatusOK {
			t.Fatalf("%s: code=%d body=%q err=%v", step, code, body, err)
		}
	}
	count := func(p *upstreamProxy) int { _, r := p.seen(); return len(r) }

	set(httpsA.url("user-a", "pass-a"))
	ok("https A")
	if a, _ := httpsA.seen(); len(a) != 1 || a[0] != "Basic "+basicCred("user-a", "pass-a") {
		t.Fatalf("https A saw %q", a)
	}
	ticket := relayTicket(tr)
	if ticket == "" {
		t.Fatal("the relay did not start for an https upstream")
	}

	set(httpB.url("user-b", "pass-b"))
	ok("http B")
	if a, _ := httpB.seen(); len(a) != 1 || a[0] != "Basic "+basicCred("user-b", "pass-b") {
		t.Fatalf("http B saw %q", a)
	}
	// With the global proxy on http://, the relay has no upstream: even a client
	// holding the ticket is refused and nothing is dialled.
	if code := relayConnect(t, tr.relayURL.Host, "Basic "+basicCred(relayUser, ticket), targets.plain.Listener.Addr().String()); code != http.StatusBadGateway {
		t.Errorf("relay with a non-https global proxy answered %d, want 502", code)
	}
	if count(httpB.upstreamProxy()) != 1 || count(httpsA.upstreamProxy) != 1 {
		t.Errorf("a proxy got a request after the switch: A=%d B=%d", count(httpsA.upstreamProxy), count(httpB.upstreamProxy()))
	}

	set(httpsC.url("user-c", "pass-c"))
	if code, body, err := targets.do(t, tr, addr, "plain"); err == nil && code == http.StatusOK {
		t.Fatalf("untrusted https C carried a request: %q", body)
	}
	httpsC.untouched(t, "https C")

	set(httpsA.url("user-a2", "pass-a2"))
	ok("https A again")
	if a, _ := httpsA.seen(); len(a) != 2 || a[1] != "Basic "+basicCred("user-a2", "pass-a2") {
		t.Fatalf("https A after the credential change saw %q", a)
	}

	set(socks.url("user-s", "pass-s"))
	ok("socks5")
	socks.mu.Lock()
	gotUser := append([]string(nil), socks.gotUser...)
	socks.mu.Unlock()
	if len(gotUser) != 1 || gotUser[0] != "user-s:pass-s" {
		t.Errorf("socks5 saw users %q", gotUser)
	}

	set("")
	before := targets.hits()
	ok("direct")
	if targets.hits() != before+1 {
		t.Error("direct request did not reach the target")
	}
	if count(httpsA.upstreamProxy) != 2 || count(httpB.upstreamProxy()) != 1 {
		t.Errorf("a proxy got a request after clearing: A=%d B=%d", count(httpsA.upstreamProxy), count(httpB.upstreamProxy()))
	}
	httpsC.untouched(t, "https C at the end")
}

// upstreamProxy returns p itself, so plain and TLS fixtures read alike.
func (p *upstreamProxy) upstreamProxy() *upstreamProxy { return p }

// relayConnect sends one CONNECT for target to the relay at addr with the given
// Proxy-Authorization ("" = none) and returns the status code.
func relayConnect(t *testing.T, addr, auth, target string) int {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if auth != "" {
		req += "Proxy-Authorization: " + auth + "\r\n"
	}
	if _, err := io.WriteString(c, req+"\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// TestUpstreamRelayAnswersOnlyTheRecorder: the relay holds the upstream
// proxy's credentials, so a local client without the ticket — or with a wrong
// one — is refused before anything is dialled. The relay is bound to loopback
// and stops with the recorder.
func TestUpstreamRelayAnswersOnlyTheRecorder(t *testing.T) {
	pki := newTestPKI(t, "trusted test CA")
	now := time.Now()
	up := newTLSUpstream(t, pki.leaf(t, loopbackIP, nil, now.Add(-time.Hour), now.Add(time.Hour)), upUser, upPass)
	targets := newRecorderTargets(t)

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
	waitListening(t, addr)
	trustUpstreamRoots(tr, pki.roots)
	if err := tr.SetUpstreamProxy(up.url(upUser, upPass)); err != nil {
		t.Fatal(err)
	}
	if code, body, err := targets.do(t, tr, addr, "plain"); err != nil || code != http.StatusOK {
		t.Fatalf("recorder through the relay: code=%d body=%q err=%v", code, body, err)
	}
	relayAddr := tr.relayURL.Host
	if h, _, _ := net.SplitHostPort(relayAddr); h != "127.0.0.1" {
		t.Fatalf("relay listens on %s, want loopback", relayAddr)
	}
	target := targets.plain.Listener.Addr().String()
	for name, auth := range map[string]string{
		"no ticket":    "",
		"wrong ticket": "Basic " + basicCred(relayUser, "not-the-ticket"),
		"proxy creds":  "Basic " + basicCred(upUser, upPass),
	} {
		if code := relayConnect(t, relayAddr, auth, target); code != http.StatusProxyAuthRequired {
			t.Errorf("%s: relay answered %d, want 407", name, code)
		}
	}
	if _, reqs := up.seen(); len(reqs) != 1 {
		t.Errorf("upstream saw %q, want only the recorder's request", reqs)
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if c, err := net.DialTimeout("tcp", relayAddr, time.Second); err == nil {
		c.Close()
		t.Error("the relay still accepts connections after the recorder closed")
	}
}

func waitListening(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not start listening: %v", addr, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestForwarderVerifiesHTTPSUpstreamProxy: the tools' egress forwarder keeps
// verifying an https:// proxy on both its paths (CONNECT and absolute-URI).
func TestForwarderVerifiesHTTPSUpstreamProxy(t *testing.T) {
	pki := newTestPKI(t, "trusted test CA")
	now := time.Now()
	good := pki.leaf(t, loopbackIP, nil, now.Add(-time.Hour), now.Add(time.Hour))
	target := plainTarget(t)
	tlsT, tlsRoots := tlsTarget(t)

	t.Run("system roots refuse an unknown issuer", func(t *testing.T) {
		up := newTLSUpstream(t, good, upUser, upPass)
		raw := up.url(upUser, upPass)
		f, logs := startForwarder(t, &raw)
		c := toolClient(f, tlsRoots)
		for _, u := range []string{target.URL + "/x", tlsT.URL + "/y"} {
			if resp, err := c.Get(u); err == nil {
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					t.Errorf("GET %s succeeded through an unverified proxy", u)
				}
			}
		}
		up.untouched(t, "forwarder")
		assertNoSecrets(t, "forwarder logs", logs.String(), upPass, basicCred(upUser, upPass))
	})
	t.Run("trusted roots", func(t *testing.T) {
		up := newTLSUpstream(t, good, upUser, upPass)
		raw := up.url(upUser, upPass)
		f, _ := startForwarder(t, &raw)
		f.proxyTLS = &tls.Config{RootCAs: pki.roots}
		f.tr.TLSClientConfig = f.proxyTLSConfig("")
		c := toolClient(f, tlsRoots)
		if code, body := get(t, c, target.URL+"/x"); code != http.StatusOK || !strings.HasPrefix(body, "target:/x") {
			t.Fatalf("plain via trusted https proxy: %d %q", code, body)
		}
		if code, body := get(t, c, tlsT.URL+"/y"); code != http.StatusOK || body != "tls-target" {
			t.Fatalf("CONNECT via trusted https proxy: %d %q", code, body)
		}
		auths, _ := up.seen()
		for _, a := range auths {
			if a != "Basic "+basicCred(upUser, upPass) {
				t.Errorf("upstream got Proxy-Authorization %q", a)
			}
		}
	})
}

// TestRecorderNeverHandsGoMitmproxyAnHTTPSUpstream guards the boundary itself:
// go-mitmproxy applies the recorder's "accept any target certificate" setting
// to an https:// upstream proxy, so it must never be given one. Every scheme
// spelling of an https proxy goes to the loopback relay; http, socks5 and
// "none" pass through unchanged.
func TestRecorderNeverHandsGoMitmproxyAnHTTPSUpstream(t *testing.T) {
	tr, _ := startRecordingProxy(t)
	cases := []struct {
		raw       string
		wantRelay bool
	}{
		{"https://proxy.invalid:3128", true},
		{"HTTPS://proxy.invalid:3128", true},
		{"https://u:p@proxy.invalid", true},
		{"https://192.0.2.1:8443", true},
		{"http://proxy.invalid:3128", false},
		{"socks5://u:p@proxy.invalid:1080", false},
		{"", false},
	}
	for _, c := range cases {
		if err := tr.SetUpstreamProxy(c.raw); err != nil {
			t.Fatalf("%q: %v", c.raw, err)
		}
		got, err := tr.recorderUpstream(nil)
		if err != nil {
			t.Fatalf("%q: %v", c.raw, err)
		}
		if got != nil && strings.EqualFold(got.Scheme, "https") {
			t.Errorf("%q: go-mitmproxy was given an https upstream %s", c.raw, got.Redacted())
		}
		isRelay := got != nil && got.Host == tr.relayURL.Host && got.User.Username() == relayUser
		if isRelay != c.wantRelay {
			t.Errorf("%q: relay=%v, want %v (got %v)", c.raw, isRelay, c.wantRelay, got.Redacted())
		}
		if c.wantRelay {
			if h, _, _ := net.SplitHostPort(got.Host); h != "127.0.0.1" || got.Scheme != "http" {
				t.Errorf("%q: relay URL %s is not plain http on loopback", c.raw, got.Redacted())
			}
		}
	}
}

// TestProxyTLSConfigAlwaysVerifies: whatever base configuration a Forwarder is
// given, the handshake with an https:// proxy verifies the chain and the name.
func TestProxyTLSConfigAlwaysVerifies(t *testing.T) {
	for name, base := range map[string]*tls.Config{
		"nil (system roots)": nil,
		"insecure base":      {InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
		"custom roots":       {RootCAs: x509.NewCertPool()},
	} {
		f := &Forwarder{proxyTLS: base}
		c := f.proxyTLSConfig("proxy.invalid")
		if c.InsecureSkipVerify {
			t.Errorf("%s: InsecureSkipVerify is set", name)
		}
		if c.ServerName != "proxy.invalid" {
			t.Errorf("%s: ServerName %q", name, c.ServerName)
		}
		if c.MinVersion < tls.VersionTLS12 {
			t.Errorf("%s: MinVersion %x", name, c.MinVersion)
		}
		if name == "insecure base" && !base.InsecureSkipVerify {
			t.Errorf("%s: the base configuration was modified instead of cloned", name)
		}
	}
}

// TestRecorderUpstreamHotSwitchUnderLoad switches the global proxy between a
// trusted and an untrusted https:// proxy while requests run in parallel (run
// with -race): the untrusted proxy must never complete a handshake or see a
// request, whatever the interleaving.
func TestRecorderUpstreamHotSwitchUnderLoad(t *testing.T) {
	pki := newTestPKI(t, "trusted test CA")
	stranger := newTestPKI(t, "unknown test CA")
	now := time.Now()
	good := newTLSUpstream(t, pki.leaf(t, loopbackIP, nil, now.Add(-time.Hour), now.Add(time.Hour)), "", "")
	bad := newTLSUpstream(t, stranger.leaf(t, loopbackIP, nil, now.Add(-time.Hour), now.Add(time.Hour)), "", "")
	targets := newRecorderTargets(t)
	tr, addr := startRecordingProxy(t)
	trustUpstreamRoots(tr, pki.roots)
	goodURL, badURL := good.url(upUser, upPass), bad.url("bad-user", "bad-pass")
	if err := tr.SetUpstreamProxy(goodURL); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var switcher, workers sync.WaitGroup
	switcher.Add(1)
	go func() {
		defer switcher.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			raw := goodURL
			if i%2 == 1 {
				raw = badURL
			}
			_ = tr.SetUpstreamProxy(raw)
			time.Sleep(2 * time.Millisecond)
		}
	}()
	var okCount atomic.Int32
	for w := 0; w < 4; w++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := 0; i < 8; i++ {
				if code, _, err := targets.do(t, tr, addr, "plain"); err == nil && code == http.StatusOK {
					okCount.Add(1)
				}
			}
		}()
	}
	finished := make(chan struct{})
	go func() { workers.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(60 * time.Second):
		t.Fatal("hot-switch workers did not finish")
	}
	close(stop)
	switcher.Wait()
	bad.untouched(t, "untrusted proxy during hot switching")
	auths, _ := good.seen()
	for _, a := range auths {
		if a != "Basic "+basicCred(upUser, upPass) {
			t.Errorf("trusted proxy got Proxy-Authorization %q (stale or foreign credentials)", a)
		}
	}
	if n := targets.hits(); n != okCount.Load() {
		t.Errorf("targets received %d requests but %d succeeded: a request went another way", n, okCount.Load())
	}
	t.Logf("%d of 32 requests succeeded through the trusted proxy", okCount.Load())
}
