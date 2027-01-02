package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/mkilijanek/artex/traffic"
)

// testCA is a CA that stands in for a public root: the target's certificate is issued by it, and
// the test puts it in the "system" roots.
func testCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "stand-in public root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func leafFor(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, host string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestHTTPToolRecordingProxyTrustsSystemRootsOnPassthrough runs the http tool's transport through
// the real recording proxy. An intercepted host verifies against the proxy's CA; once the proxy
// has moved the host to passthrough (here because its first answer is malformed, a proxy-caused
// error), the target's own certificate must verify against the system roots.
func TestHTTPToolRecordingProxyTrustsSystemRootsOnPassthrough(t *testing.T) {
	ca, caKey := testCA(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	prev := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) { return roots.Clone(), nil }
	t.Cleanup(func() { systemCertPool = prev })

	// The target: HTTP/1.1 over TLS for "localhost". /break answers malformed, which makes the proxy
	// move the host to passthrough; every other path answers 200.
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/break" {
				c, buf, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_, _ = buf.WriteString("garbage\r\n\r\n")
					_ = buf.Flush()
					_ = c.Close()
				}
				return
			}
			_, _ = io.WriteString(w, "ok")
		}),
		TLSConfig:    &tls.Config{Certificates: []tls.Certificate{leafFor(t, ca, caKey, "localhost")}},
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	tln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(tln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	targetURL := "https://localhost:" + strconv.Itoa(tln.Addr().(*net.TCPAddr).Port) + "/"

	pln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := pln.Addr().String()
	_ = pln.Close()
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	if err := tr.PublishCA(filepath.Join(dir, "public")); err != nil {
		t.Fatal(err)
	}
	go func() { _ = tr.Start() }()
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", proxyAddr)
		if err == nil {
			_ = c.Close()
			break
		}
		if i == 100 {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	s := &Server{m: &Manager{traffic: tr, trafficOn: true}}
	transport, proxyStr, _ := s.httpProxyTransport(httpExec{UseRecordingProxy: true})
	// ProxyAddr is a URL already ("http://host:port"); the tool must not prefix a second scheme.
	if transport == nil || proxyStr != "http://"+proxyAddr {
		t.Fatalf("transport=%v proxy=%q, want the recording proxy", transport, proxyStr)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
	get := func(path string) (*http.Response, error) {
		resp, err := client.Get(targetURL + path)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		return resp, err
	}

	// Intercepted: the proxy re-signs, the client verifies its CA.
	resp, err := get("")
	if err != nil {
		t.Fatalf("intercepted request: %v", err)
	}
	if resp.StatusCode != http.StatusOK || resp.TLS.PeerCertificates[0].Issuer.CommonName == ca.Subject.CommonName {
		t.Fatalf("first request was not intercepted: %s, issuer %q", resp.Status, resp.TLS.PeerCertificates[0].Issuer.CommonName)
	}
	// Guard (GHSA-gxx4): a target answering garbage is the target's fault and must NOT move the host
	// to passthrough; the next requests are still re-signed by the proxy (and so recorded).
	_, _ = get("break")
	transport.CloseIdleConnections()
	for i := 0; i < 3; i++ {
		resp, err = get("")
		if err != nil {
			t.Fatalf("request after a garbage answer: %v", err)
		}
		if resp.StatusCode != http.StatusOK || resp.TLS.PeerCertificates[0].Issuer.CommonName == ca.Subject.CommonName {
			t.Fatalf("a garbage answer moved the host to passthrough: %s, issuer %q", resp.Status, resp.TLS.PeerCertificates[0].Issuer.CommonName)
		}
		transport.CloseIdleConnections()
	}
	// Move the host to passthrough directly: a malformed answer is the target's fault and no longer
	// opens a passthrough window (GHSA-gxx4), so it cannot be the trigger here.
	tr.PassthroughHostForTest("localhost")
	transport.CloseIdleConnections()

	// Passthrough: the target's own certificate, issued by the "public" root.
	var last error
	for i := 0; i < 20; i++ {
		resp, err = get("")
		if err == nil && resp.StatusCode == http.StatusOK && resp.TLS.PeerCertificates[0].Issuer.CommonName == ca.Subject.CommonName {
			return
		}
		last = err
		if err == nil {
			last = errors.New(resp.Status + " issuer " + resp.TLS.PeerCertificates[0].Issuer.CommonName)
		}
		transport.CloseIdleConnections()
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("passthrough request did not verify against the system roots: %v", last)
}

// TestRecordingProxyRootsFallsBackToTheCA keeps the CA when the system roots cannot be loaded.
func TestRecordingProxyRootsFallsBackToTheCA(t *testing.T) {
	ca, _ := testCA(t)
	prev := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) { return nil, errors.New("no system roots") }
	t.Cleanup(func() { systemCertPool = prev })
	pem := pemCert(ca)
	pool := recordingProxyRoots(pem)
	if pool == nil {
		t.Fatal("nil pool")
	}
	if _, err := ca.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Fatalf("the CA is not trusted in the fallback pool: %v", err)
	}
	if recordingProxyRoots([]byte("not a certificate")) != nil {
		t.Fatal("a pool came back for input without a certificate")
	}
}

func pemCert(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}
