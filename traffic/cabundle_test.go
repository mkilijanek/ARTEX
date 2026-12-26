//go:build unix

package traffic

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// standIn is a CA in the role of a public root: the "system" trust store holds it and a target's
// certificate is issued by it.
type standIn struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newStandIn(t *testing.T) standIn {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "stand-in public root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return standIn{c, key}
}

func (s standIn) leaf(t *testing.T, host string) (*x509.Certificate, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(8), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.cert, &key.PublicKey, s.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// standInRoots points systemRootsFile at a trust store holding one stand-in root, with a private key
// and a non-certificate block around it that must never reach the bundle.
func standInRoots(t *testing.T) standIn {
	t.Helper()
	s := newStandIn(t)
	keyDER, err := x509.MarshalECPrivateKey(s.key)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	_ = pem.Encode(&b, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: s.cert.Raw})
	_ = pem.Encode(&b, &pem.Block{Type: "X509 CRL", Bytes: []byte("junk")})
	f := filepath.Join(t.TempDir(), "ca-certificates.crt")
	if err := os.WriteFile(f, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	prev := systemRootsFile
	systemRootsFile = f
	t.Cleanup(func() { systemRootsFile = prev })
	return s
}

func poolFrom(t *testing.T, file string) *x509.CertPool {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		t.Fatalf("%s holds no certificate", file)
	}
	return p
}

// The bundle holds the system roots and the CA, certificates only, mode 0644 under umask 077, and
// CABundlePath names it; NODE_EXTRA_CA_CERTS-style consumers keep the CA-only file.
func TestPublishCAWritesTheBundle(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	root := standInRoots(t)
	tr, data := openForCA(t)
	pub := filepath.Join(data, "public")
	if err := tr.PublishCA(pub); err != nil {
		t.Fatal(err)
	}
	ca := tr.CACertPath()
	bundle := filepath.Join(pub, caBundleName)
	if got := CABundlePath(ca); got != bundle {
		t.Fatalf("CABundlePath = %q, want %q", got, bundle)
	}
	fi, err := os.Lstat(bundle)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
		t.Fatalf("bundle: %v %v, want a regular 0644 file", fi, err)
	}
	raw, _ := os.ReadFile(bundle)
	// PEM headers only: base64 bodies can contain any letters ("CRL", "KEY") by chance
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "-----") && line != "-----BEGIN CERTIFICATE-----" && line != "-----END CERTIFICATE-----" {
			t.Fatalf("the bundle holds a block that is not a certificate: %q", line)
		}
	}
	// every block is a certificate that parses: the stand-in root and the CA, nothing else
	var n int
	for rest := raw; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		n++
		if _, err := x509.ParseCertificate(blk.Bytes); blk.Type != "CERTIFICATE" || err != nil {
			t.Fatalf("bundle block %d (%s) is not a certificate: %v", n, blk.Type, err)
		}
	}
	if n != 2 {
		t.Fatalf("the bundle holds %d certificates, want 2 (the system root and the CA)", n)
	}
	pool := poolFrom(t, bundle)
	// a target certificate issued by the system root verifies (a host the proxy tunnels)
	leaf, _ := root.leaf(t, "public.example")
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "public.example"}); err != nil {
		t.Errorf("the bundle does not verify a certificate of the system roots: %v", err)
	}
	// the proxy's CA verifies (an intercepted host is re-signed by it)
	caPEM, _ := os.ReadFile(ca)
	blk, _ := pem.Decode(caPEM)
	caCert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := caCert.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Errorf("the bundle does not hold the proxy's CA: %v", err)
	}
	// the CA-only file is unchanged: it does not verify the system root's certificate
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: poolFrom(t, ca), DNSName: "public.example"}); err == nil {
		t.Error("the CA-only file verifies a certificate of the system roots")
	}
}

// Without readable system roots there is no bundle: an older one is removed (it could name a CA that
// is no longer the proxy's), PublishCA still publishes the CA, and CABundlePath falls back to it.
func TestPublishCAWithoutSystemRootsRemovesTheBundle(t *testing.T) {
	standInRoots(t)
	tr, data := openForCA(t)
	pub := filepath.Join(data, "public")
	if err := tr.PublishCA(pub); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(pub, caBundleName)
	if _, err := os.Lstat(bundle); err != nil {
		t.Fatalf("no bundle on the first publish: %v", err)
	}
	systemRootsFile = filepath.Join(t.TempDir(), "missing.crt")
	if err := tr.PublishCA(pub); err != nil {
		t.Fatalf("PublishCA failed without system roots: %v", err)
	}
	if _, err := os.Lstat(bundle); !os.IsNotExist(err) {
		t.Fatalf("the older bundle was kept: %v", err)
	}
	if got := CABundlePath(tr.CACertPath()); got != tr.CACertPath() {
		t.Fatalf("CABundlePath = %q, want the CA %q", got, tr.CACertPath())
	}
	if got := CABundlePath(""); got != "" {
		t.Fatalf("CABundlePath(\"\") = %q", got)
	}
}

// Through the real proxy, a client whose only trust is the bundle (as requests with
// REQUESTS_CA_BUNDLE, httpx with SSL_CERT_FILE, curl with CURL_CA_BUNDLE) verifies an intercepted host
// and a host the proxy tunnels; with the CA-only file the tunnelled host fails.
func TestBundleVerifiesInterceptedAndPassthroughHosts(t *testing.T) {
	root := standInRoots(t)
	_, leafTLS := root.leaf(t, "localhost")
	srv := &http.Server{
		Handler:      http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }),
		TLSConfig:    &tls.Config{Certificates: []tls.Certificate{leafTLS}},
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	tln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(tln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	target := "https://localhost:" + strconv.Itoa(tln.Addr().(*net.TCPAddr).Port) + "/"

	pln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pln.Addr().String()
	_ = pln.Close()
	data := t.TempDir()
	tr, err := Open(filepath.Join(data, "traffic"), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	if err := tr.PublishCA(filepath.Join(data, "public")); err != nil {
		t.Fatal(err)
	}
	go func() { _ = tr.Start() }()
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			_ = c.Close()
			break
		}
		if i == 100 {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	pu, _ := url.Parse(tr.ProxyAddr())
	get := func(roots *x509.CertPool) (string, error) {
		c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true,
		}}
		resp, err := c.Get(target)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.TLS.PeerCertificates[0].Issuer.CommonName, nil
	}
	bundle := poolFrom(t, CABundlePath(tr.CACertPath()))
	caOnly := poolFrom(t, tr.CACertPath())

	issuer, err := get(bundle)
	if err != nil {
		t.Fatalf("intercepted host with the bundle: %v", err)
	}
	if issuer == root.cert.Subject.CommonName {
		t.Fatal("the request was not intercepted")
	}
	tr.pass.Store("localhost", struct{}{})
	issuer, err = get(bundle)
	if err != nil {
		t.Fatalf("passthrough host with the bundle: %v", err)
	}
	if issuer != root.cert.Subject.CommonName {
		t.Fatalf("passthrough host shows issuer %q, want the target's own", issuer)
	}
	if _, err := get(caOnly); err == nil {
		t.Fatal("the CA-only file verified a passthrough host: the test does not exercise passthrough")
	}
}

// CABundlePath trusts only a regular file: a link or a directory at the bundle's name (planted by
// whoever can write the folder) is ignored and the tools keep the CA.
func TestCABundlePathIgnoresALinkOrDirectory(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, caPublicName)
	if err := os.WriteFile(ca, []byte("ca"), 0o644); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "attacker.pem")
	if err := os.WriteFile(other, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, caBundleName)
	if err := os.Symlink(other, bundle); err != nil {
		t.Fatal(err)
	}
	if got := CABundlePath(ca); got != ca {
		t.Fatalf("CABundlePath with a linked bundle = %q, want the CA %q", got, ca)
	}
	if err := os.Remove(bundle); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(bundle, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := CABundlePath(ca); got != ca {
		t.Fatalf("CABundlePath with a directory at the bundle's name = %q, want the CA %q", got, ca)
	}
	// a CA path that is not the published copy (the store's, before PublishCA) never gets a bundle
	store := filepath.Join(dir, "mitmproxy-ca-cert.pem")
	if got := CABundlePath(store); got != store {
		t.Fatalf("CABundlePath(store) = %q", got)
	}
}
