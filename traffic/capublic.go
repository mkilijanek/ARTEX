package traffic

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
)

const (
	caStoreName  = "mitmproxy-ca-cert.pem"
	caPublicName = "traffic-ca-cert.pem"
	caBundleName = "traffic-ca-bundle.pem"
	maxCACert    = 1 << 20
	maxRoots     = 16 << 20
)

// systemRootsFile is the image's system trust store; tests replace it.
var systemRootsFile = "/etc/ssl/certs/ca-certificates.crt"

// PublishCA copies the CA certificate (never the key) from the store to publicDir/traffic-ca-cert.pem,
// so the tool user can read it: the store is closed to that user. CACertPath returns the copy from
// then on. The copy is the server's (mode 0644) and is written to a temporary file under a random
// name that is then renamed over the published name, all through os.Root, so a link planted at the
// published name, at a temporary name or as the folder itself is never written through. A failure
// leaves CACertPath as it was. Next to the copy it writes traffic-ca-bundle.pem, the system roots plus the
// CA (see CABundlePath); a bundle that cannot be built is logged and removed, and only a stale bundle that
// cannot be removed makes PublishCA fail after the certificate was published.
func (t *Traffic) PublishCA(publicDir string) error {
	cert, err := t.readCA()
	if err != nil {
		return err
	}
	parent, err := os.OpenRoot(filepath.Dir(publicDir))
	if err != nil {
		return fmt.Errorf("publish the CA certificate: %w", err)
	}
	defer parent.Close()
	base := filepath.Base(publicDir)
	created := true
	if err := parent.Mkdir(base, 0o755); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("publish the CA certificate: %w", err)
		}
		created = false
	}
	lfi, err := parent.Lstat(base)
	if err != nil {
		return fmt.Errorf("publish the CA certificate: %w", err)
	}
	if !lfi.IsDir() {
		return fmt.Errorf("publish the CA certificate: %s is not a directory (a link or a file)", publicDir)
	}
	pub, err := parent.OpenRoot(base)
	if err != nil {
		return fmt.Errorf("publish the CA certificate: %w", err)
	}
	defer pub.Close()
	if pfi, err := pub.Stat("."); err != nil || !os.SameFile(lfi, pfi) {
		return fmt.Errorf("publish the CA certificate: %s changed while it was being opened", publicDir)
	}
	// Mkdir applies the umask: a folder created here gets 0755 whatever it is (issue 633), so the tool user can
	// reach the certificate. It is changed through the opened folder, never a path; an existing folder keeps the
	// mode the operator gave it.
	if created {
		if err := pub.Chmod(".", 0o755); err != nil {
			return fmt.Errorf("publish the CA certificate: %w", err)
		}
	}
	if err := writePublic(pub, caPublicName, cert); err != nil {
		return fmt.Errorf("publish the CA certificate: %w", err)
	}
	t.caPublic.Store(filepath.Join(publicDir, caPublicName))
	// The bundle: the system roots plus the CA, for the tools whose CA variable replaces the default trust
	// store (SSL_CERT_FILE, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, GIT_SSL_CAINFO). Through the proxy they then
	// verify an intercepted host (the CA) and a host the proxy tunnels unchanged (the system roots). Without it
	// they fall back to the CA alone (CABundlePath); a bundle that cannot be rebuilt is removed, so an older one
	// can never name a CA that is no longer the proxy's.
	if err := publishBundle(pub, cert); err != nil {
		if rmErr := pub.Remove(caBundleName); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
			return fmt.Errorf("publish the CA bundle: %w; an older bundle could not be removed: %v", err, rmErr)
		}
		log.Printf("[traffic] the CA bundle could not be published, tools trust the CA alone (a host the proxy tunnels fails verification): %v", err)
	}
	return nil
}

// publishBundle writes caBundleName: every certificate of the system trust store, then the CA's. Only
// CERTIFICATE blocks are copied, so nothing else (a private key above all) can reach the bundle.
func publishBundle(pub *os.Root, cert []byte) error {
	roots, err := readSystemRoots()
	if err != nil {
		return err
	}
	ca := certBlocks(cert)
	if len(ca) == 0 {
		return errors.New("the CA file holds no certificate")
	}
	return writePublic(pub, caBundleName, append(roots, ca...))
}

func readSystemRoots() ([]byte, error) {
	f, err := os.Open(systemRootsFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRoots+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxRoots {
		return nil, fmt.Errorf("%s is too large", systemRootsFile)
	}
	roots := certBlocks(b)
	if len(roots) == 0 {
		return nil, fmt.Errorf("%s holds no certificate", systemRootsFile)
	}
	return roots, nil
}

// certBlocks re-encodes the CERTIFICATE blocks of b and drops everything else.
func certBlocks(b []byte) []byte {
	var out bytes.Buffer
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return out.Bytes()
		}
		if blk.Type == "CERTIFICATE" && len(blk.Headers) == 0 {
			_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes})
		}
	}
}

// CABundlePath is the file a tool whose CA variable replaces its trust store should use: the bundle
// published next to caCert (system roots plus the CA), or caCert itself when there is none.
func CABundlePath(caCert string) string {
	if caCert == "" || filepath.Base(caCert) != caPublicName {
		return caCert
	}
	bundle := filepath.Join(filepath.Dir(caCert), caBundleName)
	if fi, err := os.Lstat(bundle); err == nil && fi.Mode().IsRegular() {
		return bundle
	}
	return caCert
}

// writePublic writes data to name in pub (mode 0644 whatever the umask) through a temporary file under a
// random name that is then renamed over name, so a link planted at either name is never written through.
func writePublic(pub *os.Root, name string, data []byte) error {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return err
	}
	tmp := "." + name + "." + hex.EncodeToString(raw[:])
	f, err := pub.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|noFollow, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		_ = pub.Remove(tmp)
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		_ = pub.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = pub.Remove(tmp)
		return err
	}
	if err := pub.Rename(tmp, name); err != nil {
		_ = pub.Remove(tmp)
		return err
	}
	return nil
}

// readCA reads the certificate from the store without following a link.
func (t *Traffic) readCA() ([]byte, error) {
	root, err := os.OpenRoot(filepath.Join(t.dir, "_ca"))
	if err != nil {
		return nil, fmt.Errorf("publish the CA certificate: %w", err)
	}
	defer root.Close()
	lfi, err := root.Lstat(caStoreName)
	if err != nil {
		return nil, fmt.Errorf("publish the CA certificate: %w", err)
	}
	if !lfi.Mode().IsRegular() {
		return nil, errors.New("publish the CA certificate: the certificate file is not a regular file")
	}
	f, err := root.OpenFile(caStoreName, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return nil, fmt.Errorf("publish the CA certificate: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxCACert+1))
	if err != nil {
		return nil, fmt.Errorf("publish the CA certificate: %w", err)
	}
	if len(b) == 0 || len(b) > maxCACert {
		return nil, errors.New("publish the CA certificate: the certificate file is empty or too large")
	}
	return b, nil
}
