// Package evidenceid derives the public identifiers of finding evidence
// snapshots (B2, #656).
//
// A snapshot's internal ID is the SHA-256 of its stored content, request head
// included. For a snapshot frozen before #656 that head may hold a proxy
// credential, while every other hashed field is served, so the raw ID would let
// a reader test guessed credentials offline. The raw ID therefore stays inside
// the server (integrity checks, archive restore, privileged task archives) and
// every ordinary interface shows Public(raw) instead: an HMAC-SHA-256 of the raw
// ID under a server-managed secret, with domain separation and a versioned
// prefix. Without the secret a public ID says nothing about the content.
//
// Nothing looks a snapshot up by its public ID: the API, the agent tools and the
// detection tools address evidence by finding and binding id and check access
// on those, so authorization never depends on the secrecy of an identifier and
// no lookup can answer "exists" for a guessed ID.
//
// The secret is a file of 32 random bytes (hex), <data>/secrets/evidence-id.key:
// on the persistent data volume, in a root-only 0700 directory that the file
// manager, task archives, worker mounts and agent tools never reach (see the
// server's keyring.go). It is created automatically only for a store that holds
// no evidence yet; with evidence present a missing or unusable key is reported
// and no IDs are served until an administrator restores it or rotates
// explicitly. Rotation changes every public ID shown from then on; it changes no
// stored data, no internal ID and no integrity check. A new scheme or
// derivation gets a new Prefix and Domain.
package evidenceid

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

const (
	// Domain separates this HMAC from any other use of the secret.
	Domain = "artex/evidence-public-id/v1"
	// Prefix marks a public ID and its scheme version. A raw ID is 64 hex
	// characters with no prefix, so the two cannot be confused.
	Prefix = "ev1_"
	// Scheme names the derivation, served beside the IDs.
	Scheme = "hmac-sha256/v1"
	// KeyFilename is the secret's file name.
	KeyFilename = "evidence-id.key"
	// SecretsDir is the root-only directory under the data directory that
	// holds it.
	SecretsDir = "secrets"
	keyBytes   = 32
)

var key atomic.Pointer[[]byte]

// SetKey installs the secret; nil uninstalls it. Until one is set Public
// returns "": no ID is shown rather than a raw one.
func SetKey(k []byte) {
	if k == nil {
		key.Store(nil)
		return
	}
	c := append([]byte(nil), k...)
	key.Store(&c)
}

// Public returns the public ID of the snapshot whose internal ID is raw, or ""
// when raw is empty or no secret is installed.
func Public(raw string) string {
	k := key.Load()
	if raw == "" || k == nil || len(*k) == 0 {
		return ""
	}
	m := hmac.New(sha256.New, *k)
	m.Write([]byte(Domain))
	m.Write([]byte{0})
	m.Write([]byte(raw))
	return Prefix + hex.EncodeToString(m.Sum(nil)[:16])
}

// Key states reported by Manager.Status.
const (
	StateOK      = "ok"      // a valid key is installed and IDs are served
	StateMissing = "missing" // no key file while evidence exists: no IDs served
	StateInvalid = "invalid" // the key file is empty, short or malformed: no IDs served
)

// ErrKeyMissing is returned by ReadKey when there is no usable key file.
var ErrKeyMissing = errors.New("evidence id key is missing")

// ReadKey reads the key at path. A missing file is ErrKeyMissing; a file that
// is empty, short or malformed (a crash or a concurrent writer under an older
// build) is an error wrapping ErrKeyMissing too, so it is never taken as valid.
// A file that is not a regular file is refused.
func ReadKey(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrKeyMissing
	}
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("evidence id key %s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(k) < keyBytes {
		return nil, fmt.Errorf("evidence id key %s is empty or malformed: %w", path, ErrKeyMissing)
	}
	return k, nil
}

// NewKey returns a fresh random key.
func NewKey() ([]byte, error) {
	buf := make([]byte, keyBytes)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("generate evidence id key: %w", err)
	}
	return buf, nil
}

// writeTemp writes k (hex) to a new 0600 temporary file in dir and syncs it.
func writeTemp(dir string, k []byte) (string, error) {
	f, err := os.CreateTemp(dir, "."+KeyFilename+".tmp-*")
	if err != nil {
		return "", err
	}
	_, werr := f.WriteString(hex.EncodeToString(k))
	cerr := f.Chmod(0o600)
	serr := f.Sync()
	clerr := f.Close()
	if err := errors.Join(werr, cerr, serr, clerr); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// CreateKey writes k to path only if path does not exist: a synced temporary
// file is hard-linked to the final name, which is atomic and fails if the name
// exists, so a crash or a concurrent start never leaves an empty or partial
// key. It returns fs.ErrExist when another writer got there first.
func CreateKey(path string, k []byte) error {
	dir := filepath.Dir(path)
	tmp, err := writeTemp(dir, k)
	if err != nil {
		return fmt.Errorf("write evidence id key: %w", err)
	}
	defer os.Remove(tmp)
	if err := os.Link(tmp, path); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

// ReplaceKey writes k over path atomically (synced temporary file, rename).
// It is used only by an explicit rotation or by replacing an unusable key on a
// store without evidence.
func ReplaceKey(path string, k []byte) error {
	dir := filepath.Dir(path)
	tmp, err := writeTemp(dir, k)
	if err != nil {
		return fmt.Errorf("write evidence id key: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	syncDir(dir)
	return nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}
