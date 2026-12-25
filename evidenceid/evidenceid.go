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
// The secret is a file of 32 random bytes (hex) beside the JWT signing key, in
// the server's key directory and never in the data directory, which agent tools
// can read. It is created on first start with mode 0600. Back it up with
// jwt.key. Losing or rotating it (delete it, restart) changes every public ID
// shown from then on; it changes no stored data, no internal ID and no
// integrity check, and public IDs already copied elsewhere simply stop matching.
// A new scheme or derivation gets a new Prefix and Domain.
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
	// KeyFilename is the secret's file name in the key directory.
	KeyFilename = "evidence-id.key"
	keyBytes    = 32
)

var key atomic.Pointer[[]byte]

// SetKey installs the secret. Until it is set Public returns "": no ID is shown
// rather than a raw one.
func SetKey(k []byte) {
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

// LoadOrCreateKey reads the secret from dir/KeyFilename, creating it (0600,
// exclusive create, so two starting processes agree on one secret) when it does
// not exist. A file that exists but is not a regular file or holds too short a
// key is an error, never silently replaced.
func LoadOrCreateKey(dir string) ([]byte, error) {
	path := filepath.Join(dir, KeyFilename)
	if k, err := readKey(path); err == nil || !errors.Is(err, fs.ErrNotExist) {
		return k, err
	}
	buf := make([]byte, keyBytes)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("generate evidence id key: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return readKey(path)
	}
	if err != nil {
		return nil, fmt.Errorf("write evidence id key: %w", err)
	}
	_, werr := f.WriteString(hex.EncodeToString(buf))
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("write evidence id key: %w", err)
	}
	return buf, nil
}

func readKey(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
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
		return nil, fmt.Errorf("evidence id key %s is malformed", path)
	}
	return k, nil
}
