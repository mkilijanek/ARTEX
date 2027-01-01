package server

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/mkilijanek/artex/db"
)

// sessionKeyInfo is the HKDF domain-separation label of the session-signing key.
const sessionKeyInfo = "artex/session-signing-key/v1"

// deriveSessionKey is the HS256 key of a session token (Q-WVW6 variant E, GHSA-wvw6-2jj4-h35g). It is
// HKDF-SHA256 with the database secret as the input keying material, jwt.key as the salt and a fixed
// info label: the extract step is HMAC(jwt.key, dbSecret), so neither input alone reproduces the key.
func deriveSessionKey(fileKey, dbSecret []byte) ([]byte, error) {
	if len(fileKey) == 0 {
		return nil, errors.New("the jwt.key half of the session key is empty")
	}
	if len(dbSecret) < db.SigningSecretBytes {
		return nil, errors.New("the database half of the session key is missing or short")
	}
	k, err := hkdf.Key(sha256.New, dbSecret, fileKey, sessionKeyInfo, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("derive the session key: %w", err)
	}
	return k, nil
}

// sessionKey returns the effective signing key. The database half is read on every call and is never
// cached or created here, so a secret that is gone or unreadable refuses both issuing and verifying
// (fail closed); there is no fallback to jwt.key alone. Creation is db.Open's job, once, at start.
func (s *Server) sessionKey() ([]byte, error) {
	var sec []byte
	var err error
	switch {
	case s.secretSrc != nil:
		sec, err = s.secretSrc()
	case s.m != nil && s.m.pg != nil:
		sec, err = s.m.pg.SigningSecret()
	default:
		err = errors.New("no database to read the session key from")
	}
	if err != nil {
		return nil, err
	}
	return deriveSessionKey(s.jwtKey, sec)
}

// sessionKeyLogEvery bounds the log line of an unavailable session key to one per interval.
const sessionKeyLogEvery = time.Minute

var (
	sessionKeyLogMu   sync.Mutex
	sessionKeyLogLast time.Time
)

// logSessionKeyUnavailable logs that the key cannot be built, at most once a minute (the error never carries a secret).
func logSessionKeyUnavailable(err error) {
	sessionKeyLogMu.Lock()
	defer sessionKeyLogMu.Unlock()
	if !sessionKeyLogLast.IsZero() && time.Since(sessionKeyLogLast) < sessionKeyLogEvery {
		return
	}
	sessionKeyLogLast = time.Now()
	log.Printf("[auth] session key unavailable, refusing to issue and verify tokens (logged once a minute): %v", err)
}

// sessionKeyReady answers 503 and returns false when no token could be issued, so a handler checks it before it
// changes any state (creating the administrator, changing a password) that would end in a token.
func (s *Server) sessionKeyReady(w http.ResponseWriter) bool {
	if _, err := s.sessionKey(); err != nil {
		logSessionKeyUnavailable(err)
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return false
	}
	return true
}
