package server

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/mkilijanek/artex/db"
)

// GHSA-wvw6-2jj4-h35g (#842). A session token must name an account (uid and tv), say when it was issued (iat, not in the
// future) and live no longer than jwtTTL (exp - iat <= jwtTTL). The legacy token of the single-operator releases (sub
// only) is no longer accepted: issueToken has not produced one since v0.8.6m, and docs/design-analyst-accounts.md
// scheduled the removal of that branch two releases later.

var lifetimeTestKey = []byte("0123456789abcdef0123456789abcdef")

func lifetimeToken(t *testing.T, c jwt.MapClaims) string {
	t.Helper()
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, c).SignedString(lifetimeTestKey)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// TestParseTokenLifetimeAndIdentity is the reintroduction guard: every row of the refused class must stay refused, and
// the tokens the server issues (and v0.8.9m issued) must stay accepted.
func TestParseTokenLifetimeAndIdentity(t *testing.T) {
	now := time.Now()
	iat := now.Add(-time.Minute).Unix()
	refused := map[string]jwt.MapClaims{
		"legacy sub-only token":           {"sub": "ARTEX", "iat": iat, "exp": iat + int64(jwtTTL/time.Second)},
		"legacy token without iat":        {"sub": "ARTEX", "exp": now.Add(time.Hour).Unix()},
		"uid without tv":                  {"sub": "ARTEX", "uid": 1, "iat": iat, "exp": now.Add(time.Hour).Unix()},
		"tv without uid":                  {"sub": "ARTEX", "tv": 0, "iat": iat, "exp": now.Add(time.Hour).Unix()},
		"no iat":                          {"sub": "ARTEX", "uid": 1, "tv": 0, "exp": now.Add(time.Hour).Unix()},
		"lifetime jwtTTL plus one second": {"sub": "ARTEX", "uid": 1, "tv": 0, "iat": iat, "exp": iat + int64(jwtTTL/time.Second) + 1},
		"lifetime of a year":              {"sub": "ARTEX", "uid": 1, "tv": 0, "iat": iat, "exp": iat + 365*24*3600},
		"iat in the future":               {"sub": "ARTEX", "uid": 1, "tv": 0, "iat": now.Add(time.Hour).Unix(), "exp": now.Add(2 * time.Hour).Unix()},
		"iat a year ahead, 7d lifetime":   {"sub": "ARTEX", "uid": 1, "tv": 0, "iat": now.Add(365 * 24 * time.Hour).Unix(), "exp": now.Add(365*24*time.Hour + jwtTTL).Unix()},
		"exp before iat":                  {"sub": "ARTEX", "uid": 1, "tv": 0, "iat": iat, "exp": iat - 1},
		"no subject":                      {"uid": 1, "tv": 0, "iat": iat, "exp": now.Add(time.Hour).Unix()},
		"no exp":                          {"sub": "ARTEX", "uid": 1, "tv": 0, "iat": iat},
	}
	for name, c := range refused {
		if got, ok := parseToken(lifetimeToken(t, c), lifetimeTestKey); ok || got != nil {
			t.Errorf("%s: parseToken accepted %v", name, c)
		}
	}
	accepted := map[string]jwt.MapClaims{
		"lifetime exactly jwtTTL": {"sub": "ARTEX", "uid": 1, "tv": 0, "iat": iat, "exp": iat + int64(jwtTTL/time.Second)},
		"short lifetime":          {"sub": "hank", "uid": 7, "tv": 3, "iat": iat, "exp": now.Add(time.Hour).Unix()},
		"issued in this second":   {"sub": "ARTEX", "uid": 1, "tv": 0, "iat": now.Unix(), "exp": now.Unix() + int64(jwtTTL/time.Second)},
	}
	for name, c := range accepted {
		if got, ok := parseToken(lifetimeToken(t, c), lifetimeTestKey); !ok || got == nil || got.UID == nil || got.TV == nil {
			t.Errorf("%s: parseToken refused %v", name, c)
		}
	}
}

// v089mIssueToken mints a token exactly as v0.8.9m's issueToken did (git show v0.8.9m:server/accounts.go): a session
// opened before the upgrade must keep working after it, without a new login.
func v089mIssueToken(key []byte, id int64, tv int, sub string, now time.Time) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, userClaims{
		UID: &id, TV: &tv,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   sub,
			ExpiresAt: jwt.NewNumericDate(now.Add(7 * 24 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}).SignedString(key)
}

func TestParseTokenAcceptsV089mAndIssuedTokens(t *testing.T) {
	old, err := v089mIssueToken(lifetimeTestKey, 42, 5, "ARTEX", time.Now().Add(-6*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := parseToken(old, lifetimeTestKey); !ok || *c.UID != 42 || *c.TV != 5 {
		t.Fatalf("a 6-day-old v0.8.9m token is refused after the upgrade")
	}
	s := noDBServer(lifetimeTestKey)
	u := &db.User{ID: 9, TokenVersion: 2, Username: "gina"}
	tok, err := s.issueToken(u)
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := parseToken(tok, testSessionKey(t, lifetimeTestKey)); !ok || *c.UID != 9 || *c.TV != 2 || c.Subject != "gina" {
		t.Fatalf("a token from issueToken is refused")
	}
	if c, _ := parseToken(tok, testSessionKey(t, lifetimeTestKey)); c.ExpiresAt.Sub(c.IssuedAt.Time) != jwtTTL {
		t.Fatalf("issueToken lifetime %v, want %v", c.ExpiresAt.Sub(c.IssuedAt.Time), jwtTTL)
	}
}

// Rotating jwt.key (stop the panel, remove the file, start it) ends every session: a token signed with the old key is
// refused under the regenerated one.
func TestJWTKeyRotationEndsSessions(t *testing.T) {
	keyDir, dataDir := t.TempDir(), t.TempDir()
	k1, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	s := noDBServer(k1)
	tok, err := s.issueToken(&db.User{ID: 1, Username: "ARTEX"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parseToken(tok, testSessionKey(t, k1)); !ok {
		t.Fatal("token refused under its own key")
	}
	if err := os.Remove(filepath.Join(keyDir, jwtKeyFilename)); err != nil {
		t.Fatal(err)
	}
	k2, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if string(k1) == string(k2) {
		t.Fatal("the regenerated key equals the old one")
	}
	if _, ok := parseToken(tok, testSessionKey(t, k2)); ok {
		t.Fatal("a token signed with the rotated-out key is accepted")
	}
}

// parseToken keeps no shared state; run it from many goroutines under -race with accepted and refused tokens mixed.
func TestParseTokenConcurrent(t *testing.T) {
	now := time.Now()
	good := lifetimeToken(t, jwt.MapClaims{"sub": "ARTEX", "uid": 1, "tv": 0, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	bad := lifetimeToken(t, jwt.MapClaims{"sub": "ARTEX", "uid": 1, "tv": 0, "iat": now.Unix(), "exp": now.Add(30 * 24 * time.Hour).Unix()})
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if _, ok := parseToken(good, lifetimeTestKey); !ok {
					errs <- "good refused"
					return
				}
				if _, ok := parseToken(bad, lifetimeTestKey); ok {
					errs <- "over-long accepted"
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}
