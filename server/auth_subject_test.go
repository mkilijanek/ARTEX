package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/mkilijanek/artex/db"
)

func subjectTestToken(t *testing.T, key []byte, sub string, exp time.Duration) string {
	t.Helper()
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   sub,
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(exp)),
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestRequireAuthExposesVerifiedSubject(t *testing.T) {
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	restoreTestAdmin(t, m.pg)
	if err := seedTestAdmin(m.pg); err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{m: m, jwtKey: key}
	var got string
	called := 0
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		got = operatorSubject(r)
	}))

	good, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/x", nil)
	r.Header.Set("Authorization", "Bearer "+good)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || called != 1 || got != "ARTEX" {
		t.Fatalf("code=%d called=%d subject=%q want 200/1/ARTEX", w.Code, called, got)
	}

	called = 0
	bad := subjectTestToken(t, []byte("another-key-another-key-another-key"), "ARTEX", time.Hour)
	r = httptest.NewRequest("GET", "/api/x", nil)
	r.Header.Set("Authorization", "Bearer "+bad)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 || called != 0 {
		t.Fatalf("code=%d called=%d want 401/0", w.Code, called)
	}

	if operatorSubject(httptest.NewRequest("GET", "/", nil)) != "" {
		t.Fatal("a request that did not pass requireAuth must have no subject")
	}

	// A valid token with an empty subject is refused: there is no identity to resolve.
	called = 0
	r = httptest.NewRequest("GET", "/api/x", nil)
	r.Header.Set("Authorization", "Bearer "+subjectTestToken(t, key, "", time.Hour))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 || called != 0 {
		t.Fatalf("empty-subject token: code=%d called=%d want 401/0", w.Code, called)
	}
}

func TestParseTokenRejects(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	none, err := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.RegisteredClaims{Subject: "ARTEX"}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	hs512, err := jwt.NewWithClaims(jwt.SigningMethodHS512, jwt.RegisteredClaims{
		Subject: "ARTEX", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	noExp, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{Subject: "ARTEX"}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"expired":                               subjectTestToken(t, key, "ARTEX", -time.Hour),
		"none":                                  none,
		"hs512":                                 hs512,
		"no expiry":                             noExp,
		"empty subject":                         subjectTestToken(t, key, "", time.Hour),
		"legacy sub-only (GHSA-wvw6-2jj4-h35g)": subjectTestToken(t, key, "ARTEX", time.Hour),
		"garbage":                               "not.a.jwt",
		"empty":                                 "",
	}
	for name, tok := range cases {
		if c, ok := parseToken(tok, key); ok || c != nil {
			t.Errorf("%s: parseToken accepted", name)
		}
	}
	good, err := noDBServer(key).issueToken(&db.User{ID: 1, Username: "ARTEX"})
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := parseToken(good, testSessionKey(t, key)); !ok || c.Subject != "ARTEX" {
		t.Errorf("good: ok=%v", ok)
	}
}
