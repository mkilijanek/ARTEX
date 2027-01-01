package server

import (
	"context"
	"testing"
	"time"
)

// Q-WVW6 (GHSA-wvw6-2jj4-h35g, #874). Whoever holds jwt.key must not be able to mint a session token the server
// accepts. The token below is made exactly as v0.8.9m's issueToken made it (jwt.key only) for the real administrator
// row of the test database. Before variant E the server accepted it (this test asserted that on origin/main; log under
// /opt/data/gotmp/wvw6e); now it is refused.
func TestJWTKeyAloneCannotMintAnAcceptedToken(t *testing.T) {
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
	admin, err := m.pg.AdminUser(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	forged, err := v089mIssueToken(key, admin.ID, admin.TokenVersion, admin.Username, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if p, fail := s.authenticate(context.Background(), forged); fail == nil || p != nil {
		t.Fatal("a token signed with jwt.key alone is accepted")
	}
	// The same claims signed with the derived key are accepted, so the refusal above is about the key.
	good, err := s.issueToken(admin)
	if err != nil {
		t.Fatal(err)
	}
	if p, fail := s.authenticate(context.Background(), good); fail != nil || p == nil {
		t.Fatalf("a token from issueToken is refused: %v", fail)
	}
}
