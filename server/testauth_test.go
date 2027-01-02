package server

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// Test helpers for the account model. The legacy sub-only token of the single-operator releases is refused
// (GHSA-wvw6-2jj4-h35g), so every test token is minted by the server's own issueToken. signJWT keeps its name for the
// many tests that need "a valid administrator token": it reads the administrator row as it is now (a test may have
// recreated it) and issues that row's token.

// testAdminPassword is the password of the administrator row seeded by seedTestAdmin.
const testAdminPassword = "correct horse battery"

var (
	tokenDBOnce sync.Once
	tokenDB     *db.DB
)

// signJWT issues, with issueToken, a 7-day session token for the current administrator row of the package test
// database (testDSN). A test whose server runs on another database (dbtest.TempDatabase) uses signAdminJWT. Without a
// database (a test that signs with a key the server does not use) it signs for account 1.
func signJWT(key []byte) (string, error) {
	tokenDBOnce.Do(func() {
		if dsn := testDSN(); dsn != "" {
			tokenDB, _ = db.Open(dsn)
		}
	})
	u := &db.User{ID: 1, Username: "ARTEX"}
	if tokenDB != nil {
		if row, err := tokenDB.AdminUser(context.Background()); err == nil {
			u = row
		}
	}
	s := &Server{jwtKey: key, secretSrc: fixedTestSecret}
	if tokenDB != nil {
		s = &Server{m: &Manager{pg: tokenDB}, jwtKey: key} // the same database secret as a server on testDSN
	}
	return s.issueToken(u)
}

// fixedTestSecret stands in for the database half of the session key in a test whose server has no database.
func fixedTestSecret() ([]byte, error) { return []byte("test-database-secret-0123456789abcdef"), nil }

// noDBServer is a server without a database whose session key is derived from key and fixedTestSecret.
func noDBServer(key []byte) *Server { return &Server{jwtKey: key, secretSrc: fixedTestSecret} }

// testSessionKey is the effective signing key of noDBServer(key).
func testSessionKey(t *testing.T, key []byte) []byte {
	t.Helper()
	k, err := noDBServer(key).sessionKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// signAdminJWT issues, with issueToken, a session token for the administrator row of s's own database.
func signAdminJWT(s *Server) (string, error) {
	u, err := s.m.pg.AdminUser(context.Background())
	if err != nil {
		return "", err
	}
	return s.issueToken(u)
}

// seedTestAdmin makes the database hold exactly the state the migration leaves for an upgraded install: one active
// administrator ARTEX at token version 0, password testAdminPassword, no must_change_password. Idempotent.
func seedTestAdmin(pg *db.DB) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(testAdminPassword), bcrypt.MinCost)
	if err != nil {
		return err
	}
	ctx := context.Background()
	if _, err := pg.ExecContext(ctx, `
INSERT INTO users (username, display_name, password_hash, role, password_changed_at)
VALUES ('ARTEX', 'ARTEX', $1, 'admin', now()) ON CONFLICT DO NOTHING`, string(hash)); err != nil {
		return err
	}
	if _, err = pg.ExecContext(ctx, `
UPDATE users SET token_version = 0, disabled_at = NULL, must_change_password = false, password_hash = $1
WHERE role = 'admin' AND deleted_at IS NULL`, string(hash)); err != nil {
		return err
	}
	return nil
}

// restoreTestAdmin re-seeds the administrator when the test ends and removes the analysts the test created, so a test
// that changed the administrator row does not break the tests after it.
func restoreTestAdmin(t *testing.T, pg *db.DB) {
	t.Helper()
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM users WHERE role <> 'admin'`)
		_ = seedTestAdmin(pg)
	})
}

// removeTestAdmin deletes the administrator row (a fresh install) and re-seeds it when the test ends.
func removeTestAdmin(t *testing.T, pg *db.DB) {
	t.Helper()
	if _, err := pg.Exec(`DELETE FROM users`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = seedTestAdmin(pg) })
}

// makeTestAnalyst creates an active analyst (password-change gate already cleared) and returns it with a session token.
// The row is removed when the test ends.
// makeTestAnalyst creates an analyst and, as the server requires for analysts (analystCreationState and the read-only
// rule of #673), sets the tool isolation status to enforced for the test. A test of the other statuses sets it after.
func makeTestAnalyst(t *testing.T, s *Server, username string) (*db.User, string) {
	t.Helper()
	setIsolationStatus(t, sandbox.Enforced)
	hash, err := bcrypt.GenerateFromPassword([]byte(testAdminPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := s.m.pg.AdminUser(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.m.pg.CreateAnalyst(context.Background(), username, "", string(hash), admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE users SET must_change_password=false WHERE id=$1`, u.ID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, u.ID) })
	u, err = s.m.pg.UserByID(context.Background(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.issueToken(u)
	if err != nil {
		t.Fatal(err)
	}
	return u, tok
}

// adminReq returns r carrying the administrator principal, for tests that call a handler directly (past requireAuth).
func adminReq(r *http.Request) *http.Request {
	return r.WithContext(withPrincipal(r.Context(), &Principal{ID: 1, Username: "ARTEX", DisplayName: "ARTEX", Role: "admin"}))
}

// setIsolationStatus sets the status the server's account and route rules read, for the rest of the test.
func setIsolationStatus(t *testing.T, st sandbox.Status) {
	t.Helper()
	old := isolationStatus
	isolationStatus = func() sandbox.Status { return st }
	t.Cleanup(func() { isolationStatus = old })
}
