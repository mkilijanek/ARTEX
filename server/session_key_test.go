package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/db/dbtest"
)

// Q-WVW6 variant E (GHSA-wvw6-2jj4-h35g, #874): the session key is derived from jwt.key AND a random secret in the
// settings table. These tests cover the derivation, fail-closed behaviour, the upgrade (a v0.8.9m token is refused),
// a restore, rotation of either half, masking and the concurrent first start.

var (
	testFileKey = []byte("0123456789abcdef0123456789abcdef")
	testDBSec   = bytes.Repeat([]byte{0xA5}, db.SigningSecretBytes)
)

func TestDeriveSessionKeyNeedsBothHalves(t *testing.T) {
	k, err := deriveSessionKey(testFileKey, testDBSec)
	if err != nil || len(k) != 32 {
		t.Fatalf("derive: %v len=%d", err, len(k))
	}
	again, _ := deriveSessionKey(testFileKey, testDBSec)
	if !bytes.Equal(k, again) {
		t.Fatal("the derivation is not deterministic")
	}
	otherFile, _ := deriveSessionKey([]byte("another-jwt-key-another-jwt-key!!"), testDBSec)
	otherDB, _ := deriveSessionKey(testFileKey, bytes.Repeat([]byte{0x5A}, db.SigningSecretBytes))
	if bytes.Equal(k, otherFile) || bytes.Equal(k, otherDB) {
		t.Fatal("changing one half leaves the key unchanged")
	}
	// Neither half alone is the key, and swapping the roles of the halves gives another key.
	if bytes.Equal(k, testFileKey) || bytes.Equal(k, testDBSec) {
		t.Fatal("the key equals one of its inputs")
	}
	swapped, _ := deriveSessionKey(testDBSec, testFileKey)
	if bytes.Equal(k, swapped) {
		t.Fatal("the inputs are interchangeable")
	}
	for name, c := range map[string][2][]byte{
		"empty file key": {nil, testDBSec}, "empty secret": {testFileKey, nil}, "short secret": {testFileKey, testDBSec[:31]},
	} {
		if k, err := deriveSessionKey(c[0], c[1]); err == nil || k != nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSessionKeyFailsClosed(t *testing.T) {
	for name, src := range map[string]func() ([]byte, error){
		"missing":    func() ([]byte, error) { return nil, db.ErrSigningSecretMissing },
		"read error": func() ([]byte, error) { return nil, errors.New("connection refused") },
		"short":      func() ([]byte, error) { return []byte("short"), nil },
	} {
		s := &Server{jwtKey: testFileKey, secretSrc: src}
		if k, err := s.sessionKey(); err == nil || k != nil {
			t.Errorf("%s: sessionKey returned a key", name)
		}
		if tok, err := s.issueToken(&db.User{ID: 1, Username: "ARTEX"}); err == nil || tok != "" {
			t.Errorf("%s: issueToken issued a token", name)
		}
		w := httptest.NewRecorder()
		s.setDeviceCookie(w, httptest.NewRequest("POST", "/", nil))
		if len(w.Result().Cookies()) != 0 {
			t.Errorf("%s: a device cookie was set without the full key", name)
		}
	}
	// No database and no test source: refuse, never fall back to jwt.key.
	if k, err := (&Server{jwtKey: testFileKey}).sessionKey(); err == nil || k != nil {
		t.Error("a server without a database returned a key")
	}
	// An empty jwt.key half is refused as well.
	if k, err := (&Server{secretSrc: fixedTestSecret}).sessionKey(); err == nil || k != nil {
		t.Error("an empty jwt.key returned a key")
	}
}

// tempServer is a server over its own temporary database (schema, migrations and the startup secret as db.Open
// leaves them) with the administrator row seeded.
func tempServer(t *testing.T, label string) *Server {
	t.Helper()
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), label)
	m, err := NewManager(t.TempDir(), "", tmp.DSN)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	t.Cleanup(func() { m.Close() })
	if err := seedTestAdmin(m.pg); err != nil {
		t.Fatal(err)
	}
	return &Server{m: m, jwtKey: testFileKey}
}

func authOK(t *testing.T, s *Server, tok string) bool {
	t.Helper()
	p, fail := s.authenticate(context.Background(), tok)
	return fail == nil && p != nil
}

// Missing DB secret at runtime: issuing and verifying both refuse; a token signed before stays refused, with a 503.
func TestMissingDatabaseSecretRefusesIssueAndVerify(t *testing.T) {
	s := tempServer(t, "wvw6_missing")
	admin, err := s.m.pg.AdminUser(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.issueToken(admin)
	if err != nil || !authOK(t, s, tok) {
		t.Fatalf("baseline token: %v", err)
	}
	logs := &bytes.Buffer{}
	prev := log.Writer()
	log.SetOutput(logs)
	defer log.SetOutput(prev)

	if _, err := s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, db.SigningSecretSetting); err != nil {
		t.Fatal(err)
	}
	if _, err := s.issueToken(admin); err == nil {
		t.Fatal("issueToken issued a token without the database secret")
	}
	if p, fail := s.authenticate(context.Background(), tok); p != nil || fail != failUnavailable {
		t.Fatalf("authenticate without the secret: principal=%v fail=%v", p, fail)
	}
	// Nothing re-created the secret behind the refusal.
	if _, ok, _ := s.m.pg.GetSetting(db.SigningSecretSetting); ok {
		t.Fatal("the runtime path re-created the secret")
	}
	// A malformed stored value refuses too.
	if err := s.m.pg.SetSetting(db.SigningSecretSetting, "not-hex"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.issueToken(admin); err == nil || authOK(t, s, tok) {
		t.Fatal("a malformed secret was used")
	}
	if strings.Contains(logs.String(), "not-hex") {
		t.Fatal("the stored value was logged")
	}
}

// Upgrade from 0.8.9m: the database has no secret and users hold a token signed with jwt.key alone. The first start of
// 0.9.0m creates the secret; the old token is refused (every user logs in again), a new one works.
func TestUpgradeV089mSessionIsRefusedOnce(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "wvw6_upgrade")
	m, err := NewManager(t.TempDir(), "", tmp.DSN)
	if err != nil {
		t.Fatal(err)
	}
	if err := seedTestAdmin(m.pg); err != nil {
		t.Fatal(err)
	}
	// Rewind to the 0.8.9m database: no secret row.
	if _, err := m.pg.Exec(`DELETE FROM settings WHERE key=$1`, db.SigningSecretSetting); err != nil {
		t.Fatal(err)
	}
	admin, _ := m.pg.AdminUser(context.Background())
	old, err := v089mIssueToken(testFileKey, admin.ID, admin.TokenVersion, admin.Username, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	m.Close()

	m2, err := NewManager(t.TempDir(), "", tmp.DSN) // the first start of 0.9.0m
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	s := &Server{m: m2, jwtKey: testFileKey}
	if _, ok, err := m2.pg.GetSetting(db.SigningSecretSetting); err != nil || !ok {
		t.Fatalf("the first start did not create the secret: ok=%v err=%v", ok, err)
	}
	if authOK(t, s, old) {
		t.Fatal("a v0.8.9m token (jwt.key only) is accepted after the upgrade")
	}
	fresh, err := s.issueToken(admin)
	if err != nil || !authOK(t, s, fresh) {
		t.Fatalf("a token issued after the upgrade is refused: %v", err)
	}
	// A later restart keeps the secret, so sessions of 0.9.0m survive restarts.
	m3, err := NewManager(t.TempDir(), "", tmp.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer m3.Close()
	if !authOK(t, &Server{m: m3, jwtKey: testFileKey}, fresh) {
		t.Fatal("a 0.9.0m session does not survive a restart")
	}
}

// Rollback to 0.8.9m: that release verifies with jwt.key alone, so a token of 0.9.0m (signed with the derived key)
// is refused there. This is the testable half: the derived key differs from jwt.key.
func TestRollbackTokensOf090mAreRefusedByV089m(t *testing.T) {
	s := tempServer(t, "wvw6_rollback")
	admin, _ := s.m.pg.AdminUser(context.Background())
	tok, err := s.issueToken(admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := parseToken(tok, testFileKey); ok {
		t.Fatal("a 0.9.0m token verifies under jwt.key alone (what 0.8.9m does)")
	}
}

// Restoring an older database restores its (older) secret: tokens signed under the current secret are refused, and the
// tokens of the older secret work again.
func TestRestoreOfAnOlderDatabaseEndsCurrentSessions(t *testing.T) {
	s := tempServer(t, "wvw6_restore")
	admin, _ := s.m.pg.AdminUser(context.Background())
	older, err := s.m.pg.SigningSecret() // the secret of the backup
	if err != nil {
		t.Fatal(err)
	}
	tokOlder, _ := s.issueToken(admin)
	// The live database carries another secret (e.g. it was re-initialised after the backup was taken).
	if err := s.m.pg.SetSetting(db.SigningSecretSetting, hex.EncodeToString(bytes.Repeat([]byte{7}, 32))); err != nil {
		t.Fatal(err)
	}
	tokCurrent, _ := s.issueToken(admin)
	if authOK(t, s, tokOlder) || !authOK(t, s, tokCurrent) {
		t.Fatal("precondition: the two secrets do not separate the tokens")
	}
	// The restore brings the older secret back.
	if err := s.m.pg.SetSetting(db.SigningSecretSetting, hex.EncodeToString(older)); err != nil {
		t.Fatal(err)
	}
	if authOK(t, s, tokCurrent) {
		t.Fatal("a token of the current secret is accepted after the restore")
	}
	if !authOK(t, s, tokOlder) {
		t.Fatal("a token of the restored secret is refused")
	}
}

// Rotation: replacing either half ends every session.
func TestRotatingEitherHalfEndsSessions(t *testing.T) {
	s := tempServer(t, "wvw6_rotate")
	admin, _ := s.m.pg.AdminUser(context.Background())
	tok, _ := s.issueToken(admin)
	if !authOK(t, s, tok) {
		t.Fatal("baseline")
	}
	rotatedFile := &Server{m: s.m, jwtKey: []byte("rotated-jwt-key-rotated-jwt-key!")}
	if authOK(t, rotatedFile, tok) {
		t.Fatal("a session survived a jwt.key rotation")
	}
	orig, _ := s.m.pg.SigningSecret()
	if err := s.m.pg.SetSetting(db.SigningSecretSetting, hex.EncodeToString(bytes.Repeat([]byte{9}, 32))); err != nil {
		t.Fatal(err)
	}
	if authOK(t, s, tok) {
		t.Fatal("a session survived a database secret rotation")
	}
	if err := s.m.pg.SetSetting(db.SigningSecretSetting, hex.EncodeToString(orig)); err != nil {
		t.Fatal(err)
	}
	if !authOK(t, s, tok) {
		t.Fatal("control: the session does not return with the original halves")
	}
}

// Concurrent first start: one secret wins, every goroutine derives the same key, and the row is written once.
func TestConcurrentFirstStartOneSecretWins(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "wvw6_concurrent")
	pg, err := db.Open(tmp.DSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, db.SigningSecretSetting); err != nil {
		t.Fatal(err)
	}
	const n = 32
	keys := make([][]byte, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			if err := pg.EnsureSigningSecret(); err != nil {
				errs[i] = err
				return
			}
			s := &Server{m: &Manager{pg: pg}, jwtKey: testFileKey}
			keys[i], errs[i] = s.sessionKey()
		}(i)
	}
	close(start)
	wg.Wait()
	for i := range keys {
		if errs[i] != nil {
			t.Fatalf("goroutine %d: %v", i, errs[i])
		}
		if !bytes.Equal(keys[i], keys[0]) {
			t.Fatalf("goroutine %d derived another key", i)
		}
	}
	var rows int
	if err := pg.QueryRow(`SELECT count(*) FROM settings WHERE key=$1`, db.SigningSecretSetting).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("rows=%d err=%v", rows, err)
	}
	// A second start never replaces it.
	before, _ := pg.SigningSecret()
	if err := pg.EnsureSigningSecret(); err != nil {
		t.Fatal(err)
	}
	if after, _ := pg.SigningSecret(); !bytes.Equal(before, after) {
		t.Fatal("EnsureSigningSecret replaced an existing secret")
	}
	if len(before) < 32 {
		t.Fatalf("secret is %d bytes", len(before))
	}
	// An existing invalid value is not overwritten either: it refuses until the operator rotates it.
	if err := pg.SetSetting(db.SigningSecretSetting, "zz"); err != nil {
		t.Fatal(err)
	}
	if err := pg.EnsureSigningSecret(); err == nil {
		t.Fatal("a malformed existing secret was accepted")
	}
	if v, _, _ := pg.GetSetting(db.SigningSecretSetting); v != "zz" {
		t.Fatal("a malformed existing secret was replaced")
	}
}

// Masking: the secret is in no settings response, cannot be written through PUT /api/settings, and is in no log.
func TestSecretIsNeverServedOrLogged(t *testing.T) {
	g := newAcctRig(t)
	sec, err := g.s.m.pg.SigningSecret()
	if err != nil {
		t.Fatal(err)
	}
	hexSec := hex.EncodeToString(sec)
	w := g.call("GET", "/api/settings", g.adminTok, nil)
	if w.Code != 200 {
		t.Fatalf("GET /api/settings: %d", w.Code)
	}
	for _, body := range []string{w.Body.String()} {
		if strings.Contains(body, hexSec) || strings.Contains(body, db.SigningSecretSetting) {
			t.Fatal("GET /api/settings exposes the signing secret or its key")
		}
	}
	// The PUT body names the key directly: it is ignored, and the value is unchanged.
	w = g.call("PUT", "/api/settings", g.adminTok, map[string]any{db.SigningSecretSetting: "attacker-chosen", "value": "attacker-chosen"})
	if strings.Contains(w.Body.String(), hexSec) {
		t.Fatal("PUT /api/settings echoes the secret")
	}
	if after, _ := g.s.m.pg.SigningSecret(); !bytes.Equal(after, sec) {
		t.Fatal("PUT /api/settings changed the signing secret")
	}
	// Login and a rejected request write log lines: none carries the secret.
	g.call("POST", "/api/auth/login", "", map[string]string{"username": "ARTEX", "password": "wrong-password-1"})
	g.call("GET", "/api/settings", "not.a.token", nil)
	if strings.Contains(g.logs.String(), hexSec) {
		t.Fatal("the signing secret is in the log")
	}
}

// Reintroduction guard for every other way settings could leave the server: no Go code outside tests reads the
// settings table without naming a key (a listing or an export would carry the secret), and only db/signing_secret.go
// and the db startup name the secret's key.
func TestNoCodeListsOrExportsTheSettingsTable(t *testing.T) {
	root := ".."
	list := regexp.MustCompile(`(?is)\bfrom\s+settings\b[^;]*`)
	keyed := regexp.MustCompile(`(?i)\bkey\b`)
	named := 0
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if fi.IsDir() && (fi.Name() == "node_modules" || fi.Name() == ".git" || fi.Name() == "web") {
			return filepath.SkipDir
		}
		if fi.IsDir() || !(strings.HasSuffix(p, ".go") || strings.HasSuffix(p, ".sql") || strings.HasSuffix(p, ".sh")) ||
			strings.HasSuffix(p, "_test.go") || strings.Contains(p, "/testdata/") || strings.Contains(p, "/migrations/") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var code []string
		for _, ln := range strings.Split(string(b), "\n") {
			if t := strings.TrimSpace(ln); !strings.HasPrefix(t, "//") && !strings.HasPrefix(t, "#") {
				code = append(code, ln)
			}
		}
		src := strings.Join(code, "\n")
		if strings.Contains(src, "SigningSecretSetting") || strings.Contains(src, "auth.signing_secret") {
			named++
			if !strings.HasSuffix(p, "db/signing_secret.go") && !strings.HasSuffix(p, "db/migrate.go") {
				t.Errorf("%s names the signing secret", p)
			}
		}
		for _, m := range list.FindAllString(src, -1) {
			head := m
			if len(head) > 160 {
				head = head[:160]
			}
			if !keyed.MatchString(head) {
				t.Errorf("%s reads the settings table without a key: %.80q", p, strings.Join(strings.Fields(head), " "))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if named == 0 {
		t.Fatal("the guard found no reference to the secret: the scan is broken")
	}
}

// The device cookie is signed with the derived key: a cookie made from jwt.key alone is not valid.
func TestDeviceCookieUsesTheDerivedKey(t *testing.T) {
	s := noDBServer(testFileKey)
	w := httptest.NewRecorder()
	s.setDeviceCookie(w, httptest.NewRequest("POST", "/", nil))
	cs := w.Result().Cookies()
	if len(cs) != 1 {
		t.Fatal("no device cookie")
	}
	r := httptest.NewRequest("POST", "/", nil)
	r.AddCookie(cs[0])
	if _, ok := s.deviceID(r); !ok {
		t.Fatal("own cookie refused")
	}
	parts := strings.Split(cs[0].Value, ".")
	forged := parts[0] + "." + parts[1] + "." + deviceMAC(testFileKey, parts[0]+"."+parts[1])
	r = httptest.NewRequest("POST", "/", nil)
	r.AddCookie(&http.Cookie{Name: deviceCookieName, Value: forged})
	if _, ok := s.deviceID(r); ok {
		t.Fatal("a cookie signed with jwt.key alone is valid")
	}
}

// With the database secret missing, login, setup and password change all answer 503 (as authenticate does), a
// password change is refused before anything changes, and the log line is written at most once a minute.
func TestMissingSecretIs503EverywhereAndChangesNothing(t *testing.T) {
	useThrottle(t)
	s := tempServer(t, "wvw6_503")
	pg := s.m.pg
	admin, err := pg.AdminUser(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	hashBefore, tvBefore := admin.PasswordHash, admin.TokenVersion
	if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, db.SigningSecretSetting); err != nil {
		t.Fatal(err)
	}
	sessionKeyLogMu.Lock()
	sessionKeyLogLast = time.Time{}
	sessionKeyLogMu.Unlock()
	logs := &bytes.Buffer{}
	prev := log.Writer()
	log.SetOutput(logs)
	defer log.SetOutput(prev)

	post := func(h http.HandlerFunc, path string, body string, p *Principal) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.RemoteAddr = "192.0.2.77:4000"
		r.Header.Set("Content-Type", "application/json")
		if p != nil {
			r = r.WithContext(withPrincipal(r.Context(), p))
		}
		w := httptest.NewRecorder()
		h(w, r)
		return w
	}
	w := post(s.authLogin, "/api/auth/login", `{"username":"ARTEX","password":"`+testAdminPassword+`"}`, nil)
	if w.Code != 503 || strings.Contains(w.Body.String(), "token") {
		t.Fatalf("login: %d %s", w.Code, w.Body.String())
	}
	w = post(s.authChangePassword, "/api/auth/change-password",
		`{"old_password":"`+testAdminPassword+`","new_password":"another correct horse 42"}`, &Principal{ID: admin.ID, Username: admin.Username, Role: admin.Role})
	if w.Code != 503 {
		t.Fatalf("change-password: %d %s", w.Code, w.Body.String())
	}
	after, err := pg.AdminUser(context.Background())
	if err != nil || after.PasswordHash != hashBefore || after.TokenVersion != tvBefore {
		t.Fatalf("the password change left state behind: err=%v", err)
	}
	if n := strings.Count(logs.String(), "session key unavailable"); n != 1 {
		t.Fatalf("the unavailable-key line was logged %d times, want 1 in a minute", n)
	}
	// With the secret back, the same change succeeds (the refusal was about the key, not the request).
	if err := pg.EnsureSigningSecret(); err != nil {
		t.Fatal(err)
	}
	w = post(s.authChangePassword, "/api/auth/change-password",
		`{"old_password":"`+testAdminPassword+`","new_password":"another correct horse 42"}`, &Principal{ID: admin.ID, Username: admin.Username, Role: admin.Role})
	if w.Code != 200 {
		t.Fatalf("change-password with the secret: %d %s", w.Code, w.Body.String())
	}
}
