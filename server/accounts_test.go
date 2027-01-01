package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// Adversarial tests of the account model (issue #77): an analyst who tries the admin routes, who tries to raise the
// role, tokens after delete, disable, password change and a role change, the refused legacy token, the login throttle, IDOR on
// the account routes, secrets in logs and in analyst-visible responses.

type acctRig struct {
	t        *testing.T
	s        *Server
	h        http.Handler
	adminTok string
	logs     *syncBuf
	n        int
}

func newAcctRig(t *testing.T) *acctRig {
	t.Helper()
	useThrottle(t)
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	restoreTestAdmin(t, m.pg)
	if err := seedTestAdmin(m.pg); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m, jwtKey: []byte("0123456789abcdef0123456789abcdef"), skillDir: t.TempDir()}
	s.det = newDetectionEngine(s)
	old := isolationStatus
	isolationStatus = func() sandbox.Status { return sandbox.Enforced }
	t.Cleanup(func() { isolationStatus = old })
	logs := &syncBuf{}
	oldOut := log.Writer()
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(oldOut) })
	adminTok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return &acctRig{t: t, s: s, h: s.Handler(), adminTok: adminTok, logs: logs}
}

func (g *acctRig) call(method, path, tok string, body any) *httptest.ResponseRecorder {
	g.t.Helper()
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			g.t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	r := httptest.NewRequest(method, path, rd)
	g.n++
	r.RemoteAddr = fmt.Sprintf("192.0.2.%d:4000", 10+g.n%200)
	if rd.Len() > 0 {
		r.Header.Set("Content-Type", "application/json")
	}
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	g.h.ServeHTTP(w, r)
	return w
}

func decodeBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("not JSON (%d): %s", w.Code, w.Body.String())
	}
	return out
}

// createAnalyst creates an analyst through the API as the administrator and returns the id and the typed password.
func (g *acctRig) createAnalyst(name string) (id int64, password string) {
	g.t.Helper()
	password = "Analyst-pass-" + name
	w := g.call("POST", "/api/users", g.adminTok, map[string]any{"username": name, "display_name": "Display " + name, "password": password})
	if w.Code != 201 {
		g.t.Fatalf("create %s: %d %s", name, w.Code, w.Body.String())
	}
	u := decodeBody(g.t, w)["user"].(map[string]any)
	fmt.Sscan(u["id"].(string), &id)
	g.t.Cleanup(func() { _, _ = g.s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, id) })
	return id, password
}

func (g *acctRig) login(user, pw string) (*httptest.ResponseRecorder, string) {
	g.t.Helper()
	w := g.call("POST", "/api/auth/login", "", map[string]string{"username": user, "password": pw})
	tok, _ := decodeBody(g.t, w)["token"].(string)
	return w, tok
}

// analystSession creates an analyst, logs in, changes the temporary password and returns a usable token.
func (g *acctRig) analystSession(name string) (int64, string, string) {
	g.t.Helper()
	id, pw := g.createAnalyst(name)
	w, tok := g.login(name, pw)
	if w.Code != 200 || tok == "" {
		g.t.Fatalf("login %s: %d %s", name, w.Code, w.Body.String())
	}
	newPw := "Changed-pass-" + name
	w = g.call("POST", "/api/auth/change-password", tok, map[string]string{"old_password": pw, "new_password": newPw})
	if w.Code != 200 {
		g.t.Fatalf("first password change of %s: %d %s", name, w.Code, w.Body.String())
	}
	return id, decodeBody(g.t, w)["token"].(string), newPw
}

func (g *acctRig) userRow(id int64) *db.User {
	g.t.Helper()
	u, err := g.s.m.pg.UserByID(context.Background(), id)
	if err != nil {
		g.t.Fatal(err)
	}
	return u
}

// ---- login, me, the first password change ----

func TestAccountLifecycleLoginMeAndPasswordChange(t *testing.T) {
	g := newAcctRig(t)
	w, adminTok := g.login("ARTEX", testAdminPassword)
	if w.Code != 200 || adminTok == "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("admin login: %d %s", w.Code, w.Body.String())
	}
	me := decodeBody(t, g.call("GET", "/api/auth/me", adminTok, nil))
	if me["role"] != "admin" || me["username"] != "ARTEX" || me["must_change_password"] != false {
		t.Fatalf("admin me: %v", me)
	}
	// The user name is case-insensitive at login.
	if w, _ := g.login("artex", testAdminPassword); w.Code != 200 {
		t.Fatalf("lower-case admin login: %d", w.Code)
	}

	// A generated temporary password is returned once.
	cw := g.call("POST", "/api/users", adminTok, map[string]any{"username": "alice"})
	if cw.Code != 201 {
		t.Fatalf("create: %d %s", cw.Code, cw.Body.String())
	}
	cb := decodeBody(t, cw)
	tmp, _ := cb["temporary_password"].(string)
	if len(tmp) != temporaryPasswordLen {
		t.Fatalf("generated password length = %d", len(tmp))
	}
	var aliceID int64
	fmt.Sscan(cb["user"].(map[string]any)["id"].(string), &aliceID)
	t.Cleanup(func() { _, _ = g.s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, aliceID) })
	if cb["user"].(map[string]any)["display_name"] != "alice" {
		t.Fatalf("display name did not default to the user name: %v", cb["user"])
	}
	if strings.Contains(g.call("GET", "/api/users", adminTok, nil).Body.String(), tmp) {
		t.Fatal("the temporary password is listed")
	}

	// The analyst logs in; everything except me and change-password is refused until the password is changed.
	lw, tok := g.login("alice", tmp)
	if lw.Code != 200 || decodeBody(t, lw)["must_change_password"] != true {
		t.Fatalf("analyst login: %d %s", lw.Code, lw.Body.String())
	}
	if me := decodeBody(t, g.call("GET", "/api/auth/me", tok, nil)); me["role"] != "analyst" || me["must_change_password"] != true {
		t.Fatalf("analyst me: %v", me)
	}
	gw := g.call("GET", "/api/tasks", tok, nil)
	if gw.Code != 403 || decodeBody(t, gw)["code"] != "password_change_required" {
		t.Fatalf("gate: %d %s", gw.Code, gw.Body.String())
	}
	// The new password must differ from the temporary one; a wrong old password is refused.
	if w := g.call("POST", "/api/auth/change-password", tok, map[string]string{"old_password": tmp, "new_password": tmp}); w.Code != 400 {
		t.Fatalf("same password: %d", w.Code)
	}
	if w := g.call("POST", "/api/auth/change-password", tok, map[string]string{"old_password": "nope-nope-nope", "new_password": "Another-pass-1"}); w.Code != 401 {
		t.Fatalf("wrong old password: %d", w.Code)
	}
	cp := g.call("POST", "/api/auth/change-password", tok, map[string]string{"old_password": tmp, "new_password": "Another-pass-1"})
	if cp.Code != 200 {
		t.Fatalf("change: %d %s", cp.Code, cp.Body.String())
	}
	fresh := decodeBody(t, cp)["token"].(string)
	// The old token ended; the fresh one works and the gate is lifted.
	if w := g.call("GET", "/api/auth/me", tok, nil); w.Code != 401 {
		t.Fatalf("old token after the own password change: %d, want 401", w.Code)
	}
	if w := g.call("GET", "/api/tasks", fresh, nil); w.Code != 200 {
		t.Fatalf("fresh token: %d %s", w.Code, w.Body.String())
	}
	// The old password no longer logs in; the new one does.
	if w, _ := g.login("alice", tmp); w.Code != 401 {
		t.Fatalf("login with the replaced password: %d", w.Code)
	}
	if w, _ := g.login("alice", "Another-pass-1"); w.Code != 200 {
		t.Fatalf("login with the new password: %d", w.Code)
	}
}

// change-password acts on the caller only: a body naming another account is an unknown field of no effect, and an
// analyst cannot reach the admin's password through it.
func TestChangePasswordActsOnTheCallerOnly(t *testing.T) {
	g := newAcctRig(t)
	_, tok, _ := g.analystSession("bob")
	admin, err := g.s.m.pg.AdminUser(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	w := g.call("POST", "/api/auth/change-password", tok, `{"old_password":"`+testAdminPassword+`","new_password":"Hijacked-pass-1","username":"ARTEX","user_id":`+fmt.Sprint(admin.ID)+`}`)
	if w.Code != 401 {
		t.Fatalf("the admin's password was accepted as bob's old password: %d %s", w.Code, w.Body.String())
	}
	after, _ := g.s.m.pg.AdminUser(context.Background())
	if after.PasswordHash != admin.PasswordHash || after.TokenVersion != admin.TokenVersion {
		t.Fatal("the administrator row changed")
	}
	if w, _ := g.login("ARTEX", "Hijacked-pass-1"); w.Code != 401 {
		t.Fatal("the hijacked password logs in")
	}
}

// ---- an analyst against the admin routes ----

func TestAnalystCannotUseAdminRoutesOrManageAccounts(t *testing.T) {
	g := newAcctRig(t)
	aid, tok, _ := g.analystSession("carol")
	bid, _, _ := g.analystSession("dave")
	admin, _ := g.s.m.pg.AdminUser(context.Background())

	for _, c := range []struct{ method, path string }{
		{"GET", "/api/users"}, {"POST", "/api/users"},
		{"PATCH", fmt.Sprintf("/api/users/%d", bid)}, {"PATCH", fmt.Sprintf("/api/users/%d", aid)}, {"PATCH", fmt.Sprintf("/api/users/%d", admin.ID)},
		{"POST", fmt.Sprintf("/api/users/%d/password", admin.ID)}, {"POST", fmt.Sprintf("/api/users/%d/password", bid)},
		{"DELETE", fmt.Sprintf("/api/users/%d", bid)}, {"DELETE", fmt.Sprintf("/api/users/%d", admin.ID)}, {"DELETE", fmt.Sprintf("/api/users/%d", aid)},
		{"GET", "/api/settings"}, {"PUT", "/api/settings"}, {"GET", "/api/llm/profiles"}, {"GET", "/api/mcp"}, {"POST", "/api/mcp"},
		{"GET", "/api/skills"}, {"GET", "/api/tools"}, {"GET", "/api/agents"}, {"GET", "/api/logs"}, {"GET", "/api/notify/channels"},
		{"GET", "/api/intercept/history"}, {"POST", "/api/sync/scopesentry/datasource"}, {"GET", "/api/chat-bridges"}, {"GET", "/api/asm/schedules"},
	} {
		w := g.call(c.method, c.path, tok, map[string]any{"role": "admin", "username": "x", "password": "Password-123"})
		if w.Code != 403 || decodeBody(t, w)["code"] != "forbidden_role" {
			t.Errorf("%s %s as an analyst: %d %s, want 403 forbidden_role", c.method, c.path, w.Code, w.Body.String())
		}
	}
	// Nothing changed.
	if u := g.userRow(bid); !u.Active() || u.DisplayName != "Display dave" {
		t.Fatalf("dave changed: %+v", u)
	}
	if a2, _ := g.s.m.pg.AdminUser(context.Background()); a2.PasswordHash != admin.PasswordHash || a2.TokenVersion != admin.TokenVersion || a2.DisplayName != admin.DisplayName {
		t.Fatal("the administrator row changed")
	}
	// An analyst can still use what is theirs.
	for _, p := range []string{"/api/auth/me", "/api/tasks", "/api/options/llm-profiles", "/api/options/agents", "/api/options/summary"} {
		if w := g.call("GET", p, tok, nil); w.Code != 200 {
			t.Errorf("GET %s as an analyst: %d %s", p, w.Code, w.Body.String())
		}
	}
}

// Raising the role through the API is impossible: the PATCH accepts display_name and disabled only, anything else is a
// 400, and the row does not change.
func TestPatchCannotRaiseTheRoleOrTouchOtherColumns(t *testing.T) {
	g := newAcctRig(t)
	id, _, _ := g.analystSession("erin")
	before := g.userRow(id)
	for _, body := range []string{
		`{"role":"admin"}`, `{"role":"admin","display_name":"x"}`, `{"token_version":99}`, `{"username":"ARTEX2"}`,
		`{"password_hash":"$2a$10$x"}`, `{"id":1}`, `{"must_change_password":false}`, `{"deleted_at":null}`, `{"disabled":false,"role":"admin"}`,
		`{"display_name":"ok"} {"role":"admin"}`, `[]`, `"role"`, `{"display_name":"a\u0000b"}`, `{"display_name":"  "}`,
	} {
		w := g.call("PATCH", fmt.Sprintf("/api/users/%d", id), g.adminTok, body)
		if w.Code != 400 {
			t.Errorf("PATCH %s = %d %s, want 400", body, w.Code, w.Body.String())
		}
	}
	after := g.userRow(id)
	if after.Role != before.Role || after.TokenVersion != before.TokenVersion || after.Username != before.Username ||
		after.PasswordHash != before.PasswordHash || after.DisplayName != before.DisplayName || after.MustChangePassword != before.MustChangePassword || !after.Active() {
		t.Fatalf("a refused PATCH changed the row: before %+v after %+v", before, after)
	}
	// POST /api/users has no role field either.
	if w := g.call("POST", "/api/users", g.adminTok, map[string]any{"username": "frank", "role": "admin", "password": "Password-123"}); w.Code != 400 {
		t.Fatalf("create with a role = %d", w.Code)
	}
	var admins int
	if err := g.s.m.pg.QueryRow(`SELECT count(*) FROM users WHERE role='admin' AND deleted_at IS NULL`).Scan(&admins); err != nil || admins != 1 {
		t.Fatalf("%d administrators (%v)", admins, err)
	}
	// The database refuses a second administrator even by direct SQL.
	if _, err := g.s.m.pg.Exec(`UPDATE users SET role='admin' WHERE id=$1`, id); err == nil {
		t.Fatal("the database accepted a second administrator")
	}
}

// ---- tokens after the account changes ----

func TestTokensEndWhenTheAccountChanges(t *testing.T) {
	g := newAcctRig(t)
	for _, step := range []struct {
		name string
		act  func(id int64)
	}{
		{"disable", func(id int64) {
			if w := g.call("PATCH", fmt.Sprintf("/api/users/%d", id), g.adminTok, map[string]any{"disabled": true}); w.Code != 200 {
				t.Fatalf("disable: %d %s", w.Code, w.Body.String())
			}
		}},
		{"delete", func(id int64) {
			if w := g.call("DELETE", fmt.Sprintf("/api/users/%d", id), g.adminTok, nil); w.Code != 200 {
				t.Fatalf("delete: %d %s", w.Code, w.Body.String())
			}
		}},
		{"admin password reset", func(id int64) {
			if w := g.call("POST", fmt.Sprintf("/api/users/%d/password", id), g.adminTok, map[string]any{}); w.Code != 200 {
				t.Fatalf("reset: %d %s", w.Code, w.Body.String())
			}
		}},
		{"role changed in the database", func(id int64) {
			// There is no role change API; the check is by mechanism: a direct update applies to the next request.
			if _, err := g.s.m.pg.Exec(`UPDATE users SET role='admin' WHERE role='admin' AND deleted_at IS NULL AND false`); err != nil {
				t.Fatal(err)
			}
			if _, err := g.s.m.pg.Exec(`UPDATE users SET token_version = token_version + 1 WHERE id=$1`, id); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		id, tok, _ := g.analystSession("tok_" + strings.ReplaceAll(step.name, " ", "_"))
		if w := g.call("GET", "/api/tasks", tok, nil); w.Code != 200 {
			t.Fatalf("%s: token does not work before: %d", step.name, w.Code)
		}
		step.act(id)
		if w := g.call("GET", "/api/tasks", tok, nil); w.Code != 401 {
			t.Errorf("%s: the old token still works: %d %s", step.name, w.Code, w.Body.String())
		}
		if w := g.call("GET", "/api/auth/me", tok, nil); w.Code != 401 {
			t.Errorf("%s: the old token still reads me: %d", step.name, w.Code)
		}
	}
}

// The role is read from the row on every request, never from the token: a token that claims admin is an analyst when
// the row says analyst, and a role changed in the database applies to the next request.
func TestRoleComesFromTheRowNotTheToken(t *testing.T) {
	g := newAcctRig(t)
	id, _, _ := g.analystSession("gina")
	u := g.userRow(id)
	sk, err := g.s.sessionKey() // signed with the real (derived) key, so only the claims are what is forged
	if err != nil {
		t.Fatal(err)
	}
	forged, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": u.Username, "uid": u.ID, "tv": u.TokenVersion, "role": "admin", "roles": []string{"admin"}, "admin": true,
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
	}).SignedString(sk)
	if err != nil {
		t.Fatal(err)
	}
	if w := g.call("GET", "/api/users", forged, nil); w.Code != 403 {
		t.Fatalf("a token that claims admin reached an admin route as an analyst: %d", w.Code)
	}
	if me := decodeBody(t, g.call("GET", "/api/auth/me", forged, nil)); me["role"] != "analyst" {
		t.Fatalf("me with a token claiming admin: %v", me)
	}
	// Swap the roles directly in the database: the old admin token is now an analyst's, the analyst's an admin's.
	admin, _ := g.s.m.pg.AdminUser(context.Background())
	tx, err := g.s.m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		fmt.Sprintf(`UPDATE users SET role='analyst' WHERE id=%d`, admin.ID),
		fmt.Sprintf(`UPDATE users SET role='admin' WHERE id=%d`, id),
	} {
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		tx, _ := g.s.m.pg.Begin()
		_, _ = tx.Exec(fmt.Sprintf(`UPDATE users SET role='analyst' WHERE id=%d`, id))
		_, _ = tx.Exec(fmt.Sprintf(`UPDATE users SET role='admin' WHERE id=%d`, admin.ID))
		_ = tx.Commit()
	})
	if w := g.call("GET", "/api/users", forged, nil); w.Code != 200 {
		t.Fatalf("a role changed in the database did not apply to the next request: %d", w.Code)
	}
	if w := g.call("GET", "/api/users", g.adminTok, nil); w.Code != 401 && w.Code != 403 {
		t.Fatalf("the demoted administrator's token still passes admin routes: %d", w.Code)
	}
}

// ---- legacy tokens and malformed claims ----

func TestLegacyAndMalformedTokens(t *testing.T) {
	g := newAcctRig(t)
	if w := g.call("GET", "/api/auth/me", g.adminTok, nil); w.Code != 200 || decodeBody(t, w)["role"] != "admin" {
		t.Fatalf("the administrator token is refused: %d", w.Code)
	}
	id, _, _ := g.analystSession("hank")
	sk, err := g.s.sessionKey() // the real key: these tokens are refused for their claims, not for a wrong signature
	if err != nil {
		t.Fatal(err)
	}
	sign := func(c jwt.MapClaims) string {
		c["iat"] = time.Now().Unix()
		c["exp"] = time.Now().Add(time.Hour).Unix()
		tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, c).SignedString(sk)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	admin, _ := g.s.m.pg.AdminUser(context.Background())
	for name, tok := range map[string]string{
		// GHSA-wvw6-2jj4-h35g: the legacy sub-only token is refused even for the administrator at token version 0,
		// the state of a fresh or upgraded install (it was accepted until v0.9.0m).
		"legacy token naming the administrator":  sign(jwt.MapClaims{"sub": "ARTEX"}),
		"legacy token naming an analyst":         sign(jwt.MapClaims{"sub": "hank"}),
		"legacy token with another name":         sign(jwt.MapClaims{"sub": "root"}),
		"legacy admin name in another case":      sign(jwt.MapClaims{"sub": "artex"}),
		"uid without tv":                         sign(jwt.MapClaims{"sub": "ARTEX", "uid": admin.ID}),
		"tv without uid":                         sign(jwt.MapClaims{"sub": "ARTEX", "tv": 0}),
		"uid of the admin with the analyst name": sign(jwt.MapClaims{"sub": "hank", "uid": admin.ID, "tv": admin.TokenVersion}),
		"uid of the analyst with the admin name": sign(jwt.MapClaims{"sub": "ARTEX", "uid": id, "tv": 0}),
		"unknown uid":                            sign(jwt.MapClaims{"sub": "ARTEX", "uid": 999999999, "tv": 0}),
		"wrong tv":                               sign(jwt.MapClaims{"sub": "hank", "uid": id, "tv": 12345}),
		"no subject":                             sign(jwt.MapClaims{"uid": id, "tv": g.userRow(id).TokenVersion}),
		"string uid":                             sign(jwt.MapClaims{"sub": "hank", "uid": "1", "tv": 0}),
	} {
		if w := g.call("GET", "/api/auth/me", tok, nil); w.Code != 401 {
			t.Errorf("%s: %d, want 401", name, w.Code)
		}
	}
	// The first administrator password change ends the administrator's token version 0 session; the response carries a
	// fresh token.
	cp := g.call("POST", "/api/auth/change-password", g.adminTok, map[string]string{"old_password": testAdminPassword, "new_password": "Brand-new-admin-1"})
	if cp.Code != 200 {
		t.Fatalf("admin change: %d %s", cp.Code, cp.Body.String())
	}
	if w := g.call("GET", "/api/auth/me", g.adminTok, nil); w.Code != 401 {
		t.Fatalf("the token version 0 token survived the administrator's password change: %d", w.Code)
	}
	if w := g.call("GET", "/api/auth/me", decodeBody(t, cp)["token"].(string), nil); w.Code != 200 {
		t.Fatalf("the fresh admin token: %d", w.Code)
	}
	// The legacy setting follows (one release of dual write).
	hash, ok, err := g.s.m.pg.GetSetting(authPassKey)
	if err != nil || !ok || bcrypt.CompareHashAndPassword([]byte(hash), []byte("Brand-new-admin-1")) != nil {
		t.Fatalf("the legacy password setting was not updated: ok=%v err=%v", ok, err)
	}
}

func TestDatabaseOutageIsNeverAPass(t *testing.T) {
	g := newAcctRig(t)
	_, tok, _ := g.analystSession("ivan")
	closed, err := db.Open(testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	closed.Close()
	orig := g.s.m.pg
	g.s.m.pg = closed
	defer func() { g.s.m.pg = orig }()
	for _, p := range []string{"/api/tasks", "/api/auth/me", "/api/users"} {
		if w := g.call("GET", p, tok, nil); w.Code != 503 {
			t.Errorf("GET %s with the database down: %d, want 503", p, w.Code)
		}
		if w := g.call("GET", p, g.adminTok, nil); w.Code != 503 {
			t.Errorf("GET %s as admin with the database down: %d, want 503", p, w.Code)
		}
	}
	if w := g.call("POST", "/api/auth/login", "", map[string]string{"username": "ARTEX", "password": testAdminPassword}); w.Code != 503 {
		t.Errorf("login with the database down: %d, want 503", w.Code)
	}
}

// ---- login failures and the throttle ----

func TestLoginFailuresAreIndistinguishableAndCostOneComparison(t *testing.T) {
	g := newAcctRig(t)
	disabledID, disabledPw := g.createAnalyst("jack")
	deletedID, deletedPw := g.createAnalyst("kate")
	if w := g.call("PATCH", fmt.Sprintf("/api/users/%d", disabledID), g.adminTok, map[string]any{"disabled": true}); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := g.call("DELETE", fmt.Sprintf("/api/users/%d", deletedID), g.adminTok, nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	var calls int32
	old := loginCompare
	loginCompare = func(h, p []byte) error { atomic.AddInt32(&calls, 1); return old(h, p) }
	t.Cleanup(func() { loginCompare = old })

	type attempt struct{ name, user, pw string }
	var want string
	for i, a := range []attempt{
		{"unknown user", "nobody", "whatever-123"},
		{"wrong password", "ARTEX", "wrong-password-1"},
		{"disabled account, right password", "jack", disabledPw},
		{"deleted account, right password", "kate", deletedPw},
		{"empty user", "", "whatever-123"},
		{"user name with a space", "a b", "whatever-123"},
	} {
		atomic.StoreInt32(&calls, 0)
		w, _ := g.login(a.user, a.pw)
		got := fmt.Sprintf("%d %s", w.Code, strings.TrimSpace(w.Body.String()))
		if i == 0 {
			want = got
		}
		if w.Code != 401 || got != want {
			t.Errorf("%s: %s, want the same as an unknown user: %s", a.name, got, want)
		}
		if n := atomic.LoadInt32(&calls); n != 1 {
			t.Errorf("%s: %d password comparisons, want 1", a.name, n)
		}
		if w.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s: a failed login set a cookie", a.name)
		}
	}
}

// The throttle protects analysts as it protects the administrator: five free failures per source, then a lockout that
// also refuses the right password; no per-user lockout (a guess against the administrator from one source does not
// lock the administrator out from another).
func TestLoginThrottleAppliesToAnalystsAndIsNotPerUser(t *testing.T) {
	g := newAcctRig(t)
	_, pw := g.createAnalyst("liam")
	attack := func(user string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]string{"username": user, "password": "wrong-password-1"})
		r := httptest.NewRequest("POST", "/api/auth/login", bytes.NewReader(b))
		r.RemoteAddr = "192.0.2.77:4000"
		w := httptest.NewRecorder()
		g.h.ServeHTTP(w, r)
		return w
	}
	for i := 1; i <= 5; i++ {
		if w := attack("liam"); w.Code != 401 {
			t.Fatalf("failure %d: %d", i, w.Code)
		}
	}
	// Locked: even the right password, and even another user name, from that source.
	r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"liam","password":"`+pw+`"}`))
	r.RemoteAddr = "192.0.2.77:4000"
	w := httptest.NewRecorder()
	g.h.ServeHTTP(w, r)
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("right password during the lockout: %d", w.Code)
	}
	if w := attack("ARTEX"); w.Code != 429 {
		t.Fatalf("another user name during the lockout: %d", w.Code)
	}
	// Another source is not affected: the administrator can log in, so the guesses locked nobody out.
	if w, _ := g.login("ARTEX", testAdminPassword); w.Code != 200 {
		t.Fatalf("administrator login from another source: %d", w.Code)
	}
	if w, _ := g.login("liam", pw); w.Code != 200 {
		t.Fatalf("analyst login from another source: %d", w.Code)
	}
	// The lockout line names the source and never a user name.
	if out := g.logs.String(); strings.Contains(out, "liam") || !strings.Contains(out, "locked out") {
		t.Fatalf("lockout log: %q", out)
	}
}

// ---- IDOR and guards on the account routes ----

func TestAccountGuardsAndIDOR(t *testing.T) {
	g := newAcctRig(t)
	admin, _ := g.s.m.pg.AdminUser(context.Background())
	id, _, _ := g.analystSession("mona")
	aid := fmt.Sprint(admin.ID)

	// The administrator cannot be disabled, deleted or reset, by itself either; it may be renamed.
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"PATCH", "/api/users/" + aid, map[string]any{"disabled": true}},
		{"DELETE", "/api/users/" + aid, nil},
		{"POST", "/api/users/" + aid + "/password", map[string]any{"password": "Password-123"}},
	} {
		w := g.call(c.method, c.path, g.adminTok, c.body)
		if w.Code != 403 || decodeBody(t, w)["code"] != "admin_protected" {
			t.Errorf("%s %s: %d %s, want 403 admin_protected", c.method, c.path, w.Code, w.Body.String())
		}
	}
	if a2, _ := g.s.m.pg.AdminUser(context.Background()); !a2.Active() || a2.PasswordHash != admin.PasswordHash || a2.TokenVersion != admin.TokenVersion {
		t.Fatal("the administrator row changed")
	}
	t.Cleanup(func() {
		_, _ = g.s.m.pg.Exec(`UPDATE users SET display_name=$2 WHERE id=$1`, admin.ID, admin.DisplayName)
	})
	if w := g.call("PATCH", "/api/users/"+aid, g.adminTok, map[string]any{"display_name": "The Admin"}); w.Code != 200 {
		t.Fatalf("rename admin: %d %s", w.Code, w.Body.String())
	}

	// Ids that are not ids, ids that do not exist, and a deleted account.
	for _, p := range []string{"/api/users/0", "/api/users/-1", "/api/users/abc", "/api/users/99999999999", "/api/users/1.5"} {
		if w := g.call("DELETE", p, g.adminTok, nil); w.Code != 404 {
			t.Errorf("DELETE %s = %d, want 404", p, w.Code)
		}
	}
	if w := g.call("DELETE", fmt.Sprintf("/api/users/%d", id), g.adminTok, nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	for _, c := range []struct{ method, path string }{
		{"DELETE", fmt.Sprintf("/api/users/%d", id)}, {"PATCH", fmt.Sprintf("/api/users/%d", id)}, {"POST", fmt.Sprintf("/api/users/%d/password", id)},
	} {
		body := map[string]any{"display_name": "x"}
		if strings.HasSuffix(c.path, "/password") {
			body = map[string]any{}
		}
		if w := g.call(c.method, c.path, g.adminTok, body); w.Code != 404 {
			t.Errorf("%s %s on a deleted account = %d, want 404", c.method, c.path, w.Code)
		}
	}
	row := g.userRow(id)
	if row.DeletedAt == nil || row.PasswordHash != "" {
		t.Fatalf("tombstone: %+v", row)
	}
	// Deleted accounts are not listed, and their names are reserved forever, in any case.
	if strings.Contains(g.call("GET", "/api/users", g.adminTok, nil).Body.String(), `"mona"`) {
		t.Error("a deleted account is listed")
	}
	for _, name := range []string{"mona", "MONA", "Mona", "artex", "ARTEX"} {
		if w := g.call("POST", "/api/users", g.adminTok, map[string]any{"username": name, "password": "Password-123"}); w.Code != 409 {
			t.Errorf("creating %q = %d %s, want 409", name, w.Code, w.Body.String())
		}
	}
	// Bad names, bad passwords.
	for _, body := range []map[string]any{
		{"username": ""}, {"username": "a b"}, {"username": strings.Repeat("a", 65)}, {"username": "ünïcode"}, {"username": "a/b"},
		{"username": "ok1", "password": "short"}, {"username": "ok1", "password": strings.Repeat("a", 73)}, {"username": "ok1", "display_name": strings.Repeat("x", 201)},
	} {
		if w := g.call("POST", "/api/users", g.adminTok, body); w.Code != 400 {
			t.Errorf("create %v = %d, want 400", body, w.Code)
		}
	}
	// A body that is not JSON, or has the wrong media type.
	r := httptest.NewRequest("POST", "/api/users", strings.NewReader(`{"username":"ok2","password":"Password-123"}`))
	r.Header.Set("Authorization", "Bearer "+g.adminTok)
	r.Header.Set("Content-Type", "text/plain")
	w := httptest.NewRecorder()
	g.h.ServeHTTP(w, r)
	if w.Code != 415 {
		t.Errorf("text/plain body = %d, want 415", w.Code)
	}
}

func TestDisableAndReenable(t *testing.T) {
	g := newAcctRig(t)
	id, tok, pw := g.analystSession("nina")
	if w := g.call("PATCH", fmt.Sprintf("/api/users/%d", id), g.adminTok, map[string]any{"disabled": true}); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w, _ := g.login("nina", pw); w.Code != 401 {
		t.Fatalf("a disabled account logs in: %d", w.Code)
	}
	if w := g.call("GET", "/api/auth/me", tok, nil); w.Code != 401 {
		t.Fatalf("a disabled account's token: %d", w.Code)
	}
	if w := g.call("PATCH", fmt.Sprintf("/api/users/%d", id), g.adminTok, map[string]any{"disabled": false}); w.Code != 200 {
		t.Fatal(w.Code)
	}
	// Enabling does not revive the old token, and the account can log in again.
	if w := g.call("GET", "/api/auth/me", tok, nil); w.Code != 401 {
		t.Fatalf("an old token after re-enabling: %d", w.Code)
	}
	if w, _ := g.login("nina", pw); w.Code != 200 {
		t.Fatalf("login after re-enabling: %d", w.Code)
	}
	list := decodeBody(t, g.call("GET", "/api/users", g.adminTok, nil))
	if len(list["users"].([]any)) < 2 {
		t.Fatalf("list: %v", list)
	}
}

// ---- the isolation gate for analyst creation ----

func TestAnalystCreationNeedsEnforcedIsolationOrAnExplicitOverride(t *testing.T) {
	g := newAcctRig(t)
	body := map[string]any{"username": "olga", "password": "Password-123"}
	t.Cleanup(func() { _, _ = g.s.m.pg.Exec(`DELETE FROM users WHERE lower(username)='olga'`) })
	for _, st := range []sandbox.Status{sandbox.Degraded, sandbox.Unavailable, sandbox.Disabled, sandbox.Status("")} {
		isolationStatus = func() sandbox.Status { return st }
		w := g.call("POST", "/api/users", g.adminTok, body)
		if w.Code != 403 || decodeBody(t, w)["code"] != "isolation_not_enforced" {
			t.Errorf("status %q: %d %s, want 403 isolation_not_enforced", st, w.Code, w.Body.String())
		}
		if g.s.m.pg.QueryRow(`SELECT 1 FROM users WHERE lower(username)='olga'`).Scan(new(int)) == nil {
			t.Errorf("status %q: the account was created anyway", st)
		}
		list := decodeBody(t, g.call("GET", "/api/users", g.adminTok, nil))["isolation"].(map[string]any)
		if list["analyst_creation_allowed"] != false || list["override"] != false {
			t.Errorf("status %q: isolation in the list: %v", st, list)
		}
	}
	isolationStatus = func() sandbox.Status { return sandbox.Degraded }
	t.Setenv(envAllowAnalystsWithoutIsolation, "1")
	if w := g.call("POST", "/api/users", g.adminTok, body); w.Code != 201 {
		t.Fatalf("with the override: %d %s", w.Code, w.Body.String())
	}
	if list := decodeBody(t, g.call("GET", "/api/users", g.adminTok, nil))["isolation"].(map[string]any); list["override"] != true {
		t.Fatalf("override not reported: %v", list)
	}
}

// ---- secrets in logs and in responses ----

func TestNoSecretReachesTheLogOrAnErrorBody(t *testing.T) {
	g := newAcctRig(t)
	const typed = "Typed-temp-pass-9Zq"
	var transcript strings.Builder
	record := func(w *httptest.ResponseRecorder) {
		transcript.WriteString(w.Body.String())
		transcript.WriteString(fmt.Sprint(w.Header()))
	}
	cw := g.call("POST", "/api/users", g.adminTok, map[string]any{"username": "pia", "password": typed})
	record(cw)
	if cw.Code != 201 || strings.Contains(cw.Body.String(), typed) || decodeBody(t, cw)["temporary_password"] != nil {
		t.Fatalf("a typed password was echoed: %s", cw.Body.String())
	}
	id := int64(0)
	fmt.Sscan(decodeBody(t, cw)["user"].(map[string]any)["id"].(string), &id)
	t.Cleanup(func() { _, _ = g.s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, id) })
	rw := g.call("POST", fmt.Sprintf("/api/users/%d/password", id), g.adminTok, map[string]any{})
	record(rw)
	generated := decodeBody(t, rw)["temporary_password"].(string)
	lw, tok := g.login("pia", generated)
	record(lw)
	for _, w := range []*httptest.ResponseRecorder{
		g.call("POST", "/api/auth/login", "", map[string]string{"username": "pia", "password": "Wrong-secret-Pw1"}),
		g.call("POST", "/api/auth/change-password", tok, map[string]string{"old_password": "Wrong-old-Pw-77", "new_password": "Wrong-new-Pw-78"}),
		g.call("PATCH", fmt.Sprintf("/api/users/%d", id), g.adminTok, `{"password_hash":"Wrong-field-Pw-79"}`),
		g.call("GET", "/api/auth/me", "Bearer-not-a-token-XYZ", nil),
		g.call("POST", "/api/users", g.adminTok, map[string]any{"username": "pia", "password": "Dup-secret-Pw-80"}),
	} {
		record(w)
	}
	hash := g.userRow(id).PasswordHash
	adminHash := func() string { a, _ := g.s.m.pg.AdminUser(context.Background()); return a.PasswordHash }()
	all := g.logs.String() + transcript.String()
	// The temporary password and the token are legitimately in the one response that carries them; everything else
	// must be free of them. Strip those two responses from the transcript before looking.
	resp := strings.ReplaceAll(all, rw.Body.String(), "")
	resp = strings.ReplaceAll(resp, lw.Body.String(), "")
	for what, secret := range map[string]string{
		"the typed temporary password": typed, "the generated temporary password": generated, "a wrong password": "Wrong-secret-Pw1",
		"a wrong old password": "Wrong-old-Pw-77", "a new password": "Wrong-new-Pw-78", "a duplicate-create password": "Dup-secret-Pw-80",
		"the password hash": hash, "the admin password hash": adminHash, "the session token": tok, "the admin token": g.adminTok, "the signing key": string(g.s.jwtKey),
		"the admin password": testAdminPassword,
	} {
		if secret != "" && strings.Contains(resp, secret) {
			t.Errorf("%s appears in a log line or in a response that must not carry it", what)
		}
	}
	// The log lines name ids.
	if !strings.Contains(g.logs.String(), fmt.Sprintf("[users] created id=%d by id=", id)) || !strings.Contains(g.logs.String(), fmt.Sprintf("password reset id=%d", id)) {
		t.Errorf("account log lines missing: %s", g.logs.String())
	}
	if strings.Contains(g.logs.String(), `pia`) {
		t.Errorf("a user name is in the log: %s", g.logs.String())
	}
}

// ---- open streams ----

func TestStreamsEndWhenTheSessionsEnd(t *testing.T) {
	g := newAcctRig(t)
	id, tok, _ := g.analystSession("quinn")
	p, fail := g.s.authenticate(context.Background(), tok)
	if fail != nil {
		t.Fatal(fail)
	}
	open := func() (context.Context, func()) {
		r := httptest.NewRequest("GET", "/api/x", nil)
		return g.s.openStream(r.WithContext(withPrincipal(r.Context(), p)))
	}
	// A registry notification closes the stream at once.
	ctx, stop := open()
	defer stop()
	if ctx.Err() != nil {
		t.Fatal("stream closed on open")
	}
	if n := g.s.endSessions(id); n != 1 {
		t.Fatalf("endSessions = %d, want 1", n)
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("the stream did not end after endSessions")
	}
	// A missed notification is caught by the periodic re-check.
	old := streamRecheckInterval.Load()
	streamRecheckInterval.Store(int64(20 * time.Millisecond))
	t.Cleanup(func() { streamRecheckInterval.Store(old) })
	ctx2, stop2 := open()
	defer stop2()
	if _, _, err := g.s.m.pg.SetDisabled(context.Background(), 0, id, true); err != nil { // no registry call
		t.Fatal(err)
	}
	select {
	case <-ctx2.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the re-check did not end the stream of a disabled account")
	}
	// Disabling through the API ends the registered stream too.
	if _, _, err := g.s.m.pg.SetDisabled(context.Background(), 0, id, false); err != nil {
		t.Fatal(err)
	}
	streamRecheckInterval.Store(int64(time.Hour))
	_, tok2, _ := g.analystSession("quinn2")
	p2, _ := g.s.authenticate(context.Background(), tok2)
	r := httptest.NewRequest("GET", "/api/x", nil)
	ctx3, stop3 := g.s.openStream(r.WithContext(withPrincipal(r.Context(), p2)))
	defer stop3()
	if w := g.call("PATCH", fmt.Sprintf("/api/users/%d", p2.ID), g.adminTok, map[string]any{"disabled": true}); w.Code != 200 || decodeBody(t, w)["sessions_ended"] != float64(1) {
		t.Fatalf("disable: %d %s", w.Code, w.Body.String())
	}
	select {
	case <-ctx3.Done():
	case <-time.After(time.Second):
		t.Fatal("disabling through the API did not end the stream")
	}
}

// ---- approvals ----

func TestPlatformToolApprovalsAreAdminOnlyAndRedacted(t *testing.T) {
	g := newAcctRig(t)
	_, tok, _ := g.analystSession("rita")
	secret := "TOPSECRET-env-value-4711"
	input := []byte(`{"name":"srv","env":{"API_KEY":"` + secret + `"}}`)
	pg := g.s.m.pg
	mcpID, err := pg.CreateInterceptPending(0, 0, "", "auto", "create_mcp", input, "platform", &db.InterceptAudit{InitialAction: "ask", UserMessage: "msg " + secret, ExecutionStatus: "not_started", Output: secret})
	if err != nil {
		t.Fatal(err)
	}
	bashID, err := pg.CreateInterceptPending(0, 0, "", "auto", "Bash", []byte(`{"command":"echo hi"}`), "review", &db.InterceptAudit{InitialAction: "ask", ExecutionStatus: "not_started"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id IN ($1,$2)`, mcpID, bashID) })

	for _, p := range []string{"/api/intercept/pending", fmt.Sprintf("/api/intercept/pending/%d", mcpID), fmt.Sprintf("/api/intercept/history/%d", mcpID), fmt.Sprintf("/api/intercept/history/%d/execution", mcpID)} {
		w := g.call("GET", p, tok, nil)
		if w.Code != 200 {
			t.Errorf("GET %s: %d %s", p, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), secret) {
			t.Errorf("GET %s leaked the tool input to an analyst: %s", p, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), `"redacted":true`) {
			t.Errorf("GET %s: no redacted flag: %s", p, w.Body.String())
		}
	}
	// The same analyst sees an ordinary approval in full; the administrator sees both in full.
	if w := g.call("GET", fmt.Sprintf("/api/intercept/pending/%d", bashID), tok, nil); !strings.Contains(w.Body.String(), "echo hi") || strings.Contains(w.Body.String(), "redacted") {
		t.Errorf("an ordinary approval was redacted for an analyst: %s", w.Body.String())
	}
	if w := g.call("GET", fmt.Sprintf("/api/intercept/pending/%d", mcpID), g.adminTok, nil); !strings.Contains(w.Body.String(), secret) || strings.Contains(w.Body.String(), "redacted") {
		t.Errorf("the administrator did not get the content: %s", w.Body.String())
	}
	if w := g.call("GET", fmt.Sprintf("/api/intercept/history/%d", mcpID), g.adminTok, nil); !strings.Contains(w.Body.String(), secret) {
		t.Errorf("the administrator's detail lacks the content: %s", w.Body.String())
	}
	// An analyst cannot decide the platform tool; deciding an ordinary approval is not refused for the role.
	w := g.call("POST", fmt.Sprintf("/api/intercept/pending/%d/decide", mcpID), tok, map[string]string{"decision": "allowed"})
	if w.Code != 403 || decodeBody(t, w)["code"] != "forbidden_role" {
		t.Errorf("analyst decide on create_mcp: %d %s", w.Code, w.Body.String())
	}
	var status string
	if err := pg.QueryRow(`SELECT status FROM intercept_pending WHERE id=$1`, mcpID).Scan(&status); err != nil || status != "pending" {
		t.Errorf("the refused decision changed the row: %q %v", status, err)
	}
	if w := g.call("POST", fmt.Sprintf("/api/intercept/pending/%d/decide", bashID), tok, map[string]string{"decision": "denied"}); w.Code == 403 && strings.Contains(w.Body.String(), "forbidden_role") {
		t.Errorf("an analyst was refused an ordinary approval: %s", w.Body.String())
	}
}

// ---- Workspace ----

func TestWorkspaceIsConfinedForAnalysts(t *testing.T) {
	g := newAcctRig(t)
	_, tok, _ := g.analystSession("sam")
	root := g.s.m.dir
	for _, d := range []string{"tasks/t1", "sessions", "spill", "drafts", "noa", "traffic", "transcripts", "evidence", "archives", "export-staging", "other"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"tasks/t1/a.txt", "transcripts/chat.txt", "archives/snap.txt", "traffic/x.txt", "evidence/e.txt", "export-staging/s.txt", "other/o.txt", "rootfile.txt"} {
		if err := os.WriteFile(filepath.Join(root, f), []byte("content-"+f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	list := func(tok, path string) (int, []string) {
		w := g.call("GET", "/api/workspace/list?path="+path, tok, nil)
		var out struct {
			Entries []struct{ Name string } `json:"entries"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		var names []string
		for _, e := range out.Entries {
			names = append(names, e.Name)
		}
		return w.Code, names
	}
	code, names := list(tok, "")
	if code != 200 || strings.Join(names, ",") != "drafts,noa,sessions,spill,tasks" {
		t.Fatalf("analyst root listing = %d %v", code, names)
	}
	if _, names := list(g.adminTok, ""); !strings.Contains(strings.Join(names, ","), "transcripts") || !strings.Contains(strings.Join(names, ","), "rootfile.txt") {
		t.Fatalf("admin root listing: %v", names)
	}
	if code, names := list(tok, "tasks/t1"); code != 200 || len(names) != 1 {
		t.Fatalf("analyst in tasks: %d %v", code, names)
	}
	for _, p := range []string{"transcripts", "archives", "traffic", "evidence", "export-staging", "other", "transcripts/chat.txt", "tasks/../transcripts", "tasks/t1/../../archives", "/transcripts", "./archives", "rootfile.txt", "TRAFFIC/../transcripts"} {
		for _, c := range []struct{ method, path string }{
			{"GET", "/api/workspace/list?path=" + p}, {"GET", "/api/workspace/read?path=" + p}, {"GET", "/api/workspace/download?path=" + p},
			{"DELETE", "/api/workspace/delete?path=" + p},
		} {
			if w := g.call(c.method, c.path, tok, nil); w.Code != 403 {
				t.Errorf("%s %s as an analyst = %d, want 403", c.method, c.path, w.Code)
			}
		}
		for _, c := range []struct {
			path string
			body any
		}{
			{"/api/workspace/write", map[string]string{"path": p + "/pwn.txt", "content": "x"}}, {"/api/workspace/write", map[string]string{"path": p, "content": "x"}},
			{"/api/workspace/mkdir", map[string]string{"path": p + "/d"}},
		} {
			if w := g.call("POST", c.path, tok, c.body); w.Code != 403 {
				t.Errorf("POST %s %v as an analyst = %d, want 403", c.path, c.body, w.Code)
			}
		}
	}
	if b, _ := os.ReadFile(filepath.Join(root, "transcripts/chat.txt")); string(b) != "content-transcripts/chat.txt" {
		t.Fatal("a closed file changed")
	}
	if _, err := os.Stat(filepath.Join(root, "traffic/pwn.txt")); err == nil {
		t.Fatal("an analyst wrote into a closed directory")
	}
	// Reads and writes inside the allowed directories work, for the analyst and for the administrator everywhere.
	if w := g.call("GET", "/api/workspace/read?path=tasks/t1/a.txt", tok, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "content-tasks/t1/a.txt") {
		t.Fatalf("analyst read in tasks: %d %s", w.Code, w.Body.String())
	}
	if w := g.call("POST", "/api/workspace/write", tok, map[string]string{"path": "drafts/mine.txt", "content": "hi"}); w.Code != 200 {
		t.Fatalf("analyst write in drafts: %d %s", w.Code, w.Body.String())
	}
	if w := g.call("GET", "/api/workspace/read?path=transcripts/chat.txt", g.adminTok, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "content-transcripts/chat.txt") {
		t.Fatalf("admin read of a closed directory: %d %s", w.Code, w.Body.String())
	}
}

// ---- secrets in the analyst-visible responses ----

func TestAnalystResponsesCarryNoStoredSecret(t *testing.T) {
	g := newAcctRig(t)
	_, tok, _ := g.analystSession("tess")
	pg := g.s.m.pg
	const (
		keyMark   = "SECRETMARK-api-key-7e1d"
		urlMark   = "SECRETMARK-base-url-2b9c"
		proxyMark = "SECRETMARK-proxy-cred-5a44"
		envMark   = "SECRETMARK-mcp-env-0c3f"
		gproxy    = "SECRETMARK-global-proxy-91ee"
	)
	pid, err := pg.SaveProfile(&db.LLMProfile{Name: "p-leak", Format: "openai", BaseURL: "https://" + urlMark + ".example/v1", Proxy: "http://user:" + proxyMark + "@proxy.example:3128", Model: "m-1", APIKey: keyMark})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, pid) })
	mid, err := pg.SaveMCP(&db.MCPServer{Name: "m-leak", Transport: "stdio", Command: "true", Args: json.RawMessage(`[]`), Env: json.RawMessage(`{"TOKEN":"` + envMark + `"}`), URL: "https://" + urlMark + ".example/mcp"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM mcp_servers WHERE id=$1`, mid) })
	prevProxy := g.s.m.GlobalProxy()
	if err := g.s.m.SetGlobalProxy("http://u:" + gproxy + "@gp.example:8080"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.s.m.SetGlobalProxy(prevProxy) })

	marks := []string{keyMark, urlMark, proxyMark, envMark, gproxy}
	checked := 0
	for _, line := range g.s.routeTable() {
		class, method, pat := splitRoute(line)
		if class != "any" || method != "GET" || strings.HasSuffix(pat, "/stream") || strings.HasSuffix(pat, "/events") {
			continue
		}
		var w *httptest.ResponseRecorder
		func() {
			// A handler that needs a part the rig does not wire panics before it writes anything.
			defer func() { _ = recover() }()
			w = g.call("GET", concreteRoutePath(pat), tok, nil)
		}()
		if w == nil {
			continue
		}
		checked++
		for _, m := range marks {
			if strings.Contains(w.Body.String(), m) {
				t.Errorf("GET %s as an analyst returned a stored secret (%s): %.200s", pat, m, w.Body.String())
			}
		}
	}
	if checked < 60 {
		t.Fatalf("only %d any-class GET routes were swept", checked)
	}
	for _, p := range []string{"/api/options/llm-profiles", "/api/options/agents", "/api/options/summary", "/api/tasks/1/llm/resolution", "/api/sync/scopesentry/status"} {
		w := g.call("GET", p, tok, nil)
		for _, m := range marks {
			if strings.Contains(w.Body.String(), m) {
				t.Errorf("GET %s leaked %s", p, m)
			}
		}
	}
	// The option route does name the profile (that is its purpose) and nothing else of it.
	w := g.call("GET", "/api/options/llm-profiles", tok, nil)
	if !strings.Contains(w.Body.String(), "p-leak") {
		t.Fatalf("the profile is not listed: %s", w.Body.String())
	}
	for _, field := range []string{"base_url", "proxy", "api_key", "api_key_hint"} {
		if strings.Contains(w.Body.String(), field) {
			t.Errorf("the option route returns the field %s", field)
		}
	}
	// The admin route does return the profile, with the key only as a hint.
	aw := g.call("GET", "/api/llm/profiles", g.adminTok, nil)
	if strings.Contains(aw.Body.String(), keyMark) {
		t.Errorf("the admin profile list returns the key itself")
	}
}

// ---- attribution ----

func TestCommentsCarryTheAccountAndItsDisplayName(t *testing.T) {
	a := newCommentAPI(t)
	u, tok := makeTestAnalyst(t, a.s, "uma")
	if _, err := a.s.m.pg.SetDisplayName(context.Background(), u.ID, "Uma Analyst"); err != nil {
		t.Fatal(err)
	}
	// A rebuilt token carries the same version: a display name change does not end sessions.
	if w := a.do("POST", a.base(), "application/json", `{"body":"from uma"}`, tok); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
	if w := a.post(a.base(), `{"body":"from the admin"}`); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
	got := a.list(a.base())
	if len(got.Comments) != 2 {
		t.Fatalf("comments: %+v", got.Comments)
	}
	seen := map[string]string{}
	for _, c := range got.Comments {
		seen[c.Author.Subject] = c.Author.DisplayName
	}
	if seen["uma"] != "Uma Analyst" || seen["ARTEX"] != "ARTEX" {
		t.Fatalf("authors: %v", seen)
	}
}

// Findings of the privilege review: audit and raw-traffic routes are admin routes, an analyst gets no device cookie
// (it would give fresh free guesses at the administrator's password), and may not delete a whole allowed directory.
func TestAnalystHardeningFromReview(t *testing.T) {
	g := newAcctRig(t)
	_, pw := g.createAnalyst("vera")
	w, _ := g.login("vera", pw)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == deviceCookieName {
			t.Fatal("an analyst login issued a device cookie")
		}
	}
	aw, _ := g.login("ARTEX", testAdminPassword)
	var got bool
	for _, c := range aw.Result().Cookies() {
		got = got || c.Name == deviceCookieName
	}
	if !got {
		t.Fatal("the administrator login issued no device cookie")
	}
	_, tok2, _ := g.analystSession("wade")
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/commands"}, {"GET", "/api/llm/records"}, {"GET", "/api/llm/records/1"},
		{"DELETE", "/api/llm/records"}, {"DELETE", "/api/traffic/all"}, {"DELETE", "/api/traffic/hosts"},
	} {
		if r := g.call(c.method, c.path, tok2, nil); r.Code != 403 {
			t.Errorf("%s %s as an analyst = %d, want 403", c.method, c.path, r.Code)
		}
	}
	if err := os.MkdirAll(filepath.Join(g.s.m.dir, "tasks", "t9"), 0o755); err != nil {
		t.Fatal(err)
	}
	if r := g.call("DELETE", "/api/workspace/delete?path=tasks", tok2, nil); r.Code != 403 {
		t.Errorf("analyst delete of the tasks directory = %d, want 403", r.Code)
	}
	if _, err := os.Stat(filepath.Join(g.s.m.dir, "tasks", "t9")); err != nil {
		t.Fatal("the directory was removed")
	}
}
