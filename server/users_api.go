package server

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// Account management API (issue #77, docs/design-analyst-accounts.md sections 1.3, 2 and 3.8). Every route here is
// administrator-only twice: the registrar refuses an analyst, and each handler checks the role again from the same
// principal (a security-relevant action does not rest on one layer). The routes live under /api/users, deliberately
// not under /api/auth/. Responses carry Cache-Control: no-store. Error replies never echo a request body or a driver
// message, and nothing here logs a password, a hash or a token: log lines name account ids.

const (
	codeAdminProtected     = "admin_protected"
	codeIsolationNotActive = "isolation_not_enforced"

	maxDisplayNameRunes  = 200
	temporaryPasswordLen = 16
	usersBodyLimit       = 16 << 10

	// envAllowAnalystsWithoutIsolation lets the administrator create analysts although tool isolation is not
	// enforced (design decision 1). It is an explicit, deliberate override: without enforced isolation an analyst's
	// agent shell can read the signing key and the database credentials, so the separation from the administrator
	// does not exist.
	envAllowAnalystsWithoutIsolation = "ARTEX_ALLOW_ANALYSTS_WITHOUT_ISOLATION"
)

func (s *Server) registerAccountRoutes(rt *router) {
	rt.Route("GET /api/auth/me", routeAny, s.authMe)
	rt.Route("GET /api/users", routeAdmin, s.usersList)
	rt.Route("POST /api/users", routeAdmin, s.usersCreate)
	rt.Route("PATCH /api/users/{id}", routeAdmin, s.usersPatch)
	rt.Route("POST /api/users/{id}/password", routeAdmin, s.usersResetPassword)
	rt.Route("DELETE /api/users/{id}", routeAdmin, s.usersDelete)
	rt.Route("GET /api/options/llm-profiles", routeAny, s.optionsLLMProfiles)
	rt.Route("GET /api/options/agents", routeAny, s.optionsAgents)
	rt.Route("GET /api/options/summary", routeAny, s.optionsSummary)
	rt.Route("GET /api/options/users", routeAny, s.optionsUsers)
}

// isolationStatus is the tool isolation status; a variable so tests can set it (it is never enforced in CI).
var isolationStatus = func() sandbox.Status { return sandbox.Current().View().Status }

// analystCreationState says whether analysts may be created now and why not.
func analystCreationState() (allowed, override bool, status string) {
	st := isolationStatus()
	override = envTrue(os.Getenv(envAllowAnalystsWithoutIsolation))
	return st == sandbox.Enforced || override, override, string(st)
}

func envTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// userDTO is the external form of an account. It carries no hash and no token version.
type userDTO struct {
	ID                 string     `json:"id"`
	Username           string     `json:"username"`
	DisplayName        string     `json:"display_name"`
	Role               string     `json:"role"`
	Status             string     `json:"status"` // "active" or "disabled"
	MustChangePassword bool       `json:"must_change_password"`
	CreatedAt          time.Time  `json:"created_at"`
	LastLoginAt        *time.Time `json:"last_login_at"`
	PasswordChangedAt  *time.Time `json:"password_changed_at"`
}

func toUserDTO(u *db.User) userDTO {
	st := "active"
	if u.DisabledAt != nil {
		st = "disabled"
	}
	return userDTO{ID: strconv.FormatInt(u.ID, 10), Username: u.Username, DisplayName: u.Name(), Role: u.Role, Status: st,
		MustChangePassword: u.MustChangePassword, CreatedAt: u.CreatedAt, LastLoginAt: u.LastLoginAt, PasswordChangedAt: u.PasswordChangedAt}
}

// adminPrincipal is the in-handler role check. A reply has been written when ok is false.
func adminPrincipal(w http.ResponseWriter, r *http.Request) (*Principal, bool) {
	p := principalOf(r)
	if p == nil {
		writeErr(w, http.StatusUnauthorized, "Unauthorized")
		return nil, false
	}
	if !p.IsAdmin() {
		refuseRole(w)
		return nil, false
	}
	w.Header().Set("Cache-Control", "no-store")
	return p, true
}

// decodeStrict reads a small JSON body into v and rejects unknown fields, so that a request naming "role",
// "token_version", "username" or "password_hash" is an error and not silently ignored. A reply has been written when
// it returns false.
func decodeStrict(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.ContentLength != 0 && !jsonMediaType(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, usersBodyLimit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "Invalid request body")
		return false
	}
	if dec.More() {
		writeErr(w, http.StatusBadRequest, "Invalid request body")
		return false
	}
	return true
}

func parseUserID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusNotFound, "User not found")
		return 0, false
	}
	return id, true
}

// validateDisplayName trims and checks a display name: 1 to 200 characters, no control characters.
func validateDisplayName(name string) (string, string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", "Display name cannot be empty"
	}
	if utf8.RuneCountInString(name) > maxDisplayNameRunes {
		return "", "Display name is too long"
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			return "", "Display name contains control characters"
		}
	}
	return name, ""
}

// generatePassword returns a random temporary password from the alphanumeric alphabet.
func generatePassword() (string, error) {
	buf := make([]byte, temporaryPasswordLen)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return "", err
		}
		buf[i] = keyChars[n.Int64()]
	}
	return string(buf), nil
}

// chooseTemporaryPassword returns the password to store: the one the administrator typed (validated), or a generated
// one. generated is true when the server made it and the response must carry it, once.
func chooseTemporaryPassword(w http.ResponseWriter, typed string) (pw string, generated, ok bool) {
	if typed == "" {
		p, err := generatePassword()
		if err != nil {
			writeErr(w, 500, "Password generation failed")
			return "", false, false
		}
		return p, true, true
	}
	if msg := validatePassword(typed); msg != "" {
		writeErr(w, 400, msg)
		return "", false, false
	}
	return typed, false, true
}

func (s *Server) usersFail(w http.ResponseWriter, op string, err error) {
	switch {
	case errors.Is(err, db.ErrUserNotFound):
		writeErr(w, http.StatusNotFound, "User not found")
	case errors.Is(err, db.ErrUserProtected):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "The administrator account cannot be changed this way", "code": codeAdminProtected})
	case errors.Is(err, db.ErrUserExists):
		writeErr(w, http.StatusConflict, "That user name is already in use or reserved")
	default:
		log.Printf("[users] %s failed: %s", op, dbErrSummary(err))
		writeErr(w, http.StatusInternalServerError, "Save failed")
	}
}

// GET /api/users — every account that is not deleted, plus the isolation state the Users page shows.
func (s *Server) usersList(w http.ResponseWriter, r *http.Request) {
	if _, ok := adminPrincipal(w, r); !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	all, err := pg.ListUsers(r.Context())
	if err != nil {
		s.usersFail(w, "list", err)
		return
	}
	out := make([]userDTO, 0, len(all))
	for _, u := range all {
		if u.DeletedAt == nil {
			out = append(out, toUserDTO(u))
		}
	}
	allowed, override, status := analystCreationState()
	writeJSON(w, 200, map[string]any{"users": out,
		"isolation": map[string]any{"status": status, "analyst_creation_allowed": allowed, "override": override}})
}

// POST /api/users — creates an analyst. The role is not a field: the route can only create analysts.
func (s *Server) usersCreate(w http.ResponseWriter, r *http.Request) {
	p, ok := adminPrincipal(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Password    string `json:"password"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if !db.ValidUsername(req.Username) {
		writeErr(w, 400, "User name must be 1 to 64 characters: letters, digits, dot, underscore or hyphen")
		return
	}
	display := req.Username
	if strings.TrimSpace(req.DisplayName) != "" {
		var msg string
		if display, msg = validateDisplayName(req.DisplayName); msg != "" {
			writeErr(w, 400, msg)
			return
		}
	}
	if allowed, _, _ := analystCreationState(); !allowed {
		writeJSON(w, http.StatusForbidden, map[string]any{"code": codeIsolationNotActive,
			"error": "Analysts cannot be created while tool isolation is not enforced: an analyst's agent shell could read the signing key. Fix the isolation status, or set " + envAllowAnalystsWithoutIsolation + "=1 to create the account anyway; " +
				"it stays read-only until tool isolation is enforced (#673)"})
		return
	}
	pw, generated, ok := chooseTemporaryPassword(w, req.Password)
	if !ok {
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	u, err := pg.CreateAnalyst(r.Context(), req.Username, display, string(hash), p.ID)
	if err != nil {
		s.usersFail(w, "create", err)
		return
	}
	log.Printf("[users] created id=%d by id=%d", u.ID, p.ID)
	out := map[string]any{"user": toUserDTO(u)}
	if generated {
		out["temporary_password"] = pw // shown once; never logged
	}
	writeJSON(w, http.StatusCreated, out)
}

// PATCH /api/users/{id} — display name, disable or re-enable. Nothing else is accepted.
func (s *Server) usersPatch(w http.ResponseWriter, r *http.Request) {
	p, ok := adminPrincipal(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parseUserID(w, r)
	if !ok {
		return
	}
	var req struct {
		DisplayName *string `json:"display_name"`
		Disabled    *bool   `json:"disabled"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if req.DisplayName == nil && req.Disabled == nil {
		writeErr(w, 400, "Nothing to update")
		return
	}
	var name string
	if req.DisplayName != nil {
		var msg string
		if name, msg = validateDisplayName(*req.DisplayName); msg != "" {
			writeErr(w, 400, msg)
			return
		}
	}
	if _, err := pg.UserByID(r.Context(), id); err != nil {
		s.usersFail(w, "patch", err)
		return
	}
	var u *db.User
	var err error
	ended := 0
	var unassigned int64
	if req.Disabled != nil {
		if id == p.ID {
			s.usersFail(w, "patch", db.ErrUserProtected)
			return
		}
		if u, unassigned, err = pg.SetDisabled(r.Context(), p.ID, id, *req.Disabled); err != nil {
			s.usersFail(w, "patch", err)
			return
		}
		if *req.Disabled {
			ended = s.endSessions(id)
			log.Printf("[users] disabled id=%d by id=%d sessions_ended=%d findings_unassigned=%d", id, p.ID, ended, unassigned)
		} else {
			log.Printf("[users] enabled id=%d by id=%d", id, p.ID)
		}
	}
	if req.DisplayName != nil {
		if u, err = pg.SetDisplayName(r.Context(), id, name); err != nil {
			s.usersFail(w, "patch", err)
			return
		}
		log.Printf("[users] renamed id=%d by id=%d", id, p.ID)
	}
	writeJSON(w, 200, map[string]any{"user": toUserDTO(u), "sessions_ended": ended, "findings_unassigned": unassigned})
}

// POST /api/users/{id}/password — resets an analyst's password: a temporary one the administrator types or the server
// generates (returned once), must_change_password set, every session of the account ended.
func (s *Server) usersResetPassword(w http.ResponseWriter, r *http.Request) {
	p, ok := adminPrincipal(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parseUserID(w, r)
	if !ok {
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	pw, generated, ok := chooseTemporaryPassword(w, req.Password)
	if !ok {
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	u, err := pg.ResetPassword(r.Context(), id, string(hash))
	if err != nil {
		s.usersFail(w, "reset", err)
		return
	}
	ended := s.endSessions(id)
	log.Printf("[users] password reset id=%d by id=%d sessions_ended=%d", id, p.ID, ended)
	out := map[string]any{"user": toUserDTO(u), "sessions_ended": ended}
	if generated {
		out["temporary_password"] = pw
	}
	writeJSON(w, 200, out)
}

// DELETE /api/users/{id} — tombstones an analyst (the row and the name are kept). Running tasks, agent runs and
// conversations the account started keep running: only the ability to call the API ends.
func (s *Server) usersDelete(w http.ResponseWriter, r *http.Request) {
	p, ok := adminPrincipal(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := parseUserID(w, r)
	if !ok {
		return
	}
	if id == p.ID {
		s.usersFail(w, "delete", db.ErrUserProtected)
		return
	}
	_, unassigned, err := pg.DeleteUser(r.Context(), p.ID, id)
	if err != nil {
		s.usersFail(w, "delete", err)
		return
	}
	ended := s.endSessions(id)
	log.Printf("[users] deleted id=%d by id=%d sessions_ended=%d findings_unassigned=%d", id, p.ID, ended, unassigned)
	writeJSON(w, 200, map[string]any{"ok": true, "sessions_ended": ended, "findings_unassigned": unassigned})
}

// LogDeprecatedIsolationOverrides warns at start about ARTEX_ALLOW_ANALYSTS_WITHOUT_ISOLATION (#673): it is deprecated
// and only lets the administrator create analyst accounts, which get no tools and are read-only until tool isolation
// is enforced. Its removal is #689.
func LogDeprecatedIsolationOverrides() {
	if envTrue(os.Getenv(envAllowAnalystsWithoutIsolation)) {
		log.Printf("[accounts] WARNING %s is deprecated and will be removed (#689): it only allows creating analyst "+
			"accounts; analysts get no tools and are read-only until tool isolation is enforced", envAllowAnalystsWithoutIsolation)
	}
}
