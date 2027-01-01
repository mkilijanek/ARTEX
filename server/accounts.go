package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/crypto/bcrypt"

	"github.com/mkilijanek/artex/db"
)

// Authentication of requests against the users table (docs/design-analyst-accounts.md section 2.3).
//
// The token carries the identity (sub = user name, uid, tv = token_version) and NEVER the role. Every request reads the
// account row, so a disabled or deleted account, a changed password and a role changed in the database all apply on the
// next request. The same function authenticates at every site that verifies a token: requireAuth, requireBearerHeader
// and the registrar's own fallback.

// Principal is the authenticated account of a request.
type Principal struct {
	ID                 int64
	Username           string
	DisplayName        string
	Role               string
	MustChangePassword bool
	tokenVersion       int
}

// IsAdmin reports whether the principal is the administrator.
func (p *Principal) IsAdmin() bool { return p != nil && p.Role == db.RoleAdmin }

type ctxKey int

const principalKey ctxKey = iota

func withPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalKey, p)
}

// principalOf returns the principal stored by the authentication layer, nil when the request did not pass through it.
func principalOf(r *http.Request) *Principal {
	p, _ := r.Context().Value(principalKey).(*Principal)
	return p
}

// operatorSubject returns the user name of the authenticated account, or "" when the request did not pass through
// authentication. It is the author recorded on comments and the operator named in audit fields.
func operatorSubject(r *http.Request) string {
	if p := principalOf(r); p != nil {
		return p.Username
	}
	return ""
}

// userClaims are the claims of a session token. UID and TV are pointers so that a token missing either (such as the
// legacy sub-only token issued before local accounts, now refused) can be told from one that carries uid 0 or tv 0.
type userClaims struct {
	UID *int64 `json:"uid,omitempty"`
	TV  *int   `json:"tv,omitempty"`
	jwt.RegisteredClaims
}

// issueToken signs a 7-day HS256 session token for u.
func (s *Server) issueToken(u *db.User) (string, error) {
	id, tv := u.ID, u.TokenVersion
	key, err := s.sessionKey()
	if err != nil {
		return "", err
	}
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodHS256, userClaims{
		UID: &id, TV: &tv,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   u.Username,
			ExpiresAt: jwt.NewNumericDate(now.Add(jwtTTL)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}).SignedString(key)
}

// parseToken verifies the signature (HS256 only), the expiry and the shape of a session token as issueToken makes it
// (GHSA-wvw6-2jj4-h35g): sub, uid and tv are all present, iat is present and not in the future, and the lifetime
// exp - iat is at most jwtTTL. A token that lacks any of them is refused, so a token minted outside issueToken cannot
// choose its own lifetime, and the legacy token of the single-operator releases (sub only, no uid or tv) is no longer
// accepted: issueToken has not issued one since v0.8.6m (docs/design-analyst-accounts.md, "Legacy tokens").
func parseToken(tokenStr string, key []byte) (*userClaims, bool) {
	var c userClaims
	t, err := jwt.ParseWithClaims(tokenStr, &c, func(t *jwt.Token) (any, error) { return key, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil || !t.Valid || c.Subject == "" || c.UID == nil || c.TV == nil {
		return nil, false
	}
	if c.IssuedAt == nil || c.ExpiresAt.Sub(c.IssuedAt.Time) > jwtTTL || c.ExpiresAt.Before(c.IssuedAt.Time) {
		return nil, false
	}
	return &c, true
}

// authFailure is a refusal of authentication: the status, the message and an optional machine code.
type authFailure struct {
	status int
	msg    string
	code   string
}

func (f *authFailure) write(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	body := map[string]any{"error": f.msg}
	if f.code != "" {
		body["code"] = f.code
	}
	writeJSON(w, f.status, body)
}

var (
	failUnauthorized = &authFailure{status: http.StatusUnauthorized, msg: "Unauthorized"}
	failTokenInvalid = &authFailure{status: http.StatusUnauthorized, msg: "token is invalid or expired"}
	failUnavailable  = &authFailure{status: http.StatusServiceUnavailable, msg: errDataSourceUnavailable}
)

// authenticate resolves a token to a Principal: it verifies the token, reads the account row and checks it. A database
// error is a 503 and never lets the request through. It does not apply the password-change gate (see authorize).
func (s *Server) authenticate(ctx context.Context, tok string) (*Principal, *authFailure) {
	if tok == "" {
		return nil, failUnauthorized
	}
	key, err := s.sessionKey()
	if err != nil {
		// The database half of the signing key cannot be read: nothing is verified (Q-WVW6 variant E).
		logSessionKeyUnavailable(err)
		return nil, failUnavailable
	}
	c, ok := parseToken(tok, key)
	if !ok {
		return nil, failTokenInvalid
	}
	if s.m == nil || s.m.pg == nil {
		return nil, failUnavailable
	}
	// parseToken guarantees uid and tv: the legacy sub-only token is refused there (GHSA-wvw6-2jj4-h35g).
	u, err := s.m.pg.UserByID(ctx, *c.UID)
	if err == nil && (u.Username != c.Subject || u.TokenVersion != *c.TV) {
		return nil, failTokenInvalid
	}
	if errors.Is(err, db.ErrUserNotFound) {
		return nil, failTokenInvalid
	}
	if err != nil {
		log.Printf("[auth] account lookup failed: %s", dbErrSummary(err))
		return nil, failUnavailable
	}
	if !u.Active() {
		return nil, failTokenInvalid
	}
	return &Principal{ID: u.ID, Username: u.Username, DisplayName: u.Name(), Role: u.Role,
		MustChangePassword: u.MustChangePassword, tokenVersion: u.TokenVersion}, nil
}

// mayChangePasswordRoutes are the routes an account with must_change_password may use.
func mayChangePasswordRoute(r *http.Request) bool {
	switch r.Method + " " + r.URL.Path {
	case "GET /api/auth/me", "POST /api/auth/change-password":
		return true
	}
	return false
}

// authorize is authenticate plus the password-change gate: an account that must change its password is served the
// two routes of mayChangePasswordRoute and nothing else.
func (s *Server) authorize(r *http.Request, tok string) (*Principal, *authFailure) {
	p, fail := s.authenticate(r.Context(), tok)
	if fail != nil {
		return nil, fail
	}
	if p.MustChangePassword && !mayChangePasswordRoute(r) {
		return nil, &authFailure{status: http.StatusForbidden, msg: "You must change your password first", code: codePasswordChangeRequired}
	}
	return p, nil
}

// authenticateRequest is authorize that writes the refusal.
func (s *Server) authenticateRequest(w http.ResponseWriter, r *http.Request, tok string) (*Principal, bool) {
	p, fail := s.authorize(r, tok)
	if fail != nil {
		fail.write(w)
		return nil, false
	}
	return p, true
}

// extractToken reads the JWT from the Authorization: Bearer header or, on the event streams only (queryTokenAllowed),
// the ?token= query parameter (EventSource cannot set a header). Both are put on the request by the caller. A token
// in a URL can leak through proxy logs, history and Referer, so no other route takes it (#970). The artex_token cookie
// is NOT a credential: the browser attaches it on its own, also to a request that a page of another origin on the same
// site sends (another port of the host, a sibling subdomain; SameSite=Lax does not separate them), so accepting it let
// such a page change state with the operator's session (GHSA-722v-v7rm-x93c). The panel sends the header on every
// other API call; the cookie only tells the web route guard that a session exists.
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if !queryTokenAllowed(r) {
		return ""
	}
	return r.URL.Query().Get("token")
}

// queryTokenAllowed reports whether r is a GET (or HEAD) of one of the event streams the panel opens with EventSource
// (web/src/lib/api.ts sseUrl): /api/logs/stream, /api/exploration/activity/stream and
// /api/side-questions/{requestID}/events. The decoded path must match exactly, with one non-empty segment for the id.
func queryTokenAllowed(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	// Only the canonical spelling: a path that the client percent-encoded (an encoded slash, an encoded letter) is
	// not the route's path as written here, whatever ServeMux makes of it.
	if r.URL.RawPath != "" && r.URL.EscapedPath() != r.URL.Path {
		return false
	}
	switch p := r.URL.Path; p {
	case "/api/logs/stream", "/api/exploration/activity/stream":
		return true
	default:
		id, ok := strings.CutPrefix(p, "/api/side-questions/")
		if !ok {
			return false
		}
		id, ok = strings.CutSuffix(id, "/events")
		// One real segment: not empty, not a dot segment (ServeMux would clean it and redirect, with the query).
		return ok && id != "" && id != "." && id != ".." && !strings.Contains(id, "/")
	}
}

// noteQueryToken marks the response of a request that carries a ?token= query parameter as not to be stored and not
// to be referred from: whatever the route answers (the stream, a 401, a redirect), a cache or a later Referer must
// not keep or pass on the URL. Handlers must not weaken these headers (the streams use no-store themselves).
func noteQueryToken(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" && r.URL.Query().Has("token") {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
}

// requireAuth wraps the whole mux: every request except the exact public routes is authenticated, and the principal
// is put into the request context. It runs before routing, so it cannot see which class the matched route has; the
// registrar (router.classGate) checks the class.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		noteQueryToken(w, r)
		if isPublicRequest(r) {
			h.ServeHTTP(w, r)
			return
		}
		p, ok := s.authenticateRequest(w, r, extractToken(r))
		if !ok {
			return
		}
		h.ServeHTTP(w, r.WithContext(withPrincipal(r.Context(), p)))
	})
}

// dbErrSummary reduces a database error to what is safe to log: never the driver text, which can quote a row.
func dbErrSummary(err error) string {
	if err == nil {
		return ""
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return "sqlstate " + pgErr.Code + " constraint " + pgErr.ConstraintName
	}
	return "database error"
}

// dummyHash is compared when no usable hash exists (unknown, deleted or empty-hash account), so every login failure
// costs one bcrypt comparison.
var dummyHash = sync.OnceValue(func() []byte {
	h, err := bcrypt.GenerateFromPassword([]byte("artex-dummy-password-for-timing"), bcrypt.DefaultCost)
	if err != nil {
		panic(err)
	}
	return h
})

// ---- open streams ----

// sessionRegistry tracks the cancel functions of the streams of each account, so that ending the sessions of an
// account (disable, delete, password change or reset) closes them at once instead of at the next keep-alive check.
type sessionRegistry struct {
	mu   sync.Mutex
	next int
	m    map[int64]map[int]context.CancelFunc
}

func (g *sessionRegistry) add(uid int64, cancel context.CancelFunc) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.m == nil {
		g.m = map[int64]map[int]context.CancelFunc{}
	}
	if g.m[uid] == nil {
		g.m[uid] = map[int]context.CancelFunc{}
	}
	g.next++
	g.m[uid][g.next] = cancel
	return g.next
}

func (g *sessionRegistry) remove(uid int64, id int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.m[uid], id)
	if len(g.m[uid]) == 0 {
		delete(g.m, uid)
	}
}

// end cancels every stream of the account and returns how many there were.
func (g *sessionRegistry) end(uid int64) int {
	g.mu.Lock()
	cancels := g.m[uid]
	delete(g.m, uid)
	g.mu.Unlock()
	for _, c := range cancels {
		c()
	}
	return len(cancels)
}

// endSessions closes the open streams of an account.
func (s *Server) endSessions(uid int64) int { return s.sessions.end(uid) }

// streamRecheckInterval is how often an open stream re-checks that its account may still be served. The registry
// closes streams at once; this is the backstop for a notification that was missed. It holds a time.Duration and is
// atomic because a test shortens it while stream goroutines of the same server read it.
var streamRecheckInterval atomic.Int64

func init() { streamRecheckInterval.Store(int64(15 * time.Second)) }

// openStream returns the context a stream handler must use in place of r.Context(): it ends when the client goes away,
// when the account's sessions are ended, and at the first periodic re-check that finds the account disabled, deleted or
// its token version changed. The caller defers the returned func.
func (s *Server) openStream(r *http.Request) (context.Context, func()) {
	ctx, cancel := context.WithCancel(r.Context())
	p := principalOf(r)
	if p == nil {
		return ctx, cancel
	}
	id := s.sessions.add(p.ID, cancel)
	done := make(chan struct{})
	go func() {
		t := time.NewTicker(time.Duration(streamRecheckInterval.Load()))
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				if !s.principalStillValid(ctx, p) {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, func() {
		close(done)
		s.sessions.remove(p.ID, id)
		cancel()
	}
}

// principalStillValid re-reads the row. A transient database error keeps an already open stream.
func (s *Server) principalStillValid(ctx context.Context, p *Principal) bool {
	if s.m == nil || s.m.pg == nil {
		return true
	}
	u, err := s.m.pg.UserByID(ctx, p.ID)
	if errors.Is(err, db.ErrUserNotFound) {
		return false
	}
	if err != nil {
		return true
	}
	return u.Active() && u.TokenVersion == p.tokenVersion
}
