package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// GHSA-722v-v7rm-x93c: the browser attaches the artex_token cookie on its own, also to a request that a page of
// another origin on the same site (another port of the host, a sibling subdomain) sends, so a cookie must never
// authenticate an API request. The credential is the Authorization: Bearer header, or ?token= for EventSource; both
// are put on the request by the caller.

// csrfRequest builds a request to target (the httptest default host is example.com) with the given headers. The
// "Cookie" key is the value of the artex_token cookie.
func csrfRequest(method, target, body string, headers map[string]string) *http.Request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	for k, v := range headers {
		if k == "Cookie" {
			r.AddCookie(&http.Cookie{Name: "artex_token", Value: v})
			continue
		}
		r.Header.Set(k, v)
	}
	return r
}

// csrfAuthServer is a Server with the database and the seeded administrator, without the background work of New.
func csrfAuthServer(t *testing.T) *Server {
	t.Helper()
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	restoreTestAdmin(t, m.pg)
	if err := seedTestAdmin(m.pg); err != nil {
		t.Fatal(err)
	}
	return &Server{m: m, jwtKey: []byte("0123456789abcdef0123456789abcdef")}
}

type csrfCase struct {
	name    string
	method  string
	target  string
	headers map[string]string
	want    int
}

// The headers a page of the console's own origin sends, and those of a page on another port of the same host (the
// bypass class of the advisory) and of a foreign site.
var (
	ownOrigin     = map[string]string{"Origin": "http://example.com", "Sec-Fetch-Site": "same-origin"}
	samesiteOther = map[string]string{"Origin": "http://example.com:3000", "Sec-Fetch-Site": "same-site", "Content-Type": "text/plain"}
	crossSite     = map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site", "Content-Type": "text/plain"}
)

// withHeaders returns a copy of base with the key/value pairs kv added.
func withHeaders(base map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range base {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}

// csrfCases is the table shared by the requireAuth and the classGate tests.
func csrfCases(tok string) []csrfCase {
	const p = "/api/mcp"
	var out []csrfCase
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE", "GET", "HEAD"} {
		for name, h := range map[string]map[string]string{
			"no origin headers": {}, "own origin": ownOrigin, "same site, other port": samesiteOther, "cross site": crossSite,
		} {
			// The cookie alone is no credential, from any origin and for any method.
			out = append(out, csrfCase{"cookie only, " + name, m, p, withHeaders(h, "Cookie", tok), 401})
			// The header token works from anywhere, with or without the cookie.
			out = append(out, csrfCase{"bearer, " + name, m, p, withHeaders(h, "Authorization", "Bearer "+tok), 200})
			out = append(out, csrfCase{"bearer and cookie, " + name, m, p, withHeaders(h, "Authorization", "Bearer "+tok, "Cookie", tok), 200})
			// A query token authenticates only the event streams (#970), not this route.
			out = append(out, csrfCase{"query token, " + name, m, p + "?token=" + tok, h, 401})
		}
	}
	return append(out,
		// A cookie does not rescue a bad or missing header token, nor a scheme other than "Bearer ".
		csrfCase{"bad bearer and cookie", "POST", p, withHeaders(ownOrigin, "Authorization", "Bearer nope", "Cookie", tok), 401},
		csrfCase{"lower-case bearer and cookie", "POST", p, withHeaders(ownOrigin, "Authorization", "bearer "+tok, "Cookie", tok), 401},
		csrfCase{"basic scheme and cookie", "POST", p, withHeaders(ownOrigin, "Authorization", "Basic "+tok, "Cookie", tok), 401},
		csrfCase{"empty query token and cookie", "POST", p + "?token=", withHeaders(ownOrigin, "Cookie", tok), 401},
		csrfCase{"no token", "POST", p, ownOrigin, 401},
		csrfCase{"bad query token", "POST", p + "?token=nope", ownOrigin, 401},
	)
}

func runCSRFCases(t *testing.T, h http.Handler, reached *bool, cases []csrfCase) {
	t.Helper()
	for _, tc := range cases {
		*reached = false
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, csrfRequest(tc.method, tc.target, "", tc.headers))
		if rec.Code != tc.want || *reached != (tc.want == 200) {
			t.Errorf("%s %s: status=%d handler reached=%v, want %d (body %s)", tc.method, tc.name, rec.Code, *reached, tc.want,
				strings.TrimSpace(rec.Body.String()))
		}
	}
}

// requireAuth, which wraps the whole API mux.
func TestCookieIsNoAPICredential(t *testing.T) {
	s := csrfAuthServer(t)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	reached := false
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }))
	runCSRFCases(t, h, &reached, csrfCases(tok))
}

// The registrar's own fallback, where a route authenticates itself because the request did not pass requireAuth.
func TestCookieIsNoAPICredentialInClassGate(t *testing.T) {
	s := csrfAuthServer(t)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	reached := false
	h := s.classGate(routeAdmin, "POST /api/mcp", func(w http.ResponseWriter, r *http.Request) { reached = true })
	runCSRFCases(t, h, &reached, csrfCases(tok))
}

// Every registered non-public route, through requireAuth and through the class gate alone, with stub handlers: a
// request whose only credential is the cookie never reaches a handler, even from the console's own origin. A route
// added later is covered by default.
func TestEveryRouteRefusesCookieOnlyAuth(t *testing.T) {
	s := routeServer(t)
	restoreTestAdmin(t, s.m.pg)
	if err := seedTestAdmin(s.m.pg); err != nil {
		t.Fatal(err)
	}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	reached := ""
	rt := newRouter(s)
	for _, line := range s.routeTable() {
		class, method, pat := splitRoute(line)
		c := map[string]routeClass{"public": routePublic, "any": routeAny, "admin": routeAdmin}[class]
		key := method + " " + pat
		rt.Route(key, c, func(w http.ResponseWriter, r *http.Request) { reached = key; w.WriteHeader(http.StatusTeapot) })
	}
	for name, h := range map[string]http.Handler{"requireAuth": s.requireAuth(rt.mux), "classGate": rt.mux} {
		n, writes := 0, 0
		for _, line := range s.routeTable() {
			class, method, pat := splitRoute(line)
			if class == "public" {
				continue
			}
			path := concreteRoutePath(pat)
			for _, hdr := range []map[string]string{ownOrigin, samesiteOther, crossSite, {}} {
				reached = ""
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, csrfRequest(method, path, "{}", withHeaders(hdr, "Cookie", tok)))
				if rec.Code != http.StatusUnauthorized || reached != "" {
					t.Errorf("%s: %s %s with the cookie only (Origin %q) = %d, handler reached %q; want 401", name, method, path,
						hdr["Origin"], rec.Code, reached)
				}
			}
			// The same route with the header token reaches its handler: the refusal is about the credential.
			reached = ""
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, csrfRequest(method, path, "{}", map[string]string{"Authorization": "Bearer " + tok}))
			if rec.Code != http.StatusTeapot || reached == "" {
				t.Errorf("%s: %s %s with the bearer header = %d, want the handler", name, method, path, rec.Code)
			}
			n++
			if method != "GET" && method != "HEAD" {
				writes++
			}
		}
		if n < 100 || writes < 50 {
			t.Fatalf("%s: only %d routes (%d state-changing) checked", name, n, writes)
		}
	}
}

// Through the real handler on POST /api/mcp (it stores a server whose command the server runs): a cookie-only write
// stores nothing, from any origin; the console, which sends the header, keeps working; login is unaffected.
func TestCookieCSRFThroughRealMux(t *testing.T) {
	s := csrfAuthServer(t)
	m := s.m
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s = New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.archiveWG.Wait()
	<-s.side.done
	s.startWG.Wait()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	prefix := fmt.Sprintf("csrf-%d-", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM mcp_servers WHERE name LIKE $1`, prefix+"%") })

	// Login is public and works while the browser still holds a cookie.
	login := fmt.Sprintf(`{"username":"ARTEX","password":%q}`, testAdminPassword)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, csrfRequest("POST", "/api/auth/login", login, withHeaders(ownOrigin, "Cookie", tok, "Content-Type", "application/json")))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"token"`) {
		t.Fatalf("login with a stale cookie: status=%d body=%s", rec.Code, rec.Body.String())
	}

	for _, tc := range []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{"cookie-own-origin", withHeaders(ownOrigin, "Cookie", tok, "Content-Type", "application/json"), 401},
		{"cookie-other-port", withHeaders(samesiteOther, "Cookie", tok), 401},
		{"cookie-cross-site", withHeaders(crossSite, "Cookie", tok), 401},
		{"cookie-no-headers", map[string]string{"Cookie": tok}, 401},
		{"bearer-own-origin", withHeaders(ownOrigin, "Authorization", "Bearer "+tok, "Content-Type", "application/json"), 200},
		{"bearer-and-cookie", withHeaders(ownOrigin, "Authorization", "Bearer "+tok, "Cookie", tok, "Content-Type", "application/json"), 200},
	} {
		name := prefix + tc.name
		body := fmt.Sprintf(`{"name":%q,"transport":"stdio","command":"true","enabled":false}`, name)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, csrfRequest("POST", "/api/mcp", body, tc.headers))
		rows, err := m.pg.ListMCP()
		if err != nil {
			t.Fatal(err)
		}
		stored := false
		for _, row := range rows {
			stored = stored || row.Name == name
		}
		if rec.Code != tc.want || stored != (tc.want == 200) {
			t.Errorf("%s: status=%d MCP server stored=%v, want %d (body %s)", tc.name, rec.Code, stored, tc.want, strings.TrimSpace(rec.Body.String()))
		}
	}

	// The log history the panel reads sends the header; a query token is a credential only on the event streams
	// (#970).
	for _, tc := range []struct {
		target string
		hdr    map[string]string
		want   int
	}{
		{"/api/logs/history?limit=1", map[string]string{"Authorization": "Bearer " + tok}, 200},
		{"/api/logs/history?limit=1&token=" + tok, nil, 401},
	} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, csrfRequest("GET", tc.target, "", tc.hdr))
		if rec.Code != tc.want {
			t.Errorf("GET logs history (header=%v): status=%d, want %d", tc.hdr != nil, rec.Code, tc.want)
		}
	}
}

// Concurrent requests of both kinds through one handler each get their own answer.
func TestCookieRefusalConcurrent(t *testing.T) {
	s := csrfAuthServer(t)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			hdr, want := withHeaders(ownOrigin, "Authorization", "Bearer "+tok), 200
			if i%2 == 1 {
				hdr, want = withHeaders(ownOrigin, "Cookie", tok), 401
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, csrfRequest("POST", "/api/mcp", "", hdr))
			if rec.Code != want {
				errs <- fmt.Sprintf("request %d: %d, want %d", i, rec.Code, want)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}
