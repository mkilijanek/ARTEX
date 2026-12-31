package server

// Cross-subsystem security contract (#842, owner directive 2026-12-31): CSRF x route authorization.
//
// Depends on: GHSA-722v-v7rm-x93c (#871), branch fix/842-csrf-origin-check. Expected to FAIL on RC5
// (e2534c20) and to pass once that fix is merged; it is not skipped in either state.
//
// The contract, over the route table the server really registers (enumerated, not a hand list):
//   - a state-changing request (any method but GET/HEAD/OPTIONS) whose only credential is the artex_token cookie never
//     reaches a handler unless the browser marks it as coming from the console's own origin; that holds for a
//     cross-site page, a same-site page on another port or subdomain, an origin allowlisted for CORS, and a request
//     with no origin information at all;
//   - the CSRF rule does not weaken the class gate: an analyst is still refused on an admin route (Bearer: 403
//     forbidden_role; cookie from the console's own origin: refused), and a cookie of an unknown token is 401;
//   - legitimate use keeps working: a Bearer request from anywhere (the panel and API clients) reaches the handler,
//     reads included; a same-origin cookie request and a cross-site cookie read are either served or answered 401
//     (both fix designs are accepted: a same-origin check on cookie writes, or no cookie credential on the API), and
//     no cross-site response carries Access-Control-Allow-Origin.
//
// Fixtures: stub handlers (418) registered under the real table's classes and mounted through router.mount, so the
// production composition cors(requireAuth(mux)) + classGate decides. Two real handlers are driven end to end to show
// that the refused request changes nothing (C1: POST /api/llm, C5: POST /api/tasks/{id}/intercept-rules).

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/sandbox"
)

const xsubConsoleHost = "panel.xsub.test"

// xsubCSRFHandler mounts teapot stubs under every route class of the real table. cors() reads CORSOriginsEnv when the
// handler is built, so the caller sets it first.
func xsubCSRFHandler(t *testing.T, s *Server) (http.Handler, []string) {
	t.Helper()
	table := s.routeTable()
	if len(table) < 250 {
		t.Fatalf("only %d routes registered", len(table))
	}
	rt := newRouter(s)
	for _, line := range table {
		class, method, pat := splitRoute(line)
		c := map[string]routeClass{"public": routePublic, "any": routeAny, "admin": routeAdmin}[class]
		rt.Route(method+" "+pat, c, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
	}
	return rt.mount(http.NotFoundHandler()), table
}

func xsubUnsafe(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// xsubCookieRequest builds a browser-shaped request to the console host with the session in the cookie only.
func xsubCookieRequest(method, path, token string, hdr map[string]string) *http.Request {
	r := httptest.NewRequest(method, "http://"+xsubConsoleHost+path, strings.NewReader(`{"x":1}`))
	r.Host = xsubConsoleHost
	r.Header.Set("Content-Type", "text/plain") // a "simple" request: no preflight
	r.AddCookie(&http.Cookie{Name: "artex_token", Value: token})
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	return r
}

func TestXSubCSRFEveryUnsafeRouteRefusesForeignCookieWrites(t *testing.T) {
	const allowlisted = "http://tools.xsub.test:9443"
	t.Setenv(CORSOriginsEnv, allowlisted)
	s := routeServer(t)
	setIsolationStatus(t, sandbox.Enforced)
	h, table := xsubCSRFHandler(t, s)
	adminTok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	foreign := map[string]map[string]string{
		"cross-site page":                    {"Origin": "http://attacker.invalid", "Sec-Fetch-Site": "cross-site"},
		"cross-site, Origin only":            {"Origin": "http://attacker.invalid"},
		"same-site, other port":              {"Origin": "http://" + xsubConsoleHost + ":3001", "Sec-Fetch-Site": "same-site"},
		"same-site, other port, Origin only": {"Origin": "http://" + xsubConsoleHost + ":3001"},
		"sibling subdomain":                  {"Origin": "http://evil." + xsubConsoleHost, "Sec-Fetch-Site": "same-site"},
		"CORS-allowlisted origin":            {"Origin": allowlisted, "Sec-Fetch-Site": "cross-site"},
		"no origin information":              {},
		"null origin (sandboxed iframe)":     {"Origin": "null"},
	}
	names := make([]string, 0, len(foreign))
	for name := range foreign {
		names = append(names, name)
	}
	sort.Strings(names)
	nUnsafe := 0
	for _, line := range table {
		class, method, pat := splitRoute(line)
		if class == "public" || !xsubUnsafe(method) {
			continue
		}
		nUnsafe++
		path := concreteRoutePath(pat)
		var reached []string
		for _, name := range names {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, xsubCookieRequest(method, path, adminTok, foreign[name]))
			if w.Code == http.StatusTeapot || w.Code < 400 {
				reached = append(reached, fmt.Sprintf("%s=%d", name, w.Code))
			}
		}
		if len(reached) > 0 {
			t.Errorf("%s %s (%s route): an admin cookie-only write reached the handler from a foreign origin: %s", method, path, class, strings.Join(reached, ", "))
		}
	}
	if nUnsafe < 150 {
		t.Fatalf("only %d state-changing routes enumerated", nUnsafe)
	}
}

// Legitimate use and the class gate under the CSRF rule.
func TestXSubCSRFKeepsLegitimateUseAndTheClassGate(t *testing.T) {
	s := routeServer(t)
	setIsolationStatus(t, sandbox.Enforced)
	h, table := xsubCSRFHandler(t, s)
	adminTok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	_, analystTok := makeTestAnalyst(t, s, "xsub_csrf_analyst")
	own := map[string]string{"Origin": "http://" + xsubConsoleHost, "Sec-Fetch-Site": "same-origin"}
	nAdmin := 0
	for _, line := range table {
		class, method, pat := splitRoute(line)
		if class == "public" {
			continue
		}
		path := concreteRoutePath(pat)
		if xsubUnsafe(method) {
			// The panel and API clients: Bearer header, whatever the Origin says.
			r := httptest.NewRequest(method, "http://"+xsubConsoleHost+path, strings.NewReader(`{}`))
			r.Header.Set("Authorization", "Bearer "+adminTok)
			r.Header.Set("Origin", "http://attacker.invalid")
			r.Header.Set("Sec-Fetch-Site", "cross-site")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusTeapot {
				t.Errorf("%s %s: Bearer request from another origin = %d %s; want the handler", method, path, w.Code, w.Body.String())
			}
			// The console's own origin with the cookie: either the cookie is still a same-origin credential (handler)
			// or it is no API credential at all (401). Never a server error, never a class bypass.
			w = httptest.NewRecorder()
			h.ServeHTTP(w, xsubCookieRequest(method, path, adminTok, own))
			if w.Code != http.StatusTeapot && w.Code != http.StatusUnauthorized {
				t.Errorf("%s %s: same-origin admin cookie = %d %s; want the handler or 401", method, path, w.Code, w.Body.String())
			}
			// An unknown token in the cookie is unauthenticated.
			w = httptest.NewRecorder()
			h.ServeHTTP(w, xsubCookieRequest(method, path, "not-a-token", own))
			if w.Code != http.StatusUnauthorized {
				t.Errorf("%s %s: same-origin cookie with an invalid token = %d; want 401", method, path, w.Code)
			}
		} else {
			// A cross-site cookie read is either served (cors() withholds the response from the foreign page) or refused
			// because the cookie is no API credential; it never carries an Access-Control-Allow-Origin.
			w := httptest.NewRecorder()
			h.ServeHTTP(w, xsubCookieRequest(method, path, adminTok, map[string]string{"Origin": "http://attacker.invalid", "Sec-Fetch-Site": "cross-site"}))
			if w.Code != http.StatusTeapot && w.Code != http.StatusUnauthorized {
				t.Errorf("%s %s: cross-site cookie read = %d; want the handler or 401", method, path, w.Code)
			}
			if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
				t.Errorf("%s %s: cross-site read got Access-Control-Allow-Origin %q", method, path, got)
			}
			// Reads with the Bearer header keep working.
			r := httptest.NewRequest(method, "http://"+xsubConsoleHost+path, nil)
			r.Header.Set("Authorization", "Bearer "+adminTok)
			w = httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusTeapot {
				t.Errorf("%s %s: Bearer read = %d; want the handler", method, path, w.Code)
			}
		}
		if class == "admin" {
			nAdmin++
			// The class gate is unchanged: an analyst is refused on an admin route, with the Bearer header and from the
			// console's own origin with the cookie (403 forbidden_role, or 401 where the cookie is no credential).
			r := httptest.NewRequest(method, "http://"+xsubConsoleHost+path, strings.NewReader(`{}`))
			r.Header.Set("Authorization", "Bearer "+analystTok)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"`+codeForbiddenRole+`"`) {
				t.Errorf("%s %s: analyst Bearer on an admin route = %d %s; want 403 %s", method, path, w.Code, w.Body.String(), codeForbiddenRole)
			}
			w = httptest.NewRecorder()
			h.ServeHTTP(w, xsubCookieRequest(method, path, analystTok, own))
			if w.Code == http.StatusTeapot || w.Code < 400 {
				t.Errorf("%s %s: same-origin analyst cookie on an admin route = %d; want a refusal", method, path, w.Code)
			}
		}
	}
	if nAdmin < 100 {
		t.Fatalf("only %d admin routes checked", nAdmin)
	}
}

// Chains C1 and C5 of review-crit-high.md through the real handlers: a refused cross-site cookie write changes nothing.
func TestXSubCSRFRealHandlersChangeNothing(t *testing.T) {
	s := routeServer(t)
	setIsolationStatus(t, sandbox.Enforced)
	h := s.Handler()
	adminTok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	pg := s.m.pg
	cross := map[string]string{"Origin": "http://attacker.invalid", "Sec-Fetch-Site": "cross-site"}

	// C1: POST /api/llm would make a foreign endpoint the active LLM.
	before, _ := pg.ActiveProfile()
	const foreignLLM = "http://127.0.0.1:9/xsub-csrf-llm"
	w := httptest.NewRecorder()
	r := xsubCookieRequest("POST", "/api/llm", adminTok, cross)
	r.Body = xsubBody(`{"provider":"ollama","model":"m","base_url":"` + foreignLLM + `"}`)
	h.ServeHTTP(w, r)
	if w.Code < 400 {
		t.Errorf("POST /api/llm with a cross-site cookie = %d %s; want a refusal", w.Code, w.Body.String())
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_profiles WHERE base_url=$1`, foreignLLM) })
	after, _ := pg.ActiveProfile()
	if after != nil && after.BaseURL == foreignLLM {
		t.Errorf("POST /api/llm with a cross-site cookie made %s the active LLM endpoint (before: %v)", foreignLLM, before != nil)
	}

	// C5: POST /api/tasks/{id}/intercept-rules would widen a task's egress.
	task, err := s.m.CreateTask("xsub csrf C5", "synthetic", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = pg.DeleteTask(tid) })
	w = httptest.NewRecorder()
	r = xsubCookieRequest("POST", "/api/tasks/"+task.ID+"/intercept-rules", adminTok, cross)
	r.Body = xsubBody(`{"action":"allow","kind":"exact_domain","pattern":"exfil.xsub.invalid","enabled":true}`)
	h.ServeHTTP(w, r)
	if w.Code < 400 {
		t.Errorf("POST intercept-rules with a cross-site cookie = %d %s; want a refusal", w.Code, w.Body.String())
	}
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM task_intercept_rules WHERE task_id=$1`, tid).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("a cross-site cookie write added %d intercept rule(s) to task %s", n, task.ID)
	}
	// Control: the same write as the panel sends it (Bearer header) is accepted.
	if w := xsubBearer(t, s, "POST", "/api/tasks/"+task.ID+"/intercept-rules", `{"action":"allow","kind":"exact_domain","pattern":"ok.xsub.invalid","enabled":true}`); w.Code != 200 {
		t.Errorf("Bearer intercept rule write = %d %s; want 200", w.Code, w.Body.String())
	}
}

func xsubBody(s string) io.ReadCloser { return io.NopCloser(strings.NewReader(s)) }
