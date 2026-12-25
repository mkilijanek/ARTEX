package server

import (
	"context"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/sandbox"
)

// The route table tests of docs/design-analyst-accounts.md section 6.1: every registered route has a class, nothing
// registers a route behind the registrar's back, the table is pinned by a golden file the reviewer must read, and the
// gate enforces the class for every route.

var updateRoutes = flag.Bool("update", false, "rewrite server/testdata/route_classes.txt")

const routeGolden = "testdata/route_classes.txt"

func routeServer(t *testing.T) *Server {
	t.Helper()
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	s.Handler()
	return s
}

func (s *Server) routeTable() []string {
	s.routesMu.Lock()
	defer s.routesMu.Unlock()
	return append([]string(nil), s.routes...)
}

// concreteRoutePath replaces the wildcards of a pattern's path with values.
var reRouteWildcard = regexp.MustCompile(`\{[^}]*\.\.\.\}|\{[^}]*\}`)

func concreteRoutePath(path string) string {
	return reRouteWildcard.ReplaceAllStringFunc(path, func(m string) string {
		if strings.HasSuffix(m, "...}") {
			return "a"
		}
		return "1"
	})
}

// splitRoute splits "class METHOD /path" into its parts.
func splitRoute(line string) (class, method, path string) {
	f := strings.SplitN(line, " ", 3)
	return f[0], f[1], f[2]
}

// Test 1 of 6.1: every registered route has a class in {public, any, admin}.
func TestEveryRouteHasAClass(t *testing.T) {
	s := routeServer(t)
	table := s.routeTable()
	if len(table) < 250 {
		t.Fatalf("only %d routes registered", len(table))
	}
	for _, line := range table {
		class, method, path := splitRoute(line)
		if class != "public" && class != "any" && class != "admin" {
			t.Errorf("%q has no valid class", line)
		}
		if !strings.HasPrefix(path, "/api/") || method == "" {
			t.Errorf("%q is not an API route", line)
		}
	}
}

// Test 2 of 6.1: nothing registers on a ServeMux outside the registrar (router.go).
func TestNoRegistrationBypassesTheRegistrar(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") || name == "router.go" {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "HandleFunc" || sel.Sel.Name == "Handle") {
				t.Errorf("%s: direct %s call; register through router.Route with an access class", fset.Position(call.Pos()), sel.Sel.Name)
			}
			return true
		})
	}
}

// Test 3 of 6.1: the golden file. A new route shows up as a diff the reviewer must read; -update rewrites it.
func TestRouteClassesGolden(t *testing.T) {
	s := routeServer(t)
	var lines []string
	for _, l := range s.routeTable() {
		class, method, path := splitRoute(l)
		lines = append(lines, class+" "+method+" "+path)
	}
	sort.Strings(lines)
	got := strings.Join(lines, "\n") + "\n"
	if *updateRoutes {
		if err := os.WriteFile(routeGolden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(routeGolden)
	if err != nil {
		t.Fatalf("%v (run go test ./server -run TestRouteClassesGolden -update)", err)
	}
	if string(want) != got {
		wl, gl := map[string]bool{}, map[string]bool{}
		for _, l := range strings.Split(string(want), "\n") {
			wl[l] = true
		}
		for _, l := range strings.Split(got, "\n") {
			gl[l] = true
		}
		for l := range gl {
			if !wl[l] {
				t.Errorf("route not in the golden file: %s", l)
			}
		}
		for l := range wl {
			if !gl[l] {
				t.Errorf("golden file route no longer registered: %s", l)
			}
		}
		t.Fatalf("route classes differ from %s: review the change, then run with -update", routeGolden)
	}
}

// Test 5 of 6.1: the public list is exact, and publicRoutes and the registrations agree.
func TestPublicRoutesAreExact(t *testing.T) {
	s := routeServer(t)
	var public []string
	for _, line := range s.routeTable() {
		class, method, path := splitRoute(line)
		if class == "public" {
			public = append(public, method+" "+path)
		}
	}
	sort.Strings(public)
	want := []string{"GET /api/auth/status", "GET /api/health", "POST /api/auth/init", "POST /api/auth/login"}
	if strings.Join(public, ",") != strings.Join(want, ",") {
		t.Fatalf("public routes = %v, want %v", public, want)
	}
	for k := range publicRoutes {
		found := false
		for _, p := range public {
			found = found || p == k
		}
		if !found {
			t.Errorf("publicRoutes lists %q but it is not registered public", k)
		}
	}
	// A route added under /api/auth/ without being listed is authenticated like any other.
	h := s.Handler()
	for _, p := range []string{"/api/auth/me", "/api/auth/anything", "/api/auth/", "/api/auth/change-password"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != 401 {
			t.Errorf("GET %s without a token = %d, want 401 (the /api/auth/ prefix is no longer exempt)", p, w.Code)
		}
	}
}

// Test 4 of 6.1, the part that is safe on the real handlers: no token is 401 on every non-public route, an analyst
// token is 403 with the code forbidden_role on every admin route, and a token of a disabled, a deleted or a stale
// account is 401 everywhere. None of these reaches a handler.
func TestRouteGateOnTheRealRoutes(t *testing.T) {
	s := routeServer(t)
	h := s.Handler()
	analyst, analystTok := makeTestAnalyst(t, s, "gate_analyst")
	disabled, disabledTok := makeTestAnalyst(t, s, "gate_disabled")
	deleted, deletedTok := makeTestAnalyst(t, s, "gate_deleted")
	stale, staleTok := makeTestAnalyst(t, s, "gate_stale")
	_ = analyst
	ctx := context.Background()
	if _, _, err := s.m.pg.SetDisabled(ctx, 0, disabled.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.m.pg.DeleteUser(ctx, 0, deleted.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.ResetPassword(ctx, stale.ID, "x"); err != nil { // bumps token_version
		t.Fatal(err)
	}
	do := func(method, path, tok string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	nAdmin := 0
	for _, line := range s.routeTable() {
		class, method, pat := splitRoute(line)
		path := concreteRoutePath(pat)
		if class == "public" {
			continue
		}
		if w := do(method, path, ""); w.Code != 401 {
			t.Errorf("%s %s without a token = %d, want 401", method, path, w.Code)
		}
		for name, tok := range map[string]string{"disabled": disabledTok, "deleted": deletedTok, "stale token version": staleTok} {
			if w := do(method, path, tok); w.Code != 401 {
				t.Errorf("%s %s with a token of a %s account = %d, want 401", method, path, name, w.Code)
			}
		}
		if class == "admin" {
			nAdmin++
			w := do(method, path, analystTok)
			if w.Code != 403 || !strings.Contains(w.Body.String(), `"code":"forbidden_role"`) {
				t.Errorf("%s %s with an analyst token = %d %s, want 403 forbidden_role", method, path, w.Code, w.Body.String())
			}
		}
	}
	if nAdmin < 100 {
		t.Fatalf("only %d admin routes checked", nAdmin)
	}
}

// Test 4 of 6.1, the part that would run handlers with side effects: the gate itself is exercised with stub handlers
// registered under the real table's classes, for an analyst and the administrator.
func TestRouteGateWithStubHandlers(t *testing.T) {
	s := routeServer(t)
	_, analystTok := makeTestAnalyst(t, s, "stub_analyst")
	adminTok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	rt := newRouter(s)
	for _, line := range s.routeTable() {
		class, method, pat := splitRoute(line)
		c := map[string]routeClass{"public": routePublic, "any": routeAny, "admin": routeAdmin}[class]
		rt.Route(method+" "+pat, c, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
	}
	h := s.requireAuth(rt.mux)
	// The read-only rule of #673 (Q5) is checked over the whole table, so a new route is covered by default: with
	// isolation enforced the analyst reaches every any-class route; with any other status every any-class write but
	// the listed exceptions answers 403 isolation_not_enforced, and every read still works. The administrator is not
	// affected by the rule.
	for _, st := range []sandbox.Status{sandbox.Enforced, sandbox.Degraded, sandbox.Unavailable, sandbox.Disabled, sandbox.Inactive} {
		setIsolationStatus(t, st)
		for _, line := range s.routeTable() {
			class, method, pat := splitRoute(line)
			path := concreteRoutePath(pat)
			for who, tok := range map[string]string{"admin": adminTok, "analyst": analystTok} {
				r := httptest.NewRequest(method, path, nil)
				r.Header.Set("Authorization", "Bearer "+tok)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				want, code := http.StatusTeapot, ""
				switch {
				case class == "admin" && who == "analyst":
					want, code = http.StatusForbidden, codeForbiddenRole
				case class == "any" && who == "analyst" && st != sandbox.Enforced && method != "GET" &&
					!analystWritesWithoutIsolation[method+" "+pat]:
					want, code = http.StatusForbidden, codeIsolationNotActive
				}
				if w.Code != want {
					t.Errorf("isolation %s: %s %s (%s route) as %s = %d, want %d", st, method, path, class, who, w.Code, want)
				} else if code != "" && !strings.Contains(w.Body.String(), `"code":"`+code+`"`) {
					t.Errorf("isolation %s: %s %s as %s: %s, want code %s", st, method, path, who, w.Body.String(), code)
				}
			}
		}
	}
}

// The writes an analyst keeps without enforced isolation reach no agent; the list stays this short (#673).
func TestAnalystWritesWithoutIsolationAreFew(t *testing.T) {
	want := map[string]bool{"POST /api/auth/change-password": true}
	if len(analystWritesWithoutIsolation) != len(want) {
		t.Fatalf("analystWritesWithoutIsolation = %v, want %v: a new exception needs a review that it reaches no agent", analystWritesWithoutIsolation, want)
	}
	for k := range want {
		if !analystWritesWithoutIsolation[k] {
			t.Errorf("%s is missing from analystWritesWithoutIsolation", k)
		}
	}
}

// Registering a route without a class, or a public route that is not in publicRoutes, panics.
func TestRouterRefusesAnUnclassifiedRoute(t *testing.T) {
	rt := newRouter(&Server{})
	noop := func(http.ResponseWriter, *http.Request) {}
	for name, f := range map[string]func(){
		"no class":                func() { rt.Route("GET /api/x", routeClass(0), noop) },
		"public but not listed":   func() { rt.Route("GET /api/x", routePublic, noop) },
		"listed but not public":   func() { rt.Route("GET /api/health", routeAny, noop) },
		"an unknown class number": func() { rt.Route("GET /api/y", routeClass(9), noop) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			f()
		}()
	}
}
