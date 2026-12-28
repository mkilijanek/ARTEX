package server

import (
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// The route registrar (docs/design-analyst-accounts.md sections 1.2 and 6.1). Every API route is registered through
// router.Route, which takes the access class as a required argument: there is no way to register a route without one.
// A new route therefore states who may call it, and the golden file server/testdata/route_classes.txt shows the
// decision to the reviewer. routes_test.go fails on a direct ServeMux registration anywhere else in the package.

// routeClass says who may call a route.
type routeClass int

const (
	// routePublic: no token. Exactly the four routes of publicRoutes.
	routePublic routeClass = iota + 1
	// routeAny: any authenticated, enabled account (administrator or analyst).
	routeAny
	// routeAdmin: the administrator only; an analyst receives 403 with the code forbidden_role.
	routeAdmin
)

func (c routeClass) String() string {
	switch c {
	case routePublic:
		return "public"
	case routeAny:
		return "any"
	case routeAdmin:
		return "admin"
	}
	return "none"
}

// publicRoutes is the exact list of routes that need no token. It replaces the old prefix rule "/api/auth/": a route
// added under /api/auth/ is authenticated like any other. router.Route refuses to register a public route that is not
// listed here and a listed route with another class, and routes_test.go checks that every entry is registered.
var publicRoutes = map[string]bool{
	"GET /api/health":      true,
	"GET /api/auth/status": true,
	"POST /api/auth/init":  true,
	"POST /api/auth/login": true,
}

// isPublicRequest reports whether r is one of the public routes. HEAD is matched as GET, as ServeMux does.
func isPublicRequest(r *http.Request) bool {
	method := r.Method
	if method == http.MethodHead {
		method = http.MethodGet
	}
	return publicRoutes[method+" "+r.URL.Path]
}

type routeEntry struct {
	Pattern string
	Class   routeClass
}

// router owns one ServeMux and the table of what was registered on it.
type router struct {
	s       *Server
	mux     *http.ServeMux
	entries []routeEntry
}

func newRouter(s *Server) *router { return &router{s: s, mux: http.NewServeMux()} }

// Route registers h for pattern, gated by class.
func (rt *router) Route(pattern string, class routeClass, h http.HandlerFunc) {
	switch class {
	case routePublic, routeAny, routeAdmin:
	default:
		panic(fmt.Sprintf("route %q has no access class", pattern))
	}
	if (class == routePublic) != publicRoutes[pattern] {
		panic(fmt.Sprintf("route %q: the public class and publicRoutes disagree", pattern))
	}
	rt.entries = append(rt.entries, routeEntry{Pattern: pattern, Class: class})
	rt.mux.HandleFunc(pattern, rt.s.classGate(class, pattern, h))
}

// table lists the registered routes as "class METHOD path", sorted.
func (rt *router) table() []string {
	out := make([]string, 0, len(rt.entries))
	for _, e := range rt.entries {
		out = append(out, e.Class.String()+" "+e.Pattern)
	}
	sort.Strings(out)
	return out
}

// mount builds the top-level handler: /api/ goes through CORS and authentication to the router's mux, everything
// else is served by the embedded frontend (public, it contains no data; the API is the only data surface).
func (rt *router) mount(web http.Handler) http.Handler {
	api := cors(rt.s.requireAuth(rt.mux))
	root := http.NewServeMux()
	root.Handle("/api/", api)
	root.Handle("/", web)
	return root
}

// classGate wraps h with the class check. The principal normally comes from requireAuth, which wraps the whole mux;
// when it is missing (a handler served without it) the gate authenticates the request itself, so a route can never
// run unauthenticated by accident.
func (s *Server) classGate(class routeClass, pattern string, h http.HandlerFunc) http.HandlerFunc {
	if class == routePublic {
		return h
	}
	return func(w http.ResponseWriter, r *http.Request) {
		p := principalOf(r)
		if p == nil {
			var ok bool
			if p, ok = s.authenticateRequest(w, r, extractToken(r)); !ok {
				return
			}
			r = r.WithContext(withPrincipal(r.Context(), p))
		}
		if class == routeAdmin && p.Role != db.RoleAdmin {
			if auditedRefusals[pattern] {
				log.Printf("[authz] denied route=%s path=%s user=%s uid=%d role=%s remote=%s",
					auditField(pattern), auditField(r.URL.Path), auditField(p.Username), p.ID, auditField(p.Role), auditField(r.RemoteAddr))
			}
			refuseRole(w)
			return
		}
		// The request's initiator travels with its context to every execution path the handler reaches (the
		// isolation check of #673: sandbox.Authorize).
		r = r.WithContext(sandbox.WithInitiator(r.Context(), initiatorOfPrincipal(p)))
		if class == routeAny && p.Role != db.RoleAdmin && analystWriteRefused(r.Method, pattern) {
			st := isolationStatus()
			log.Printf("[authz] denied route=%s path=%s user=%s uid=%d role=%s remote=%s reason=%s isolation=%s",
				auditField(pattern), auditField(r.URL.Path), auditField(p.Username), p.ID, auditField(p.Role), auditField(r.RemoteAddr),
				codeIsolationNotActive, auditField(string(st)))
			refuseIsolation(w, st)
			return
		}
		h(w, r)
	}
}

// initiatorOfPrincipal maps an account to the initiator the isolation check knows. Any role but administrator is an
// analyst (fail-closed for a role the code does not know).
func initiatorOfPrincipal(p *Principal) sandbox.Initiator {
	if p != nil && p.Role == db.RoleAdmin {
		return sandbox.InitiatorAdmin
	}
	return sandbox.InitiatorAnalyst
}

// initiatorOf is the initiator of a request: the one classGate recorded, else the request's principal.
func initiatorOf(r *http.Request) sandbox.Initiator {
	if who := sandbox.InitiatorFrom(r.Context()); who != sandbox.InitiatorNone {
		return who
	}
	return initiatorOfPrincipal(principalOf(r))
}

// analystWriteRefused is the fail-closed restriction of #673 (owner decision Q5): while tool isolation is not
// enforced, an account below administrator is read-only. Tasks, chats, findings and workspaces are shared, so every
// write by an analyst (a task, a hint, a chat message, a rerun, a workspace file, a comment) can start or steer an
// agent session whose tools would not be confined; the rule therefore covers every non-GET route of the any class by
// default, not a list of "session" routes that a new route could escape. Only the routes in
// analystWritesWithoutIsolation stay open. The status is read on every call, so a status that changes at run time
// (degraded and back) applies at once.
func analystWriteRefused(method, pattern string) bool {
	if method == http.MethodGet || method == http.MethodHead || analystWritesWithoutIsolation[pattern] {
		return false
	}
	return isolationStatus() != sandbox.Enforced
}

// analystWritesWithoutIsolation are the any-class writes an analyst keeps while isolation is not enforced: they
// reach no agent. Keep this list short; TestAnalystWritesWithoutIsolationAreFew pins it.
var analystWritesWithoutIsolation = map[string]bool{
	"POST /api/auth/change-password": true, // the forced first-login change must stay possible
}

// refuseIsolation is the 403 of the read-only rule. The code is the one the account API already uses for analyst
// creation, so a client handles both alike.
func refuseIsolation(w http.ResponseWriter, st sandbox.Status) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusForbidden, map[string]any{
		"error": "Tool isolation is " + string(st) + " on this server, not enforced: analyst accounts are read-only until it is, " +
			"because agent tools could reach every account's data and archives. Ask the administrator.",
		"code": codeIsolationNotActive, "isolation": st})
}

// auditedRefusals are the admin routes whose refusal is written to the server log: the task archive routes (#673),
// where a refused creation, list, read, restore or delete by an analyst is a security event the owner asked to be
// audited. A refused batch is one line: the gate does not read the body.
var auditedRefusals = map[string]bool{
	"POST /api/tasks/{id}/archive":          true,
	"POST /api/tasks/archive/batch":         true,
	"GET /api/task-archives":                true,
	"GET /api/task-archives/{id}":           true,
	"POST /api/task-archives/{id}/restore":  true,
	"POST /api/task-archives/restore/batch": true,
	"DELETE /api/task-archives/{id}":        true,
	"POST /api/task-archives/delete/batch":  true,
}

// refuseRole is the 403 of the registrar. The code lets a client tell it from a 401 (lost session) and from a
// business-rule 403 of a handler.
func refuseRole(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusForbidden, map[string]any{"error": "This action needs the administrator role", "code": codeForbiddenRole})
}

const (
	codeForbiddenRole          = "forbidden_role"
	codePasswordChangeRequired = "password_change_required"
)

// routePatternPath returns the path part of a "METHOD /path" pattern.
func routePatternPath(pattern string) string {
	if i := strings.IndexByte(pattern, ' '); i >= 0 {
		return pattern[i+1:]
	}
	return pattern
}
