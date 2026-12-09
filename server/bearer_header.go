package server

import (
	"net/http"
	"strings"
)

// requireBearerHeader wraps h with header-only bearer authentication. The token is read from the
// Authorization header and nowhere else: a cookie or a ?token= query parameter is not a credential
// here, so the route cannot be used as a plain link and the token never lands in a URL log. The token
// is authenticated against the account row like every other (authorize), and the response carries
// Cache-Control: no-store whatever the outcome. The principal is passed on in the request context. The class
// of the route (any or admin) is checked by the registrar, not here.
func (s *Server) requireBearerHeader(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			writeErr(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
		p, ok := s.authenticateRequest(w, r, strings.TrimPrefix(auth, "Bearer "))
		if !ok {
			return
		}
		h(w, r.WithContext(withPrincipal(r.Context(), p)))
	}
}
