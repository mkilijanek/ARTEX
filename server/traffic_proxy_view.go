package server

import (
	"net/http"
	"strings"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/traffic"
)

// trafficProxyView is the proxy address GET /api/traffic shows (GHSA-vh6w-8q8w-qc48). With capture
// on it is the recording proxy, which has no credentials. With capture off it is the operator's
// global proxy: an administrator sees scheme://host:port and whether credentials are set, never
// the credentials; any other account sees nothing, as GET /api/settings is for administrators only.
func (s *Server) trafficProxyView(r *http.Request) (string, bool) {
	if s.m.TrafficEnabled() {
		shown, _ := traffic.ProxyWithoutUserinfo(s.m.ProxyAddr())
		return shown, false
	}
	if p := principalOf(r); p == nil || p.Role != db.RoleAdmin {
		return "", false
	}
	return traffic.ProxyWithoutUserinfo(s.m.GlobalProxy())
}

// globalProxyToStore maps the global_proxy of PUT /api/settings to the value to store: GET
// /api/settings shows it masked (traffic.MaskProxyUserinfo), and sending that back keeps the
// stored credentials.
func (s *Server) globalProxyToStore(submitted string) (string, error) {
	return traffic.UnmaskProxyURL(strings.TrimSpace(submitted), s.m.GlobalProxy())
}

// checkSavedProxy refuses to store an LLM proxy the global proxy setting would refuse. The value
// already stored may stay: an unrelated edit does not have to repair it, and it is refused in use.
func checkSavedProxy(proxy, stored string) error {
	proxy = strings.TrimSpace(proxy)
	if proxy == "" || proxy == strings.TrimSpace(stored) {
		return nil
	}
	_, err := traffic.ValidateProxyURL(proxy) // fixed texts: they never quote the value
	return err
}
