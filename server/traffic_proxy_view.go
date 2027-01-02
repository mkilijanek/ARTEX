package server

import (
	"net/http"
	"strings"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/proxysecret"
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

// unmaskProxy maps a proxy URL a form sends back to the value to use: the form shows stored
// proxies masked (traffic.MaskProxyUserinfo), and the masked form of stored means stored. The
// mask on any other address is refused (traffic.UnmaskProxyURL).
func unmaskProxy(submitted, stored string) (string, error) {
	return traffic.UnmaskProxyURL(strings.TrimSpace(submitted), strings.TrimSpace(stored))
}

// scrubProxyError removes from an error text the secrets of every proxy it can derive from: the
// ones in the request and the stored ones (GHSA-vh6w-8q8w-qc48). Use it on any error that went
// through a proxy before it is returned or logged.
func (s *Server) scrubProxyError(msg string, proxies ...string) string {
	_, _, _, _, search := s.m.WebSearch()
	s.cfgMu.Lock()
	current := s.llmCfg.Proxy
	s.cfgMu.Unlock()
	return proxysecret.Scrub(msg, append(proxies, s.m.GlobalProxy(), search, current, s.envLLM.Proxy)...)
}

// checkSavedProxy refuses to store an LLM proxy the global proxy setting would refuse. It lets the
// value already stored through, but CheckLLMEndpoint then refuses the save until an unusable one is
// corrected or cleared, and a provider with it refuses every request.
func checkSavedProxy(proxy, stored string) error {
	proxy = strings.TrimSpace(proxy)
	if proxy == "" || proxy == strings.TrimSpace(stored) {
		return nil
	}
	_, err := traffic.ValidateProxyURL(proxy) // fixed texts: they never quote the value
	return err
}
