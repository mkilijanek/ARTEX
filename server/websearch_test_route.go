package server

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/traffic"
)

// GHSA-rp7j (#842): routing rules for web-search secrets and the Test button.
//
//   - A saved Brave/Tavily key is only sent through the saved web-search proxy.
//   - The deepseek backend borrows the active LLM profile key and uses it only on
//     that profile's own route (its base URL and its own proxy, the endpoint the
//     key was saved for): never the web-search proxy, never a proxy typed into the form.
//   - A proxy typed into the test form that is not the saved one must parse
//     (traffic.ValidateProxyURL), and every address it resolves to must be a public
//     unicast address that is not an ARTEX control-plane address (agent.ControlPlaneDenied,
//     the WebFetch egress denylist: cloud metadata, ARTEX's own ports, the database).
//     Loopback, private (RFC 1918, ULA, CGNAT), link-local, multicast and unspecified
//     addresses are refused: no document states that an unsaved private web-search
//     proxy is supported. An http/socks5 proxy is dialled at the address that was
//     checked; an https proxy keeps its name, so its certificate binds the connection
//     to the checked name.
//   - Failures answer with a fixed code and message, never the probe's error text or
//     the submitted proxy.

// ErrInvalidWebSearchProxy is the fixed refusal for a web-search proxy that does
// not parse as http://, https:// or socks5:// with a host.
var ErrInvalidWebSearchProxy = errors.New("invalid web search proxy: use http://, https:// or socks5:// followed by a host")

// webSearchProbe and webSearchProxyLookup are the network seams of the Test
// button; only tests replace them.
var (
	webSearchProbe       = actool.WebSearchProbe
	webSearchProxyLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
)

// Fixed result codes of the web-search Test button.
const (
	wsCodeInvalidProxy = "invalid_proxy"
	wsCodeProxyRefused = "proxy_refused"
	wsCodeKeyWithheld  = "key_withheld"
	wsCodeTimeout      = "timeout"
	wsCodeUnreachable  = "unreachable"
	wsCodeBackendError = "backend_error"
	wsCodeNoResults    = "no_results"
)

var wsMessages = map[string]string{
	wsCodeInvalidProxy: ErrInvalidWebSearchProxy.Error(),
	wsCodeProxyRefused: "this proxy address is not allowed for an unsaved test: loopback, private, link-local, metadata and ARTEX control-plane addresses are refused; save the proxy first to test it",
	wsCodeKeyWithheld:  "the saved key is only sent through the web search proxy it was saved with; enter the key to test a different proxy",
	wsCodeTimeout:      "the search timed out",
	wsCodeUnreachable:  "the search backend could not be reached through the configured route (connection, proxy or TLS failure)",
	wsCodeBackendError: "the search backend returned an error",
	wsCodeNoResults:    "search returned 0 results (possibly rate-limited or the proxy is unreachable)",
}

var knownWebSearchBackends = map[string]bool{"ddgs": true, "brave-free": true, "tavily": true, "keenable": true, deepSeekWebSearchBackend: true}

// wsBackendLabel echoes the backend only when it is a known name.
func wsBackendLabel(backend string) string {
	if b := strings.TrimSpace(backend); knownWebSearchBackends[b] {
		return b
	}
	return ""
}

func wsFailure(code, backend string) map[string]any {
	return map[string]any{"ok": false, "code": code, "error": wsMessages[code], "backend": wsBackendLabel(backend)}
}

// validWebSearchProxy reports whether a non-empty proxy value parses.
func validWebSearchProxy(p string) bool {
	_, err := traffic.ValidateProxyURL(p)
	return err == nil && traffic.ReadableProxyURL(p) // an ambiguous value would show its password as a host name
}

// probeFailureCode classifies a probe error without using its text.
func probeFailureCode(ctx context.Context, err error) string {
	var ne net.Error
	var ue *url.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || (errors.As(err, &ne) && ne.Timeout()):
		return wsCodeTimeout
	case errors.As(err, &ue):
		return wsCodeUnreachable
	default:
		return wsCodeBackendError
	}
}

// deepSeekProfileRoute returns the active LLM profile's credentials and the proxy
// they are bound to: the profile's own. ok is false when that proxy does not parse.
func (m *Manager) deepSeekProfileRoute() (baseURL, apiKey, model, proxy string, ok bool) {
	baseURL, apiKey, model, proxy = m.deepSeekSearchCreds()
	proxy = strings.TrimSpace(proxy)
	if proxy != "" && !validWebSearchProxy(proxy) {
		return "", "", "", "", false
	}
	return baseURL, apiKey, model, proxy, true
}

// webSearchControlPlane is the control-plane description the typed-proxy check
// uses: the addresses the WebFetch egress policy protects (registerTargetPolicy).
func (s *Server) webSearchControlPlane() agent.ControlPlane {
	cp := agent.ControlPlane{ListenAddr: s.listenAddr, RecordingProxyAddr: s.recordingProxyAddr}
	s.tpMu.Lock()
	cp.DBEndpoints, cp.DBCaptured = s.dbEndpoints, s.dbCaptured
	s.tpMu.Unlock()
	return cp
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// publicProxyAddr reports whether ip, in every embedded-IPv4 form, may be used as
// an unsaved proxy address.
func publicProxyAddr(ip netip.Addr) bool {
	for _, f := range db.EgressIPForms(ip) {
		f = f.WithZone("").Unmap()
		if !f.IsGlobalUnicast() || f.IsPrivate() || f.IsLoopback() || f.IsLinkLocalUnicast() || f.IsMulticast() ||
			f.IsUnspecified() || cgnatPrefix.Contains(f) || (f.Is4() && f.As4()[0] == 0) {
			return false
		}
	}
	return true
}

var proxySchemePorts = map[string]string{"http": "80", "https": "443", "socks5": "1080"}

// checkTypedSearchProxy applies the unsaved-proxy guard and returns the proxy URL
// to dial: http/socks5 pinned to the checked address, https unchanged.
func (s *Server) checkTypedSearchProxy(ctx context.Context, raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	host := u.Hostname()
	portStr := u.Port()
	if portStr == "" {
		portStr = proxySchemePorts[scheme]
	}
	n, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || n == 0 || host == "" {
		return "", false
	}
	port := uint16(n)
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip.WithZone("").Unmap()}
	} else {
		lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		rs, err := webSearchProxyLookup(lctx, host)
		cancel()
		if err != nil || len(rs) == 0 {
			return "", false
		}
		for _, a := range rs {
			addrs = append(addrs, a.WithZone("").Unmap())
		}
	}
	for _, a := range addrs {
		if !publicProxyAddr(a) {
			return "", false
		}
	}
	if denied, err := agent.ControlPlaneDenied(ctx, s.webSearchControlPlane(), host, port, addrs); err != nil || denied {
		return "", false
	}
	if scheme == "https" {
		return raw, true
	}
	pinned := *u
	pinned.Host = net.JoinHostPort(addrs[0].String(), strconv.Itoa(int(port)))
	return pinned.String(), true
}

// runWebSearchTest is the body of testWebSearch after the request is decoded.
func (s *Server) runWebSearchTest(ctx context.Context, reqBackend, reqProxy, reqBrave, reqTavily string) map[string]any {
	_, backend, storedBrave, storedTavily, storedProxy := s.m.WebSearch()
	if strings.TrimSpace(reqBackend) != "" {
		backend = reqBackend
	}
	proxy := strings.TrimSpace(reqProxy)
	if proxy != "" && !validWebSearchProxy(proxy) {
		return wsFailure(wsCodeInvalidProxy, backend)
	}
	cfg := actool.WebSearchConfig{Backend: backend}
	// Hard cap so a slow/blocked proxy can't hang the request.
	wall := 30 * time.Second
	probeQuery := "test"
	if strings.TrimSpace(backend) == deepSeekWebSearchBackend {
		// deepseek's credentials are not in the form; they come from the active LLM profile and travel only on that
		// profile's own route, whatever proxy the form shows. Each search also runs one model inference, so the cap is
		// relaxed, and the term is one DeepSeek actually searches for instead of answering directly.
		base, key, model, profProxy, ok := s.m.deepSeekProfileRoute()
		if !ok {
			return wsFailure(wsCodeInvalidProxy, backend)
		}
		cfg.DeepSeekBaseURL, cfg.DeepSeekAPIKey, cfg.DeepSeekModel, cfg.Proxy = base, key, model, profProxy
		wall = 120 * time.Second
		probeQuery = "DeepSeek company official website"
	} else {
		savedRoute := proxy == strings.TrimSpace(storedProxy)
		braveKey, tavilyKey := reqBrave, reqTavily
		if strings.TrimSpace(braveKey) == "" && savedRoute {
			braveKey = storedBrave
		}
		if strings.TrimSpace(tavilyKey) == "" && savedRoute {
			tavilyKey = storedTavily
		}
		if !savedRoute {
			switch strings.TrimSpace(backend) {
			case "brave-free":
				if strings.TrimSpace(braveKey) == "" && strings.TrimSpace(storedBrave) != "" {
					return wsFailure(wsCodeKeyWithheld, backend)
				}
			case "tavily":
				if strings.TrimSpace(tavilyKey) == "" && strings.TrimSpace(storedTavily) != "" {
					return wsFailure(wsCodeKeyWithheld, backend)
				}
			}
		}
		cfg.BraveAPIKey, cfg.TavilyAPIKey, cfg.Proxy = braveKey, tavilyKey, proxy
		if !savedRoute && proxy != "" {
			dial, ok := s.checkTypedSearchProxy(ctx, proxy)
			if !ok {
				return wsFailure(wsCodeProxyRefused, backend)
			}
			cfg.Proxy = dial
		}
	}
	pctx, cancel := context.WithTimeout(ctx, wall)
	defer cancel()
	results, err := webSearchProbe(pctx, cfg, probeQuery, 3)
	if err != nil {
		code := probeFailureCode(pctx, err)
		log.Printf("[websearch-test] backend=%s result=%s", wsBackendLabel(backend), code) // no error text: it may carry the route
		return wsFailure(code, backend)
	}
	if len(results) == 0 {
		return wsFailure(wsCodeNoResults, backend)
	}
	return map[string]any{"ok": true, "count": len(results), "backend": wsBackendLabel(backend)}
}
