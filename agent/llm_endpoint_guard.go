package agent

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mkilijanek/artex/db"
)

// LLM endpoint egress guard (GHSA-7w8h-wjpx-rxc7, GHSA-39w9-f8jh-f7q7, GHSA-pm4x-324j-fwfj; #842).
//
// Every HTTP client that talks to an LLM endpoint taken from a profile, the legacy config, the
// environment or a test/models form (base URL and proxy) dials through this guard. It applies
// the WebFetch control-plane denylist only: cloud metadata and link-local ranges are always
// refused, and on the panel's own addresses (loopback, unspecified, interface addresses) the
// ARTEX listen port, the recording proxy, the sandbox runner, the egress forwarder and every
// database port are refused, as is each database and runner host on its own port. Other
// loopback and private addresses stay reachable: a local Ollama (the documented default
// http://127.0.0.1:11434/v1) or a LAN gateway is a supported configuration. The operator's
// asset egress rules and task scopes are target-traffic policy and do not apply here.
//
// The dial resolves the name itself, checks every resolved address and dials only those
// addresses (no second lookup, so a rebinding answer is never dialled). The configured proxy
// address is dialled through the same hook. Through a proxy the proxy resolves the target
// name: the target is checked by name and by its local resolution before the request is sent
// (residual: a name that resolves differently at the proxy).
//
// Without a registered policy (SetLLMEgressPolicy) every LLM dial is refused (fail closed).

// LLMEndpointRefused is the code of a refusal by this guard on a policy-unavailable basis;
// control-plane refusals use TargetControlPlane, unreadable destinations TargetInvalid.
const LLMEndpointRefused = "LLM_ENDPOINT_POLICY_UNAVAILABLE"

const llmDenyReason = "the LLM endpoint or proxy is an ARTEX control-plane address or a cloud metadata service"

type llmEgressPolicy struct {
	cp    ControlPlane
	extra []DBEndpoint
	set   bool
	gen   uint64 // registration number: a new registration invalidates the cached denylist
}

var (
	llmPolicyMu  sync.RWMutex
	llmPolicy    llmEgressPolicy
	llmPolicyGen uint64
)

// The denylist enumerates interfaces and resolves the database and runner names. It is built
// once per registration and rebuilt after llmDenylistTTL, not on every dial.
const llmDenylistTTL = 30 * time.Second

var llmDenyCache struct {
	sync.Mutex
	gen   uint64
	built time.Time
	d     *denylist
}

// SetLLMEgressPolicy registers the control plane the LLM endpoint guard protects: cp as for
// SetTargetPolicy (cp.DBCaptured must be true) plus extra (host, port) endpoints that are
// ARTEX services of their own, such as the sandbox runner and the egress forwarder. Each extra
// endpoint's port is refused on the panel's own addresses and its host on that port.
func SetLLMEgressPolicy(cp ControlPlane, extra []DBEndpoint) {
	llmPolicyMu.Lock()
	defer llmPolicyMu.Unlock()
	llmPolicyGen++
	llmPolicy = llmEgressPolicy{cp: cp, extra: append([]DBEndpoint(nil), extra...), set: true, gen: llmPolicyGen}
}

func currentLLMPolicy() llmEgressPolicy {
	llmPolicyMu.RLock()
	defer llmPolicyMu.RUnlock()
	return llmPolicy
}

func llmRefusal(code, reason string) error {
	log.Printf("[llm-egress] decision=%s", code)
	return &TargetError{Code: code, Reason: reason}
}

// llmDenylist builds the denylist of one dial or check, and the resolver to use.
func llmDenylist(ctx context.Context) (*denylist, func(context.Context, string) ([]netip.Addr, error), error) {
	pol := currentLLMPolicy()
	if !pol.set {
		return nil, nil, llmRefusal(LLMEndpointRefused, "the LLM egress policy is not registered")
	}
	cp := pol.cp
	cp.DBEndpoints = append(append([]DBEndpoint(nil), cp.DBEndpoints...), pol.extra...)
	llmDenyCache.Lock()
	defer llmDenyCache.Unlock()
	d := llmDenyCache.d
	if d == nil || llmDenyCache.gen != pol.gen || time.Since(llmDenyCache.built) >= llmDenylistTTL {
		var err error
		if d, err = buildDenylist(ctx, cp, RunInfo{}); err != nil {
			llmDenyCache.d = nil
			// The cause may name hosts or DSN parts; the caller gets a fixed reason.
			return nil, nil, llmRefusal(LLMEndpointRefused, "the control-plane address list is unavailable")
		}
		llmDenyCache.d, llmDenyCache.gen, llmDenyCache.built = d, pol.gen, time.Now()
	}
	resolve := cp.Resolver
	if resolve == nil {
		resolve = systemResolver
	}
	return d, resolve, nil
}

// llmCheckHost refuses a destination host:port that the denylist covers by name or by any
// address the name resolves to. It returns the checked addresses; ok=false means the name did
// not resolve locally (only the name check ran).
func llmCheckHost(ctx context.Context, d *denylist, resolve func(context.Context, string) ([]netip.Addr, error), host string, port uint16) ([]netip.Addr, bool, error) {
	name := db.NormalizeEgressHost(host)
	if name == "" {
		return nil, false, llmRefusal(TargetInvalid, errInvalidHost.Error())
	}
	if d.checkName(name, port) {
		return nil, false, llmRefusal(TargetControlPlane, llmDenyReason)
	}
	var ips []netip.Addr
	if lit, err := netip.ParseAddr(name); err == nil {
		ips = []netip.Addr{lit.WithZone("").Unmap()}
	} else {
		rs, rerr := resolve(ctx, name)
		if rerr != nil || len(rs) == 0 {
			return nil, false, nil
		}
		for _, ip := range rs {
			ips = append(ips, ip.WithZone("").Unmap())
		}
	}
	for _, ip := range ips {
		if d.check(ip, port) {
			return nil, false, llmRefusal(TargetControlPlane, llmDenyReason)
		}
	}
	return ips, true, nil
}

func llmURLHostPort(u *url.URL) (string, uint16, error) {
	if u == nil || u.Host == "" {
		return "", 0, llmRefusal(TargetInvalid, errInvalidHost.Error())
	}
	var def uint16
	switch strings.ToLower(u.Scheme) {
	case "http":
		def = 80
	case "https":
		def = 443
	case "socks5", "socks5h":
		def = 1080
	default:
		return "", 0, llmRefusal(TargetInvalid, errUnsupportedScheme.Error())
	}
	host := u.Hostname()
	if host == "" {
		return "", 0, llmRefusal(TargetInvalid, errInvalidHost.Error())
	}
	p := u.Port()
	if p == "" {
		return host, def, nil
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil || n == 0 {
		return "", 0, llmRefusal(TargetInvalid, errInvalidPort.Error())
	}
	return host, uint16(n), nil
}

// CheckLLMEndpoint is the early check of a save or test request: the base URL (when set) and
// the proxy (when set) must not name a control-plane or metadata destination. A name that does
// not resolve here passes (the dial checks again); the dial-time check is the boundary.
func CheckLLMEndpoint(ctx context.Context, baseURL, proxy string) error {
	d, resolve, err := llmDenylist(ctx)
	if err != nil {
		return err
	}
	// The proxy is parsed before anything is resolved: url.Parse reads a part of the
	// credentials of an ambiguous value (an "@" out of place, no scheme) as its host, which
	// must not reach the resolver. Another unusable value (a path or query) names its host
	// plainly: it is checked like the rest, so a control-plane refusal stays one, then refused.
	var proxyErr error
	if p := strings.TrimSpace(proxy); p != "" {
		if _, perr := ParseProxy(p); perr != nil {
			proxyErr = llmRefusal(TargetInvalid, perr.Error())
			if strings.Contains(p, "@") || !strings.Contains(p, "://") {
				return proxyErr
			}
		}
	}
	for _, raw := range []string{baseURL, proxy} {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, perr := url.Parse(raw)
		if perr != nil {
			return llmRefusal(TargetInvalid, errInvalidHost.Error())
		}
		host, port, herr := llmURLHostPort(u)
		if herr != nil {
			return herr
		}
		if _, _, cerr := llmCheckHost(ctx, d, resolve, host, port); cerr != nil {
			return cerr
		}
	}
	return proxyErr
}

// llmGuard holds the dial hook and the per-request target check of one LLM client.
type llmGuard struct {
	hasProxy bool
	dialer   net.Dialer
}

// DialContext resolves addr, refuses it when any address (or the name) is on the denylist,
// and dials only the addresses it checked. It also dials the configured proxy.
func (g *llmGuard) DialContext(ctx context.Context, network, addr string) (conn net.Conn, err error) {
	defer func() {
		if r := recover(); r != nil {
			conn, err = nil, llmRefusal(LLMEndpointRefused, "dial hook failed")
		}
	}()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, llmRefusal(TargetInvalid, "cannot parse dial address")
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, llmRefusal(TargetInvalid, errInvalidPort.Error())
	}
	d, resolve, err := llmDenylist(ctx)
	if err != nil {
		return nil, err
	}
	ips, resolved, err := llmCheckHost(ctx, d, resolve, host, uint16(port))
	if err != nil {
		return nil, err
	}
	if !resolved {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	var last error
	for _, ip := range ips {
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		c, derr := g.dialer.DialContext(ctx, network, netip.AddrPortFrom(ip, uint16(port)).String())
		if derr == nil {
			return c, nil
		}
		last = derr
	}
	return nil, last
}

// llmGuardTransport checks the target of every request before the transport sends it. Direct
// requests are checked again (and pinned) by the dial hook; through a proxy this is the only
// check of the target.
type llmGuardTransport struct {
	base  http.RoundTripper
	guard *llmGuard
}

func (t llmGuardTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	host, port, err := llmURLHostPort(req.URL)
	if err == nil && t.guard.hasProxy {
		var d *denylist
		var resolve func(context.Context, string) ([]netip.Addr, error)
		if d, resolve, err = llmDenylist(req.Context()); err == nil {
			_, _, err = llmCheckHost(req.Context(), d, resolve, host, port)
		}
	}
	if err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	return t.base.RoundTrip(req)
}

// guardLLMTransport installs the guard on t (proxy is the proxy URL t uses, "" for none) and
// returns the round tripper to use in its place.
func guardLLMTransport(t *http.Transport, proxy string) http.RoundTripper {
	g := &llmGuard{hasProxy: strings.TrimSpace(proxy) != "", dialer: net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}}
	t.DialContext = g.DialContext
	t.DialTLSContext = nil
	return llmGuardTransport{base: t, guard: g}
}

// NewLLMHTTPClient returns a client for an LLM endpoint request outside a provider (the model
// list): proxy "" = direct (no environment proxy), else an http, https or socks5 proxy URL.
// Redirects are not followed. Every dial goes through the LLM endpoint guard.
func NewLLMHTTPClient(proxy string, timeout time.Duration) (*http.Client, error) {
	t := &http.Transport{}
	if p := strings.TrimSpace(proxy); p != "" {
		pu, err := parseLLMProxy(p)
		if err != nil {
			return nil, err
		}
		t.Proxy = http.ProxyURL(pu)
	}
	return &http.Client{Transport: guardLLMTransport(t, proxy), Timeout: timeout, CheckRedirect: RefuseProviderRedirect}, nil
}

var errLLMProxy = errors.New("llm: invalid proxy (use an http://, https:// or socks5:// URL)")

func parseLLMProxy(p string) (*url.URL, error) {
	pu, err := ParseProxy(p) // also refuses an ambiguous "@" (GHSA-vh6w)
	if err != nil {
		return nil, errLLMProxy
	}
	return pu, nil
}
