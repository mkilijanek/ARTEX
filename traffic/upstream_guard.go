package traffic

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// The recorder's upstream rule, and the guard on its direct dials.
//
// go-mitmproxy v1.9.2 has no dialer hook: every connection it opens to a
// target (intercepted, tunneled, plain HTTP, WebSocket, separate client) is
// dialed by the library itself, directly or through the upstream proxy its
// upstream rule names. The rule is therefore the one place to act:
//
//   - GHSA-mrm4-399q-c43x: while a configured global proxy cannot be applied,
//     every request fails; there is no direct fallback.
//   - EXTRA recorder-rebind (#842): with no global proxy, the library is
//     pointed at a loopback guard leg instead of dialing directly. The leg
//     resolves the target name itself, refuses every address the dial check
//     denies (cloud metadata, ARTEX's own listeners and database on local
//     addresses: the denylist WebFetch applies), and dials only an address it
//     checked, so a name that passed WebFetch's check cannot be re-resolved to
//     a control-plane address at the recorder's dial (DNS rebinding).
//
// With a global proxy set, the proxy resolves the name in its own network:
// the panel's local addresses are not reached through it (residual, as for
// WebFetch's TargetGuard).

// errUpstreamUnusable fails every recorded request while the configured global
// egress proxy cannot be applied: the recorder never falls back to dialing
// targets directly, which would disclose the source address the operator
// routes through the proxy to hide.
var errUpstreamUnusable = errors.New("the configured global egress proxy is not usable; the recording proxy refuses requests until a valid one is saved")

// DialCheck reports whether the recorder must refuse to dial ip:port for
// host. An error refuses as well.
type DialCheck func(ctx context.Context, host string, ip netip.Addr, port uint16) (denied bool, err error)

// DenyAllDials refuses every dial: the server installs it before the recorder
// starts, until the control plane the real check needs is known.
func DenyAllDials(context.Context, string, netip.Addr, uint16) (bool, error) {
	return true, errors.New("the recorder's dial check is not installed yet")
}

// SetDialCheck installs the check the guard leg applies to every address, in
// addition to the built-in floor (cloud metadata, the recorder's own ports on
// local addresses). Safe for concurrent use; nil keeps the floor only.
func (t *Traffic) SetDialCheck(c DialCheck) {
	if c == nil {
		t.dialCheck.Store(nil)
		return
	}
	t.dialCheck.Store(&c)
}

// guardResolve resolves a target name for the guard leg; tests replace it.
var guardResolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// guardLocalAddrs lists this machine's interface addresses; tests replace it.
var guardLocalAddrs = func() []netip.Addr {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.WithZone("").Unmap())
			}
		}
	}
	return out
}

// guardMetadata is the floor of cloud-metadata ranges, the same list as
// agent.metadataPrefixes (which the installed check applies as well).
var guardMetadata = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("168.63.129.16/32"),
}

// upstreamFor is the proxy's own upstream rule, consulted once a global proxy
// is set; tests replace it to stand for a clear landing in between.
var upstreamFor = (*Traffic).recorderUpstream

// guardState is the guard leg of one Traffic.
type guardState struct {
	once sync.Once
	leg  *Forwarder
	url  *url.URL
	err  error
	port atomic.Uint32 // the leg's own port, denied on local addresses
}

// proxyState reads the global proxy and the blocked mark as one.
func (t *Traffic) proxyState() (*url.URL, bool) {
	t.upstreamMu.RLock()
	defer t.upstreamMu.RUnlock()
	return t.upstream.Load(), t.upstreamBlocked.Load()
}

// guardedUpstream is the upstream rule go-mitmproxy is given for every
// request, on the intercepted, tunneled, WebSocket and separate-client paths.
func (t *Traffic) guardedUpstream(req *http.Request) (*url.URL, error) {
	set, blocked := t.proxyState()
	if blocked {
		return nil, errUpstreamUnusable
	}
	if set != nil {
		// recorderUpstream reads the proxy again: cleared in between, it
		// yields nil, which go-mitmproxy would dial directly and unchecked.
		if u, err := upstreamFor(t, req); u != nil || err != nil {
			return u, err
		}
		// The proxy changed under this request. Only a plain clear may go on
		// to the guard leg; unusable, or set again, refuses.
		if now, blocked := t.proxyState(); blocked || now != nil {
			return nil, errUpstreamUnusable
		}
	}
	return t.guardLeg()
}

// guardLeg starts the leg on first use and returns its URL, ticket included.
func (t *Traffic) guardLeg() (*url.URL, error) {
	g := &t.guard
	g.once.Do(func() { g.err = t.startGuardLeg() })
	if g.err != nil {
		return nil, g.err
	}
	return g.url, nil
}

func (t *Traffic) startGuardLeg() error {
	if t.stopping() {
		return errors.New("the recorder is closing")
	}
	// The leg has no upstream: it dials only through guardDial (Forwarder.direct).
	f, err := NewForwarder("127.0.0.1:0", func() string { return "" })
	if err != nil {
		return err
	}
	f.direct = t.guardDial
	f.tr.Proxy = nil
	f.tr.DialContext = t.guardDial
	f.logf = func(format string, a ...any) {
		log.Printf(strings.Replace(format, "[egress]", "[traffic] dial guard:", 1), a...)
	}
	ticket := rand.Text()
	f.clientAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(relayUser+":"+ticket))
	if err := f.Listen(); err != nil {
		return err
	}
	if _, p, err := net.SplitHostPort(f.Addr()); err == nil {
		if n, err := strconv.ParseUint(p, 10, 16); err == nil {
			t.guard.port.Store(uint32(n))
		}
	}
	go func() {
		if err := f.Serve(); err != nil {
			log.Printf("[traffic] dial guard stopped: %v", err)
		}
	}()
	t.guard.leg = f
	t.guard.url = &url.URL{Scheme: "http", User: url.UserPassword(relayUser, ticket), Host: f.Addr()}
	return nil
}

// closeGuardLeg stops the leg, if it was started.
func (t *Traffic) closeGuardLeg() {
	t.guard.once.Do(func() { t.guard.err = errors.New("the recorder is closed") })
	if t.guard.leg != nil {
		_ = t.guard.leg.Close()
	}
}

// errDialDenied is what a refused target gets; it names no address.
var errDialDenied = errors.New("destination refused: an ARTEX control-plane address or a cloud metadata service")

// guardDial resolves addr's host, drops every address the floor or the
// installed check denies, and dials the remaining ones in order, never the name.
func (t *Traffic) guardDial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, ps, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("dial guard: cannot parse %q", logSafe(addr))
	}
	pn, err := strconv.ParseUint(ps, 10, 16)
	if err != nil || pn == 0 {
		return nil, errors.New("dial guard: bad port")
	}
	port := uint16(pn)
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		ips = []netip.Addr{ip}
	} else if ips, err = guardResolve(ctx, host); err != nil {
		return nil, err
	}
	var check DialCheck
	if p := t.dialCheck.Load(); p != nil {
		check = *p
	}
	var allowed []netip.Addr
	for _, ip := range ips {
		ip = ip.WithZone("").Unmap()
		if t.floorDenied(ip, port) {
			continue
		}
		if check != nil {
			if denied, err := check(ctx, host, ip, port); denied || err != nil {
				continue
			}
		}
		allowed = append(allowed, ip)
	}
	if len(allowed) == 0 {
		log.Printf("[traffic] dial guard: refused %s: %v", logSafe(net.JoinHostPort(host, ps)), errDialDenied)
		return nil, errDialDenied
	}
	d := net.Dialer{Timeout: dialTimeout}
	var last error
	for _, ip := range allowed {
		c, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, port).String())
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// floorDenied is the built-in floor: cloud metadata, and the recorder's own
// listener and guard leg on local addresses (a request must never loop back
// into the recorder).
func (t *Traffic) floorDenied(ip netip.Addr, port uint16) bool {
	for _, p := range guardMetadata {
		if p.Contains(ip) {
			return true
		}
	}
	if !t.ownPort(port) {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	for _, l := range guardLocalAddrs() {
		if l == ip {
			return true
		}
	}
	return false
}

func (t *Traffic) ownPort(port uint16) bool {
	if uint32(port) == t.guard.port.Load() {
		return true
	}
	if _, p, err := net.SplitHostPort(t.addr); err == nil {
		if n, err := strconv.ParseUint(p, 10, 16); err == nil && uint16(n) == port {
			return true
		}
	}
	return false
}
