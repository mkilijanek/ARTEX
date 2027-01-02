package agent

import (
	"context"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/mkilijanek/artex/db"
)

// Host names on the recorder path (owner decision Q-RECORDER-REBIND, #559).
//
// The in-panel recording proxy resolves a name again and checks the address it dials against
// the control-plane denylist only, not the panel never-list, so a rebinding answer there can
// reach panel loopback services and subnets that the destination check refused. Unless the
// recorder forwards to a global proxy verified to be away from the panel, WebFetch and the
// custom http tool therefore send it IP literals only. The recorder is unchanged, and so is
// the traffic of shells and the browser (ADR 0001). No setting turns the refusal off. The
// design that would let the recorder dial what was checked is deferred to before v1.0.0.

// TargetRecorderName: a host name would reach the destination through the recording proxy,
// which would resolve it again without the panel never-list.
const TargetRecorderName = "TARGET_RECORDER_NAME"

const reasonRecorderName = "the recording proxy would resolve this host name again without this check, so it was not fetched: " +
	"use an IP address literal, set a global proxy that is not local to the panel, or turn traffic capture off"

const proxyLookupTimeout = 5 * time.Second

// GlobalProxyRemote reports whether the global proxy at proxyURL is away from the panel: its
// host is, or resolves only to, addresses that are not loopback, not unspecified and on no
// panel interface. Anything that cannot be established (no proxy, an unreadable URL, a name
// that does not resolve, unreadable interfaces) is false: the restriction stays on.
func GlobalProxyRemote(ctx context.Context, cp ControlPlane, proxyURL string) bool {
	pu, err := url.Parse(strings.TrimSpace(proxyURL))
	if err != nil || pu.Scheme == "" {
		return false
	}
	return hostRemote(ctx, cp, pu.Hostname())
}

// hostRemote is GlobalProxyRemote's rule for a proxy host.
func hostRemote(ctx context.Context, cp ControlPlane, raw string) bool {
	host, ok := db.CanonicalEgressHost(raw)
	if !ok || host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	var ips []netip.Addr
	if lit, perr := netip.ParseAddr(host); perr == nil {
		ips = []netip.Addr{lit}
	} else {
		resolve := cp.Resolver
		if resolve == nil {
			resolve = systemResolver
		}
		ctx, cancel := context.WithTimeout(ctx, proxyLookupTimeout)
		defer cancel()
		var err error
		if ips, err = resolve(ctx, host); err != nil || len(ips) == 0 {
			return false
		}
	}
	ifaces := cp.InterfaceAddrs
	if ifaces == nil {
		ifaces = systemInterfaceAddrs
	}
	local, err := ifaces()
	if err != nil {
		return false
	}
	d := &denylist{}
	for _, a := range local {
		d.local = append(d.local, a.WithZone("").Unmap())
	}
	for _, ip := range ips {
		for _, f := range db.EgressIPForms(ip.WithZone("").Unmap()) {
			if d.isLocal(f) {
				return false
			}
		}
	}
	return true
}

// DistrustGlobalProxy restores the restriction until the next SetTargetPolicy. The server
// calls it before it changes the global proxy, so the recorder never dials directly while the
// registered policy still describes the previous proxy.
func DistrustGlobalProxy() {
	targetPolicyMu.Lock()
	defer targetPolicyMu.Unlock()
	curPolicy.cp.RecorderUpstreamRemote = false
}

// recorderResolvesNames reports whether a request of this client for a host name would be
// resolved by the recording proxy: its proxy, or the environment proxy of the request, is the
// recorder and the recorder has no verified remote upstream. The recorder is recognised by its
// address, not by the capture switch: agents built while capture was on keep using it until
// they are rebuilt. The policy is read live, so a redirect hop sees a settings change.
func (g *TargetGuard) recorderResolvesNames(ctx context.Context, envKey string) bool {
	cp := currentTargetPolicy().cp
	if g.checkedProxy != nil || cp.RecorderUpstreamRemote || cp.RecorderURL == "" {
		return false // a tool's own proxy is checked as a destination (checkProxy)
	}
	pu, err := url.Parse(cp.RecorderURL)
	if err != nil {
		return true
	}
	rec := proxyDialKey(pu)
	return isRecorder(ctx, cp, rec, g.proxyKey) || isRecorder(ctx, cp, rec, envKey)
}

// isRecorder reports whether key, the host:port of a proxy a client uses, reaches the recorder
// at rec: rec itself, or the recorder's port on this machine under any spelling (a loopback or
// unspecified address, one of the panel's own addresses, a name that resolves to one). A host
// that cannot be established counts as the recorder.
func isRecorder(ctx context.Context, cp ControlPlane, rec, key string) bool {
	if key == "" {
		return false
	}
	if key == rec {
		return true
	}
	port := func(k string) string { return k[strings.LastIndexByte(k, ':')+1:] }
	if port(key) != port(rec) {
		return false
	}
	host := strings.TrimSuffix(key, ":"+port(key)) // an IPv6 literal carries no brackets here
	return !hostRemote(ctx, cp, host)
}
