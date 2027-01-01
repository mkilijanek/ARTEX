package asm

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mkilijanek/artex/ipembed"
)

// Class is the scope classification of a host (ADR 0018 section 4.3).
type Class string

const (
	// ClassOwned: active probing is allowed.
	ClassOwned Class = "owned"
	// ClassCandidate: recorded with ownership "unverified", never probed.
	ClassCandidate Class = "candidate"
	// ClassExcluded: on the exclusion list (by name, CNAME or resolved IP).
	ClassExcluded Class = "excluded"
)

// Ownership returns the value stored in assets.json: "owned" or "unverified"
// (the issue records a candidate as `ownership: unverified`). An excluded host
// must never be recorded as an asset by a tool; it maps to "unverified" so a
// caller bug cannot label it owned.
func (c Class) Ownership() string {
	if c == ClassOwned {
		return OwnershipOwned
	}
	return OwnershipUnverified
}

// Machine reasons returned to the model and written to actions.log (ADR 4.3).
const (
	ReasonOutOfScope       = "OUT_OF_SCOPE"
	ReasonExcluded         = "EXCLUDED"
	ReasonHostStopped      = "HOST_STOPPED"
	ReasonRateWaitTimeout  = "RATE_WAIT_TIMEOUT"
	ReasonWindowClosed     = "WINDOW_CLOSED"
	ReasonControlPlane     = "TARGET_CONTROL_PLANE" // same label as db.EvaluateEgress
	ReasonResolveFailed    = "RESOLVE_FAILED"
	ReasonInvalidTarget    = "INVALID_TARGET"
	reasonUnsupportedHop   = "UNSUPPORTED_REDIRECT_SCHEME"
	maxResolvedAddrsPerHit = 64
)

// Resolution is the result of one name lookup. CNAMEs lists the alias chain
// (if the resolver can report it) and Addrs the final A/AAAA addresses.
type Resolution struct {
	CNAMEs []string
	Addrs  []netip.Addr
}

// Resolver is the injected DNS dependency. Implementations must follow CNAMEs
// and return the addresses the name finally resolves to; the guard classifies
// those, so a CNAME that points to a foreign IP makes the name a candidate.
type Resolver interface {
	Resolve(ctx context.Context, name string) (Resolution, error)
}

// NetResolver adapts a *net.Resolver (nil means net.DefaultResolver).
type NetResolver struct{ R *net.Resolver }

// Resolve implements Resolver.
func (n NetResolver) Resolve(ctx context.Context, name string) (Resolution, error) {
	r := n.R
	if r == nil {
		r = net.DefaultResolver
	}
	ips, err := r.LookupNetIP(ctx, "ip", name)
	if err != nil {
		return Resolution{}, err
	}
	res := Resolution{Addrs: ips}
	if cn, err := r.LookupCNAME(ctx, name); err == nil {
		cn = strings.ToLower(strings.TrimSuffix(cn, "."))
		if cn != "" && cn != strings.ToLower(strings.TrimSuffix(name, ".")) {
			res.CNAMEs = []string{cn}
		}
	}
	return res, nil
}

// CNAMEResolver is implemented by a Resolver that can read the CNAME record of a name itself (#480): a name whose own
// CNAME points to a target that does not exist still exists in DNS (a dangling CNAME), so its not-found answer is not
// the absence of the name.
type CNAMEResolver interface {
	// LookupCNAME returns the target of name's own CNAME record, "" when the name has none. A name that does not
	// exist is a not-found error.
	LookupCNAME(ctx context.Context, name string) (string, error)
}

// LookupCNAME implements CNAMEResolver.
func (n NetResolver) LookupCNAME(ctx context.Context, name string) (string, error) {
	r := n.R
	if r == nil {
		r = net.DefaultResolver
	}
	cn, err := r.LookupCNAME(ctx, name)
	if err != nil {
		return "", err
	}
	cn = strings.ToLower(strings.TrimSuffix(cn, "."))
	if cn == strings.ToLower(strings.TrimSuffix(name, ".")) {
		return "", nil // net.Resolver answers the name itself when it has no CNAME
	}
	return cn, nil
}

// Decision is the outcome of Guard.Check. If Allowed is false, Reason is one
// of the Reason* constants and no socket may be opened.
type Decision struct {
	Host    string       // normalised target
	Class   Class        // classification, also set when not allowed
	Allowed bool         // active actions are allowed only for ClassOwned
	Reason  string       // machine reason when !Allowed
	Addrs   []netip.Addr // every address the name resolved to (checked)
	Checked netip.Addr   // the one address to dial (pinned); zero when !Allowed
	// ResolveErr is the resolver's error when Reason is ReasonResolveFailed; nil there means the name resolved
	// without an error to no address (#480: the caller tells a name that does not exist from a failed lookup).
	ResolveErr error
	// CutV4 and CutV6 count the distinct addresses of each family the resolution returned past the
	// maxResolvedAddrsPerHit cut and not among Addrs (owner decision D3-a on #386). They were never classified and are
	// never dialled or stored; a caller only reports that its set of the family is incomplete. Classify never reads them.
	CutV4, CutV6 int
}

// DialAddr returns "ip:port" for the pinned address. The caller must dial
// exactly this string and never re-resolve the name, so DNS rebinding cannot
// move a probe out of range after the check.
func (d Decision) DialAddr(port string) string {
	return net.JoinHostPort(d.Checked.String(), port)
}

// Guard is asmGuard in the ADR: every light-active tool calls Check before
// opening a socket.
type Guard struct {
	scope     *Scope
	resolver  Resolver
	clock     Clock
	windowEnd time.Time
}

// GuardOption configures NewGuard.
type GuardOption func(*Guard)

// WithClock injects the clock used for the window check.
func WithClock(c Clock) GuardOption { return func(g *Guard) { g.clock = c } }

// WithWindowEnd sets the run's hard deadline: ADR 3.3 "the tools refuse any
// active action after it (checked per call, in code)". Zero means no deadline.
func WithWindowEnd(t time.Time) GuardOption { return func(g *Guard) { g.windowEnd = t } }

// NewGuard builds a guard over a validated scope and a resolver.
func NewGuard(scope *Scope, r Resolver, opts ...GuardOption) *Guard {
	g := &Guard{scope: scope, resolver: r, clock: SystemClock{}}
	for _, o := range opts {
		o(g)
	}
	return g
}

// Classify is the pure classification (ADR 4.3, "Scope.Classify"). host must
// be normalised (NormalizeHost); addrs are the addresses it resolved to and
// cnames its alias chain. It does no I/O.
//
// Order: (1) exclusions, for the name, every alias and every address, so a
// later discovery never overrides an exclusion; (2) a name is owned only if it
// is a seed domain or a subdomain AND it resolved to at least one address AND
// every address is inside an owned CIDR; (3) an IP literal is owned if inside
// an owned CIDR; (4) everything else is a candidate, including a seed-domain
// name that resolves outside the owned ranges (cloud, CDN, SaaS) and a name
// that did not resolve.
func (s *Scope) Classify(host string, cnames []string, addrs []netip.Addr) Class {
	if s.IsExcludedName(host) {
		return ClassExcluded
	}
	for _, c := range cnames {
		if s.IsExcludedName(c) {
			return ClassExcluded
		}
	}
	for _, a := range addrs {
		if s.IsExcludedAddr(a) {
			return ClassExcluded
		}
	}
	if len(addrs) == 0 {
		return ClassCandidate
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if s.IsOwnedAddr(ip) {
			return ClassOwned
		}
		return ClassCandidate
	}
	if !s.IsUnderSeed(host) {
		return ClassCandidate
	}
	for _, a := range addrs {
		if !s.IsOwnedAddr(a) {
			return ClassCandidate
		}
	}
	return ClassOwned
}

// Check classifies host and decides whether an active action may proceed. It
// resolves the name exactly once and reports the address to dial in
// Decision.Checked. An IP literal is not resolved.
func (g *Guard) Check(ctx context.Context, host string) Decision {
	if !g.windowEnd.IsZero() && !g.clock.Now().Before(g.windowEnd) {
		return Decision{Host: host, Class: ClassCandidate, Reason: ReasonWindowClosed}
	}
	h, ip, ok := NormalizeHost(host)
	if !ok {
		return Decision{Host: host, Class: ClassCandidate, Reason: ReasonInvalidTarget}
	}
	d := Decision{Host: h}
	var cnames []string
	if ip.IsValid() {
		d.Addrs = []netip.Addr{ip}
	} else {
		// Check the name before any lookup: an excluded name must not even
		// cause a DNS query to be sent for it.
		if g.scope.IsExcludedName(h) {
			d.Class, d.Reason = ClassExcluded, ReasonExcluded
			return d
		}
		res, err := g.resolver.Resolve(ctx, h)
		if err != nil || len(res.Addrs) == 0 {
			d.Class, d.Reason, d.ResolveErr = ClassCandidate, ReasonResolveFailed, err
			return d
		}
		var cut []netip.Addr
		if len(res.Addrs) > maxResolvedAddrsPerHit {
			res.Addrs, cut = res.Addrs[:maxResolvedAddrsPerHit], res.Addrs[maxResolvedAddrsPerHit:]
		}
		cnames = res.CNAMEs
		for _, a := range res.Addrs {
			d.Addrs = appendUnique(d.Addrs, normAddr(a))
		}
		d.CutV4, d.CutV6 = countCut(d.Addrs, cut)
	}
	d.Class = g.scope.Classify(h, cnames, d.Addrs)
	switch {
	case d.Class == ClassExcluded:
		d.Reason = ReasonExcluded
	case slices.ContainsFunc(d.Addrs, isForbiddenAddr):
		// Never dial loopback, link-local (169.254.169.254), multicast and
		// the like, even if some configuration made them look owned.
		d.Class, d.Reason = ClassCandidate, ReasonControlPlane
	case d.Class != ClassOwned:
		d.Reason = ReasonOutOfScope
	default:
		d.Allowed = true
		d.Checked = d.Addrs[0]
	}
	return d
}

// CheckRedirect re-checks one redirect hop (ADR 4.3: "each redirect hop is
// classified again; a hop to a non-owned target ends the fetch"). base is the
// URL that returned the redirect and location its Location header. The hop is
// refused if it is not http(s), has no host, or Check does not allow it; the
// caller then stops and logs "skipped: left scope".
func (g *Guard) CheckRedirect(ctx context.Context, base *url.URL, location string) (Decision, *url.URL) {
	u, err := url.Parse(strings.TrimSpace(location))
	if err != nil {
		return Decision{Host: location, Class: ClassCandidate, Reason: ReasonInvalidTarget}, nil
	}
	if base != nil {
		u = base.ResolveReference(u)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return Decision{Host: u.Host, Class: ClassCandidate, Reason: reasonUnsupportedHop}, nil
	}
	// userinfo (https://user:pw@host/) would make net/http send an
	// Authorization header: an authentication attempt, which is forbidden.
	if u.User != nil {
		return Decision{Host: u.Hostname(), Class: ClassCandidate, Reason: ReasonInvalidTarget}, nil
	}
	if u.Hostname() == "" {
		return Decision{Host: location, Class: ClassCandidate, Reason: ReasonInvalidTarget}, nil
	}
	d := g.Check(ctx, u.Hostname())
	if !d.Allowed {
		return d, nil
	}
	return d, u
}

// isForbiddenAddr reports whether a, or an IPv4 address embedded in it (ipembed.Forms),
// is a never-dial control-plane address: an owned IPv6 translation prefix must not carry a
// probe to loopback or 169.254.169.254.
func isForbiddenAddr(a netip.Addr) bool {
	for _, f := range ipembed.Forms(normAddr(a)) {
		if f.IsUnspecified() || f.IsLoopback() || f.IsLinkLocalUnicast() || f.IsMulticast() ||
			slices.ContainsFunc(forbiddenRanges, func(p netip.Prefix) bool { return p.Contains(f) }) {
			return true
		}
	}
	return false
}

// ErrOutOfScope is a convenience error for callers that prefer errors to
// inspecting a Decision.
var ErrOutOfScope = errors.New("asm: target out of scope")

// Err returns nil when the decision allows the action, otherwise an error
// wrapping ErrOutOfScope whose message is the machine reason.
func (d Decision) Err() error {
	if d.Allowed {
		return nil
	}
	return &DenyError{Reason: d.Reason, Host: d.Host}
}

// DenyError carries the machine reason of a refused action.
type DenyError struct{ Reason, Host string }

func (e *DenyError) Error() string { return e.Reason + ": " + e.Host }

// Is lets errors.Is(err, ErrOutOfScope) match any DenyError.
func (e *DenyError) Is(target error) bool { return target == ErrOutOfScope }

// countCut counts, per family, the distinct valid addresses of cut that are not in kept: what the resolution returned
// past the cut that the decision does not hold.
func countCut(kept, cut []netip.Addr) (v4, v6 int) {
	seen := map[netip.Addr]bool{}
	for _, a := range kept {
		seen[a] = true
	}
	for _, a := range cut {
		a = normAddr(a)
		if !a.IsValid() || seen[a] {
			continue
		}
		seen[a] = true
		if a.Is4() {
			v4++
		} else {
			v6++
		}
	}
	return v4, v6
}
