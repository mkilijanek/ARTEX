package sandbox

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/mkilijanek/artex/ipembed"
	"github.com/mkilijanek/artex/sandbox/ipmatch"
	"golang.org/x/net/idna"
)

// Operator block rules in the sandbox egress policy (GHSA-2356-2275-mcx4).
//
// A block rule travels in the scope CIDR list (ExecRequest.ScopeCIDRs,
// ARTEX_SCOPE_CIDRS) as DenyPrefix + kind + "=" + query-escaped pattern. The list
// passes through the runner unchanged, so a runner that predates this cannot drop a
// rule, and the scope fingerprints change with the rules. An egress proxy that
// predates this rejects the entry as an invalid CIDR and does not start: the worker
// then has no egress at all (fails closed).
const DenyPrefix = "!"

// Block-rule kinds the egress policy enforces.
var denyKinds = map[string]bool{"exact_domain": true, "fuzzy_domain": true, "exact_ip": true, "fuzzy_ip": true, "cidr": true}

type denyRule struct {
	kind   string
	host   string        // exact_domain / fuzzy_domain: canonical name
	raw    string        // fuzzy_domain: lower-case pattern as written (a pattern ending in a number)
	addr   netip.Addr    // exact_ip
	prefix netip.Prefix  // cidr
	fuzzy  ipmatch.Fuzzy // fuzzy_ip
}

// DenyRuleEntries returns the scope CIDR list entries that enforce one operator
// block rule of an intercept rule kind, or none when the rule cannot match a
// connection the proxy sees (a URL rule without a host, which WebFetch alone
// enforces, or a pattern that names nothing). A URL rule that names a host blocks
// that whole host: the proxy cannot see the path of an HTTPS request.
func DenyRuleEntries(kind, pattern string) []string {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return nil
	}
	switch kind {
	case "exact_url", "fuzzy_url":
		host, under := urlRuleHost(p)
		if host == "" {
			return nil
		}
		switch _, err := netip.ParseAddr(host); {
		case err == nil:
			kind = "exact_ip"
		case under:
			kind = "fuzzy_domain"
		default:
			kind = "exact_domain"
		}
		p = host
	case "domain_suffix":
		kind = "fuzzy_domain"
		p = strings.TrimPrefix(p, "*.")
	}
	if !denyKinds[kind] {
		return nil
	}
	e := DenyPrefix + kind + "=" + url.QueryEscape(p)
	if _, err := parseDenyEntry(e); err != nil {
		return nil // a malformed rule matches nothing in the WebFetch matcher either
	}
	return []string{e}
}

// urlRuleHost returns the host a URL rule names, as the WebFetch matcher reads it
// (db.egressRuleMatches): "scheme://host[:port]/..." names that host only; "host/path"
// and a bare host-like text name the host and its subdomains (under). "" for a
// path-only rule or text that is not a host.
func urlRuleHost(p string) (host string, under bool) {
	if strings.Contains(p, "://") {
		u, err := url.Parse(p)
		if err != nil {
			return "", false
		}
		return u.Hostname(), false
	}
	if strings.HasPrefix(p, "/") {
		return "", false
	}
	h := p
	if i := strings.Index(h, "/"); i >= 0 {
		h = h[:i]
	}
	if strings.ContainsAny(h, "=?&# ") || !strings.ContainsAny(h, ".:") {
		return "", false
	}
	if u, err := url.Parse("//" + h); err == nil && u.Hostname() != "" {
		return u.Hostname(), true
	}
	return "", false
}

func parseDenyEntry(e string) (denyRule, error) {
	body, ok := strings.CutPrefix(strings.TrimSpace(e), DenyPrefix)
	kind, esc, ok2 := strings.Cut(body, "=")
	if !ok || !ok2 || !denyKinds[kind] {
		return denyRule{}, fmt.Errorf("invalid block rule entry %q", e)
	}
	pat, err := url.QueryUnescape(esc)
	if err != nil || strings.TrimSpace(pat) == "" {
		return denyRule{}, fmt.Errorf("invalid block rule entry %q", e)
	}
	pat = strings.TrimSpace(pat)
	r := denyRule{kind: kind}
	switch kind {
	case "exact_domain":
		h, ok := canonicalHost(pat)
		if !ok {
			return denyRule{}, fmt.Errorf("block rule %q names no host", pat)
		}
		r.host = h
	case "fuzzy_domain":
		h, ok := canonicalHost(strings.TrimLeft(pat, "."))
		if !ok {
			return denyRule{}, fmt.Errorf("block rule %q names no host", pat)
		}
		r.host = h
		r.raw = strings.ToLower(strings.Trim(pat, "."))
	case "exact_ip":
		a, err := netip.ParseAddr(pat)
		if err != nil {
			return denyRule{}, fmt.Errorf("block rule %q: %w", pat, err)
		}
		r.addr = a.WithZone("").Unmap()
	case "cidr":
		pfx, err := netip.ParsePrefix(pat)
		if err != nil {
			return denyRule{}, fmt.Errorf("block rule %q: %w", pat, err)
		}
		if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
		}
		r.prefix = pfx.Masked()
	case "fuzzy_ip":
		f, ok := ipmatch.ParseFuzzy(pat)
		if !ok {
			return denyRule{}, fmt.Errorf("block rule %q names no address", pat)
		}
		r.fuzzy = f
	}
	return r, nil
}

// canonicalHost is the form block rules and hosts are compared in, as
// db.CanonicalEgressHost: trimmed, IDNA to ASCII when not plain ASCII, lower case,
// trailing dots dropped after the mapping. ok is false when the name cannot be mapped.
func canonicalHost(h string) (string, bool) {
	h = strings.TrimSpace(h)
	if !utf8.ValidString(h) {
		return "", false
	}
	if strings.IndexFunc(h, func(r rune) bool { return r >= utf8.RuneSelf }) >= 0 {
		ascii, err := idna.Lookup.ToASCII(h)
		if err != nil {
			return "", false
		}
		h = ascii
	}
	h = strings.TrimRight(strings.ToLower(h), ".")
	if h == "" {
		return "", false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.WithZone("").Unmap().String(), true
	}
	return h, true
}

// deniedName reports whether a host name is refused by a block rule. A name that
// cannot be canonicalised is refused.
func (p *EgressPolicy) deniedName(host string) error {
	h, ok := canonicalHost(host)
	if !ok {
		return fmt.Errorf("egress denied: host %q cannot be normalised", host)
	}
	for _, r := range p.deny {
		switch r.kind {
		case "exact_domain":
			if h == r.host {
				return blockedError(host)
			}
		case "fuzzy_domain":
			if h == r.host || strings.HasSuffix(h, "."+r.host) || (r.raw != r.host && (h == r.raw || strings.HasSuffix(h, "."+r.raw))) {
				return blockedError(host)
			}
		}
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return p.deniedAddr(a, host)
	}
	return nil
}

// blockedError is the refusal of a block rule. It names the destination as the caller gave it, never the address
// that matched: a name may resolve to an address the caller must not learn (the panel's database, #1017 C1).
func blockedError(asGiven string) error {
	return fmt.Errorf("egress denied: %q is blocked by a block rule; a scope or allow entry does not override it", asGiven)
}

// deniedAddr reports whether an address, in any embedded IPv4 form, is refused by a
// block rule. asGiven is the destination as the caller asked for it (blockedError).
func (p *EgressPolicy) deniedAddr(addr netip.Addr, asGiven string) error {
	for _, f := range ipembed.Forms(addr) {
		for _, r := range p.deny {
			hit := false
			switch r.kind {
			case "exact_ip":
				hit = f == r.addr
			case "cidr":
				hit = r.prefix.Contains(f)
			case "fuzzy_ip":
				hit = r.fuzzy.Match(f)
			}
			if hit {
				return blockedError(asGiven)
			}
		}
	}
	return nil
}

// refuseAddr is the check every destination address passes before the scope: the
// never-list, then the block rules.
func (p *EgressPolicy) refuseAddr(addr netip.Addr, asGiven string) error {
	if err := p.neverAddr(addr); err != nil {
		return err
	}
	return p.deniedAddr(addr, asGiven)
}

// deniedAddrs refuses a name any of whose answers a block rule names: the rule
// blocks the destination, whichever answer a client would pick.
func (p *EgressPolicy) deniedAddrs(addrs []netip.Addr, asGiven string) error {
	for _, a := range addrs {
		if err := p.deniedAddr(a, asGiven); err != nil {
			return err
		}
	}
	return nil
}

// refuseAny refuses a name whose answers include any never-listed or blocked address.
func (p *EgressPolicy) refuseAny(addrs []netip.Addr, asGiven string) error {
	for _, a := range addrs {
		if err := p.refuseAddr(a, asGiven); err != nil {
			return err
		}
	}
	return nil
}
