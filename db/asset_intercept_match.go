package db

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/idna"

	"github.com/mkilijanek/artex/ipembed"
	"github.com/mkilijanek/artex/sandbox/ipmatch"
)

// Matching/enforcement layer for asset interception rules. asset_intercept.go only
// stores rules; this file matches a target asset's domain/IP/URL candidates against
// the enabled rules. Called by agent tools (add_intent, insert_assets) before
// dispatching an intent / inserting assets; a hit means rejection.

// AssetInterceptKindLabel returns the human-readable label for kind, used in
// explanatory messages to the agent.
func AssetInterceptKindLabel(kind string) string {
	switch kind {
	case "exact_domain":
		return "Domain (exact)"
	case "exact_ip":
		return "IP (exact)"
	case "exact_url":
		return "URL (exact)"
	case "fuzzy_domain":
		return "Domain (fuzzy)"
	case "fuzzy_ip":
		return "IP (fuzzy)"
	case "fuzzy_url":
		return "URL (fuzzy)"
	case "cidr":
		return "CIDR range"
	}
	return kind
}

// Reason returns a readable hit reason, e.g.: Matched asset interception rule [Domain (fuzzy): .gov.cn] (note).
func (r AssetInterceptRule) Reason() string {
	s := fmt.Sprintf("Matched asset interception rule [%s: %s]", AssetInterceptKindLabel(r.Kind), r.Pattern)
	if note := strings.TrimSpace(r.Note); note != "" {
		s += " (" + note + ")"
	}
	return s
}

// matchOne checks whether a single enabled rule matches the given domain/IP/URL
// candidates, and returns the concrete matched value. The candidates are already
// canonical (gateCandidates); the rule's pattern is canonicalised here the same way, so
// any spelling of a rule matches any spelling of its target (#842, GHSA-3vq4).
// block is true for a block rule, which is handed every reading of an address
// (gateCandidates.ipsAll) and tests them all; an allow rule (block false) is handed
// the address in its own reading only (ipsOwn), so no alternative spelling widens it.
func matchOne(r AssetInterceptRule, domains, ips, urls []string, block bool) (string, bool) {
	p := strings.TrimSpace(r.Pattern)
	if p == "" {
		return "", false
	}
	switch r.Kind {
	case "exact_domain":
		cp, ok := CanonicalEgressHost(p)
		if !ok {
			cp = strings.ToLower(strings.TrimRight(p, "."))
		}
		for _, d := range domains {
			if d == cp {
				return d, true
			}
		}
	case "exact_ip":
		pa, err := netip.ParseAddr(p)
		if err != nil {
			return "", false
		}
		pa = pa.WithZone("").Unmap()
		for _, ip := range ips {
			if a, err := netip.ParseAddr(ip); err == nil && a == pa {
				return ip, true
			}
		}
	case "exact_url":
		cp := canonicalGateURL(p)
		for _, u := range urls {
			if u == p || u == cp {
				return u, true
			}
		}
	case "fuzzy_domain":
		for _, lp := range fuzzyHostPatterns(p) {
			for _, d := range domains {
				if d != "" && strings.Contains(d, lp) {
					return d, true
				}
			}
		}
	case "fuzzy_ip":
		// Parsed addresses, not substrings (GHSA-5m26): "::1" is every spelling of ::1
		// and not 2001:db8::1. A block rule also tests every reading a resolver or
		// tool may give the text (inet_aton forms) and every embedded IPv4 form;
		// an allow rule only the address itself.
		f, ok := ipmatch.ParseFuzzy(p)
		if !ok {
			return "", false
		}
		for _, ip := range ips {
			for _, a := range candidateAddrs(ip, block) {
				if f.Match(a) {
					return ip, true
				}
			}
		}
	case "fuzzy_url":
		for _, lp := range fuzzyHostPatterns(p) {
			for _, u := range urls {
				if u != "" && strings.Contains(strings.ToLower(u), lp) {
					return u, true
				}
			}
		}
	case "cidr":
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			return "", false
		}
		pfx = pfx.Masked()
		for _, ip := range ips {
			if a, err := netip.ParseAddr(ip); err == nil && pfx.Contains(a.Unmap()) {
				return ip, true
			}
			// A v4-mapped rule prefix covers the unmapped address too.
			if a, err := netip.ParseAddr(ip); err == nil && pfx.Addr().Is4In6() && a.Unmap().Is4() {
				if pfx.Contains(netip.AddrFrom16(a.Unmap().As16())) {
					return ip, true
				}
			}
		}
	}
	return "", false
}

// fuzzyHostPatterns returns the forms a fuzzy domain/url pattern is matched in: lower
// case, and with the IDNA mapping applied (a fullwidth or ideographic full stop, fullwidth
// letters), so a pattern typed in either spelling hits canonical candidates.
func fuzzyHostPatterns(p string) []string {
	out := []string{strings.ToLower(p)}
	if !isASCII(p) {
		if m, err := idnaMapOnly(p); err == nil && m != "" && m != out[0] {
			out = append(out, m)
		}
	}
	return out
}

// idnaMapOnly applies the IDNA lookup mapping to a pattern fragment (it may start with a
// dot or be a single label) and lower-cases it.
func idnaMapOnly(p string) (string, error) {
	m, err := idna.Lookup.ToASCII(p)
	if err != nil {
		return "", err
	}
	return strings.ToLower(m), nil
}

// gateCands is the gate's candidate set after canonicalisation.
//
// Every address is judged the way egress judges and dials a host (CanonicalEgressHost).
// The two sides see different things:
//
//   - block rules (domains, ipsAll, urlsAll): everything, in every reading: an address's
//     own parse, its inet_aton reading ("127.1", "2130706433", "0x7f.1", "0177.0.0.1":
//     what a resolver dials), every IPv4 embedded in an IPv6 form (ipembed.Forms) and
//     each URL both as written and rewritten. An extra reading only makes a block check
//     stricter.
//   - allow rules (dests): the destinations that are dialled, each judged on its own.
//     A URL contributes its host and nothing from its userinfo, path or query; an IP or
//     domain field is its own destination unless it is the host of the asset's URL.
//     An address counts in its own reading only, and never in an embedded form.
//
// The lists that refuse the set:
//
//   - malformed: a candidate with a control character or a URL whose host cannot be
//     read unambiguously. Refused while any rule is enabled, before rule matching.
//   - bad (and, for an unreadable IP field, badIP): a host or IP field egress cannot
//     read, reads differently from a decimal reader ("010.0.0.1"), or an unspecified
//     address (it dials the local host). Refused while any rule is enabled.
//   - noOwn: an address written so that it has no own reading ("10.1", "0x0a.0.0.1").
//     Refused while an allow rule is enabled.
type gateCands struct {
	domains, ipsAll, urlsAll     []string
	bad, badIP, noOwn, malformed []string
	dests                        []gateDest
}

// gateDest is one destination an allow rule must cover: a host name or an address in
// canonical form, and the URL that dials it, if any.
type gateDest struct {
	host string
	isIP bool
	url  *gateURL
}

func addrStrings(as []netip.Addr) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.WithZone("").Unmap().String())
	}
	return out
}

func gateCandidates(domains, ips, urls []string) gateCands {
	var g gateCands
	seen := map[string]bool{}
	add := func(dst *[]string, kind, v string) {
		if v == "" || seen[kind+"\x00"+v] {
			return
		}
		seen[kind+"\x00"+v] = true
		*dst = append(*dst, v)
	}
	addIPs := func(h string) bool {
		all := candidateAddrs(h, true)
		if len(all) == 0 {
			return false
		}
		for _, s := range addrStrings(all) {
			add(&g.ipsAll, "ia", s)
		}
		switch lit := literalText(h); {
		case twoReadings(lit), unspecified(lit):
			g.bad = append(g.bad, h)
		case len(ownAddrs(lit)) == 0:
			g.noOwn = append(g.noOwn, h)
		}
		return true
	}
	host := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		c, ok := CanonicalEgressHost(h)
		if !ok {
			g.bad = append(g.bad, h)
			add(&g.domains, "d", c)
			return
		}
		if addIPs(h) {
			return
		}
		add(&g.domains, "d", c)
	}
	// clean trims a candidate and records one that carries a control character.
	clean := func(v string) string {
		v = strings.TrimSpace(v)
		if hasControl(v) {
			g.malformed = append(g.malformed, v)
		}
		return v
	}
	// dest records a destination once. A field that names the host of a URL is that
	// URL's destination, not another one.
	dialled := map[string]bool{}
	dest := func(h string, u *gateURL) {
		name, isIP := destHost(h)
		if name == "" || (u == nil && dialled[name]) {
			return
		}
		dialled[name] = true
		g.dests = append(g.dests, gateDest{host: name, isIP: isIP, url: u})
	}
	for _, u := range urls {
		u = clean(u)
		if u == "" {
			continue
		}
		add(&g.urlsAll, "ua", u)
		// The host is read strictly: a URL that two parsers could read as different
		// hosts, or that has no host, is malformed (fail closed).
		pu, ok := parseGateURL(u)
		if !ok {
			g.malformed = append(g.malformed, u)
			continue
		}
		add(&g.urlsAll, "ua", canonicalGateURL(u))
		host(pu.host)
		if c, cok := gateURLHost(pu.host); cok {
			if pu.port != "" {
				c += ":" + pu.port
			}
			add(&g.urlsAll, "ua", pu.scheme+"://"+c+pu.rest)
		}
		dest(pu.host, &pu)
	}
	for _, d := range domains {
		d = clean(d)
		host(d)
		dest(d, nil)
	}
	for _, ip := range ips {
		ip = clean(ip)
		if ip == "" {
			continue
		}
		if !addIPs(ip) {
			g.bad = append(g.bad, ip)
			g.badIP = append(g.badIP, ip)
			continue
		}
		dest(ip, nil)
	}
	return g
}

// destHost is the canonical form of a destination's host: a name as egress resolves it,
// or an address in its own reading. "" when there is none (the host is then listed in
// bad or noOwn).
func destHost(h string) (name string, isIP bool) {
	h = strings.TrimSpace(h)
	if h == "" {
		return "", false
	}
	if len(candidateAddrs(h, true)) > 0 {
		if a := ownAddrs(h); len(a) > 0 {
			return a[0].WithZone("").Unmap().String(), true
		}
		return "", false
	}
	c, ok := CanonicalEgressHost(h)
	if !ok {
		return "", false
	}
	return c, false
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || r == '\ufeff' })
}

// unspecified reports whether a reading of the address literal s is "::" or in
// 0.0.0.0/8: dialling it reaches the local host, whatever the rules name.
func unspecified(s string) bool {
	var readings []netip.Addr
	if a, ok := ipmatch.ParseAddrLoose(s); ok {
		readings = append(readings, a)
	}
	if c, ok := CanonicalEgressHost(s); ok {
		if a, err := netip.ParseAddr(c); err == nil {
			readings = append(readings, a)
		}
	}
	return slices.ContainsFunc(readings, func(a netip.Addr) bool {
		a = a.WithZone("").Unmap()
		return a.IsUnspecified() || (a.Is4() && a.As4()[0] == 0)
	})
}

// literalText is an address literal as the readers see it: IDNA-mapped, without
// brackets and trailing dots.
func literalText(h string) string {
	h = strings.TrimSpace(h)
	if !isASCII(h) {
		if m, err := idnaMapOnly(h); err == nil {
			h = m
		}
	}
	return strings.TrimRight(strings.Trim(h, "[]"), ".")
}

// twoReadings reports whether a decimal reader and egress (inet_aton) both read s as
// an address, and as different ones: "010.0.0.1" is 10.0.0.1 and 8.0.0.1.
func twoReadings(s string) bool {
	loose, ok := ipmatch.ParseAddrLoose(s)
	if !ok {
		return false
	}
	c, ok := CanonicalEgressHost(s)
	if !ok {
		return true
	}
	a, err := netip.ParseAddr(c)
	return err != nil || a.WithZone("").Unmap() != loose
}

// ownAddrs is the reading an allow rule may be matched against: the address as written
// (literalText, then ipmatch.ParseAddrLoose), and only when egress dials the same
// address. A spelling the two readings disagree on ("010.0.0.1" is 10.0.0.1 to
// ParseAddrLoose's decimal reading and 8.0.0.1 to getaddrinfo's octal one) has no own
// reading: no allow rule matches it, while block rules test both readings
// (candidateAddrs).
func ownAddrs(s string) []netip.Addr {
	lit := literalText(s)
	own := candidateAddrs(lit, false)
	if len(own) == 0 {
		return nil
	}
	c, ok := CanonicalEgressHost(lit)
	if !ok {
		return nil
	}
	if ca, err := netip.ParseAddr(c); err != nil || ca.WithZone("").Unmap() != own[0] {
		return nil
	}
	return own
}

// gateURLHost returns the host of a URL as it is written into a canonical URL block
// candidate (CanonicalEgressHost, inet_aton included), IPv6 in brackets.
func gateURLHost(h string) (string, bool) {
	c, ok := CanonicalEgressHost(h)
	if !ok {
		return "", false
	}
	return bracketV6(c), true
}

func bracketV6(h string) string {
	if a, err := netip.ParseAddr(h); err == nil && a.Is6() {
		return "[" + h + "]"
	}
	return h
}

// gateURL is a URL candidate split into its parts. host is percent-decoded and without
// brackets; rest is the path, query and fragment with "\" read as "/".
type gateURL struct {
	scheme, host, port, rest string
	schemeless               bool
}

var (
	gateURLSchemeRE = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*)://`)
	// gateURLSpecialRE matches a scheme whose URLs always have an authority: a WHATWG
	// parser reads "http:10.0.0.1" as a host, curl does not.
	gateURLSpecialRE = regexp.MustCompile(`^(?i)(https?|wss?|ftp|file):`)
)

// parseGateURL splits a URL candidate ("http" when it has no scheme). ok is false when
// no host can be read, or when parsers could read different hosts.
func parseGateURL(raw string) (p gateURL, ok bool) {
	s := strings.TrimSpace(raw)
	if hasControl(s) {
		return p, false
	}
	p.scheme = "http"
	switch m := gateURLSchemeRE.FindStringSubmatch(s); {
	case m != nil:
		p.scheme = strings.ToLower(m[1])
		s = s[len(m[0]):]
	case gateURLSpecialRE.MatchString(s):
		return p, false
	default:
		p.schemeless = true
		s = strings.TrimPrefix(s, "//")
	}
	if s == "" || s[0] == '/' || s[0] == '\\' {
		return p, false
	}
	// WHATWG parsers end the authority at "\", curl does not: with "@" behind it the
	// two name different hosts.
	slashAuth := s
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		slashAuth = s[:i]
	}
	if strings.ContainsRune(slashAuth, '\\') && strings.ContainsRune(slashAuth, '@') {
		return p, false
	}
	end := strings.IndexAny(s, "/\\?#")
	if end < 0 {
		end = len(s)
	}
	auth := s[:end]
	p.rest = strings.ReplaceAll(s[end:], "\\", "/")
	if strings.Count(auth, "@") > 1 {
		return p, false
	}
	auth = auth[strings.IndexByte(auth, '@')+1:]
	var host string
	bracketed := strings.HasPrefix(auth, "[")
	if bracketed {
		rb := strings.IndexByte(auth, ']')
		if rb < 0 {
			return p, false
		}
		host = auth[1:rb]
		if after := auth[rb+1:]; after != "" {
			if after[0] != ':' {
				return p, false
			}
			p.port = after[1:]
		}
	} else {
		host, p.port, _ = strings.Cut(auth, ":")
	}
	if p.port != "" {
		if _, err := strconv.ParseUint(p.port, 10, 16); err != nil {
			return p, false
		}
	}
	dec, err := url.PathUnescape(host)
	if err != nil || strings.TrimSpace(dec) == "" || hasControl(dec) {
		return p, false
	}
	if bracketed {
		if _, err := netip.ParseAddr(dec); err != nil {
			return p, false
		}
	} else if strings.ContainsAny(dec, "/\\?#@[]:% ") {
		return p, false
	}
	p.host = dec
	return p, true
}

// origin is "scheme://host[:port]/" for a destination's canonical host.
func (p *gateURL) origin(host string) string {
	o := p.scheme + "://" + bracketV6(host)
	if p.port != "" {
		o += ":" + p.port
	}
	return o + "/"
}

// path is the rest of the URL without its leading "/".
func (p *gateURL) path() string { return strings.TrimPrefix(p.rest, "/") }

// allowMatches reports whether one allow rule covers the destination. Domain and IP
// rules see the dialled host alone. A URL rule must name that host: its userinfo is
// ignored, and its path can only narrow the rule, never satisfy it.
func allowMatches(r AssetInterceptRule, d gateDest) bool {
	switch r.Kind {
	case "exact_url", "fuzzy_url":
		if d.url == nil {
			return false
		}
		p := strings.TrimSpace(r.Pattern)
		if p == "" {
			return false
		}
		if r.Kind == "exact_url" {
			rule, ok := parseGateURL(p)
			if !ok || (rule.schemeless && !d.url.schemeless) {
				return false
			}
			name, _ := destHost(rule.host)
			return name != "" && rule.origin(name) == d.url.origin(d.host) && rule.path() == d.url.path()
		}
		origin := strings.ToLower(d.url.origin(d.host))
		for _, lp := range fuzzyHostPatterns(p) {
			start := 0
			if i := strings.Index(lp, "://"); i >= 0 {
				start = i + len("://")
			}
			slash := strings.IndexByte(lp[start:], '/')
			if slash < 0 {
				// Substring of the scheme, host and port.
				if strings.Contains(strings.TrimSuffix(origin, "/"), lp) {
					return true
				}
				continue
			}
			// "host/path": the host part must end the origin, the path part must start
			// the URL's path. A pattern without a host ("/admin") never allows.
			head, tail := lp[:start+slash+1], lp[start+slash+1:]
			if slash > 0 && strings.HasSuffix(origin, head) && strings.HasPrefix(strings.ToLower(d.url.path()), tail) {
				return true
			}
		}
		return false
	}
	var domains, ips []string
	if d.isIP {
		ips = []string{d.host}
	} else {
		domains = []string{d.host}
	}
	_, ok := matchOne(r, domains, ips, nil, false)
	return ok
}

// canonicalGateURL rewrites a URL's host to its canonical form (lower-case scheme and
// host, IDNA to ASCII); "" when the URL or its host cannot be canonicalised.
func canonicalGateURL(raw string) string {
	pu, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || pu.Host == "" {
		return ""
	}
	c, ok := gateURLHost(pu.Hostname())
	if !ok {
		return ""
	}
	if port := pu.Port(); port != "" {
		c += ":" + port
	}
	pu.Host = c
	pu.Scheme = strings.ToLower(pu.Scheme)
	return pu.String()
}

// MatchAssetInterceptRules returns the first enabled rule matching the given
// domain/IP/URL candidates, plus the concrete matched value.
// The gate itself is EvaluateAssetGate; this is its block half alone.
// The rules are block rules: every reading of an address is tested.
func MatchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	g := gateCandidates(domains, ips, urls)
	return matchBlockRules(rules, g.domains, g.ipsAll, g.urlsAll)
}

// matchBlockRules matches canonical candidates against block rules.
func matchBlockRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if v, ok := matchOne(r, domains, ips, urls, true); ok {
			return r, v, true
		}
	}
	return AssetInterceptRule{}, "", false
}

// notAllowed returns the first destination no enabled allow rule covers. ok is false
// when there is one, or when the set has no destination at all.
func notAllowed(rules []AssetInterceptRule, dests []gateDest) (string, bool) {
	if len(dests) == 0 {
		return "", false
	}
	for _, d := range dests {
		if !slices.ContainsFunc(rules, func(r AssetInterceptRule) bool { return r.Enabled && allowMatches(r, d) }) {
			return d.host, false
		}
	}
	return "", true
}

// candidateAddrs returns the addresses an IP candidate as written may stand for:
// its loose parse (brackets, zone, v4-mapped, decimal leading zeros) and, for a
// block check, its inet_aton reading (octal/hex/short forms, what a resolver
// dials) and every embedded IPv4 form.
func candidateAddrs(s string, block bool) []netip.Addr {
	var out []netip.Addr
	if a, ok := ipmatch.ParseAddrLoose(s); ok {
		out = append(out, a)
	}
	if !block {
		return out
	}
	if c, ok := CanonicalEgressHost(strings.Trim(strings.TrimSpace(s), "[]")); ok {
		if a, err := netip.ParseAddr(c); err == nil && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	var forms []netip.Addr
	for _, a := range out {
		forms = append(forms, ipembed.Forms(a)...)
	}
	return forms
}

// interceptCandidates extracts a persisted asset's domain/IP/URL candidates for
// interception matching. A URL's host is split out and classified, so service
// assets that only carry a URL can still be hit by domain/IP rules.
func (a *Asset) interceptCandidates() (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	add(&domains, a.Domain)
	add(&domains, a.RootDomain)
	for _, d := range a.BoundDomains {
		add(&domains, d)
	}
	add(&ips, a.IP)
	add(&urls, a.URL)
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil {
			if h := u.Hostname(); h != "" {
				if net.ParseIP(h) != nil {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

// dialDomains is domains without the asset's root_domain, which is attribution metadata
// and not a destination of its own. An asset with nothing else to dial keeps it.
func (a *Asset) dialDomains(domains []string) []string {
	root := strings.TrimSpace(a.RootDomain)
	if root == "" || (a.Domain == "" && a.URL == "" && a.IP == "" && len(a.BoundDomains) == 0) {
		return domains
	}
	return slices.DeleteFunc(slices.Clone(domains), func(d string) bool {
		return d == root && d != strings.TrimSpace(a.Domain) && !slices.Contains(a.BoundDomains, d)
	})
}

// InterceptLabel returns a short identifier for the asset, used in explanatory
// messages to the agent.
func (a *Asset) InterceptLabel() string {
	var target string
	switch {
	case a.Domain != "":
		target = a.Domain
	case a.URL != "":
		target = a.URL
	case a.IP != "":
		target = a.IP
	default:
		target = fmt.Sprintf("#%d", a.ID)
	}
	return fmt.Sprintf("Asset #%d[%s] %s", a.ID, a.Type, target)
}

// hasEnabledRule reports whether the rule set contains any enabled rule.
func hasEnabledRule(rules []AssetInterceptRule) bool {
	for _, r := range rules {
		if r.Enabled {
			return true
		}
	}
	return false
}

// AssetGateDecision is the result of the "intercept first, then allow" gate over
// a set of candidate strings.
type AssetGateDecision struct {
	Allowed bool
	Reason  string // rejection reason (without the asset identifier); empty when Allowed=true
}

// EvaluateAssetGate performs the task-level gate decision:
//  1. Any enabled blockRules hit → reject (interception reason).
//  2. Otherwise, if allowRules has enabled entries and none match → reject (outside the allowed scope).
//  3. Otherwise allow.
//
// When allowRules is empty / has no enabled entries, the allow gate is inert
// (i.e. no whitelist, everything is allowed), so that "no allow rules
// configured" does not block every asset.
func EvaluateAssetGate(blockRules, allowRules []AssetInterceptRule, domains, ips, urls []string) AssetGateDecision {
	g := gateCandidates(domains, ips, urls)
	if len(g.malformed) > 0 && (hasEnabledRule(blockRules) || hasEnabledRule(allowRules)) {
		return AssetGateDecision{Allowed: false, Reason: fmt.Sprintf("%q is malformed (control character, or no unambiguous host), so the task's interception rules cannot be applied; write a URL as scheme://host/path", g.malformed[0])}
	}
	if rule, _, ok := matchBlockRules(blockRules, g.domains, g.ipsAll, g.urlsAll); ok {
		return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
	}
	// A host egress could not canonicalise cannot be judged against the rules: with any
	// rule enabled it is refused (fail closed), never waved through.
	if len(g.bad) > 0 && (hasEnabledRule(blockRules) || hasEnabledRule(allowRules)) {
		if len(g.badIP) > 0 {
			// Same guidance as ValidateAssetIP, so the agent can fix the item.
			return AssetGateDecision{Allowed: false, Reason: fmt.Sprintf("%v (the task's interception rules cannot be applied to it)", ValidateAssetIP(g.badIP[0]))}
		}
		return AssetGateDecision{Allowed: false, Reason: fmt.Sprintf("Host or address %q cannot be canonicalised, so the task's interception rules cannot be applied", g.bad[0])}
	}
	if hasEnabledRule(allowRules) {
		if len(g.noOwn) > 0 {
			return AssetGateDecision{Allowed: false, Reason: fmt.Sprintf("Address %q is not in canonical form, so the task's allow rules cannot be applied; write it as dotted decimal (e.g. 10.0.0.1)", g.noOwn[0])}
		}
		if host, ok := notAllowed(allowRules, g.dests); !ok {
			reason := "Not in the task's allowed (whitelist) scope; testing is not permitted"
			if host != "" {
				reason = fmt.Sprintf("Not in the task's allowed (whitelist) scope: %q; testing is not permitted (every URL host, domain and IP of an asset must be allowed)", host)
			}
			return AssetGateDecision{Allowed: false, Reason: reason}
		}
	}
	return AssetGateDecision{Allowed: true}
}

// AssetInterceptHit describes an asset rejected by the gate (interception hit or
// outside the allowed scope).
type AssetInterceptHit struct {
	Asset  *Asset
	Reason string // readable reason
}

// Describe returns a readable explanation: asset info + reason.
func (h AssetInterceptHit) Describe() string {
	return fmt.Sprintf("%s → %s", h.Asset.InterceptLabel(), h.Reason)
}

// ListAssetInterceptRules is a pass-through of the *DB method of the same name,
// so callers that only hold an AssetStore (e.g. agent tools) can also read rules.
func (s *AssetStore) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	return s.db.ListAssetInterceptRules()
}

// CheckAssetsIntercept loads assets by id, runs the "intercept first, then allow"
// gate on each, and returns all rejected assets. Interception rules = global ∪
// task-level block; allow rules = task-level allow (this task only).
// Returns fast when there are no ids. Uses the global GetByIDs (not filtered by
// task scope) so interception is never weakened by scope.
func (s *AssetStore) CheckAssetsIntercept(taskID int64, ids []int64) ([]AssetInterceptHit, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	blockRules, err := s.db.ListAssetInterceptRules()
	if err != nil {
		return nil, err
	}
	var allowRules []AssetInterceptRule
	if taskID > 0 {
		tb, ta, err := s.TaskInterceptRulesSplit(taskID)
		if err != nil {
			return nil, err
		}
		blockRules = append(blockRules, tb...)
		allowRules = ta
	}
	// No interception rules and no enabled allow rules → nothing to decide, allow all.
	if len(blockRules) == 0 && !hasEnabledRule(allowRules) {
		return nil, nil
	}
	assets, err := s.GetByIDs(ids)
	if err != nil {
		return nil, err
	}
	var hits []AssetInterceptHit
	for _, a := range assets {
		domains, ips, urls := a.interceptCandidates()
		d := EvaluateAssetGate(blockRules, nil, domains, ips, urls)
		if d.Allowed {
			d = EvaluateAssetGate(nil, allowRules, a.dialDomains(domains), ips, urls)
		}
		if !d.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: d.Reason})
		}
	}
	return hits, nil
}
