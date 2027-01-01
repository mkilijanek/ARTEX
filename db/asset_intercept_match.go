package db

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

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
		cp := canonicalGateURL(p, false)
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
// Every address is judged the way egress judges and dials a host (CanonicalEgressHost),
// and the block and allow sides see different readings of it (#961 semantics):
//
//   - ipsAll (block rules): every reading of an address: its own parse, its
//     inet_aton reading ("127.1", "2130706433", "0x7f.1", "0177.0.0.1": what a resolver
//     dials) and every IPv4 embedded in an IPv6 form (ipembed.Forms: NAT64, 6to4,
//     Teredo, ISATAP, IPv4-compatible). An extra reading only makes a block check
//     stricter.
//   - ipsOwn (allow rules): the address in its own reading only (ipmatch.ParseAddrLoose),
//     so no alternative spelling, and no embedded form, can satisfy an allow rule.
//   - urlsAll / urlsOwn: the same split for URLs. A URL is reduced to
//     scheme://canonical-host[:port]/path...; in urlsOwn an IP-literal host is only
//     rewritten to its own reading, never to its inet_aton reading.
//
// domains are canonical host names. A host or IP field egress cannot read, or reads
// differently from a decimal reader ("010.0.0.1"), and a URL whose authority parsers
// disagree on, is listed in bad (and, for an unreadable IP field, in badIP): the gate
// refuses it while any rule is enabled (fail closed). An address written so that it
// has no own reading ("10.1", "0x0a.0.0.1") is listed in noOwn: the gate refuses the
// whole set while an allow rule is enabled, so no other candidate can carry it past.
// In urlsOwn the text of a URL as written is kept only when its host is a name: an
// address literal is judged by the address, never by its spelling.
type gateCands struct {
	domains, ipsAll, ipsOwn, urlsAll, urlsOwn []string
	bad, badIP, noOwn                         []string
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
		for _, s := range addrStrings(ownAddrs(h)) {
			add(&g.ipsOwn, "io", s)
		}
		switch lit := literalText(h); {
		case twoReadings(lit):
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
	for _, d := range domains {
		host(d)
	}
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		if !addIPs(ip) {
			g.bad = append(g.bad, ip)
			g.badIP = append(g.badIP, ip)
		}
	}
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		add(&g.urlsAll, "ua", u)
		add(&g.urlsAll, "ua", canonicalGateURL(u, false))
		add(&g.urlsOwn, "uo", canonicalGateURL(u, true))
		// The host is read the way a browser or a WHATWG parser reads it, not only the
		// way net/url does: no scheme means http, "\\" ends the authority like "/", and
		// percent-escapes in the host are decoded ("whitehouse%2Egov"). A URL with no
		// host that can be read is refused while rules are enabled (fail closed).
		scheme, h, port, rest, ok := gateURLParts(u)
		if !ok {
			g.bad = append(g.bad, u)
			continue
		}
		host(h)
		if len(candidateAddrs(h, true)) == 0 {
			add(&g.urlsOwn, "uo", u)
		}
		for _, own := range []bool{false, true} {
			if c, cok := gateURLHost(h, own); cok {
				if port != "" {
					c += ":" + port
				}
				if own {
					add(&g.urlsOwn, "uo", scheme+"://"+c+rest)
				} else {
					add(&g.urlsAll, "ua", scheme+"://"+c+rest)
				}
			}
		}
	}
	return g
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
// (ipmatch.ParseAddrLoose), and only when egress dials the same address. A spelling the
// two readings disagree on ("010.0.0.1" is 10.0.0.1 to ParseAddrLoose's decimal reading
// and 8.0.0.1 to getaddrinfo's octal one) has no own reading: no allow rule matches it,
// while block rules test both readings (candidateAddrs).
func ownAddrs(s string) []netip.Addr {
	own := candidateAddrs(s, false)
	if len(own) == 0 {
		return nil
	}
	c, ok := CanonicalEgressHost(strings.Trim(strings.TrimSpace(s), "[]"))
	if !ok {
		return nil
	}
	if ca, err := netip.ParseAddr(c); err != nil || ca.WithZone("").Unmap() != own[0] {
		return nil
	}
	return own
}

// gateURLHost returns the host of a URL as it is written into a canonical URL
// candidate, IPv6 in brackets. The all reading is CanonicalEgressHost (inet_aton
// included). The own reading keeps an address in its own parse; an IP-literal host
// that only has an inet_aton reading gets none (ok false), so it cannot stand for an
// allowed URL.
func gateURLHost(h string, own bool) (string, bool) {
	c, ok := CanonicalEgressHost(h)
	if !ok {
		return "", false
	}
	if own {
		if a := ownAddrs(h); len(a) > 0 {
			c = a[0].WithZone("").Unmap().String()
		} else if len(candidateAddrs(h, true)) > 0 {
			return "", false
		}
	}
	if a, err := netip.ParseAddr(c); err == nil && a.Is6() {
		c = "[" + c + "]"
	}
	return c, true
}

// gateURLSchemeRE matches a scheme and the slashes or backslashes after it ("http://",
// "HTTPS:\\\\", "http:/"): a WHATWG parser skips any run of them for a special scheme.
var gateURLSchemeRE = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*):[/\\]+`)

// gateURLParts splits a URL candidate into lower-case scheme ("http" when absent),
// percent-decoded host, port and the rest (path, query, fragment). ok is false when
// no host can be read.
func gateURLParts(raw string) (scheme, host, port, rest string, ok bool) {
	s := strings.TrimSpace(raw)
	scheme = "http"
	if m := gateURLSchemeRE.FindStringSubmatch(s); m != nil {
		scheme = strings.ToLower(m[1])
		s = s[len(m[0]):]
	} else {
		s = strings.TrimLeft(s, "/\\")
	}
	end := strings.IndexAny(s, "/\\?#")
	if end < 0 {
		end = len(s)
	}
	auth, rest := s[:end], strings.ReplaceAll(s[end:], "\\", "/")
	// WHATWG parsers end the authority at "\\", curl does not: with "@" behind it the
	// two name different hosts, so no host can be read.
	slashAuth := s
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		slashAuth = s[:i]
	}
	if strings.ContainsRune(slashAuth, '\\') && strings.ContainsRune(slashAuth, '@') {
		return "", "", "", "", false
	}
	if at := strings.LastIndexByte(auth, '@'); at >= 0 {
		auth = auth[at+1:]
	}
	if strings.HasPrefix(auth, "[") {
		rb := strings.IndexByte(auth, ']')
		if rb < 0 {
			return "", "", "", "", false
		}
		host, port = auth[1:rb], strings.TrimPrefix(auth[rb+1:], ":")
	} else if c := strings.LastIndexByte(auth, ':'); c >= 0 {
		host, port = auth[:c], auth[c+1:]
	} else {
		host = auth
	}
	dec, err := url.PathUnescape(host)
	if err != nil || strings.TrimSpace(dec) == "" {
		return "", "", "", "", false
	}
	return scheme, dec, port, rest, true
}

// canonicalGateURL rewrites a URL's host to its canonical form (lower-case scheme and
// host, IDNA to ASCII); "" when the URL or its host cannot be canonicalised. own
// selects the host reading, see gateURLHost.
func canonicalGateURL(raw string, own bool) string {
	pu, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || pu.Host == "" {
		return ""
	}
	c, ok := gateURLHost(pu.Hostname(), own)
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
// Used by insert_assets to match raw input (assetInputItem not yet persisted).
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

// matchAllowRules is matchBlockRules for allow rules: an address is compared in its
// own reading only (the caller passes ipsOwn / urlsOwn), so an alternative spelling
// cannot widen an allow rule.
func matchAllowRules(rules []AssetInterceptRule, domains, ips, urls []string) bool {
	for _, r := range rules {
		if r.Enabled {
			if _, ok := matchOne(r, domains, ips, urls, false); ok {
				return true
			}
		}
	}
	return false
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
		if !matchAllowRules(allowRules, g.domains, g.ipsOwn, g.urlsOwn) {
			return AssetGateDecision{Allowed: false, Reason: "Not in the task's allowed (whitelist) scope; testing is not permitted"}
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
		if d := EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: d.Reason})
		}
	}
	return hits, nil
}
