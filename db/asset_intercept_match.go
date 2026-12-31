package db

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/idna"

	"github.com/mkilijanek/artex/ipembed"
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
func matchOne(r AssetInterceptRule, domains, ips, urls []string) (string, bool) {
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
		lp := strings.ToLower(p)
		for _, ip := range ips {
			if ip != "" && strings.Contains(strings.ToLower(ip), lp) {
				return ip, true
			}
		}
		// An expanded / upper-case IPv6 pattern names the same address prefix only when
		// it parses; compare it in canonical form too.
		if pa, err := netip.ParseAddr(p); err == nil {
			cp := pa.WithZone("").Unmap().String()
			for _, ip := range ips {
				if ip != "" && strings.Contains(ip, cp) {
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

// gateCandidatesEmbed canonicalises the gate's candidates the way egress judges and dials a
// host (CanonicalEgressHost): IDNA to ASCII, lower case, trailing dots stripped, IP
// spellings in netip form, a name that is an IPv4 literal to getaddrinfo moved to the
// IPs. A URL is reduced to scheme://canonical-host[:port]/path... and its host added to
// the domain or IP candidates. bad lists the hosts that cannot be canonicalised.
// embed lists the IPv4 addresses embedded in an
// IPv6 candidate (ipembed.Forms: NAT64, 6to4, Teredo, ISATAP, IPv4-compatible). Embedded
// forms are matched against block rules only: an extra form makes a block check
// stricter, but must never satisfy an allow rule.
//
// IP fields are canonicalised as egress canonicalises a host (CanonicalEgressHost):
// besides netip forms that covers the legacy IPv4 spellings getaddrinfo accepts
// (inet_aton: "127.1", "2130706433", "0x7f.1", "0177.0.0.1"). A value in an IP field
// that is still not an address is reported in bad and badIP (fail closed).
func gateCandidatesEmbed(domains, ips, urls []string) (cd, ci, cu, embed, bad, badIP []string) {
	seen := map[string]bool{}
	add := func(dst *[]string, kind, v string) {
		if v == "" || seen[kind+"\x00"+v] {
			return
		}
		seen[kind+"\x00"+v] = true
		*dst = append(*dst, v)
	}
	addIP := func(a netip.Addr) {
		a = a.WithZone("").Unmap()
		add(&ci, "i", a.String())
		for _, f := range ipembed.Forms(a)[1:] {
			if !seen["i\x00"+f.String()] {
				add(&embed, "e", f.String())
			}
		}
	}
	host := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		c, ok := CanonicalEgressHost(h)
		if !ok {
			bad = append(bad, h)
			add(&cd, "d", c)
			return
		}
		if a, err := netip.ParseAddr(c); err == nil {
			addIP(a)
			return
		}
		add(&cd, "d", c)
	}
	for _, d := range domains {
		host(d)
	}
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		if c, ok := CanonicalEgressHost(ip); ok {
			if a, err := netip.ParseAddr(c); err == nil {
				addIP(a)
				continue
			}
		}
		bad = append(bad, ip)
		badIP = append(badIP, ip)
		add(&ci, "i", strings.ToLower(ip))
	}
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		add(&cu, "u", u)
		if c := canonicalGateURL(u); c != "" {
			add(&cu, "u", c)
		}
		// The host is read the way a browser or a WHATWG parser reads it, not only the
		// way net/url does: no scheme means http, "\\" ends the authority like "/", and
		// percent-escapes in the host are decoded ("whitehouse%2Egov"). A URL with no
		// host that can be read is refused while rules are enabled (fail closed).
		scheme, h, port, rest, ok := gateURLParts(u)
		if !ok {
			bad = append(bad, u)
			continue
		}
		host(h)
		if c, cok := CanonicalEgressHost(h); cok {
			if a, err := netip.ParseAddr(c); err == nil && a.Is6() {
				c = "[" + c + "]"
			}
			if port != "" {
				c += ":" + port
			}
			add(&cu, "u", scheme+"://"+c+rest)
		}
	}
	return cd, ci, cu, embed, bad, badIP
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
// host, IDNA to ASCII); "" when the URL or its host cannot be canonicalised.
func canonicalGateURL(raw string) string {
	pu, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || pu.Host == "" {
		return ""
	}
	c, ok := CanonicalEgressHost(pu.Hostname())
	if !ok {
		return ""
	}
	if a, err := netip.ParseAddr(c); err == nil && a.Is6() {
		c = "[" + c + "]"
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
func MatchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	cd, ci, cu, embed, _, _ := gateCandidatesEmbed(domains, ips, urls)
	return matchCanonical(rules, cd, append(ci, embed...), cu)
}

func matchCanonical(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if v, ok := matchOne(r, domains, ips, urls); ok {
			return r, v, true
		}
	}
	return AssetInterceptRule{}, "", false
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
	cd, ci, cu, embed, bad, badIP := gateCandidatesEmbed(domains, ips, urls)
	if rule, _, ok := matchCanonical(blockRules, cd, append(append([]string(nil), ci...), embed...), cu); ok {
		return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
	}
	// A host egress could not canonicalise cannot be judged against the rules: with any
	// rule enabled it is refused (fail closed), never waved through.
	if len(bad) > 0 && (hasEnabledRule(blockRules) || hasEnabledRule(allowRules)) {
		if len(badIP) > 0 {
			// Same guidance as ValidateAssetIP, so the agent can fix the item.
			return AssetGateDecision{Allowed: false, Reason: fmt.Sprintf("%v (the task's interception rules cannot be applied to it)", ValidateAssetIP(badIP[0]))}
		}
		return AssetGateDecision{Allowed: false, Reason: fmt.Sprintf("Host or address %q cannot be canonicalised, so the task's interception rules cannot be applied", bad[0])}
	}
	if hasEnabledRule(allowRules) {
		if _, _, ok := matchCanonical(allowRules, cd, ci, cu); !ok {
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
