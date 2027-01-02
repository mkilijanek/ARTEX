package asm

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/mkilijanek/artex/ipembed"
	"gopkg.in/yaml.v3"
)

// Size caps for scope.yaml content (this package's own choice).
const (
	maxScopeBytes     = 1 << 20
	maxScopeListItems = 5000
	maxCustomPorts    = 1000
	maxSensitivePaths = 200
	maxPathLen        = 512
)

// Scope is the parsed, validated scope.yaml (ADR 0018 section 4.3). Build one
// with ParseScope; the zero value owns nothing.
type Scope struct {
	SeedDomains []string
	// SeedIPs are owned public addresses with no name pointing at them: a run lists each by its address (ADR 0022 C7) and
	// scans it, with no DNS coverage. Every one must be inside owned_cidrs and not excluded.
	SeedIPs        []netip.Addr
	OwnedCIDRs     []netip.Prefix
	OwnedASNs      []uint32
	Exclusions     Exclusions
	CustomPorts    []int
	Wordlist       []string
	SensitivePaths []string
	// APIDocPaths is the declared api_doc_paths list (#462), in order. nil means the key is absent and the default
	// applies; a non-nil empty list disables declared-metadata discovery. Read it through EffectiveAPIDocPaths.
	APIDocPaths []string
}

// Exclusions is the explicit exclusion list. Exclusions always win over
// ownership (ADR 4.3 step 1).
type Exclusions struct {
	Domains []string
	CIDRs   []netip.Prefix
	IPs     []netip.Addr
}

// ScopeOptions tune validation.
type ScopeOptions struct {
	// AllowPrivate is the operator's confirmation that private ranges
	// (RFC 1918, CGNAT, IPv6 ULA) may be listed as owned CIDRs. ADR 4.3:
	// "no private or control-plane ranges in owned CIDRs unless the
	// operator confirms". Control-plane style ranges (loopback, link-local
	// including 169.254.169.254, multicast, unspecified, reserved) are
	// never allowed, confirmation or not.
	AllowPrivate bool
}

// scopeFile mirrors the scope.yaml layout. Unknown keys are rejected.
type scopeFile struct {
	SeedDomains []string `yaml:"seed_domains"`
	SeedIPs     []string `yaml:"seed_ips"`
	OwnedCIDRs  []string `yaml:"owned_cidrs"`
	OwnedASNs   []string `yaml:"owned_asns"`
	Exclusions  struct {
		Domains []string `yaml:"domains"`
		CIDRs   []string `yaml:"cidrs"`
		IPs     []string `yaml:"ips"`
	} `yaml:"exclusions"`
	CustomPorts    []int    `yaml:"custom_ports"`
	Wordlist       []string `yaml:"wordlist"`
	SensitivePaths []string `yaml:"sensitive_paths"`
	// APIDocPaths is a pointer so that an absent key (nil) and an explicit empty list differ.
	APIDocPaths *[]string `yaml:"api_doc_paths"`
}

// ParseScope parses and validates scope.yaml. All problems are reported
// together (errors.Join). A scope needs at least one seed domain, owned CIDR
// or owned ASN.
func ParseScope(data []byte, opts ScopeOptions) (*Scope, error) {
	if len(data) > maxScopeBytes {
		return nil, fmt.Errorf("scope: file larger than %d bytes", maxScopeBytes)
	}
	var f scopeFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("scope: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("scope: multiple YAML documents are not allowed")
	}

	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf("scope: "+format, a...)) }
	for name, n := range map[string]int{
		"seed_domains": len(f.SeedDomains), "seed_ips": len(f.SeedIPs), "owned_cidrs": len(f.OwnedCIDRs), "owned_asns": len(f.OwnedASNs),
		"exclusions.domains": len(f.Exclusions.Domains), "exclusions.cidrs": len(f.Exclusions.CIDRs),
		"exclusions.ips": len(f.Exclusions.IPs), "wordlist": len(f.Wordlist),
	} {
		if n > maxScopeListItems {
			add("%s has %d entries, max %d", name, n, maxScopeListItems)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}

	s := &Scope{}
	for _, d := range f.SeedDomains {
		n, err := normalizeDomain(d, 2)
		if err != nil {
			add("seed_domains: %v", err)
			continue
		}
		s.SeedDomains = appendUnique(s.SeedDomains, n)
	}
	for _, c := range f.OwnedCIDRs {
		p, err := parsePrefix(c)
		if err != nil {
			add("owned_cidrs: %v", err)
			continue
		}
		if err := checkOwnedPrefix(p, opts.AllowPrivate); err != nil {
			add("owned_cidrs: %v", err)
			continue
		}
		s.OwnedCIDRs = appendUnique(s.OwnedCIDRs, p)
	}
	for _, a := range f.OwnedASNs {
		n, err := ParseASN(a)
		if err != nil {
			add("owned_asns: %v", err)
			continue
		}
		s.OwnedASNs = appendUnique(s.OwnedASNs, n)
	}
	for _, d := range f.Exclusions.Domains {
		n, err := normalizeDomain(d, 1)
		if err != nil {
			add("exclusions.domains: %v", err)
			continue
		}
		s.Exclusions.Domains = appendUnique(s.Exclusions.Domains, n)
	}
	for _, c := range f.Exclusions.CIDRs {
		p, err := parsePrefix(c)
		if err != nil {
			add("exclusions.cidrs: %v", err)
			continue
		}
		s.Exclusions.CIDRs = appendUnique(s.Exclusions.CIDRs, p)
	}
	for _, i := range f.Exclusions.IPs {
		a, err := netip.ParseAddr(strings.TrimSpace(i))
		if err != nil {
			add("exclusions.ips: %q is not an IP address", i)
			continue
		}
		s.Exclusions.IPs = appendUnique(s.Exclusions.IPs, normAddr(a))
	}
	// seed_ips after owned_cidrs and the exclusions: an address is accepted only inside an owned CIDR, public and not
	// excluded, so a seed address is never a candidate or a third party (owned ASNs expand only at run start and do not
	// count here).
	for _, i := range f.SeedIPs {
		a, err := netip.ParseAddr(strings.TrimSpace(i))
		if err != nil {
			add("seed_ips: %q is not an IP address", i)
			continue
		}
		a = normAddr(a)
		switch {
		case !a.IsGlobalUnicast() || a.IsPrivate() || isForbiddenAddr(a):
			add("seed_ips: %s is not a public unicast address", a)
		case !s.IsOwnedAddr(a):
			add("seed_ips: %s is not inside owned_cidrs", a)
		case s.IsExcludedAddr(a):
			add("seed_ips: %s is excluded", a)
		default:
			s.SeedIPs = appendUnique(s.SeedIPs, a)
		}
	}
	if len(f.CustomPorts) > maxCustomPorts {
		add("custom_ports has %d entries, max %d", len(f.CustomPorts), maxCustomPorts)
	} else {
		for _, p := range f.CustomPorts {
			if p < 1 || p > 65535 {
				add("custom_ports: %d is not a TCP port", p)
				continue
			}
			s.CustomPorts = appendUnique(s.CustomPorts, p)
		}
	}
	for _, w := range f.Wordlist {
		l := strings.ToLower(strings.TrimSpace(w))
		if !validLabel(l) {
			add("wordlist: %q is not a DNS label", w)
			continue
		}
		s.Wordlist = appendUnique(s.Wordlist, l)
	}
	if len(f.SensitivePaths) > maxSensitivePaths {
		add("sensitive_paths has %d entries, max %d", len(f.SensitivePaths), maxSensitivePaths)
	} else {
		for _, p := range f.SensitivePaths {
			if err := validSensitivePath(p); err != nil {
				add("sensitive_paths: %v", err)
				continue
			}
			s.SensitivePaths = appendUnique(s.SensitivePaths, p)
		}
	}
	if f.APIDocPaths != nil {
		if pe := validateAPIDocPaths(*f.APIDocPaths); len(pe) > 0 {
			for _, e := range pe {
				add("%v", e)
			}
		} else {
			s.APIDocPaths = append([]string{}, *f.APIDocPaths...)
		}
	}
	if len(s.SeedDomains) == 0 && len(s.OwnedCIDRs) == 0 && len(s.OwnedASNs) == 0 && len(errs) == 0 {
		add("empty scope: need at least one of seed_domains, owned_cidrs, owned_asns")
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return s, nil
}

// ValidateAgainst checks the scope against a schedule's limits: the wordlist
// must not exceed limits.wordlist_max (ADR 4.2: "capped at wordlist_max").
func (s *Scope) ValidateAgainst(l Limits) error {
	if len(s.Wordlist) > l.WordlistMax {
		return fmt.Errorf("scope: wordlist has %d entries, limits.wordlist_max is %d", len(s.Wordlist), l.WordlistMax)
	}
	return nil
}

// WithOwnedPrefixes returns a copy of the scope with extra owned prefixes. The
// ADR expands owned ASNs to prefixes at run start (asm_whois_asn) and freezes
// the list in the run row; the caller passes that list here. The same
// control-plane check as for owned_cidrs applies; private ranges are refused
// (a BGP-announced prefix is public by definition).
func (s *Scope) WithOwnedPrefixes(prefixes []netip.Prefix) (*Scope, error) {
	c := *s
	c.OwnedCIDRs = slices.Clone(s.OwnedCIDRs)
	var errs []error
	for _, p := range prefixes {
		p = p.Masked()
		if err := checkOwnedPrefix(p, false); err != nil {
			errs = append(errs, fmt.Errorf("scope: asn prefix: %w", err))
			continue
		}
		c.OwnedCIDRs = appendUnique(c.OwnedCIDRs, p)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return &c, nil
}

// ParseASN accepts "AS64500", "as64500" or "64500".
func ParseASN(s string) (uint32, error) {
	t := strings.TrimSpace(s)
	if len(t) >= 2 && (t[0] == 'A' || t[0] == 'a') && (t[1] == 'S' || t[1] == 's') {
		t = t[2:]
	}
	n, err := strconv.ParseUint(t, 10, 32)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("%q is not an ASN", s)
	}
	return uint32(n), nil
}

// IsUnderSeed reports whether name equals a seed domain or is a subdomain of
// one. name must already be normalised (see NormalizeHost).
func (s *Scope) IsUnderSeed(name string) bool { return underAny(name, s.SeedDomains) }

// IsExcludedName reports whether name equals or is under an excluded domain.
func (s *Scope) IsExcludedName(name string) bool { return underAny(name, s.Exclusions.Domains) }

// IsExcludedAddr reports whether a, or an IPv4 address embedded in it (NAT64, 6to4,
// Teredo, ISATAP, IPv4-compatible; see ipembed.Forms), is an excluded IP or inside
// an excluded CIDR: a translator delivers a probe of the IPv6 form to that IPv4 host.
// Only this deny check reads embedded forms; IsOwnedAddr never does.
func (s *Scope) IsExcludedAddr(a netip.Addr) bool {
	for _, f := range ipembed.Forms(normAddr(a)) {
		if slices.Contains(s.Exclusions.IPs, f) || prefixesContain(s.Exclusions.CIDRs, f) {
			return true
		}
	}
	return false
}

// IsOwnedAddr reports whether a is inside an owned CIDR.
func (s *Scope) IsOwnedAddr(a netip.Addr) bool {
	return prefixesContain(s.OwnedCIDRs, normAddr(a))
}

func underAny(name string, domains []string) bool {
	for _, d := range domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

func prefixesContain(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func appendUnique[T comparable](s []T, v T) []T {
	if slices.Contains(s, v) {
		return s
	}
	return append(s, v)
}

// normAddr unmaps IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) and drops the
// zone, so one address has exactly one representation.
func normAddr(a netip.Addr) netip.Addr {
	return a.Unmap().WithZone("")
}

func parsePrefix(s string) (netip.Prefix, error) {
	t := strings.TrimSpace(s)
	p, err := netip.ParsePrefix(t)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a CIDR", s)
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%q: IPv4-mapped IPv6 prefixes are not supported, use the IPv4 form", s)
	}
	if p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%q: zones are not allowed", s)
	}
	return p.Masked(), nil
}

var (
	// never allowed in owned CIDRs, and addresses inside them are never
	// dialled (the guard reports TARGET_CONTROL_PLANE).
	forbiddenRanges = mustPrefixes(
		"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "fe80::/10", "ff00::/8", "::ffff:0:0/96",
	)
	// allowed in owned CIDRs only with operator confirmation.
	privateRanges = mustPrefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func checkOwnedPrefix(p netip.Prefix, allowPrivate bool) error {
	for _, r := range forbiddenRanges {
		if p.Overlaps(r) {
			return fmt.Errorf("%s overlaps %s, which can never be owned scope", p, r)
		}
	}
	if !allowPrivate {
		for _, r := range privateRanges {
			if p.Overlaps(r) {
				return fmt.Errorf("%s overlaps private range %s: needs operator confirmation", p, r)
			}
		}
	}
	return nil
}

// NormalizeHost lower-cases a host, strips one trailing dot and, for IP
// literals, returns the canonical unmapped form without zone or brackets.
// ok is false for an empty or syntactically invalid host.
func NormalizeHost(h string) (host string, ip netip.Addr, ok bool) {
	h = strings.TrimSpace(h)
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if a, err := netip.ParseAddr(h); err == nil {
		a = normAddr(a)
		return a.String(), a, true
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if n, err := normalizeDomain(h, 1); err == nil {
		return n, netip.Addr{}, true
	}
	return "", netip.Addr{}, false
}

// hostKey is the per-host state key of the limiter and the breaker: the
// NormalizeHost form, or the trimmed lower-case input if it does not parse.
func hostKey(h string) string {
	if n, _, ok := NormalizeHost(h); ok {
		return n
	}
	return strings.ToLower(strings.TrimSpace(h))
}

func normalizeDomain(s string, minLabels int) (string, error) {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if d == "" {
		return "", errors.New("empty domain")
	}
	if strings.Contains(d, "*") {
		return "", fmt.Errorf("%q: wildcards are not supported (a domain already covers its subdomains)", s)
	}
	if len(d) > 253 {
		return "", fmt.Errorf("%q: longer than 253 bytes", s)
	}
	labels := strings.Split(d, ".")
	if len(labels) < minLabels {
		return "", fmt.Errorf("%q: needs at least %d labels", s, minLabels)
	}
	for _, l := range labels {
		if !validLabel(l) {
			return "", fmt.Errorf("%q is not a valid ASCII domain name (use punycode for IDN)", s)
		}
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", fmt.Errorf("%q is an IP address, not a domain", s)
	}
	return d, nil
}

func validLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func validSensitivePath(p string) error {
	if len(p) == 0 || len(p) > maxPathLen || p[0] != '/' {
		return fmt.Errorf("%q must start with / and be at most %d bytes", p, maxPathLen)
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c <= 0x20 || c >= 0x7f || c == '?' || c == '#' || c == '\\' {
			return fmt.Errorf("%q: path contains a forbidden character (space, control, ?, #, backslash or non-ASCII)", p)
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." {
			return fmt.Errorf("%q: dot segments are not allowed", p)
		}
	}
	return nil
}
