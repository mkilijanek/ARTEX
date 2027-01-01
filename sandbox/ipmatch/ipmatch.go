// Package ipmatch is the parsed meaning of a fuzzy_ip rule (GHSA-5m26), shared by the
// asset gate, the WebFetch matcher and the sandbox egress block rules. Callers that
// must not be bypassed by an address spelling test every ipembed.Forms form. It is a
// leaf package: net/netip, strconv and strings only.
package ipmatch

import (
	"net/netip"
	"strconv"
	"strings"
)

// Fuzzy is a parsed fuzzy_ip rule: one whole address, or a prefix of whole IPv4
// octets ("10.1", "10.1." = 10.1.0.0/16) or whole IPv6 groups ("2001:db8",
// "2001:db8:" = 2001:db8::/32). It is compared on parsed addresses, so every
// spelling of an address (case, leading zeros, "::" compression, v4-mapped) is the
// same address, and "10.0.0.1" no longer matches 10.0.0.10 or 110.0.0.1 (GHSA-5m26).
type Fuzzy struct {
	addr       netip.Addr   // whole address, or
	pfx4, pfx6 netip.Prefix // octet / group prefix (a bare token such as "10" is both)
	valid      bool
}

// ParseFuzzy parses a fuzzy_ip pattern. ok is false for text that is neither an
// address nor such a prefix; that rule matches nothing.
func ParseFuzzy(pattern string) (Fuzzy, bool) {
	p := strings.ToLower(strings.TrimSpace(pattern))
	p = strings.TrimSuffix(strings.TrimPrefix(p, "["), "]")
	if p == "" {
		return Fuzzy{}, false
	}
	if !strings.HasSuffix(p, ".") && !strings.HasSuffix(p, ":") {
		if a, ok := ParseAddrLoose(p); ok {
			return Fuzzy{addr: a, valid: true}, true
		}
	}
	p = strings.TrimRight(p, ".:")
	if p == "" || strings.Contains(p, "::") || (strings.Contains(p, ".") && strings.Contains(p, ":")) {
		return Fuzzy{}, false
	}
	var f Fuzzy
	if !strings.Contains(p, ":") {
		if pfx, ok := octetPrefix(p); ok {
			f.pfx4, f.valid = pfx, true
		}
	}
	if !strings.Contains(p, ".") {
		if pfx, ok := groupPrefix(p); ok {
			f.pfx6, f.valid = pfx, true
		}
	}
	return f, f.valid
}

func octetPrefix(p string) (netip.Prefix, bool) {
	parts := strings.Split(p, ".")
	if len(parts) > 3 {
		return netip.Prefix{}, false
	}
	var b [4]byte
	for i, s := range parts {
		n, err := strconv.ParseUint(s, 10, 8)
		if err != nil || s == "" || len(s) > 3 {
			return netip.Prefix{}, false
		}
		b[i] = byte(n)
	}
	return netip.PrefixFrom(netip.AddrFrom4(b), 8*len(parts)), true
}

func groupPrefix(p string) (netip.Prefix, bool) {
	parts := strings.Split(p, ":")
	if len(parts) > 7 {
		return netip.Prefix{}, false
	}
	var b [16]byte
	for i, s := range parts {
		n, err := strconv.ParseUint(s, 16, 16)
		if err != nil || s == "" || len(s) > 4 {
			return netip.Prefix{}, false
		}
		b[2*i], b[2*i+1] = byte(n>>8), byte(n)
	}
	return netip.PrefixFrom(netip.AddrFrom16(b), 16*len(parts)), true
}

// Match reports whether addr (v4-mapped unmapped, zone dropped) is the rule's
// address or lies under its prefix. It tests addr only; a block check calls it on
// every form (Forms).
func (f Fuzzy) Match(addr netip.Addr) bool {
	if !f.valid || !addr.IsValid() {
		return false
	}
	addr = addr.WithZone("").Unmap()
	if f.addr.IsValid() {
		return addr == f.addr
	}
	if addr.Is4() {
		return f.pfx4.IsValid() && f.pfx4.Contains(addr)
	}
	return f.pfx6.IsValid() && f.pfx6.Contains(addr)
}

// ParseAddrLoose parses an address as an operator or a tool may write it: brackets
// and a zone are dropped, v4-mapped is unmapped, and dotted-quad octets may carry
// leading zeros (read as decimal, "010" = 10). It does not read the inet_aton octal
// or single-number forms; callers that must see what a resolver dials add those.
func ParseAddrLoose(s string) (netip.Addr, bool) {
	s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "["), "]")
	if a, err := netip.ParseAddr(s); err == nil {
		return a.WithZone("").Unmap(), true
	}
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return netip.Addr{}, false
	}
	var b [4]byte
	for i, p := range parts {
		if p == "" || len(p) > 3 {
			return netip.Addr{}, false
		}
		n, err := strconv.ParseUint(p, 10, 8)
		if err != nil {
			return netip.Addr{}, false
		}
		b[i] = byte(n)
	}
	return netip.AddrFrom4(b), true
}
