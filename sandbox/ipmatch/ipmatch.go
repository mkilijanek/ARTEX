// Package ipmatch holds the address checks that must not be bypassed by an address
// spelling and that both the egress proxy (built from sandbox/ only) and the panel
// gates use: the IPv4 forms embedded in an IPv6 address (GHSA-x658, GHSA-73vq) and
// the fuzzy_ip rule (GHSA-5m26). It is a leaf package: net/netip and strconv only.
package ipmatch

import (
	"net/netip"
	"strconv"
	"strings"
)

// Forms returns addr (v4-mapped unmapped, zone dropped) followed by every IPv4
// address embedded in it: NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48 at
// each RFC 6052 length, 6to4 2002::/16, Teredo 2001::/32 (server and client),
// ISATAP and IPv4-compatible ::a.b.c.d. An extra form only makes a refusal stricter.
// It mirrors ipembed.Forms (#895, GHSA-73vq): the egress-proxy image is built from
// sandbox/ only, so the classifier the proxy uses has to live under sandbox/.
func Forms(ip netip.Addr) []netip.Addr {
	if !ip.IsValid() {
		return nil
	}
	ip = ip.WithZone("").Unmap()
	forms := []netip.Addr{ip}
	if !ip.Is6() {
		return forms
	}
	b := ip.As16()
	add := func(v4 [4]byte) { forms = append(forms, netip.AddrFrom4(v4)) }
	switch {
	case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b && b[4] == 0x00 && b[5] == 0x01:
		add([4]byte{b[6], b[7], b[9], b[10]})   // /48
		add([4]byte{b[7], b[9], b[10], b[11]})  // /56
		add([4]byte{b[9], b[10], b[11], b[12]}) // /64
		add([4]byte(b[12:16]))                  // /96
	case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b:
		add([4]byte(b[12:16]))
	case b[0] == 0x20 && b[1] == 0x02:
		add([4]byte(b[2:6]))
	case b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00:
		add([4]byte(b[4:8]))
		add([4]byte{^b[12], ^b[13], ^b[14], ^b[15]})
	case isZero(b[0:12]):
		add([4]byte(b[12:16]))
	}
	if (b[8]|0x02) == 0x02 && b[9] == 0x00 && b[10] == 0x5e && b[11] == 0xfe {
		add([4]byte(b[12:16]))
	}
	return forms
}

func isZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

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
