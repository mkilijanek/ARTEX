// Package ipembed lists the IPv4 addresses embedded in an IPv6 address (NAT64, 6to4,
// Teredo, ISATAP, IPv4-compatible), so that every check that must not be bypassed by an
// address spelling (egress block rules, the WebFetch denylist, the worker scope) sees
// the same set (GHSA-73vq). It is a leaf package: net/netip only.
package ipembed

import "net/netip"

// Forms returns the address itself (v4-mapped unmapped, zone dropped) followed
// by every IPv4 address embedded in it: NAT64 well-known 64:ff9b::/96 (RFC 6052) and
// local-use 64:ff9b:1::/48 (RFC 8215, at every RFC 6052 prefix length an operator may
// pick inside it: /48, /56, /64, /96), 6to4 2002::/16, Teredo 2001::/32 (server and
// de-obfuscated client), ISATAP interface identifiers (::0:5efe:a.b.c.d and
// ::200:5efe:a.b.c.d), the SIIT IPv4-translated ::ffff:0:a.b.c.d (RFC 6145, RFC 7915;
// distinct from v4-mapped ::ffff:a.b.c.d, which Unmap handles) and the deprecated
// IPv4-compatible ::a.b.c.d. Callers that must
// not be bypassed by an address spelling (denylist, block rules) test every form. An
// extra form only ever makes such a check stricter, so where the embedding length is
// unknown every candidate is returned.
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
	add := func(v4 [4]byte) {
		a := netip.AddrFrom4(v4)
		for _, f := range forms {
			if f == a {
				return
			}
		}
		forms = append(forms, a)
	}
	switch {
	case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b && b[4] == 0x00 && b[5] == 0x01:
		// RFC 8215 local-use 64:ff9b:1::/48; RFC 6052 §2.2 skips bits 64-71 (b[8]).
		add([4]byte{b[6], b[7], b[9], b[10]})   // /48
		add([4]byte{b[7], b[9], b[10], b[11]})  // /56
		add([4]byte{b[9], b[10], b[11], b[12]}) // /64
		add([4]byte(b[12:16]))                  // /96
	case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b:
		// RFC 6052 well-known prefix (only /96 is defined); the rest of 64:ff9b::/32 is
		// unallocated and still yields its trailing 32 bits, failing closed.
		add([4]byte(b[12:16]))
	case b[0] == 0x20 && b[1] == 0x02:
		add([4]byte(b[2:6]))
	case b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00:
		// Teredo (RFC 4380 §4): server in bits 32-63, client inverted in bits 96-127.
		add([4]byte(b[4:8]))
		add([4]byte{^b[12], ^b[13], ^b[14], ^b[15]})
	case allZero(b[0:8]) && b[8] == 0xff && b[9] == 0xff && b[10] == 0x00 && b[11] == 0x00:
		// SIIT IPv4-translated ::ffff:0:0:0/96.
		add([4]byte(b[12:16]))
	case allZero(b[0:12]):
		add([4]byte(b[12:16]))
	}
	// ISATAP (RFC 5214 §6.1) interface identifier under any /64.
	if (b[8]|0x02) == 0x02 && b[9] == 0x00 && b[10] == 0x5e && b[11] == 0xfe {
		add([4]byte(b[12:16]))
	}
	return forms
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
