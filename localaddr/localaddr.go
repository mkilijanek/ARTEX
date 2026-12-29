// Package localaddr classifies the host part of an address as local to this machine. It is the one place the
// recording-proxy matchers (server and detectvalidate) decide that two spellings name the same local listener,
// so IPv4, IPv6 and IPv4-mapped loopback are recognised alike (#668).
//
// A host is read the way Go's dialer reads it. Text that net/netip does not parse as an address is a name:
// the legacy inet_aton forms ("127.1", "0x7f000001", "2130706433") are names, not addresses, to both
// net/netip and net.ParseIP, and a CGO_ENABLED=0 build (the shipped one) hands them to DNS rather than
// reading them as 127.0.0.1. Only "localhost" is recognised as a local name.
package localaddr

import (
	"net/netip"
	"strconv"
	"strings"
)

// IsLocalHost reports whether a host names this machine: a loopback address (127.0.0.0/8, ::1, and their
// IPv4-mapped forms), an unspecified address (0.0.0.0, ::, ::ffff:0.0.0.0) which a dial reaches as the local
// host, the name localhost (and the legacy name loopback, see below) in any case with or without one trailing dot,
// or the empty host (":8788" binds every
// interface; "http://:8788" dials the local host). Brackets and an IPv6 zone are ignored. Any other
// text, including a malformed address, is a name that is not local.
func IsLocalHost(host string) bool {
	h := trimHost(host)
	if h == "" {
		return true
	}
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.WithZone("").Unmap()
		return a.IsLoopback() || a.IsUnspecified()
	}
	switch strings.TrimSuffix(strings.ToLower(h), ".") {
	case "localhost":
		return true
	case "loopback":
		// Before #668 the server matcher mapped every local host to the sentinel "loopback", so this literal name
		// was refused as the recording proxy. It stays local so that the refusals remain a superset of the old ones.
		return true
	}
	return false
}

// NormalizeHost returns the canonical spelling of a host for an equality test: an address without its zone,
// IPv4-mapped addresses as IPv4 ("::ffff:10.0.0.5" -> "10.0.0.5", "0:0:0:0:0:0:0:1" -> "::1"); a name in lower
// case without one trailing dot.
func NormalizeHost(host string) string {
	h := trimHost(host)
	if a, err := netip.ParseAddr(h); err == nil {
		return a.WithZone("").Unmap().String()
	}
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

// NormalizePort returns a decimal port as the number a dial uses ("08788" -> "8788"). Text that is not a port is
// returned unchanged.
func NormalizePort(port string) string {
	p := strings.TrimSpace(port)
	if n, err := strconv.ParseUint(p, 10, 16); err == nil {
		return strconv.FormatUint(n, 10)
	}
	return p
}

// SameHost reports whether two hosts name the same listener for a refusal: both local, or equal once normalised.
// A true result only ever refuses more; it never admits anything. Names are compared with Unicode case folding
// (strings.EqualFold), as the matchers did before, so a spelling such as "ſ" for "s" that the old refusal caught still
// matches.
func SameHost(a, b string) bool {
	return (IsLocalHost(a) && IsLocalHost(b)) || strings.EqualFold(NormalizeHost(a), NormalizeHost(b))
}

func trimHost(host string) string {
	return strings.Trim(strings.TrimSpace(host), "[]")
}
