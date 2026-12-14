package asm

import (
	"errors"
	"net/netip"
	"strings"
)

// EndpointKeyVersion namespaces the asset and endpoint identity keys. It is
// hashed into every key, so changing it changes every key: that needs an
// explicit migration/alias policy, like APIInventoryKeyVersion. It is
// separate from finding fingerprints and from Asset.Key, which are untouched.
const EndpointKeyVersion = "asm-endpoint/v1"

// EndpointIdentity is the canonical identity of one network endpoint of an
// asset. AssetKey is a key returned by AssetKey for the same schedule. IP is
// normalized (an IPv4-mapped IPv6 address becomes IPv4); an address with a
// zone is rejected. Transport is "tcp" or "udp". Scheme is the optional
// application protocol ("http", "https" or empty) and VHost the optional
// application origin host, compared case-insensitively.
type EndpointIdentity struct {
	ScheduleID int64
	AssetKey   string
	IP         netip.Addr
	Port       int
	Transport  string // tcp|udp
	Scheme     string // optional: http|https|''
	VHost      string
}

// identityHost normalizes h with NormalizeHost but, unlike NormalizeHost,
// rejects an IP literal with a zone instead of dropping the zone.
func identityHost(h string) (string, bool) {
	if strings.Contains(h, "%") {
		return "", false
	}
	n, _, ok := NormalizeHost(h)
	return n, ok
}

// isIdentityDigest reports whether s has the form of a key from apiKey: a
// SHA-256 digest in lower-case hex.
func isIdentityDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// AssetKey is the versioned identity of an asset of a schedule: a digest of
// the schedule and the NormalizeHost form of host. Only the host is hashed,
// so IP or DNS observations never change it.
func AssetKey(scheduleID int64, host string) (string, error) {
	if scheduleID <= 0 {
		return "", errors.New("invalid asset schedule")
	}
	h, ok := identityHost(host)
	if !ok {
		return "", errors.New("invalid asset host")
	}
	return apiKey(EndpointKeyVersion, "asset", scheduleID, h)
}

// EndpointKey is the versioned identity of an endpoint: a digest of the
// canonical schedule, asset key, IP, port, transport, scheme and vhost. The
// same endpoint seen as ::ffff:192.0.2.1 or 192.0.2.1, or with a different
// spelling of an IPv6 address or vhost, has the same key.
func EndpointKey(v EndpointIdentity) (string, error) {
	if v.ScheduleID <= 0 {
		return "", errors.New("invalid endpoint schedule")
	}
	if !isIdentityDigest(v.AssetKey) {
		return "", errors.New("invalid endpoint asset key")
	}
	if !v.IP.IsValid() || v.IP.Zone() != "" {
		return "", errors.New("invalid endpoint IP")
	}
	ip := v.IP.Unmap()
	if v.Port < 1 || v.Port > 65535 {
		return "", errors.New("invalid endpoint port")
	}
	if v.Transport != "tcp" && v.Transport != "udp" {
		return "", errors.New("invalid endpoint transport")
	}
	if v.Scheme != "" && v.Scheme != "http" && v.Scheme != "https" {
		return "", errors.New("invalid endpoint scheme")
	}
	vhost := ""
	if v.VHost != "" {
		var ok bool
		if vhost, ok = identityHost(v.VHost); !ok {
			return "", errors.New("invalid endpoint virtual host")
		}
	}
	return apiKey(EndpointKeyVersion, "endpoint", v.ScheduleID, v.AssetKey,
		ip.String(), v.Port, v.Transport, v.Scheme, vhost)
}
