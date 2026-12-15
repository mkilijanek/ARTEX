package asm

import (
	"net/netip"
	"testing"
)

func mustAssetKey(t *testing.T, schedule int64, host string) string {
	t.Helper()
	k, err := AssetKey(schedule, host)
	if err != nil {
		t.Fatalf("AssetKey(%d, %q): %v", schedule, host, err)
	}
	return k
}

func mustEndpointKey(t *testing.T, v EndpointIdentity) string {
	t.Helper()
	k, err := EndpointKey(v)
	if err != nil {
		t.Fatalf("EndpointKey(%+v): %v", v, err)
	}
	return k
}

func baseEndpoint(t *testing.T) EndpointIdentity {
	return EndpointIdentity{
		ScheduleID: 1,
		AssetKey:   mustAssetKey(t, 1, "www.example.test"),
		IP:         netip.MustParseAddr("192.0.2.1"),
		Port:       443,
		Transport:  "tcp",
		Scheme:     "https",
		VHost:      "www.example.test",
	}
}

func TestAssetKey(t *testing.T) {
	k := mustAssetKey(t, 1, "www.example.test")
	if len(k) != 64 || !isLowerHex64(k) {
		t.Fatalf("key %q is not 64 lower-case hex digits", k)
	}
	for _, same := range []string{"WWW.Example.TEST.", " www.example.test ", "www.EXAMPLE.test"} {
		if got := mustAssetKey(t, 1, same); got != k {
			t.Errorf("AssetKey(%q) differs from www.example.test", same)
		}
	}
	if mustAssetKey(t, 2, "www.example.test") == k {
		t.Error("different schedule must give a different asset key")
	}
	if mustAssetKey(t, 1, "api.example.test") == k {
		t.Error("different host must give a different asset key")
	}
	if mustAssetKey(t, 1, "::ffff:192.0.2.1") != mustAssetKey(t, 1, "192.0.2.1") {
		t.Error("IPv4-mapped literal must give the IPv4 asset key")
	}
	if mustAssetKey(t, 1, "2001:DB8::1") != mustAssetKey(t, 1, "[2001:db8::1]") {
		t.Error("IPv6 literal case/brackets must not change the asset key")
	}
	for _, bad := range []struct {
		schedule int64
		host     string
	}{
		{0, "www.example.test"},
		{-1, "www.example.test"},
		{1, ""},
		{1, "not a host"},
		{1, "*.example.test"},
		{1, "fe80::1%eth0"},
		{1, "[fe80::1%eth0]"},
	} {
		if _, err := AssetKey(bad.schedule, bad.host); err == nil {
			t.Errorf("AssetKey(%d, %q): want error", bad.schedule, bad.host)
		}
	}
}

func TestEndpointKeyStable(t *testing.T) {
	base := baseEndpoint(t)
	k := mustEndpointKey(t, base)
	if len(k) != 64 || !isLowerHex64(k) {
		t.Fatalf("key %q is not 64 lower-case hex digits", k)
	}
	if mustEndpointKey(t, base) != k {
		t.Fatal("key is not deterministic")
	}

	v := base
	v.IP = netip.MustParseAddr("::ffff:192.0.2.1")
	if mustEndpointKey(t, v) != k {
		t.Error("::ffff:192.0.2.1 and 192.0.2.1 must be the same endpoint")
	}

	v6a, v6b := base, base
	v6a.IP = netip.MustParseAddr("2001:DB8::1")
	v6b.IP = netip.MustParseAddr("2001:db8::1")
	if mustEndpointKey(t, v6a) != mustEndpointKey(t, v6b) {
		t.Error("2001:DB8::1 and 2001:db8::1 must be the same endpoint")
	}
	if mustEndpointKey(t, v6a) == k {
		t.Error("IPv6 and IPv4 address must differ")
	}

	for _, vh := range []string{"WWW.EXAMPLE.TEST", "Www.Example.Test.", "www.example.test"} {
		v := base
		v.VHost = vh
		if mustEndpointKey(t, v) != k {
			t.Errorf("vhost %q must be case-insensitive", vh)
		}
	}
}

func TestEndpointKeyFieldsDistinguish(t *testing.T) {
	base := baseEndpoint(t)
	k := mustEndpointKey(t, base)
	for name, change := range map[string]func(*EndpointIdentity){
		"schedule":  func(v *EndpointIdentity) { v.ScheduleID = 2 },
		"asset":     func(v *EndpointIdentity) { v.AssetKey = mustAssetKey(t, 1, "api.example.test") },
		"ip":        func(v *EndpointIdentity) { v.IP = netip.MustParseAddr("192.0.2.2") },
		"port":      func(v *EndpointIdentity) { v.Port = 8443 },
		"transport": func(v *EndpointIdentity) { v.Transport = "udp" },
		"scheme":    func(v *EndpointIdentity) { v.Scheme = "http" },
		"no scheme": func(v *EndpointIdentity) { v.Scheme = "" },
		"vhost":     func(v *EndpointIdentity) { v.VHost = "api.example.test" },
		"no vhost":  func(v *EndpointIdentity) { v.VHost = "" },
	} {
		v := base
		change(&v)
		if mustEndpointKey(t, v) == k {
			t.Errorf("%s: key did not change", name)
		}
	}
}

func TestEndpointKeyBoundaries(t *testing.T) {
	base := baseEndpoint(t)
	for _, p := range []int{1, 65535} {
		v := base
		v.Port = p
		mustEndpointKey(t, v)
	}
	v := base
	v.Scheme, v.VHost = "", ""
	mustEndpointKey(t, v)
	v.Transport = "udp"
	mustEndpointKey(t, v)
}

func TestEndpointKeyRejects(t *testing.T) {
	base := baseEndpoint(t)
	for name, change := range map[string]func(*EndpointIdentity){
		"zone":              func(v *EndpointIdentity) { v.IP = netip.MustParseAddr("fe80::1%eth0") },
		"zero ip":           func(v *EndpointIdentity) { v.IP = netip.Addr{} },
		"port 0":            func(v *EndpointIdentity) { v.Port = 0 },
		"port 65536":        func(v *EndpointIdentity) { v.Port = 65536 },
		"port -1":           func(v *EndpointIdentity) { v.Port = -1 },
		"transport sctp":    func(v *EndpointIdentity) { v.Transport = "sctp" },
		"transport empty":   func(v *EndpointIdentity) { v.Transport = "" },
		"transport TCP":     func(v *EndpointIdentity) { v.Transport = "TCP" },
		"transport quic":    func(v *EndpointIdentity) { v.Transport = "quic" },
		"scheme ftp":        func(v *EndpointIdentity) { v.Scheme = "ftp" },
		"scheme HTTPS":      func(v *EndpointIdentity) { v.Scheme = "HTTPS" },
		"schedule 0":        func(v *EndpointIdentity) { v.ScheduleID = 0 },
		"schedule negative": func(v *EndpointIdentity) { v.ScheduleID = -5 },
		"asset empty":       func(v *EndpointIdentity) { v.AssetKey = "" },
		"asset raw host":    func(v *EndpointIdentity) { v.AssetKey = "www.example.test" },
		"asset upper hex": func(v *EndpointIdentity) {
			v.AssetKey = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
		},
		"asset short hex": func(v *EndpointIdentity) { v.AssetKey = "0123456789abcdef" },
		"vhost invalid":   func(v *EndpointIdentity) { v.VHost = "not a host" },
		"vhost zone":      func(v *EndpointIdentity) { v.VHost = "fe80::1%eth0" },
	} {
		v := base
		change(&v)
		if k, err := EndpointKey(v); err == nil {
			t.Errorf("%s: want error, got key %s", name, k)
		}
	}
}

func TestEndpointKeyVersionIsBound(t *testing.T) {
	// The key is bound to EndpointKeyVersion: the same canonical fields under
	// another domain (the API origin namespace) never collide with it.
	base := baseEndpoint(t)
	k := mustEndpointKey(t, base)
	other, err := apiKey(APIInventoryKeyVersion, "endpoint", base.ScheduleID, base.AssetKey,
		base.IP.String(), base.Port, base.Transport, base.Scheme, base.VHost)
	if err != nil {
		t.Fatal(err)
	}
	if other == k {
		t.Error("endpoint key must depend on EndpointKeyVersion")
	}
	if EndpointKeyVersion == APIInventoryKeyVersion {
		t.Error("endpoint keys need their own version namespace")
	}
}

func isLowerHex64(s string) bool {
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
