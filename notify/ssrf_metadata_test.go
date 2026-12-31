package notify

import (
	"net"
	"net/netip"
	"net/url"
	"testing"
)

// GHSA-3v2q: the delivery guard must refuse cloud metadata services in every
// spelling (IPv4, IPv6 IMDS, v4-mapped, NAT64, 6to4, Teredo, ISATAP,
// IPv4-compatible) and loopback / link-local / unspecified / multicast embedded in an
// IPv6 translation prefix, while intranet relays (RFC 1918, ULA) and public
// addresses keep working, including through NAT64 and 6to4.

func embedV4(v4 string) map[string]string {
	a := netip.MustParseAddr(v4).As4()
	b := func(prefix [16]byte, at int) string {
		copy(prefix[at:at+4], a[:])
		return netip.AddrFrom16(prefix).String()
	}
	teredo := [16]byte{0x20, 0x01, 4: 203, 5: 0, 6: 113, 7: 1}
	for i := range a {
		teredo[12+i] = ^a[i]
	}
	return map[string]string{
		"v4":              v4,
		"v4-mapped":       "::ffff:" + v4,
		"NAT64 64:ff9b::": b([16]byte{0x00, 0x64, 0xff, 0x9b}, 12),
		"NAT64 local-use": b([16]byte{0x00, 0x64, 0xff, 0x9b, 0x00, 0x01}, 12),
		"6to4":            b([16]byte{0x20, 0x02}, 2),
		"Teredo client":   netip.AddrFrom16(teredo).String(),
		"ISATAP":          b([16]byte{0x20, 0x01, 0x0d, 0xb8, 10: 0x5e, 11: 0xfe}, 12),
		"IPv4-compatible": b([16]byte{}, 12),
	}
}

func TestIsBlockedDialIPRefusesMetadataAndLocalInEverySpelling(t *testing.T) {
	refused := []string{"169.254.169.254", "169.254.170.2", "100.100.100.200", "168.63.129.16", "127.0.0.1", "0.0.0.0", "224.0.0.1"}
	for _, v4 := range refused {
		for form, s := range embedV4(v4) {
			t.Run(v4+"/"+form+"/"+s, func(t *testing.T) {
				if !isBlockedDialIP(net.ParseIP(s)) {
					t.Fatalf("%s (%s of %s) is not refused", s, form, v4)
				}
			})
		}
	}
	for _, s := range []string{
		"fd00:ec2::254",               // AWS IPv6 IMDS
		"fd20:ce::254",                // GCP IPv6 metadata
		"fe80::a9fe:a9fe",             // link-local
		"::1",                         // loopback
		"64:ff9b:1:a9fe:a9:fe00::",    // local-use NAT64, /48 layout, of 169.254.169.254
		"2001:0:a9fe:a9fe::fc00:8ef4", // Teredo server 169.254.169.254
	} {
		t.Run(s, func(t *testing.T) {
			if !isBlockedDialIP(net.ParseIP(s)) {
				t.Fatalf("%s is not refused", s)
			}
		})
	}
}

func TestIsBlockedDialIPKeepsIntranetAndPublicTargets(t *testing.T) {
	for _, v4 := range []string{"10.0.0.5", "172.16.3.4", "192.168.1.10", "100.64.0.1", "8.8.8.8", "203.0.113.10"} {
		for form, s := range embedV4(v4) {
			if form == "NAT64 local-use" {
				// Its /48-/64 readings of a /96-layout address are 0.0.0.x, which
				// fails closed (unspecified); see TestNotifyLocalUseNAT64FailsClosed.
				continue
			}
			t.Run(v4+"/"+form+"/"+s, func(t *testing.T) {
				if isBlockedDialIP(net.ParseIP(s)) {
					t.Fatalf("%s (%s of %s) is refused; intranet relays and public targets must stay reachable", s, form, v4)
				}
			})
		}
	}
	for _, s := range []string{
		"fd00:ec2::253",        // next to AWS IPv6 IMDS: an ordinary ULA host
		"fd20:ce::253",         // next to GCP IPv6 metadata
		"fd12:3456:789a::25",   // ULA intranet relay
		"2606:4700::1111",      // public IPv6
		"100.100.100.199",      // next to Alibaba metadata
		"168.63.129.17",        // next to Azure wireserver
		"2001:db8::5efe:a00:5", // ISATAP of an intranet host
	} {
		t.Run(s, func(t *testing.T) {
			if isBlockedDialIP(net.ParseIP(s)) {
				t.Fatalf("%s is refused", s)
			}
		})
	}
}

// The dial hook and the configuration-time check share the classification.
func TestNotifyGuardsRefuseMetadataSpellings(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	for _, s := range []string{"100.100.100.200", "[fd00:ec2::254]", "[fd20:ce::254]", "[64:ff9b::a9fe:a9fe]", "[2002:a9fe:a9fe::1]", "[64:ff9b:1::7f00:1]"} {
		t.Run(s, func(t *testing.T) {
			if err := blockInternalDial("tcp", net.JoinHostPort(trimBrackets(s), "443"), nil); err == nil {
				t.Fatalf("dial guard admitted %s", s)
			}
			if err := validateHTTPURL("https://" + s + "/hook"); err == nil {
				t.Fatalf("configuration check admitted %s", s)
			}
		})
	}
	for _, s := range []string{"10.0.0.5", "[64:ff9b::a00:5]", "[2002:c0a8:10a::1]"} {
		if err := blockInternalDial("tcp", net.JoinHostPort(trimBrackets(s), "443"), nil); err != nil {
			t.Fatalf("dial guard refused intranet relay %s: %v", s, err)
		}
		if err := validateHTTPURL("http://" + s + "/hook"); err != nil {
			t.Fatalf("configuration check refused intranet relay %s: %v", s, err)
		}
	}
}

func trimBrackets(s string) string {
	if len(s) > 1 && s[0] == '[' && s[len(s)-1] == ']' {
		return s[1 : len(s)-1]
	}
	return s
}

// Local-use NAT64 (RFC 8215) may be deployed at /48, /56, /64 or /96 and the guard
// cannot know which, so every reading is checked: a /96-layout address whose /48 or
// /56 reading is 0.0.0.0 is refused (fail closed; the escape hatch still applies).
func TestNotifyLocalUseNAT64FailsClosed(t *testing.T) {
	for _, s := range []string{"64:ff9b:1::a00:5", "64:ff9b:1::cb00:710a"} {
		if !isBlockedDialIP(net.ParseIP(s)) {
			t.Fatalf("%s: a reading is 0.0.0.0, want refused", s)
		}
	}
	// A /48-layout 203.0.113.10 has the /56 reading 0.113.10.0, in 0.0.0.0/8 (GHSA-663x),
	// so it fails closed too.
	if s := "64:ff9b:1:cb00:71:a00:cb00:710a"; !isBlockedDialIP(net.ParseIP(s)) {
		t.Fatalf("%s: the /56 reading is 0.113.10.0, want refused", s)
	}
	// A /48-layout public address (198.51.100.7) whose other readings (51.100.7.10,
	// 100.7.10.198, 198.51.100.7) are public too passes.
	if s := "64:ff9b:1:c633:64:70a:c633:6407"; isBlockedDialIP(net.ParseIP(s)) {
		t.Fatalf("%s is refused", s)
	}
}

// The ARTEX_NOTIFY_ALLOW_LOCAL escape hatch exists for a local relay (postfix on
// 127.0.0.1:25); it must never open a cloud metadata service, in any spelling.
func TestNotifyEscapeHatchNeverOpensMetadata(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	for _, v4 := range []string{"169.254.169.254", "169.254.170.2", "100.100.100.200", "168.63.129.16"} {
		for form, s := range embedV4(v4) {
			if _, err := url.Parse("http://" + bracket(s) + "/"); err != nil {
				t.Fatalf("fixture %s does not parse: %v", s, err)
			}
			host := bracket(s)
			t.Run(v4+"/"+form+"/"+s, func(t *testing.T) {
				if err := blockInternalDial("tcp", net.JoinHostPort(s, "80"), nil); err == nil {
					t.Fatalf("dial guard admitted %s with the escape hatch on", s)
				}
				if err := validateHTTPURL("http://" + host + "/latest/meta-data/"); err == nil {
					t.Fatalf("configuration check admitted %s with the escape hatch on", s)
				}
			})
		}
	}
	for _, s := range []string{"fd00:ec2::254", "fd20:ce::254", "64:ff9b:1:a9fe:a9:fe00::"} {
		t.Run(s, func(t *testing.T) {
			if err := blockInternalDial("tcp", net.JoinHostPort(s, "80"), nil); err == nil {
				t.Fatalf("dial guard admitted %s with the escape hatch on", s)
			}
			if err := validateHTTPURL("http://[" + s + "]/"); err == nil {
				t.Fatalf("configuration check admitted %s with the escape hatch on", s)
			}
		})
	}
	// The hatch still opens what it is for: loopback relays and other link-local hosts.
	for _, s := range []string{"127.0.0.1", "::1", "169.254.1.1", "64:ff9b::7f00:1"} {
		if err := blockInternalDial("tcp", net.JoinHostPort(s, "25"), nil); err != nil {
			t.Fatalf("escape hatch did not open %s: %v", s, err)
		}
	}
}

func bracket(s string) string {
	if netip.MustParseAddr(s).Is6() {
		return "[" + s + "]"
	}
	return s
}
