package ipmatch

import (
	"net/netip"
	"testing"
)

func TestParseFuzzyAndMatch(t *testing.T) {
	for _, c := range []struct {
		pattern, addr string
		want          bool
	}{
		{"10.0.0.1", "10.0.0.1", true},
		{"10.0.0.1", "10.0.0.10", false},
		{"010.000.000.001", "10.0.0.1", true},
		{"10.1", "10.1.255.255", true},
		{"10.1.", "10.10.0.1", false},
		{"::1", "0:0:0:0:0:0:0:1", true},
		{"[::1]", "::1", true},
		{"::1", "::1:0", false},
		{"2001:DB8", "2001:db8:ffff::", true},
		{"2001:db8:", "2001:db9::", false},
		{"2001:db8::", "2001:db8::77", true}, // trailing separator: a prefix, as before
		{"fe80", "fe80::1%eth0", true},
		{"10", "10.0.0.1", true},
		{"10", "10::1", true},
		{"256", "1.2.3.4", false},
		{"1.2.3.4.5", "1.2.3.4", false},
		{"", "1.2.3.4", false},
		{"x", "1.2.3.4", false},
	} {
		f, _ := ParseFuzzy(c.pattern)
		if got := f.Match(netip.MustParseAddr(c.addr)); got != c.want {
			t.Errorf("ParseFuzzy(%q).Match(%s)=%v, want %v", c.pattern, c.addr, got, c.want)
		}
	}
}

func TestForms(t *testing.T) {
	for in, want := range map[string]string{
		"::ffff:10.0.0.1":             "10.0.0.1",
		"64:ff9b::a9fe:a9fe":          "169.254.169.254",
		"2002:a9fe:a9fe::1":           "169.254.169.254",
		"::a9fe:a9fe":                 "169.254.169.254",
		"2001:0:cb00:7101::5601:5601": "169.254.169.254",
		"2001:db8::5efe:a9fe:a9fe":    "169.254.169.254",
	} {
		found := false
		for _, f := range Forms(netip.MustParseAddr(in)) {
			found = found || f == netip.MustParseAddr(want)
		}
		if !found {
			t.Errorf("Forms(%s)=%v, missing %s", in, Forms(netip.MustParseAddr(in)), want)
		}
	}
}
