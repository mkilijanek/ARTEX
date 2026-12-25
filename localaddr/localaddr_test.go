package localaddr

import "testing"

// #668: one table for every spelling of a local host the recording-proxy matchers must treat alike, and the
// malformed or remote ones they must not.
func TestIsLocalHost(t *testing.T) {
	for _, c := range []struct {
		host string
		want bool
		why  string
	}{
		{"127.0.0.1", true, "IPv4 loopback"},
		{"127.0.0.2", true, "all of 127.0.0.0/8 is loopback"},
		{"127.255.255.254", true, "top of 127.0.0.0/8"},
		{"::1", true, "IPv6 loopback"},
		{"[::1]", true, "bracketed"},
		{"0:0:0:0:0:0:0:1", true, "uncompressed IPv6 loopback"},
		{"::1%lo", true, "zone ignored"},
		{"::", true, "IPv6 unspecified dials the local host"},
		{"0.0.0.0", true, "IPv4 unspecified dials the local host"},
		{"::ffff:127.0.0.1", true, "IPv4-mapped loopback"},
		{"[::ffff:127.0.0.1]", true, "bracketed IPv4-mapped loopback"},
		{"[::ffff:7f00:1]", true, "IPv4-mapped loopback in hex"},
		{"::ffff:127.0.0.2", true, "IPv4-mapped 127/8"},
		{"::ffff:0.0.0.0", true, "IPv4-mapped unspecified: only Unmap makes this IsUnspecified"},
		{"[::ffff:0:0]", true, "IPv4-mapped unspecified in hex"},
		{"localhost", true, "the local name"},
		{"LOCALHOST.", true, "any case, one trailing dot"},
		{"LocalHost", true, "mixed case"},
		{"", true, "an empty host is every interface (\":8788\") or the local host (\"http://:8788\")"},
		{"  ", true, "blank is empty"},
		{"fe80::1%lo", false, "link-local is not loopback"},
		{"fe80::1", false, "link-local is not loopback"},
		{"10.0.0.1", false, "private, not local"},
		{"8.8.8.8", false, "public"},
		{"::ffff:8.8.8.8", false, "IPv4-mapped public"},
		{"::ffff:10.0.0.1", false, "IPv4-mapped private"},
		{"2001:db8::1", false, "IPv6 global"},
		{"garbage", false, "a name, not local"},
		{"not a host!", false, "malformed text is a name, not local"},
		{"localhost..", false, "two trailing dots are not the local name"},
		{"Loopback.", true, "the pre-#668 server sentinel name"},
		{"foo.localhost", false, "only localhost itself is recognised"},
		{"localhost.example", false, "a name under another domain"},
		{"127.0.0.1.", false, "an address with a dot is a name to netip and to Go's dialer"},
		{"127.1", false, "inet_aton short form: not an address to netip or net.ParseIP; Go's dialer sends it to DNS"},
		{"0x7f000001", false, "inet_aton hex form: not an address to Go"},
		{"2130706433", false, "inet_aton decimal form: not an address to Go"},
		{"0177.0.0.1", false, "inet_aton octal form: netip refuses leading zeros"},
		{"127.0.0.1%lo", false, "a zone on IPv4 is not an address"},
		{"::ffff:127.0.0.1:8788", false, "a port is not part of a host"},
	} {
		if got := IsLocalHost(c.host); got != c.want {
			t.Errorf("IsLocalHost(%q) = %v, want %v (%s)", c.host, got, c.want, c.why)
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"::ffff:10.0.0.5", "10.0.0.5"},
		{"[::ffff:a00:5]", "10.0.0.5"},
		{"10.0.0.5", "10.0.0.5"},
		{"0:0:0:0:0:0:0:1", "::1"},
		{"fe80::1%eth0", "fe80::1"},
		{"Proxy.Corp.", "proxy.corp"},
		{"proxy.corp", "proxy.corp"},
		{"127.1", "127.1"},
	} {
		if got := NormalizeHost(c.in); got != c.want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizePort(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"8788", "8788"}, {"08788", "8788"}, {" 80 ", "80"}, {"65536", "65536"}, {"http", "http"}, {"", ""},
	} {
		if got := NormalizePort(c.in); got != c.want {
			t.Errorf("NormalizePort(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSameHost(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"[::ffff:127.0.0.1]", "127.0.0.1", true},
		{"::ffff:0.0.0.0", "", true},
		{"localhost", "::1", true},
		{"::ffff:10.0.0.5", "10.0.0.5", true},
		{"PROXY.corp.", "proxy.corp", true},
		{"pro\u017fy.corp", "prosy.corp", true},    // Unicode case folding, as strings.EqualFold before #668
		{"\u212aproxy.corp.", "kproxy.corp", true}, // Kelvin sign folds to k
		{"10.0.0.5", "10.0.0.6", false},
		{"::ffff:8.8.8.8", "127.0.0.1", false},
		{"proxy.corp", "127.0.0.1", false},
		{"127.1", "127.0.0.1", false},
		{"loopback", "127.0.0.1", true}, // the pre-#668 server sentinel stays a local name
		{"", "LOOPBACK.", true},
	} {
		if got := SameHost(c.a, c.b); got != c.want {
			t.Errorf("SameHost(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
