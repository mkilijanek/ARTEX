package traffic

import (
	"strings"
	"testing"
)

// GHSA-vh6w-8q8w-qc48: the shared proxy-credential redaction.
func TestProxyRedactionHelpers(t *testing.T) {
	for _, c := range []struct {
		raw, without string
		creds        bool
		masked       string
	}{
		{"", "", false, ""},
		{"http://u:p@proxy.example:3128", "http://proxy.example:3128", true, "http://__masked__@proxy.example:3128"},
		{"https://u@proxy.example", "https://proxy.example", true, "https://__masked__@proxy.example"},
		{"socks5://:p@proxy.example:1080", "socks5://proxy.example:1080", true, "socks5://__masked__@proxy.example:1080"},
		{"http://u:p@[2001:db8::1]:3128", "http://[2001:db8::1]:3128", true, "http://__masked__@[2001:db8::1]:3128"},
		{"http://proxy.example:3128", "http://proxy.example:3128", false, "http://proxy.example:3128"},
		{"http://u:p@proxy.example:%zz", "", false, "__masked__"},
		{"u:p@proxy.example:3128", "", false, "__masked__"},
		{"http://u:p@", "", false, "__masked__"},
		{"http://u:p@[::1", "", false, "__masked__"},
	} {
		without, creds := ProxyWithoutUserinfo(c.raw)
		if without != c.without || creds != c.creds {
			t.Errorf("ProxyWithoutUserinfo(%q) = %q/%v, want %q/%v", c.raw, without, creds, c.without, c.creds)
		}
		masked := MaskProxyUserinfo(c.raw)
		if masked != c.masked {
			t.Errorf("MaskProxyUserinfo(%q) = %q, want %q", c.raw, masked, c.masked)
		}
		for _, out := range []string{without, masked} {
			if strings.Contains(out, "u:p") || strings.Contains(out, ":p@") {
				t.Errorf("%q: credentials in %q", c.raw, out)
			}
		}
	}
}

func TestUnmaskProxyURL(t *testing.T) {
	const stored = "http://u:p@proxy.example:3128"
	for _, c := range []struct {
		submitted, stored, want string
		err                     bool
	}{
		{"http://__masked__@proxy.example:3128", stored, stored, false}, // round trip keeps the credentials
		{"http://__masked__@other.example:3128", stored, "", true},      // never moved to another host
		{"https://__masked__@proxy.example:3128", stored, "", true},     // nor another scheme
		{"http://__masked__:x@proxy.example:3128", stored, "", true},    // the placeholder is not a user
		{"http://__masked__@proxy.example:3128", "", "", true},          // nothing stored to keep
		{"http://__masked__@proxy.example:3128", "http://proxy.example:3128", "", true},
		{"http://u2:p2@proxy.example:3128", stored, "http://u2:p2@proxy.example:3128", false},
		{"http://proxy.example:3128", stored, "http://proxy.example:3128", false},
		{"", stored, "", false},
		{"not a url", stored, "not a url", false}, // left to ValidateProxyURL
	} {
		got, err := UnmaskProxyURL(c.submitted, c.stored)
		if (err != nil) != c.err || (!c.err && got != c.want) {
			t.Errorf("UnmaskProxyURL(%q, %q) = %q, %v", c.submitted, c.stored, got, err)
		}
	}
}

func TestValidateProxyURLNeverQuotesItsInput(t *testing.T) {
	for _, raw := range []string{
		"http://canaryuser:canarypw@",
		"canaryuser:canarypw@proxy.example:3128",
		"ftp://canaryuser:canarypw@proxy.example",
		"http://canaryuser:canarypw@proxy.example:%zz",
		"http://canaryuser:canarypw@[::1",
		"://canaryuser:canarypw@proxy.example",
	} {
		_, err := ValidateProxyURL(raw)
		if err == nil {
			t.Errorf("%q accepted", raw)
		} else if strings.Contains(err.Error(), "canary") {
			t.Errorf("%q: error quotes the input: %v", raw, err)
		}
	}
}
