package traffic

import (
	"strings"
	"testing"
)

// GHSA-vh6w-8q8w-qc48: a stored proxy that cannot be read safely is shown as an opaque placeholder,
// never as "" (saving the form back would clear it) and never as stored (it may hold a password).
func TestUnreadableProxyIsOpaqueAndKept(t *testing.T) {
	for _, stored := range []string{
		"proxy.internal:3128",
		"127.0.0.1:3128",
		"synthuser:synthpw@proxy.example:3128",
		"http://synthuser:1234/x@proxy.example:3128",
		"http://synthuser:12#34@proxy.example:3128",
		"http://synthuser:12?34@proxy.example:3128",
		"http://synthuser@x:12/34@proxy.example",
		"http://proxy.example:3128?token=synthpw",
		"http://proxy.example:3128/synthpw",
		"http://synthuser:synthpw@",
		"http://synthuser:synthpw@[::1",
	} {
		if got := MaskProxyUserinfo(stored); got != "__masked__" {
			t.Errorf("MaskProxyUserinfo(%q) = %q, want the placeholder", stored, got)
		}
		if got, creds := ProxyWithoutUserinfo(stored); got != "" || creds {
			t.Errorf("ProxyWithoutUserinfo(%q) = %q/%v, want nothing", stored, got, creds)
		}
		if got, err := UnmaskProxyURL("__masked__", stored); err != nil || got != stored {
			t.Errorf("UnmaskProxyURL(placeholder, %q) = %q, %v, want the stored value", stored, got, err)
		}
	}
}

// The placeholder is never stored as a value and never turns into "" (direct egress).
func TestProxyPlaceholderIsRefusedWithoutAnUnreadableStoredValue(t *testing.T) {
	for _, stored := range []string{"", "   ", "http://proxy.example:3128", "http://u:p@proxy.example:3128", "__masked__"} {
		for _, submitted := range []string{"__masked__", " __masked__ ", "__masked__x", "__masked__@proxy.example:3128"} {
			if got, err := UnmaskProxyURL(submitted, stored); err == nil {
				t.Errorf("UnmaskProxyURL(%q, %q) = %q, want a refusal", submitted, stored, got)
			}
		}
	}
	// Allowed use: an explicit empty submit clears, and a new address replaces.
	for _, submitted := range []string{"", "http://new.example:3128"} {
		if got, err := UnmaskProxyURL(submitted, "proxy.internal:3128"); err != nil || got != submitted {
			t.Errorf("UnmaskProxyURL(%q) = %q, %v", submitted, got, err)
		}
	}
	if MaskProxyUserinfo("") != "" || MaskProxyUserinfo("  ") != "" {
		t.Error("an unset proxy must be shown as unset")
	}
}

func TestReadableProxyURL(t *testing.T) {
	for _, ok := range []string{"http://proxy.example:3128", "http://u:p%40%2F@proxy.example:3128/", "socks5://u@[2001:db8::1]:1080"} {
		if !ReadableProxyURL(ok) {
			t.Errorf("%q not readable", ok)
		}
		if strings.Contains(MaskProxyUserinfo(ok), "p%40") {
			t.Errorf("%q: password shown", ok)
		}
	}
}
