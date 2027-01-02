package sandbox

import "testing"

// HostInScope (GHSA-8rf2-rphq-f7j4) decides by name or CIDR alone.
func TestHostInScope(t *testing.T) {
	p, err := NewEgressPolicy("7", []string{"example.com"}, []string{"192.0.2.0/24", "2001:db8::/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"example.com": true, "EXAMPLE.com": true, "a.b.example.com": true, "example.com.": true,
		"192.0.2.9": true, "[2001:db8::1]": true, "2001:db8::1": true,
		"notexample.com": false, "example.com.other.test": false, "example.co": false, "": false,
		"192.0.3.1": false, "127.0.0.1": false, "::1": false, "::ffff:192.0.3.1": false,
	} {
		if got := p.HostInScope(host); got != want {
			t.Errorf("HostInScope(%q) = %v, want %v", host, got, want)
		}
	}
	empty, err := NewEgressPolicy("8", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if empty.HostInScope("example.com") || empty.HostInScope("192.0.2.9") {
		t.Error("an empty scope admitted a host")
	}
}
