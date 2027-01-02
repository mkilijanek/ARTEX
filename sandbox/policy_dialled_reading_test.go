package sandbox

import (
	"context"
	"testing"
)

// The egress policy reads an address only as a resolver dials it: a spelling that is not a plain
// address (octal, hex, short) is a name, and a name is not admitted by a CIDR or IP scope.
func TestScopeNeverAdmitsAnAlternativeSpellingOfAnAddress(t *testing.T) {
	pol, err := NewEgressPolicy("t", nil, []string{"10.0.0.0/8", "10.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"010.0.0.1", "0x0a.0.0.1", "10.1", "167772161", "012.0.0.1"} {
		if _, err := pol.ResolveAndCheck(context.Background(), h); err == nil {
			t.Errorf("ResolveAndCheck admitted %q", h)
		}
		if err := pol.CheckURL(context.Background(), "http://"+h+"/"); err == nil {
			t.Errorf("CheckURL admitted %q", h)
		}
		if _, err := pol.AllowedAddrs(h, nil); err == nil {
			t.Errorf("AllowedAddrs admitted %q", h)
		}
	}
	if _, err := pol.ResolveAndCheck(context.Background(), "10.0.0.1"); err != nil {
		t.Errorf("the plain address: %v", err)
	}
}
