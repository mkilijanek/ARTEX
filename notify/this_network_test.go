package notify

import (
	"net"
	"testing"
)

// GHSA-663x: "this network" 0.0.0.0/8 (RFC 1122 §3.2.1.3; Linux delivers 0.0.0.0 to the
// local host) is refused like loopback, in every spelling, by the dial guard and the
// configuration-time check; the escape hatch for local relays opens it like loopback.
func TestNotifyGuardRefusesThisNetwork(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	for _, v4 := range []string{"0.0.0.0", "0.0.0.1", "0.1.2.3", "0.255.255.255"} {
		for form, s := range embedV4(v4) {
			t.Run(v4+"/"+form+"/"+s, func(t *testing.T) {
				if !isBlockedDialIP(net.ParseIP(s)) {
					t.Fatalf("%s (%s of %s) is not refused", s, form, v4)
				}
				if err := blockInternalDial("tcp", net.JoinHostPort(s, "80"), nil); err == nil {
					t.Fatalf("dial guard admits %s", s)
				}
				if err := validateHTTPURL("http://" + bracket(s) + "/hook"); err == nil {
					t.Fatalf("configuration check admits %s", s)
				}
			})
		}
	}
	for _, s := range []string{"::", "::ffff:0:0", "64:ff9b::"} {
		if !isBlockedDialIP(net.ParseIP(s)) {
			t.Fatalf("unspecified spelling %s is not refused", s)
		}
	}
	// Neighbours stay deliverable: 1.0.0.1 is public.
	for _, s := range []string{"1.0.0.1", "64:ff9b::100:1"} {
		if isBlockedDialIP(net.ParseIP(s)) {
			t.Fatalf("%s is refused", s)
		}
	}
}

func TestNotifyEscapeHatchOpensThisNetworkLikeLoopback(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	if err := blockInternalDial("tcp", "0.0.0.1:25", nil); err != nil {
		t.Fatalf("escape hatch did not open 0.0.0.1: %v", err)
	}
}
