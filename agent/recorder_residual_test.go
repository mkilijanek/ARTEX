package agent

import (
	"context"
	"net/netip"
	"testing"
)

// DOCUMENTED RESIDUAL of the recorder itself (Q-RECORDER-REBIND, #559: the panel tools send it
// no host name unless its upstream is verified remote, recorder_rebind.go); see
// SECURITY.md, "Loopback through the recording proxy".
//
// The recorder's dial check uses the control-plane denylist, not the panel never-list. So
// with capture on and no global proxy, a rebinding name that passed the panel tool's check
// can still be dialled on loopback (or the panel's own subnet) on a port that is not ARTEX's.
// This test pins that behaviour, it does not endorse it: if the recorder's list changes, it
// fails, and this comment, SECURITY.md and CHANGELOG.md have to change with it.
func TestRecorderDialResidualLoopbackOnOtherPortsAllowed(t *testing.T) {
	setTestTargetPolicy(t, staticRules(nil, nil), testControlPlane("1", nil), false)
	cp := currentTargetPolicy().cp
	cp.ListenAddr = ":8787"
	cp.InterfacePrefixes = func() ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")}, nil
	}
	SetTargetPolicy(staticRules(nil, nil), cp, false)
	ResetRecorderDialCache()
	t.Cleanup(ResetRecorderDialCache)

	for addr, want := range map[string]bool{
		// refused: ARTEX's own port under every loopback and unspecified spelling, and metadata
		"127.0.0.1:8787":     true,
		"[::1]:8787":         true,
		"0.0.0.0:8787":       true,
		"[::]:8787":          true,
		"169.254.169.254:80": true,
		// allowed (the residual): everything else the panel never-list would refuse
		"127.0.0.1:9999": false,
		"[::1]:9999":     false,
		"0.0.0.0:9999":   false,
		"[::]:9999":      false,
		"10.77.0.1:9999": false,
	} {
		ap := netip.MustParseAddrPort(addr)
		denied, err := RecorderDialDenied(context.Background(), "rebind.test", ap.Addr(), ap.Port())
		if err != nil || denied != want {
			t.Errorf("%s: denied=%v err=%v, want denied=%v", addr, denied, err, want)
		}
	}
	// The same destination is refused by the panel tools' own check.
	requirePanelNever(t, chatCtx(), "http://127.0.0.1:9999/")
}
