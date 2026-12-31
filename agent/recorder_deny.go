package agent

import (
	"context"
	"net/netip"

	"github.com/mkilijanek/artex/db"
)

// RecorderDialDenied reports whether the in-panel recording proxy must refuse
// to dial ip:port for host (EXTRA recorder-rebind, #842). It applies the
// control-plane denylist WebFetch uses (metadata ranges, ARTEX's own ports on
// local addresses, the database endpoints), built from the control plane the
// server registered with SetTargetPolicy. An error (no control plane yet, the
// database endpoints not captured, interfaces not readable) means the caller
// must refuse: the list cannot say what to protect.
func RecorderDialDenied(ctx context.Context, host string, ip netip.Addr, port uint16) (bool, error) {
	d, err := buildDenylist(ctx, currentTargetPolicy().cp, RunInfo{})
	if err != nil {
		return true, err
	}
	if d.checkName(db.NormalizeEgressHost(host), port) {
		return true, nil
	}
	return d.check(ip.WithZone("").Unmap(), port), nil
}
