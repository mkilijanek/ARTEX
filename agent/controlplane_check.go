package agent

import (
	"context"
	"errors"
	"net/netip"

	"github.com/mkilijanek/artex/db"
)

// ControlPlaneDenied reports whether host:port, at any of addrs, is an address the
// WebFetch egress denylist protects: cloud metadata ranges, ARTEX's own listen and
// recording-proxy ports on local addresses, the database endpoints and the panel
// never-list (loopback, interface subnets and reserved space on every port). It is the
// same check Check applies to fetch targets, for callers that dial an address
// outside WebFetch (the web-search Test button's proxy, GHSA-rp7j). An incomplete
// control-plane description (endpoints not captured, unreadable interfaces) is an
// error: fail closed.
func ControlPlaneDenied(ctx context.Context, cp ControlPlane, host string, port uint16, addrs []netip.Addr) (bool, error) {
	d, err := buildPanelDenylist(ctx, cp, RunInfo{})
	if err != nil {
		return true, errors.New("control-plane address list unavailable")
	}
	if d.checkName(db.NormalizeEgressHost(host), port) {
		return true, nil
	}
	for _, a := range addrs {
		if d.check(a.WithZone("").Unmap(), port) {
			return true, nil
		}
	}
	return false, nil
}
