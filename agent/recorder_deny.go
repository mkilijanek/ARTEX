package agent

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/mkilijanek/artex/db"
)

// recorderDenyTTL bounds how long one built denylist serves the recorder's
// dials: building it enumerates interfaces and resolves the database hosts,
// too much for every address of every dial, while interface and database
// addresses change rarely. ResetRecorderDialCache drops it at once.
var recorderDenyTTL = 10 * time.Second

var recorderDeny struct {
	mu    sync.Mutex
	d     *denylist
	built time.Time
}

// ResetRecorderDialCache makes the next RecorderDialDenied build the denylist
// from the control plane registered now; the server calls it whenever it
// registers the target policy.
func ResetRecorderDialCache() {
	recorderDeny.mu.Lock()
	recorderDeny.d = nil
	recorderDeny.mu.Unlock()
}

func recorderDenylist(ctx context.Context) (*denylist, error) {
	recorderDeny.mu.Lock()
	defer recorderDeny.mu.Unlock()
	if recorderDeny.d != nil && time.Since(recorderDeny.built) < recorderDenyTTL {
		return recorderDeny.d, nil
	}
	d, err := buildDenylist(ctx, currentTargetPolicy().cp, RunInfo{})
	if err != nil {
		recorderDeny.d = nil // never serve an older list after a failure
		return nil, err
	}
	recorderDeny.d, recorderDeny.built = d, time.Now()
	return d, nil
}

// RecorderDialDenied reports whether the in-panel recording proxy must refuse
// to dial ip:port for host (EXTRA recorder-rebind, #842). It applies the
// control-plane denylist WebFetch uses (metadata ranges, ARTEX's own ports on
// local addresses, the database endpoints), built from the control plane the
// server registered with SetTargetPolicy. An error (no control plane yet, the
// database endpoints not captured, interfaces not readable) means the caller
// must refuse: the list cannot say what to protect.
func RecorderDialDenied(ctx context.Context, host string, ip netip.Addr, port uint16) (bool, error) {
	d, err := recorderDenylist(ctx)
	if err != nil {
		return true, err
	}
	if d.checkName(db.NormalizeEgressHost(host), port) {
		return true, nil
	}
	return d.check(ip.WithZone("").Unmap(), port), nil
}
