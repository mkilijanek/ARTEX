package agent

import (
	"context"
	"net/netip"
	"testing"
)

// TestRecorderDialDenied: the recorder's dial check is WebFetch's
// control-plane denylist, read from the registered control plane.
func TestRecorderDialDenied(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() { SetTargetPolicy(nil, ControlPlane{}, false) })

	t.Cleanup(ResetRecorderDialCache)
	// No control plane captured yet: every dial is refused (fail closed).
	SetTargetPolicy(nil, ControlPlane{}, false)
	ResetRecorderDialCache()
	if denied, err := RecorderDialDenied(ctx, "x.test", netip.MustParseAddr("192.0.2.10"), 443); !denied || err == nil {
		t.Fatalf("without a control plane: denied=%v err=%v, want refused with an error", denied, err)
	}

	iface := netip.MustParseAddr("10.9.8.7")
	cp := ControlPlane{
		ListenAddr: ":8787", RecordingProxyAddr: "127.0.0.1:8788",
		DBEndpoints: []DBEndpoint{{Host: "db.internal", Port: 5432}}, DBCaptured: true,
		Resolver: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("172.20.0.5")}, nil
		},
		InterfaceAddrs: func() ([]netip.Addr, error) { return []netip.Addr{iface}, nil },
	}
	SetTargetPolicy(nil, cp, false)
	ResetRecorderDialCache()
	for _, c := range []struct {
		host string
		ip   string
		port uint16
		want bool
	}{
		{"rebind.test", "127.0.0.1", 8787, true},        // ARTEX listener on loopback
		{"rebind.test", "::1", 8788, true},              // recording proxy on loopback
		{"rebind.test", "::ffff:127.0.0.1", 8787, true}, // mapped form
		{"rebind.test", "10.9.8.7", 8787, true},         // an interface address
		{"rebind.test", "169.254.169.254", 80, true},    // cloud metadata
		{"rebind.test", "172.20.0.5", 5432, true},       // the database
		{"db.internal", "192.0.2.1", 5432, true},        // the database by name
		{"lab.test", "127.0.0.1", 3000, false},          // a local lab target on another port
		{"site.test", "192.0.2.10", 443, false},         // an ordinary target
	} {
		denied, err := RecorderDialDenied(ctx, c.host, netip.MustParseAddr(c.ip), c.port)
		if err != nil || denied != c.want {
			t.Errorf("%s %s:%d: denied=%v err=%v, want %v", c.host, c.ip, c.port, denied, err, c.want)
		}
	}
}

// TestRecorderDialCacheFollowsRegistration: a registration takes effect on
// the next dial once the cache is reset, and a failed build is not cached.
func TestRecorderDialCacheFollowsRegistration(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() { SetTargetPolicy(nil, ControlPlane{}, false); ResetRecorderDialCache() })
	ifaces := func() ([]netip.Addr, error) { return nil, nil }
	lo := netip.MustParseAddr("127.0.0.1")
	SetTargetPolicy(nil, ControlPlane{ListenAddr: ":9001", DBCaptured: true, InterfaceAddrs: ifaces}, false)
	ResetRecorderDialCache()
	if d, _ := RecorderDialDenied(ctx, "h", lo, 9001); !d {
		t.Fatal(":9001 should be denied")
	}
	SetTargetPolicy(nil, ControlPlane{ListenAddr: ":9002", DBCaptured: true, InterfaceAddrs: ifaces}, false)
	ResetRecorderDialCache()
	if d, _ := RecorderDialDenied(ctx, "h", lo, 9002); !d {
		t.Fatal(":9002 should be denied after the new registration")
	}
	if d, _ := RecorderDialDenied(ctx, "h", lo, 9001); d {
		t.Fatal(":9001 is no longer a control-plane port")
	}
	SetTargetPolicy(nil, ControlPlane{}, false) // DB endpoints not captured: build fails
	ResetRecorderDialCache()
	for i := 0; i < 2; i++ {
		if d, err := RecorderDialDenied(ctx, "h", lo, 3000); !d || err == nil {
			t.Fatalf("attempt %d: a failed build must refuse every time", i)
		}
	}
}
