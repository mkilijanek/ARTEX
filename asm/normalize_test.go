package asm

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

var hostVariants = []string{"www.example.com", "WWW.Example.COM", "www.example.com.", " www.example.com "}

func TestBreakerHostVariantsShareState(t *testing.T) {
	b := newTestBreaker(newFakeClock())
	var stop *StopInfo
	for i, h := range hostVariants[:3] {
		stop = b.Record(h, Observation{Status: 500})
		if i < 2 && stop != nil {
			t.Fatal("tripped early")
		}
	}
	if stop == nil || stop.Host != "www.example.com" {
		t.Fatalf("variants did not accumulate on one host: %+v", stop)
	}
	for _, h := range hostVariants {
		if a, _ := b.Allowed(h); a {
			t.Errorf("%q bypasses HOST_STOPPED", h)
		}
	}
	// IPv6 forms share state too.
	for _, h := range []string{"2001:db8::1", "[2001:DB8::1]", "::ffff:203.0.113.9"} {
		b.Record(h, Observation{Status: 500})
	}
	if a, _ := b.Allowed("2001:db8::1"); !a {
		t.Error("only 2 of 3 5xx on 2001:db8::1 so far")
	}
	b.Record("[2001:db8::1]", Observation{Status: 500})
	if a, _ := b.Allowed("2001:DB8::1"); a {
		t.Error("bracketed and bare IPv6 must share a breaker")
	}
}

func TestLimiterHostVariantsShareBucketAndConns(t *testing.T) {
	clk := newFakeClock()
	lim := limiterFor(1, 100, 1, clk) // burst 1, 1 conn
	rel, err := lim.Acquire(context.Background(), "www.example.com", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rel()
	// A spelling variant must not get a fresh bucket.
	if _, err := lim.Acquire(context.Background(), "WWW.EXAMPLE.COM.", 0); !errors.Is(err, ErrRateWaitTimeout) {
		t.Fatalf("variant got its own bucket: %v", err)
	}
	// ...nor a fresh connection slot.
	rel, err = lim.Acquire(context.Background(), "www.example.com", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := lim.Acquire(ctx, "Www.Example.Com", time.Minute); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("variant got its own connection slot: %v", err)
	}
	rel()
	if len(lim.hosts) != 1 {
		t.Errorf("limiter tracks %d hosts, want 1", len(lim.hosts))
	}
}

func TestDiffInventoryReconciliation(t *testing.T) {
	a := asset("www.example.com")
	a.IPs = []string{"203.0.113.10"}
	b := asset("shadow.example.com")
	b.IPs = []string{"203.0.113.11"}
	c := asset("byip.example.com")
	c.IPs = []string{"203.0.113.12"}
	cur := Snapshot{Assets: []Asset{a, b, c}}
	inv := []string{"WWW.example.com.", "203.0.113.12", "old.example.com", "203.0.113.99", "not a host", ""}

	t.Run("complete", func(t *testing.T) {
		ch := Diff(Snapshot{}, cur, DiffOptions{Complete: true, Inventory: inv}).Changes
		if !reflect.DeepEqual(ch.ShadowITCandidates, []string{"shadow.example.com"}) {
			t.Errorf("shadow %v", ch.ShadowITCandidates)
		}
		if !reflect.DeepEqual(ch.PossiblyDecommissioned, []string{"203.0.113.99", "old.example.com"}) {
			t.Errorf("decommissioned %v", ch.PossiblyDecommissioned)
		}
	})
	t.Run("partial run does not claim decommissioning", func(t *testing.T) {
		ch := Diff(Snapshot{}, cur, DiffOptions{Complete: false, Inventory: inv}).Changes
		if len(ch.ShadowITCandidates) != 1 || len(ch.PossiblyDecommissioned) != 0 {
			t.Errorf("%+v", ch)
		}
	})
	t.Run("no inventory uploaded", func(t *testing.T) {
		ch := Diff(Snapshot{}, cur, DiffOptions{Complete: true}).Changes
		if len(ch.ShadowITCandidates)+len(ch.PossiblyDecommissioned) != 0 {
			t.Errorf("lists computed without an inventory: %+v", ch)
		}
	})
	t.Run("empty inventory flags everything", func(t *testing.T) {
		ch := Diff(Snapshot{}, cur, DiffOptions{Complete: true, Inventory: []string{}}).Changes
		if len(ch.ShadowITCandidates) != 3 {
			t.Errorf("%+v", ch)
		}
	})
}
