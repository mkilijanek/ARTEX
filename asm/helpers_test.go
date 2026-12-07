package asm

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

// fakeClock is a manual clock: Sleep advances time instead of blocking.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	sleeps []time.Duration
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 7, 22, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.sleeps = append(c.sleeps, d)
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return nil
}

// fakeResolver serves canned resolutions and counts lookups per name.
type fakeResolver struct {
	mu    sync.Mutex
	table map[string]Resolution
	calls map[string]int
}

func newFakeResolver(table map[string]Resolution) *fakeResolver {
	return &fakeResolver{table: table, calls: map[string]int{}}
}

func (r *fakeResolver) Resolve(_ context.Context, name string) (Resolution, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls[name]++
	res, ok := r.table[name]
	if !ok {
		return Resolution{}, fmt.Errorf("no such host %s", name)
	}
	return res, nil
}

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func res(ss ...string) Resolution { return Resolution{Addrs: addrs(ss...)} }

const testUA = "ASM-agent/1.0 (+security@example.com)"
