package asm

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func limiterFor(rpsHost, rpsGlobal float64, conns int, clk Clock) *Limiter {
	l := DefaultLimits(testUA)
	l.RPSPerHost, l.RPSGlobal, l.MaxConnsPerHost = rpsHost, rpsGlobal, conns
	return NewLimiter(l, clk)
}

func TestLimiterPerHostRate(t *testing.T) {
	clk := newFakeClock()
	lim := limiterFor(2, 100, 4, clk) // burst 2, one more token every 500ms
	start := clk.Now()
	var elapsed []time.Duration
	for i := 0; i < 6; i++ {
		rel, err := lim.Acquire(context.Background(), "a.example.com", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		rel()
		elapsed = append(elapsed, clk.Now().Sub(start))
	}
	want := []time.Duration{0, 0, 500 * time.Millisecond, time.Second, 1500 * time.Millisecond, 2 * time.Second}
	for i := range want {
		if elapsed[i] != want[i] {
			t.Errorf("request %d at %v, want %v", i, elapsed[i], want[i])
		}
	}
}

func TestLimiterHostsAreIndependentButShareGlobal(t *testing.T) {
	clk := newFakeClock()
	lim := limiterFor(5, 2, 4, clk) // global burst 2, 0.5s per token
	start := clk.Now()
	for _, h := range []string{"a", "b", "c", "d"} {
		rel, err := lim.Acquire(context.Background(), h+".example.com", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		rel()
	}
	// 4 distinct hosts, each well under its own limit; the global bucket
	// (burst 2) forces the last two to wait 0.5s and 1s.
	if got := clk.Now().Sub(start); got != time.Second {
		t.Errorf("global limiter total wait %v, want 1s", got)
	}
}

func TestLimiterRateWaitTimeoutConsumesNothing(t *testing.T) {
	clk := newFakeClock()
	lim := limiterFor(1, 100, 4, clk) // burst 1, 1s per token
	if rel, err := lim.Acquire(context.Background(), "h", time.Minute); err != nil {
		t.Fatal(err)
	} else {
		rel()
	}
	// Next token is 1s away: a 100ms budget must fail without advancing time...
	before := clk.Now()
	_, err := lim.Acquire(context.Background(), "h", 100*time.Millisecond)
	if !errors.Is(err, ErrRateWaitTimeout) {
		t.Fatalf("err = %v", err)
	}
	if !clk.Now().Equal(before) {
		t.Error("failed acquire slept")
	}
	// ...and must not have taken the token: a patient caller waits exactly 1s.
	rel, err := lim.Acquire(context.Background(), "h", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rel()
	if got := clk.Now().Sub(before); got != time.Second {
		t.Errorf("wait %v, want 1s (a timed-out acquire leaked a reservation)", got)
	}
}

func TestLimiterTokensRefillWithTime(t *testing.T) {
	clk := newFakeClock()
	lim := limiterFor(1, 100, 4, clk)
	rel, _ := lim.Acquire(context.Background(), "h", time.Minute)
	rel()
	clk.Advance(10 * time.Second) // refill caps at the burst of 1
	before := clk.Now()
	for i := 0; i < 2; i++ {
		rel, err := lim.Acquire(context.Background(), "h", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		rel()
	}
	if got := clk.Now().Sub(before); got != time.Second {
		t.Errorf("idle time must not bank more than the burst: waited %v", got)
	}
}

func TestLimiterMaxConns(t *testing.T) {
	clk := newFakeClock()
	lim := limiterFor(10, 100, 2, clk)
	r1, err := lim.Acquire(context.Background(), "h", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := lim.Acquire(context.Background(), "h", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// Third on the same host blocks until ctx is done.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := lim.Acquire(ctx, "h", time.Minute); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("third acquire: %v", err)
	}
	// Another host is unaffected.
	r3, err := lim.Acquire(context.Background(), "other", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	r3()
	// Releasing frees a slot.
	r1()
	r4, err := lim.Acquire(context.Background(), "h", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	r4()
	r2()
}

func TestLimiterFailedReserveReleasesConnSlot(t *testing.T) {
	clk := newFakeClock()
	lim := limiterFor(1, 100, 1, clk)
	rel, _ := lim.Acquire(context.Background(), "h", time.Minute)
	rel()
	for i := 0; i < 3; i++ { // would deadlock on the 2nd if the slot leaked
		if _, err := lim.Acquire(context.Background(), "h", 0); !errors.Is(err, ErrRateWaitTimeout) {
			t.Fatalf("iteration %d: %v", i, err)
		}
	}
}

func TestLimiterContextCancelledWhileSleeping(t *testing.T) {
	clk := newFakeClock()
	lim := limiterFor(1, 100, 1, clk)
	rel, _ := lim.Acquire(context.Background(), "h", time.Minute)
	rel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := lim.Acquire(ctx, "h", time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

// Parallel callers cannot burst past the budget: N goroutines on one host
// together take at least (N-burst)/rate of (fake) time.
func TestLimiterParallelCannotBurst(t *testing.T) {
	clk := newFakeClock()
	lim := limiterFor(2, 100, 4, clk)
	start := clk.Now()
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, err := lim.Acquire(context.Background(), "h", time.Hour)
			if err == nil {
				rel()
			}
		}()
	}
	wg.Wait()
	// 10 requests, burst 2, 2 rps: the 10th is reserved 4s out.
	if got := clk.Now().Sub(start); got < 4*time.Second {
		t.Errorf("10 parallel requests finished after %v, want >= 4s", got)
	}
}
