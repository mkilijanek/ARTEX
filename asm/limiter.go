package asm

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"
)

// ErrRateWaitTimeout is returned when a slot would only become free after the
// caller's maximum wait. The tool layer maps it to RATE_WAIT_TIMEOUT.
var ErrRateWaitTimeout = errors.New("asm: " + ReasonRateWaitTimeout)

// bucket is a token bucket that allows reservations into the future (tokens
// may go negative), so concurrent callers queue behind each other instead of
// bursting.
type bucket struct {
	rate   float64 // tokens per second
	burst  float64
	tokens float64
	last   time.Time
}

func newBucket(rate float64, now time.Time) *bucket {
	burst := math.Max(1, math.Ceil(rate))
	return &bucket{rate: rate, burst: burst, tokens: burst, last: now}
}

func (b *bucket) refill(now time.Time) {
	if el := now.Sub(b.last); el > 0 {
		b.tokens = math.Min(b.burst, b.tokens+el.Seconds()*b.rate)
		b.last = now
	}
}

// delay is how long until one token is available (after refill).
func (b *bucket) delay() time.Duration {
	if b.tokens >= 1 {
		return 0
	}
	return time.Duration(math.Ceil((1 - b.tokens) / b.rate * float64(time.Second)))
}

// Limiter enforces rps_per_host, rps_global and max_conns_per_host (ADR 4.5).
// It blocks the tool call until a slot is free, with a bounded wait, so the
// model cannot burst by calling tools in parallel.
type Limiter struct {
	clock    Clock
	perHost  float64
	maxConns int

	mu     sync.Mutex
	global *bucket
	hosts  map[string]*hostLimiter
}

type hostLimiter struct {
	b     *bucket
	conns chan struct{}
}

// NewLimiter builds a limiter from validated limits.
func NewLimiter(l Limits, clock Clock) *Limiter {
	if clock == nil {
		clock = SystemClock{}
	}
	return &Limiter{
		clock:    clock,
		perHost:  l.RPSPerHost,
		maxConns: l.MaxConnsPerHost,
		global:   newBucket(l.RPSGlobal, clock.Now()),
		hosts:    map[string]*hostLimiter{},
	}
}

func (l *Limiter) host(h string, now time.Time) *hostLimiter {
	hl, ok := l.hosts[h]
	if !ok {
		hl = &hostLimiter{b: newBucket(l.perHost, now), conns: make(chan struct{}, l.maxConns)}
		l.hosts[h] = hl
	}
	return hl
}

// Acquire reserves one request slot for host: a connection slot (waiting for
// one until ctx is done), then a rate slot on the per-host and the global
// bucket (waiting at most maxWait). The returned release function must be
// called when the request finished. On error nothing is held and no token is
// consumed.
//
// host is normalised with NormalizeHost, so case, a trailing dot and the IPv6
// bracket or mapped forms share one bucket. Keying by name versus by checked
// IP (two vhosts on one IP, a name and its IP literal) is NOT decided here; it
// is left to phase 4, where the active tools are written.
func (l *Limiter) Acquire(ctx context.Context, host string, maxWait time.Duration) (release func(), err error) {
	host = hostKey(host)
	l.mu.Lock()
	hl := l.host(host, l.clock.Now())
	l.mu.Unlock()

	select {
	case hl.conns <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	free := func() { <-hl.conns }

	wait, err := l.reserve(hl, maxWait)
	if err != nil {
		free()
		return nil, err
	}
	if wait > 0 {
		if err := l.clock.Sleep(ctx, wait); err != nil {
			free()
			return nil, err
		}
	}
	return free, nil
}

// reserve consumes one token from both buckets and returns how long the
// caller must wait before using it. It consumes nothing when the wait would
// exceed maxWait.
func (l *Limiter) reserve(hl *hostLimiter, maxWait time.Duration) (time.Duration, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock.Now()
	hl.b.refill(now)
	l.global.refill(now)
	wait := max(hl.b.delay(), l.global.delay())
	if wait > maxWait {
		return 0, ErrRateWaitTimeout
	}
	hl.b.tokens--
	l.global.tokens--
	return wait, nil
}
