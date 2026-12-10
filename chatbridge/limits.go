package chatbridge

import (
	"sort"
	"sync"
	"time"
)

// Inbound limits for a chat app with no platform-side protection of the bot
// (Signal, ADR 0017 sections 2.3 and 2.6). The values are starting values, not
// measurements.
const (
	// DefaultRatePerMinute and DefaultRateBurst are the token bucket of one
	// allowed sender.
	DefaultRatePerMinute = 20
	DefaultRateBurst     = 5
	// MaxUnknownSenders bounds the list of senders that were turned away.
	MaxUnknownSenders = 20
	// limitNoticeEvery is the least time between two "too many messages"
	// notices to one sender.
	limitNoticeEvery = time.Minute
	maxLimiterKeys   = 256
)

// RateLimiter is a token bucket per sender. It is safe for concurrent use.
type RateLimiter struct {
	perMinute float64
	burst     float64
	now       func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens   float64
	at       time.Time
	noticeAt time.Time
}

// NewRateLimiter returns a limiter that refills perMinute tokens a minute up to
// burst. now may be nil.
func NewRateLimiter(perMinute, burst int, now func() time.Time) *RateLimiter {
	if now == nil {
		now = time.Now
	}
	return &RateLimiter{perMinute: float64(perMinute), burst: float64(burst), now: now, buckets: map[string]*bucket{}}
}

// Allow takes one token for key. When none is left it returns false, and
// notify is true for the first refusal in limitNoticeEvery, so the sender is
// told once instead of once per message.
func (l *RateLimiter) Allow(key string) (ok, notify bool) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= maxLimiterKeys {
			clear(l.buckets) // keys are allowed senders only; this is a safety bound
		}
		b = &bucket{tokens: l.burst, at: now}
		l.buckets[key] = b
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.at).Minutes()*l.perMinute)
	b.at = now
	if b.tokens >= 1 {
		b.tokens--
		return true, false
	}
	if b.noticeAt.IsZero() || now.Sub(b.noticeAt) >= limitNoticeEvery {
		b.noticeAt = now
		return false, true
	}
	return false, false
}

// UnknownSender is a sender that was turned away, for the operator to allow.
type UnknownSender struct {
	// ID is the sender's id (a Signal account UUID).
	ID string `json:"id"`
	// Name is the sender's own display name: untrusted text, for display only.
	Name     string    `json:"name,omitempty"`
	Count    int       `json:"count"`
	LastSeen time.Time `json:"last_seen"`
}

// unknownList keeps the last MaxUnknownSenders turned-away senders, in memory.
type unknownList struct {
	m map[string]*UnknownSender
}

func (u *unknownList) note(id, name string, at time.Time) {
	if u.m == nil {
		u.m = map[string]*UnknownSender{}
	}
	if e := u.m[id]; e != nil {
		e.Count++
		e.LastSeen = at
		if name != "" {
			e.Name = name
		}
		return
	}
	if len(u.m) >= MaxUnknownSenders {
		oldest := ""
		for k, e := range u.m {
			if oldest == "" || e.LastSeen.Before(u.m[oldest].LastSeen) {
				oldest = k
			}
		}
		delete(u.m, oldest)
	}
	u.m[id] = &UnknownSender{ID: id, Name: name, Count: 1, LastSeen: at}
}

func (u *unknownList) list() []UnknownSender {
	out := make([]UnknownSender, 0, len(u.m))
	for _, e := range u.m {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}
