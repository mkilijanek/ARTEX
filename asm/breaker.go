package asm

import (
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"
)

// Why a host was stopped.
const (
	StopConsecutive5xx = "consecutive_5xx"
	StopLatency        = "latency"
	StopWAFBlock       = "waf_block"
)

const (
	// latencyBaselineSamples: ADR 4.5 "the host's first-three-request median".
	latencyBaselineSamples = 3
	// minLatencyBaseline floors the baseline median so a host answering in
	// microseconds does not trip on ordinary jitter (this package's own
	// choice; the ADR does not address a near-zero median).
	minLatencyBaseline = 10 * time.Millisecond
)

// Observation is one finished request to a host. Failed marks a transport
// error (no status, no meaningful latency); it counts toward nothing.
type Observation struct {
	Status  int
	Latency time.Duration
	Failed  bool
}

// StopInfo records why and when a host was stopped, for actions.log and the
// "skipped due to stop conditions" part of summary.md.
type StopInfo struct {
	Host   string
	Reason string
	Detail string
	At     time.Time
}

// Breaker is the per-host circuit breaker (ADR 4.5). Once a host is stopped it
// stays stopped for the rest of the run: there is no half-open state and no
// retry path ("do not retry around the block").
type Breaker struct {
	cfg   StopConditions
	clock Clock

	mu    sync.Mutex
	hosts map[string]*hostState
}

type hostState struct {
	consec5xx int
	wafCount  int
	baseline  []time.Duration // first latencyBaselineSamples latencies
	median    time.Duration
	stopped   *StopInfo
}

// NewBreaker builds a breaker from validated stop conditions.
func NewBreaker(cfg StopConditions, clock Clock) *Breaker {
	if clock == nil {
		clock = SystemClock{}
	}
	return &Breaker{cfg: cfg, clock: clock, hosts: map[string]*hostState{}}
}

// Allowed reports whether active calls to host may continue. When it returns
// false the tool answers HOST_STOPPED and the StopInfo explains why.
//
// Hosts are keyed by NormalizeHost, so a model cannot get past HOST_STOPPED by
// changing case or adding a trailing dot. Keying by name versus by checked IP
// is not decided here (phase 4).
func (b *Breaker) Allowed(host string) (bool, *StopInfo) {
	host = hostKey(host)
	b.mu.Lock()
	defer b.mu.Unlock()
	if st := b.hosts[host]; st != nil && st.stopped != nil {
		c := *st.stopped
		return false, &c
	}
	return true, nil
}

// Record feeds one observation and returns the StopInfo if this observation
// stopped the host (nil otherwise, also nil if it was already stopped).
//
// Rules:
//   - consecutive_5xx: N 5xx responses in a row; any non-5xx response resets
//     the counter.
//   - latency: after the first three timed requests set a baseline (their
//     median, floored at 10 ms), a response slower than latency_factor times
//     the baseline stops the host.
//   - waf_block: N responses with a status from waf_block_statuses. The ADR
//     says "N WAF-like responses" without "consecutive" (unlike the 5xx rule),
//     so this counts the total for the run, not a streak.
//
// Failed observations (transport errors) change no counter.
func (b *Breaker) Record(host string, o Observation) *StopInfo {
	host = hostKey(host)
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.hosts[host]
	if st == nil {
		st = &hostState{}
		b.hosts[host] = st
	}
	if st.stopped != nil || o.Failed {
		return nil
	}
	stop := func(reason, detail string) *StopInfo {
		st.stopped = &StopInfo{Host: host, Reason: reason, Detail: detail, At: b.clock.Now()}
		c := *st.stopped
		return &c
	}

	if o.Status >= 500 && o.Status <= 599 {
		st.consec5xx++
	} else {
		st.consec5xx = 0
	}
	if st.consec5xx >= b.cfg.Consecutive5xx {
		return stop(StopConsecutive5xx, fmt.Sprintf("%d consecutive 5xx responses (last %d)", st.consec5xx, o.Status))
	}

	if slices.Contains(b.cfg.WAFBlockStatuses, o.Status) {
		st.wafCount++
		if st.wafCount >= b.cfg.WAFBlockCount {
			return stop(StopWAFBlock, fmt.Sprintf("%d responses with a blocking status (last %d)", st.wafCount, o.Status))
		}
	}

	if len(st.baseline) < latencyBaselineSamples {
		st.baseline = append(st.baseline, o.Latency)
		if len(st.baseline) == latencyBaselineSamples {
			s := slices.Clone(st.baseline)
			slices.Sort(s)
			st.median = max(s[1], minLatencyBaseline)
		}
		return nil
	}
	if limit := time.Duration(b.cfg.LatencyFactor * float64(st.median)); o.Latency > limit {
		return stop(StopLatency, fmt.Sprintf("latency %s above %.4gx the baseline median %s", o.Latency, b.cfg.LatencyFactor, st.median))
	}
	return nil
}

// Stopped lists every stopped host, sorted by host, for actions.log and
// summary.md.
func (b *Breaker) Stopped() []StopInfo {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []StopInfo
	for _, st := range b.hosts {
		if st.stopped != nil {
			out = append(out, *st.stopped)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}
