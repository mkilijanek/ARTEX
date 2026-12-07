package asm

import (
	"testing"
	"time"
)

func newTestBreaker(clk Clock) *Breaker {
	return NewBreaker(DefaultLimits(testUA).Stop, clk) // 3x 5xx, factor 5, [403,429] x3
}

func ok(ms int) Observation {
	return Observation{Status: 200, Latency: time.Duration(ms) * time.Millisecond}
}

func TestBreakerConsecutive5xx(t *testing.T) {
	b := newTestBreaker(newFakeClock())
	for _, o := range []Observation{{Status: 500}, {Status: 502}} {
		if b.Record("h", o) != nil {
			t.Fatal("tripped early")
		}
	}
	if b.Record("h", ok(10)) != nil { // a 200 resets the streak
		t.Fatal("tripped on 200")
	}
	b.Record("h", Observation{Status: 503})
	b.Record("h", Observation{Status: 500})
	si := b.Record("h", Observation{Status: 504})
	if si == nil || si.Reason != StopConsecutive5xx || si.Host != "h" {
		t.Fatalf("stop = %+v", si)
	}
	allowed, info := b.Allowed("h")
	if allowed || info == nil || info.Reason != StopConsecutive5xx {
		t.Errorf("Allowed = %v %+v", allowed, info)
	}
	if a, _ := b.Allowed("other"); !a {
		t.Error("other host must be unaffected")
	}
}

func TestBreakerStaysStopped(t *testing.T) {
	b := newTestBreaker(newFakeClock())
	for i := 0; i < 3; i++ {
		b.Record("h", Observation{Status: 500})
	}
	if b.Record("h", ok(1)) != nil {
		t.Error("a stopped host must not re-report")
	}
	if a, _ := b.Allowed("h"); a {
		t.Error("a healthy response must not reopen a stopped host")
	}
}

func TestBreakerLatency(t *testing.T) {
	tests := []struct {
		name      string
		latencies []int // ms
		wantStop  bool
	}{
		{"steady", []int{100, 100, 100, 100, 450}, false},
		{"exactly 5x is not above", []int{100, 100, 100, 500}, false},
		{"above 5x", []int{100, 100, 100, 501}, true},
		{"median not mean", []int{100, 100, 1000, 450}, false}, // median 100, 450 < 500
		{"median not mean, trips", []int{100, 100, 1000, 600}, true},
		{"slow inside baseline window cannot trip", []int{100, 100, 5000}, false},
		{"tiny median is floored", []int{1, 1, 1, 40}, false}, // floor 10ms -> limit 50ms
		{"tiny median floored, trips", []int{1, 1, 1, 60}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := newTestBreaker(newFakeClock())
			var stopped *StopInfo
			for _, ms := range tc.latencies {
				if s := b.Record("h", ok(ms)); s != nil {
					stopped = s
				}
			}
			if (stopped != nil) != tc.wantStop {
				t.Fatalf("stopped = %+v, want %v", stopped, tc.wantStop)
			}
			if stopped != nil && stopped.Reason != StopLatency {
				t.Errorf("reason %q", stopped.Reason)
			}
		})
	}
}

func TestBreakerWAFCountsTotalNotStreak(t *testing.T) {
	b := newTestBreaker(newFakeClock())
	seq := []Observation{{Status: 403}, ok(10), {Status: 429}, ok(10), ok(10)}
	for _, o := range seq {
		if b.Record("h", o) != nil {
			t.Fatal("tripped early")
		}
	}
	si := b.Record("h", Observation{Status: 403}) // third blocking status overall
	if si == nil || si.Reason != StopWAFBlock {
		t.Fatalf("stop = %+v", si)
	}
}

func TestBreakerCustomWAFStatuses(t *testing.T) {
	cfg := DefaultLimits(testUA).Stop
	cfg.WAFBlockStatuses, cfg.WAFBlockCount = []int{599}, 1
	b := NewBreaker(cfg, newFakeClock())
	if b.Record("h", Observation{Status: 403}) != nil {
		t.Error("403 is not in the custom list")
	}
	if b.Record("h", Observation{Status: 599}) == nil {
		t.Error("599 should trip with count 1")
	}
}

func TestBreakerFailedObservationsIgnored(t *testing.T) {
	b := newTestBreaker(newFakeClock())
	for i := 0; i < 10; i++ {
		if b.Record("h", Observation{Failed: true, Status: 500, Latency: time.Hour}) != nil {
			t.Fatal("transport errors must not trip the breaker")
		}
	}
}

func TestBreakerStoppedListAndTimestamp(t *testing.T) {
	clk := newFakeClock()
	b := newTestBreaker(clk)
	clk.Advance(time.Minute)
	for _, h := range []string{"zeta", "alpha"} {
		for i := 0; i < 3; i++ {
			b.Record(h, Observation{Status: 500})
		}
	}
	b.Record("fine", ok(5))
	got := b.Stopped()
	if len(got) != 2 || got[0].Host != "alpha" || got[1].Host != "zeta" {
		t.Fatalf("Stopped = %+v", got)
	}
	if !got[0].At.Equal(clk.Now()) || got[0].Detail == "" {
		t.Errorf("info %+v", got[0])
	}
}
