package cmdpolicy

import (
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Crafted commands cannot make Decode spend unbounded time or memory: it gives up
// (ErrIncomplete, so the call fails closed) within its budget.
func TestDecodeIsBounded(t *testing.T) {
	braces := strings.Repeat("{a,b}", 12)
	cases := map[string]string{
		"brace product with 50 KB":   braces + strings.Repeat("x", 50<<10),
		"brace product with 200 KB":  braces + strings.Repeat("x", MaxInput-len(braces)-1),
		"40k nested braces":          strings.Repeat("{", 40000) + "a,b" + strings.Repeat("}", 40000),
		"120k nested braces":         strings.Repeat("{", 120000) + "a,b" + strings.Repeat("}", 120000),
		"many words with braces":     strings.Repeat("{a,b}{c,d} ", 20000),
		"wrapper chain with padding": strings.Repeat("xargs ", 4000) + "rm " + strings.Repeat("y", 200000),
	}
	for name, cmd := range cases {
		if len(cmd) > MaxInput {
			cmd = cmd[:MaxInput]
		}
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		d := Decode(cmd)
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)
		alloc := after.TotalAlloc - before.TotalAlloc
		t.Logf("%s: %v, %d MiB allocated, err=%v", name, elapsed, alloc>>20, d.Err)
		// Generous for -race on a loaded host; the budget itself stops at MaxTime.
		if elapsed > 2*time.Second {
			t.Errorf("%s: took %v", name, elapsed)
		}
		if alloc > 256<<20 {
			t.Errorf("%s: allocated %d MiB in total", name, alloc>>20)
		}
		if d.Err != nil && !errors.Is(d.Err, ErrIncomplete) {
			t.Errorf("%s: error %v is not ErrIncomplete", name, d.Err)
		}
	}
}
