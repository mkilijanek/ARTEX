package llmrec

import (
	"fmt"
	"log"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mkilijanek/artex/budget"
	"github.com/mkilijanek/artex/db"
)

// Process-wide usage hook: one call per recorded LLM call that belongs to a task. It is
// observe-only and receives the same content-free row that is inserted into llm_usage
// (numbers, ids, profile and model names). It cannot fail or delay a call: it returns
// nothing, its panics are contained here, and it must not do I/O.
var (
	usageHookMu sync.RWMutex
	usageHookFn func(db.LLMUsage)
	metricsFn   func(db.LLMUsage)

	usageHookPanicLog   atomic.Int64 // unix nanos of the last logged panic
	usageHookSuppressed atomic.Int64 // panics left out of the log since the last logged one
)

// usageHookPanicLogEvery limits the panic log line so a hook that panics on every call
// cannot flood the log.
const usageHookPanicLogEvery = time.Minute

// SetUsageHook installs (or, with nil, removes) the hook.
func SetUsageHook(f func(db.LLMUsage)) {
	usageHookMu.Lock()
	usageHookFn = f
	usageHookMu.Unlock()
}

// SetMetricsHook installs (or, with nil, removes) the operational metrics hook. It is separate
// from the usage hook, which belongs to the budget ledger, and under the same rules. Unlike that
// hook it also receives calls without a task id, so it counts every call offered to llm_usage.
func SetMetricsHook(f func(db.LLMUsage)) {
	usageHookMu.Lock()
	metricsFn = f
	usageHookMu.Unlock()
}

// callMetricsHook hands the row to the metrics hook, if one is installed.
func callMetricsHook(u db.LLMUsage) {
	usageHookMu.RLock()
	f := metricsFn
	usageHookMu.RUnlock()
	if f != nil {
		callContained("telemetry", f, u)
	}
}

// callUsageHook copies the hook under the lock and calls it outside it. Rows without a
// task id are ignored.
func callUsageHook(u db.LLMUsage) {
	if u.TaskID == "" {
		return
	}
	usageHookMu.RLock()
	f := usageHookFn
	usageHookMu.RUnlock()
	if f != nil {
		callContained("budget", f, u)
	}
}

// callContained calls one hook. A panic in it is recovered and logged (rate-limited, over both
// hooks) with its type, the count of panics left out since the last line and the stack, never
// with the panic value.
func callContained(name string, f func(db.LLMUsage), u db.LLMUsage) {
	defer func() {
		if r := recover(); r != nil {
			now := time.Now().UnixNano()
			last := usageHookPanicLog.Load()
			if now-last >= int64(usageHookPanicLogEvery) && usageHookPanicLog.CompareAndSwap(last, now) {
				log.Printf("[%s] hook panic (%s)%s\n%s", name, budget.PanicSummary(r), suppressedNote(usageHookSuppressed.Swap(0)), debug.Stack())
			} else {
				usageHookSuppressed.Add(1)
			}
		}
	}()
	f(u)
}

// suppressedNote says how many panics the rate limit left out of the log since the last line.
func suppressedNote(n int64) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(", %d similar panics suppressed", n)
}
