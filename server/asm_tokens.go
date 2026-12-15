package server

import (
	"context"
	"errors"
	"sync"

	"github.com/mkilijanek/artex/db"
)

// Token accounting of an ASM run (ADR 0018 section 4.5, limits.run_max_tokens).
//
// The run's LLM calls are written to llm_usage by llmrec with the run's task id (driveASMRun puts it in the context), so
// the usage of one run is the sum of the rows with that task_id. The same numbers are also added up here, in memory, from
// the per-call observer of llmrec: that is what the budget is checked against, and what is stored in the run's counters.
// Both use the one row llmrec builds for the call, so they agree.
//
// Choices where the ADR is silent:
//   - the budget counts input plus output tokens of every call of the run, without the cache reads (owner decision, issue
//     220). llmrec reports input_tokens with the cache reads included (the budget ledger derives the fresh input as input
//     minus cache read minus cache write), so each call counts max(0, input - cache read) + output. The counters
//     input_tokens, cache_read_tokens and cache_write_tokens still hold the reported numbers unchanged;
//   - the stop is checked when a call ends, so the call that crosses the limit is paid for and the next one is not made;
//   - the budget bounds only the model: when it is used up the LLM stage ends with the status token_budget
//     (llm_stage:token_budget) and the run finalizes on its deterministic coverage, complete or partial
//     (asm_pipeline.go, ADR 0022 C6).

// errASMTokenBudget is the cancellation cause of the LLM stage of a run that used its token budget.
var errASMTokenBudget = errors.New("the run used its token budget")

// asmStopTokenBudget is the stop reason of a run that used its token budget.
const asmStopTokenBudget = "token_budget"

// Counter keys written by the token accounting.
const (
	asmCtrInput      = "input_tokens"
	asmCtrOutput     = "output_tokens"
	asmCtrCacheRead  = "cache_read_tokens"
	asmCtrCacheWrite = "cache_write_tokens"
	asmCtrLLMCalls   = "llm_calls"
)

// asmTokens is the usage of one run. The observer may be called from several goroutines.
type asmTokens struct {
	mu                      sync.Mutex
	in, out, cacheR, cacheW int64
	calls                   int64
	used                    int64 // what the budget counts: input without cache reads, plus output
	limit                   int64 // 0: no limit
	over                    bool
	cancel                  context.CancelCauseFunc
}

// asmTokenAccts holds the usage of the runs this process drives, by run id, from the start of the agent until the run
// has ended.
var asmTokenAccts sync.Map

type asmTokensKey struct{}

func newASMTokens(limit int, cancel context.CancelCauseFunc) *asmTokens {
	return &asmTokens{limit: int64(max(0, limit)), cancel: cancel}
}

func asmTokensFrom(ctx context.Context) *asmTokens {
	a, _ := ctx.Value(asmTokensKey{}).(*asmTokens)
	return a
}

// observe adds one finished LLM call and stops the run when the budget is used up.
func (a *asmTokens) observe(u db.LLMUsage) {
	a.mu.Lock()
	a.calls++
	a.in += int64(max(0, u.InputTokens))
	a.out += int64(max(0, u.OutputTokens))
	a.cacheR += int64(max(0, u.CacheRead))
	a.cacheW += int64(max(0, u.CacheWrite))
	a.used += max(0, int64(max(0, u.InputTokens))-int64(max(0, u.CacheRead))) + int64(max(0, u.OutputTokens))
	hit := !a.over && a.limit > 0 && a.used >= a.limit
	if hit {
		a.over = true
	}
	cancel := a.cancel
	a.mu.Unlock()
	if hit && cancel != nil {
		cancel(errASMTokenBudget)
	}
}

func (a *asmTokens) exceeded() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.over
}

// apply writes the sums into a run's counters.
func (a *asmTokens) apply(c asmCounters) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c[asmCtrInput], c[asmCtrOutput] = a.in, a.out
	c[asmCtrCacheRead], c[asmCtrCacheWrite] = a.cacheR, a.cacheW
	c[asmCtrLLMCalls] = a.calls
}

// asmApplyTokens adds the usage of a run this process drives to the counters; a run with no usage record is left as is.
func asmApplyTokens(runID int64, c asmCounters) {
	if v, ok := asmTokenAccts.Load(runID); ok {
		v.(*asmTokens).apply(c)
	}
}

// asmSyncTokens stores the final usage in the counters of a run that has already ended: the model's own asm_finish_run
// ends the run before the agent's last call is made, and that call belongs to the run.
func (s *Server) asmSyncTokens(ctx context.Context, runID int64) error {
	if _, ok := asmTokenAccts.Load(runID); !ok {
		return nil
	}
	return s.m.pg.WithASMRun(ctx, runID, func(t *db.ASMRunTx) error {
		c := parseASMCounters(t.Run.Counters)
		asmApplyTokens(runID, c)
		return t.SetCounters(c.marshal())
	})
}
