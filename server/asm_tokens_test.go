package server

import (
	"context"
	"encoding/json"
	"iter"
	"strconv"
	"strings"
	"testing"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/llmrec"
)

// asmUsageProvider is a provider whose every call reports the same usage.
type asmUsageProvider struct{ in, out, cache int }

func (p asmUsageProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func (p asmUsageProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "stop", llm.Usage{InputTokens: p.in, OutputTokens: p.out, CacheReadTokens: p.cache}, nil
}

// asmLLMCalls makes n calls through a real recorder with the context of the run, as the chat agent does.
func (f *asmFixture) asmLLMCalls(ctx context.Context, n int, p asmUsageProvider) {
	r := llmrec.Wrap(p, f.s.m.pg, "model-x", "profile-x", "", "", func() bool { return false })
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			return
		}
		_, _, _, _ = r.Complete(ctx, llm.CompletionRequest{})
	}
}

func asmRunCounters(t *testing.T, run *db.ASMRun) map[string]int64 {
	t.Helper()
	var c map[string]int64
	if err := json.Unmarshal(run.Counters, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestASMRunTokensSummedAndAttributed(t *testing.T) {
	f := newRunFixture(t, nil)
	pg := f.s.m.pg
	f.drive(func(ctx context.Context, c *db.Conversation) error {
		f.asmLLMCalls(ctx, 2, asmUsageProvider{in: 1000, out: 50, cache: 600})
		if err := f.callAll(ctx, asmHappy...); err != nil {
			return err
		}
		if err := f.callAll(ctx, [2]string{"asm_finish_run", `{"summary":"done"}`}); err != nil {
			return err
		}
		f.asmLLMCalls(ctx, 1, asmUsageProvider{in: 500, out: 10, cache: 100}) // the call after the finish belongs to the run
		return nil
	})
	run := f.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunComplete {
		t.Fatalf("run: %s %s", run.Status, run.StopReason)
	}
	c := asmRunCounters(t, run)
	if c["llm_calls"] != 3 || c["input_tokens"] != 2500 || c["output_tokens"] != 110 || c["cache_read_tokens"] != 1300 {
		t.Errorf("counters: %s", run.Counters)
	}
	var in, out, cache, n int64
	if err := pg.QueryRow(`SELECT COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cache_read),0), COUNT(*) FROM llm_usage WHERE task_id=$1`,
		strconv.FormatInt(*run.TaskID, 10)).Scan(&in, &out, &cache, &n); err != nil {
		t.Fatal(err)
	}
	if in != 2500 || out != 110 || cache != 1300 || n != 3 {
		t.Errorf("llm_usage of the run's task: in=%d out=%d cache=%d rows=%d", in, out, cache, n)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, strconv.FormatInt(*run.TaskID, 10)) })
	if !strings.Contains(f.artifact(run, "summary.md"), "LLM calls: 2") {
		t.Errorf("summary.md lacks the usage known at the finish:\n%s", f.artifact(run, "summary.md"))
	}
}

func TestASMRunTokenBudgetStopsTheModel(t *testing.T) {
	f := newRunFixture(t, func(in *db.ASMScheduleInput) {
		in.Limits = json.RawMessage(`{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)","run_max_tokens":1000}`)
	})
	calls := 0
	f.drive(func(ctx context.Context, c *db.Conversation) error {
		if err := f.callAll(ctx, asmHappy...); err != nil {
			return err
		}
		a := asmTokensFrom(ctx)
		for ctx.Err() == nil && calls < 10 {
			calls++
			a.observe(db.LLMUsage{InputTokens: 400, OutputTokens: 50, CacheRead: 100})
		}
		return ctx.Err()
	})
	run := f.mustRun(ASMRunRequest{})
	// The budget stops the model, not the run: the run is decided by its deterministic stages (ADR 0022 C6, C8), and the
	// LLM stage's status is token_budget.
	if run.Status != db.ASMRunComplete || !run.Complete || run.StopReason != "" || asmRunCounters(t, run)[asmCtrLLMStage+asmLLMTokens] != 1 {
		t.Fatalf("run: status=%s complete=%v stop=%q counters %s", run.Status, run.Complete, run.StopReason, run.Counters)
	}
	if calls != 3 { // 350, 700, 1050 (input 400 less 100 cached, plus 50): the call that crosses the limit is the last
		t.Errorf("calls made: %d", calls)
	}
	c := asmRunCounters(t, run)
	if c["llm_calls"] != 3 || c["input_tokens"] != 1200 || c["cache_read_tokens"] != 300 || c["output_tokens"] != 150 {
		t.Errorf("counters: %s", run.Counters)
	}
	if c["assets"] != 3 { // what the run recorded is kept (www, cdn and the seed domain discovery recorded)
		t.Errorf("counters: %s", run.Counters)
	}
}

func TestASMRunCacheReadsDoNotCountForBudget(t *testing.T) {
	f := newRunFixture(t, func(in *db.ASMScheduleInput) {
		in.Limits = json.RawMessage(`{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)","run_max_tokens":1000}`)
	})
	f.drive(func(ctx context.Context, c *db.Conversation) error {
		a := asmTokensFrom(ctx)
		for i := 0; i < 5; i++ { // 5 x 5000 input, all cached, 5 x 20 output: 100 counted
			a.observe(db.LLMUsage{InputTokens: 5000, OutputTokens: 20, CacheRead: 5000})
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return f.finishing()(ctx, c)
	})
	run := f.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunComplete || run.StopReason != "" {
		t.Fatalf("run: %s %q", run.Status, run.StopReason)
	}
	c := asmRunCounters(t, run)
	if c["input_tokens"] != 25000 || c["cache_read_tokens"] != 25000 || c["output_tokens"] != 100 {
		t.Errorf("counters must keep the reported numbers: %s", run.Counters)
	}
}

func TestASMTokensBudgetCountsInputWithoutCache(t *testing.T) {
	stopped := false
	a := newASMTokens(1000, func(error) { stopped = true })
	a.observe(db.LLMUsage{InputTokens: 100, OutputTokens: 10, CacheRead: 900}) // cache above input: input part clamps to 0
	a.observe(db.LLMUsage{InputTokens: 2000, OutputTokens: 0, CacheRead: 2000})
	if stopped || a.exceeded() {
		t.Fatal("cache reads were counted")
	}
	a.observe(db.LLMUsage{InputTokens: 1500, OutputTokens: 500, CacheRead: 1000}) // 10 + 0 + 1000 = 1010
	if !stopped || !a.exceeded() {
		t.Fatal("the run was not stopped when the counted tokens reached the limit")
	}
}

func TestASMRunUnderBudgetIsNotStopped(t *testing.T) {
	f := newRunFixture(t, func(in *db.ASMScheduleInput) {
		in.Limits = json.RawMessage(`{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)","run_max_tokens":1000}`)
	})
	f.drive(func(ctx context.Context, c *db.Conversation) error {
		a := asmTokensFrom(ctx)
		a.observe(db.LLMUsage{InputTokens: 600, OutputTokens: 100})
		a.observe(db.LLMUsage{InputTokens: 100, OutputTokens: 100}) // 900 < 1000
		return f.finishing()(ctx, c)
	})
	run := f.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunComplete || run.StopReason != "" {
		t.Fatalf("run: %s %q", run.Status, run.StopReason)
	}
}

func TestASMTokensWithoutLimitNeverStop(t *testing.T) {
	cancelled := false
	a := newASMTokens(0, func(error) { cancelled = true })
	for i := 0; i < 100; i++ {
		a.observe(db.LLMUsage{InputTokens: 1_000_000, OutputTokens: 1000})
	}
	if cancelled || a.exceeded() {
		t.Fatal("a run with no limit was stopped")
	}
	c := asmCounters{}
	a.apply(c)
	if c["llm_calls"] != 100 || c["input_tokens"] != 100_000_000 {
		t.Errorf("counters: %v", c)
	}
}
