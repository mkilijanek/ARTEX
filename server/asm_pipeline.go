package server

import (
	"context"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Run pipeline (#392 [ASM-CORE-L1], #246, ADR 0022 sections 2.7 and 2.8, C5, C6 and C8): the order of the stages of
// one run, in one shared window.
//
//	planning (StartASMRun) -> discovery executor -> fingerprint executor -> optional LLM stage -> finalize
//
//   - Deterministic stages first (C8). asmRunPipeline runs the discovery executor (asm_discovery.go), then the
//     fingerprint executor (asm_fingerprint.go), each on the run's context, whose deadline is the window. No time is
//     reserved for the LLM: the model gets what the deterministic stages leave of the window (driveASMRun).
//   - Finalize is never starved. The run's finalize keeps the margin it has always had: it runs after the window on its
//     own detached context (driveASMRun, asmFinalizeTimeout), so neither stage can take its time.
//   - Budgets (C6). The deterministic stages are bounded by the run's tool calls, the per-host limiter and breaker and
//     the window. The LLM token budget bounds only the model: its cancellation never stops a deterministic stage
//     (asmDiscoveryContext) and never makes the run partial.
//   - Deterministic completeness and analysis status are separate. A stage cut before its end (the window, a stop,
//     the tool budget, a scope or policy change, an executor error) marks the run deterministic_incomplete in its
//     counters; such a run is never complete, also when the model then calls asm_finish_run (asmFinalize). The LLM
//     stage's own end is recorded as one counter llm_stage:<status> and in summary.md, and never decides the run's
//     status: with the LLM disabled, unavailable, out of tokens or failing, the run finalizes on its deterministic
//     coverage (complete when it qualifies, partial otherwise).
//   - The window closing in the LLM stage is the LLM stage's status (window_closed), not the run's: once every
//     deterministic stage reached its end (deterministic_done), the run is complete or partial on its deterministic
//     coverage alone, also when the model calls asm_finish_run after the window. The model's findings are kept.
//   - Window close during a stage. The executors close their never-attempted items as not_run WINDOW_CLOSED with a
//     not_run coverage attempt, and the fingerprint executor records a not_run WINDOW_CLOSED port_scan attempt for each
//     owned asset not scanned yet; the run ends partial window_closed.
//   - The deterministic pipeline is the default of every schedule (ADR 0022 D1, C8); there is no switch back to an
//     LLM-only run. The model's tools are unchanged and still available in the LLM stage.

// Counter keys and stop reasons of the pipeline.
const (
	asmCtrDetIncomplete = "deterministic_incomplete" // 1 when a deterministic stage did not reach its end
	asmCtrDetStop       = "deterministic_stop:"      // + the reason, 1
	asmCtrDetDone       = "deterministic_done"       // 1 when every deterministic stage reached its end
	asmCtrLLMStage      = "llm_stage:"               // + the LLM stage's status, 1

	asmStopDetIncomplete = "deterministic_incomplete" // the model finished a run whose deterministic stages were cut
	asmStopScopeChanged  = "scope_changed"
	asmStopToolBudget    = "tool_budget"
)

// LLM stage statuses (asmCtrLLMStage).
const (
	asmLLMFinished    = "finished"        // the model ended the run with asm_finish_run
	asmLLMNoFinish    = "no_finish"       // the model ended its turns without asm_finish_run
	asmLLMError       = "error"           // the model failed with an error that is not a stop
	asmLLMUnavailable = "unavailable"     // no LLM is configured or ready
	asmLLMTokens      = "token_budget"    // the model used the run's token budget
	asmLLMWindow      = "window_closed"   // the window closed while the model worked
	asmLLMCut         = "cut"             // the run was stopped while the model worked
	asmLLMNoWindow    = "skipped_window"  // not started: the window closed or too little of it was left
	asmLLMStopped     = "skipped_stopped" // not started: the run was stopped
)

// asmFinalizeTimeout bounds the runner's end of a run (settle, finalize, rows, retention). It runs on a context
// detached from the run's, after the window: the finalize margin the deterministic stages cannot use.
const asmFinalizeTimeout = 2 * time.Minute

// asmPipelineDrain bounds each wait of the runner for deterministic stages still running after the window closed or the
// run was stopped (driveASMRun).
const asmPipelineDrain = 5 * time.Second

// asmAwait waits at most d for the pipeline's result on pipe and reports whether it came.
func asmAwait(pipe <-chan string, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-pipe:
		return true
	case <-t.C:
		return false
	}
}

// asmUnlessSettled runs write, an executor's own write to the run (a coverage attempt, a work item closed or settled,
// an observation), unless the run's calls are settled: a write after that is late and is not made, so nothing changes
// a run that is being finalized or is finalized. As in asmLog, the check and the write are one step under the ledger's
// lock. It reports whether write ran.
//
// Invariant (Q05 of #393): an executor of this process may outlive its run's end (the runner's wait for it is
// bounded) and the run's closed ledger (openLedger's sweep forgets it), and the database takes a work item change of a
// run that is no longer running (a coverage attempt or an observation it refuses, db.ErrASMRunNotRunning, #386, in the
// write's own transaction; this check before the write is not atomic with it). So a run without a ledger here is written
// only while its stored status is running (asmEndedWithoutLedger): that is a run this process does not drive (one of a
// process that died, being recovered; one built by a test), and a run's end is final, so the check holds for the write.
func (s *Server) asmUnlessSettled(runID int64, write func()) bool {
	if led := s.asmRT().ledgerOf(runID); led != nil {
		led.mu.Lock()
		defer led.mu.Unlock()
		if led.closed {
			log.Printf("[asm] run=%d late executor write after the run's calls were settled: not made", runID)
			return false
		}
	} else if s.asmEndedWithoutLedger(runID) {
		log.Printf("[asm] run=%d late executor write after the run ended: not made", runID)
		return false
	}
	write()
	return true
}

// asmEndedWithoutLedger reports whether a run that has no call ledger in this process is not running (or cannot be
// read): a write to it is late. See asmUnlessSettled.
func (s *Server) asmEndedWithoutLedger(runID int64) bool {
	ctx, cancel := context.WithTimeout(context.Background(), asmWriteTimeout)
	defer cancel()
	run, err := s.m.pg.GetASMRun(ctx, runID)
	return err != nil || run.Status != db.ASMRunRunning
}

// asmRunPipeline runs the deterministic stages of the run of ses in order and returns "" when they reached their end,
// or the stop reason that keeps the run from being complete (also recorded in the run's counters).
func (s *Server) asmRunPipeline(ctx context.Context, ses *asmSession) string {
	stop := ""
	if err := s.asmRunDiscovery(ctx, ses); err != nil {
		stop = asmStageStop("discovery", ctx, err)
	} else if err := s.asmRunFingerprint(ctx, ses); err != nil {
		stop = asmStageStop("fingerprint", ctx, err)
	} else if err := s.asmRunBaselineRest(ctx, ses); err != nil {
		stop = asmStageStop("baseline", ctx, err)
	}
	if stop == "" {
		stop = s.asmWorkCut(ctx, ses)
	}
	delta := asmCounters{asmCtrDetDone: 1}
	if stop != "" {
		delta = asmCounters{asmCtrDetIncomplete: 1, asmCtrDetStop + stop: 1}
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWorkWrite)
	defer cancel()
	if err := s.asmAddCounters(wctx, ses.run.ID, delta); err != nil {
		log.Printf("[asm] run=%d pipeline counters: %v", ses.run.ID, err)
	}
	return stop
}

// asmStageStop is the stop reason of a stage that returned err.
func asmStageStop(stage string, ctx context.Context, err error) string {
	switch {
	case errors.Is(err, errASMDiscoveryRevision):
		return asmStopScopeChanged
	case ctx.Err() != nil && errors.Is(context.Cause(ctx), context.DeadlineExceeded), asmPastDeadline(ctx):
		return "window_closed"
	case ctx.Err() != nil && !errors.Is(context.Cause(ctx), errASMTokenBudget):
		return "stopped"
	}
	log.Printf("[asm] %s stage: %v", stage, err)
	return stage + "_error"
}

// asmPastDeadline reports whether ctx's deadline (the run's window) has passed, also when ctx is not done yet: an
// executor's context carries the same deadline on its own timer (asmDiscoveryContext), which can fire, and fail the
// executor's call, an instant before ctx's (#717).
func asmPastDeadline(ctx context.Context) bool {
	dl, ok := ctx.Deadline()
	return ok && !time.Now().Before(dl)
}

// asmWorkCut reports why the deterministic work of a run did not reach its end although both executors returned: the
// window closed, the run's tool budget cut items or scans, or items are left planned. "" when nothing was cut.
func (s *Server) asmWorkCut(ctx context.Context, ses *asmSession) string {
	if ses.windowClosed(s.asmRT().clock.Now()) {
		return "window_closed"
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWorkWrite)
	defer cancel()
	items, _, err := s.m.pg.ASMRunWork(wctx, ses.run.ID)
	if err != nil {
		log.Printf("[asm] run=%d pipeline: read work: %v", ses.run.ID, err)
		return "work_unreadable"
	}
	for _, w := range items {
		switch {
		case w.State == asm.WorkPlanned || w.State == asm.WorkRunning:
			return "work_unfinished"
		case w.State == asm.WorkSkipped && w.Detail == asmReasonBudget:
			return asmStopToolBudget
		case w.State == asm.WorkSkipped && w.Detail == asm.WorkDetailStaleRevision:
			return asmStopScopeChanged
		}
	}
	man, err := s.m.pg.ASMRunCoverage(wctx, ses.run.ID)
	if err != nil {
		log.Printf("[asm] run=%d pipeline: read coverage: %v", ses.run.ID, err)
		return "work_unreadable"
	}
	for _, e := range man.Entries {
		for _, a := range e.Attempts {
			if a.Detail == asmFPDetailPlanBudget || a.Detail == asmReasonBudget && a.Outcome == asm.CoverageBudgetExhausted {
				return asmStopToolBudget
			}
		}
	}
	return ""
}

// asmLLMStatus is the status of an LLM stage that ran: how the model's turns ended.
func (s *Server) asmLLMStatus(ctx context.Context, runID int64, runCtx context.Context, windowEnd time.Time, acct *asmTokens, chatErr error) string {
	var noLLM errASMNoLLM
	if cur, err := s.m.pg.GetASMRun(ctx, runID); err == nil && cur.Status != db.ASMRunRunning {
		return asmLLMFinished
	}
	switch {
	case errors.As(chatErr, &noLLM):
		return asmLLMUnavailable
	case acct != nil && acct.exceeded():
		return asmLLMTokens
	case errors.Is(context.Cause(runCtx), context.DeadlineExceeded) || !s.asmRT().clock.Now().Before(windowEnd):
		return asmLLMWindow
	case runCtx.Err() != nil:
		return asmLLMCut
	case chatErr != nil:
		return asmLLMError
	}
	return asmLLMNoFinish
}

// asmRecordLLMStage adds the LLM stage's status to the run's counters, also when the model already ended the run (as
// asmSyncTokens does for the token counters).
func (s *Server) asmRecordLLMStage(ctx context.Context, runID int64, status string) {
	if status == "" {
		return
	}
	if err := s.m.pg.WithASMRun(ctx, runID, func(t *db.ASMRunTx) error {
		c := parseASMCounters(t.Run.Counters)
		if c[asmCtrLLMStage+status] > 0 {
			return nil
		}
		c[asmCtrLLMStage+status] = 1
		return t.SetCounters(c.marshal())
	}); err != nil {
		log.Printf("[asm] run=%d llm stage counter: %v", runID, err)
	}
}

// asmLLMStageOf is the LLM stage status recorded in counters c, "" when none is.
func asmLLMStageOf(c asmCounters) string {
	for _, st := range []string{asmLLMFinished, asmLLMNoFinish, asmLLMError, asmLLMUnavailable, asmLLMTokens, asmLLMWindow, asmLLMCut, asmLLMNoWindow, asmLLMStopped} {
		if c[asmCtrLLMStage+st] > 0 {
			return st
		}
	}
	return ""
}

// asmDetStopOf is the deterministic stop reason recorded in counters c, "" when none is.
func asmDetStopOf(c asmCounters) string {
	if c[asmCtrDetIncomplete] == 0 {
		return ""
	}
	for k, v := range c {
		if r, ok := strings.CutPrefix(k, asmCtrDetStop); ok && v > 0 && r != "" {
			return r
		}
	}
	return asmStopDetIncomplete
}
