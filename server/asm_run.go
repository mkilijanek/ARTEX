package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
	"github.com/mkilijanek/artex/llmrec"
)

// Orchestration of one ASM run (ADR 0018 phase 5, issue #220): the code that turns "run this schedule" into a task, a
// conversation of the restricted asm agent and an asm_runs row, drives the agent, and finishes the run.
//
// Assumptions taken from ADR 0018 (section 13: owner decisions, and the ADR's own assumptions for the rest):
//   - one task per run (question 4, section 3.2): the task is a record for findings, assets and the export, named
//     "ASM <schedule> <date>", with coverage off. The task engine is never started for it: admitTaskWhen refuses a task
//     that belongs to an asm_run, and the task-create trigger skips it;
//   - authorisation is a hard gate (question 3): a schedule without a RoE id, an approver and a valid-until in the future
//     starts no run, whoever asks;
//   - "run now" outside the window (question 10, working default): only the operator (the one account ARTEX has; the
//     API route is the same bearer-header rule as the other ASM routes), only after an explicit confirmation, recorded in
//     the run (out_of_window, out_of_window_by). Its deadline is one window length from the start. A scheduled start never
//     has this option (phase 6);
//   - the owned prefixes of the schedule's owned ASNs are expanded and frozen when the run starts (ADR 6, asm_runs
//     owned_prefixes); a provider failure freezes nothing for that ASN and leaves it to asm_whois_asn during the run;
//   - retention (question 5, working default): the artifacts of the last 10 runs per schedule, actions.log of the last 3,
//     counted per schedule (the schedule's own retention_runs and actions_log_runs); the baseline run's inventory is kept
//     whatever its age, and run rows are kept;
//   - a run is complete only if its deterministic stages reached their end in the window, the discovery ran and its
//     coverage qualifies (ADR 5, ADR 0022 C8; asm_pipeline.go); a stop, a closed window or a cut deterministic stage
//     never makes a baseline. How the optional LLM stage ended does not decide it.

// asmDriver runs the agent of a run. The real one is the chat agent (asmChatDrive); tests inject a scripted one.
type asmDriver func(ctx context.Context, c *db.Conversation, msg string, maxTurns int, maxDuration time.Duration, emit func(db.Activity)) (string, error)

// ASMRunRequest asks for one run of a schedule.
type ASMRunRequest struct {
	ScheduleID int64
	// ConfirmOutOfWindow is the operator's confirmation of a run outside the run window (question 10). Without it such a
	// request is refused.
	ConfirmOutOfWindow bool
	// Actor is the operator who asked (the JWT subject); it is stored when the run is out of window.
	Actor string
	// RecordSkips makes a refused start leave a skipped_overlap or skipped_window row (ADR 3.3). The scheduler sets it;
	// a person's request does not.
	RecordSkips bool
}

// asmStartError is a refused start; Status is the HTTP status the API answers with.
type asmStartError struct {
	Status  int
	Message string
	// NeedsConfirmation is set when only an operator's confirmation is missing.
	NeedsConfirmation bool
	Run               *db.ASMRun // the active run, for an overlap
}

func (e *asmStartError) Error() string { return e.Message }

// asmAuthorization checks the authorisation record of a schedule (ADR 11 risk 3, question 3): RoE id, approver and a
// valid-until that has not passed. It returns the reason it fails, or "".
func asmAuthorization(sc *db.ASMSchedule, now time.Time) string {
	switch {
	case strings.TrimSpace(sc.RoeID) == "":
		return "the schedule has no RoE id"
	case strings.TrimSpace(sc.RoeApprover) == "":
		return "the schedule has no approver"
	case sc.RoeValidUntil == nil:
		return "the schedule has no authorisation valid-until date"
	case !sc.RoeValidUntil.After(now):
		return "the authorisation of the schedule expired on " + sc.RoeValidUntil.UTC().Format(time.RFC3339)
	}
	return ""
}

func (rt *asmRuntime) setActive(id int64, on bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.active == nil {
		rt.active = map[int64]bool{}
	}
	if on {
		rt.active[id] = true
	} else {
		delete(rt.active, id)
	}
}

func (rt *asmRuntime) isActive(id int64) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.active[id]
}

// StartASMRun opens a run of a schedule: it checks the gates, creates the run row, the task and the conversation, and
// drives the agent in the background. It returns once the run is running. Every gate is here, not in a handler, so the
// scheduler of phase 6 meets the same ones.
func (s *Server) StartASMRun(ctx context.Context, req ASMRunRequest) (*db.ASMRun, error) {
	pg := s.m.pg
	rt := s.asmRT()
	sched, err := pg.GetASMSchedule(ctx, req.ScheduleID)
	if err != nil {
		return nil, err
	}
	now := rt.clock.Now()
	if reason := asmAuthorization(sched, now); reason != "" {
		return nil, &asmStartError{Status: http.StatusConflict, Message: "no run without authorisation: " + reason}
	}
	base, limits, err := sched.Parse()
	if err != nil {
		return nil, &asmStartError{Status: http.StatusConflict, Message: "the scope or limits of the schedule cannot be read"}
	}
	in, windowEnd, length, err := asm.WindowAt(sched.Timezone, sched.WindowStart, sched.WindowEnd, now)
	if err != nil {
		return nil, &asmStartError{Status: http.StatusConflict, Message: "the run window of the schedule cannot be read"}
	}
	outOfWindow := !in
	if outOfWindow {
		if !req.ConfirmOutOfWindow {
			if req.RecordSkips {
				_, _ = pg.RecordASMSkippedRun(ctx, sched.ID, db.ASMRunSkippedWindow, "outside the run window", now)
			}
			return nil, &asmStartError{Status: http.StatusConflict, NeedsConfirmation: true,
				Message: "outside the run window (" + sched.WindowStart + " to " + sched.WindowEnd + " " + sched.Timezone + "): confirm to run now anyway"}
		}
		if strings.TrimSpace(req.Actor) == "" {
			return nil, &asmStartError{Status: http.StatusForbidden, Message: "a run outside the window needs an identified operator"}
		}
		windowEnd = now.Add(length) // a confirmed run outside the window gets one window length
	}
	if sched.RoeValidUntil.Before(windowEnd) {
		windowEnd = *sched.RoeValidUntil // the authorisation also bounds the run
	}

	start := db.ASMRunStart{ScheduleID: sched.ID, WindowEnd: windowEnd, StartedAt: now, OutOfWindow: outOfWindow}
	if outOfWindow {
		start.OutOfWindowBy = asmOneLine(req.Actor, 120)
	}
	// The insert, the check that an active row belongs to a live run and the mark that this process drives the new run
	// are one step under startMu. Otherwise a second start could read the first one's queued row in the gap before it is
	// marked, take it for a dead process's leftover and fail a live run. This assumes one server process.
	rt.startMu.Lock()
	run, err := pg.StartASMRun(ctx, start)
	if errors.Is(err, db.ErrASMRunActive) && run != nil && !rt.isActive(run.ID) {
		// A run row that is active in the database but not in this process was left by a process that died. It would
		// block the schedule for ever, so it is ended and the start is tried once more.
		// A run it was driving is recovered from its durable observations as partial (#385); see asmEndStaleRun.
		if ended, ferr := s.asmEndStaleRun(ctx, run); ferr == nil {
			if ended {
				s.asmDropBuf(run.ID)
				s.asmNotifyRunID(ctx, run.ID)
			}
			run, err = pg.StartASMRun(ctx, start)
		}
	}
	if err == nil {
		rt.setActive(run.ID, true)
	}
	rt.startMu.Unlock()
	if errors.Is(err, db.ErrASMRunActive) {
		if req.RecordSkips {
			_, _ = pg.RecordASMSkippedRun(ctx, sched.ID, db.ASMRunSkippedOverlap, "the previous run is still active", now)
		}
		return nil, &asmStartError{Status: http.StatusConflict, Message: "the schedule already has an active run", Run: run}
	}
	if err != nil {
		return nil, err
	}
	started := false
	defer func() {
		if !started {
			rt.setActive(run.ID, false)
		}
	}()
	abort := func(reason string, cause error) (*db.ASMRun, error) {
		log.Printf("[asm] schedule=%d run=%d start failed (%s): %v", sched.ID, run.ID, reason, cause)
		_, _ = pg.FailASMRun(context.Background(), run.ID, reason)
		s.asmNotifyRunID(context.Background(), run.ID)
		return nil, errors.New("the run could not be started")
	}

	// Freeze the owned networks before the agent sees anything (ADR 6).
	prefixes, counters := s.asmFreezeAtStart(ctx, run, base, limits)
	if err := pg.WithASMRun(ctx, run.ID, func(t *db.ASMRunTx) error {
		b, _ := json.Marshal(prefixes)
		if err := t.SetOwnedPrefixes(b); err != nil {
			return err
		}
		return t.SetCounters(counters.marshal())
	}); err != nil {
		return abort("start_failed", err)
	}

	task, err := s.asmCreateTask(sched, run, now)
	if err != nil {
		return abort("start_failed", err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	// Link the task at once: from here a task that is an ASM run's is refused by the task engine, whatever happens next.
	if err := pg.SetASMRunTask(ctx, run.ID, taskID); err != nil {
		_ = s.m.SetTaskStatus(task.ID, "failed")
		return abort("start_failed", err)
	}
	conv, err := pg.CreateConversation(db.ASMAgentKey, fmt.Sprintf("ASM %s run %d", sched.Name, run.ID), nil)
	if err != nil {
		_ = s.m.SetTaskStatus(task.ID, "failed")
		return abort("start_failed", err)
	}
	if ok, err := pg.LinkASMRun(ctx, run.ID, taskID, conv.ID); err != nil || !ok {
		_ = s.m.SetTaskStatus(task.ID, "failed")
		return abort("start_failed", err)
	}
	run, err = pg.GetASMRun(ctx, run.ID)
	if err != nil {
		return nil, err
	}
	started = true
	rt.wg.Add(1)
	go func() {
		defer rt.wg.Done()
		defer rt.setActive(run.ID, false)
		s.driveASMRun(run, sched, conv, task.ID, windowEnd)
	}()
	return run, nil
}

// asmCreateTask makes the run's task (ADR 3.2). It does not start an engine and does not become the manager's active
// task, which is the task the operator last created or opened.
func (s *Server) asmCreateTask(sched *db.ASMSchedule, run *db.ASMRun, now time.Time) (*Task, error) {
	coverage := false
	opts := db.TaskCreateOptions{Name: asmOneLine(fmt.Sprintf("ASM %s %s", sched.Name, now.UTC().Format("2006-01-02")), 160), CoverageEnabled: &coverage}
	if sched.CompanyID != nil {
		opts.CompanyIDs = []int64{*sched.CompanyID}
	}
	s.m.mu.RLock()
	prev := s.m.active
	s.m.mu.RUnlock()
	t, err := s.m.CreateTaskWithOptions(
		fmt.Sprintf("ASM run %d of the schedule %q: passive discovery of the external attack surface", run.ID, sched.Name),
		"Record the assets and findings of this ASM run; they are written when the run ends. This task is a record: no planner or worker runs for it.",
		opts)
	if err != nil {
		return nil, err
	}
	s.m.mu.Lock()
	s.m.active = prev
	s.m.mu.Unlock()
	return t, nil
}

// asmFreezeAtStart expands the schedule's owned ASNs to their announced prefixes (public, not too short, not excluded)
// and returns the frozen list with the counters that tell asm_whois_asn an ASN is already frozen. A provider failure for
// one ASN is counted and leaves that ASN unfrozen: its networks then stay unverified candidates, never owned ones.
func (s *Server) asmFreezeAtStart(ctx context.Context, run *db.ASMRun, base *asm.Scope, limits asm.Limits) ([]string, asmCounters) {
	counters := asmCounters{}
	prefixes := []string{}
	if len(base.OwnedASNs) == 0 {
		return prefixes, counters
	}
	ses := &asmSession{run: run, base: base, scope: base, limits: limits}
	lk := s.asmRT().lookups
	for _, n := range base.OwnedASNs {
		announced, err := func() ([]string, error) {
			cctx, cancel := context.WithTimeout(asmLookupCtx(ctx, ses), 45*time.Second)
			defer cancel()
			rel, err := s.asmAcquire(cctx, ses, lk.Host("bgp"))
			if err != nil {
				return nil, err
			}
			defer rel()
			return lk.Prefixes(cctx, n)
		}()
		if err != nil && !errors.Is(err, errASMNoData) {
			counters["asn_freeze_failed"]++
			log.Printf("[asm] run=%d AS%d prefixes at start: %v", run.ID, n, err)
			continue
		}
		var frozen int
		prefixes, frozen, _ = asmMergePrefixes(base, prefixes, announced)
		counters[fmt.Sprintf("asn_frozen_%d", n)] = 1
		counters["frozen_prefixes"] += int64(frozen)
	}
	return prefixes, counters
}

// asmBrief is the first message of a run: the facts the model needs and the order of its first calls. Scope and limits
// come from asm_get_context, not from this text.
func asmBrief(sched *db.ASMSchedule, run *db.ASMRun, windowEnd time.Time) string {
	return fmt.Sprintf("Start ASM run %d of the schedule %q. The run window closes at %s. Authorisation: RoE %s, approved by %s, valid until %s. Write the narrative in the language %q. Call asm_get_context first.",
		run.ID, sched.Name, windowEnd.UTC().Format(time.RFC3339), asmOneLine(sched.RoeID, 120), asmOneLine(sched.RoeApprover, 120),
		sched.RoeValidUntil.UTC().Format(time.RFC3339), sched.SummaryLanguage)
}

// asmPromptBody renders the schedule's own prompt (ADR 7): the placeholders of the issue's template are filled from the
// schedule, and the result replaces the agent's prompt body for this run. An empty prompt means the agent's default. The
// prompt is guidance: the tools, the scope and the limits are enforced in code whatever it says.
func (s *Server) asmPromptBody(sched *db.ASMSchedule, limits asm.Limits, windowEnd time.Time) string {
	if strings.TrimSpace(sched.Prompt) == "" {
		return ""
	}
	org := sched.Name
	if sched.CompanyID != nil {
		if c, err := s.m.pg.Assets().Companies().GetCompany(*sched.CompanyID); err == nil && c != nil && c.Name != "" {
			org = c.Name
		}
	}
	egress := "the egress address of this ARTEX server"
	if s.asmDial != nil {
		egress = "for public targets the egress address of the upstream SOCKS5 proxy, for private ones the address of this ARTEX server"
	}
	return strings.NewReplacer(
		"[organisation]", org,
		"[organization]", org,
		"[RoE-ID]", sched.RoeID,
		"[scanner egress IPs]", egress+" (port scans, service, TLS, HTTP and path probes of in-scope hosts)",
		"[user agent]", limits.UserAgent,
		"[window]", fmt.Sprintf("%s to %s %s", sched.WindowStart, sched.WindowEnd, sched.Timezone),
		"[window end]", windowEnd.UTC().Format(time.RFC3339),
		"[report language]", sched.SummaryLanguage,
	).Replace(sched.Prompt)
}

// asmChatDrive is the real driver: one turn of the chat agent on the run's conversation.
func (s *Server) asmChatDrive(ctx context.Context, c *db.Conversation, msg string, maxTurns int, maxDuration time.Duration, emit func(db.Activity)) (string, error) {
	ca := s.resolveChatAgent(c)
	if ca == nil {
		return "", errASMNoLLM{s.chatUnavailableReason()}
	}
	return ca.Chat(ctx, c.AgentKey, s.convBusyKey(c.ID), msg, maxTurns, maxDuration, false, emit)
}

type errASMNoLLM struct{ reason string }

func (e errASMNoLLM) Error() string { return e.reason }

// asmMaxFinishNudges is how many times the server reminds an agent that ended its turn without asm_finish_run. Each
// reminder is one more user message on the run's conversation, so the agent keeps its context; asmNudgeMaxTurns bounds
// the work one reminder may start.
const (
	asmMaxFinishNudges = 2
	asmNudgeMaxTurns   = 8
	asmNudgeMinWindow  = 5 * time.Second // no reminder when less of the window is left
)

const asmFinishNudge = "You ended your turn without finishing the run. If you are done, end the run now by calling asm_finish_run with a short Markdown summary; the run is complete only if that call is reached inside the run window. If something is still unchecked, record it and then call asm_finish_run. Do not answer with text alone."

// asmFinishNudgeDue reports whether the agent's turn ended while the run is still running and the run window is still
// open (and the run was not stopped), so a reminder to call asm_finish_run can still be useful.
func (s *Server) asmFinishNudgeDue(ctx context.Context, runID int64, runCtx, parent context.Context, windowEnd time.Time) bool {
	if parent.Err() != nil || runCtx.Err() != nil || windowEnd.Sub(s.asmRT().clock.Now()) < asmNudgeMinWindow {
		return false
	}
	cur, err := s.m.pg.GetASMRun(ctx, runID)
	return err == nil && cur.Status == db.ASMRunRunning
}

// driveASMRun runs the run's pipeline (asm_pipeline.go): the deterministic stages, then the optional LLM stage in what
// is left of the window, and finishes the run. It runs in its own goroutine and never returns an error: whatever
// happens, the run ends in a status.
func (s *Server) driveASMRun(run *db.ASMRun, sched *db.ASMSchedule, conv *db.Conversation, taskID string, windowEnd time.Time) {
	rt := s.asmRT()
	pg := s.m.pg
	busyKey := s.convBusyKey(conv.ID)
	ctx, cancel := context.WithCancelCause(intercept.WithConvID(s.ctx, conv.ID))
	s.chatMu.Lock()
	s.chatCancel[busyKey] = cancel
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	defer func() {
		cancel(agent.AbortChatTurnFinished)
		s.chatMu.Lock()
		delete(s.chatBusy, busyKey)
		delete(s.chatCancel, busyKey)
		s.chatMu.Unlock()
	}()

	_, limits, _ := sched.Parse()
	// The run's LLM calls are written to llm_usage under the run's task and added up for the budget (asm_tokens.go).
	acct := newASMTokens(limits.RunMaxTokens, nil)
	asmTokenAccts.Store(run.ID, acct)
	defer asmTokenAccts.Delete(run.ID)
	ctx = llmrec.WithUsageObserver(llmrec.WithTaskID(context.WithValue(ctx, asmTokensKey{}, acct), taskID), acct.observe)
	remaining := windowEnd.Sub(rt.clock.Now())
	if remaining < time.Second {
		remaining = time.Second
	}
	// The window is a hard deadline for the whole run, shared by every stage (ADR 3.3, ADR 0022 C8). The remaining time
	// is taken on the runtime's clock, so a test clock and the real one agree on how long that is.
	runCtx, stop := context.WithTimeout(agent.WithPromptBody(ctx, s.asmPromptBody(sched, limits, windowEnd)), remaining)
	defer stop()
	runCtx, cancelRun := context.WithCancelCause(runCtx)
	defer cancelRun(nil)
	acct.cancel = cancelRun

	// The call ledger (asm_agent.go) learns from the activity records which ASM calls the model asked for and which of
	// them the harness answered with an error after the run's context was done; asmSettleCalls uses it below. It is open
	// before the deterministic stages, whose calls go through the same asmCall.
	led := rt.openLedger(run.ID)

	// The deterministic stages first; they never wait for, and are never charged to, the LLM. They run in their own
	// goroutine so that the window or a stop ends the wait for them even while one of their calls is in flight: that
	// call is then settled like a model's call (asmSettleCalls, bounded by the settle grace), and finalize is not held
	// up by it.
	pipe := make(chan string, 1)
	if ses, err := s.asmSessionForRun(ctx, run); err != nil {
		log.Printf("[asm] run=%d pipeline session: %v", run.ID, err)
		pipe <- "pipeline_error"
	} else {
		stages := s.asmRunPipeline
		if rt.pipeline != nil {
			stages = rt.pipeline
		}
		rt.wg.Add(1)
		go func() {
			defer rt.wg.Done()
			pipe <- stages(runCtx, ses)
		}()
	}
	detStop, piped := "", false
	select {
	case detStop = <-pipe:
		piped = true
	case <-runCtx.Done():
		select {
		case detStop = <-pipe: // it ended at the same time
			piped = true
		default:
			detStop = "window_closed"
			if !errors.Is(context.Cause(runCtx), context.DeadlineExceeded) {
				detStop = "stopped"
			}
		}
	}

	// The optional LLM stage in what is left of the same window: nothing was reserved for it.
	var chatErr error
	llmStatus := ""
	remaining = windowEnd.Sub(rt.clock.Now())
	switch {
	case ctx.Err() != nil || detStop == "stopped":
		llmStatus = asmLLMStopped
	case !piped || runCtx.Err() != nil || remaining <= 0:
		llmStatus = asmLLMNoWindow
	default:
		msg := asmBrief(sched, run, windowEnd)
		if _, err := pg.AppendConvActivity(conv.ID, db.Activity{Worker: db.ASMAgentKey, Kind: "user", Summary: firstLine(msg, 200), Detail: msg}); err != nil {
			log.Printf("[asm] run=%d append brief: %v", run.ID, err)
		}
		emit := func(rec db.Activity) {
			led.note(rec, runCtx.Err() != nil)
			if _, err := pg.AppendConvActivity(conv.ID, rec); err != nil {
				log.Printf("[asm] run=%d append activity: %v", run.ID, err)
			}
		}
		drive := rt.drive
		if drive == nil {
			drive = s.asmChatDrive
		}
		maxTurns := s.agentMaxTurns(db.ASMAgentKey)
		_, chatErr = drive(runCtx, conv, msg, maxTurns, remaining, emit)
		// A model that ends its turn with plain text instead of calling asm_finish_run has not finished its analysis:
		// while the window is open, remind it, at most asmMaxFinishNudges times.
		for n := 0; n < asmMaxFinishNudges && chatErr == nil && s.asmFinishNudgeDue(ctx, run.ID, runCtx, ctx, windowEnd); n++ {
			if _, err := pg.AppendConvActivity(conv.ID, db.Activity{Worker: db.ASMAgentKey, Kind: "user", Summary: firstLine(asmFinishNudge, 200), Detail: asmFinishNudge}); err != nil {
				log.Printf("[asm] run=%d append nudge: %v", run.ID, err)
			}
			remaining = windowEnd.Sub(rt.clock.Now())
			_, chatErr = drive(runCtx, conv, asmFinishNudge, min(maxTurns, asmNudgeMaxTurns), remaining, emit)
		}
		if chatErr != nil && runCtx.Err() == nil {
			_, _ = pg.AppendConvActivity(conv.ID, db.Activity{Worker: db.ASMAgentKey, Kind: "text", IsError: true, Summary: "(error: " + chatErr.Error() + ")", Detail: chatErr.Error()})
		}
		llmStatus = s.asmLLMStatus(context.WithoutCancel(ctx), run.ID, runCtx, windowEnd, acct, chatErr)
	}
	_ = pg.TouchConversation(conv.ID)

	// From here on the run's context is not used: finishing a run must not depend on a deadline that has passed. This
	// is the finalize margin: its own context, after the window, that no stage can use up.
	fctx, fcancel := context.WithTimeout(context.WithoutCancel(ctx), asmFinalizeTimeout)
	defer fcancel()
	// When the window closed or the run was stopped during a deterministic stage, the executors get a bounded moment to
	// see it and close their items (not_run WINDOW_CLOSED); their calls still in flight are then settled like the
	// model's, and the runner waits once more, bounded, for an executor a call held up. A coverage write an executor
	// makes after the calls are settled is late and dropped (asmLedgerClosed).
	if !piped {
		piped = asmAwait(pipe, asmPipelineDrain)
	}
	// Every end path settles the run's calls before the counters are frozen by asmFinalize.
	s.asmSettleCalls(fctx, run, runCtx)
	if !piped {
		asmAwait(pipe, asmPipelineDrain)
	}
	s.finishASMRun(fctx, run, taskID, runCtx, ctx, detStop, llmStatus)
}

// asmSettleCalls accounts for the ASM calls of a run whose agent has stopped, before the run is finalised:
//
//  1. no new call enters asmCall (a call that tries is late: server log line only);
//  2. it waits until the calls in asmCall have returned, or rt.settleGrace (asmSettleGrace) has passed;
//  3. the calls the model asked for, that the harness answered with an error after the run's context was done and that
//     never entered asmCall, are not started;
//  4. while the run is running, each not-started call gets one actions.log line "interrupted <REASON> not_started" and
//     the counters interrupted and interrupted_not_started; when the model already ended the run with asm_finish_run,
//     its stored summary.md, counters and actions.log stay as they are and each not-started call is only a server log
//     line;
//  5. the ledger is closed: a call that returns later is late (asmLog).
//
// It runs once per run; a second call does nothing.
func (s *Server) asmSettleCalls(ctx context.Context, run *db.ASMRun, runCtx context.Context) {
	rt := s.asmRT()
	led := rt.ledgerOf(run.ID)
	if led == nil {
		return
	}
	led.mu.Lock()
	if led.settling {
		led.mu.Unlock()
		return
	}
	led.settling = true
	var idle chan struct{}
	if led.inflight > 0 {
		idle = make(chan struct{})
		led.idle = idle
	}
	led.mu.Unlock()
	if idle != nil {
		grace := rt.settleGrace
		if grace <= 0 {
			grace = asmSettleGrace
		}
		t := time.NewTimer(grace)
		select {
		case <-idle:
		case <-t.C:
		}
		t.Stop()
	}

	led.mu.Lock()
	defer led.mu.Unlock()
	if led.closed {
		return
	}
	led.closed = true
	if led.inflight > 0 {
		log.Printf("[asm] run=%d %d tool calls still running at the run's end; their results are late", run.ID, led.inflight)
	}
	var notStarted []asmRequest
	for _, id := range led.order {
		if led.errAfterDone[id] && !led.started[id] {
			notStarted = append(notStarted, led.requested[id])
		}
	}
	if len(notStarted) == 0 {
		return
	}
	reason := s.asmInterruptReason(runCtx, &asmSession{run: run})
	stamp := rt.clock.Now().UTC().Format(time.RFC3339)
	buf, err := s.asmBuf(ctx, run.ID)
	if err != nil {
		log.Printf("[asm] run=%d actions.log: %v", run.ID, err)
		return
	}
	finished := false
	err = s.m.pg.WithASMRun(ctx, run.ID, func(t *db.ASMRunTx) error {
		if t.Run.Status != db.ASMRunRunning {
			finished = true
			return nil
		}
		c := parseASMCounters(t.Run.Counters)
		c["interrupted"] += int64(len(notStarted))
		c["interrupted_not_started"] += int64(len(notStarted))
		if err := t.SetCounters(c.marshal()); err != nil {
			return err
		}
		for _, r := range notStarted {
			line := fmt.Sprintf("%s tool=%s interrupted %s not_started", stamp, r.tool, reason)
			if r.host != "" {
				line += " host=" + r.host
			}
			buf.appendLog(asmOneLine(line, asmLogLineMax) + "\n")
		}
		return nil
	})
	if err != nil {
		log.Printf("[asm] run=%d settle not-started calls: %v", run.ID, err)
		return
	}
	if finished {
		for _, r := range notStarted {
			log.Printf("[asm] run=%d late tool result after finalize: tool=%s interrupted %s not_started host=%s", run.ID, r.tool, reason, r.host)
		}
		return
	}
	// Each not-started call with a target records not_run for it (#378); a failed write is counted like asmLog does.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWriteTimeout)
	defer cancel()
	var failed asmCounters
	for _, r := range notStarted {
		if r.check == "" || r.target == "" {
			continue
		}
		e := asm.CoverageEntry{Check: r.check, Target: r.target, Outcome: asm.CoverageNotRun, Detail: reason}
		if asmEvidenceRefRE.MatchString(r.id) {
			e.Evidence = r.id // one attempt per call: two calls of one target are not a replay
		}
		failed = asmAddDelta(failed, s.asmRecordCoverage(wctx, run.ID, r.tool, e))
	}
	if len(failed) == 0 {
		return
	}
	if err := s.m.pg.WithASMRun(wctx, run.ID, func(t *db.ASMRunTx) error {
		if t.Run.Status != db.ASMRunRunning {
			return nil
		}
		c := parseASMCounters(t.Run.Counters)
		for k, v := range failed {
			c[k] += v
		}
		return t.SetCounters(c.marshal())
	}); err != nil {
		log.Printf("[asm] run=%d settle coverage counters: %v", run.ID, err)
	}
}

// finishASMRun ends a run whose stages have stopped, if the model's asm_finish_run did not end it, then writes the rows,
// the log, the task status and the retention. The status comes from the deterministic stages (ADR 0022 C8), never from
// how the optional LLM stage ended:
//
//   - the model called asm_finish_run: that call decided complete or partial (never complete when a deterministic
//     stage was cut, asmFinalize), and stays;
//   - the operator stopped the run or the server is shutting down: partial (stopped);
//   - a deterministic stage did not reach its end: partial with its reason (window_closed, tool_budget, ...);
//   - the run window ended before the deterministic stages reached their end: partial (window_closed); a window that
//     only cut the LLM stage is the LLM stage's status (window_closed) and leaves the run to its coverage;
//   - otherwise the run is finalized on its deterministic coverage: complete when the discovery ran, its gates pass and
//     the coverage manifest is whole (asmFinalize), partial otherwise. The LLM being unavailable, failing, using its
//     token budget or ending without asm_finish_run is the LLM stage's status (llmStatus), not the run's.
//
// A partial or failed run keeps what it recorded (assets.json, findings.json, summary.md) and is never a baseline.
func (s *Server) finishASMRun(ctx context.Context, run *db.ASMRun, taskID string, runCtx, parent context.Context, detStop, llmStatus string) {
	pg := s.m.pg
	cur, err := pg.GetASMRun(ctx, run.ID)
	if err != nil {
		log.Printf("[asm] run=%d finish: %v", run.ID, err)
		return
	}
	if cur.Status == db.ASMRunRunning {
		// The LLM stage's status goes into the counters before finalize, so summary.md shows it.
		s.asmRecordLLMStage(ctx, run.ID, llmStatus)
		ses, serr := s.asmSessionForRun(ctx, cur)
		end := asmEnd{runner: true}
		// A window that closed after the deterministic stages reached their end only cut the optional LLM stage
		// (llm_stage:window_closed): the run is decided by its deterministic coverage (ADR 0022 C8).
		detDone := parseASMCounters(cur.Counters)[asmCtrDetDone] > 0
		windowDone := !detDone && (errors.Is(context.Cause(runCtx), context.DeadlineExceeded) ||
			(cur.WindowEnd != nil && !s.asmRT().clock.Now().Before(*cur.WindowEnd)))
		switch {
		case parent.Err() != nil && !errors.Is(context.Cause(parent), agent.AbortChatTurnFinished) && !errors.Is(runCtx.Err(), context.DeadlineExceeded):
			end.partial = "stopped" // the operator stopped the conversation, or the server is shutting down
		case detStop != "":
			end.partial = detStop
		case windowDone:
			end.partial = "window_closed"
		}
		if serr != nil {
			log.Printf("[asm] run=%d session: %v", run.ID, serr)
			_, _ = pg.FailASMRun(ctx, run.ID, "agent_error")
		} else if _, ferr := s.asmFinalize(ctx, ses, end); ferr != nil {
			log.Printf("[asm] run=%d finalize: %v", run.ID, ferr)
			reason := asmStopFinalizeFailed
			if errors.Is(ferr, errASMProjectionUnavailable) {
				reason = asmStopProjectionUnavailable
			}
			_, _ = pg.FailASMRun(ctx, run.ID, reason)
		}
		cur, err = pg.GetASMRun(ctx, run.ID)
		if err != nil {
			return
		}
	} else {
		s.asmRecordLLMStage(ctx, run.ID, llmStatus)
	}
	if err := s.asmSyncTokens(ctx, run.ID); err != nil {
		log.Printf("[asm] run=%d token counters: %v", run.ID, err)
	}
	s.asmAfterRun(ctx, cur, taskID)
}

// asmAfterRun is the part of a run's end that does not depend on how it ended: the findings and assets rows (ADR 6), the
// actions.log artifact, the task status, and the retention.
func (s *Server) asmAfterRun(ctx context.Context, run *db.ASMRun, taskID string) {
	pg := s.m.pg
	if buf, err := s.asmBuf(ctx, run.ID); err == nil {
		if run.TaskID != nil && run.Status != db.ASMRunFailed {
			if err := s.asmWriteRows(ctx, run, buf); err != nil {
				log.Printf("[asm] run=%d rows: %v", run.ID, err)
			}
		}
	}
	if err := s.asmFlushFiles(ctx, run.ID, !asmNoBufferAssets(run)); err != nil {
		log.Printf("[asm] run=%d actions.log: %v", run.ID, err)
	}
	if run.Status == db.ASMRunFailed {
		// A run failed outside asmFinalize (no session, finalize error) has no summary.md yet (D10).
		if err := s.asmSalvageArtifacts(ctx, run.ID); err != nil {
			log.Printf("[asm] run=%d failed-run artifacts: %v", run.ID, err)
		}
	}
	status := "done"
	if run.Status == db.ASMRunFailed {
		status = "failed"
	}
	if _, err := s.m.SetTaskStatusGuarded(taskID, status); err != nil {
		log.Printf("[asm] run=%d task status: %v", run.ID, err)
	}
	s.asmNotifyRun(ctx, run) // the one summary of the run (ADR 8); once, however often the run is ended
	if sc, err := pg.GetASMSchedule(ctx, run.ScheduleID); err == nil {
		pr, err := pg.PruneASMArtifacts(ctx, sc.ID, sc.RetentionRuns, sc.ActionsLogRuns)
		if err != nil {
			log.Printf("[asm] run=%d retention: %v", run.ID, err)
		} else if pr.LegacyKept > 0 {
			// #386 decision A: surfaced at every prune while the schedule's legacy import is pending.
			log.Printf("[asm] retention: schedule=%d keeps %d legacy assets.json (%d bytes) past retention_runs=%d: its legacy import is pending (refused or not yet run) and reads them; they are released once it is imported",
				sc.ID, pr.LegacyKept, pr.LegacyKeptBytes, sc.RetentionRuns)
		}
		if err == nil && (pr.TruncatedOriginalsKept > 0 || pr.TruncatedOriginalsExhausted) {
			// #675 decision Q-R: surfaced at every prune while the protection is in force.
			log.Printf("[asm] retention: schedule=%d keeps %d legacy assets.json originals (%d bytes) past retention_runs=%d: imported by v0.8.9m with runs_truncated > 0, protected until an admin releases them (POST /api/asm/schedules/%d/legacy-protection/release)%s",
				sc.ID, pr.TruncatedOriginalsKept, pr.TruncatedOriginalsKeptBytes, sc.RetentionRuns, sc.ID, asmExhaustedNote(pr.TruncatedOriginalsExhausted, pr.TruncatedOriginalsProtected))
		}
	}
	s.asmDropBuf(run.ID)
}

// asmWriteRows writes what a run observed to the findings and assets tables, with the run's task and worker "asm", so
// the Findings and Assets pages, the status workflow and the export work on it (ADR 6).
//
// Choices where the ADR is silent:
//   - only findings observed in this run (status new or existing) get a row; a resolved finding is in findings.json and
//     changes.json, and a finding carried over from the baseline by a partial run is not an observation of this run;
//   - only OWNED assets get a row. An unverified candidate (a CDN or SaaS address, a name outside the owned ranges) stays
//     in assets.json: the assets table is global and company attribution would call it the organisation's own;
//   - an owned IP literal gets a row only when the run has a stored observation of it (asmObservedLiterals). A literal the
//     run only listed is scope membership, not presence (owner decision R3 on #386, 2026-12-23): it creates no row, and
//     an existing row of it (an earlier observation, another task) is left as it is, with its last_seen; nothing here
//     deletes a row. The stored observations decide, not the buffer: a buffer rebuilt for an ended run has no
//     observation marks, and assets.json carries baseline literals this run did not observe;
//   - the findings table has no "info" severity, so an info finding is stored as low;
//   - findings are written with AddFinding and no exploration node, so autoDetect and the task triggers, which read
//     nodes, never see them, and no per-finding notification event is written (the run's one summary is asmNotifyRun).
func (s *Server) asmWriteRows(ctx context.Context, run *db.ASMRun, buf *asmRunBuf) error {
	pg := s.m.pg
	art, err := pg.GetASMRunArtifact(ctx, run.ID, "findings.json")
	if err != nil {
		return err
	}
	aart, err := pg.GetASMRunArtifact(ctx, run.ID, "assets.json")
	if err != nil {
		return err
	}
	final, err := asm.ParseSnapshot(aart.Content, art.Content)
	if err != nil {
		return err
	}
	observed := buf.snapshot()
	sched, err := pg.GetASMSchedule(ctx, run.ScheduleID)
	if err != nil {
		return err
	}
	base, _, err := sched.Parse()
	if err != nil {
		return err
	}
	observedLits, err := s.asmObservedLiterals(ctx, run.ScheduleID, run.ID)
	if err != nil {
		return err
	}
	taskID := *run.TaskID
	assetIDs := map[string]int64{}
	store := pg.Assets()
	var firstErr error
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, a := range observed.Assets {
		if a.Ownership != asm.OwnershipOwned {
			continue
		}
		if _, seen := observedLits[a.Key()]; asm.IsOwnedIPLiteral(a) && !seen {
			continue // listed only (R3)
		}
		h, ip, ok := asm.NormalizeHost(a.Host)
		if !ok {
			continue
		}
		var id int64
		var err error
		switch {
		case ip.IsValid():
			id, err = store.UpsertIP(db.UpsertIPReq{IP: ip.String(), TaskID: taskID})
		case isSeedDomain(base, h):
			id, err = store.UpsertRootDomain(db.UpsertRootDomainReq{Domain: h, TaskID: taskID})
		default:
			id, err = store.UpsertSubdomain(db.UpsertSubdomainReq{Domain: h, RecordType: "A", RecordValue: a.IPs, TaskID: taskID})
		}
		if err != nil {
			note(fmt.Errorf("asset %s: %w", h, err))
			continue
		}
		assetIDs[h] = id
	}
	seen := map[string]bool{}
	for _, f := range observed.Findings {
		seen[f.ID] = true
	}
	for _, f := range final.Findings {
		if !seen[f.ID] || f.Status == asm.StatusResolved {
			continue
		}
		sev := string(f.Severity)
		if !db.ValidSeverity(sev) {
			sev = db.SeverityLow
		}
		class := buf.classOf(f.ID)
		if class == "" {
			class = "unknown"
		}
		var ids []int64
		if id, ok := assetIDs[f.Asset]; ok {
			ids = []int64{id}
		}
		summary := f.TicketSummary
		if f.Recommendation != "" {
			summary += "\n\nRecommendation: " + f.Recommendation
		}
		if _, err := pg.AddFinding(taskID, 0, "asm_"+class, f.Title, sev, summary, f.Evidence, "asm", ids); err != nil {
			note(fmt.Errorf("finding %s: %w", f.ID, err))
		}
	}
	return firstErr
}

func isSeedDomain(sc *asm.Scope, host string) bool {
	for _, d := range sc.SeedDomains {
		if d == host {
			return true
		}
	}
	return false
}

// ---- finalisation -----------------------------------------------------------------------------------------------

// asmEnd says how a run ends. The zero value is asm_finish_run's own decision (complete if it is inside the window and
// the discovery ran, otherwise partial). The runner sets failed or partial when the agent did not finish.
type asmEnd struct {
	narrative string
	runner    bool   // the runner ends the run, not the model's tool call
	failed    string // the stop reason of a failed run
	partial   string // the stop reason of a run that stopped early
}

type asmEnded struct {
	Status, Stop     string
	Complete         bool
	Assets, Findings int
	NewFindings      int
	ResolvedFindings int
}

// asmFinalize ends a run: it computes the status, the diff against the baseline and the artifacts, stores them and marks
// the run in one transaction. It is the only place a run leaves "running". The current input of the diff, and so
// assets.json and changes.json, is the projection of the run's durable rows read in that transaction (#386, ADR 0022
// C7); the buffer supplies the findings, the log, the scanned port sets and the candidates and listing stored first.
//
// With a baseline that exists but cannot be read, the model's finish is refused (it cannot know what is new) and the
// runner's end becomes failed baseline_unreadable, with the inventory stored and no changes.json: a diff against an
// empty baseline would call everything new.
func (s *Server) asmFinalize(ctx context.Context, ses *asmSession, end asmEnd) (*asmEnded, error) {
	buf, err := s.asmBuf(ctx, ses.run.ID)
	if err != nil {
		return nil, errors.New("the run cannot be read")
	}
	base, hasBase, berr := s.asmBaseline(ctx, ses)
	unreadable := berr != nil
	if unreadable {
		if !end.runner {
			return nil, berr
		}
		base, hasBase = asm.Snapshot{}, true
		end.failed, end.partial = "baseline_unreadable", ""
	}
	now := s.asmRT().clock.Now().UTC()
	covLost := s.asmRT().coverageLost(ses.run.ID) // read before the buffer is locked (lock order: rt.mu, then a buffer)
	var out asmEnded
	err = s.m.pg.WithASMRun(ctx, ses.run.ID, func(t *db.ASMRunTx) error {
		if t.Run.Status != db.ASMRunRunning {
			return refuse(asmReasonNotRunning, "the run has ended or has not started")
		}
		// The buffer is held for the whole transaction, so no tool records into a run that is being closed.
		buf.mu.Lock()
		defer buf.mu.Unlock()
		cur := buf.snapshotLocked()
		c := parseASMCounters(t.Run.Counters)
		// The run's unverified candidates (ADR 0022 C7) and its listing of owned IP literals, stored in this transaction
		// from the buffer, before the projection reads them back. Against an unreadable baseline the references are
		// unknown, so no candidate is stored and the run's candidates stay unknown (no notice).
		if !unreadable {
			sel, err := s.asmWriteCandidates(t, cur.Assets, base.Assets)
			if err != nil {
				return err
			}
			asmCandidateCounters(c, sel)
		}
		if err := s.asmWriteListed(t, cur.Assets); err != nil {
			return err
		}
		// The producer of assets.json and changes.json (#386, ADR 0022 C7): the projection of the run's durable rows, read
		// in this transaction, so it sees the candidates and the listing just stored and one consistent cut of the
		// observations. A projection that cannot be built fails the finalize: nothing of it is stored.
		proj, err := s.asmProjectRunTx(t)
		if err != nil {
			return fmt.Errorf("%w: %v", errASMProjectionUnavailable, err)
		}
		// What the run observed and the durable model lacks (a write that failed or was cut): the projection is not the
		// whole run, so the run is not complete and nothing is removed, closed or resolved on it.
		present, _ := buf.presentLocked()
		missing := asmProjectionMissing(present, proj.Assets)
		if len(missing) > 0 {
			log.Printf("[asm] run=%d the durable model lacks %d observed facts of the buffer (first: %s); the run is not complete (%s)",
				ses.run.ID, len(missing), missing[0], asmObservationMissing)
		}
		// What the run last observed that the projection states otherwise (asm_divergence.go, review B1): detection only,
		// assets.json stays the projection's.
		diverged := buf.divergedLocked(proj.open)
		if len(diverged) > 0 {
			log.Printf("[asm] run=%d the projection diverges from the run's last observations in %d values (first: %s); the run is not complete (%s)",
				ses.run.ID, len(diverged), diverged[0], asmProjectionDivergenceStop)
			c[asmCtrProjectionDivergences] = int64(len(diverged))
		}
		complete, stop := false, ""
		gate := s.asmDiscoveryGate(ctx, ses, c)
		switch {
		case end.failed != "":
			stop = end.failed
		case end.partial != "":
			stop = end.partial
		case ses.windowClosed(now) && c[asmCtrDetDone] == 0:
			stop = "window_closed" // after deterministic_done the window only cut the optional LLM stage (C8)
		case c[asmCtrDetIncomplete] > 0:
			stop = asmDetStopOf(c) // a deterministic stage was cut: the model's finish cannot make the run complete
		case c["discovery_ok"] == 0:
			stop = "no_discovery"
		case gate != "":
			stop = gate // a CT lookup failed or came back empty after names: the run is not a baseline
		case covLost || c[asmCoverageWriteFailures] > 0:
			stop = asm.CoverageMissing // a coverage attempt was not stored (#378): the manifest is incomplete
		case c[asmObservationWriteFailures] > 0 || len(missing) > 0:
			stop = asmObservationMissing // an observation was not stored (#386): the projection is incomplete
		case len(diverged) > 0:
			stop = asmProjectionDivergenceStop // the projection keeps a value the run later observed otherwise (B1)
		default:
			complete = true
		}
		status := db.ASMRunPartial
		switch {
		case end.failed != "":
			status = db.ASMRunFailed
		case complete:
			status = db.ASMRunComplete
		}
		// Diff computes the statuses and the changes. A partial run never resolves a finding or removes an asset. The
		// inventory CSV reconciliation (ADR 5) is not part of this phase. A run with a coverage version is diffed with
		// its coverage manifest (asm_coverage_diff.go); without a usable one it fails closed and is not complete.
		opts := asm.DiffOptions{Complete: complete, Now: now}
		// A run whose stored candidate record is truncated, refused or has unstorable candidates (or that has none) counts
		// no miss for a baseline candidate it lacks (owner decision Q-A on #386, asmCandidatesUnknown).
		opts.CandidatesUnknown = proj.CandidatesUnknown
		covVersion, manifest := s.asmCoverageOptions(ctx, t.Run, buf, &opts)
		// An owned IP literal the run listed without a stored observation is scope membership only: not in the diff's
		// current input, so never a present asset, a new one or a miss (asm_listed.go, owner decision on #386 of
		// 2026-12-23). The projection has no asset for it and reads the listing back.
		opts.Listed = proj.Listed
		// A host whose stored resolution left addresses out (owner decision D3-a on #386): an omitted address is not
		// absent, so no inventory reconciliation reads it as gone or as unmatched.
		opts.TruncatedIPs = proj.TruncatedIPs
		s.asmDiffed(t.Run.ID, opts)
		// The findings are not durable (ADR 0022 C8): they stay the buffer's, as findings.json always was.
		r := asm.Diff(base, asm.Snapshot{Assets: proj.Assets, Findings: cur.Findings}, opts)
		if r.CoverageError != "" && status != db.ASMRunFailed {
			if complete {
				stop = r.CoverageError
			}
			complete, status = false, db.ASMRunPartial
		}
		// coverage.json and the summary's coverage section (#379) describe the manifest the diff used. A manifest
		// missing an attempt that was not stored is published as it is, with its coverage error.
		covErr := r.CoverageError
		if covErr == "" && (covLost || c[asmCoverageWriteFailures] > 0) {
			covErr = asm.CoverageMissing
		}
		cov, err := asmCoverageReportOf(ses.run.ID, covVersion, manifest, covErr)
		if err != nil {
			return err
		}
		files := map[string][]byte{"actions.log": bytes.Clone(buf.log)}
		if files["assets.json"], err = asm.MarshalAssets(r.Assets); err != nil {
			return err
		}
		if files["findings.json"], err = asm.MarshalFindings(r.Findings); err != nil {
			return err
		}
		if !unreadable {
			if files["changes.json"], err = asm.MarshalChanges(r.Changes); err != nil {
				return err
			}
		}
		asmCandidatesDroppedCounter(c, r) // candidates past the assets.json cap (owner decision Q-C on #386)
		c["assets"], c["findings"] = int64(len(proj.Assets)), int64(len(cur.Findings))
		asmApplyTokens(ses.run.ID, c)
		if cov.File != nil {
			files["coverage.json"] = cov.File
		}
		files["summary.md"] = []byte(asmSummary(ses, status, stop, now, hasBase, r, c, asmClean(end.narrative, asmNarrativeMaxBytes), cov) +
			asmSummaryDivergence(diverged, stop))
		for _, name := range []string{"assets.json", "findings.json", "changes.json", "coverage.json", "summary.md", "actions.log"} {
			content, ok := files[name]
			if !ok {
				continue
			}
			art, err := t.PutArtifact(name, content)
			if err != nil {
				return err
			}
			if art.Truncated && (name == "assets.json" || name == "findings.json" || name == "changes.json" || name == "coverage.json") {
				return refuse(asmReasonCap, name+" is larger than its cap; the run cannot be finished as stored")
			}
		}
		if err := t.SetCounters(c.marshal()); err != nil {
			return err
		}
		if status == db.ASMRunFailed {
			err = t.Fail(stop)
		} else {
			err = t.Finish(status, complete, stop)
		}
		if err != nil {
			return err
		}
		buf.closed = true
		out = asmEnded{Status: status, Stop: stop, Complete: complete, Assets: len(r.Assets), Findings: len(r.Findings),
			NewFindings: len(r.Changes.NewFindings), ResolvedFindings: len(r.Changes.ResolvedFindings)}
		return nil
	})
	var rf *asmRefusal
	if errors.Is(err, errASMProjectionUnavailable) {
		log.Printf("[asm] run=%d finalize: %v", ses.run.ID, err)
		return nil, errASMProjectionUnavailable
	}
	if err != nil && !errors.As(err, &rf) {
		return nil, errors.New("the run cannot be finished")
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// errASMProjectionUnavailable is asmFinalize's error when the projection of the run's durable rows cannot be built: the
// transaction is rolled back (no artifact, candidate, listing, counter or status of the run is stored). The runner then
// fails the run with asmStopProjectionUnavailable, and its salvage writes no assets.json (asm_salvage.go).
var errASMProjectionUnavailable = errors.New("the run's durable inventory cannot be read; the run cannot be finished")

// asmStopProjectionUnavailable is the stop reason of a run failed because its projection could not be built.
const asmStopProjectionUnavailable = "projection_unavailable"

// asmStopFinalizeFailed is the stop reason of a run whose finalize failed for another reason (a listing or candidate
// write, an artifact over its cap, the commit): its transaction was rolled back, so the run has no projected assets.json.
const asmStopFinalizeFailed = "finalize_failed"

// asmNoBufferAssets reports whether run must get no assets.json from its buffer: a run failed by its finalize, after the
// producer switch (#386). The projection is the producer of assets.json; the finalize that would have written it did not
// commit, and the buffer's copy is not stated in its place. Every other failed run (interrupted, agent error, a model or
// window failure before the finalize) keeps the buffer's assets.json as before.
func asmNoBufferAssets(run *db.ASMRun) bool {
	return run.Status == db.ASMRunFailed && (run.StopReason == asmStopProjectionUnavailable || run.StopReason == asmStopFinalizeFailed)
}

// asmProjectionMissing lists what the buffer observed of an owned asset that the projection lacks: the asset itself, or
// one of its open ports. The durable rows are written in the same unit as the buffer (asm_observe.go), so a gap means
// a write that failed, timed out or came too late for the cut; it is never filled from the buffer (the projection
// stays the producer), and the run is not complete. Candidates (stored at finalize) and listed literals (no asset on
// either side) are not compared; neither are values (the projection's own rules, asmProjectionFields).
func asmProjectionMissing(buffer, projected []asm.Asset) []string {
	byKey := make(map[string]asm.Asset, len(projected))
	for _, p := range projected {
		byKey[p.Key()] = p
	}
	var out []string
	for _, b := range buffer {
		if b.Ownership != asm.OwnershipOwned {
			continue
		}
		p, ok := byKey[b.Key()]
		if !ok {
			out = append(out, b.Key())
			continue
		}
		for _, bp := range b.Ports {
			if !slices.ContainsFunc(p.Ports, func(pp asm.Port) bool {
				return pp.Port == bp.Port && strings.EqualFold(asmPortProto(pp), asmPortProto(bp))
			}) {
				out = append(out, b.Key()+" "+strconv.Itoa(bp.Port)+"/"+asmPortProto(bp))
			}
		}
	}
	slices.Sort(out)
	return out
}

// asmPortProto is a port's transport, tcp when it is not set (a legacy entry).
func asmPortProto(p asm.Port) string {
	if p.Proto == "" {
		return "tcp"
	}
	return strings.ToLower(p.Proto)
}

// asmSessionForRun builds the session of a run outside a tool call (the runner has no conversation context).
func (s *Server) asmSessionForRun(ctx context.Context, run *db.ASMRun) (*asmSession, error) {
	if run.ConversationID == nil {
		return nil, errors.New("the run has no conversation")
	}
	return s.asmSessionFor(intercept.WithConvID(ctx, *run.ConversationID))
}

// ---- API --------------------------------------------------------------------------------------------------------

// asmStartRun is POST /api/asm/schedules/{id}/runs: run now. It does not need the schedule to be enabled (an enabled
// flag is for the scheduler; run now is a manual start) and starts at most one run per schedule.
func (s *Server) asmStartRun(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	id, ok := asmID(w, r)
	if pg == nil || !ok {
		return
	}
	var req struct {
		ConfirmOutOfWindow bool `json:"confirm_out_of_window"`
	}
	if r.ContentLength > 0 && !asmDecode(w, r, &req) {
		return
	}
	run, err := s.StartASMRun(r.Context(), ASMRunRequest{ScheduleID: id, ConfirmOutOfWindow: req.ConfirmOutOfWindow, Actor: operatorSubject(r)})
	var se *asmStartError
	switch {
	case errors.As(err, &se):
		body := map[string]any{"error": se.Message}
		if se.NeedsConfirmation {
			body["needs_confirmation"] = "confirm_out_of_window"
		}
		if se.Run != nil {
			body["active_run_id"] = se.Run.ID
		}
		writeJSON(w, se.Status, body)
	case err != nil:
		asmWriteFailure(w, err)
	default:
		writeJSON(w, http.StatusAccepted, run)
	}
}
