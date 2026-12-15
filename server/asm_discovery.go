package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// Deterministic discovery executor (#389 [ASM-CORE-D3], #246 step 5, ADR 0022 sections 2.5, 2.7 and 2.8, C5, C6, C8).
//
// asmRunDiscovery runs the durable discovery work items of a run (#388, db/asm_discovery_work.go) without the LLM. It
// plans the seed items of the schedule's scope (asm.SeedDiscovery through an asm.DiscoveryQueue), claims the run's items
// one at a time in the deterministic claim order, executes each through the SAME gated path as the ASM tool that does
// that work, and settles the item with the coverage outcome of that call.
//
//   - One gate (C6). A network item runs as one asmCall of its tool, with the tool's own body: asm_ct_lookup for
//     ct_names, asm_record_asset (the guard's one resolution, which records the asset) for dns_resolve, asm_whois_asn
//     kind asn for rdap_asn and asm_service_probe for endpoint_probe. asmCall resolves the session, takes one call from
//     the run's tool budget, refuses a network call after the window, counts the call, writes its actions.log line and
//     its coverage attempt; the body applies the scope, exclusions, limiter and breaker exactly as for the model. No
//     lookup or probe function is called directly, and no new network operation exists here. Before the body, the item's
//     target is classified against the run's current scope (asmDiscoveryInScope): an out-of-scope or excluded target is
//     refused by the gate before any lookup or dial, counted and recorded out_of_scope.
//   - Coverage. Each call records its attempt as the tool does (#378), with the evidence reference of the item's attempt
//     (asmWorkEvidence). An endpoint_probe item is recorded under its own asm.EndpointKey (virtual host and scheme
//     included, so two virtual hosts on one ip:port stay two entries), never under the bare ip:port endpoint. A
//     seed_domain item is the root of its seed's items: it makes no call and records no attempt. An rdap_asn item has no
//     host target: like the tool, it records no coverage entry; its outcome is on the work item.
//   - Budgets (C7, C8). Only the deterministic budgets bound the executor: the run's tool calls, the per-host limiter and
//     breaker, the window and the item's retry bound. The LLM token budget never stops it: a cancellation whose cause is
//     the token budget is ignored (asmDiscoveryContext); a stop, a shutdown or the window still end it.
//   - Retries. An item is planned again after a retryable outcome while its attempts (MaxAttempts of the item, set when
//     it was planned) remain, and failed when they are spent (asm.DurableWorkItem.Settle). A call whose precondition was
//     missing (not_run) is not retried: the item is closed as skipped not_run with the reason.
//   - Revision. Items are planned and claimed under the run's current scope and policy revision (asmDiscoveryRevision).
//     Items of another revision are closed as skipped STALE_REVISION before anything is claimed and are never executed.
//     The revision is read again before every claim: when the schedule's scope or limits changed, the items planned
//     under the old revision are closed STALE_REVISION and the executor stops (errASMDiscoveryRevision). Each call also
//     checks its item's target against the run's current scope (above).
//   - Planning. New names are offered to an asm.DiscoveryQueue whose classifier is the scope alone (no lookup): running
//     the Guard at plan time would resolve a name outside the gated path. The Guard still decides every name when its
//     dns_resolve item runs (asm_record_asset).
//   - Restart. Running items left by a previous process are interrupted first (db.RecoverASMWork), so a restarted run
//     resumes its planned items and never repeats a done one.
//   - End. At the window's end the items never attempted are closed as skipped not_run WINDOW_CLOSED (each with a
//     not_run coverage attempt for its target), and an item cut by the window keeps its interrupted outcome. The run's
//     tool budget ends it the same way with TOOL_BUDGET. A stop or a shutdown leaves the planned items resumable.
//   - Declared metadata (#463). When no item is left to claim, asmRunAPIDocs (asm_api_doc.go) fetches the scope's
//     approved declared-metadata paths from the HTTP(S) origins the run observed, each through the same gate, and
//     ingests a valid document atomically as a documented-discovered revision. It is not a work item kind: the kind
//     column of asm_discovery_work is closed by a CHECK (migration 5017), and this slice adds no migration.
//   - Order. Items run one at a time in the claim order (depth, kind, target, endpoint fields, ID): the discovery tools
//     are sequential tools, so the recorded results are deterministic. Two executors of one run never get the same item
//     (the claim of db.ClaimASMWork is exclusive) and a settle names its claim's attempt (the fence).

// asmDiscoveryPolicy versions the executor's planning policy; it is part of the policy revision of every item.
const asmDiscoveryPolicy = "asm-discovery-v1"

// Fixed detail tokens of the executor's own transitions.
const (
	asmWorkDetailSeed = "SEED" // a seed_domain item: its seed's items are planned, nothing is looked up
	asmWorkSource     = "discovery"
	asmWorkTool       = "asm_discovery" // the name the executor's own coverage writes are logged under
)

// asmWorkWrite bounds every bookkeeping write of the executor; they use a context without the run's cancellation, so
// an item cut by the window or a stop is still settled.
const asmWorkWrite = 10 * time.Second

// asmDiscoveryRevision is the revision a run plans and claims its discovery items under: the scope revision of the
// schedule's scope (the prefixes a run freezes do not change it, so freezing an owned ASN's prefixes never makes the
// run's own items stale) and the policy revision of the executor's policy and the schedule's limits.
func asmDiscoveryRevision(ses *asmSession) (asm.WorkRevision, error) {
	scope, err := asm.APIScopeRevision(ses.base)
	if err != nil {
		return asm.WorkRevision{}, err
	}
	b, err := json.Marshal(ses.limits)
	if err != nil {
		return asm.WorkRevision{}, err
	}
	sum := sha256.Sum256(append([]byte(asmDiscoveryPolicy+"\n"), b...))
	rev := asm.WorkRevision{Scope: scope, Policy: asmDiscoveryPolicy + "-" + hex.EncodeToString(sum[:16])}
	if !rev.Valid() {
		return asm.WorkRevision{}, errors.New("the discovery revision is not a valid token")
	}
	return rev, nil
}

// asmDiscoveryInScope is the scope decision for the canonical target of a work item, from the scope alone (no lookup):
// a host name must be under a seed domain and not excluded, an ASN must be an owned ASN, and an "ip:port" target must
// be an owned, public, non-excluded address. It is the classifier of the run's DiscoveryQueue and the executor's check
// before each call; the tool's own guard still decides every lookup and dial.
func asmDiscoveryInScope(scope *asm.Scope) func(string) bool {
	return func(target string) bool {
		if n, err := asm.ParseASN(target); err == nil {
			return slices.Contains(scope.OwnedASNs, n)
		}
		if ap, err := netip.ParseAddrPort(target); err == nil {
			a := ap.Addr().Unmap()
			return a.IsGlobalUnicast() && !a.IsPrivate() && scope.IsOwnedAddr(a) && !scope.IsExcludedAddr(a)
		}
		h, ip, ok := asm.NormalizeHost(target)
		return ok && !ip.IsValid() && scope.IsUnderSeed(h) && !scope.IsExcludedName(h)
	}
}

// asmDiscoveryContext is the executor's context: ctx without a cancellation caused by the LLM token budget (that
// budget bounds only the model, C7), keeping its deadline (the window) and every other cancellation (a stop, a
// shutdown) with its cause. stop releases the watcher.
func asmDiscoveryContext(ctx context.Context) (dctx context.Context, stop func()) {
	base := context.WithoutCancel(ctx)
	var cancelDL context.CancelFunc = func() {}
	if dl, ok := ctx.Deadline(); ok {
		base, cancelDL = context.WithDeadline(base, dl)
	}
	dctx, cancel := context.WithCancelCause(base)
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			if cause := context.Cause(ctx); !errors.Is(cause, errASMTokenBudget) {
				cancel(cause)
			}
		case <-done:
		}
	}()
	return dctx, func() { close(done); cancel(nil); cancelDL() }
}

// asmWorkEvidence is the evidence reference of one attempt of an item: the coverage attempt of each claim is its own.
func asmWorkEvidence(w asm.DurableWorkItem) string {
	return "work-" + w.ID[:min(32, len(w.ID))] + "-" + strconv.Itoa(w.Attempts)
}

// asmWorkCoverage is the (check, target) an item's call records its coverage under, and whether that target is pinned
// (an endpoint key the tool must not replace). An empty target records nothing (seed_domain, rdap_asn).
func asmWorkCoverage(w asm.DurableWorkItem) (check, target string, pinned bool) {
	switch w.Item.Kind {
	case asm.WorkCTNames:
		return asmCheckCT, w.Item.Target, false
	case asm.WorkDNSResolve:
		return asm.CheckDNS, w.Item.Target, false
	case asm.WorkRDAPASN:
		return asmCheckRDAPASN, "", false
	case asm.WorkEndpointProbe:
		k, err := asm.EndpointKey(w.Item.Endpoint)
		if err != nil {
			return asm.CheckService, "", false
		}
		return asm.CheckService, k, true
	}
	return "", "", false
}

// asmCheckRDAPASN names the call of an rdap_asn item for its classification only; no coverage entry is written for it
// (an ASN is not a host target).
const asmCheckRDAPASN = "rdap_asn"

// asmWorkExec is what one claimed item's execution produced.
type asmWorkExec struct {
	outcome  asm.CoverageOutcome
	detail   string
	evidence string
	children []asm.WorkItem
	ended    bool  // the gate found the run not running (it ended, or is not this process's): nothing more is claimed
	err      error // the gate could not decide the call (for example the database failed): the executor stops with it
}

// asmExecWork executes one claimed item through its tool's gated path and returns the outcome of that call.
func (s *Server) asmExecWork(ctx context.Context, w asm.DurableWorkItem) asmWorkExec {
	if w.Item.Kind == asm.WorkSeedDomain {
		return asmWorkExec{outcome: asm.CoverageOK, detail: asmWorkDetailSeed}
	}
	check, target, pinned := asmWorkCoverage(w)
	evidence := asmWorkEvidence(w)
	cov := &asmCallCov{check: check, target: target, pinned: pinned}
	cctx := context.WithValue(context.WithValue(ctx, asmToolUseKey{}, evidence), asmCovKey{}, cov)

	var tool string
	var body func(*asmSession) (map[string]any, string, asmCounters, error)
	var names []string
	switch w.Item.Kind {
	case asm.WorkCTNames:
		tool, body = "asm_ct_lookup", s.asmCTCall(cctx, w.Item.Target, &names)
	case asm.WorkDNSResolve:
		tool, body = "asm_record_asset", s.asmRecordAssetCall(cctx, w.Item.Target, asmWorkSource)
	case asm.WorkRDAPASN:
		tool, body = "asm_whois_asn", s.asmWhoisCall(cctx, "asn", w.Item.Target)
	case asm.WorkEndpointProbe:
		host := w.Item.Endpoint.VHost
		if host == "" {
			host = w.Item.Endpoint.IP.String()
		}
		tool, body = "asm_service_probe", s.asmServiceProbeCall(cctx, host, w.Item.Endpoint.Port)
	default:
		return asmWorkExec{outcome: asm.CoverageFailed, detail: "UNKNOWN_KIND", evidence: evidence}
	}
	inner := body
	body = func(ses *asmSession) (map[string]any, string, asmCounters, error) {
		if !asmDiscoveryInScope(ses.scope)(w.Item.Target) {
			return nil, "target=" + asmStr(w.Item.Target, 120), nil, refuse(asm.ReasonOutOfScope, "the work item's target is not in the scope of this run")
		}
		return inner(ses)
	}
	res, _ := s.asmCall(cctx, tool, true, body)
	ex := asmWorkExec{outcome: cov.result, detail: cov.resultDetail, evidence: evidence}
	if ex.outcome == "" {
		// The gate did not classify the call: the claim is interrupted, never done, and nothing more is claimed. A run
		// that is not running (it ended, or is not this process's any more) ends the executor cleanly; anything else
		// (the session or the run row could not be read) is an error.
		ex.outcome, ex.detail = asm.CoverageInterrupted, asmReasonNotRunning
		var text strings.Builder
		for _, c := range res.Content {
			text.WriteString(c.Text)
		}
		if t := text.String(); strings.HasPrefix(t, asmReasonNotRunning) || strings.HasPrefix(t, asmReasonNoRun) {
			ex.ended = true
		} else {
			ex.err = fmt.Errorf("the gate could not run %s: %s", tool, asmOneLine(t, 120))
		}
	}
	if (ex.outcome == asm.CoverageOK || ex.outcome == asm.CoverageEmpty) && w.Item.Kind == asm.WorkCTNames {
		for _, n := range names {
			ex.children = append(ex.children, asm.WorkItem{Kind: asm.WorkDNSResolve, Target: n, Origin: w.Item.Key(), Depth: w.Item.Depth + 1})
		}
	}
	return ex
}

// asmRunDiscovery runs the discovery work of the run of ses to its end (see the comment at the top of this file). It
// returns nil when nothing is left to claim, the window closed or the run's tool budget is spent, and the context's
// error when the run was stopped (the planned items stay resumable). The session's run must have a conversation: the
// gated calls resolve the run from it, as the tools do.
func (s *Server) asmRunDiscovery(ctx context.Context, ses *asmSession) error {
	if ses == nil || ses.run == nil || ses.run.ConversationID == nil {
		return errors.New("asm: the discovery executor needs a run with a conversation")
	}
	ctx, stop := asmDiscoveryContext(intercept.WithConvID(ctx, *ses.run.ConversationID))
	defer stop()
	pg, rt, runID := s.m.pg, s.asmRT(), ses.run.ID
	rev, err := asmDiscoveryRevision(ses)
	if err != nil {
		return err
	}
	write := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.WithoutCancel(ctx), asmWorkWrite)
	}
	wctx, cancel := write()
	if _, err := pg.RetireStaleASMWork(wctx, runID, rev); err != nil {
		cancel()
		return fmt.Errorf("retire stale work: %w", err)
	}
	if _, err := pg.RecoverASMWork(wctx, runID); err != nil {
		cancel()
		return fmt.Errorf("recover work: %w", err)
	}
	cancel()
	q, err := asm.NewDiscoveryQueue(asm.DiscoveryOptions{Limits: ses.limits, SeedDomains: ses.base.SeedDomains,
		InScope: asmDiscoveryInScope(ses.base), ScheduleID: ses.run.ScheduleID})
	if err != nil {
		return err
	}
	if err := s.asmPlanWork(ctx, ses, rev, q, asm.SeedDiscovery(ses.base)); err != nil {
		return err
	}
	for {
		if ses.windowClosed(rt.clock.Now()) {
			return s.asmCloseAll(ctx, ses, rev, asm.ReasonWindowClosed)
		}
		if err := ctx.Err(); err != nil {
			if errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
				return s.asmCloseAll(ctx, ses, rev, asm.ReasonWindowClosed)
			}
			return err
		}
		// Revalidate before every claim: the schedule's scope or limits may have changed since the items were planned.
		// The items of the old revision are closed STALE_REVISION and never run; the executor stops (a new run plans
		// under the new revision).
		if err := s.asmDiscoveryCurrent(ctx, runID, rev); err != nil {
			return err
		}
		claimed, err := pg.ClaimASMWork(ctx, runID, rev, 1)
		if errors.Is(err, db.ErrASMRunNotRunning) {
			return nil // the run ended: nothing more is claimed
		}
		if err != nil {
			if ctx.Err() != nil {
				continue // decided at the top of the loop
			}
			return fmt.Errorf("claim work: %w", err)
		}
		if len(claimed) == 0 {
			// The work items are done: declared-metadata discovery (#463, asm_api_doc.go) fetches the approved paths
			// from the HTTP(S) origins the run observed, through the same gate.
			if _, err := s.asmRunAPIDocs(ctx, ses, ""); err != nil {
				return fmt.Errorf("declared-metadata discovery: %w", err)
			}
			return nil
		}
		w := claimed[0]
		ex := s.asmExecWork(ctx, w)
		if len(ex.children) > 0 {
			if err := s.asmPlanWork(ctx, ses, rev, q, ex.children); err != nil {
				log.Printf("[asm] run=%d discovery: plan the items found by %s: %v", runID, w.Item.Kind, err)
			}
		}
		if err := s.asmSettleWork(ctx, runID, w, ex); err != nil {
			return err
		}
		switch {
		case ex.err != nil:
			return ex.err
		case ex.ended:
			return nil
		case ex.detail == asmReasonBudget: // the run's tool budget is spent: nothing more can run
			return s.asmCloseAll(ctx, ses, rev, asmReasonBudget)
		}
	}
}

// errASMDiscoveryRevision ends the executor when the schedule's scope or policy changed during the run.
var errASMDiscoveryRevision = errors.New("asm: the scope or the policy of the schedule changed during discovery; its remaining items are stale")

// asmDiscoveryCurrent checks that rev is still the revision of the run's schedule, read again (as each gated call
// reads it). When it is not, the run's items of every other revision are closed STALE_REVISION and
// errASMDiscoveryRevision is returned. A run that is no longer running is left to the claim, which refuses it.
func (s *Server) asmDiscoveryCurrent(ctx context.Context, runID int64, rev asm.WorkRevision) error {
	cur, err := s.asmSessionFor(ctx)
	if err != nil {
		return nil
	}
	now, err := asmDiscoveryRevision(cur)
	if err != nil || now == rev {
		return err
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWorkWrite)
	defer cancel()
	if _, err := s.m.pg.RetireStaleASMWork(wctx, runID, now); err != nil {
		return fmt.Errorf("retire stale work: %w", err)
	}
	return errASMDiscoveryRevision
}

// asmPlanWork offers items to the run's queue and records the accepted ones as durable planned items (a replay of an
// item the run already has changes nothing; the run's cap records the rest as truncated).
func (s *Server) asmPlanWork(ctx context.Context, ses *asmSession, rev asm.WorkRevision, q *asm.DiscoveryQueue, items []asm.WorkItem) error {
	var accepted []asm.WorkItem
	for _, it := range items {
		if ok, _ := q.Push(it); ok {
			accepted = append(accepted, it)
		}
	}
	for {
		if _, ok := q.Next(); !ok {
			break // the durable queue orders the items; the in-memory one only decides acceptance
		}
	}
	if len(accepted) == 0 {
		return nil
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWorkWrite)
	defer cancel()
	if _, err := s.m.pg.EnqueueASMWork(wctx, ses.run.ID, rev, ses.limits.RunMaxToolCalls, asm.DefaultWorkAttempts, accepted); err != nil {
		return fmt.Errorf("plan work: %w", err)
	}
	return nil
}

// asmSettleWork ends the claim of w with the outcome of its call. A call whose precondition was missing (not_run, for
// example PORT_NOT_OPEN) is not worth a retry: the claim ends failed with the reason and its evidence, and the item,
// when attempts remain, is then closed as skipped not_run with the same reason. A skip carries no evidence (it is not
// an attempt, asm.DurableWorkItem.Skip); the attempt's evidence stays on its coverage attempt and in actions.log, under
// asmWorkEvidence of the item's attempts.
func (s *Server) asmSettleWork(ctx context.Context, runID int64, w asm.DurableWorkItem, ex asmWorkExec) error {
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWorkWrite)
	defer cancel()
	outcome := ex.outcome
	if outcome == asm.CoverageNotRun {
		outcome = asm.CoverageFailed
	}
	next, err := s.m.pg.SettleASMWork(wctx, runID, w.ID, w.Attempts, outcome, ex.detail, ex.evidence)
	if err != nil {
		return fmt.Errorf("settle work: %w", err)
	}
	if ex.outcome == asm.CoverageNotRun && next.State == asm.WorkPlanned {
		if _, err := s.m.pg.SkipASMWork(wctx, runID, w.ID, asm.CoverageNotRun, ex.detail); err != nil {
			return fmt.Errorf("close work: %w", err)
		}
	}
	return nil
}

// asmCloseAll ends the executor with reason: asmCloseWork, then every declared-metadata pair of the run's observed
// origins not yet recorded is recorded not_run with the same reason (#463), with no fetch.
func (s *Server) asmCloseAll(ctx context.Context, ses *asmSession, rev asm.WorkRevision, reason string) error {
	if err := s.asmCloseWork(ctx, ses, rev, reason); err != nil {
		return err
	}
	if _, err := s.asmRunAPIDocs(context.WithoutCancel(ctx), ses, reason); err != nil {
		return fmt.Errorf("declared-metadata discovery: %w", err)
	}
	return nil
}

// asmCloseWork closes the run's planned items that were never attempted as skipped not_run with reason (the window
// closed, the tool budget is spent), each with a not_run coverage attempt for its target, so that every item ends with
// an explicit outcome. An item already attempted keeps its last outcome (for example interrupted by the window).
func (s *Server) asmCloseWork(ctx context.Context, ses *asmSession, rev asm.WorkRevision, reason string) error {
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWorkWrite)
	defer cancel()
	items, _, err := s.m.pg.ASMRunWork(wctx, ses.run.ID)
	if err != nil {
		return fmt.Errorf("read work: %w", err)
	}
	var failed asmCounters
	for _, w := range items {
		if w.State != asm.WorkPlanned || w.Attempts > 0 || w.Revision != rev {
			continue
		}
		if _, err := s.m.pg.SkipASMWork(wctx, ses.run.ID, w.ID, asm.CoverageNotRun, reason); err != nil {
			return fmt.Errorf("close work: %w", err)
		}
		if check, target, _ := asmWorkCoverage(w); check != "" && target != "" {
			failed = asmAddDelta(failed, s.asmRecordCoverage(wctx, ses.run.ID, asmWorkTool,
				asm.CoverageEntry{Check: check, Target: target, Outcome: asm.CoverageNotRun, Detail: reason}))
		}
	}
	if len(failed) == 0 {
		return nil
	}
	return s.m.pg.WithASMRun(wctx, ses.run.ID, func(t *db.ASMRunTx) error {
		if t.Run.Status != db.ASMRunRunning {
			return nil
		}
		c := parseASMCounters(t.Run.Counters)
		for k, v := range failed {
			c[k] += v
		}
		return t.SetCounters(c.marshal())
	})
}
