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
//     column of asm_discovery_work is closed by a CHECK (migration 5017), and this slice adds no migration. The
//     fingerprint executor (asm_fingerprint.go) shares this loop, so the phase also runs at its end, after the HTTP(S)
//     origins it fingerprinted are observed; a pair already fetched in the run is not fetched again.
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
// a host name must be under a seed domain and not excluded, an ASN must be an owned ASN, an "ip:port" target must be an
// owned, public, non-excluded address, and a bare address must be a seed address. It is the classifier of the run's
// DiscoveryQueue and the executor's check before each call; the tool's own guard still decides every lookup and dial.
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
		if ok && ip.IsValid() {
			// Only an address the operator listed, never any owned one. ParseScope refuses a seed address that is not
			// public, not in owned_cidrs or excluded.
			return slices.Contains(scope.SeedIPs, ip.Unmap())
		}
		return ok && scope.IsUnderSeed(h) && !scope.IsExcludedName(h)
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

// asmWorkCoverage is the (check, target) an item's call plans its coverage under. An empty target records nothing
// (seed_domain, rdap_asn). For the service step of an endpoint_probe item it is the endpoint key the tool itself gives
// (asmEndpointTarget: the asset, the address and the port, no virtual host), which the tool replaces with the key of
// the address it actually dialled; it is the key the service observation (#384) and the diff mapping (#381) use.
func asmWorkCoverage(w asm.DurableWorkItem) (check, target string) {
	switch w.Item.Kind {
	case asm.WorkCTNames:
		return asmCheckCT, w.Item.Target
	case asm.WorkDNSResolve:
		return asm.CheckDNS, w.Item.Target
	case asm.WorkRDAPASN:
		return asmCheckRDAPASN, ""
	case asm.WorkEndpointProbe:
		return asm.CheckService, asmItemServiceTarget(w.Item.Endpoint)
	case asm.WorkHostScan:
		return asm.CheckPortScan, w.Item.Target
	}
	return "", ""
}

// asmWorkTargets is every (check, target) an item would record coverage under: one for a discovery item with a host
// target and for a service item, one per planned step for a schemed endpoint_probe item (asmEndpointSteps), none for
// seed_domain and rdap_asn.
func (s *Server) asmWorkTargets(ses *asmSession, w asm.DurableWorkItem) [][2]string {
	if w.Item.Kind == asm.WorkEndpointProbe && w.Item.Endpoint.Scheme != "" {
		var out [][2]string
		for _, st := range asmEndpointSteps(ses, w.Item.Endpoint) {
			out = append(out, [2]string{st.check, st.target})
		}
		return out
	}
	if check, target := asmWorkCoverage(w); check != "" && target != "" {
		return [][2]string{{check, target}}
	}
	return nil
}

// asmItemServiceTarget is the service coverage target of an endpoint: asmEndpointTarget of its host (the virtual host,
// else the address), its address and port, without a scheme.
func asmItemServiceTarget(ep asm.EndpointIdentity) string {
	host := ep.VHost
	if host == "" {
		host = ep.IP.String()
	}
	return asmEndpointTarget(ep.ScheduleID, host, ep.IP, ep.Port, "")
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

// asmGatedCall runs one call of tool through asmCall with the body mk builds for the call's context: the coverage plan
// (check, target; a tool that dials replaces target with the endpoint key it dialled), the evidence reference and, when scopeTarget is not empty, a check of
// scopeTarget against the run's current scope before the body (a refusal OUT_OF_SCOPE before any lookup or dial). It
// returns the outcome the coverage attempt of the call recorded (also for a call without a target).
func (s *Server) asmGatedCall(ctx context.Context, tool, check, target, evidence, scopeTarget string,
	mk func(cctx context.Context) func(*asmSession) (map[string]any, string, asmCounters, error)) asmWorkExec {
	cov := &asmCallCov{check: check, target: target}
	cctx := context.WithValue(context.WithValue(ctx, asmToolUseKey{}, evidence), asmCovKey{}, cov)
	inner := mk(cctx)
	body := inner
	if scopeTarget != "" {
		body = func(ses *asmSession) (map[string]any, string, asmCounters, error) {
			if !asmDiscoveryInScope(ses.scope)(scopeTarget) {
				return nil, "target=" + asmStr(scopeTarget, 120), nil, refuse(asm.ReasonOutOfScope, "the work item's target is not in the scope of this run")
			}
			return inner(ses)
		}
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
	return ex
}

// asmExecWork executes one claimed item through its tool's gated path and returns the outcome of that call. An
// endpoint_probe item runs its probe plan (asmExecEndpoint, asm_fingerprint.go).
func (s *Server) asmExecWork(ctx context.Context, w asm.DurableWorkItem) asmWorkExec {
	switch w.Item.Kind {
	case asm.WorkSeedDomain:
		return asmWorkExec{outcome: asm.CoverageOK, detail: asmWorkDetailSeed}
	case asm.WorkEndpointProbe:
		return s.asmExecEndpoint(ctx, w)
	case asm.WorkHostScan:
		return s.asmExecHostScan(ctx, w)
	}
	check, target := asmWorkCoverage(w)
	var tool string
	var names []string
	var mk func(context.Context) func(*asmSession) (map[string]any, string, asmCounters, error)
	switch w.Item.Kind {
	case asm.WorkCTNames:
		tool, mk = "asm_ct_lookup", func(c context.Context) func(*asmSession) (map[string]any, string, asmCounters, error) {
			return s.asmCTCall(c, w.Item.Target, &names)
		}
	case asm.WorkDNSResolve:
		tool, mk = "asm_record_asset", func(c context.Context) func(*asmSession) (map[string]any, string, asmCounters, error) {
			record := s.asmRecordAssetCall(c, w.Item.Target, asmWorkSource, w.Item.Origin == asmBaselineOrigin)
			return func(ses *asmSession) (map[string]any, string, asmCounters, error) {
				res, detail, delta, err := record(ses)
				if _, ip, ok := asm.NormalizeHost(w.Item.Target); ok && ip.IsValid() && err == nil && c.Err() == nil {
					ses.cov.target = "" // an address is listed, not resolved: no DNS coverage (ADR 0022 C7)
				}
				return res, detail, delta, err
			}
		}
	case asm.WorkRDAPASN:
		tool, mk = "asm_whois_asn", func(c context.Context) func(*asmSession) (map[string]any, string, asmCounters, error) {
			return s.asmWhoisCall(c, "asn", w.Item.Target)
		}
	default:
		return asmWorkExec{outcome: asm.CoverageFailed, detail: "UNKNOWN_KIND", evidence: asmWorkEvidence(w)}
	}
	ex := s.asmGatedCall(ctx, tool, check, target, asmWorkEvidence(w), w.Item.Target, mk)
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
	ctx, stop, rev, err := s.asmWorkBegin(ctx, ses)
	if errors.Is(err, db.ErrASMRunNotRunning) {
		return nil // the run ended before the executor began: nothing more is done
	}
	if err != nil {
		return err
	}
	defer stop()
	q, err := asm.NewDiscoveryQueue(asm.DiscoveryOptions{Limits: ses.limits, SeedDomains: ses.base.SeedDomains,
		InScope: asmDiscoveryInScope(ses.base), ScheduleID: ses.run.ScheduleID})
	if err != nil {
		return err
	}
	// Fair planning (#484): the baseline re-check gets at most asmBaselineShare of the queue's cap here, before new
	// discovery is planned, so a large baseline cannot use up the cap (and with it the tool budget) before the names CT
	// finds. The rest of the baseline waits for asmRunBaselineRest, after the fingerprint stage. The share never wraps
	// past the end of the sorted baseline, so its items are claimed in rotation order (asmBaselineRotation).
	seeds := asm.SeedDiscovery(ses.base)
	base, cur, err := s.asmBaselineRotation(ctx, ses)
	if err != nil {
		return err
	}
	share := asmBaselineFirst(len(base), cur, asmBaselineShare(q.Cap(), len(seeds)))
	if err := s.asmPlanWork(ctx, ses, rev, q, append(seeds, base[:share]...)); err != nil {
		return err
	}
	return s.asmWorkLoop(ctx, ses, rev, q)
}

// asmRunBaselineRest is the last deterministic stage (#484): the baseline hosts asmRunDiscovery left for later, after
// new discovery and its fingerprinting had their turn. As many as the run's item cap and tool budget still allow are
// re-checked, and the fingerprint stage runs again for the ones that resolved; the others are recorded
// budget_exhausted PLAN_BUDGET (asmDeferWork). A host new discovery already planned (CT named it too), or one this run
// already deferred (a pass before a restart), is not planned again. The items are planned and executed in two batches,
// before and after the rotation wraps past the end of the sorted baseline, so they are claimed in rotation order.
func (s *Server) asmRunBaselineRest(ctx context.Context, ses *asmSession) error {
	ctx, stop, rev, err := s.asmWorkBegin(ctx, ses)
	if errors.Is(err, db.ErrASMRunNotRunning) {
		return nil // the run ended before the executor began: nothing more is done
	}
	if err != nil {
		return err
	}
	defer stop()
	q, err := asm.NewDiscoveryQueue(asm.DiscoveryOptions{Limits: ses.limits, SeedDomains: ses.base.SeedDomains,
		InScope: asmDiscoveryInScope(ses.base), ScheduleID: ses.run.ScheduleID})
	if err != nil {
		return err
	}
	base, cur, err := s.asmBaselineRotation(ctx, ses)
	if err != nil || len(base) == 0 {
		return err
	}
	share := asmBaselineFirst(len(base), cur, asmBaselineShare(q.Cap(), len(asm.SeedDiscovery(ses.base))))
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWorkWrite)
	items, totals, err := s.m.pg.ASMRunWork(wctx, ses.run.ID)
	var man asm.CoverageManifest
	if err == nil {
		man, err = s.m.pg.ASMRunCoverage(wctx, ses.run.ID)
	}
	cancel()
	if err != nil {
		return fmt.Errorf("read work: %w", err)
	}
	planned := map[string]bool{}
	for _, w := range items {
		planned[w.Item.Key()] = true
	}
	deferred := asmPlanDeferred(man)
	var rest []asm.WorkItem
	wrap := 0 // how many items of rest come before the rotation wraps
	for i, it := range base[share:] {
		if !planned[it.Key()] && !deferred[asm.CheckDNS+" "+it.Target] {
			rest = append(rest, it)
			if share+i < len(base)-cur {
				wrap++
			}
		}
	}
	room := 0
	if calls, ok := s.asmToolRoom(ctx, ses); ok {
		room = min(len(rest), q.Cap()-totals.Items, calls)
	}
	if room > 0 {
		for _, batch := range [][]asm.WorkItem{rest[:min(wrap, room)], rest[min(wrap, room):room]} {
			if len(batch) == 0 {
				continue
			}
			if err := s.asmPlanWork(ctx, ses, rev, q, batch); err != nil {
				return err
			}
			if err := s.asmWorkLoop(ctx, ses, rev, q); err != nil {
				return err
			}
		}
		if err := s.asmRunFingerprint(ctx, ses); err != nil {
			return err
		}
	}
	return s.asmDeferWork(ctx, ses, rest[max(room, 0):])
}

// asmBaselineFirst is how many items of a rotation of n from cur asmRunDiscovery plans: the share, never past the
// wrap at the end of the sorted baseline.
func asmBaselineFirst(n, cur, share int) int { return min(n, share, n-cur) }

// asmCtrBaseCursor is the counter of the baseline rotation (#484), written once per run (asmSetCountersOnce): the
// position in the sorted in-scope baseline where the run's re-check starts.
const asmCtrBaseCursor = "baseline_cursor"

// asmBaselineRotation is the run's baseline re-check items in the order they are planned (#484): the sorted in-scope
// baseline rotated to start at the run's cursor, so that consecutive runs re-check consecutive parts of a baseline too
// large for one run. The cursor is the run's own baseline_cursor (a pass after a restart); otherwise it is derived from
// the last earlier run with one: its rotation from its cursor, advanced past every host it actually re-checked, up to
// the first one its durable dns_resolve work never reached (asmBaselineReached), whatever stage the run was cut in
// (window, budget, crash). Without such a run it is 0. It is taken modulo the baseline's size and recorded as the run's
// baseline_cursor. Equal baseline and cursor, equal order.
func (s *Server) asmBaselineRotation(ctx context.Context, ses *asmSession) ([]asm.WorkItem, int, error) {
	base := s.asmBaselineWork(ctx, ses)
	n := len(base)
	if n == 0 {
		return nil, 0, nil
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWorkWrite)
	defer cancel()
	run, err := s.m.pg.GetASMRun(wctx, ses.run.ID)
	if err != nil {
		return nil, 0, fmt.Errorf("read run: %w", err)
	}
	v, ok := parseASMCounters(run.Counters)[asmCtrBaseCursor]
	cur := int((v%int64(n) + int64(n)) % int64(n))
	if !ok {
		cur = 0
		runs, err := s.m.pg.ListASMRuns(wctx, ses.run.ScheduleID, 50)
		if err != nil {
			return nil, 0, fmt.Errorf("read runs: %w", err)
		}
		for _, r := range runs {
			pv, ok := parseASMCounters(r.Counters)[asmCtrBaseCursor]
			if r.ID >= ses.run.ID || !ok {
				continue
			}
			items, _, err := s.m.pg.ASMRunWork(wctx, r.ID)
			if err != nil {
				return nil, 0, fmt.Errorf("read work of run %d: %w", r.ID, err)
			}
			reached := asmBaselineReached(items)
			pc := int((pv%int64(n) + int64(n)) % int64(n))
			cur = pc
			for i := 0; i < n; i++ {
				if h := base[(pc+i)%n].Target; !reached[h] {
					cur = (pc + i) % n
					break
				}
			}
			break
		}
	}
	if err := s.asmSetCountersOnce(wctx, ses.run.ID, asmCounters{asmCtrBaseCursor: int64(cur)}); err != nil {
		return nil, 0, fmt.Errorf("record the baseline cursor: %w", err)
	}
	return append(slices.Clone(base[cur:]), base[:cur]...), cur, nil
}

// asmBaselineReached is the hosts whose dns_resolve item of a run reached a check (#484): done, failed, or attempted
// with a check outcome (ok, empty, partial, failed, timeout). A failed or timed-out re-check counts as visited (its
// coverage says so and C2 keeps the host's counter), so no single bad host holds the rotation; an item only planned,
// skipped not_run, budget_exhausted or interrupted was never reached.
func asmBaselineReached(items []asm.DurableWorkItem) map[string]bool {
	out := map[string]bool{}
	for _, w := range items {
		if w.Item.Kind != asm.WorkDNSResolve {
			continue
		}
		switch {
		case w.State == asm.WorkDone || w.State == asm.WorkFailed:
			out[w.Item.Target] = true
		case w.Attempts > 0:
			switch w.Outcome {
			case asm.CoverageOK, asm.CoverageEmpty, asm.CoveragePartial, asm.CoverageFailed, asm.CoverageTimeout:
				out[w.Item.Target] = true
			}
		}
	}
	return out
}

// asmSetCountersOnce sets the counters of kv that the running run does not have yet (a later pass of the same run, after
// a restart, keeps the first value).
func (s *Server) asmSetCountersOnce(wctx context.Context, runID int64, kv asmCounters) error {
	return s.m.pg.WithASMRun(wctx, runID, func(t *db.ASMRunTx) error {
		if t.Run.Status != db.ASMRunRunning {
			return nil
		}
		c := parseASMCounters(t.Run.Counters)
		changed := false
		for k, v := range kv {
			if _, ok := c[k]; !ok {
				c[k], changed = v, true
			}
		}
		if !changed {
			return nil
		}
		return t.SetCounters(c.marshal())
	})
}

// asmPlanDeferred is the set of "check target" of man with a budget_exhausted PLAN_BUDGET attempt.
func asmPlanDeferred(man asm.CoverageManifest) map[string]bool {
	out := map[string]bool{}
	for _, e := range man.Entries {
		for _, a := range e.Attempts {
			if a.Outcome == asm.CoverageBudgetExhausted && a.Detail == asmFPDetailPlanBudget {
				out[e.Check+" "+e.Target] = true
			}
		}
	}
	return out
}

// asmBaselineShare is how many baseline re-check items asmRunDiscovery plans before new discovery (#484): half of the
// item cap left after the seed items (the seed domains' CT and DNS items, the owned ASNs). New discovery (one
// dns_resolve per name CT finds and what those lead to) gets the other half first; a baseline of up to the share is
// re-checked in full before anything else, and the rest of the baseline gets whatever new discovery and its
// fingerprinting left (asmRunBaselineRest). The measurements are in the PR of #484.
func asmBaselineShare(capItems, seeds int) int { return max(capItems-seeds, 0) / 2 }

// asmToolRoom is how many tool calls the run may still make: its window is open and its budget not spent (false
// otherwise).
func (s *Server) asmToolRoom(ctx context.Context, ses *asmSession) (int, bool) {
	if ses.windowClosed(s.asmRT().clock.Now()) || ctx.Err() != nil {
		return 0, false
	}
	run, err := s.m.pg.GetASMRun(ctx, ses.run.ID)
	if err != nil || run.Status != db.ASMRunRunning {
		return 0, false
	}
	left := int64(ses.limits.RunMaxToolCalls) - parseASMCounters(run.Counters)["tool_calls"]
	return int(max(left, 0)), left > 0
}

// asmDeferWork records items the plan had no room for (#484): no work item (the cap is spent), but a coverage attempt
// budget_exhausted PLAN_BUDGET for each target the item would have covered, so the leftover is explicit in coverage.json
// and, like any budget_exhausted attempt, never qualifies an absence (C1); a counter plan_budget_deferred counts them.
func (s *Server) asmDeferWork(ctx context.Context, ses *asmSession, items []asm.WorkItem) error {
	if len(items) == 0 {
		return nil
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWorkWrite)
	man, err := s.m.pg.ASMRunCoverage(rctx, ses.run.ID)
	cancel()
	if err != nil {
		return fmt.Errorf("read coverage: %w", err)
	}
	done := asmPlanDeferred(man)
	delta := asmCounters{}
	seq := s.newASMWriteSeq(ctx, ses.run.ID) // one step, one ledger lock and one bound per item (#721)
	for _, it := range items {
		targets := asmDeferTargets(s, ses, it)
		if len(targets) > 0 && done[targets[0][0]+" "+targets[0][1]] {
			continue // already deferred by an earlier pass of this run (before a restart): recorded once (#484)
		}
		if len(targets) == 0 {
			delta[asmCtrPlanDeferred]++ // nothing to record (a seed the queue cut, #484): counted as before
			continue
		}
		if s.asmRecordDeferral(seq, ses.run.ID, targets, delta) {
			delta[asmCtrPlanDeferred]++
		}
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWorkWrite)
	defer cancel()
	return s.asmAddCounters(wctx, ses.run.ID, delta)
}

// asmWriteSeq runs a sequence of bookkeeping writes of one run (the deferral records of asmDeferWork and
// asmScansTruncated, the closing of asmCloseWork, the attempts of asmRecordSteps) one step at a time (#721). Each step is
// one asmUnlessSettled call, so the run's ledger lock, which asmSettleCalls (the run's end) and asmLog need, is held for
// one step and not for the whole sequence; and each step has its own asmWorkWrite bound, shared only by the few writes of
// that step, on a context detached from the run's (a cut is still recorded), as asmWorkWrite bounds every bookkeeping
// write. One bound shared by the whole sequence lost the writes after it ran out when the database was merely slow. The
// ledger lock is so held at most one asmWorkWrite at a time.
//
// A step whose write failed after its bound expired means the database is not answering: the steps after it get a
// context that is already done, so they fail at once (each failed attempt logged, counted and the coverage marked lost)
// instead of holding the sequence one bound per step. A write that succeeded is never taken for a stuck one, however
// close to its bound it finished.
type asmWriteSeq struct {
	s     *Server
	runID int64
	base  context.Context
	stuck bool
	late  bool // a step found the run's calls settled: every later step is late too (a run's end is final)
}

func (s *Server) newASMWriteSeq(ctx context.Context, runID int64) *asmWriteSeq {
	return &asmWriteSeq{s: s, runID: runID, base: context.WithoutCancel(ctx)}
}

// step runs f under the run's ledger lock with the step's bound and reports whether it ran: false when the run's calls
// are settled (the step is late; the caller accounts for what it did not write, never dropping it silently). f returns
// the error of its last failed write, nil when its writes succeeded.
func (q *asmWriteSeq) step(f func(context.Context) error) bool {
	if q.late {
		return false
	}
	var (
		c      context.Context
		cancel context.CancelFunc
	)
	if q.stuck {
		var stop context.CancelCauseFunc
		c, stop = context.WithCancelCause(q.base)
		stop(errASMWriteSeqStuck)
		cancel = func() {}
	} else {
		c, cancel = context.WithTimeout(q.base, asmWorkWrite)
	}
	defer cancel()
	var err error
	if !q.s.asmUnlessSettled(q.runID, func() { err = f(c) }) {
		q.late = true
		return false
	}
	if err != nil && !q.stuck && (errors.Is(err, context.DeadlineExceeded) || errors.Is(c.Err(), context.DeadlineExceeded)) {
		q.stuck = true
	}
	return true
}

// errASMWriteSeqStuck is the cause of the steps of a sequence after one whose write the database did not answer within
// its bound (asmWriteSeq).
var errASMWriteSeqStuck = errors.New("asm: an earlier write of the sequence timed out; not attempted")

// asmRecordDeferral writes a budget_exhausted PLAN_BUDGET attempt for each (check, target) of one deferred item, adds
// the failed writes to delta and reports whether any attempt was new. The item is counted in plan_budget_deferred only
// then, so it is counted exactly once whichever path records it first (asmDeferWork, asmScansTruncated, a pass after a
// restart): the coverage merge is serialized per run, and a later identical attempt is a replay (#503).
//
// The attempts of the item are one step of seq (asmWriteSeq): written under the run's ledger lock, or, once the run's
// calls are settled, counted as failed writes with the coverage marked lost (asmCoverageLate), never dropped silently.
func (s *Server) asmRecordDeferral(seq *asmWriteSeq, runID int64, targets [][2]string, delta asmCounters) bool {
	entries := make([]asm.CoverageEntry, 0, len(targets))
	for _, ct := range targets {
		entries = append(entries, asm.CoverageEntry{Check: ct[0], Target: ct[1], Outcome: asm.CoverageBudgetExhausted, Detail: asmFPDetailPlanBudget})
	}
	anyNew := false
	if !seq.step(func(wctx context.Context) error {
		isNew, failed, err := s.asmRecordCoverageErr(wctx, runID, asmWorkTool, entries...)
		for k, v := range failed {
			delta[k] += v
		}
		anyNew = isNew
		return err
	}) {
		s.asmCoverageLate(runID, asmWorkTool, delta, entries...)
		return false
	}
	return anyNew
}

// asmDeferTargets is every (check, target) a deferred item would have recorded coverage under: asmWorkTargets, except
// that a schemed endpoint item names every step of its full plan (none of them ran, so none was cut by the tool budget
// on its own), so its deferral is never empty and is recorded once (#503).
func asmDeferTargets(s *Server, ses *asmSession, it asm.WorkItem) [][2]string {
	if it.Kind != asm.WorkEndpointProbe || it.Endpoint.Scheme == "" {
		return s.asmWorkTargets(ses, asm.DurableWorkItem{Item: it})
	}
	steps, cut := asmEndpointPlan(ses, it.Endpoint)
	var out [][2]string
	for _, st := range append(steps, cut...) {
		out = append(out, [2]string{st.check, st.target})
	}
	return out
}

// asmDeferCut records the items the run's durable item cap refused (EnqueueASMWorkCut, #503) as asmDeferWork does: an
// item without a coverage target (seed_domain, rdap_asn) has nothing to record and, its deferral not being visible in
// coverage, could not be counted once, so it is left to the work totals (truncated, truncated_unrecorded).
func (s *Server) asmDeferCut(ctx context.Context, ses *asmSession, cut []asm.WorkItem) error {
	var items []asm.WorkItem
	for _, it := range cut {
		if len(asmDeferTargets(s, ses, it)) > 0 {
			items = append(items, it)
		}
	}
	return s.asmDeferWork(ctx, ses, items)
}

// asmDeferTruncated records the run's items stored truncated by the cap (skipped, TRUNCATED) whose deferral is not in
// coverage yet: a process that stopped between the enqueue and asmDeferCut left them without one (#503). Run once per
// executor (asmWorkBegin); asmDeferWork skips the ones already recorded.
func (s *Server) asmDeferTruncated(ctx context.Context, ses *asmSession) error {
	// A read before any work, bounded by the run's context as the other writes of asmWorkBegin are (#717).
	items, _, err := s.m.pg.ASMRunWork(ctx, ses.run.ID)
	if err != nil {
		return fmt.Errorf("read work: %w", err)
	}
	var cut []asm.WorkItem
	for _, w := range items {
		if w.State == asm.WorkSkipped && w.Detail == asm.WorkDetailTruncated {
			cut = append(cut, w.Item)
		}
	}
	return s.asmDeferCut(ctx, ses, cut)
}

// asmCtrPlanDeferred counts the items the plan had no room for (asmDeferWork).
const asmCtrPlanDeferred = "plan_budget_deferred"

// asmBaselineOrigin is the origin of the dns_resolve items that re-check the hosts of the run's baseline (#480).
const asmBaselineOrigin = "baseline"

// asmBaselineWork is a dns_resolve item for every host name of the run's baseline (#480), so that a host current
// discovery does not produce again (it dropped out of CT, for example) still gets a dns_resolve entry and can qualify
// its absence (ADR 0022 C1, C2), and one that still resolves is recorded and fingerprinted again. The names that are
// not in scope (excluded, not under a seed domain) are left out, so they are never planned, resolved or probed and take
// no part of the rotation (#484); so is an IP literal, which has no dns_resolve check. The items are sorted by host. Without a readable baseline there is nothing to re-check (an
// unreadable one fails the run at its end).
func (s *Server) asmBaselineWork(ctx context.Context, ses *asmSession) []asm.WorkItem {
	base, _, err := s.asmBaseline(ctx, ses)
	if err != nil {
		return nil
	}
	inScope := asmDiscoveryInScope(ses.base)
	var out []asm.WorkItem
	for _, a := range base.Assets {
		if h, ip, ok := asm.NormalizeHost(a.Host); ok && !ip.IsValid() && inScope(h) {
			out = append(out, asm.WorkItem{Kind: asm.WorkDNSResolve, Target: h, Origin: asmBaselineOrigin, Depth: 1})
		}
	}
	slices.SortFunc(out, func(a, b asm.WorkItem) int { return strings.Compare(a.Target, b.Target) })
	return slices.CompactFunc(out, func(a, b asm.WorkItem) bool { return a.Target == b.Target })
}

// asmWorkBegin prepares an executor of the run of ses: its context (asmDiscoveryContext, with the run's conversation),
// the run's current revision, the items of other revisions closed STALE_REVISION and the running items a previous
// process left interrupted (by the first executor of the run in this process only). stop releases the context and the
// executor's count. A run that is no longer running is refused with db.ErrASMRunNotRunning (wrapped): the executors
// stop quietly on it, as they do when the claim refuses the run.
func (s *Server) asmWorkBegin(ctx context.Context, ses *asmSession) (context.Context, func(), asm.WorkRevision, error) {
	if ses == nil || ses.run == nil || ses.run.ConversationID == nil {
		return nil, nil, asm.WorkRevision{}, errors.New("asm: the work executor needs a run with a conversation")
	}
	rev, err := asmDiscoveryRevision(ses)
	if err != nil {
		return nil, nil, asm.WorkRevision{}, err
	}
	ctx, stop := asmDiscoveryContext(intercept.WithConvID(ctx, *ses.run.ConversationID))
	// The writes that begin an executor are bounded by the run's own context (its window and a stop), not by
	// asmWorkWrite: they are not the settling of work a cut left behind (what asmWorkWrite bounds, on a context
	// detached from the run's), but prerequisites of the work, made while the run is live, as the claims of asmWorkLoop
	// are. A fixed short bound here turned a database that was slow for a few seconds at the start of a run (host load,
	// the first start after an upgrade) into discovery_error for the whole run, with hours of its window left (#717).
	// Now such a run waits for the database within its window; when the window closes or the run is stopped first,
	// asmStageStop classifies the stage window_closed or stopped, and the run is partial and removes nothing.
	if _, err := s.m.pg.RetireStaleASMWork(ctx, ses.run.ID, rev); err != nil {
		stop()
		return nil, nil, rev, fmt.Errorf("retire stale work: %w", err)
	}
	// Only the first executor of the run in this process interrupts its running items (those of a process that is
	// gone): a running item of another live executor of the run here is its claim, which it settles itself.
	rt := s.asmRT()
	if first := rt.enterExecutor(ses.run.ID); first {
		if _, err := s.m.pg.RecoverASMWork(ctx, ses.run.ID); err != nil {
			rt.leaveExecutor(ses.run.ID)
			stop()
			return nil, nil, rev, fmt.Errorf("recover work: %w", err)
		}
	}
	if err := s.asmDeferTruncated(ctx, ses); err != nil {
		rt.leaveExecutor(ses.run.ID)
		stop()
		return nil, nil, rev, err
	}
	return ctx, func() { rt.leaveExecutor(ses.run.ID); stop() }, rev, nil
}

// enterExecutor counts one more work executor of run runID in this process; first reports that no other was active.
func (rt *asmRuntime) enterExecutor(runID int64) (first bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.executors == nil {
		rt.executors = map[int64]int{}
	}
	rt.executors[runID]++
	return rt.executors[runID] == 1
}

// leaveExecutor counts one work executor of run runID less.
func (rt *asmRuntime) leaveExecutor(runID int64) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.executors[runID]--; rt.executors[runID] <= 0 {
		delete(rt.executors, runID)
	}
}

// asmWorkLoop claims the run's planned items of rev one at a time in the claim order and executes them, planning the
// items they produce through q, until nothing is left, the window closes, the tool budget is spent or the run ends.
func (s *Server) asmWorkLoop(ctx context.Context, ses *asmSession, rev asm.WorkRevision, q *asm.DiscoveryQueue) error {
	pg, rt, runID := s.m.pg, s.asmRT(), ses.run.ID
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
	if _, err := s.m.pg.RetireStaleASMWork(wctx, runID, now); errors.Is(err, db.ErrASMRunNotRunning) {
		return nil // the run ended: the claim refuses it
	} else if err != nil {
		return fmt.Errorf("retire stale work: %w", err)
	}
	return errASMDiscoveryRevision
}

// asmPlanWork offers items to the run's queue and records the accepted ones as durable planned items (a replay of an
// item the run already has changes nothing; the run's cap records the rest as truncated).
func (s *Server) asmPlanWork(ctx context.Context, ses *asmSession, rev asm.WorkRevision, q *asm.DiscoveryQueue, items []asm.WorkItem) error {
	var accepted, cut []asm.WorkItem
	for _, it := range items {
		_, before := q.Truncated()
		if ok, _ := q.Push(it); ok {
			accepted = append(accepted, it)
		} else if _, after := q.Truncated(); after > before {
			cut = append(cut, it) // over the cap, the first time it is offered: recorded, never dropped silently (#484)
		}
	}
	if err := s.asmDeferWork(ctx, ses, cut); err != nil {
		return err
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
	_, cut, err := s.m.pg.EnqueueASMWorkCut(wctx, ses.run.ID, rev, ses.limits.RunMaxToolCalls, asm.DefaultWorkAttempts, accepted)
	if err != nil {
		return fmt.Errorf("plan work: %w", err)
	}
	// The run's durable cap counts every stage's items, the queue only this stage's: what the cap refused is recorded
	// budget_exhausted PLAN_BUDGET like the queue's cut, never left without coverage (#503).
	return s.asmDeferCut(ctx, ses, cut)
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
	var err error
	s.asmUnlessSettled(runID, func() { // a claim settled after the run's end is late (asm_pipeline.go): the item stays
		var next asm.DurableWorkItem
		if next, err = s.m.pg.SettleASMWork(wctx, runID, w.ID, w.Attempts, outcome, ex.detail, ex.evidence); err != nil {
			err = fmt.Errorf("settle work: %w", err)
			return
		}
		if ex.outcome == asm.CoverageNotRun && next.State == asm.WorkPlanned {
			// Another executor of the run may claim the item between the settle and the skip (#392: executors run
			// concurrently in tests and after a restart); its claim then decides the item, and the skip is not needed.
			if _, serr := s.m.pg.SkipASMWork(wctx, runID, w.ID, asm.CoverageNotRun, ex.detail); serr != nil && !errors.Is(serr, asm.ErrWorkTransition) {
				err = fmt.Errorf("close work: %w", serr)
			}
		}
	})
	return err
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
// closed, the tool budget is spent), each with a coverage attempt for its targets, so that every item ends with an
// explicit outcome: not_run with reason, or budget_exhausted TOOL_BUDGET when the tool budget is spent (#493: an
// endpoint item the fingerprint stage planned but could not claim is budget_exhausted, like the steps the budget cuts
// inside an item). An item already attempted keeps its last outcome (for example interrupted by the window), except the
// item whose attempt the tool budget refused (budget_exhausted): with reason asmReasonBudget it is skipped too, so that
// no item is left planned (#484); its coverage already holds that budget_exhausted attempt.
func (s *Server) asmCloseWork(ctx context.Context, ses *asmSession, rev asm.WorkRevision, reason string) error {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWorkWrite)
	items, _, err := s.m.pg.ASMRunWork(rctx, ses.run.ID)
	cancel()
	if err != nil {
		return fmt.Errorf("read work: %w", err)
	}
	outcome := asm.CoverageNotRun
	if reason == asmReasonBudget {
		outcome = asm.CoverageBudgetExhausted // the budget, not the window, kept it from running (#493)
	}
	failed := asmCounters{}
	seq := s.newASMWriteSeq(ctx, ses.run.ID) // one step, one ledger lock and one bound per item (#721)
	for _, w := range items {
		refused := w.Attempts > 0 && reason == asmReasonBudget && w.Outcome == asm.CoverageBudgetExhausted
		if w.State != asm.WorkPlanned || w.Attempts > 0 && !refused || w.Revision != rev {
			continue
		}
		var entries []asm.CoverageEntry
		for _, ct := range s.asmWorkTargets(ses, w) {
			if refused {
				break // its coverage already holds the budget_exhausted attempt
			}
			entries = append(entries, asm.CoverageEntry{Check: ct[0], Target: ct[1], Outcome: outcome, Detail: reason})
		}
		var err error
		if !seq.step(func(sctx context.Context) error {
			// One step under the ledger's lock (asm_pipeline.go): the item and its not_run attempts, or nothing once
			// the run is being finalized.
			if _, err = s.m.pg.SkipASMWork(sctx, ses.run.ID, w.ID, asm.CoverageNotRun, reason); err != nil {
				return err
			}
			_, d, werr := s.asmRecordCoverageErr(sctx, ses.run.ID, asmWorkTool, entries...)
			failed = asmAddDelta(failed, d)
			return werr
		}) {
			// The run is being finalized: the item stays as it is, and its attempts are accounted for as not stored.
			s.asmCoverageLate(ses.run.ID, asmWorkTool, failed, entries...)
			continue
		}
		if err != nil {
			// The failed and late attempts counted so far are still added: the error does not drop them.
			if cerr := s.asmCloseWorkCounters(ctx, ses.run.ID, failed); cerr != nil {
				log.Printf("[asm] run=%d close work counters: %v", ses.run.ID, cerr)
			}
			return fmt.Errorf("close work: %w", err)
		}
	}
	return s.asmCloseWorkCounters(ctx, ses.run.ID, failed)
}

// asmCloseWorkCounters adds the failed and late coverage writes of asmCloseWork to the run's counters, with its own
// bound.
func (s *Server) asmCloseWorkCounters(ctx context.Context, runID int64, failed asmCounters) error {
	if len(failed) == 0 {
		return nil
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWorkWrite)
	defer cancel()
	return s.asmAddCounters(cctx, runID, failed)
}

// asmAddCounters adds delta to the counters of a running run (a no-op once it has ended).
func (s *Server) asmAddCounters(wctx context.Context, runID int64, delta asmCounters) error {
	return s.m.pg.WithASMRun(wctx, runID, func(t *db.ASMRunTx) error {
		if t.Run.Status != db.ASMRunRunning {
			return nil
		}
		c := parseASMCounters(t.Run.Counters)
		for k, v := range delta {
			c[k] += v
		}
		return t.SetCounters(c.marshal())
	})
}
