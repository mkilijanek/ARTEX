package server

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"sync"

	"github.com/mkilijanek/artex/asm"
)

// Deterministic endpoint fingerprinting executor (#391 [ASM-CORE-F2], #246 step 6, ADR 0022 sections 2.5 to 2.8, C5,
// C6, C8). It runs after discovery (asm_discovery.go) on the same durable work queue (#388) and the same claim loop,
// without the LLM.
//
//   - Host scans. One asm_port_scan per owned asset recorded in the run (asm.PlanHostScans), each one gated call of the
//     tool's own body (asmPortScanCall: asmActiveTarget and the Guard, the limiter, the breaker, the window, the tool
//     budget and the #337 scan slot). The scans are started together and the scan slot alone bounds how many run at
//     once (the only parallelism, ADR 0022 2.6). A host whose port_scan coverage entry in this run is already ok, empty
//     or partial attempt is not scanned again (a restart, or a scan the model made). The scans cut by the tool budget
//     are each recorded budget_exhausted PLAN_BUDGET. One scan per host per run (#392): before a scan is started its
//     host is taken in the run's scan claims (claimHostScan). A claim is held while the scan runs and kept when it
//     finished, so another executor of the run in this process skips the host without a call and without a coverage
//     attempt; a scan that did not finish (cut by a stop) gives its claim back, so the next executor may scan it again,
//     and an executor of a restarted process skips a host whose scan an earlier attempt finished (the coverage check
//     above). Scans are guarded, not durable items: a durable item needs a new work kind, which the kind CHECK of
//     migration 5017 refuses, and #392 adds no migration. When the window has closed before the scans, each owned
//     asset not yet scanned gets a not_run WINDOW_CLOSED port_scan attempt (no call).
//   - Endpoint items. Each open TCP port of an owned asset becomes one durable endpoint_probe item: the asset's host as
//     the virtual host (the tools address a recorded asset by its name), the asset's first owned address, no scheme. Its
//     execution is the service step of asm.PlanProbes (asm_service_probe, its coverage keyed by the tool: the endpoint
//     key of the dialled address, as the service observation of #384).
//   - Scheme, from evidence only. The scheme of an endpoint is never guessed from the port number (#390): a service
//     probe whose TLS handshake completed proves https, one answered by an HTTP status line proves http. Only then is a
//     schemed endpoint_probe item planned (a child of the service item, its own EndpointKey); its execution runs the
//     rest of the endpoint's plan: tls (https), http and one path step per sensitive path of the scope, in plan order,
//     each a gated call of asm_tls_inspect, asm_http_fingerprint or asm_path_check, each keyed by the tool itself
//     (the endpoint key of the dialled address, with the scheme for http and path, as for the model).
//   - Restart and retries. Each step's coverage attempt carries the evidence reference of its item, attempt and step
//     (asmStepEvidence). A step whose coverage in this run already has an ok, empty or partial attempt of this item is
//     not run again, so a retried or resumed item never repeats a finished step. Retries are the item's (MaxAttempts).
//   - Stops. When the breaker has stopped the host (checked before each step, read from the gate's own breaker) or a
//     step was refused HOST_STOPPED, the endpoint's remaining steps are recorded budget_exhausted HOST_STOPPED without
//     any call and the item is closed not_run HOST_STOPPED, never retried. When the window has closed, the remaining
//     steps are recorded not_run WINDOW_CLOSED without any call. A
//     step cut by the window is interrupted (asmCall). A plan cut by the run's tool budget (asm.ProbeBudgetExhausted)
//     records the cut steps budget_exhausted.
//   - Item outcome. The worst outcome of its steps (asmStepRank): an item with an interrupted, budget_exhausted,
//     timed-out or failed step is retried while attempts remain; its finished steps are not.
//   - Stored data. Nothing new: the tools store what they store (#384 observations, the asset's ports and service),
//     and the executor keeps only outcomes, fixed detail tokens and evidence references. No product or version is
//     derived here.
//   - Diff mapping (#381). asmEndpointTargets maps each (asset, port) the executor probed to the coverage target of its
//     service step, so a baseline service that is gone is qualified by that probe's outcome (DiffOptions.EndpointTargets)
//     instead of being carried over as no_target.

// asmFPDepth is the depth of an endpoint item (its schemed child is one deeper); the queue of the stage accepts both.
const (
	asmFPDepth    = 3
	asmFPMaxDepth = asmFPDepth + 1
	// asmFPDetailPlanBudget is the detail of a step cut from an endpoint's plan by the run's tool budget.
	asmFPDetailPlanBudget = "PLAN_BUDGET"
)

// asmRunFingerprint runs the fingerprinting of the run of ses: the host scans, then the endpoint items (and any other
// planned item of the run) through the claim loop. Same returns as asmRunDiscovery.
func (s *Server) asmRunFingerprint(ctx context.Context, ses *asmSession) error {
	ctx, stop, rev, err := s.asmWorkBegin(ctx, ses)
	if err != nil {
		return err
	}
	defer stop()
	if ses.windowClosed(s.asmRT().clock.Now()) {
		if err := s.asmScansNotRun(ctx, ses); err != nil {
			return err
		}
	} else if ctx.Err() == nil {
		ended, err := s.asmHostScans(ctx, ses)
		if err != nil || ended {
			return err
		}
	}
	q, err := asm.NewDiscoveryQueue(asm.DiscoveryOptions{Limits: ses.limits, MaxDepth: asmFPMaxDepth,
		InScope: asmDiscoveryInScope(ses.base), ScheduleID: ses.run.ScheduleID})
	if err != nil {
		return err
	}
	items, err := s.asmEndpointItems(ctx, ses)
	if err != nil {
		return err
	}
	if err := s.asmPlanWork(ctx, ses, rev, q, items); err != nil {
		return err
	}
	return s.asmWorkLoop(ctx, ses, rev, q)
}

// asmOwnedAssets returns the run's owned assets, sorted by host, each with its first owned, non-excluded address.
func (s *Server) asmOwnedAssets(ctx context.Context, ses *asmSession) ([]asm.Asset, []netip.Addr, error) {
	cur, err := s.asmCurrent(ctx, ses.run.ID)
	if err != nil {
		return nil, nil, err
	}
	assets := slices.Clone(cur.Assets)
	slices.SortFunc(assets, func(a, b asm.Asset) int { return cmpStr(a.Key(), b.Key()) })
	var out []asm.Asset
	var ips []netip.Addr
	for _, a := range assets {
		if a.Ownership != asm.OwnershipOwned {
			continue
		}
		for _, s := range a.IPs {
			ip, err := netip.ParseAddr(s)
			if err == nil && ses.scope.IsOwnedAddr(ip.Unmap()) && !ses.scope.IsExcludedAddr(ip.Unmap()) {
				out, ips = append(out, a), append(ips, ip.Unmap())
				break
			}
		}
	}
	return out, ips, nil
}

func cmpStr(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// asmHostScans runs the port scans of the run's owned assets (see the comment at the top of this file). ended reports
// that the run is no longer running.
func (s *Server) asmHostScans(ctx context.Context, ses *asmSession) (ended bool, err error) {
	assets, ips, err := s.asmOwnedAssets(ctx, ses)
	if err != nil {
		return false, err
	}
	var eps []asm.EndpointIdentity
	for i, a := range assets {
		ak, err := asm.AssetKey(ses.run.ScheduleID, a.Host)
		if err != nil {
			continue
		}
		// PlanHostScans reads the asset key and the host argument of an endpoint; a scan covers the whole host, so the
		// asset is named by its address at a nominal port.
		eps = append(eps, asm.EndpointIdentity{ScheduleID: ses.run.ScheduleID, AssetKey: ak, IP: ips[i], Port: 1, Transport: "tcp", VHost: a.Key()})
	}
	steps, cut := asmScanPlan(eps, ses.limits)
	var cutHosts [][2]string
	for _, st := range cut {
		cutHosts = append(cutHosts, [2]string{asm.CheckPortScan, st.Args["host"]})
	}
	s.asmRecordSteps(ctx, ses, cutHosts, asm.CoverageBudgetExhausted, asmFPDetailPlanBudget)
	man, err := s.m.pg.ASMRunCoverage(ctx, ses.run.ID)
	if err != nil {
		return false, fmt.Errorf("read coverage: %w", err)
	}
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []asmWorkExec
		rt      = s.asmRT()
	)
	for _, st := range steps {
		host := st.Args["host"]
		if !rt.claimHostScan(ses.run.ID, host) {
			continue // another executor of this run scans the host, or scanned it
		}
		e, _ := asmCovLookup(man, asm.CheckPortScan, host)
		if slices.ContainsFunc(e.Attempts, func(a asm.CoverageAttempt) bool { return asmStepFinished(a.Outcome) }) {
			continue // an attempt finished it (the entry's own outcome keeps a worse attempt by precedence, #376)
		}
		evidence := "scan-" + st.Endpoint[:32] + "-" + strconv.Itoa(len(e.Attempts)+1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			ex := s.asmGatedCall(ctx, "asm_port_scan", asm.CheckPortScan, host, evidence, "",
				func(c context.Context) func(*asmSession) (map[string]any, string, asmCounters, error) {
					return s.asmPortScanCall(c, host)
				})
			if !asmStepFinished(ex.outcome) {
				rt.releaseHostScan(ses.run.ID, host) // not finished: a later executor may scan it again
			}
			mu.Lock()
			results = append(results, ex)
			mu.Unlock()
		}()
	}
	wg.Wait()
	for _, ex := range results {
		if ex.err != nil {
			return false, ex.err
		}
		ended = ended || ex.ended
	}
	return ended, nil
}

// claimHostScan takes host for the one port scan of run runID in this process; false while another executor holds it
// (its scan runs, or finished).
func (rt *asmRuntime) claimHostScan(runID int64, host string) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.scans == nil {
		rt.scans = map[int64]map[string]bool{}
	}
	if rt.scans[runID] == nil {
		rt.scans[runID] = map[string]bool{}
	}
	if rt.scans[runID][host] {
		return false
	}
	rt.scans[runID][host] = true
	return true
}

// releaseHostScan gives back the claim of a scan that did not finish.
func (rt *asmRuntime) releaseHostScan(runID int64, host string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	delete(rt.scans[runID], host)
}

// asmScansNotRun records a not_run WINDOW_CLOSED port_scan attempt for each owned asset of the run whose scan no attempt
// finished, when the window closed before the host scans (no call is made).
func (s *Server) asmScansNotRun(ctx context.Context, ses *asmSession) error {
	assets, _, err := s.asmOwnedAssets(ctx, ses)
	if err != nil {
		return err
	}
	man, err := s.m.pg.ASMRunCoverage(ctx, ses.run.ID)
	if err != nil {
		return fmt.Errorf("read coverage: %w", err)
	}
	var pairs [][2]string
	for _, a := range assets {
		e, _ := asmCovLookup(man, asm.CheckPortScan, a.Key())
		if !slices.ContainsFunc(e.Attempts, func(at asm.CoverageAttempt) bool { return asmStepFinished(at.Outcome) }) {
			pairs = append(pairs, [2]string{asm.CheckPortScan, a.Key()})
		}
	}
	s.asmRecordSteps(ctx, ses, pairs, asm.CoverageNotRun, asm.ReasonWindowClosed)
	return nil
}

// asmScanPlan is the host scan plan of eps (asm.PlanHostScans) without its budget marker, and the scans the run's tool
// budget cut from it (each to be recorded budget_exhausted, not only the first one the marker names).
func asmScanPlan(eps []asm.EndpointIdentity, lim asm.Limits) (steps, cut []asm.ProbeStep) {
	full := lim
	full.RunMaxToolCalls = asm.MaxToolCalls
	all := asm.PlanHostScans(eps, full)
	if n := len(all); n > 0 && all[n-1].Kind == asm.ProbeBudgetExhausted {
		all = all[:n-1]
	}
	planned := asm.PlanHostScans(eps, lim)
	n := len(planned)
	if n > 0 && planned[n-1].Kind == asm.ProbeBudgetExhausted {
		n--
	}
	n = min(n, len(all))
	return all[:n], all[n:]
}

// asmCovLookup returns the entry (check, target) of a manifest.
func asmCovLookup(m asm.CoverageManifest, check, target string) (asm.CoverageEntry, bool) {
	for _, e := range m.Entries {
		if e.Check == check && e.Target == target {
			return e, true
		}
	}
	return asm.CoverageEntry{}, false
}

// asmStepFinished reports whether an outcome finishes a step: it observed (ok, partial) or proved nothing there (empty).
func asmStepFinished(o asm.CoverageOutcome) bool {
	return o == asm.CoverageOK || o == asm.CoverageEmpty || o == asm.CoveragePartial
}

// asmEndpointItems returns the endpoint_probe items of the open TCP ports of the run's owned assets, in a stable order.
func (s *Server) asmEndpointItems(ctx context.Context, ses *asmSession) ([]asm.WorkItem, error) {
	assets, ips, err := s.asmOwnedAssets(ctx, ses)
	if err != nil {
		return nil, err
	}
	var out []asm.WorkItem
	for i, a := range assets {
		ak, err := asm.AssetKey(ses.run.ScheduleID, a.Host)
		if err != nil {
			continue
		}
		for _, p := range a.Ports {
			if p.Proto != "" && p.Proto != "tcp" || !asmPortOK(p.Port) {
				continue
			}
			out = append(out, asm.WorkItem{Kind: asm.WorkEndpointProbe, Depth: asmFPDepth,
				Origin:   (asm.WorkItem{Kind: asm.WorkDNSResolve, Target: a.Key()}).Key(),
				Endpoint: asm.EndpointIdentity{ScheduleID: ses.run.ScheduleID, AssetKey: ak, IP: ips[i], Port: p.Port, Transport: "tcp", VHost: a.Key()}})
		}
	}
	return out, nil
}

// asmFPStep is one planned step of a schemed endpoint item with the coverage it records under.
type asmFPStep struct {
	asm.ProbeStep
	check, target string
}

// asmEndpointSteps is the plan of a schemed endpoint after its service step: asm.PlanProbes without the service step
// (it ran as the endpoint's service item), each step with its coverage (check, target) as the tool keys it. A plan cut
// by the run's tool budget ends with the marker step; asmEndpointSteps returns the steps up to it and, in cut, the
// steps the budget cut.
func asmEndpointSteps(ses *asmSession, ep asm.EndpointIdentity) []asmFPStep {
	steps, _ := asmEndpointPlan(ses, ep)
	return steps
}

func asmEndpointPlan(ses *asmSession, ep asm.EndpointIdentity) (steps, cut []asmFPStep) {
	full := ses.limits
	full.RunMaxToolCalls = asm.MaxToolCalls
	all := asmFPSteps(ses, ep, asm.PlanProbes(ep, []int{ep.Port}, full, ses.scope.SensitivePaths))
	planned := asm.PlanProbes(ep, []int{ep.Port}, ses.limits, ses.scope.SensitivePaths)
	n := len(planned)
	if n > 0 && planned[n-1].Kind == asm.ProbeBudgetExhausted {
		n--
	}
	if n > 0 && planned[0].Kind == asm.ProbeService {
		n-- // the service step is not part of all either
	}
	n = min(n, len(all))
	return all[:n], all[n:]
}

func asmFPSteps(ses *asmSession, ep asm.EndpointIdentity, plan []asm.ProbeStep) []asmFPStep {
	host := ep.VHost
	if host == "" {
		host = ep.IP.String()
	}
	var out []asmFPStep
	for _, st := range plan {
		var check, scheme string
		switch st.Kind {
		case asm.ProbeTLS:
			check = asm.CheckTLS
		case asm.ProbeHTTP:
			check, scheme = asm.CheckHTTP, ep.Scheme
		case asm.ProbePath:
			check, scheme = asm.CheckPath, ep.Scheme
		default:
			continue // service ran as its own item; port_scan is a host step; the marker is not a call
		}
		out = append(out, asmFPStep{ProbeStep: st, check: check, target: asmEndpointTarget(ses.run.ScheduleID, host, ep.IP, ep.Port, scheme)})
	}
	return out
}

// asmStepEvidence is the evidence reference of step i of attempt of an item.
func asmStepEvidence(w asm.DurableWorkItem, attempt, i int) string {
	return "work-" + w.ID[:min(32, len(w.ID))] + "-" + strconv.Itoa(attempt) + "-s" + strconv.Itoa(i)
}

// asmStepDoneBefore reports the outcome of step i of an earlier attempt of w that finished it, from the run's coverage.
func asmStepDoneBefore(m asm.CoverageManifest, w asm.DurableWorkItem, st asmFPStep, i int) (asm.CoverageAttempt, bool) {
	e, ok := asmCovLookup(m, st.check, st.target)
	if !ok {
		return asm.CoverageAttempt{}, false
	}
	re := regexp.MustCompile(`^work-` + regexp.QuoteMeta(w.ID[:min(32, len(w.ID))]) + `-[0-9]+-s` + strconv.Itoa(i) + `$`)
	for _, a := range e.Attempts {
		if re.MatchString(a.Evidence) && asmStepFinished(a.Outcome) {
			return a, true
		}
	}
	return asm.CoverageAttempt{}, false
}

// asmStepRank orders step outcomes for an item's outcome: the highest rank wins.
var asmStepRank = map[asm.CoverageOutcome]int{
	asm.CoverageOK: 1, asm.CoverageEmpty: 0, asm.CoverageNotRun: 2, asm.CoverageOutOfScope: 3, asm.CoveragePartial: 4,
	asm.CoverageFailed: 5, asm.CoverageTimeout: 6, asm.CoverageBudgetExhausted: 7, asm.CoverageInterrupted: 8,
}

// asmExecEndpoint executes one endpoint_probe item: its service step (no scheme), or the rest of its plan (a scheme).
// A host the breaker has stopped is not called again: the item's remaining steps are recorded budget_exhausted
// HOST_STOPPED and the item ends not_run HOST_STOPPED (closed, never retried: the breaker stops a host for the run).
func (s *Server) asmExecEndpoint(ctx context.Context, w asm.DurableWorkItem) asmWorkExec {
	ep := w.Item.Endpoint
	host := ep.VHost
	if host == "" {
		host = ep.IP.String()
	}
	ses, err := s.asmSessionFor(ctx)
	if err != nil {
		return asmWorkExec{outcome: asm.CoverageInterrupted, detail: asmReasonNotRunning, err: fmt.Errorf("read the run's session: %w", err)}
	}
	stopped := func() bool { ok, _ := s.asmRT().breaker(ses).Allowed(ep.IP.String()); return !ok }
	hostStopped := asmWorkExec{outcome: asm.CoverageNotRun, detail: asm.ReasonHostStopped, evidence: asmWorkEvidence(w)}
	if ep.Scheme == "" {
		check, target := asmWorkCoverage(w)
		if stopped() {
			s.asmRecordSteps(ctx, ses, [][2]string{{check, target}}, asm.CoverageBudgetExhausted, asm.ReasonHostStopped)
			return hostStopped
		}
		var ev asmServiceEvidence
		ex := s.asmGatedCall(ctx, "asm_service_probe", check, target, asmWorkEvidence(w), w.Item.Target,
			func(c context.Context) func(*asmSession) (map[string]any, string, asmCounters, error) {
				return s.asmServiceProbeCall(c, host, ep.Port, &ev)
			})
		if ex.detail == asm.ReasonHostStopped && ex.err == nil && !ex.ended {
			return hostStopped
		}
		if asmStepFinished(ex.outcome) && (ev.TLS || ev.HTTP) {
			child := ep
			child.Scheme = "http"
			if ev.TLS {
				child.Scheme = "https"
			}
			ex.children = append(ex.children, asm.WorkItem{Kind: asm.WorkEndpointProbe, Depth: w.Item.Depth + 1, Origin: w.Item.Key(), Endpoint: child})
		}
		return ex
	}
	steps, cut := asmEndpointPlan(ses, ep)
	man, err := s.m.pg.ASMRunCoverage(ctx, ses.run.ID)
	if err != nil {
		return asmWorkExec{outcome: asm.CoverageInterrupted, detail: asmReasonNotRunning, err: fmt.Errorf("read coverage: %w", err)}
	}
	res := asmWorkExec{outcome: asm.CoverageEmpty, evidence: asmWorkEvidence(w)}
	take := func(o asm.CoverageOutcome, d string) {
		if asmStepRank[o] > asmStepRank[res.outcome] {
			res.outcome, res.detail = o, d
		}
	}
	for i, st := range steps {
		if a, ok := asmStepDoneBefore(man, w, st, i); ok {
			take(a.Outcome, a.Detail)
			continue
		}
		if ses.windowClosed(s.asmRT().clock.Now()) {
			// The window closed between steps: the rest is not run, and the item ends interrupted by the window.
			take(asm.CoverageInterrupted, asm.ReasonWindowClosed)
			s.asmCloseSteps(ctx, ses, steps[i:], asm.CoverageNotRun, asm.ReasonWindowClosed)
			return res
		}
		if stopped() {
			s.asmCloseSteps(ctx, ses, append(steps[i:len(steps):len(steps)], cut...), asm.CoverageBudgetExhausted, asm.ReasonHostStopped)
			return hostStopped
		}
		tool, mk := s.asmStepCall(host, ep, st)
		ex := s.asmGatedCall(ctx, tool, st.check, st.target, asmStepEvidence(w, w.Attempts, i), w.Item.Target, mk)
		if ex.err != nil || ex.ended {
			return ex
		}
		take(ex.outcome, ex.detail)
		rest := append(steps[i+1:len(steps):len(steps)], cut...)
		switch {
		case ex.detail == asm.ReasonHostStopped:
			s.asmCloseSteps(ctx, ses, rest, asm.CoverageBudgetExhausted, asm.ReasonHostStopped)
			return hostStopped
		case ex.detail == asmReasonBudget: // the run's tool budget is spent: the loop ends the run's work
			s.asmCloseSteps(ctx, ses, rest, asm.CoverageBudgetExhausted, asmReasonBudget)
			res.outcome, res.detail = asm.CoverageBudgetExhausted, asmReasonBudget
			return res
		case ex.outcome == asm.CoverageOutOfScope: // the gate refused the endpoint: so would it every later step
			s.asmCloseSteps(ctx, ses, rest, asm.CoverageOutOfScope, ex.detail)
			return res
		case ex.outcome == asm.CoverageInterrupted:
			if ses.windowClosed(s.asmRT().clock.Now()) {
				s.asmCloseSteps(ctx, ses, rest, asm.CoverageNotRun, asm.ReasonWindowClosed)
			}
			return res // a stop leaves the rest to the item's next attempt
		}
	}
	if len(cut) > 0 {
		s.asmCloseSteps(ctx, ses, cut, asm.CoverageBudgetExhausted, asmFPDetailPlanBudget)
		take(asm.CoverageBudgetExhausted, asmFPDetailPlanBudget)
	}
	return res
}

// asmStepCall returns the tool and the gated body builder of one step of a schemed endpoint.
func (s *Server) asmStepCall(host string, ep asm.EndpointIdentity, st asmFPStep) (string, func(context.Context) func(*asmSession) (map[string]any, string, asmCounters, error)) {
	switch st.Kind {
	case asm.ProbeTLS:
		return "asm_tls_inspect", func(c context.Context) func(*asmSession) (map[string]any, string, asmCounters, error) {
			return s.asmTLSInspectCall(c, host, ep.Port)
		}
	case asm.ProbeHTTP:
		return "asm_http_fingerprint", func(c context.Context) func(*asmSession) (map[string]any, string, asmCounters, error) {
			return s.asmHTTPFingerprintCall(c, host, asmHTTPArgs{Scheme: ep.Scheme, Port: ep.Port})
		}
	}
	idx, err := strconv.Atoi(st.Args["index"])
	return "asm_path_check", func(c context.Context) func(*asmSession) (map[string]any, string, asmCounters, error) {
		if err != nil { // never: PlanProbes writes the index
			return func(*asmSession) (map[string]any, string, asmCounters, error) {
				return nil, "index", nil, refuse(asmReasonBadInput, "the step has no valid index")
			}
		}
		return s.asmPathCheckCall(c, host, idx, asmHTTPArgs{Scheme: ep.Scheme, Port: ep.Port, Index: &idx})
	}
}

// asmCloseSteps records steps that are not run with outcome and detail, each its own coverage attempt (no call).
func (s *Server) asmCloseSteps(ctx context.Context, ses *asmSession, steps []asmFPStep, outcome asm.CoverageOutcome, detail string) {
	var pairs [][2]string
	for _, st := range steps {
		pairs = append(pairs, [2]string{st.check, st.target})
	}
	s.asmRecordSteps(ctx, ses, pairs, outcome, detail)
}

// asmRecordSteps writes one coverage attempt per (check, target) with outcome and detail and counts a failed write.
func (s *Server) asmRecordSteps(ctx context.Context, ses *asmSession, pairs [][2]string, outcome asm.CoverageOutcome, detail string) {
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWorkWrite)
	defer cancel()
	var failed asmCounters
	for _, p := range pairs {
		if p[0] == "" || p[1] == "" {
			continue
		}
		if !s.asmUnlessSettled(ses.run.ID, func() {
			failed = asmAddDelta(failed, s.asmRecordCoverage(wctx, ses.run.ID, asmWorkTool, asm.CoverageEntry{Check: p[0], Target: p[1], Outcome: outcome, Detail: detail}))
		}) {
			break // late: the run is being finalized
		}
	}
	if len(failed) > 0 {
		_ = s.asmAddCounters(wctx, ses.run.ID, failed) // the lost attempt is logged and marked by asmRecordCoverage
	}
}

// asmEndpointTargets is the diff's endpoint mapping (DiffOptions.EndpointTargets, #381) of a run: for each (asset,
// port) whose service the executor probed, the coverage target of that service step (asmItemServiceTarget). When
// several items address one (asset, port) (several addresses), the least proven one is kept, so a missing service is
// never cleared on the evidence of another address.
func (s *Server) asmEndpointTargets(ctx context.Context, runID int64) (map[asm.PortRef]string, error) {
	items, _, err := s.m.pg.ASMRunWork(ctx, runID)
	if err != nil {
		return nil, err
	}
	out := map[asm.PortRef]string{}
	rank := map[asm.PortRef]int{}
	for _, w := range items {
		ep := w.Item.Endpoint
		if w.Item.Kind != asm.WorkEndpointProbe || ep.Scheme != "" || ep.VHost == "" || ep.Transport != "tcp" {
			continue
		}
		k := asmItemServiceTarget(ep)
		if k == "" {
			continue
		}
		r := asm.PortRef{Asset: ep.VHost, Port: ep.Port, Proto: "tcp"}
		n := 0
		if w.State != asm.WorkDone {
			n = 1
		}
		if cur, seen := out[r]; !seen || n > rank[r] || n == rank[r] && k < cur {
			out[r], rank[r] = k, n
		}
	}
	return out, nil
}
