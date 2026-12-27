package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Coverage of every ASM tool call (#378 [ASM-CORE-C3], parent #246 step 1, ADR 0022 sections 2.1 and 2.2).
//
// Every counted call of a tool with a target records one coverage attempt (asm.CoverageEntry) for the (check, target)
// it addressed in the run's durable manifest (db.RecordASMCoverage, #377). The check is the step name of ADR 0022 C3,
// never the tool name: a step that the capability table lists (asm/coverage_capability.go) is recorded only by the tool
// that performs exactly that step, so a DNS lookup never records port coverage and a TCP connect never records HTTP
// coverage. Tools whose check the table does not list record under their own names (asmCheck*), which qualify nothing.
//
//   - Plan. The tool's input names the (check, target) before the call is gated (asmCoveragePlan), so a call refused by
//     the gate of asmCall (tool budget, window) or cut before it started still has its entry. A call settled as not
//     started by asmSettleCalls (#335) records not_run from the same plan.
//   - Refinement. After the guard, an endpoint check (service, tls, http, path) is keyed by the endpoint key of the
//     address it dialled (asmEndpointTarget, the identity db.RecordASMObservation stores), never by a made-up key; a call
//     refused before the guard chose an address stays keyed by the host it named.
//   - Outcome. ok and empty are set only by the tool, only when its check ran to completion (asmCallCov.set); every
//     other outcome comes from asmCall's own outcome string (#334): interrupted, refused <REASON> or error
//     (asmCoverageFor). A call whose ok path set no outcome is recorded failed UNCLASSIFIED, never ok.
//   - Attempts. The evidence reference is the tool use id, so every call is its own attempt (a retry appends; the
//     effective outcome is the model's precedence, which keeps a failed attempt over a later ok and the observation of
//     the ok); a replay of the same tool use id is idempotent.
//   - Write. The attempt is written inside asmLog's ledger-locked section with the detached context of #334, so it is
//     either written before the run's calls are settled or late (server log line only, no write after the diff).
//   - Fail closed. A write that fails, or that the run's cap refuses (db.ErrASMCoverageFull), is logged, counted in
//     coverage_write_failures (and coverage_full) and marks the run in memory; asmFinalize then never ends the run
//     complete: it stops partial with asm.CoverageMissing.

// Counters of coverage writes that failed: every failure, and those the run's cap refused.
const (
	asmCoverageWriteFailures = "coverage_write_failures"
	asmCoverageFull          = "coverage_full"
)

// Check names of the tools whose checks the capability table does not list: an ok or empty of them qualifies nothing.
const (
	asmCheckCT         = "ct_names"    // asm_ct_lookup of a seed domain
	asmCheckDNSRecords = "dns_records" // asm_dns_query of a record type other than A and AAAA
	asmCheckRDAPDomain = "rdap_domain" // asm_whois_asn kind domain
	asmCheckRDAPIP     = "rdap_ip"     // asm_whois_asn kind ip (RDAP and BGP origin)
)

// asmCovWriter stores one coverage attempt; nil in the runtime means the database.
type asmCovWriter func(ctx context.Context, runID int64, e asm.CoverageEntry) error

type asmCovKey struct{}

// asmCallCov is the coverage of one tool call: the (check, target) it addresses and, once its check ran, the outcome
// the tool observed. It lives in the call's context and its session; only the goroutine of the call touches it.
type asmCallCov struct {
	check, target string
	outcome       asm.CoverageOutcome // set by the tool (ok, empty, partial, failed, timeout, ...); "" until then
	detail        string
	taken         bool // the attempt was handed to asmLog
	entry         *asm.CoverageEntry
	// result is the outcome of the call as settle classified it, also for a call without a target (an ASN query), so
	// the discovery executor settles its work item with exactly the outcome the coverage attempt records; "" before.
	result       asm.CoverageOutcome
	resultDetail string
}

// asmWithCoverage puts the coverage plan of a call into its context (asmTool).
func asmWithCoverage(ctx context.Context, tool string, in json.RawMessage) context.Context {
	check, target := asmCoveragePlan(tool, in)
	return context.WithValue(ctx, asmCovKey{}, &asmCallCov{check: check, target: target})
}

func asmCoverageOf(ctx context.Context) *asmCallCov {
	c, _ := ctx.Value(asmCovKey{}).(*asmCallCov)
	return c
}

// asmCoveragePlan is the (check, target) a tool call addresses, from its input alone (no lookup): "" for a tool without
// a target (asm_get_context, asm_get_baseline, asm_record_finding, asm_finish_run), an ASN query (not a host), an IP
// literal given to asm_record_asset (nothing is resolved) and an input that names no valid host.
func asmCoveragePlan(tool string, in json.RawMessage) (check, target string) {
	var a struct{ Host, Domain, Name, Type, Kind, Query string }
	if json.Unmarshal(in, &a) != nil {
		return "", ""
	}
	host := func(s string, ipOK bool) string {
		h, ip, ok := asm.NormalizeHost(s)
		if !ok || (ip.IsValid() && !ipOK) {
			return ""
		}
		return h
	}
	switch tool {
	case "asm_ct_lookup":
		return asmCheckCT, host(a.Domain, false)
	case "asm_dns_query":
		switch strings.ToUpper(strings.TrimSpace(a.Type)) {
		case "", "A", "AAAA":
			return asm.CheckDNS, host(a.Name, false)
		}
		return asmCheckDNSRecords, host(a.Name, false)
	case "asm_whois_asn":
		switch a.Kind {
		case "domain":
			return asmCheckRDAPDomain, host(a.Query, false)
		case "ip":
			ip, err := netip.ParseAddr(strings.TrimSpace(a.Query))
			if err != nil {
				return "", ""
			}
			return asmCheckRDAPIP, host(ip.Unmap().String(), true)
		}
	case "asm_record_asset":
		return asm.CheckDNS, host(a.Host, false)
	case "asm_port_scan":
		return asm.CheckPortScan, host(a.Host, true)
	case "asm_service_probe":
		return asm.CheckService, host(a.Host, true)
	case "asm_tls_inspect":
		return asm.CheckTLS, host(a.Host, true)
	case "asm_http_fingerprint":
		return asm.CheckHTTP, host(a.Host, true)
	case "asm_path_check":
		return asm.CheckPath, host(a.Host, true)
	}
	return "", ""
}

// asmEndpointTarget is the endpoint key of a dialled endpoint of host in the schedule: the identity
// db.RecordASMObservation gives the same endpoint (bare tcp for a service or TLS probe; the scheme and, for a host name,
// the virtual host for HTTP). "" when it cannot be built.
func asmEndpointTarget(scheduleID int64, host string, ip netip.Addr, port int, scheme string) string {
	ak, err := asm.AssetKey(scheduleID, host)
	if err != nil {
		return ""
	}
	id := asm.EndpointIdentity{ScheduleID: scheduleID, AssetKey: ak, IP: ip, Port: port, Transport: "tcp", Scheme: scheme}
	if scheme != "" {
		if _, lit, ok := asm.NormalizeHost(host); ok && !lit.IsValid() {
			id.VHost = host
		}
	}
	k, err := asm.EndpointKey(id)
	if err != nil {
		return ""
	}
	return k
}

// endpoint keys the call by the endpoint it dialled (see asmEndpointTarget); the host stays when no key can be built.
func (c *asmCallCov) endpoint(scheduleID int64, host string, ip netip.Addr, port int, scheme string) {
	if c == nil || c.check == "" {
		return
	}
	if k := asmEndpointTarget(scheduleID, host, ip, port, scheme); k != "" {
		c.target = k
	}
}

// is reports whether the call is recorded under check.
func (c *asmCallCov) is(check string) bool { return c != nil && c.check == check }

// asmParsePort reads a URL port: a number in 1..65535, else ok false.
func asmParsePort(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

// asmURLPort is the TCP port a URL of asmHTTPTarget is dialled on (0 when its port is not a number in 1..65535).
func asmURLPort(u *url.URL) int {
	if p := u.Port(); p != "" {
		n, ok := asmParsePort(p)
		if !ok {
			return 0
		}
		return n
	}
	if u.Scheme == "http" {
		return 80
	}
	return 443
}

// set records the outcome the tool observed for its check.
func (c *asmCallCov) set(o asm.CoverageOutcome, detail string) {
	if c != nil {
		c.outcome, c.detail = o, detail
	}
}

// fail records a failed attempt: timeout when err is a deadline or a network timeout, failed otherwise.
func (c *asmCallCov) fail(err error, detail string) {
	if asmIsTimeout(err) {
		c.set(asm.CoverageTimeout, detail)
		return
	}
	c.set(asm.CoverageFailed, detail)
}

// asmDNSOutcome is the coverage outcome of one name resolution (#378, #480), the one mapping of the model's
// asm_dns_query and of the guard's resolution (asm_record_asset, the executor's dns_resolve items):
//   - addresses or records: ok;
//   - an authoritative NXDOMAIN (the provider's errASMNoData, a resolver's not-found answer): empty NXDOMAIN, a
//     qualifying absence;
//   - no error and no record: empty NODATA when the query asked every family (nodataQualifies: the guard's lookup of
//     both families, or a record type of its own check), else partial NODATA (an A query says nothing of AAAA);
//   - a timeout: timeout; SERVFAIL, refused, a network error or anything else: failed. failDetail is their detail.
//
// Neither failed nor timeout ever qualifies an absence (ADR 0022 C1, C2).
func asmDNSOutcome(err error, records int, nodataQualifies bool, failDetail string) (asm.CoverageOutcome, string) {
	switch {
	case err == nil && records > 0:
		return asm.CoverageOK, ""
	case err == nil && nodataQualifies:
		return asm.CoverageEmpty, "NODATA"
	case err == nil:
		return asm.CoveragePartial, "NODATA"
	case asmIsNXDOMAIN(err):
		return asm.CoverageEmpty, "NXDOMAIN"
	case asmIsTimeout(err):
		return asm.CoverageTimeout, failDetail
	}
	return asm.CoverageFailed, failDetail
}

// asmDetailDangling is the detail of a dns_resolve that found no address because the name's own CNAME points to a
// target that does not exist: the name exists (a subdomain-takeover precondition), so the outcome is partial and never
// qualifies the asset's absence (ADR 0022 C1). asmDetailCNAMELookup is the detail of a failed CNAME check.
const (
	asmDetailDangling    = "DANGLING_CNAME"
	asmDetailCNAMELookup = "CNAME_LOOKUP_FAILED"
)

// asmResolveOutcome is the one dns_resolve mapping of the model's asm_dns_query and the guard's resolution (#480):
// asmDNSOutcome, and when that is empty, the name's own CNAME read through the run's resolver (a DNS query for the same
// in-scope name, inside the same gated call). A name with a CNAME is partial DANGLING_CNAME (cname is the target's
// name); a name without one stays empty; a CNAME check that fails is failed or timeout, never empty. A resolver that
// cannot read a CNAME cannot establish the absence either: failed.
func (s *Server) asmResolveOutcome(ctx context.Context, name string, err error, records int, nodataQualifies bool, failDetail string) (o asm.CoverageOutcome, detail, cname string) {
	o, detail = asmDNSOutcome(err, records, nodataQualifies, failDetail)
	if o != asm.CoverageEmpty {
		return o, detail, ""
	}
	cr, ok := s.asmRT().resolver.(asm.CNAMEResolver)
	if !ok {
		return asm.CoverageFailed, asmDetailCNAMELookup, ""
	}
	target, cerr := cr.LookupCNAME(ctx, name)
	switch {
	case cerr != nil && asmIsNXDOMAIN(cerr):
		return o, detail, "" // the name itself does not exist
	case cerr != nil && asmIsTimeout(cerr):
		return asm.CoverageTimeout, asmDetailCNAMELookup, ""
	case cerr != nil:
		return asm.CoverageFailed, asmDetailCNAMELookup, ""
	case target != "":
		return asm.CoveragePartial, asmDetailDangling, target
	}
	return o, detail, ""
}

// asmIsNXDOMAIN reports whether err is an answer that the name does not exist: the provider's errASMNoData, or a
// resolver's not-found error that is neither a timeout nor temporary (a SERVFAIL is temporary).
func asmIsNXDOMAIN(err error) bool {
	if errors.Is(err, errASMNoData) {
		return true
	}
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound && !de.IsTimeout && !de.IsTemporary
}

func asmIsTimeout(err error) bool {
	var ne net.Error
	return err != nil && (errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout())
}

// asmCoverageFor maps a call to its coverage attempt. outcome is asmCall's outcome word: "ok", "error",
// "refused <REASON>" or "interrupted <REASON>" (#334). The bool is false when the call records nothing: no target, or a
// refusal that is not about this call's target at all (no run, the run not running).
//
//	interrupted R                                 -> interrupted R (also when the check had completed: the call was cut)
//	refused OUT_OF_SCOPE|EXCLUDED|CONTROL_PLANE   -> out_of_scope R
//	refused HOST_STOPPED|RATE_WAIT_TIMEOUT|WINDOW_CLOSED|TOOL_BUDGET|RUN_CAP -> budget_exhausted R
//	refused ASSET_NOT_RECORDED|PORT_NOT_OPEN|INVALID_* -> not_run R (a precondition of the check was missing)
//	refused anything else (CONNECT_FAILED, PROVIDER_ERROR, RESOLVE_FAILED, ...) -> the tool's failed/timeout, else failed R
//	error                                         -> the tool's failed/timeout, else failed ERROR
//	ok                                            -> the tool's outcome; failed UNCLASSIFIED if it set none
func asmCoverageFor(c *asmCallCov, outcome string) (asm.CoverageEntry, bool) {
	if c == nil || c.check == "" || c.target == "" {
		return asm.CoverageEntry{}, false
	}
	e := asm.CoverageEntry{Check: c.check, Target: c.target}
	word, reason, _ := strings.Cut(outcome, " ")
	reason, _, _ = strings.Cut(reason, " ")
	toolFailure := func(def string) {
		if c.outcome == asm.CoverageFailed || c.outcome == asm.CoverageTimeout {
			e.Outcome, e.Detail = c.outcome, c.detail
			return
		}
		e.Outcome, e.Detail = asm.CoverageFailed, def
	}
	switch word {
	case "interrupted":
		e.Outcome, e.Detail = asm.CoverageInterrupted, reason
	case "refused":
		e.Detail = reason
		switch reason {
		case asmReasonNoRun, asmReasonNotRunning:
			return asm.CoverageEntry{}, false
		case asm.ReasonOutOfScope, asm.ReasonExcluded, asm.ReasonControlPlane:
			e.Outcome = asm.CoverageOutOfScope
		case asm.ReasonHostStopped, asm.ReasonRateWaitTimeout, asm.ReasonWindowClosed, asmReasonBudget, asmReasonCap:
			e.Outcome = asm.CoverageBudgetExhausted
		case asmReasonUnknownAsst, asmReasonPortNotOpen, asmReasonBadInput, asm.ReasonInvalidTarget:
			e.Outcome = asm.CoverageNotRun
		default:
			toolFailure(reason)
			if e.Detail == "" {
				e.Detail = reason
			}
		}
	case "ok":
		if c.outcome == "" {
			e.Outcome, e.Detail = asm.CoverageFailed, "UNCLASSIFIED"
		} else {
			e.Outcome, e.Detail = c.outcome, c.detail
		}
	default:
		toolFailure("ERROR")
	}
	return e, true
}

// settle fixes the call's attempt from asmCall's outcome word; asmLog writes it. Only the first settle counts.
func (c *asmCallCov) settle(ctx context.Context, outcome string) {
	if c == nil || c.taken {
		return
	}
	c.taken = true
	if c.check != "" {
		probe := *c
		if probe.target == "" {
			probe.target = "-" // classify a call without a target too; nothing is recorded for it
		}
		if r, ok := asmCoverageFor(&probe, outcome); ok {
			c.result, c.resultDetail = r.Outcome, r.Detail
		}
	}
	e, ok := asmCoverageFor(c, outcome)
	if !ok {
		return
	}
	if ref := asmToolUseID(ctx); asmEvidenceRefRE.MatchString(ref) {
		e.Evidence = ref
	}
	c.entry = &e
}

func (s *Server) asmCovWrite(ctx context.Context, runID int64, e asm.CoverageEntry) error {
	_, err := s.asmCovWriteNew(ctx, runID, e)
	return err
}

// asmCovWriteNew is asmCovWrite that also reports whether the attempt was new (false for a replay). A test writer
// (recordCov) cannot tell, so its successful writes are new.
func (s *Server) asmCovWriteNew(ctx context.Context, runID int64, e asm.CoverageEntry) (bool, error) {
	if w := s.asmRT().recordCov; w != nil {
		err := w(ctx, runID, e)
		return err == nil, err
	}
	return s.m.pg.RecordASMCoverageNew(ctx, runID, e)
}

// asmRecordCoverage writes the attempts of a run with the detached write context wctx and returns the counters of the
// failures (nil when every write succeeded). A failure is logged and marks the run (asmCoverageLost).
func (s *Server) asmRecordCoverage(wctx context.Context, runID int64, tool string, entries ...asm.CoverageEntry) asmCounters {
	_, delta := s.asmRecordCoverageNew(wctx, runID, tool, entries...)
	return delta
}

// asmRecordCoverageNew is asmRecordCoverage that also reports whether any of the attempts was new (not a replay).
func (s *Server) asmRecordCoverageNew(wctx context.Context, runID int64, tool string, entries ...asm.CoverageEntry) (bool, asmCounters) {
	anyNew, delta, _ := s.asmRecordCoverageErr(wctx, runID, tool, entries...)
	return anyNew, delta
}

// asmRecordCoverageErr is asmRecordCoverageNew that also returns the error of the last write that failed (nil when
// every write succeeded), so that a sequence of writes (asmWriteSeq) can tell a write the database did not answer in
// time from one that succeeded.
func (s *Server) asmRecordCoverageErr(wctx context.Context, runID int64, tool string, entries ...asm.CoverageEntry) (bool, asmCounters, error) {
	var delta asmCounters
	var last error
	anyNew := false
	for _, e := range entries {
		isNew, err := s.asmCovWriteNew(wctx, runID, e)
		if err == nil {
			anyNew = anyNew || isNew
			continue
		}
		last = err
		if delta == nil {
			delta = asmCounters{}
		}
		delta[asmCoverageWriteFailures]++
		if errors.Is(err, db.ErrASMCoverageFull) {
			delta[asmCoverageFull]++
		}
		s.asmRT().markCoverageLost(runID)
		log.Printf("[asm] run=%d coverage %s %s/%s=%s not stored: %v; the run cannot end complete (%s)",
			runID, tool, e.Check, e.Target, e.Outcome, err, asm.CoverageMissing)
	}
	return anyNew, delta, last
}

// asmCoverageLate accounts for coverage attempts that were not written because the run's calls were settled first
// (asmUnlessSettled refused the step, #721): each is logged and counted in delta as a failed write, and the run's
// coverage is marked lost, so a late attempt is never dropped silently.
func (s *Server) asmCoverageLate(runID int64, tool string, delta asmCounters, entries ...asm.CoverageEntry) {
	for _, e := range entries {
		delta[asmCoverageWriteFailures]++
		s.asmRT().markCoverageLost(runID)
		log.Printf("[asm] run=%d coverage %s %s/%s=%s not stored: late, the run's calls are settled; the run cannot end complete (%s)",
			runID, tool, e.Check, e.Target, e.Outcome, asm.CoverageMissing)
	}
}

// markCoverageLost notes that a coverage attempt of the run could not be stored. The counter says the same durably; the
// mark also holds when the counter update itself fails.
func (rt *asmRuntime) markCoverageLost(runID int64) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.covLost == nil {
		rt.covLost = map[int64]bool{}
	}
	rt.covLost[runID] = true
}

// coverageLost reports whether the run is marked (markCoverageLost). It takes rt.mu: never call it with a buffer locked
// (asmBuf locks a buffer under rt.mu).
func (rt *asmRuntime) coverageLost(runID int64) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.covLost[runID]
}
