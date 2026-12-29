package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// Guarded retrieval of declared API metadata (#463, A22 slice 2 of #322; owner decision on #322; contract of #462).
//
// asmRunAPIDocs fetches the approved declared-metadata paths of the scope (asm.Scope.EffectiveAPIDocPaths, #462) from
// every HTTP(S) origin this run has already observed, and ingests a valid OpenAPI document atomically as a documented-
// discovered revision. No LLM decides anything: the origins are the run's own durable http observations (#384), the
// paths are the operator's list, and the order is fixed.
//
//   - One gate. Every (origin, path) is one asmCall under asmAPIDocTool (the run's tool budget, the window, counting,
//     actions.log and the coverage attempt), and inside it asmActiveTarget (the Guard, the recorded asset, the breaker)
//     and asmFetch, the guarded GET of the active tools (limiter slot, dial pinned to the checked address, no cookies,
//     no credentials, no proxy, no compression, no automatic redirect). There is no other client and no general URL
//     fetch: the only URLs are an observed origin joined with an approved path.
//   - Redirects. A Location is decided before any dial: the Guard decides the hop (out of scope, excluded or control
//     plane is refused and recorded out_of_scope), and the hop must stay on the same origin and name an approved path
//     without a query; anything else ends the fetch (partial REDIRECT_*). At most asmMaxRedirects hops.
//   - Budget. asm.APIDocFetchBudget (#462): at most APIDocFetchesPerOrigin requests per origin and APIDocFetchesPerRun
//     per run, every hop counted. A pair the budget refuses makes no request and is recorded budget_exhausted.
//   - Reading. The body is read through a cap+1 reader at the offline import's byte cap (asm.DefaultAPIDocBudget):
//     over the cap is TOO_LARGE and nothing is parsed; a read error, a deadline or an encoded body is a failure and
//     nothing is parsed. JSON only (YAML is not approved): a YAML media type is UNSUPPORTED_FORMAT.
//   - The document is untrusted data. It is parsed only by asm.NormalizeOfflineOpenAPI under the import's limits and
//     policy (never an external $ref; servers, examples, defaults and descriptions are inert) and stored only through the
//     import's atomic ingestion (asmIngestSpec): one documented revision in one transaction, or nothing. No declared
//     operation is ever requested: nothing here builds a URL from the document. The raw document is never stored or
//     logged; actions.log carries the origin, the approved path, the status, the byte count and a fixed token.
//   - Provenance. source_kind stays "specification" (the documented fact kind); the source is documented-discovered by
//     its own source id "disc-<origin id>-<path digest>" (the offline import is "import-<origin id>", the scanner
//     "scan-<origin id>"), its own policy revision asmAPIDocPolicyRevision and its own "dsc-" revision ids. The revision
//     carries the run (run_id), the observation time and the content-derived evidence reference; the coverage attempt
//     carries the per-run evidence reference. The origin is the observed origin that was requested, never a declared
//     server URL.
//   - Coverage. One attempt per (origin, path): check "api_doc.<digest of the path>", target the endpoint key of the
//     observed origin. The check is not in the capability table (asm/coverage_capability.go), so no outcome of it ever
//     qualifies the removal of anything. A missing (NOT_FOUND), refused (ACCESS_DENIED), invalid (INVALID_DOCUMENT),
//     oversized (TOO_LARGE), unsupported or unreadable document is an explicit limitation, never evidence that no API
//     exists, and it writes and removes nothing.
//   - Replay. The revision id names the content, the scope, the parser and the policy, not the run: the same document
//     fetched again is a replay (ok REPLAY) and changes nothing. A pair this run already recorded is not fetched again.

const (
	asmAPIDocTool  = "asm_api_doc_fetch" // the label of the gated calls; not a model tool
	asmAPIDocCheck = "api_doc"           // coverage check prefix: "api_doc.<index>"
	// asmAPIDocPolicyRevision is the policy revision of documented-discovered revisions.
	asmAPIDocPolicyRevision = "asm-api-doc-discovery-v1"
	asmAPIDocAccept         = "application/json, application/vnd.oai.openapi+json;q=0.9, */*;q=0.1"
)

// Fixed detail tokens of the coverage attempts of declared-metadata fetches.
const (
	asmDocIngested        = "INGESTED"
	asmDocReplay          = "REPLAY"
	asmDocNotFound        = "NOT_FOUND"
	asmDocDenied          = "ACCESS_DENIED"
	asmDocHTTP5xx         = "HTTP_5XX"
	asmDocTooLarge        = "TOO_LARGE"
	asmDocInvalid         = "INVALID_DOCUMENT"
	asmDocUnsupported     = "UNSUPPORTED_FORMAT"
	asmDocEncoded         = "ENCODED_BODY"
	asmDocReadFailed      = "READ_FAILED"
	asmDocStoreFailed     = "STORE_FAILED"
	asmDocBudget          = "API_DOC_BUDGET"
	asmDocRedirectOut     = "REDIRECT_OTHER_ORIGIN"
	asmDocRedirectPath    = "REDIRECT_UNAPPROVED"
	asmDocRedirects       = "TOO_MANY_REDIRECTS"
	asmDocEndpointChanged = "ENDPOINT_CHANGED"
)

// asmAPIDocOrigin is one HTTP(S) origin the run observed: the endpoint key of the observation and the URL parts.
type asmAPIDocOrigin struct {
	endpointKey string
	scheme      string
	host        string     // the virtual host, or the address of an IP endpoint
	ip          netip.Addr // the observed address: a fetch is made only when the guard checks the same one
	port        int
}

// asmAPIDocLargeClass is whether a large discovered document gets the 30 s class deadline of #426 (owner decision on
// #801: one policy for every source). It is the one switch for discovery: false keeps every discovered document at
// asmImportTimeout.
const asmAPIDocLargeClass = true

// asmAPIDocSource is the documented-discovered source of one (origin, approved path).
func asmAPIDocSource(path string, runID int64) asmSpecSource {
	pd := asmAPIDocPathDigest(path)
	run := runID
	return asmSpecSource{
		SourceID: func(originID string) string { return "disc-" + originID + "-" + pd },
		Policy:   asmAPIDocPolicyRevision, Domain: "doc_discovery", Prefix: "dsc-", RunID: &run,
		Evidence:   func(rid string) string { return rid },
		LargeClass: asmAPIDocLargeClass,
	}
}

// asmAPIDocPathDigest is the stable identity of an approved path: the coverage check and the source id key it, so
// reordering api_doc_paths never changes either.
func asmAPIDocPathDigest(path string) string {
	sum := sha256.Sum256([]byte("asm-api-doc-path\x00" + path))
	return hex.EncodeToString(sum[:8])
}

// asmAPIDocCheckName is the coverage check of an approved path: "api_doc.<path digest>".
func asmAPIDocCheckName(path string) string { return asmAPIDocCheck + "." + asmAPIDocPathDigest(path) }

// asmAPIDocOrigins returns the run's observed HTTP(S) origins (kind http, #384) in endpoint key order, one per endpoint.
func (s *Server) asmAPIDocOrigins(ctx context.Context, ses *asmSession) ([]asmAPIDocOrigin, error) {
	obs, err := s.m.pg.ListASMRunObservations(ctx, ses.run.ScheduleID, ses.run.ID)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []asmAPIDocOrigin
	for _, o := range obs {
		if o.Kind != "http" || o.EndpointKey == "" || (o.Scheme != "http" && o.Scheme != "https") || !o.IP.IsValid() ||
			!asmPortOK(o.Port) || seen[o.EndpointKey] {
			continue
		}
		seen[o.EndpointKey] = true
		host := o.VHost
		if host == "" {
			host = o.IP.Unmap().String()
		}
		out = append(out, asmAPIDocOrigin{endpointKey: o.EndpointKey, scheme: o.Scheme, host: host, port: o.Port, ip: o.IP.Unmap()})
	}
	slices.SortFunc(out, func(a, b asmAPIDocOrigin) int { return strings.Compare(a.endpointKey, b.endpointKey) })
	return out, nil
}

// asmAPIDocBudget is the run's declared-metadata budget: the runtime's (tests) or the #462 default.
func (rt *asmRuntime) apiDocBudget() asm.APIDocBudget {
	if rt.apiDoc != nil {
		return *rt.apiDoc
	}
	return asm.DefaultAPIDocBudget()
}

// asmAPIDocSummary is what asmRunAPIDocs did, for tests and the executor.
type asmAPIDocSummary struct {
	Attempted int // gated calls made
	Ingested  int // new documented-discovered revisions
	Replayed  int // documents already stored
	Skipped   int // pairs recorded without a call (budget, window, tool budget)
}

// asmRunAPIDocDiscovery runs declared-metadata discovery for the run of ses on its own, with the executor's context
// (no LLM, the token budget ignored; asmDiscoveryContext). The run must have a conversation.
func (s *Server) asmRunAPIDocDiscovery(ctx context.Context, ses *asmSession) (asmAPIDocSummary, error) {
	if ses == nil || ses.run == nil || ses.run.ConversationID == nil {
		return asmAPIDocSummary{}, errors.New("asm: declared-metadata discovery needs a run with a conversation")
	}
	ctx, stop := asmDiscoveryContext(intercept.WithConvID(ctx, *ses.run.ConversationID))
	defer stop()
	return s.asmRunAPIDocs(ctx, ses, "")
}

// asmRunAPIDocs fetches every approved path from every observed origin of the run (see the top of this file). ctx must
// carry the run's conversation. It returns the context's error when the run was stopped. A non-empty stop (the window
// closed, the run's tool budget is spent) fetches nothing and records every pair not_run with that reason.
func (s *Server) asmRunAPIDocs(ctx context.Context, ses *asmSession, stop string) (asmAPIDocSummary, error) {
	var sum asmAPIDocSummary
	paths := ses.base.EffectiveAPIDocPaths()
	if len(paths) == 0 {
		return sum, nil // discovery disabled for the schedule (#462)
	}
	origins, err := s.asmAPIDocOrigins(ctx, ses)
	if err != nil {
		return sum, fmt.Errorf("read observations: %w", err)
	}
	if len(origins) == 0 {
		return sum, nil
	}
	rt := s.asmRT()
	lim := rt.apiDocBudget()
	budget, err := asm.NewAPIDocFetchBudget(lim)
	if err != nil {
		return sum, err
	}
	// The caps are the run's, not the pass's (Q04 of #464): this runs at the end of every work loop of the run, again in
	// a resumed run, and possibly in two executors of one run at once; and a pair's coverage attempt is not its request
	// count (a redirect hop is a request, so is an attempt that ended refused or stopped).
	//
	//   - The passes of one run never overlap: each holds the run's pass lock (db.LockASMAPIDocPass, a database lock, so
	//     also across processes) from before it reads the run's state until its last write.
	//   - The run cap is durable: every request is charged to the run's api_doc_fetches before it is made
	//     (asmChargeAPIDocFetch), and each pass reads it before calling for a pair.
	//   - The origin cap fails closed: an origin with a pair an earlier pass recorded is taken as spent, so its other
	//     pairs are budget_exhausted without a request. An origin no pair recorded has had no request: after each call
	//     whose pair is stored, api_doc_fetches_recorded is raised to api_doc_fetches (asmAPIDocRecorded); a pass that
	//     finds a charged request not followed by its stored pair (the process died, the coverage write failed) cannot
	//     tell its origin, and takes every origin as spent.
	//
	// A pair this run already recorded is not fetched again.
	release, err := s.m.pg.LockASMAPIDocPass(context.WithoutCancel(ctx), ses.run.ID, rt.apiDocWaiting)
	if err != nil {
		return sum, fmt.Errorf("lock the pass: %w", err)
	}
	defer release()
	man, err := s.m.pg.ASMRunCoverage(ctx, ses.run.ID)
	if err != nil {
		return sum, fmt.Errorf("read coverage: %w", err)
	}
	done := map[[2]string]bool{}
	spent := map[string]bool{}
	for _, e := range man.Entries {
		if strings.HasPrefix(e.Check, asmAPIDocCheck+".") {
			done[[2]string{e.Check, e.Target}] = true
			spent[e.Target] = true
		}
	}
	charged, recorded, err := s.asmAPIDocFetched(ctx, ses.run.ID)
	if err != nil {
		return sum, fmt.Errorf("read counters: %w", err)
	}
	unaccounted := charged > recorded // a request whose origin is unknown: every origin is spent
	record := func(check, target string, o asm.CoverageOutcome, detail string) {
		wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWorkWrite)
		defer cancel()
		if !s.asmUnlessSettled(ses.run.ID, func() { // a pair closed after the run's end is late (asm_pipeline.go)
			delta := s.asmRecordCoverage(wctx, ses.run.ID, asmAPIDocTool, asm.CoverageEntry{Check: check, Target: target, Outcome: o, Detail: detail})
			if len(delta) > 0 {
				_ = s.m.pg.WithASMRun(wctx, ses.run.ID, func(t *db.ASMRunTx) error {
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
		}) {
			return
		}
		sum.Skipped++
	}
	stopReason := stop
	for _, o := range origins {
		for _, p := range paths {
			check := asmAPIDocCheckName(p)
			key := [2]string{check, o.endpointKey}
			if done[key] {
				continue
			}
			done[key] = true
			if stopReason == "" && ses.windowClosed(rt.clock.Now()) {
				stopReason = asm.ReasonWindowClosed
			}
			if stopReason == "" && ctx.Err() != nil {
				if !errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
					return sum, ctx.Err() // a stop or a shutdown: what is left stays unrecorded and resumable
				}
				stopReason = asm.ReasonWindowClosed
			}
			if stopReason != "" {
				record(check, o.endpointKey, asm.CoverageNotRun, stopReason)
				continue
			}
			fetched, _, err := s.asmAPIDocFetched(ctx, ses.run.ID)
			if err != nil {
				return sum, fmt.Errorf("read counters: %w", err)
			}
			if unaccounted || spent[o.endpointKey] || fetched >= int64(lim.FetchesPerRun) {
				record(check, o.endpointKey, asm.CoverageBudgetExhausted, asmDocBudget)
				continue
			}
			cov, detail, ended, err := s.asmAPIDocCall(ctx, o, p, budget)
			s.asmAPIDocRecorded(ctx, ses.run.ID, check, o.endpointKey)
			sum.Attempted++
			switch {
			case err != nil:
				return sum, err
			case ended:
				return sum, nil
			}
			switch {
			case cov == asm.CoverageOK && detail == asmDocIngested:
				sum.Ingested++
			case cov == asm.CoverageOK && detail == asmDocReplay:
				sum.Replayed++
			case detail == asmReasonBudget || detail == asm.ReasonWindowClosed:
				stopReason = detail // the run's tool budget or window is spent: the rest is recorded not_run
			}
		}
	}
	return sum, nil
}

// asmAPIDocCall makes the one gated call of (origin, path) and returns the outcome its coverage attempt records. ended
// is true when the run is not running any more; err when the gate could not decide the call.
func (s *Server) asmAPIDocCall(ctx context.Context, o asmAPIDocOrigin, path string, budget *asm.APIDocFetchBudget) (asm.CoverageOutcome, string, bool, error) {
	cov := &asmCallCov{check: asmAPIDocCheckName(path), target: o.endpointKey}
	// The evidence reference of the attempt: the pair, so a replay of the same pair in this run is the same attempt.
	ev := sha256.Sum256([]byte(o.endpointKey + "\x00" + path))
	cctx := context.WithValue(context.WithValue(ctx, asmCovKey{}, cov), asmToolUseKey{}, "apidoc-"+hex.EncodeToString(ev[:12]))
	res, _ := s.asmCall(cctx, asmAPIDocTool, true, func(ses *asmSession) (map[string]any, string, asmCounters, error) {
		return s.asmAPIDocFetch(cctx, ses, o, path, budget)
	})
	if cov.result == "" {
		var text strings.Builder
		for _, c := range res.Content {
			text.WriteString(c.Text)
		}
		if t := text.String(); strings.HasPrefix(t, asmReasonNotRunning) || strings.HasPrefix(t, asmReasonNoRun) {
			return asm.CoverageInterrupted, asmReasonNotRunning, true, nil
		}
		return "", "", false, fmt.Errorf("the gate could not run %s: %s", asmAPIDocTool, asmOneLine(text.String(), 120))
	}
	return cov.result, cov.resultDetail, false, nil
}

// asmCtrAPIDocFetches counts the declared-metadata requests of a run, every redirect hop and failed attempt included.
const asmCtrAPIDocFetches = "api_doc_fetches"

// asmCtrAPIDocRecorded is the value of asmCtrAPIDocFetches when the last call's pair was found stored (asmAPIDocRecorded).
const asmCtrAPIDocRecorded = "api_doc_fetches_recorded"

// asmAPIDocFetched is the number of declared-metadata requests every pass of the run has made so far (charged), and
// how many of them are known to belong to a stored pair (recorded).
func (s *Server) asmAPIDocFetched(ctx context.Context, runID int64) (charged, recorded int64, err error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWriteTimeout) // a window closing now is not a read error
	defer cancel()
	run, err := s.m.pg.GetASMRun(ctx, runID)
	if err != nil {
		return 0, 0, err
	}
	c := parseASMCounters(run.Counters)
	return c[asmCtrAPIDocFetches], c[asmCtrAPIDocRecorded], nil
}

// asmAPIDocRecorded raises the run's recorded requests to its charged ones once the pair (check, target) of the call
// that made them is stored, under the pass lock (no other request of the run is charged meanwhile). When the pair is
// not stored, or this fails, the gap stays and the next pass takes every origin as spent.
func (s *Server) asmAPIDocRecorded(ctx context.Context, runID int64, check, target string) {
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWriteTimeout)
	defer cancel()
	man, err := s.m.pg.ASMRunCoverage(wctx, runID)
	if err != nil {
		return
	}
	if !slices.ContainsFunc(man.Entries, func(e asm.CoverageEntry) bool { return e.Check == check && e.Target == target }) {
		return
	}
	_ = s.m.pg.WithASMRun(wctx, runID, func(t *db.ASMRunTx) error {
		if t.Run.Status != db.ASMRunRunning {
			return nil
		}
		c := parseASMCounters(t.Run.Counters)
		if c[asmCtrAPIDocRecorded] == c[asmCtrAPIDocFetches] {
			return nil
		}
		c[asmCtrAPIDocRecorded] = c[asmCtrAPIDocFetches]
		return t.SetCounters(c.marshal())
	})
}

// asmChargeAPIDocFetch charges one declared-metadata request to the run before it is made, under the run's lock, so the
// run cap perRun holds across passes, restarts and concurrent executors: asm.ErrAPIDocBudget at the cap, a refusal
// when the run is not running; nothing is charged then and no request may be made.
func (s *Server) asmChargeAPIDocFetch(ctx context.Context, runID int64, perRun int) error {
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), asmWriteTimeout)
	defer cancel()
	return s.m.pg.WithASMRun(wctx, runID, func(t *db.ASMRunTx) error {
		if t.Run.Status != db.ASMRunRunning {
			return refuse(asmReasonNotRunning, "the run has ended or has not started")
		}
		c := parseASMCounters(t.Run.Counters)
		if c[asmCtrAPIDocFetches] >= int64(perRun) {
			return asm.ErrAPIDocBudget
		}
		c[asmCtrAPIDocFetches]++
		return t.SetCounters(c.marshal())
	})
}

// asmAPIDocDoc is what the bounded reader of one response read.
type asmAPIDocDoc struct {
	data        []byte
	tooLarge    bool
	encoded     bool
	unsupported bool
	readErr     error
}

// asmAPIDocReader returns the read function of asmFetch for a declared-metadata document: only a 2xx body is read,
// through a cap+1 reader, so a body over the cap is detected without parsing a truncated one.
func asmAPIDocReader(limit int, doc *asmAPIDocDoc) func(*http.Response, *asmHTTPResp) {
	return func(resp *http.Response, _ *asmHTTPResp) {
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return
		}
		if ce := strings.TrimSpace(resp.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
			doc.encoded = true // compression is never asked for; an encoded body is not decoded
			return
		}
		if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err == nil && strings.Contains(strings.ToLower(mt), "yaml") {
			doc.unsupported = true // YAML is not approved (#463): never parsed
			return
		}
		if resp.ContentLength > int64(limit) {
			doc.tooLarge = true
			return
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
		if err != nil {
			doc.readErr = err
			return
		}
		if len(b) > limit {
			doc.tooLarge = true
			return
		}
		doc.data = b
	}
}

// asmAPIDocFetch is the body of the gated call of (origin, path): the guard, the budgeted fetch with its redirects and
// the atomic ingestion. Every ending sets the coverage outcome; only a refusal of the guard is returned as an error.
func (s *Server) asmAPIDocFetch(ctx context.Context, ses *asmSession, o asmAPIDocOrigin, path string, budget *asm.APIDocFetchBudget) (map[string]any, string, asmCounters, error) {
	tg, detail, err := s.asmActiveTarget(ctx, ses, o.host)
	if err != nil {
		return nil, detail, nil, err
	}
	// The fetch is bound to the observed endpoint: a name that now resolves elsewhere is not fetched (its coverage is
	// keyed by the observed endpoint, and the new address was never observed by this run).
	if tg.d.Checked.Unmap() != o.ip {
		ses.cov.set(asm.CoverageNotRun, asmDocEndpointChanged)
		return nil, detail + " " + asmDocEndpointChanged, nil, nil
	}
	// Coverage is keyed by the endpoint the fetch dials (#467): the checked address, which is the observed one.
	ses.cov.endpoint(ses.run.ScheduleID, tg.host, tg.d.Checked, o.port, o.scheme)
	base, err := asmHTTPTarget(tg.host, o.scheme, o.port)
	if err != nil {
		return nil, detail, nil, err
	}
	pu, err := url.Parse(path)
	if err != nil || pu.Path == "" {
		return nil, detail, nil, refuse(asmReasonBadInput, "the approved path is not valid")
	}
	start := *base
	start.Path, start.RawPath = pu.Path, pu.RawPath
	detail += " url=" + asmSafeURL(&start)
	approved := ses.base.EffectiveAPIDocPaths()
	limit := s.asmRT().apiDocBudget().Document.JSON.MaxBytes
	delta := asmCounters{}
	d, cur := tg.d, &start
	var doc asmAPIDocDoc
	var resp *asmHTTPResp
	for hop := 0; ; hop++ {
		err := budget.Take(o.endpointKey) // the origin cap within this pass
		if err == nil {
			err = s.asmChargeAPIDocFetch(ctx, ses.run.ID, s.asmRT().apiDocBudget().FetchesPerRun) // the run cap, durably
		}
		if errors.Is(err, asm.ErrAPIDocBudget) {
			ses.cov.set(asm.CoverageBudgetExhausted, asmDocBudget)
			return nil, detail + " " + asmDocBudget, delta, nil
		}
		if err != nil {
			return nil, detail, delta, err // not charged: no request is made
		}
		doc = asmAPIDocDoc{}
		r, note, err := s.asmFetch(ctx, ses, d, cur, asmAPIDocAccept, asmAPIDocReader(limit, &doc))
		delta["active_probes"]++
		if note != "" {
			detail += " breaker=" + asmStr(note, 80)
		}
		if err != nil {
			return nil, detail, delta, err // asmFetch set the coverage (connect failure or timeout) or refused
		}
		resp = r
		detail += fmt.Sprintf(" status=%d", r.Status)
		loc := r.Header.Get("Location")
		if r.Status < 300 || r.Status > 399 || loc == "" {
			break
		}
		if hop >= asmMaxRedirects {
			ses.cov.set(asm.CoveragePartial, asmDocRedirects)
			return nil, detail + " " + asmDocRedirects, delta, nil
		}
		// Every hop is decided before it is dialled: the guard first (out of scope is a refusal), then the same origin
		// and an approved path without a query.
		nd, nu := tg.guard.CheckRedirect(ctx, cur, loc)
		if !nd.Allowed {
			return nil, detail + " redirect refused " + nd.Reason, delta, refuse(nd.Reason, asmDenySentence(nd.Reason))
		}
		if nu.Scheme != cur.Scheme || !strings.EqualFold(nu.Host, cur.Host) {
			ses.cov.set(asm.CoveragePartial, asmDocRedirectOut)
			return nil, detail + " " + asmDocRedirectOut, delta, nil
		}
		if nu.RawQuery != "" || !slices.Contains(approved, nu.EscapedPath()) {
			ses.cov.set(asm.CoveragePartial, asmDocRedirectPath)
			return nil, detail + " " + asmDocRedirectPath, delta, nil
		}
		nu.Fragment = ""
		d, cur = nd, nu
	}
	out := func(o asm.CoverageOutcome, token, extra string) (map[string]any, string, asmCounters, error) {
		ses.cov.set(o, token)
		return nil, detail + " " + token + extra, delta, nil
	}
	switch {
	case resp.Status == 404 || resp.Status == 410:
		return out(asm.CoveragePartial, asmDocNotFound, "")
	case resp.Status == 401 || resp.Status == 403:
		return out(asm.CoveragePartial, asmDocDenied, "")
	case resp.Status >= 500:
		return out(asm.CoverageFailed, asmDocHTTP5xx, "")
	case resp.Status < 200 || resp.Status > 299:
		return out(asm.CoveragePartial, fmt.Sprintf("HTTP_%dXX", resp.Status/100), "")
	case doc.readErr != nil:
		ses.cov.fail(doc.readErr, asmDocReadFailed)
		return nil, detail + " " + asmDocReadFailed, delta, nil
	case doc.tooLarge:
		return out(asm.CoverageFailed, asmDocTooLarge, "")
	case doc.encoded:
		return out(asm.CoverageFailed, asmDocEncoded, "")
	case doc.unsupported:
		return out(asm.CoverageFailed, asmDocUnsupported, "")
	}
	detail += " bytes=" + strconv.Itoa(len(doc.data))
	mapping := asm.APIOriginIdentity{ScheduleID: ses.sched.ID, Scheme: base.Scheme, Host: tg.host, Port: asmURLPort(base), BasePath: "/"}
	rid, replay, err := s.asmIngestSpec(ctx, ses.scope, ses.base, doc.data, mapping, asmAPIDocSource(path, ses.run.ID))
	doc.data = nil
	switch {
	case errors.Is(err, errASMImportScope): // the guard allowed the host; the offline scope check is a second fence
		return nil, detail, delta, refuse(asm.ReasonOutOfScope, asmDenySentence(asm.ReasonOutOfScope))
	case errors.Is(err, errASMImportRejected):
		return out(asm.CoverageFailed, asmDocInvalid, "")
	case err != nil:
		delta["api_inventory_failures"]++
		return out(asm.CoverageFailed, asmDocStoreFailed, "")
	case replay:
		return out(asm.CoverageOK, asmDocReplay, " revision="+rid)
	}
	delta["api_doc_revisions"]++
	return out(asm.CoverageOK, asmDocIngested, " revision="+rid)
}
