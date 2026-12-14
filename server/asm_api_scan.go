package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Scanner-side API inventory (issue 322, parent 314 section 10, acceptance A21).
//
// This file derives sanitized API metadata from responses the existing, already approved active tools received
// (asm_http_fingerprint on the root and asm_path_check on the operator's configured paths) and stores it through
// db.IngestAPIRevision as a partial observation revision. It adds NO network operation: it never sends a request, it
// is called after the guarded asmGet returned, and it uses only the bytes that call had already read (the 64 KiB read
// for the title; asm_path_check reads no body and so yields header names only). It adds no tool, no route and no
// permission, and the model sees none of it.
//
// Rules:
//   - only paths the server chose are keyed (the root of the request URL and the configured sensitive path), never a
//     Location header or anything else the target supplied;
//   - a response is an API observation only when its media type is JSON: an HTML page or a bare status is not proof
//     of an API and is not inventoried;
//   - values are never stored: header values, cookies, query, body values and body text are dropped. Only the status,
//     the media type, a fixed allow list of response header NAMES and the JSON field names (in context, through a
//     conservative name policy) reach the repository;
//   - a body cut by the read cap, invalid JSON or a redacted subtree makes no claim: the operation stays, the body
//     parameters are omitted, and the revision is always "partial" (a scan never declares complete coverage, so its
//     absence never means removal);
//   - ingestion never fails or changes a probe: an error is logged and counted.
//
// What the repository cannot carry yet (needs changes in the db layer of #320/#329, see the PR): the observed JSON
// types of a field, the reason a source is partial (truncated, budget, out of scope) and a per-observation evidence id.

const (
	asmAPIParserRevision = "asm-observed-json-v1"
	asmAPIPolicyRevision = "asm-existing-observations-v1"
	asmAPIMaxBodyFields  = 500
)

// asmAPIHeaderNames is the allow list of response header names that are kept as parameters (names only).
var asmAPIHeaderNames = []string{"Allow", "Cache-Control", "Content-Length", "Content-Type", "ETag", "Link", "Location", "Retry-After", "Vary", "Www-Authenticate"}

var (
	asmAPIFieldNameRE   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,47}$`)
	asmAPISecretNameRE  = regexp.MustCompile(`(?i)(pass|secret|token|key|auth|session|cookie|credential|bearer|jwt|signature|otp|ssn|cvv|salt|seed|private|cert)`)
	asmAPIDigitRunRE    = regexp.MustCompile(`[0-9]{4,}`)
	asmAPIHexRunRE      = regexp.MustCompile(`[0-9a-fA-F]{16,}`)
	asmAPIUUIDLikeNamRE = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-`)
)

// asmAPIFieldPolicy approves a JSON member name. A name is data when it looks like a value (an identifier, a number, a
// hash, an e-mail) or like a secret, so those subtrees are suppressed. It never sees a value.
func asmAPIFieldPolicy(_ []asm.APIPathSegment, name string) bool {
	if !asmAPIFieldNameRE.MatchString(name) || asmAPISecretNameRE.MatchString(name) {
		return false
	}
	if asmAPIDigitRunRE.MatchString(name) || asmAPIHexRunRE.MatchString(name) || asmAPIUUIDLikeNamRE.MatchString(name) {
		return false
	}
	return true
}

const asmAPIMaxChildren = 32

// asmAPIDropDynamicKeys removes the subtree below every object with more than asmAPIMaxChildren distinct direct
// children: such keys are data (a map keyed by names or ids), not field names. The parent node itself stays.
func asmAPIDropDynamicKeys(fields []asm.APIObservedField) ([]asm.APIObservedField, bool) {
	key := func(p []asm.APIPathSegment) string { b, _ := json.Marshal(p); return string(b) }
	children := map[string]map[string]bool{}
	for _, f := range fields {
		if len(f.Path) == 0 {
			continue
		}
		k := key(f.Path[:len(f.Path)-1])
		if children[k] == nil {
			children[k] = map[string]bool{}
		}
		children[k][key(f.Path[len(f.Path)-1:])] = true
	}
	wide := map[string]bool{}
	for k, c := range children {
		if len(c) > asmAPIMaxChildren {
			wide[k] = true
		}
	}
	if len(wide) == 0 {
		return fields, false
	}
	out := make([]asm.APIObservedField, 0, len(fields))
	for _, f := range fields {
		drop := false
		for i := 0; i < len(f.Path) && !drop; i++ { // any ancestor (proper prefix) that is wide drops the node
			drop = wide[key(f.Path[:i])]
		}
		if !drop {
			out = append(out, f)
		}
	}
	return out, true
}

// asmAPIJSONMedia returns the bare media type when the response is JSON.
func asmAPIJSONMedia(h http.Header) (string, bool) {
	mt, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		return "", false
	}
	mt = strings.ToLower(mt)
	if mt == "application/json" || (strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json")) {
		return mt, true
	}
	return "", false
}

// asmAPIObservation is one operation with its response parameters, already sanitized.
type asmAPIObservation struct {
	origin asm.APIOriginIdentity
	op     asm.APIOperationIdentity
	params []asm.APIParameterIdentity
	note   string
}

// asmAPIExtract turns one response of a server-built request URL into an observation, or reports why none was made.
// host is the guard's normalized host name of the request. It performs no I/O.
func asmAPIExtract(ctx context.Context, scheduleID int64, host string, u *url.URL, resp *asmHTTPResp) (*asmAPIObservation, string) {
	if resp == nil || resp.Status < 100 || resp.Status > 599 {
		return nil, "no_response"
	}
	switch resp.Status {
	case 404, 405, 410, 501:
		// A framework's JSON error does not prove that the probed path is an operation.
		return nil, "status_not_operation"
	}
	media, ok := asmAPIJSONMedia(resp.Header)
	if !ok {
		return nil, "not_json"
	}
	port := 0
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, "bad_origin"
		}
		port = n
	}
	origin := asm.APIOriginIdentity{ScheduleID: scheduleID, Scheme: u.Scheme, Host: host, Port: port, BasePath: "/"}
	org, err := asm.NewAPIOrigin(origin)
	if err != nil {
		return nil, "bad_origin"
	}
	op := asm.APIOperationIdentity{ScheduleID: scheduleID, ServiceID: org.ID, Method: http.MethodGet, Kind: asm.APIObservedSafePath, SafePath: u.EscapedPath()}
	if op.SafePath == "" {
		op.SafePath = "/"
	}
	opID, err := asm.APIOperationKey(op)
	if err != nil {
		return nil, "unsafe_path"
	}
	obs := &asmAPIObservation{origin: origin, op: op}
	selector := strconv.Itoa(resp.Status)
	for _, name := range asmAPIHeaderNames {
		if resp.Header.Get(name) != "" {
			obs.params = append(obs.params, asm.APIParameterIdentity{ScheduleID: scheduleID, OperationID: opID, Direction: "response",
				ResponseSelector: selector, Location: "header", Name: name})
		}
	}
	switch {
	case resp.Body == nil:
		obs.note = "body_not_read"
	case resp.BodyCapped:
		obs.note = "body_truncated"
	default:
		shape, err := asm.ExtractAPIObservedJSONShape(ctx, resp.Body, asmAPIFieldPolicy)
		if err != nil {
			obs.note = "body_unparsed"
			break
		}
		fields, dynamic := asmAPIDropDynamicKeys(shape.Fields)
		if len(fields) > asmAPIMaxBodyFields {
			fields, obs.note = fields[:asmAPIMaxBodyFields], "body_fields_capped"
		}
		if (shape.Redacted || dynamic) && obs.note == "" {
			obs.note = "body_redacted"
		}
		for _, f := range fields {
			obs.params = append(obs.params, asm.APIParameterIdentity{ScheduleID: scheduleID, OperationID: opID, Direction: "response",
				ResponseSelector: selector, Location: "body", MediaType: media, BodyPath: f.Path})
		}
	}
	if obs.note == "" {
		obs.note = "ok"
	}
	return obs, obs.note
}

// asmRecordAPI stores the observation of one response made by tool as a partial revision of the origin's scan source.
// It returns a short note for actions.log and never fails the probe. Replaying the same content is a no-op.
func (s *Server) asmRecordAPI(ctx context.Context, ses *asmSession, tool, host string, u *url.URL, resp *asmHTTPResp) (string, asmCounters) {
	obs, note := asmAPIExtract(ctx, ses.sched.ID, host, u, resp)
	if obs == nil {
		return "api_inventory=skipped(" + note + ")", nil
	}
	org, err := asm.NewAPIOrigin(obs.origin)
	if err != nil {
		return "api_inventory=skipped(bad_origin)", nil
	}
	opID, _ := asm.APIOperationKey(obs.op)
	// The scope revision keys the typed canonical form of the schedule's parsed scope (operator configuration, not an
	// observation); the raw document, comments included, never reaches it.
	scopeRev, err := asm.APIScopeRevision(ses.base)
	if err != nil {
		return "api_inventory=skipped(no_scope)", nil
	}
	ids := make([]string, 0, len(obs.params))
	in := db.APIRevisionInput{
		ScheduleID: ses.sched.ID, SourceKind: "observation", Coverage: "partial",
		SourceID:       "scan-" + org.ID,
		ScopeRevision:  scopeRev,
		ParserRevision: asmAPIParserRevision, PolicyRevision: asmAPIPolicyRevision,
		RunID: &ses.run.ID, ObservedAt: s.asmRT().clock.Now().UTC(),
	}
	evidence := fmt.Sprintf("run-%d-%s", ses.run.ID, tool)
	in.Operations = []db.APIIngestOperation{{Identity: obs.op, Origin: &obs.origin, EvidenceRef: evidence}}
	for _, p := range obs.params {
		id, err := asm.APIParameterKey(p)
		if err != nil {
			continue // not representable: omitted, never guessed
		}
		ids = append(ids, id)
		in.Parameters = append(in.Parameters, db.APIIngestParameter{Identity: p, EvidenceRef: evidence})
	}
	sort.Strings(ids)
	// The revision id names the run and the content, so a restart or replay of the same observation is a no-op and a
	// different observation of the same run is another revision, never a conflict.
	rid, err := asmAPIRevisionID(ses.run.ID, opID, ids, note)
	if err != nil {
		return "api_inventory=skipped(bad_revision_key)", nil
	}
	in.RevisionID = rid
	res, err := s.m.pg.IngestAPIRevision(ctx, in)
	if err != nil {
		log.Printf("[asm] run=%d api inventory: %v", ses.run.ID, err)
		return "api_inventory=failed", asmCounters{"api_inventory_failures": 1}
	}
	if res.Replay {
		return fmt.Sprintf("api_inventory=replay params=%d note=%s evidence=%s", len(in.Parameters), note, evidence), nil
	}
	return fmt.Sprintf("api_inventory=partial params=%d note=%s evidence=%s", len(in.Parameters), note, evidence), asmCounters{"api_observations": 1}
}

// asmAPIRevisionID is the revision id of one observation: the run and the content, so a replay of the same observation
// is a no-op and a different observation of the same run is another revision. Only the opaque operation key, the sorted
// opaque parameter keys and the fixed note token are keyed; no observed value can reach the id.
func asmAPIRevisionID(runID int64, opID string, sortedIDs []string, note string) (string, error) {
	members := append(append([]string{opID, "params"}, sortedIDs...), "note", note)
	k, err := asm.APIRevisionContentKey("scan", members...)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("r%d-%s", runID, k[:40]), nil
}
