package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Supplemental offline OpenAPI import (issue 394, parent 321/314 section 3 "Supplemental offline import").
//
// An administrator-approved OpenAPI 3.0/3.1 JSON document, with an explicit origin mapping, is normalized by
// asm.NormalizeOfflineOpenAPI under the #314 hard ceilings (DefaultOfflineOpenAPILimits: an oversized or invalid import is
// rejected atomically) and stored through db.IngestAPIRevision as ONE documented ("specification") revision, in one
// transaction. A rejected or failed import leaves no row: normalization, mapping and validation happen before the
// transaction, and the ingest rolls back on any error.
//
// Rules:
//   - no network: the document's servers, externalDocs, examples, defaults, enums, descriptions, links, callbacks,
//     webhooks, security scheme names, URLs and scopes, and vendor extensions are inert (the normalizer never copies them),
//     and the origin mapping is checked against the schedule's scope offline (no DNS). The one exception (#324, owner
//     decision of 2026-12-19, narrowing this rule): a declared response's description, bounded and sanitized by the
//     normalizer and approved by asmAPIDescriptionPolicy, is stored as inert, untrusted text (migration 5024); one
//     that fails is withheld whole with its reason;
//   - the raw document is never stored, logged or hashed: the revision id keys only the opaque identity keys of the
//     normalized result, fixed tokens and closed claim tokens (types, requiredness, flags, formats, integer bounds, auth
//     tokens, response set and declaration tokens) and the SHA-256 of a retained (stored) response description, so a
//     low-entropy secret in the document cannot be confirmed from it: a withheld description is never keyed;
//   - documented facts only: SourceKind "specification" writes the documented_* columns and fact_kind "documented"; the
//     observed side is never touched;
//   - coverage is always "partial": a declared document never proves the live API complete, so an import never produces a
//     documented removal;
//   - provenance: the source id names the import source of the mapped origin, the revision id names the normalized
//     content, the parser revision is asm.OfflineOpenAPIParserVersion (spelled as an opaque id).
//
// Documented schema claims (issue 323, migration 5013, gap G2 of #325/#328): every parameter or body node whose normalized
// status is "complete" carries what the document declares about it as documented claims (asmImportClaims):
//   - type: each declared type of the node (the normalizer's closed set);
//   - constraint "nullable": the node is declared nullable (a presence flag, never a value);
//   - requiredness: "required" for a parameter, response header or request body declared required; for a property,
//     "required" or "optional" from the parent object's required list, only when the parent node is complete as well
//     (a malformed list makes the parent partial). A parameter, header or request body that is not declared required
//     gets no requiredness claim: the normalizer reads a malformed "required" as false, so false is not proof of
//     "optional". A body root and an array item have no requiredness of their own and get none;
//   - media_type: the media type of a body node (already part of its parameter key);
//   - format: the declared format, only when it is in the claim model's closed allowlist (asm.OfflineOpenAPISchemaNode.Format);
//   - constraint presence flags (offline-openapi/2): deprecated, read_only, write_only, unique_items when declared true, and
//     has_pattern, has_enum, has_default when the document declares one. Only the flag is claimed, never the pattern, the
//     enum members or the default;
//   - integer bounds (offline-openapi/2), a reviewed non-sensitive structural constraint (#314): minimum, maximum,
//     exclusive_minimum, exclusive_maximum, min/max_length, min/max_items, min/max_properties and multiple_of as "name=N",
//     only an integer within the claim model's range; any other bound makes the node partial.
//
// A partial or unknown node gets no claim at all: a claim is never a guess. Every claim is checked by the claim model before
// it is attached, and a claim the model refuses is dropped (the parameter stays). Examples, defaults, enum members and
// patterns are never claimed. A result with more claims than one revision may hold (asmImportMaxClaims) is imported without
// parameter claims, never with a truncated set.
//
// Documented operation claims (issue 442, migration 5019): an operation whose security the normalizer classified completely
// (asm.OfflineOpenAPIOperation.Auth, the operation's own requirement overriding the root one) carries one auth claim per
// alternative, a token of the closed set asm.APIAuthTokens ("none" for `security: []` or the anonymous alternative). An
// operation without any declared security, or whose security is partial (an unknown, undefined or malformed scheme, or
// an alternative combining schemes), carries none. Scheme names, apiKey parameter names, URLs, scopes and descriptions
// are never claimed. They are bounded by construction (at most ten distinct tokens per operation).
//
// Claim changes (#323 G2): a second import of the same source records, against its previous import revision, the declared
// values the new document states that the previous one did not (documented_changed, added only). An import is partial, and
// a partial source never states a removal (#314 A11): a replaced value, a slot or a parameter no longer
// stated are not recorded as removed; the exports show the latest document's claims instead. The first import of a source
// and an import after a revision without claims record none (db.IngestAPIRevision).
//
// Response declarations (issue #324, migration 5024): every operation stores what it declares about its responses
// (asmImportResponseSets): "declared" with each response of a valid selector (100..599, 1XX..5XX, default), whether it
// declares content and its description or the reason it was withheld; "none" when it declares no responses object;
// "invalid" when that object is not an object. A response declared without content (a 204, a description-only 404) is
// thus kept, which a header or body parameter could not carry.
//
// What the repository cannot carry yet: the complete/partial/unknown status of a parameter or schema node and the omission
// manifest of the import.

const (
	asmImportPolicyRevision = "asm-offline-openapi-import-v1"
	// asmImportTimeout is the #314 import deadline (normalization and ingest) of every import that is not large
	// (asmImportDeadline). Normalization and mapping always run under it: the class is known only after mapping.
	asmImportTimeout = 10 * time.Second
	// asmImportLargeTimeout is the deadline of a large import (#426 variant (a), owner decision 2026-12-29), counted from
	// the same start as asmImportTimeout: normalization, mapping, ingest and COMMIT together.
	asmImportLargeTimeout = 30 * time.Second
	// asmImportLargeRows is the size (asmImportRows) from which an import is large. Derivation (#426): the worst
	// in-window sample measured is 16,359 ms for the largest revision the limits admit, 62,000 rows (2,000 operations,
	// 20,000 parameters, 40,000 claims), re-observed at retention steady state on the shipped PostgreSQL defaults (C1,
	// #426 comment 8171112640, SHA 4dfe3405, baseline B1, 100 % occupancy), i.e. 0.264 ms a row. The 10 s class must stay
	// at or below half its deadline at that worst rate, 18,950 rows; the threshold is a quarter of the largest
	// revision, 15,500 rows (predicted worst 4.1 s), below that. This assumes the cost grows linearly with the rows; the
	// capacity gate (asm_api_import_capacity_test.go) measures the largest import of each class against its deadline.
	asmImportLargeRows = 15500
	// asmImportClaimConfidence is the confidence (issue 323, D3) of a documented claim: the claim restates exactly what the
	// approved document declares for a node the normalizer read completely. It says nothing about the live API; that is
	// the fact "documented", not the confidence.
	asmImportClaimConfidence = "high"
	// asmImportMaxClaims is the claim limit of one revision in the repository (db apiMaxClaimsPerRevision).
	asmImportMaxClaims = 40000
)

// Errors of the import. None of them echoes document content.
var (
	errASMImportMapping  = errors.New("offline OpenAPI import: the origin mapping does not belong to the schedule")
	errASMImportScope    = errors.New("offline OpenAPI import: the mapped origin is outside the schedule's scope")
	errASMImportSchedule = errors.New("offline OpenAPI import: the schedule cannot be read")
	errASMImportRejected = errors.New("offline OpenAPI import: the document was rejected")
	errASMImportStore    = errors.New("offline OpenAPI import: the revision was not stored")
)

var asmImportUUIDRE = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-`)

// asmImportPathPolicy approves a declared path template. A literal segment that looks like a value (a long number, a
// hex run, a UUID) is data, not a route, and suppresses the path. Template expressions ({id}) are names, not values.
func asmImportPathPolicy(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			continue
		}
		if asmAPIDigitRunRE.MatchString(seg) || asmAPIHexRunRE.MatchString(seg) || asmImportUUIDRE.MatchString(seg) {
			return false
		}
	}
	return true
}

// asmImportInScope checks a mapped host against the scope without resolving it: an excluded name or address is refused,
// a name must be a seed domain or below one, an IP literal must be inside an owned prefix.
func asmImportInScope(sc *asm.Scope, h string) bool {
	host, ip, ok := asm.NormalizeHost(h)
	if !ok {
		return false
	}
	if ip.IsValid() {
		return !sc.IsExcludedAddr(ip) && sc.IsOwnedAddr(ip)
	}
	return !sc.IsExcludedName(host) && sc.IsUnderSeed(host)
}

// asmImportOfflineOpenAPI normalizes doc under the default limits, maps it to one documented revision of the mapped
// origin's import source and ingests it in one transaction. It returns the revision id; importing the same document again
// returns the same id and changes nothing. Any error leaves no row.
func (s *Server) asmImportOfflineOpenAPI(ctx context.Context, scheduleID int64, doc []byte, mapping asm.APIOriginIdentity) (revisionID string, err error) {
	if scheduleID <= 0 || mapping.ScheduleID != scheduleID {
		return "", errASMImportMapping
	}
	sched, err := s.m.pg.GetASMSchedule(ctx, scheduleID)
	if err != nil {
		return "", errASMImportSchedule
	}
	base, _, err := sched.Parse()
	if err != nil {
		return "", errASMImportSchedule
	}
	rid, _, err := s.asmIngestSpec(ctx, base, base, doc, mapping, asmImportSource)
	return rid, err
}

// asmSpecSource is the trusted, server-built provenance of a documented (specification) revision: who stored it, never
// anything the document says. The offline import (asmImportSource) and declared-metadata discovery (asm_api_doc.go) are
// two sources of the same documented fact kind; their source ids, policy revisions and revision id domains differ, so
// one never replays or conflicts with the other.
type asmSpecSource struct {
	// SourceID returns the source id of the normalized origin id (the ledger's [A-Za-z0-9_-]{1,128}).
	SourceID func(originID string) string
	Policy   string // the policy revision, an opaque id; keyed into the revision id
	Domain   string // the content key domain of the revision id
	Prefix   string // the revision id prefix
	RunID    *int64 // optional run provenance (never keyed: a replay from another run is the same revision)
	// Evidence returns the evidence reference of the operations and parameters from the revision id. It is part of the
	// content digest, so it must be derived from the content (the revision id), never from the run.
	Evidence func(revisionID string) string
	// Descriptions retains the response descriptions the policy approves (#324). Only the administrator-approved offline
	// import does; a source without it keeps every response's status and content flag and withholds each description as
	// asm.OfflineOpenAPIDescriptionSourcePolicy.
	Descriptions bool
	// LargeClass lets a large revision of this source use asmImportLargeTimeout (#426); without it every revision of the
	// source gets asmImportTimeout. Each source constructor sets it in one place.
	LargeClass bool
}

// asmImportSource is the source of the supplemental offline import: "import-<origin id>", the import policy and
// "imp-" revision ids of the "offline_import" domain, the revision id as evidence.
var asmImportSource = asmSpecSource{
	SourceID: func(originID string) string { return "import-" + originID },
	Policy:   asmImportPolicyRevision, Domain: "offline_import", Prefix: "imp-",
	Evidence:     func(rid string) string { return rid },
	Descriptions: true,
	LargeClass:   true,
}

// asmSpecPolicy is the normalizer policy of the source src: the import's path and field-name policies and, when the
// source retains descriptions (#324), the description policy.
func asmSpecPolicy(src asmSpecSource) asm.OfflineOpenAPIPolicy {
	pol := asm.OfflineOpenAPIPolicy{ApprovePath: asmImportPathPolicy, ApproveName: asmAPIFieldPolicy}
	if src.Descriptions {
		pol.ApproveDescription = asmAPIDescriptionPolicy
	}
	return pol
}

// asmImportPolicy is the normalizer policy of the offline import.
func asmImportPolicy() asm.OfflineOpenAPIPolicy { return asmSpecPolicy(asmImportSource) }

// asmImportRows is the size of a mapped revision that decides its deadline class: the rows IngestAPIRevision writes for
// it, i.e. its operations, parameters, parameter and operation claims, and declared responses. It is computed from the
// mapped revision, before any database access, and depends only on the document (never on what is stored).
func asmImportRows(in db.APIRevisionInput) int {
	n := len(in.Operations) + len(in.Parameters)
	for _, op := range in.Operations {
		n += len(op.Claims)
		if op.Responses != nil {
			n += len(op.Responses.Declarations)
		}
	}
	for _, p := range in.Parameters {
		n += len(p.Claims)
	}
	return n
}

// asmImportDeadline is the deadline of an import of the mapped revision in from the source src, counted from the start
// of its normalization: asmImportLargeTimeout for a large import (asmImportRows at least asmImportLargeRows) of a source
// with LargeClass, asmImportTimeout otherwise.
func asmImportDeadline(in db.APIRevisionInput, src asmSpecSource) time.Duration {
	if src.LargeClass && asmImportRows(in) >= asmImportLargeRows {
		return asmImportLargeTimeout
	}
	return asmImportTimeout
}

// asmImportNormalizeBy is when the normalization and mapping of an import that started at start must end: the class is
// not known before the mapping, so always asmImportTimeout from the start.
func asmImportNormalizeBy(start time.Time) time.Time { return start.Add(asmImportTimeout) }

// asmImportIngestBy is when the ingest (and its COMMIT) of the mapped revision in from src must end: the class deadline
// from the same start as the normalization, never from the moment the ingest begins.
func asmImportIngestBy(start time.Time, in db.APIRevisionInput, src asmSpecSource) time.Time {
	return start.Add(asmImportDeadline(in, src))
}

// asmImportNow is the clock of the import window's start (tests only replace it, to pin the deadlines at the call site).
var asmImportNow = time.Now

// asmImportBeforeIngest, when set (tests only), sees the context and the revision right before the ingest; an error
// it returns ends the import as a store error without ingesting. Nil in production.
var asmImportBeforeIngest func(ctx context.Context, in db.APIRevisionInput) error

// asmIngestSpec normalizes doc under the default limits, checks the mapped origin against scope offline (the scope the
// caller authorized the origin under: the schedule's for the import, the run's for discovery), keys the revision by the
// schedule's scope base, maps
// the result to one documented revision of src and ingests it in one transaction. It returns the revision id and
// whether the ingest was a replay (the same content already stored: nothing changed). Any error leaves no row and
// carries no document content.
func (s *Server) asmIngestSpec(ctx context.Context, scope, base *asm.Scope, doc []byte, mapping asm.APIOriginIdentity, src asmSpecSource) (revisionID string, replay bool, err error) {
	if !asmImportInScope(scope, mapping.Host) || (mapping.VHost != "" && !asmImportInScope(scope, mapping.VHost)) {
		return "", false, errASMImportScope
	}
	scopeRev, err := asm.APIScopeRevision(base)
	if err != nil {
		return "", false, errASMImportSchedule
	}
	// One window from here: normalization and mapping under asmImportTimeout (the class is not known yet), then the
	// ingest and its COMMIT under the deadline of the mapped revision's class, from the same start (#426). A caller's
	// earlier deadline still applies. The transaction is unchanged: one ingest, all or nothing.
	start := asmImportNow()
	nctx, ncancel := context.WithDeadline(ctx, asmImportNormalizeBy(start))
	defer ncancel()
	res, err := asm.NormalizeOfflineOpenAPI(nctx, doc, asm.DefaultOfflineOpenAPILimits(), mapping, asmSpecPolicy(src))
	if err != nil {
		return "", false, errASMImportRejected
	}
	in, err := asmSpecRevision(res, mapping, scopeRev, s.asmRT().clock.Now().UTC(), src)
	if err != nil {
		return "", false, errASMImportRejected
	}
	ictx, icancel := context.WithDeadline(ctx, asmImportIngestBy(start, in, src))
	defer icancel()
	if hook := asmImportBeforeIngest; hook != nil {
		if err := hook(ictx, in); err != nil {
			return "", false, fmt.Errorf("%w: %w", errASMImportStore, err)
		}
	}
	out, err := s.m.pg.IngestAPIRevision(ictx, in)
	if err != nil {
		return "", false, fmt.Errorf("%w: %w", errASMImportStore, asmImportStoreCause(err))
	}
	return in.RevisionID, out.Replay, nil
}

// asmImportStoreCause keeps the typed repository errors (conflict, limit, ledger full, invalid) for the caller and
// replaces anything else with a fixed error, so no driver message reaches it.
func asmImportStoreCause(err error) error {
	for _, e := range []error{db.ErrAPIRevisionConflict, db.ErrAPIRevisionInvalid, db.ErrAPIScheduleNotFound, db.ErrAPIInventoryLimit,
		db.ErrAPILedgerFull, db.ErrAPIIngestAborted, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, e) {
			return e
		}
	}
	return errors.New("storage error")
}

// asmImportRevision maps a normalized result to one documented revision of the offline import source (asmSpecRevision).
func asmImportRevision(res asm.OfflineOpenAPIResult, mapping asm.APIOriginIdentity, scopeRev string, now time.Time) (db.APIRevisionInput, error) {
	return asmSpecRevision(res, mapping, scopeRev, now, asmImportSource)
}

// asmSpecRevision maps a normalized result to one documented revision of src. It performs no I/O. The identities are
// rebuilt from the normalized fields and must reproduce the normalizer's keys; a mismatch is refused, never stored.
func asmSpecRevision(res asm.OfflineOpenAPIResult, mapping asm.APIOriginIdentity, scopeRev string, now time.Time, src asmSpecSource) (db.APIRevisionInput, error) {
	sid, org := mapping.ScheduleID, res.Origin
	if org.ID == "" || org.ScheduleID != sid {
		return db.APIRevisionInput{}, errors.New("origin mismatch")
	}
	if src.SourceID == nil || src.Evidence == nil || src.Policy == "" || src.Domain == "" {
		return db.APIRevisionInput{}, errors.New("source incomplete")
	}
	in := db.APIRevisionInput{ScheduleID: sid, SourceID: src.SourceID(org.ID), SourceKind: "specification", Coverage: "partial",
		ScopeRevision: scopeRev, ParserRevision: asmImportParserRevision(res.ParserVersion), PolicyRevision: src.Policy, RunID: src.RunID, ObservedAt: now}
	seen := map[string]bool{}
	var opIDs, paramIDs []string
	addParam := func(id string, p asm.APIParameterIdentity, claims []db.APIIngestClaim) error {
		key, err := asm.APIParameterKey(p)
		if err != nil || key != id {
			return errors.New("parameter identity mismatch")
		}
		if seen[key] {
			return nil
		}
		seen[key] = true
		paramIDs = append(paramIDs, key)
		in.Parameters = append(in.Parameters, db.APIIngestParameter{Identity: p, Claims: claims})
		return nil
	}
	addBodies := func(base asm.APIParameterIdentity, bodies []asm.OfflineOpenAPIBody, rootRequired bool) error {
		for _, b := range bodies {
			byPath := make(map[string]asm.OfflineOpenAPISchemaNode, len(b.Nodes))
			for _, n := range b.Nodes {
				byPath[asmImportPathKey(n.Path)] = n
			}
			for _, n := range b.Nodes {
				p := base
				p.Location, p.MediaType, p.BodyPath = "body", b.MediaType, n.Path
				req := ""
				switch {
				case len(n.Path) == 0:
					if rootRequired {
						req = asm.APISchemaRequired
					}
				case n.Path[len(n.Path)-1].Kind == "property":
					// The requiredness of a property is a statement of its parent object's required list.
					if parent, ok := byPath[asmImportPathKey(n.Path[:len(n.Path)-1])]; ok && parent.Status == asm.OfflineOpenAPIComplete {
						req = asm.APISchemaOptional
						if n.Required {
							req = asm.APISchemaRequired
						}
					}
				}
				if err := addParam(n.ID, p, asmImportClaims(n, req, b.MediaType)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	paramClaims := func(q asm.OfflineOpenAPIParameter) []db.APIIngestClaim {
		req := ""
		if q.Required {
			req = asm.APISchemaRequired
		}
		return asmImportClaims(q.Schema, req, "")
	}
	origin := mapping
	opClaims := map[string][]db.APIIngestClaim{}
	responses := asmImportResponseSets(res.Operations)
	for _, op := range res.Operations {
		ident := asm.APIOperationIdentity{ScheduleID: sid, ServiceID: org.ID, Method: op.Method, Kind: asm.APIDeclaredTemplate, SafePath: op.Path}
		key, err := asm.APIOperationKey(ident)
		if err != nil || key != op.ID || seen[key] {
			return db.APIRevisionInput{}, errors.New("operation identity mismatch")
		}
		seen[key] = true
		opIDs = append(opIDs, key)
		in.Operations = append(in.Operations, db.APIIngestOperation{Identity: ident, Origin: &origin, Claims: asmImportAuthClaims(op.Auth),
			Responses: responses[key]})
		if len(in.Operations[len(in.Operations)-1].Claims) > 0 {
			opClaims[key] = in.Operations[len(in.Operations)-1].Claims
		}
		for _, p := range op.Parameters {
			if err := addParam(p.ID, asm.APIParameterIdentity{ScheduleID: sid, OperationID: key, Direction: "request", Location: p.Location, Name: p.Name},
				paramClaims(p)); err != nil {
				return db.APIRevisionInput{}, err
			}
		}
		if rb := op.RequestBody; rb != nil {
			rootRequired := rb.Required && rb.Status == asm.OfflineOpenAPIComplete
			if err := addBodies(asm.APIParameterIdentity{ScheduleID: sid, OperationID: key, Direction: "request"}, rb.Bodies, rootRequired); err != nil {
				return db.APIRevisionInput{}, err
			}
		}
		for _, r := range op.Responses {
			for _, h := range r.Headers {
				if err := addParam(h.ID, asm.APIParameterIdentity{ScheduleID: sid, OperationID: key, Direction: "response", ResponseSelector: r.Selector,
					Location: "header", Name: h.Name}, paramClaims(h)); err != nil {
					return db.APIRevisionInput{}, err
				}
			}
			if err := addBodies(asm.APIParameterIdentity{ScheduleID: sid, OperationID: key, Direction: "response", ResponseSelector: r.Selector}, r.Bodies, false); err != nil {
				return db.APIRevisionInput{}, err
			}
		}
	}
	// Claims are all or nothing: a result over the repository's claim limit is imported without claims, never truncated.
	n := 0
	for _, p := range in.Parameters {
		n += len(p.Claims)
	}
	claims := map[string][]db.APIIngestClaim{}
	for i := range in.Parameters {
		if n > asmImportMaxClaims {
			in.Parameters[i].Claims = nil
		} else if len(in.Parameters[i].Claims) > 0 {
			claims[paramIDs[i]] = in.Parameters[i].Claims
		}
	}
	rid, err := asmSpecRevisionIDWithResponses(src, org.ID, scopeRev, in.ParserRevision, opIDs, paramIDs, claims, opClaims, responses)
	if err != nil {
		return db.APIRevisionInput{}, err
	}
	in.RevisionID = rid
	ev := src.Evidence(rid)
	for i := range in.Operations {
		in.Operations[i].EvidenceRef = ev
	}
	for i := range in.Parameters {
		in.Parameters[i].EvidenceRef = ev
	}
	return in, nil
}

// asmImportClaims are the documented claims of one normalized node: its declared types, the nullable flag, the given
// requiredness ("" for none), the given media type ("" for none), its allowlisted format and its presence flags. A node that is not complete has none. A claim the
// claim model refuses is dropped.
func asmImportClaims(n asm.OfflineOpenAPISchemaNode, requiredness, media string) []db.APIIngestClaim {
	if n.Status != asm.OfflineOpenAPIComplete {
		return nil
	}
	var cand []db.APIIngestClaim
	for _, t := range n.Types {
		cand = append(cand, db.APIIngestClaim{Kind: asm.APISchemaKindType, Value: t})
	}
	if n.Nullable {
		cand = append(cand, db.APIIngestClaim{Kind: asm.APISchemaKindConstraint, Value: "nullable"})
	}
	if requiredness != "" {
		cand = append(cand, db.APIIngestClaim{Kind: asm.APISchemaKindRequiredness, Value: requiredness})
	}
	if media != "" {
		cand = append(cand, db.APIIngestClaim{Kind: asm.APISchemaKindMediaType, Value: media})
	}
	if n.Format != "" {
		cand = append(cand, db.APIIngestClaim{Kind: asm.APISchemaKindFormat, Value: n.Format})
	}
	for _, f := range n.Constraints {
		cand = append(cand, db.APIIngestClaim{Kind: asm.APISchemaKindConstraint, Value: f})
	}
	var out []db.APIIngestClaim
	for _, c := range cand {
		c.Confidence = asmImportClaimConfidence
		if asmImportClaimOK(c) {
			out = append(out, c)
		}
	}
	return out
}

// asmImportResponseSets are the response sets (#324) of the normalized operations, by operation id: each operation's
// responses status and, for a declared one, every response with a valid selector, its content flag and its description
// or the reason it was withheld. Over db.APIMaxResponseDeclarationsPerRevision declarations in all, every operation's set
// is "capped" with no declaration (all or nothing, never a truncated list).
func asmImportResponseSets(ops []asm.OfflineOpenAPIOperation) map[string]*db.APIIngestResponseSet {
	out := make(map[string]*db.APIIngestResponseSet, len(ops))
	total := 0
	for _, op := range ops {
		total += len(op.Responses)
	}
	for _, op := range ops {
		if total > db.APIMaxResponseDeclarationsPerRevision {
			out[op.ID] = &db.APIIngestResponseSet{Status: db.APIResponsesCapped}
			continue
		}
		set := &db.APIIngestResponseSet{Status: op.ResponsesStatus}
		if op.ResponsesStatus == asm.OfflineOpenAPIResponsesDeclared {
			for _, r := range op.Responses {
				set.Declarations = append(set.Declarations, db.APIIngestResponseDeclaration{Selector: r.Selector, DeclaresContent: r.DeclaresContent,
					DescriptionStatus: r.DescriptionStatus, Description: r.Description})
			}
		}
		out[op.ID] = set
	}
	return out
}

// asmImportAuthClaims are the documented auth claims of one operation: one per token of a complete security
// classification, none otherwise. A token the operation claim model refuses is never attached (it cannot occur: the
// normalizer only emits the closed set).
func asmImportAuthClaims(a *asm.OfflineOpenAPIAuth) []db.APIIngestClaim {
	if a == nil || a.Status != asm.OfflineOpenAPIComplete {
		return nil
	}
	var out []db.APIIngestClaim
	for _, tok := range a.Tokens {
		if asm.ValidAPIAuthToken(tok) {
			out = append(out, db.APIIngestClaim{Kind: asm.APIOperationClaimKindAuth, Value: tok, Confidence: asmImportClaimConfidence})
		}
	}
	return out
}

// asmImportAuthTokens spell the closed auth tokens as revision key members ([a-z0-9_]); the map is injective.
var asmImportAuthTokens = map[string]string{
	asm.APIAuthAPIKeyHeader: "s_apikey_header", asm.APIAuthAPIKeyQuery: "s_apikey_query", asm.APIAuthAPIKeyCookie: "s_apikey_cookie",
	asm.APIAuthHTTPBasic: "s_http_basic", asm.APIAuthHTTPBearer: "s_http_bearer", asm.APIAuthHTTPOther: "s_http_other",
	asm.APIAuthOAuth2: "s_oauth2", asm.APIAuthOpenIDConnect: "s_openidconnect", asm.APIAuthMutualTLS: "s_mutualtls", asm.APIAuthNone: "s_none",
}

// asmImportClaimOK reports whether c is a valid documented claim, by the claim model's own rules.
func asmImportClaimOK(c db.APIIngestClaim) bool {
	_, err := asm.AggregateAPISchemaClaims([]asm.APISchemaClaim{{ParameterID: strings.Repeat("0", 64), Fact: asm.APISchemaFactDocumented,
		Kind: c.Kind, Value: c.Value, Confidence: c.Confidence, SourceID: "import", RevisionID: "probe", ObservedAt: time.Unix(1, 0).UTC()}})
	return c.Value != "" && err == nil
}

// asmImportClaimToken spells a keyed claim as a revision key member. Only closed tokens are keyed (types, requiredness,
// presence flags and allowlisted formats); the media type is not keyed, it is part of the parameter key. ok is false for
// anything else. A constraint flag keeps its underscores ("c_has_pattern"); a bound "name=N" is spelled "c_name_N" with a
// minus as 'n' ("c_minimum_n5"), injective because no flag holds a digit and no bound name ends in "_<digits>". A format is
// spelled with '-' as '_' ("f_date_time"); that is injective because the format allowlist has no '_' (a format holding one
// is refused).
func asmImportClaimToken(c db.APIIngestClaim) (string, bool) {
	prefix := map[string]string{asm.APISchemaKindType: "t_", asm.APISchemaKindRequiredness: "r_", asm.APISchemaKindConstraint: "c_",
		asm.APISchemaKindFormat: "f_"}[c.Kind]
	if c.Kind == asm.APISchemaKindMediaType {
		return "", true
	}
	if prefix == "" || c.Value == "" {
		return "", false
	}
	value := c.Value
	if name, bound, ok := strings.Cut(value, "="); ok && c.Kind == asm.APISchemaKindConstraint {
		if !asmImportClaimOK(db.APIIngestClaim{Kind: c.Kind, Value: value, Confidence: asmImportClaimConfidence}) {
			return "", false
		}
		return prefix + name + "_" + strings.Replace(bound, "-", "n", 1), true
	}
	b := []byte(value)
	for i, ch := range b {
		switch {
		case ch >= 'a' && ch <= 'z':
		case ch == '_' && c.Kind == asm.APISchemaKindConstraint:
		case ch >= '0' && ch <= '9' && c.Kind == asm.APISchemaKindFormat:
		case ch == '-' && c.Kind == asm.APISchemaKindFormat:
			b[i] = '_'
		default:
			return "", false
		}
	}
	return prefix + string(b), true
}

// asmImportPathKey is a map key of a schema path.
func asmImportPathKey(p []asm.APIPathSegment) string {
	var sb strings.Builder
	for _, s := range p {
		sb.WriteString(s.Kind)
		sb.WriteByte(0)
		sb.WriteString(s.Name)
		sb.WriteByte(0)
	}
	return sb.String()
}

// asmImportParserRevision spells the normalizer's parser version ("offline-openapi/2") as the opaque id the ledger
// requires ("offline-openapi-2").
func asmImportParserRevision(v string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			return r
		}
		return '-'
	}, v)
}

// asmImportToken spells a fixed revision name (ours, never document content) as a revision key member.
func asmImportToken(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, strings.ToLower(s))
}

// asmImportRevisionID is the revision id of an import: the origin, the scope revision, the parser and policy revisions
// (spelled as tokens) and the sorted opaque keys of the operations and parameters. It covers every input of the
// repository's content digest, so the same normalized content is a replay and other content (or another scope or parser)
// is another revision, never a conflict. No document byte reaches it.
//
// The claims (by parameter id) are keyed too, because they are part of the repository's content digest: two documents
// that differ only in a declared type are two revisions, never a conflict. A result without claims keys exactly as before
// claims were carried, given the same parser revision. The parser revision is keyed, so a parser bump
// (offline-openapi/2 added formats and presence flags) gives every document one new revision id once; importing it again
// after that is a replay, and a revision stored by an older parser is never a conflict.
func asmImportRevisionID(originID, scopeRev, parser string, opIDs, paramIDs []string, claims map[string][]db.APIIngestClaim) (string, error) {
	return asmSpecRevisionID(asmImportSource, originID, scopeRev, parser, opIDs, paramIDs, claims, nil)
}

// asmImportRevisionIDWithAuth is asmImportRevisionID with the documented auth claims of the operations (by operation id,
// #442) keyed too, after the parameter claims, because they are part of the repository's content digest: two documents
// that differ only in their security are two revisions, never a conflict. A result without auth claims keys exactly as
// asmImportRevisionID did before #442, so re-importing such a document is a replay.
func asmImportRevisionIDWithAuth(originID, scopeRev, parser string, opIDs, paramIDs []string, claims, opClaims map[string][]db.APIIngestClaim) (string, error) {
	return asmSpecRevisionID(asmImportSource, originID, scopeRev, parser, opIDs, paramIDs, claims, opClaims)
}

// asmSpecRevisionID is asmImportRevisionIDWithAuth for the source src: its policy is keyed, its domain and prefix name
// the id. For asmImportSource it is exactly the import's revision id.
func asmSpecRevisionID(src asmSpecSource, originID, scopeRev, parser string, opIDs, paramIDs []string, claims, opClaims map[string][]db.APIIngestClaim) (string, error) {
	return asmSpecRevisionIDWithResponses(src, originID, scopeRev, parser, opIDs, paramIDs, claims, opClaims, nil)
}

// asmSpecRevisionIDWithResponses is asmSpecRevisionID with the response sets (#324, by operation id) keyed too, after
// the operation claims, because they are part of the repository's content digest ("api-revision/v5"): two documents
// that differ only in a response, its content flag or its description are two revisions, never a conflict. A set keys
// its status token and, per declaration, the selector, the content flag and the description status as tokens; a
// retained description is keyed by the SHA-256 of the stored text, never the text, and a withheld one is not keyed
// at all (it was never read into the result). The stored text is readable by the same readers as the revision id, so
// its digest confirms nothing that the export does not show. Without sets it keys exactly as asmSpecRevisionID did.
func asmSpecRevisionIDWithResponses(src asmSpecSource, originID, scopeRev, parser string, opIDs, paramIDs []string, claims, opClaims map[string][]db.APIIngestClaim,
	responses map[string]*db.APIIngestResponseSet) (string, error) {
	ops := append([]string(nil), opIDs...)
	params := append([]string(nil), paramIDs...)
	sort.Strings(ops)
	sort.Strings(params)
	members := append([]string{"origin", originID, "scope", scopeRev, "parser", asmImportToken(parser), "policy", asmImportToken(src.Policy), "ops"}, ops...)
	members = append(append(members, "params"), params...)
	if len(claims) > 0 {
		members = append(members, "claims")
		for _, id := range params {
			var toks []string
			for _, c := range claims[id] {
				tok, ok := asmImportClaimToken(c)
				if !ok {
					return "", errors.New("claim not keyable")
				}
				if tok != "" {
					toks = append(toks, tok)
				}
			}
			if len(toks) == 0 {
				continue
			}
			sort.Strings(toks)
			members = append(append(members, id), toks...)
		}
	}
	if len(opClaims) > 0 {
		members = append(members, "op_claims")
		for _, id := range ops {
			var toks []string
			for _, c := range opClaims[id] {
				tok, ok := asmImportAuthTokens[c.Value]
				if !ok || c.Kind != asm.APIOperationClaimKindAuth {
					return "", errors.New("operation claim not keyable")
				}
				toks = append(toks, tok)
			}
			if len(toks) == 0 {
				continue
			}
			sort.Strings(toks)
			members = append(append(members, id), toks...)
		}
	}
	if len(responses) > 0 {
		members = append(members, "responses")
		for _, id := range ops {
			set := responses[id]
			if set == nil {
				continue
			}
			members = append(members, id, "rs_"+set.Status)
			decls := append([]db.APIIngestResponseDeclaration(nil), set.Declarations...)
			sort.Slice(decls, func(i, j int) bool { return decls[i].Selector < decls[j].Selector })
			for _, d := range decls {
				content := "c0"
				if d.DeclaresContent {
					content = "c1"
				}
				members = append(members, "s_"+strings.ToLower(d.Selector), content, "d_"+d.DescriptionStatus)
				if d.DescriptionStatus == asm.OfflineOpenAPIDescriptionRetained {
					sum := sha256.Sum256([]byte(d.Description))
					members = append(members, hex.EncodeToString(sum[:]))
				}
			}
		}
	}
	k, err := asm.APIRevisionContentKey(src.Domain, members...)
	if err != nil {
		return "", err
	}
	return src.Prefix + k[:40], nil
}
