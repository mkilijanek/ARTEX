package server

import (
	"context"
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
//     webhooks, security data and vendor extensions are inert (the normalizer never copies them), and the origin mapping
//     is checked against the schedule's scope offline (no DNS);
//   - the raw document is never stored, logged or hashed: the revision id keys only the opaque identity keys of the
//     normalized result and fixed tokens, so a low-entropy secret in the document cannot be confirmed from it;
//   - documented facts only: SourceKind "specification" writes the documented_* columns and fact_kind "documented"; the
//     observed side is never touched;
//   - coverage is always "partial": a declared document never proves the live API complete, so an import never produces a
//     documented removal;
//   - provenance: the source id names the import source of the mapped origin, the revision id names the normalized
//     content, the parser revision is asm.OfflineOpenAPIParserVersion (spelled as an opaque id).
//
// What the repository cannot carry yet (no column in migration 5012): the declared types, requiredness and the
// complete/partial/unknown status of a parameter or schema node, and the omission manifest of the import.

const (
	asmImportPolicyRevision = "asm-offline-openapi-import-v1"
	// asmImportTimeout is the #314 initial import deadline (normalization and ingest).
	asmImportTimeout = 10 * time.Second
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
	if !asmImportInScope(base, mapping.Host) || (mapping.VHost != "" && !asmImportInScope(base, mapping.VHost)) {
		return "", errASMImportScope
	}
	scopeRev, err := asm.APIScopeRevision(base)
	if err != nil {
		return "", errASMImportSchedule
	}
	ctx, cancel := context.WithTimeout(ctx, asmImportTimeout)
	defer cancel()
	res, err := asm.NormalizeOfflineOpenAPI(ctx, doc, asm.DefaultOfflineOpenAPILimits(), mapping,
		asm.OfflineOpenAPIPolicy{ApprovePath: asmImportPathPolicy, ApproveName: asmAPIFieldPolicy})
	if err != nil {
		return "", errASMImportRejected
	}
	in, err := asmImportRevision(res, mapping, scopeRev, s.asmRT().clock.Now().UTC())
	if err != nil {
		return "", errASMImportRejected
	}
	if _, err := s.m.pg.IngestAPIRevision(ctx, in); err != nil {
		return "", fmt.Errorf("%w: %w", errASMImportStore, asmImportStoreCause(err))
	}
	return in.RevisionID, nil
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

// asmImportRevision maps a normalized result to one documented revision. It performs no I/O. The identities are rebuilt
// from the normalized fields and must reproduce the normalizer's keys; a mismatch is refused, never stored.
func asmImportRevision(res asm.OfflineOpenAPIResult, mapping asm.APIOriginIdentity, scopeRev string, now time.Time) (db.APIRevisionInput, error) {
	sid, org := mapping.ScheduleID, res.Origin
	if org.ID == "" || org.ScheduleID != sid {
		return db.APIRevisionInput{}, errors.New("origin mismatch")
	}
	in := db.APIRevisionInput{ScheduleID: sid, SourceID: "import-" + org.ID, SourceKind: "specification", Coverage: "partial",
		ScopeRevision: scopeRev, ParserRevision: asmImportParserRevision(res.ParserVersion), PolicyRevision: asmImportPolicyRevision, ObservedAt: now}
	seen := map[string]bool{}
	var opIDs, paramIDs []string
	addParam := func(id string, p asm.APIParameterIdentity) error {
		key, err := asm.APIParameterKey(p)
		if err != nil || key != id {
			return errors.New("parameter identity mismatch")
		}
		if seen[key] {
			return nil
		}
		seen[key] = true
		paramIDs = append(paramIDs, key)
		in.Parameters = append(in.Parameters, db.APIIngestParameter{Identity: p})
		return nil
	}
	addBodies := func(base asm.APIParameterIdentity, bodies []asm.OfflineOpenAPIBody) error {
		for _, b := range bodies {
			for _, n := range b.Nodes {
				p := base
				p.Location, p.MediaType, p.BodyPath = "body", b.MediaType, n.Path
				if err := addParam(n.ID, p); err != nil {
					return err
				}
			}
		}
		return nil
	}
	origin := mapping
	for _, op := range res.Operations {
		ident := asm.APIOperationIdentity{ScheduleID: sid, ServiceID: org.ID, Method: op.Method, Kind: asm.APIDeclaredTemplate, SafePath: op.Path}
		key, err := asm.APIOperationKey(ident)
		if err != nil || key != op.ID || seen[key] {
			return db.APIRevisionInput{}, errors.New("operation identity mismatch")
		}
		seen[key] = true
		opIDs = append(opIDs, key)
		in.Operations = append(in.Operations, db.APIIngestOperation{Identity: ident, Origin: &origin})
		for _, p := range op.Parameters {
			if err := addParam(p.ID, asm.APIParameterIdentity{ScheduleID: sid, OperationID: key, Direction: "request", Location: p.Location, Name: p.Name}); err != nil {
				return db.APIRevisionInput{}, err
			}
		}
		if op.RequestBody != nil {
			if err := addBodies(asm.APIParameterIdentity{ScheduleID: sid, OperationID: key, Direction: "request"}, op.RequestBody.Bodies); err != nil {
				return db.APIRevisionInput{}, err
			}
		}
		for _, r := range op.Responses {
			for _, h := range r.Headers {
				if err := addParam(h.ID, asm.APIParameterIdentity{ScheduleID: sid, OperationID: key, Direction: "response", ResponseSelector: r.Selector,
					Location: "header", Name: h.Name}); err != nil {
					return db.APIRevisionInput{}, err
				}
			}
			if err := addBodies(asm.APIParameterIdentity{ScheduleID: sid, OperationID: key, Direction: "response", ResponseSelector: r.Selector}, r.Bodies); err != nil {
				return db.APIRevisionInput{}, err
			}
		}
	}
	rid, err := asmImportRevisionID(org.ID, scopeRev, in.ParserRevision, opIDs, paramIDs)
	if err != nil {
		return db.APIRevisionInput{}, err
	}
	in.RevisionID = rid
	for i := range in.Operations {
		in.Operations[i].EvidenceRef = rid
	}
	for i := range in.Parameters {
		in.Parameters[i].EvidenceRef = rid
	}
	return in, nil
}

// asmImportParserRevision spells the normalizer's parser version ("offline-openapi/1") as the opaque id the ledger
// requires ("offline-openapi-1").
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
func asmImportRevisionID(originID, scopeRev, parser string, opIDs, paramIDs []string) (string, error) {
	ops := append([]string(nil), opIDs...)
	params := append([]string(nil), paramIDs...)
	sort.Strings(ops)
	sort.Strings(params)
	members := append([]string{"origin", originID, "scope", scopeRev, "parser", asmImportToken(parser), "policy", asmImportToken(asmImportPolicyRevision), "ops"}, ops...)
	members = append(append(members, "params"), params...)
	k, err := asm.APIRevisionContentKey("offline_import", members...)
	if err != nil {
		return "", err
	}
	return "imp-" + k[:40], nil
}
