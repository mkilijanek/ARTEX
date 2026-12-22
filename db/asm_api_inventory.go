package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/mkilijanek/artex/asm"
)

// Durable, schedule-scoped API inventory and source revision ledger (migration 5012, issue #320, parent #314).
//
// The layer stores only sanitized identity metadata and opaque evidence references. It never receives or stores a raw URL,
// query, header, cookie, body, example or specification text. Keys are recomputed here from the identities with the
// functions of package asm, so a caller cannot store a key that does not belong to the schedule and the content it names.
// It adds no route and no network capability.
//
// Contract:
//   - IngestAPIRevision is one transaction. An exact replay (same source, revision id and digest) is a no-op; the same
//     revision id with other content is ErrAPIRevisionConflict; concurrent revisions of one source are serialized by a row
//     lock on the source, so sequence numbers are gapless and a replay racing the first delivery is a no-op.
//   - first/last seen only move outwards (LEAST/GREATEST), whatever the arrival order.
//   - A row is never deleted or hidden because a later revision does not list it. documented_removed is history in the
//     revision's change list (only between complete revisions of one specification, by asm.DiffAPIRevision), not a mutation
//     of the operation.
//   - Baselines (#422). A specification revision is compared with the latest complete revision of the source; one that has
//     none (an offline import is always partial, #323 G2) records its previous revision as the baseline, against which the
//     membership is incomparable and the documented schema claims are compared (loadAPIDocumentedAnchor). An
//     observation revision (a scan, always partial) is compared with what the source already knew (loadAPIObservedKnowledge:
//     the newest earlier partial or complete revision of another run as the recorded baseline, the observed inventory as
//     its membership) and records additions only, never a removal; the first run of a source records none. The ledger row stores the comparison and the baseline. Stored revisions
//     are never recomputed.
//   - Documented (specification) and observed (scan) facts are separate columns and separate revisions.
//   - Schema claims (migration 5013, issue #323) are part of the revision: they are in its digest (only when present, see
//     apiRevisionDigestInput), stored with it in the same transaction and pruned with its details (asm_api_schema.go).
//     So are the documented operation claims (migration 5019, issue #442; asm_api_operation_claims.go).
//   - Retention is split in two. The DETAILS of a revision (its observations and changes) are kept for the newest
//     revisions per source plus the latest complete one (the baseline of the comparison); operations and parameters are
//     kept. The compact LEDGER row of a revision (id, digest, coverage, scope/parser/policy revision, counts, seq)
//     survives the retention of its details, so a replay of a revision whose details were pruned is still an exact-replay
//     no-op (or ErrAPIRevisionConflict if the content differs); it is never stored again as a new revision. The ledger has
//     its own bound, APILedgerMaxRevisions per source: the ingest refuses the next revision with ErrAPILedgerFull instead of
//     forgetting an identity. A replay does not restore pruned details (APIIngestResult.DetailsPruned says so).
//   - Concurrency. Lock order is fixed: the schedule advisory lock first, then the source row (FOR UPDATE), then the
//     inventory rows. The schedule lock serializes the ingests of one schedule, which makes the per-schedule limits exact
//     under READ COMMITTED and removes upsert deadlocks between sources of a schedule; ingests of other schedules do not
//     wait for it. A transaction the database aborts as a deadlock (40P01) or a serialization failure (40001) is retried
//     as a whole, at most apiIngestAttempts times, and then fails with ErrAPIIngestAborted. A canceled context is never
//     retried.
//   - Trust. The repository is NOT an authority for authorization or completeness. It does not know whether the source was
//     authorized for the schedule, whether the scope revision is the current one, or whether coverage was reported
//     honestly. A successful ingest means "this sanitized revision is stored", never "the source is authorized" or "the
//     inventory is complete". The caller (the scan lifecycle or the import path, #322) must authorize source and scope
//     before it calls, and must say partial when it is partial.

var (
	// ErrAPIRevisionConflict: the revision id exists with other content or another source kind, or the operation was
	// stored under another origin.
	ErrAPIRevisionConflict = errors.New("asm api inventory: conflicting source revision")
	// ErrAPIRevisionInvalid: the input is not a valid, already sanitized revision.
	ErrAPIRevisionInvalid = errors.New("asm api inventory: invalid source revision")
	// ErrAPIScheduleNotFound: the schedule does not exist (or the run belongs to another schedule).
	ErrAPIScheduleNotFound = errors.New("asm api inventory: schedule not found")
	// ErrAPIInventoryLimit: the schedule reached its bounded number of operations or parameters.
	ErrAPIInventoryLimit = errors.New("asm api inventory: inventory limit reached")
	// ErrAPICursor: the keyset cursor is malformed.
	ErrAPICursor = errors.New("asm api inventory: invalid cursor")
	// ErrAPILedgerFull: the source holds APILedgerMaxRevisions revisions; a new revision id is refused (never forgotten).
	ErrAPILedgerFull = errors.New("asm api inventory: revision ledger of the source is full")
	// ErrAPIIngestAborted: the database aborted the transaction (deadlock or serialization failure) on every attempt.
	// Nothing was written; the caller may retry later.
	ErrAPIIngestAborted = errors.New("asm api inventory: ingest aborted by the database after retries")
	// ErrAPINotFound: the operation, source or revision does not exist in the schedule (another schedule's ids are
	// indistinguishable from ids that do not exist).
	ErrAPINotFound = errors.New("asm api inventory: not found")
)

const (
	// APIRetainRevisions is the default number of newest revisions kept per source.
	APIRetainRevisions = 100
	// APIListDefault and APIListMax are the page sizes of the scoped reads.
	APIListDefault = 100
	APIListMax     = 200

	// APILedgerMaxRevisions is the bound of the revision ledger of one source.
	APILedgerMaxRevisions = 10000

	apiMaxOperationsPerSchedule = 50000
	apiMaxParametersPerSchedule = 500000
	apiMaxOperationsPerRevision = 2000
	apiMaxParamsPerRevision     = 20000

	// apiIngestAttempts bounds the retries of a transaction the database aborted (deadlock, serialization failure).
	apiIngestAttempts = 3
	// apiLockClass is the first key of the advisory lock that serializes the ingests of one schedule ("APIN").
	apiLockClass = 0x4150494e
)

var (
	apiIDRE     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	apiEvidence = regexp.MustCompile(`^([A-Za-z0-9_-]{1,128})?$`)
	apiDigestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// apiIngestOptions carries the limits and the fault hook of one ingest. The zero value means production behaviour. Only
// the unexported ingestAPIRevision accepts it, so no production caller can reach the hook, and there is no package-level
// state: concurrent tests with different options cannot influence each other.
type apiIngestOptions struct {
	maxOperations int // per schedule; zero means apiMaxOperationsPerSchedule
	maxParameters int // per schedule; zero means apiMaxParametersPerSchedule
	maxLedger     int // revisions per source; zero means APILedgerMaxRevisions
	// fault may fail the ingest after a stage so that the rollback can be proved. Nil in production.
	fault func(stage string) error
}

func (o apiIngestOptions) resolve() apiIngestOptions {
	if o.maxOperations <= 0 {
		o.maxOperations = apiMaxOperationsPerSchedule
	}
	if o.maxParameters <= 0 {
		o.maxParameters = apiMaxParametersPerSchedule
	}
	if o.maxLedger <= 0 {
		o.maxLedger = APILedgerMaxRevisions
	}
	return o
}

func (o apiIngestOptions) stage(name string) error {
	if o.fault != nil {
		return o.fault(name)
	}
	return nil
}

// APIIngestOperation is one operation of a revision: the sanitized identity, the optional origin and the reference of the
// restricted evidence that supports it (opaque, never evidence content).
type APIIngestOperation struct {
	Identity    asm.APIOperationIdentity
	Origin      *asm.APIOriginIdentity
	EvidenceRef string
	// Claims are the documented operation claims of the operation in this revision (migration 5019, issue #442): Kind
	// asm.APIOperationClaimKindAuth with a token of the closed set asm.APIAuthTokens. Only a specification revision may
	// carry them.
	Claims []APIIngestClaim
	// Responses is what the operation declares about its responses in this revision (migration 5024, issue #324); nil
	// stores no set, so the operation's responses stay unknown. Only a specification revision may carry it.
	Responses *APIIngestResponseSet
}

// APIIngestParameter is one parameter of a revision; its identity names the operation, which must be in the revision.
type APIIngestParameter struct {
	Identity    asm.APIParameterIdentity
	EvidenceRef string
	// Claims are the sanitized schema claims of the parameter in this revision (migration 5013, issue #323). Their fact is
	// the fact of the revision (documented for a specification, observed for an observation); see APIIngestClaim.
	Claims []APIIngestClaim
}

// APIRevisionInput is one already authorized source revision. The repository does not authorize the source; the caller
// must have verified source, scope and completeness (see asm.APIRevision).
type APIRevisionInput struct {
	ScheduleID     int64
	SourceID       string
	SourceKind     string // specification or observation
	RevisionID     string
	ScopeRevision  string
	ParserRevision string
	PolicyRevision string
	Coverage       string // complete, partial, failed, not_tested
	// PartialReason is why a partial revision is partial: "" or one of the APIPartial* fixed tokens (migration 5014).
	// Only a partial revision may carry one. It is not part of the digest (see IngestAPIRevision).
	PartialReason string
	RunID         *int64 // optional provenance; must belong to ScheduleID
	ObservedAt    time.Time
	Operations    []APIIngestOperation
	Parameters    []APIIngestParameter
	// Retain is the number of newest revisions kept for the source; zero means APIRetainRevisions.
	Retain int
}

// Partial reasons (migration 5014): why an observation revision is partial. Fixed tokens only, never target text; these
// are exactly the reasons the scanner-side inventory produces for a revision it stores (server/asm_api_scan.go).
const (
	APIPartialBodyNotRead      = "body_not_read"      // the probe reads no body (header names only)
	APIPartialBodyTruncated    = "body_truncated"     // the body was cut by the read cap: no body field is claimed
	APIPartialBodyUnparsed     = "body_unparsed"      // the body is not valid JSON: no body field is claimed
	APIPartialBodyFieldsCapped = "body_fields_capped" // more body fields than the per-observation cap: the rest is omitted
	APIPartialBodyRedacted     = "body_redacted"      // a subtree was suppressed (secret-like or value-like names, a map keyed by data)
)

var apiPartialReasons = map[string]bool{APIPartialBodyNotRead: true, APIPartialBodyTruncated: true, APIPartialBodyUnparsed: true,
	APIPartialBodyFieldsCapped: true, APIPartialBodyRedacted: true}

// APIIngestResult says what the ingest did.
type APIIngestResult struct {
	Replay bool // the revision was already stored with identical content; nothing changed
	// DetailsPruned is set on a replay of a revision whose observations and changes the retention already removed: the
	// replay is a no-op, the details are not restored.
	DetailsPruned bool
	Seq           int64               // sequence of the revision in its source
	Diff          asm.APIRevisionDiff // the comparison with the latest complete revision (empty for a replay)
	// SchemaDiff is the field-level comparison of the claims with the same baseline (empty for a replay). An observation
	// source without a complete revision compares its observed types with the newest earlier kept partial revision
	// instead, so SchemaDiff.BaselineID may name a revision that Diff does not.
	SchemaDiff asm.APISchemaDiff
	// OperationClaimChanges are the documented operation claim values this revision adds against its baseline (migration
	// 5019, asm.DiffAPIOperationClaims); empty for a replay, a first revision or a baseline without operation claims.
	OperationClaimChanges []asm.APIOperationClaimChange
}

type apiOpRec struct {
	OperationID string  `json:"operation_id"`
	ServiceID   string  `json:"service_id"`
	OriginID    *string `json:"origin_id"`
	Method      string  `json:"method"`
	Kind        string  `json:"kind"`
	SafePath    string  `json:"safe_path"`
	EvidenceRef string  `json:"evidence_ref"`
}

type apiParamRec struct {
	ParameterID      string          `json:"parameter_id"`
	OperationID      string          `json:"operation_id"`
	Direction        string          `json:"direction"`
	ResponseSelector string          `json:"response_selector"`
	Location         string          `json:"location"`
	Name             string          `json:"name"`
	MediaType        string          `json:"media_type"`
	BodyPath         json.RawMessage `json:"body_path"`
	EvidenceRef      string          `json:"evidence_ref"`
}

type apiOriginRec struct {
	OriginID string `json:"origin_id"`
	Scheme   string `json:"scheme"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	BasePath string `json:"base_path"`
	VHost    string `json:"vhost"`
}

type apiPrepared struct {
	in      APIRevisionInput
	rev     asm.APIRevision
	origins []apiOriginRec
	ops     []apiOpRec
	params  []apiParamRec
	// digestInput is the canonical content of the revision; the digest is its SHA-256, computed by PostgreSQL inside the
	// transaction (sha256(bytea)) so that the content identity is one value of the ledger, not a Go-side password-style hash.
	digestInput []byte
	fact        string
	// claims are the deduplicated schema claims of the revision, sorted by parameter, kind and value.
	claims []asm.APISchemaClaim
	// opClaims are the deduplicated documented operation claims of the revision, sorted by operation, kind and value.
	opClaims []asm.APIOperationClaim
	// respSets and respDecls are the response sets and declarations of the revision (migration 5024), sorted by
	// operation (and selector).
	respSets  []apiRespSetRec
	respDecls []apiRespDeclRec
}

func factKind(sourceKind string) string {
	if sourceKind == "specification" {
		return "documented"
	}
	return "observed"
}

// prepareAPIRevision validates the input, recomputes every key and builds the digest. It touches no database.
func prepareAPIRevision(in APIRevisionInput) (*apiPrepared, error) {
	bad := func() (*apiPrepared, error) { return nil, ErrAPIRevisionInvalid }
	if in.ScheduleID <= 0 || !apiIDRE.MatchString(in.SourceID) || !apiIDRE.MatchString(in.RevisionID) || in.ObservedAt.IsZero() ||
		len(in.Operations) > apiMaxOperationsPerRevision || len(in.Parameters) > apiMaxParamsPerRevision || in.Retain < 0 {
		return bad()
	}
	if in.SourceKind != "specification" && in.SourceKind != "observation" {
		return bad()
	}
	if in.PartialReason != "" && (in.Coverage != "partial" || !apiPartialReasons[in.PartialReason]) {
		return bad()
	}
	p := &apiPrepared{in: in, fact: factKind(in.SourceKind)}
	p.rev = asm.APIRevision{ScheduleID: in.ScheduleID, SourceID: in.SourceID, SourceKind: in.SourceKind, RevisionID: in.RevisionID,
		ScopeRevision: in.ScopeRevision, ParserRevision: in.ParserRevision, PolicyRevision: in.PolicyRevision, Coverage: in.Coverage}
	origins := map[string]apiOriginRec{}
	for _, o := range in.Operations {
		if o.Identity.ScheduleID != in.ScheduleID || !apiEvidence.MatchString(o.EvidenceRef) {
			return bad()
		}
		id, err := asm.APIOperationKey(o.Identity)
		if err != nil {
			return bad()
		}
		rec := apiOpRec{OperationID: id, ServiceID: o.Identity.ServiceID, Method: o.Identity.Method, Kind: o.Identity.Kind,
			SafePath: o.Identity.SafePath, EvidenceRef: o.EvidenceRef}
		if o.Origin != nil {
			if o.Origin.ScheduleID != in.ScheduleID {
				return bad()
			}
			org, err := asm.NewAPIOrigin(*o.Origin)
			if err != nil {
				return bad()
			}
			rec.OriginID = &org.ID
			origins[org.ID] = apiOriginRec{OriginID: org.ID, Scheme: org.Scheme, Host: org.Host, Port: org.Port, BasePath: org.BasePath, VHost: org.VHost}
		}
		p.ops = append(p.ops, rec)
		p.rev.Operations = append(p.rev.Operations, id)
		if err := p.addOperationClaims(id, o.Claims); err != nil {
			return bad()
		}
		if err := p.addResponses(id, o.Responses); err != nil {
			return bad()
		}
	}
	for _, q := range in.Parameters {
		if q.Identity.ScheduleID != in.ScheduleID || !apiEvidence.MatchString(q.EvidenceRef) {
			return bad()
		}
		id, err := asm.APIParameterKey(q.Identity)
		if err != nil {
			return bad()
		}
		selector := q.Identity.ResponseSelector
		if q.Identity.Direction == "response" && selector == "" {
			selector = "unknown" // the key treats an empty response selector as unknown
		}
		path := q.Identity.BodyPath
		if path == nil {
			path = []asm.APIPathSegment{}
		}
		raw, err := json.Marshal(path)
		if err != nil {
			return bad()
		}
		media, name := q.Identity.MediaType, q.Identity.Name
		if q.Identity.Location == "header" {
			name = strings.ToLower(name) // the key lowercases header names
		}
		if q.Identity.Location == "body" {
			mt, _, merr := mime.ParseMediaType(media) // the key stores the bare lowercase media type
			if merr != nil {
				return bad()
			}
			media = mt
		}
		p.params = append(p.params, apiParamRec{ParameterID: id, OperationID: q.Identity.OperationID, Direction: q.Identity.Direction,
			ResponseSelector: selector, Location: q.Identity.Location, Name: name, MediaType: media, BodyPath: raw, EvidenceRef: q.EvidenceRef})
		p.rev.Parameters = append(p.rev.Parameters, asm.APIRevisionParameter{ID: id, OperationID: q.Identity.OperationID})
		if err := p.addClaims(id, q.Claims); err != nil {
			return bad()
		}
	}
	// Membership, coverage, enums and parent links are validated by the contract of #319.
	if _, err := asm.DiffAPIRevision(nil, p.rev); err != nil {
		return bad()
	}
	if err := p.validateClaims(); err != nil {
		return bad()
	}
	if err := p.validateOperationClaims(); err != nil {
		return bad()
	}
	if err := p.validateResponses(); err != nil {
		return bad()
	}
	for _, o := range origins {
		p.origins = append(p.origins, o)
	}
	sort.Slice(p.origins, func(i, j int) bool { return p.origins[i].OriginID < p.origins[j].OriginID })
	sort.Slice(p.ops, func(i, j int) bool { return p.ops[i].OperationID < p.ops[j].OperationID })
	sort.Slice(p.params, func(i, j int) bool { return p.params[i].ParameterID < p.params[j].ParameterID })
	p.digestInput = apiRevisionDigestInput(p)
	return p, nil
}

// apiRevisionDigestInput is the canonical content identity of a revision: source kind, scope/parser/policy revision, coverage, the
// operations with their origin and the parameters with their operation. Evidence references are provenance pointers, not
// content, and the observation time is delivery metadata: neither is part of the digest.
//
// Versioning (D1 of #323): a revision without schema claims is hashed exactly as before migration 5013 ("api-revision/v2",
// byte for byte), so every stored revision replays as a no-op. A revision with claims is hashed as "api-revision/v3" with
// the sorted claims (parameter, kind, value, confidence) appended; the same revision id with other claims is a conflict.
// A revision with documented operation claims (migration 5019, #442) is hashed as "api-revision/v4" with the parameter
// claims (possibly none) and the sorted operation claims (operation, kind, value, confidence) appended; one without any
// keeps its v2 or v3 hash, byte for byte, so the revisions stored before 5019 still replay as no-ops. A revision with
// response sets (migration 5024, #324) is hashed as "api-revision/v5" with the claims and operation claims (possibly
// none), the sorted sets (operation, status) and the sorted declarations (operation, selector, content flag, description
// status, retained description) appended; one without any keeps its v2, v3 or v4 hash, byte for byte.
func apiRevisionDigestInput(p *apiPrepared) []byte {
	ops := make([][2]string, len(p.ops))
	for i, o := range p.ops {
		origin := ""
		if o.OriginID != nil {
			origin = *o.OriginID
		}
		ops[i] = [2]string{o.OperationID, origin}
	}
	// The members are taken from the sanitized membership of the revision (opaque digests of identities), not from the
	// parameter records that carry names.
	params := make([][2]string, len(p.rev.Parameters))
	for i, q := range p.rev.Parameters {
		params[i] = [2]string{q.ID, q.OperationID}
	}
	sort.Slice(params, func(i, j int) bool { return params[i][0] < params[j][0] })
	if len(p.claims) == 0 && len(p.opClaims) == 0 && len(p.respSets) == 0 {
		b, _ := json.Marshal([]any{"api-revision/v2", p.in.SourceKind, p.in.ScopeRevision, p.in.ParserRevision, p.in.PolicyRevision, p.in.Coverage, ops, params})
		return b
	}
	claims := make([][4]string, len(p.claims))
	for i, c := range p.claims {
		claims[i] = [4]string{c.ParameterID, c.Kind, c.Value, c.Confidence}
	}
	if len(p.opClaims) == 0 && len(p.respSets) == 0 {
		b, _ := json.Marshal([]any{"api-revision/v3", p.in.SourceKind, p.in.ScopeRevision, p.in.ParserRevision, p.in.PolicyRevision, p.in.Coverage, ops, params, claims})
		return b
	}
	opClaims := make([][4]string, len(p.opClaims))
	for i, c := range p.opClaims {
		opClaims[i] = [4]string{c.OperationID, c.Kind, c.Value, c.Confidence}
	}
	if len(p.respSets) > 0 {
		sets, decls := p.apiResponseDigest()
		b, _ := json.Marshal([]any{"api-revision/v5", p.in.SourceKind, p.in.ScopeRevision, p.in.ParserRevision, p.in.PolicyRevision, p.in.Coverage, ops, params, claims, opClaims, sets, decls})
		return b
	}
	b, _ := json.Marshal([]any{"api-revision/v4", p.in.SourceKind, p.in.ScopeRevision, p.in.ParserRevision, p.in.PolicyRevision, p.in.Coverage, ops, params, claims, opClaims})
	return b
}

// mapAPIError turns the constraint errors that mean "wrong scope" into ErrAPIScheduleNotFound and leaves the others.
func mapAPIError(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23503" {
		return ErrAPIScheduleNotFound
	}
	return err
}

// IngestAPIRevision stores one source revision, its membership, observations and the changes against the baseline of the
// same source (the contract at the top of this file says which), in one transaction.
func (d *DB) IngestAPIRevision(ctx context.Context, in APIRevisionInput) (APIIngestResult, error) {
	return d.ingestAPIRevision(ctx, in, apiIngestOptions{})
}

// ingestAPIRevision is IngestAPIRevision with injectable limits and fault hook (tests only). It validates once, then runs
// the transaction, retrying the whole transaction only when the database aborts it as a deadlock or serialization failure.
func (d *DB) ingestAPIRevision(ctx context.Context, in APIRevisionInput, opt apiIngestOptions) (APIIngestResult, error) {
	p, err := prepareAPIRevision(in)
	if err != nil {
		return APIIngestResult{}, err
	}
	opt = opt.resolve()
	for attempt := 1; ; attempt++ {
		res, err := d.ingestAPIRevisionOnce(ctx, p, opt)
		if err == nil || !apiRetryable(err) || ctx.Err() != nil {
			return res, err
		}
		if attempt >= apiIngestAttempts {
			return APIIngestResult{}, fmt.Errorf("%w (%d attempts): %v", ErrAPIIngestAborted, attempt, err)
		}
		select {
		case <-ctx.Done():
			return APIIngestResult{}, ctx.Err()
		case <-time.After(time.Duration(attempt) * 20 * time.Millisecond):
		}
	}
}

// apiRetryable reports a database abort that leaves no trace and is safe to repeat: deadlock_detected (40P01) and
// serialization_failure (40001). The ingest is idempotent per revision, so a repeat cannot store a revision twice.
func apiRetryable(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && (pe.Code == "40P01" || pe.Code == "40001")
}

func (d *DB) ingestAPIRevisionOnce(ctx context.Context, p *apiPrepared, opt apiIngestOptions) (res APIIngestResult, err error) {
	in := p.in
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	// Lock order: schedule advisory lock, then the source row, then the inventory rows. Every writer uses this order.
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, int32(apiLockClass), int32(in.ScheduleID)); err != nil {
		return res, err
	}
	// The source row exists before it is locked. A schedule that does not exist fails the foreign key here.
	if _, err = tx.ExecContext(ctx, `INSERT INTO asm_api_sources(schedule_id, source_id, source_kind) VALUES ($1, $2, $3)
ON CONFLICT DO NOTHING`, in.ScheduleID, in.SourceID, in.SourceKind); err != nil {
		return res, mapAPIError(err)
	}
	var kind string
	var lastSeq int64
	// FOR UPDATE keeps the source row stable for the revision; a racing replay waits and then finds the revision.
	if err = tx.QueryRowContext(ctx, `SELECT source_kind, last_seq FROM asm_api_sources WHERE schedule_id = $1 AND source_id = $2 FOR UPDATE`,
		in.ScheduleID, in.SourceID).Scan(&kind, &lastSeq); err != nil {
		return res, err
	}
	if kind != in.SourceKind {
		return res, ErrAPIRevisionConflict
	}
	var digest string
	if err = tx.QueryRowContext(ctx, `SELECT encode(sha256($1::bytea), 'hex')`, p.digestInput).Scan(&digest); err != nil {
		return res, err
	}
	// The ledger lookup comes first and does not depend on the details: a revision whose details were pruned is found here.
	var oldDigest, oldCoverage, oldReason string
	var oldSeq int64
	var oldPruned sql.NullTime
	switch qerr := tx.QueryRowContext(ctx, `SELECT digest, coverage, partial_reason, seq, details_pruned_at FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = $2 AND revision_id = $3`,
		in.ScheduleID, in.SourceID, in.RevisionID).Scan(&oldDigest, &oldCoverage, &oldReason, &oldSeq, &oldPruned); {
	case qerr == nil:
		// The partial reason is not in the digest: a revision stored before migration 5014 has none (""), so its replay
		// with a reason is still a no-op (the reason is not backfilled). Two different recorded reasons for one revision
		// id are a conflict, like two coverages.
		if oldDigest != digest || oldCoverage != in.Coverage || (oldReason != "" && oldReason != in.PartialReason) {
			return res, ErrAPIRevisionConflict
		}
		err = tx.Commit() // nothing was written
		return APIIngestResult{Replay: true, DetailsPruned: oldPruned.Valid, Seq: oldSeq,
			Diff:       asm.APIRevisionDiff{Comparison: "replay", RevisionID: in.RevisionID, Changes: []asm.APIRevisionChange{}},
			SchemaDiff: asm.APISchemaDiff{Comparison: "replay", RevisionID: in.RevisionID, Changes: []asm.APISchemaClaimChange{}}}, err
	case !errors.Is(qerr, sql.ErrNoRows):
		err = qerr
		return res, err
	}
	if lastSeq >= int64(opt.maxLedger) {
		err = ErrAPILedgerFull
		return res, err
	}
	if in.RunID != nil {
		var ok bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM asm_runs WHERE id = $1 AND schedule_id = $2)`, *in.RunID, in.ScheduleID).Scan(&ok); err != nil {
			return res, err
		}
		if !ok {
			err = ErrAPIScheduleNotFound
			return res, err
		}
	}
	// The baseline (#422, ADR 0021 2.3). A specification is compared with its latest complete revision, and that revision
	// also anchors its schema claim diff. An observation source (a scan, always partial) is compared with what it already
	// knew: loadAPIObservedKnowledge, read before this revision writes the inventory. Its schema claim diff keeps the
	// anchor of #409 (the newest earlier kept revision).
	var prev, schemaPrev *asm.APIRevision
	if p.fact == asm.APISchemaFactObserved {
		if prev, err = loadAPIObservedKnowledge(ctx, tx, p.rev, in.RevisionID, in.RunID); err == nil {
			schemaPrev, err = loadAPIObservedAnchor(ctx, tx, in.ScheduleID, in.SourceID, in.RevisionID)
		}
	} else {
		prev, err = loadAPIBaseline(ctx, tx, in.ScheduleID, in.SourceID)
		schemaPrev = prev
		if err == nil && prev == nil {
			// A specification without a complete revision (an offline import is always partial, #323 G2): its previous
			// revision is the recorded baseline, against which the membership is incomparable (a partial specification
			// proves no removal) and the documented claims are compared (additions only, #314 A11). The claims
			// are compared only when both revisions carry claims: a revision without any (stored before claims were
			// carried, or over the claim limit) says nothing about them, and comparing with it would invent changes.
			var last *asm.APIRevision
			if last, err = loadAPIDocumentedAnchor(ctx, tx, in.ScheduleID, in.SourceID, in.RevisionID); err == nil && last != nil {
				prev = last
				var has bool
				if len(p.claims) > 0 {
					has, err = apiRevisionHasClaims(ctx, tx, in.ScheduleID, in.SourceID, last.RevisionID)
				}
				if has {
					schemaPrev = last
				}
			}
		}
	}
	if err != nil {
		return res, err
	}
	diff, err := asm.DiffAPIRevision(prev, p.rev)
	if err != nil {
		err = ErrAPIRevisionInvalid
		return res, err
	}
	if err = p.writeInventory(ctx, tx, opt); err != nil {
		return res, err
	}
	if err = opt.stage("after_inventory"); err != nil {
		return res, err
	}
	seq := lastSeq + 1
	var baseline *string
	if diff.BaselineID != "" {
		baseline = &diff.BaselineID
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO asm_api_source_revisions(schedule_id, source_id, revision_id, seq, source_kind, fact_kind,
scope_revision, parser_revision, policy_revision, coverage, digest, operation_count, parameter_count, comparison, baseline_revision_id, run_id, observed_at,
partial_reason)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)`,
		in.ScheduleID, in.SourceID, in.RevisionID, seq, in.SourceKind, p.fact, in.ScopeRevision, in.ParserRevision, in.PolicyRevision,
		in.Coverage, digest, len(p.ops), len(p.params), diff.Comparison, baseline, in.RunID, in.ObservedAt, in.PartialReason); err != nil {
		return res, mapAPIError(err)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE asm_api_sources SET last_seq = $3 WHERE schedule_id = $1 AND source_id = $2`, in.ScheduleID, in.SourceID, seq); err != nil {
		return res, err
	}
	if err = p.writeObservations(ctx, tx); err != nil {
		return res, err
	}
	if err = p.writeChanges(ctx, tx, diff); err != nil {
		return res, err
	}
	// The schema claims and their changes are written in the same transaction, after the parameter observations that
	// their foreign key names.
	schemaDiff, err := p.diffSchema(ctx, tx, schemaPrev)
	if err != nil {
		return res, err
	}
	if err = p.writeClaims(ctx, tx); err != nil {
		return res, err
	}
	if err = opt.stage("after_claims"); err != nil {
		return res, err
	}
	if err = p.writeClaimChanges(ctx, tx, schemaDiff); err != nil {
		return res, err
	}
	// The documented operation claims (#442) follow the operation observations their foreign key names. Their changes are
	// computed against the baseline of the membership diff (the latest complete revision, else the previous revision of a
	// specification) when that revision carries operation claims too: one without any says nothing about them.
	opChanges, err := p.diffOperationClaims(ctx, tx, prev)
	if err != nil {
		return res, err
	}
	if err = p.writeOperationClaims(ctx, tx); err != nil {
		return res, err
	}
	if err = opt.stage("after_operation_claims"); err != nil {
		return res, err
	}
	if err = p.writeOperationClaimChanges(ctx, tx, opChanges); err != nil {
		return res, err
	}
	// The response declarations (#324) follow the operation observations their sets' foreign key names.
	if err = p.writeResponses(ctx, tx); err != nil {
		return res, err
	}
	if err = opt.stage("before_commit"); err != nil {
		return res, err
	}
	retain := in.Retain
	if retain == 0 {
		retain = APIRetainRevisions
	}
	if _, err = pruneAPIDetails(ctx, tx, in.ScheduleID, in.SourceID, retain); err != nil {
		return res, err
	}
	if err = tx.Commit(); err != nil {
		return res, err
	}
	return APIIngestResult{Seq: seq, Diff: diff, SchemaDiff: schemaDiff, OperationClaimChanges: opChanges}, nil
}

// loadAPIBaseline rebuilds the latest complete revision of the source from the ledger, or nil.
func loadAPIBaseline(ctx context.Context, tx *sql.Tx, schedule int64, source string) (*asm.APIRevision, error) {
	return loadAPIRevision(ctx, tx, schedule, source, `SELECT revision_id, source_kind, scope_revision, parser_revision, policy_revision, coverage, details_pruned_at
FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = $2 AND coverage = 'complete' ORDER BY seq DESC LIMIT 1`)
}

// loadAPIObservedAnchor rebuilds the newest revision of the source other than exclude with partial or complete coverage
// whose details are kept, or nil. It anchors the schema claim diff of an observation source (#409); failed and not tested
// revisions hold no membership and are never an anchor.
func loadAPIObservedAnchor(ctx context.Context, tx *sql.Tx, schedule int64, source, exclude string) (*asm.APIRevision, error) {
	return loadAPIRevision(ctx, tx, schedule, source, `SELECT revision_id, source_kind, scope_revision, parser_revision, policy_revision, coverage, details_pruned_at
FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = $2 AND revision_id <> $3 AND coverage IN ('partial', 'complete') AND details_pruned_at IS NULL
ORDER BY seq DESC LIMIT 1`, exclude)
}

// loadAPIDocumentedAnchor rebuilds the newest revision of a specification source other than exclude with partial or
// complete coverage, or nil when there is none or the retention removed its details (an older revision is never taken
// instead: it is not the document the new one replaces). It is the baseline of a specification that has no complete
// revision (#323 G2).
func loadAPIDocumentedAnchor(ctx context.Context, tx *sql.Tx, schedule int64, source, exclude string) (*asm.APIRevision, error) {
	return loadAPIRevision(ctx, tx, schedule, source, `SELECT revision_id, source_kind, scope_revision, parser_revision, policy_revision, coverage, details_pruned_at
FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = $2 AND details_pruned_at IS NULL AND seq = (
  SELECT max(seq) FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = $2 AND revision_id <> $3 AND coverage IN ('partial', 'complete'))`, exclude)
}

// apiRevisionHasClaims reports whether the revision stored any schema claim.
func apiRevisionHasClaims(ctx context.Context, tx *sql.Tx, schedule int64, source, revision string) (bool, error) {
	var ok bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM asm_api_schema_claims WHERE schedule_id = $1 AND source_id = $2 AND revision_id = $3)`,
		schedule, source, revision).Scan(&ok)
	return ok, err
}

// loadAPIObservedKnowledge is the membership baseline of an observation revision cur of run (#422): what the source already
// knew before it. A scan writes one revision per observed operation, so its newest earlier revision is usually another
// operation; comparing with that one revision would report every operation as added. The baseline is therefore:
//   - the identity (revision id, scope, parser and policy revision, coverage) of the newest earlier revision of the source
//     with partial or complete coverage from ANOTHER run (or without a run), whatever the retention did to its details.
//     There is none in the first run of a source: every revision of that run is initial and records no change, since
//     what a first run observes is first observed, not changed;
//   - as membership, the operations and parameters of cur that the inventory already holds as observed. The inventory
//     rows are never pruned, so the comparison survives the retention of the details. It is read before cur writes the
//     inventory, under the schedule lock.
//
// Against it asm.DiffAPIRevision records exactly the operations and parameters observed for the first time since the
// earlier runs, each once (a later revision of the same run already finds it in the inventory), and never a removal (an item not observed again is not in cur and stays in the inventory). An observed operation belongs to one
// origin (writeInventory refuses another), and a scan source is per origin, so "first observed" is first observed by the
// source.
func loadAPIObservedKnowledge(ctx context.Context, tx *sql.Tx, cur asm.APIRevision, exclude string, run *int64) (*asm.APIRevision, error) {
	v := asm.APIRevision{ScheduleID: cur.ScheduleID, SourceID: cur.SourceID}
	err := tx.QueryRowContext(ctx, `SELECT revision_id, source_kind, scope_revision, parser_revision, policy_revision, coverage
FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = $2 AND revision_id <> $3 AND coverage IN ('partial', 'complete')
  AND ($4::bigint IS NULL OR run_id IS DISTINCT FROM $4::bigint)
ORDER BY seq DESC LIMIT 1`, cur.ScheduleID, cur.SourceID, exclude, run).
		Scan(&v.RevisionID, &v.SourceKind, &v.ScopeRevision, &v.ParserRevision, &v.PolicyRevision, &v.Coverage)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(cur.Operations) == 0 {
		return &v, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT operation_id FROM asm_api_operations
WHERE schedule_id = $1 AND operation_id = ANY($2::text[]) AND observed_first_at IS NOT NULL ORDER BY operation_id`, cur.ScheduleID, pqStringArray(cur.Operations))
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		v.Operations = append(v.Operations, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if len(cur.Parameters) == 0 {
		return &v, nil
	}
	ids := make([]string, len(cur.Parameters))
	for i, q := range cur.Parameters {
		ids[i] = q.ID
	}
	prows, err := tx.QueryContext(ctx, `SELECT parameter_id, operation_id FROM asm_api_parameters
WHERE schedule_id = $1 AND parameter_id = ANY($2::text[]) AND observed_first_at IS NOT NULL ORDER BY parameter_id`, cur.ScheduleID, pqStringArray(ids))
	if err != nil {
		return nil, err
	}
	defer prows.Close()
	for prows.Next() {
		var q asm.APIRevisionParameter
		if err := prows.Scan(&q.ID, &q.OperationID); err != nil {
			return nil, err
		}
		v.Parameters = append(v.Parameters, q)
	}
	return &v, prows.Err()
}

// loadAPIRevision rebuilds the revision the query selects (schedule and source are $1 and $2) with its membership.
func loadAPIRevision(ctx context.Context, tx *sql.Tx, schedule int64, source, query string, extra ...any) (*asm.APIRevision, error) {
	v := asm.APIRevision{ScheduleID: schedule, SourceID: source}
	var pruned sql.NullTime
	err := tx.QueryRowContext(ctx, query, append([]any{schedule, source}, extra...)...).
		Scan(&v.RevisionID, &v.SourceKind, &v.ScopeRevision, &v.ParserRevision, &v.PolicyRevision, &v.Coverage, &pruned)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if pruned.Valid {
		// The retention never prunes the latest complete revision; an empty baseline would silently turn every operation
		// into "added", so refuse instead of guessing.
		return nil, fmt.Errorf("asm api inventory: baseline revision %q has no details", v.RevisionID)
	}
	rows, err := tx.QueryContext(ctx, `SELECT operation_id FROM asm_api_operation_observations WHERE schedule_id = $1 AND source_id = $2 AND revision_id = $3`, schedule, source, v.RevisionID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		v.Operations = append(v.Operations, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	prows, err := tx.QueryContext(ctx, `SELECT parameter_id, operation_id FROM asm_api_parameter_observations WHERE schedule_id = $1 AND source_id = $2 AND revision_id = $3`, schedule, source, v.RevisionID)
	if err != nil {
		return nil, err
	}
	defer prows.Close()
	for prows.Next() {
		var q asm.APIRevisionParameter
		if err := prows.Scan(&q.ID, &q.OperationID); err != nil {
			return nil, err
		}
		v.Parameters = append(v.Parameters, q)
	}
	return &v, prows.Err()
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // the records are plain strings and numbers
	}
	return b
}

// writeInventory upserts origins, operations and parameters. first/last seen are LEAST/GREATEST, so they never shrink.
func (p *apiPrepared) writeInventory(ctx context.Context, tx *sql.Tx, opt apiIngestOptions) error {
	s, t := p.in.ScheduleID, p.in.ObservedAt
	pre := p.fact // documented or observed: only that pair of columns is written
	if len(p.origins) > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO asm_api_origins(schedule_id, origin_id, scheme, host, port, base_path, vhost, first_seen_at, last_seen_at)
SELECT $1, r.origin_id, r.scheme, r.host, r.port, r.base_path, r.vhost, $3, $3
FROM jsonb_to_recordset($2::jsonb) AS r(origin_id text, scheme text, host text, port int, base_path text, vhost text)
ON CONFLICT (schedule_id, origin_id) DO UPDATE SET
  first_seen_at = LEAST(asm_api_origins.first_seen_at, EXCLUDED.first_seen_at),
  last_seen_at = GREATEST(asm_api_origins.last_seen_at, EXCLUDED.last_seen_at)`, s, mustJSON(p.origins), t); err != nil {
			return mapAPIError(err)
		}
	}
	if len(p.ops) > 0 {
		res, err := tx.ExecContext(ctx, `INSERT INTO asm_api_operations(schedule_id, operation_id, service_id, origin_id, method, kind, safe_path,
  `+pre+`_first_at, `+pre+`_last_at)
SELECT $1, r.operation_id, r.service_id, r.origin_id, r.method, r.kind, r.safe_path, $3, $3
FROM jsonb_to_recordset($2::jsonb) AS r(operation_id text, service_id text, origin_id text, method text, kind text, safe_path text)
ON CONFLICT (schedule_id, operation_id) DO UPDATE SET
  `+pre+`_first_at = LEAST(asm_api_operations.`+pre+`_first_at, EXCLUDED.`+pre+`_first_at),
  `+pre+`_last_at = GREATEST(asm_api_operations.`+pre+`_last_at, EXCLUDED.`+pre+`_last_at),
  origin_id = COALESCE(asm_api_operations.origin_id, EXCLUDED.origin_id)
WHERE asm_api_operations.origin_id IS NULL OR EXCLUDED.origin_id IS NULL OR asm_api_operations.origin_id = EXCLUDED.origin_id`, s, mustJSON(p.ops), t)
		if err != nil {
			return mapAPIError(err)
		}
		if n, _ := res.RowsAffected(); int(n) != len(p.ops) {
			return ErrAPIRevisionConflict // an operation is already stored under another origin
		}
	}
	if len(p.params) > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO asm_api_parameters(schedule_id, parameter_id, operation_id, direction, response_selector, location, name, media_type, body_path,
  `+pre+`_first_at, `+pre+`_last_at)
SELECT $1, r.parameter_id, r.operation_id, r.direction, r.response_selector, r.location, r.name, r.media_type, r.body_path, $3, $3
FROM jsonb_to_recordset($2::jsonb) AS r(parameter_id text, operation_id text, direction text, response_selector text, location text, name text, media_type text, body_path jsonb)
ON CONFLICT (schedule_id, parameter_id) DO UPDATE SET
  `+pre+`_first_at = LEAST(asm_api_parameters.`+pre+`_first_at, EXCLUDED.`+pre+`_first_at),
  `+pre+`_last_at = GREATEST(asm_api_parameters.`+pre+`_last_at, EXCLUDED.`+pre+`_last_at)`, s, mustJSON(p.params), t); err != nil {
			return mapAPIError(err)
		}
	}
	var ops, params int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM asm_api_operations WHERE schedule_id = $1), (SELECT count(*) FROM asm_api_parameters WHERE schedule_id = $1)`, s).Scan(&ops, &params); err != nil {
		return err
	}
	if ops > opt.maxOperations || params > opt.maxParameters {
		return ErrAPIInventoryLimit
	}
	return nil
}

func (p *apiPrepared) writeObservations(ctx context.Context, tx *sql.Tx) error {
	s, src, rev, t := p.in.ScheduleID, p.in.SourceID, p.in.RevisionID, p.in.ObservedAt
	if len(p.ops) > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO asm_api_operation_observations(schedule_id, source_id, revision_id, operation_id, fact_kind, evidence_ref, observed_at)
SELECT $1, $2, $3, r.operation_id, $4, r.evidence_ref, $6
FROM jsonb_to_recordset($5::jsonb) AS r(operation_id text, evidence_ref text)`, s, src, rev, p.fact, mustJSON(p.ops), t); err != nil {
			return mapAPIError(err)
		}
	}
	if len(p.params) > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO asm_api_parameter_observations(schedule_id, source_id, revision_id, parameter_id, operation_id, fact_kind, evidence_ref, observed_at)
SELECT $1, $2, $3, r.parameter_id, r.operation_id, $4, r.evidence_ref, $6
FROM jsonb_to_recordset($5::jsonb) AS r(parameter_id text, operation_id text, evidence_ref text)`, s, src, rev, p.fact, mustJSON(p.params), t); err != nil {
			return mapAPIError(err)
		}
	}
	return nil
}

func (p *apiPrepared) writeChanges(ctx context.Context, tx *sql.Tx, diff asm.APIRevisionDiff) error {
	if len(diff.Changes) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO asm_api_revision_changes(schedule_id, source_id, revision_id, fact_kind, kind, entity, entity_id, parent_id)
SELECT $1, $2, $3, $4, r.kind, r.entity, r.id, COALESCE(r.parent_id, '')
FROM jsonb_to_recordset($5::jsonb) AS r(kind text, entity text, id text, parent_id text)`,
		p.in.ScheduleID, p.in.SourceID, p.in.RevisionID, p.fact, mustJSON(diff.Changes))
	return mapAPIError(err)
}

// pruneAPIDetails applies the retention of the DETAILS of a source: the observations, changes, schema claims and claim
// changes of every revision older than the newest keep, except the latest complete revision (the baseline), are deleted
// and the ledger row is stamped details_pruned_at. The ledger row itself, and the operations and parameters, stay. It returns the number of revisions
// whose details were pruned. The caller holds the schedule lock and the lock of the source row.
func pruneAPIDetails(ctx context.Context, tx *sql.Tx, schedule int64, source string, keep int) (int64, error) {
	if keep < 1 {
		return 0, fmt.Errorf("asm api inventory: retention must keep at least one revision")
	}
	rows, err := tx.QueryContext(ctx, `UPDATE asm_api_source_revisions r SET details_pruned_at = now()
WHERE r.schedule_id = $1 AND r.source_id = $2 AND r.details_pruned_at IS NULL
  AND r.seq <= (SELECT last_seq FROM asm_api_sources WHERE schedule_id = $1 AND source_id = $2) - $3
  AND r.seq <> COALESCE((SELECT max(c.seq) FROM asm_api_source_revisions c WHERE c.schedule_id = $1 AND c.source_id = $2 AND c.coverage = 'complete'), 0)
RETURNING r.revision_id`, schedule, source, keep)
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	if len(ids) == 0 {
		return 0, nil
	}
	// The parameter observations go with their operation observations (ON DELETE CASCADE).
	if _, err := tx.ExecContext(ctx, `DELETE FROM asm_api_operation_observations WHERE schedule_id = $1 AND source_id = $2 AND revision_id = ANY($3)`,
		schedule, source, pqStringArray(ids)); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM asm_api_revision_changes WHERE schedule_id = $1 AND source_id = $2 AND revision_id = ANY($3)`,
		schedule, source, pqStringArray(ids)); err != nil {
		return 0, err
	}
	// The schema claims went with the parameter observations (ON DELETE CASCADE, migration 5013); the claim changes hang
	// only off the ledger row, which stays, so they are deleted here.
	if _, err := tx.ExecContext(ctx, `DELETE FROM asm_api_claim_changes WHERE schedule_id = $1 AND source_id = $2 AND revision_id = ANY($3)`,
		schedule, source, pqStringArray(ids)); err != nil {
		return 0, err
	}
	// Likewise the operation claims went with the operation observations (migration 5019); their changes are deleted here.
	if _, err := tx.ExecContext(ctx, `DELETE FROM asm_api_operation_claim_changes WHERE schedule_id = $1 AND source_id = $2 AND revision_id = ANY($3)`,
		schedule, source, pqStringArray(ids)); err != nil {
		return 0, err
	}
	return int64(len(ids)), nil
}

// pqStringArray renders ids (validated by apiIDRE at ingest) as a PostgreSQL text array literal.
func pqStringArray(ids []string) string {
	return "{" + strings.Join(ids, ",") + "}"
}

// PruneAPISourceRevisions applies the retention of the details of a source on its own (the ingest applies it after every
// revision). It returns the number of revisions whose details were removed; their ledger rows stay.
func (d *DB) PruneAPISourceRevisions(ctx context.Context, scheduleID int64, sourceID string, keep int) (int64, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1, $2)`, int32(apiLockClass), int32(scheduleID)); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM asm_api_sources WHERE schedule_id = $1 AND source_id = $2 FOR UPDATE`, scheduleID, sourceID); err != nil {
		return 0, err
	}
	n, err := pruneAPIDetails(ctx, tx, scheduleID, sourceID, keep)
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

// APIOperationRow is a stored operation. Documented and observed facts are separate; nil means "never seen that way".
type APIOperationRow struct {
	ID                string     `json:"id"`
	ServiceID         string     `json:"service_id"`
	OriginID          string     `json:"origin_id,omitempty"`
	Method            string     `json:"method"`
	Kind              string     `json:"kind"`
	SafePath          string     `json:"safe_path"`
	DocumentedFirstAt *time.Time `json:"documented_first_at,omitempty"`
	DocumentedLastAt  *time.Time `json:"documented_last_at,omitempty"`
	ObservedFirstAt   *time.Time `json:"observed_first_at,omitempty"`
	ObservedLastAt    *time.Time `json:"observed_last_at,omitempty"`
}

// APIParameterRow is a stored parameter.
type APIParameterRow struct {
	ID                string          `json:"id"`
	OperationID       string          `json:"operation_id"`
	Direction         string          `json:"direction"`
	ResponseSelector  string          `json:"response_selector,omitempty"`
	Location          string          `json:"location"`
	Name              string          `json:"name,omitempty"`
	MediaType         string          `json:"media_type,omitempty"`
	BodyPath          json.RawMessage `json:"body_path"`
	DocumentedFirstAt *time.Time      `json:"documented_first_at,omitempty"`
	DocumentedLastAt  *time.Time      `json:"documented_last_at,omitempty"`
	ObservedFirstAt   *time.Time      `json:"observed_first_at,omitempty"`
	ObservedLastAt    *time.Time      `json:"observed_last_at,omitempty"`
}

// APISourceRevisionRow is one entry of the revision ledger.
type APISourceRevisionRow struct {
	SourceID   string `json:"source_id"`
	RevisionID string `json:"revision_id"`
	Seq        int64  `json:"seq"`
	SourceKind string `json:"source_kind"`
	FactKind   string `json:"fact_kind"`
	// ProvenanceKind is derived from SourceID (asm.APISourceProvenance), never stored: documented-discovered,
	// documented-imported, observed or unknown.
	ProvenanceKind string `json:"provenance_kind"`
	ScopeRevision  string `json:"scope_revision"`
	ParserRevision string `json:"parser_revision"`
	PolicyRevision string `json:"policy_revision"`
	Coverage       string `json:"coverage"`
	PartialReason  string `json:"partial_reason,omitempty"` // "" when none was recorded (always for a complete revision)
	Operations     int    `json:"operations"`
	Parameters     int    `json:"parameters"`
	Comparison     string `json:"comparison"`
	BaselineID     string `json:"baseline_revision_id,omitempty"`
	// BaselineCoverage is the coverage of the baseline revision ("partial" means only additions were recorded) and
	// BaselineDetailsPruned says the retention has since removed its details. Both are read from the ledger row of the
	// baseline; empty/false without a baseline.
	BaselineCoverage      string    `json:"baseline_coverage,omitempty"`
	BaselineDetailsPruned bool      `json:"baseline_details_pruned,omitempty"`
	RunID                 *int64    `json:"run_id,omitempty"`
	ObservedAt            time.Time `json:"observed_at"`
	// DetailsPruned: the observations and changes of the revision were removed by the retention. The ledger row (and so
	// the identity and digest of the revision) remains; an empty change list of such a revision means "unknown".
	DetailsPruned bool `json:"details_pruned"`
}

// ChangesStatus says what the change list of the revision means, so that an empty list is never read as "nothing changed"
// when no comparison was possible (#422):
//   - recorded: the revision was compared with its baseline; the list is every recorded change.
//   - unknown_details_pruned: the retention removed the details of the revision; its changes are unknown.
//   - no_baseline: there was no baseline to compare with (the first revision of the source, or a revision stored before
//     #422 that was not compared; stored history is never recomputed).
//   - incomparable: the baseline was not comparable (other scope, parser or policy revision, failed or not tested
//     coverage, a partial specification baseline); no membership was compared. The status describes the membership
//     changes only: the schema claims of a specification without a complete revision are still compared with its
//     partial baseline (#323 G2) and recorded in asm_api_claim_changes.
//
// That the retention later removed the details of the baseline does not change the recorded list; the row says it in
// baseline_details_pruned.
func (v APISourceRevisionRow) ChangesStatus() string {
	switch {
	case v.DetailsPruned:
		return "unknown_details_pruned"
	case v.Comparison == "compared":
		return "recorded"
	case v.Comparison == "initial":
		return "no_baseline"
	}
	return "incomparable"
}

// apiBaselineJoin and apiBaselineColumns read the ledger row of the baseline of a revision r (aliased b): its coverage and
// whether its details were pruned.
const (
	apiBaselineJoin = `LEFT JOIN asm_api_source_revisions b ON b.schedule_id = r.schedule_id AND b.source_id = r.source_id
  AND b.revision_id = r.baseline_revision_id`
	apiBaselineColumns = `COALESCE(b.coverage, ''), COALESCE(b.details_pruned_at IS NOT NULL, false)`
)

func apiPageLimit(limit int) int {
	if limit <= 0 {
		return APIListDefault
	}
	if limit > APIListMax {
		return APIListMax
	}
	return limit
}

func apiCursor(after string) error {
	if after != "" && !apiDigestRE.MatchString(after) {
		return ErrAPICursor
	}
	return nil
}

// ListAPIOperations is a keyset page of the operations of ONE schedule ordered by id; after is the last id of the previous
// page (empty for the first). next is empty on the last page. Another schedule's rows are never visible.
func (d *DB) ListAPIOperations(ctx context.Context, scheduleID int64, after string, limit int) (rows []APIOperationRow, next string, err error) {
	if err = apiCursor(after); err != nil {
		return nil, "", err
	}
	n := apiPageLimit(limit)
	r, err := d.QueryContext(ctx, `SELECT operation_id, service_id, COALESCE(origin_id, ''), method, kind, safe_path,
documented_first_at, documented_last_at, observed_first_at, observed_last_at
FROM asm_api_operations WHERE schedule_id = $1 AND operation_id > $2 ORDER BY operation_id LIMIT $3`, scheduleID, after, n+1)
	if err != nil {
		return nil, "", err
	}
	defer r.Close()
	for r.Next() {
		var o APIOperationRow
		if err = r.Scan(&o.ID, &o.ServiceID, &o.OriginID, &o.Method, &o.Kind, &o.SafePath, &o.DocumentedFirstAt, &o.DocumentedLastAt, &o.ObservedFirstAt, &o.ObservedLastAt); err != nil {
			return nil, "", err
		}
		rows = append(rows, o)
	}
	if err = r.Err(); err != nil {
		return nil, "", err
	}
	if len(rows) > n {
		rows = rows[:n]
		next = rows[n-1].ID
	}
	return rows, next, nil
}

// ListAPIParameters is a keyset page of the parameters of one operation of one schedule, ordered by id.
func (d *DB) ListAPIParameters(ctx context.Context, scheduleID int64, operationID, after string, limit int) (rows []APIParameterRow, next string, err error) {
	if err = apiCursor(after); err != nil {
		return nil, "", err
	}
	if !apiDigestRE.MatchString(operationID) {
		return nil, "", ErrAPICursor
	}
	n := apiPageLimit(limit)
	r, err := d.QueryContext(ctx, `SELECT parameter_id, operation_id, direction, response_selector, location, name, media_type, body_path,
documented_first_at, documented_last_at, observed_first_at, observed_last_at
FROM asm_api_parameters WHERE schedule_id = $1 AND operation_id = $2 AND parameter_id > $3 ORDER BY parameter_id LIMIT $4`, scheduleID, operationID, after, n+1)
	if err != nil {
		return nil, "", err
	}
	defer r.Close()
	for r.Next() {
		var q APIParameterRow
		var bp []byte
		if err = r.Scan(&q.ID, &q.OperationID, &q.Direction, &q.ResponseSelector, &q.Location, &q.Name, &q.MediaType, &bp, &q.DocumentedFirstAt, &q.DocumentedLastAt, &q.ObservedFirstAt, &q.ObservedLastAt); err != nil {
			return nil, "", err
		}
		q.BodyPath = bp
		rows = append(rows, q)
	}
	if err = r.Err(); err != nil {
		return nil, "", err
	}
	if len(rows) > n {
		rows = rows[:n]
		next = rows[n-1].ID
	}
	return rows, next, nil
}

// ListAPISourceRevisions is a keyset page of the ledger of one source, newest first. beforeSeq is the seq of the last row
// of the previous page (0 for the first page); next is that seq for the next page, 0 on the last page.
func (d *DB) ListAPISourceRevisions(ctx context.Context, scheduleID int64, sourceID string, beforeSeq int64, limit int) (rows []APISourceRevisionRow, next int64, err error) {
	if beforeSeq < 0 {
		return nil, 0, ErrAPICursor
	}
	if beforeSeq == 0 {
		beforeSeq = 1<<62 - 1
	}
	n := apiPageLimit(limit)
	r, err := d.QueryContext(ctx, `SELECT r.source_id, r.revision_id, r.seq, r.source_kind, r.fact_kind, r.scope_revision, r.parser_revision, r.policy_revision, r.coverage, r.partial_reason,
r.operation_count, r.parameter_count, r.comparison, COALESCE(r.baseline_revision_id, ''), r.run_id, r.observed_at, r.details_pruned_at IS NOT NULL, `+apiBaselineColumns+`
FROM asm_api_source_revisions r `+apiBaselineJoin+` WHERE r.schedule_id = $1 AND r.source_id = $2 AND r.seq < $3 ORDER BY r.seq DESC LIMIT $4`, scheduleID, sourceID, beforeSeq, n+1)
	if err != nil {
		return nil, 0, err
	}
	defer r.Close()
	for r.Next() {
		var v APISourceRevisionRow
		if err = r.Scan(&v.SourceID, &v.RevisionID, &v.Seq, &v.SourceKind, &v.FactKind, &v.ScopeRevision, &v.ParserRevision, &v.PolicyRevision, &v.Coverage, &v.PartialReason,
			&v.Operations, &v.Parameters, &v.Comparison, &v.BaselineID, &v.RunID, &v.ObservedAt, &v.DetailsPruned,
			&v.BaselineCoverage, &v.BaselineDetailsPruned); err != nil {
			return nil, 0, err
		}
		v.ProvenanceKind = asm.APISourceProvenance(v.SourceID)
		rows = append(rows, v)
	}
	if err = r.Err(); err != nil {
		return nil, 0, err
	}
	if len(rows) > n {
		rows = rows[:n]
		next = rows[n-1].Seq
	}
	return rows, next, nil
}

// APIChangeCursor is the position after the last change of a page.
type APIChangeCursor struct{ Kind, Entity, ID string }

// ListAPIRevisionChanges is a keyset page of the changes recorded for one revision, ordered by kind, entity and id.
func (d *DB) ListAPIRevisionChanges(ctx context.Context, scheduleID int64, sourceID, revisionID string, after APIChangeCursor, limit int) (rows []asm.APIRevisionChange, next *APIChangeCursor, err error) {
	if after.ID != "" && !apiDigestRE.MatchString(after.ID) {
		return nil, nil, ErrAPICursor
	}
	n := apiPageLimit(limit)
	r, err := d.QueryContext(ctx, `SELECT kind, entity, entity_id, parent_id FROM asm_api_revision_changes
WHERE schedule_id = $1 AND source_id = $2 AND revision_id = $3 AND (kind, entity, entity_id) > ($4, $5, $6)
ORDER BY kind, entity, entity_id LIMIT $7`, scheduleID, sourceID, revisionID, after.Kind, after.Entity, after.ID, n+1)
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	for r.Next() {
		var c asm.APIRevisionChange
		if err = r.Scan(&c.Kind, &c.Entity, &c.ID, &c.ParentID); err != nil {
			return nil, nil, err
		}
		rows = append(rows, c)
	}
	if err = r.Err(); err != nil {
		return nil, nil, err
	}
	if len(rows) > n {
		rows = rows[:n]
		last := rows[n-1]
		next = &APIChangeCursor{Kind: last.Kind, Entity: last.Entity, ID: last.ID}
	}
	return rows, next, nil
}

// The reads below serve the scoped read API (issue #324). Every query is bound to one schedule by its primary key prefix,
// every list is a keyset page bounded by apiPageLimit, and nothing here reads or returns evidence content: evidence is
// named by its opaque reference only.

// APIOriginRow is a stored origin.
type APIOriginRow struct {
	ID          string    `json:"id"`
	Scheme      string    `json:"scheme"`
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	BasePath    string    `json:"base_path"`
	VHost       string    `json:"vhost,omitempty"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

// ListAPIOrigins is a keyset page of the origins of one schedule ordered by id; after is the last id of the previous page.
func (d *DB) ListAPIOrigins(ctx context.Context, scheduleID int64, after string, limit int) (rows []APIOriginRow, next string, err error) {
	if err = apiCursor(after); err != nil {
		return nil, "", err
	}
	n := apiPageLimit(limit)
	r, err := d.QueryContext(ctx, `SELECT origin_id, scheme, host, port, base_path, vhost, first_seen_at, last_seen_at
FROM asm_api_origins WHERE schedule_id = $1 AND origin_id > $2 ORDER BY origin_id LIMIT $3`, scheduleID, after, n+1)
	if err != nil {
		return nil, "", err
	}
	defer r.Close()
	for r.Next() {
		var o APIOriginRow
		if err = r.Scan(&o.ID, &o.Scheme, &o.Host, &o.Port, &o.BasePath, &o.VHost, &o.FirstSeenAt, &o.LastSeenAt); err != nil {
			return nil, "", err
		}
		rows = append(rows, o)
	}
	if err = r.Err(); err != nil {
		return nil, "", err
	}
	if len(rows) > n {
		rows = rows[:n]
		next = rows[n-1].ID
	}
	return rows, next, nil
}

// APIServiceRow is one service id of a schedule with the number of its stored operations.
type APIServiceRow struct {
	ID         string `json:"id"`
	Operations int    `json:"operations"`
}

// ListAPIServices is a keyset page of the distinct service ids of the operations of one schedule, ordered by id.
func (d *DB) ListAPIServices(ctx context.Context, scheduleID int64, after string, limit int) (rows []APIServiceRow, next string, err error) {
	if after != "" && !apiIDRE.MatchString(after) {
		return nil, "", ErrAPICursor
	}
	n := apiPageLimit(limit)
	r, err := d.QueryContext(ctx, `SELECT service_id, count(*) FROM asm_api_operations WHERE schedule_id = $1 AND service_id > $2
GROUP BY service_id ORDER BY service_id LIMIT $3`, scheduleID, after, n+1)
	if err != nil {
		return nil, "", err
	}
	defer r.Close()
	for r.Next() {
		var v APIServiceRow
		if err = r.Scan(&v.ID, &v.Operations); err != nil {
			return nil, "", err
		}
		rows = append(rows, v)
	}
	if err = r.Err(); err != nil {
		return nil, "", err
	}
	if len(rows) > n {
		rows = rows[:n]
		next = rows[n-1].ID
	}
	return rows, next, nil
}

// APISourceRow is a source of a schedule with the coverage of its latest revision ("" when it has none yet).
type APISourceRow struct {
	ID               string `json:"id"`
	Kind             string `json:"kind"`
	ProvenanceKind   string `json:"provenance_kind"` // derived from ID (asm.APISourceProvenance), never stored
	Revisions        int64  `json:"revisions"`
	LatestRevisionID string `json:"latest_revision_id,omitempty"`
	LatestCoverage   string `json:"latest_coverage,omitempty"`
}

// ListAPISources is a keyset page of the sources of one schedule ordered by id.
func (d *DB) ListAPISources(ctx context.Context, scheduleID int64, after string, limit int) (rows []APISourceRow, next string, err error) {
	if after != "" && !apiIDRE.MatchString(after) {
		return nil, "", ErrAPICursor
	}
	n := apiPageLimit(limit)
	r, err := d.QueryContext(ctx, `SELECT s.source_id, s.source_kind, s.last_seq, COALESCE(v.revision_id, ''), COALESCE(v.coverage, '')
FROM asm_api_sources s LEFT JOIN asm_api_source_revisions v ON v.schedule_id = s.schedule_id AND v.source_id = s.source_id AND v.seq = s.last_seq
WHERE s.schedule_id = $1 AND s.source_id > $2 ORDER BY s.source_id LIMIT $3`, scheduleID, after, n+1)
	if err != nil {
		return nil, "", err
	}
	defer r.Close()
	for r.Next() {
		var v APISourceRow
		if err = r.Scan(&v.ID, &v.Kind, &v.Revisions, &v.LatestRevisionID, &v.LatestCoverage); err != nil {
			return nil, "", err
		}
		v.ProvenanceKind = asm.APISourceProvenance(v.ID)
		rows = append(rows, v)
	}
	if err = r.Err(); err != nil {
		return nil, "", err
	}
	if len(rows) > n {
		rows = rows[:n]
		next = rows[n-1].ID
	}
	return rows, next, nil
}

// APIInventoryCoverage summarizes the coverage the sources of a schedule reported for their latest revisions. It is what the
// sources said, not a completeness claim of the store (see the trust note at the top of this file).
type APIInventoryCoverage struct {
	// Status is unknown (no source revision), partial (a latest revision is not complete) or latest_revisions_complete.
	Status     string         `json:"status"`
	Sources    map[string]int `json:"sources_by_latest_coverage"`
	Operations int            `json:"operations"`
	Parameters int            `json:"parameters"`
}

// APIInventoryCoverageOf returns the coverage summary of one schedule.
func (d *DB) APIInventoryCoverageOf(ctx context.Context, scheduleID int64) (APIInventoryCoverage, error) {
	c := APIInventoryCoverage{Status: "unknown", Sources: map[string]int{}}
	r, err := d.QueryContext(ctx, `SELECT COALESCE(v.coverage, 'none'), count(*)
FROM asm_api_sources s LEFT JOIN asm_api_source_revisions v ON v.schedule_id = s.schedule_id AND v.source_id = s.source_id AND v.seq = s.last_seq
WHERE s.schedule_id = $1 GROUP BY 1 ORDER BY 1`, scheduleID)
	if err != nil {
		return c, err
	}
	defer r.Close()
	total, complete := 0, 0
	for r.Next() {
		var k string
		var n int
		if err := r.Scan(&k, &n); err != nil {
			return c, err
		}
		c.Sources[k] = n
		total += n
		if k == "complete" {
			complete = n
		}
	}
	if err := r.Err(); err != nil {
		return c, err
	}
	switch {
	case total == 0 || total == c.Sources["none"]:
		c.Status = "unknown"
	case complete == total:
		c.Status = "latest_revisions_complete"
	default:
		c.Status = "partial"
	}
	err = d.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM asm_api_operations WHERE schedule_id = $1), (SELECT count(*) FROM asm_api_parameters WHERE schedule_id = $1)`,
		scheduleID).Scan(&c.Operations, &c.Parameters)
	return c, err
}

// GetAPIOperation returns one operation of one schedule, or ErrAPINotFound.
func (d *DB) GetAPIOperation(ctx context.Context, scheduleID int64, operationID string) (*APIOperationRow, error) {
	if !apiDigestRE.MatchString(operationID) {
		return nil, ErrAPINotFound
	}
	var o APIOperationRow
	err := d.QueryRowContext(ctx, `SELECT operation_id, service_id, COALESCE(origin_id, ''), method, kind, safe_path,
documented_first_at, documented_last_at, observed_first_at, observed_last_at
FROM asm_api_operations WHERE schedule_id = $1 AND operation_id = $2`, scheduleID, operationID).
		Scan(&o.ID, &o.ServiceID, &o.OriginID, &o.Method, &o.Kind, &o.SafePath, &o.DocumentedFirstAt, &o.DocumentedLastAt, &o.ObservedFirstAt, &o.ObservedLastAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAPINotFound
	}
	if err != nil {
		return nil, err
	}
	return &o, nil
}

// GetAPISourceRevision returns one ledger row of one source of one schedule, or ErrAPINotFound.
func (d *DB) GetAPISourceRevision(ctx context.Context, scheduleID int64, sourceID, revisionID string) (*APISourceRevisionRow, error) {
	if !apiIDRE.MatchString(sourceID) || !apiIDRE.MatchString(revisionID) {
		return nil, ErrAPINotFound
	}
	var v APISourceRevisionRow
	err := d.QueryRowContext(ctx, `SELECT r.source_id, r.revision_id, r.seq, r.source_kind, r.fact_kind, r.scope_revision, r.parser_revision, r.policy_revision, r.coverage,
r.operation_count, r.parameter_count, r.comparison, COALESCE(r.baseline_revision_id, ''), r.run_id, r.observed_at, r.details_pruned_at IS NOT NULL, `+apiBaselineColumns+`
FROM asm_api_source_revisions r `+apiBaselineJoin+` WHERE r.schedule_id = $1 AND r.source_id = $2 AND r.revision_id = $3`, scheduleID, sourceID, revisionID).
		Scan(&v.SourceID, &v.RevisionID, &v.Seq, &v.SourceKind, &v.FactKind, &v.ScopeRevision, &v.ParserRevision, &v.PolicyRevision, &v.Coverage,
			&v.Operations, &v.Parameters, &v.Comparison, &v.BaselineID, &v.RunID, &v.ObservedAt, &v.DetailsPruned,
			&v.BaselineCoverage, &v.BaselineDetailsPruned)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAPINotFound
	}
	if err != nil {
		return nil, err
	}
	v.ProvenanceKind = asm.APISourceProvenance(v.SourceID)
	return &v, nil
}

// APISourceExists reports whether the source exists in the schedule.
func (d *DB) APISourceExists(ctx context.Context, scheduleID int64, sourceID string) (bool, error) {
	if !apiIDRE.MatchString(sourceID) {
		return false, nil
	}
	var ok bool
	err := d.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM asm_api_sources WHERE schedule_id = $1 AND source_id = $2)`, scheduleID, sourceID).Scan(&ok)
	return ok, err
}

// APIObservationRow is one retained observation of an operation: which source revision listed it and the opaque reference
// of the restricted evidence (never evidence content). Observations of revisions whose details were pruned are gone.
type APIObservationRow struct {
	SourceID       string    `json:"source_id"`
	RevisionID     string    `json:"revision_id"`
	FactKind       string    `json:"fact_kind"`
	ProvenanceKind string    `json:"provenance_kind"` // derived from SourceID (asm.APISourceProvenance), never stored
	EvidenceRef    string    `json:"evidence_ref,omitempty"`
	ObservedAt     time.Time `json:"observed_at"`
}

// APIObservationCursor is the position after the last observation of a page.
type APIObservationCursor struct{ SourceID, RevisionID string }

// ListAPIOperationObservations is a keyset page of the retained observations of one operation, ordered by source and revision.
func (d *DB) ListAPIOperationObservations(ctx context.Context, scheduleID int64, operationID string, after APIObservationCursor, limit int) (rows []APIObservationRow, next *APIObservationCursor, err error) {
	if (after.SourceID != "" || after.RevisionID != "") && (!apiIDRE.MatchString(after.SourceID) || !apiIDRE.MatchString(after.RevisionID)) {
		return nil, nil, ErrAPICursor
	}
	if !apiDigestRE.MatchString(operationID) {
		return nil, nil, ErrAPICursor
	}
	n := apiPageLimit(limit)
	r, err := d.QueryContext(ctx, `SELECT source_id, revision_id, fact_kind, evidence_ref, observed_at FROM asm_api_operation_observations
WHERE schedule_id = $1 AND operation_id = $2 AND (source_id, revision_id) > ($3, $4) ORDER BY source_id, revision_id LIMIT $5`,
		scheduleID, operationID, after.SourceID, after.RevisionID, n+1)
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	for r.Next() {
		var v APIObservationRow
		if err = r.Scan(&v.SourceID, &v.RevisionID, &v.FactKind, &v.EvidenceRef, &v.ObservedAt); err != nil {
			return nil, nil, err
		}
		v.ProvenanceKind = asm.APISourceProvenance(v.SourceID)
		rows = append(rows, v)
	}
	if err = r.Err(); err != nil {
		return nil, nil, err
	}
	if len(rows) > n {
		rows = rows[:n]
		last := rows[n-1]
		next = &APIObservationCursor{SourceID: last.SourceID, RevisionID: last.RevisionID}
	}
	return rows, next, nil
}

// APIProjectionSelection selects what LoadAPIProjection reads: one operation, one service, or (both empty) the schedule.
type APIProjectionSelection struct {
	OperationID string
	ServiceID   string
}

// APIProjectionOperationRow is an operation of a projection snapshot with its latest retained evidence reference.
type APIProjectionOperationRow struct {
	APIOperationRow
	SourceID    string // source of the newest retained observation with an evidence reference; "" when none
	EvidenceRef string
}

// APIProjectionParameterRow is a parameter of a projection snapshot with its latest retained evidence reference.
type APIProjectionParameterRow struct {
	APIParameterRow
	SourceID    string
	EvidenceRef string
}

// APIProjectionSnapshot is a bounded, consistent read of the selected part of one schedule's inventory. Operations and
// parameters are ordered by id; Truncated says a bound cut them (the first maxOperations/maxParameters by id are kept).
type APIProjectionSnapshot struct {
	Origins             []APIOriginRow
	Operations          []APIProjectionOperationRow
	Parameters          []APIProjectionParameterRow
	OperationsTruncated bool
	ParametersTruncated bool
}

// LoadAPIProjection reads the selected operations (at most maxOperations), their parameters (at most maxParameters) and the
// origins they name, in one read-only REPEATABLE READ transaction so the three reads see one state. The evidence of each
// row is the newest retained observation with a non-empty reference (ties broken by source and revision id).
func (d *DB) LoadAPIProjection(ctx context.Context, scheduleID int64, sel APIProjectionSelection, maxOperations, maxParameters int) (snap APIProjectionSnapshot, err error) {
	if sel.OperationID != "" && !apiDigestRE.MatchString(sel.OperationID) || sel.ServiceID != "" && !apiIDRE.MatchString(sel.ServiceID) || maxOperations < 1 || maxParameters < 1 {
		return snap, ErrAPINotFound
	}
	tx, err := d.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return snap, err
	}
	defer tx.Rollback()
	r, err := tx.QueryContext(ctx, `SELECT o.operation_id, o.service_id, COALESCE(o.origin_id, ''), o.method, o.kind, o.safe_path,
o.documented_first_at, o.documented_last_at, o.observed_first_at, o.observed_last_at, COALESCE(e.source_id, ''), COALESCE(e.evidence_ref, '')
FROM asm_api_operations o
LEFT JOIN LATERAL (SELECT b.source_id, b.evidence_ref FROM asm_api_operation_observations b
  WHERE b.schedule_id = o.schedule_id AND b.operation_id = o.operation_id AND b.evidence_ref <> ''
  ORDER BY b.observed_at DESC, b.source_id, b.revision_id LIMIT 1) e ON true
WHERE o.schedule_id = $1 AND ($2 = '' OR o.operation_id = $2) AND ($3 = '' OR o.service_id = $3)
ORDER BY o.operation_id LIMIT $4`, scheduleID, sel.OperationID, sel.ServiceID, maxOperations+1)
	if err != nil {
		return snap, err
	}
	for r.Next() {
		var o APIProjectionOperationRow
		if err = r.Scan(&o.ID, &o.ServiceID, &o.OriginID, &o.Method, &o.Kind, &o.SafePath, &o.DocumentedFirstAt, &o.DocumentedLastAt,
			&o.ObservedFirstAt, &o.ObservedLastAt, &o.SourceID, &o.EvidenceRef); err != nil {
			r.Close()
			return snap, err
		}
		snap.Operations = append(snap.Operations, o)
	}
	if err = r.Err(); err != nil {
		r.Close()
		return snap, err
	}
	r.Close()
	if len(snap.Operations) > maxOperations {
		snap.Operations = snap.Operations[:maxOperations]
		snap.OperationsTruncated = true
	}
	if len(snap.Operations) == 0 {
		return snap, tx.Commit()
	}
	opIDs := make([]string, 0, len(snap.Operations))
	originSet := map[string]bool{}
	var originIDs []string
	for _, o := range snap.Operations {
		opIDs = append(opIDs, o.ID)
		if o.OriginID != "" && !originSet[o.OriginID] {
			originSet[o.OriginID] = true
			originIDs = append(originIDs, o.OriginID)
		}
	}
	pr, err := tx.QueryContext(ctx, `SELECT p.parameter_id, p.operation_id, p.direction, p.response_selector, p.location, p.name, p.media_type, p.body_path,
p.documented_first_at, p.documented_last_at, p.observed_first_at, p.observed_last_at, COALESCE(e.source_id, ''), COALESCE(e.evidence_ref, '')
FROM asm_api_parameters p
LEFT JOIN LATERAL (SELECT b.source_id, b.evidence_ref FROM asm_api_parameter_observations b
  WHERE b.schedule_id = p.schedule_id AND b.parameter_id = p.parameter_id AND b.evidence_ref <> ''
  ORDER BY b.observed_at DESC, b.source_id, b.revision_id LIMIT 1) e ON true
WHERE p.schedule_id = $1 AND p.operation_id = ANY($2) ORDER BY p.parameter_id LIMIT $3`, scheduleID, pqStringArray(opIDs), maxParameters+1)
	if err != nil {
		return snap, err
	}
	for pr.Next() {
		var q APIProjectionParameterRow
		var bp []byte
		if err = pr.Scan(&q.ID, &q.OperationID, &q.Direction, &q.ResponseSelector, &q.Location, &q.Name, &q.MediaType, &bp,
			&q.DocumentedFirstAt, &q.DocumentedLastAt, &q.ObservedFirstAt, &q.ObservedLastAt, &q.SourceID, &q.EvidenceRef); err != nil {
			pr.Close()
			return snap, err
		}
		q.BodyPath = bp
		snap.Parameters = append(snap.Parameters, q)
	}
	if err = pr.Err(); err != nil {
		pr.Close()
		return snap, err
	}
	pr.Close()
	if len(snap.Parameters) > maxParameters {
		snap.Parameters = snap.Parameters[:maxParameters]
		snap.ParametersTruncated = true
	}
	if len(originIDs) > 0 {
		sort.Strings(originIDs)
		or, err := tx.QueryContext(ctx, `SELECT origin_id, scheme, host, port, base_path, vhost, first_seen_at, last_seen_at
FROM asm_api_origins WHERE schedule_id = $1 AND origin_id = ANY($2) ORDER BY origin_id`, scheduleID, pqStringArray(originIDs))
		if err != nil {
			return snap, err
		}
		for or.Next() {
			var o APIOriginRow
			if err = or.Scan(&o.ID, &o.Scheme, &o.Host, &o.Port, &o.BasePath, &o.VHost, &o.FirstSeenAt, &o.LastSeenAt); err != nil {
				or.Close()
				return snap, err
			}
			snap.Origins = append(snap.Origins, o)
		}
		if err = or.Err(); err != nil {
			or.Close()
			return snap, err
		}
		or.Close()
	}
	return snap, tx.Commit()
}
