package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"time"

	"github.com/mkilijanek/artex/asm"
)

// Schema claims of the API inventory (migration 5013, issue #323, decisions D1-D5 on #323).
//
// A claim is one sanitized statement about one parameter of one source revision: a closed enum or a bounded structural
// token (asm.APISchemaClaim), never a sample. Claims arrive with their parameter (APIIngestParameter.Claims), take the fact
// of the revision (documented for a specification, observed for an observation) and are validated by package asm. They
// are part of the content identity of the revision (apiRevisionDigestInput), are written in the transaction of
// IngestAPIRevision and are pruned with the details of the revision; the ledger row stays.
//
// The field-level changes (asm.DiffAPISchema) are computed against the same baseline as the membership changes (the
// latest complete revision of the source) and stored in asm_api_claim_changes (D2). An observation source that has no
// complete revision (a scan is always partial, #323 S4) anchors them on its newest earlier kept partial revision instead;
// observed changes only add types, so a partial anchor never turns absence into removal. A specification that has no
// complete revision (an offline import, always partial) anchors them on its previous revision when both carry claims
// (#323 G2) and records the values the newer document states that the previous one did not; as for any partial source,
// nothing is recorded as removed (#314 A11), not a replaced value and not a slot or parameter it no longer states. The
// previous snapshot holds the claims of the source only: claims of other sources (asm.APISchemaSnapshot.Context) are not loaded, so a conflict
// between two specifications is not reported as conflict_opened by the ingest; the aggregate of the stored claims
// (asm.AggregateAPISchemaClaims over ListAPISchemaClaims) still shows it.

const (
	// apiMaxClaimsPerRevision bounds the claims of one revision (after deduplication).
	apiMaxClaimsPerRevision = 40000
	// apiMaxClaimHistory bounds the observed claims of earlier revisions loaded for the diff. Together with the claims of
	// the revision it stays below the hard input cap of asm.AggregateAPISchemaClaims.
	apiMaxClaimHistory = 50000
)

var (
	apiClaimValueRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.+/=-]{0,127}$`)
	apiClaimKinds   = map[string]bool{
		asm.APISchemaKindType: true, asm.APISchemaKindFormat: true, asm.APISchemaKindConstraint: true,
		asm.APISchemaKindRequiredness: true, asm.APISchemaKindAuth: true, asm.APISchemaKindMediaType: true,
		asm.APISchemaKindRef: true,
	}
	apiClaimChangeKinds = map[string]bool{
		asm.APISchemaTypeAdded: true, asm.APISchemaTypeUnionChanged: true, asm.APISchemaDocumentedChanged: true,
		asm.APISchemaConflictOpened: true, asm.APISchemaConflictResolved: true,
	}
	apiClaimSlotRE = regexp.MustCompile(`^[a-z_]{0,32}$`)
)

// APIIngestClaim is one schema claim of a parameter of a revision. Kind and Value follow asm.APISchemaClaim; Confidence is
// low, medium, high or unknown (D3). A ref value is the parameter id of another parameter of the same revision (D5).
type APIIngestClaim struct {
	Kind       string
	Value      string
	Confidence string
}

type apiClaimKey struct{ param, kind, value string }

// addClaims attaches the claims of one parameter to the revision. An exact duplicate collapses; the same claim with
// another confidence is invalid.
func (p *apiPrepared) addClaims(param string, claims []APIIngestClaim) error {
	for _, c := range claims {
		if len(p.claims) >= apiMaxClaimsPerRevision {
			return ErrAPIRevisionInvalid
		}
		p.claims = append(p.claims, asm.APISchemaClaim{ParameterID: param, Fact: p.fact, Kind: c.Kind, Value: c.Value,
			Confidence: c.Confidence, SourceID: p.in.SourceID, RevisionID: p.in.RevisionID, ObservedAt: p.in.ObservedAt})
	}
	return nil
}

// validateClaims deduplicates and sorts the claims and validates them with package asm against the membership of the
// revision. A ref must name a parameter of the same revision, so it can never point into another schedule.
func (p *apiPrepared) validateClaims() error {
	if len(p.claims) == 0 {
		return nil
	}
	members := make(map[string]bool, len(p.rev.Parameters))
	for _, q := range p.rev.Parameters {
		members[q.ID] = true
	}
	seen := make(map[apiClaimKey]string, len(p.claims))
	out := p.claims[:0]
	for _, c := range p.claims {
		if !apiClaimValueRE.MatchString(c.Value) || (c.Kind == asm.APISchemaKindRef && !members[c.Value]) {
			return ErrAPIRevisionInvalid
		}
		k := apiClaimKey{c.ParameterID, c.Kind, c.Value}
		if conf, dup := seen[k]; dup {
			if conf != c.Confidence {
				return ErrAPIRevisionInvalid
			}
			continue
		}
		seen[k] = c.Confidence
		out = append(out, c)
	}
	p.claims = out
	sort.Slice(p.claims, func(i, j int) bool {
		a, b := p.claims[i], p.claims[j]
		switch {
		case a.ParameterID != b.ParameterID:
			return a.ParameterID < b.ParameterID
		case a.Kind != b.Kind:
			return a.Kind < b.Kind
		}
		return a.Value < b.Value
	})
	// Kinds, values, confidence, fact and membership are validated by the contract of #323.
	if _, err := asm.DiffAPISchema(nil, asm.APISchemaSnapshot{Revision: p.rev, Claims: p.claims}); err != nil {
		return ErrAPIRevisionInvalid
	}
	return nil
}

type apiClaimRec struct {
	ParameterID string `json:"parameter_id"`
	Kind        string `json:"claim_kind"`
	Value       string `json:"claim_value"`
	Confidence  string `json:"confidence"`
}

// writeClaims stores the claims of the revision. The foreign key to the parameter observations refuses a claim for a
// parameter that is not a member of the revision (or of another schedule).
func (p *apiPrepared) writeClaims(ctx context.Context, tx *sql.Tx) error {
	if len(p.claims) == 0 {
		return nil
	}
	recs := make([]apiClaimRec, len(p.claims))
	for i, c := range p.claims {
		recs[i] = apiClaimRec{ParameterID: c.ParameterID, Kind: c.Kind, Value: c.Value, Confidence: c.Confidence}
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO asm_api_schema_claims(schedule_id, source_id, revision_id, parameter_id, fact_kind, claim_kind, claim_value, confidence, observed_at)
SELECT $1, $2, $3, r.parameter_id, $4, r.claim_kind, r.claim_value, r.confidence, $6
FROM jsonb_to_recordset($5::jsonb) AS r(parameter_id text, claim_kind text, claim_value text, confidence text)`,
		p.in.ScheduleID, p.in.SourceID, p.in.RevisionID, p.fact, mustJSON(recs), p.in.ObservedAt)
	return mapAPIError(err)
}

func (p *apiPrepared) writeClaimChanges(ctx context.Context, tx *sql.Tx, diff asm.APISchemaDiff) error {
	if len(diff.Changes) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO asm_api_claim_changes(schedule_id, source_id, revision_id, fact_kind, parameter_id, claim_kind, slot, kind, added, removed)
SELECT $1, $2, $3, $4, r.parameter_id, r.claim_kind, COALESCE(r.slot, ''), r.kind, COALESCE(r.added, '[]'::jsonb), COALESCE(r.removed, '[]'::jsonb)
FROM jsonb_to_recordset($5::jsonb) AS r(kind text, parameter_id text, claim_kind text, slot text, added jsonb, removed jsonb)`,
		p.in.ScheduleID, p.in.SourceID, p.in.RevisionID, p.fact, mustJSON(diff.Changes))
	return mapAPIError(err)
}

// diffSchema compares the claims of the revision with those of the baseline (the latest complete revision of the source,
// the baseline of the membership diff; for an observation source or a specification without one, the anchor the caller
// chose). The previous snapshot holds the claims of the baseline itself, plus, for an
// observation source, the observed claims of the earlier revisions of the source whose details are kept (an observed
// union only grows), limited to the parameters this revision makes claims about. When that history exceeds
// apiMaxClaimHistory the diff is skipped and reported Partial with no change, never computed from a truncated history.
func (p *apiPrepared) diffSchema(ctx context.Context, tx *sql.Tx, prev *asm.APIRevision) (asm.APISchemaDiff, error) {
	cur := asm.APISchemaSnapshot{Revision: p.rev, Claims: p.claims}
	if prev == nil {
		return mapSchemaDiff(asm.DiffAPISchema(nil, cur))
	}
	before := asm.APISchemaSnapshot{Revision: *prev}
	var rows *sql.Rows
	var err error
	if p.fact == asm.APISchemaFactDocumented {
		rows, err = tx.QueryContext(ctx, `SELECT parameter_id, claim_kind, claim_value, confidence, revision_id, observed_at FROM asm_api_schema_claims
WHERE schedule_id = $1 AND source_id = $2 AND revision_id = $3 LIMIT $4`, p.in.ScheduleID, p.in.SourceID, prev.RevisionID, apiMaxClaimHistory+1)
	} else {
		params := map[string]bool{}
		for _, c := range p.claims {
			params[c.ParameterID] = true
		}
		if len(params) == 0 {
			return mapSchemaDiff(asm.DiffAPISchema(&before, cur))
		}
		ids := make([]string, 0, len(params))
		for id := range params {
			ids = append(ids, id)
		}
		rows, err = tx.QueryContext(ctx, `SELECT DISTINCT ON (c.parameter_id, c.claim_kind, c.claim_value)
  c.parameter_id, c.claim_kind, c.claim_value, c.confidence, c.revision_id, c.observed_at
FROM asm_api_schema_claims c
JOIN asm_api_source_revisions r ON r.schedule_id = c.schedule_id AND r.source_id = c.source_id AND r.revision_id = c.revision_id
WHERE c.schedule_id = $1 AND c.source_id = $2 AND c.parameter_id = ANY($3)
  AND r.seq <= (SELECT seq FROM asm_api_source_revisions WHERE schedule_id = $1 AND source_id = $2 AND revision_id = $4)
ORDER BY c.parameter_id, c.claim_kind, c.claim_value, (c.revision_id <> $4), c.observed_at, c.revision_id
LIMIT $5`, p.in.ScheduleID, p.in.SourceID, pqStringArray(ids), prev.RevisionID, apiMaxClaimHistory+1)
	}
	if err != nil {
		return asm.APISchemaDiff{}, err
	}
	defer rows.Close()
	for rows.Next() {
		c := asm.APISchemaClaim{Fact: p.fact, SourceID: p.in.SourceID}
		if err := rows.Scan(&c.ParameterID, &c.Kind, &c.Value, &c.Confidence, &c.RevisionID, &c.ObservedAt); err != nil {
			return asm.APISchemaDiff{}, err
		}
		before.Claims = append(before.Claims, c)
	}
	if err := rows.Err(); err != nil {
		return asm.APISchemaDiff{}, err
	}
	if len(before.Claims) > apiMaxClaimHistory {
		return asm.APISchemaDiff{Comparison: "incomparable", BaselineID: prev.RevisionID, RevisionID: p.in.RevisionID,
			Partial: true, Changes: []asm.APISchemaClaimChange{}}, nil
	}
	if p.fact == asm.APISchemaFactObserved {
		// An observed union only grows: the current snapshot is the history plus the claims of this revision.
		cur.Claims = append(append([]asm.APISchemaClaim{}, before.Claims...), p.claims...)
	}
	return mapSchemaDiff(asm.DiffAPISchema(&before, cur))
}

func mapSchemaDiff(d asm.APISchemaDiff, err error) (asm.APISchemaDiff, error) {
	if err != nil {
		return asm.APISchemaDiff{}, ErrAPIRevisionInvalid
	}
	return d, nil
}

// APIClaimCursor is the position after the last claim of a page of ListAPISchemaClaims.
type APIClaimCursor struct{ SourceID, RevisionID, Kind, Value string }

func (c APIClaimCursor) valid() bool {
	if c == (APIClaimCursor{}) {
		return true
	}
	return apiIDRE.MatchString(c.SourceID) && apiIDRE.MatchString(c.RevisionID) && apiClaimKinds[c.Kind] && apiClaimValueRE.MatchString(c.Value)
}

// ListAPISchemaClaims is a keyset page of the stored claims of ONE parameter of ONE schedule, ordered by source, revision,
// kind and value; after is the cursor of the previous page (zero for the first) and next is nil on the last page. The
// rows are asm.APISchemaClaim, so a caller can fold them with asm.AggregateAPISchemaClaims. Claims of revisions whose
// details were pruned are gone.
func (d *DB) ListAPISchemaClaims(ctx context.Context, scheduleID int64, parameterID string, after APIClaimCursor, limit int) (rows []asm.APISchemaClaim, next *APIClaimCursor, err error) {
	if !apiDigestRE.MatchString(parameterID) || !after.valid() {
		return nil, nil, ErrAPICursor
	}
	n := apiPageLimit(limit)
	r, err := d.QueryContext(ctx, `SELECT parameter_id, fact_kind, claim_kind, claim_value, confidence, source_id, revision_id, observed_at
FROM asm_api_schema_claims WHERE schedule_id = $1 AND parameter_id = $2 AND (source_id, revision_id, claim_kind, claim_value) > ($3, $4, $5, $6)
ORDER BY source_id, revision_id, claim_kind, claim_value LIMIT $7`, scheduleID, parameterID, after.SourceID, after.RevisionID, after.Kind, after.Value, n+1)
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	for r.Next() {
		var c asm.APISchemaClaim
		var at time.Time
		if err = r.Scan(&c.ParameterID, &c.Fact, &c.Kind, &c.Value, &c.Confidence, &c.SourceID, &c.RevisionID, &at); err != nil {
			return nil, nil, err
		}
		c.ObservedAt = at.UTC()
		rows = append(rows, c)
	}
	if err = r.Err(); err != nil {
		return nil, nil, err
	}
	if len(rows) > n {
		rows = rows[:n]
		last := rows[n-1]
		next = &APIClaimCursor{SourceID: last.SourceID, RevisionID: last.RevisionID, Kind: last.Kind, Value: last.Value}
	}
	return rows, next, nil
}

// APIClaimChangeCursor is the position after the last change of a page of ListAPIClaimChanges.
type APIClaimChangeCursor struct{ ParameterID, ClaimKind, Slot, Kind string }

func (c APIClaimChangeCursor) valid() bool {
	if c == (APIClaimChangeCursor{}) {
		return true
	}
	return apiDigestRE.MatchString(c.ParameterID) && apiClaimKinds[c.ClaimKind] && apiClaimSlotRE.MatchString(c.Slot) && apiClaimChangeKinds[c.Kind]
}

// ListAPIClaimChanges is a keyset page of the field-level changes recorded for one revision, ordered by parameter, claim
// kind, slot and change kind. An empty list of a revision whose details were pruned means "unknown".
func (d *DB) ListAPIClaimChanges(ctx context.Context, scheduleID int64, sourceID, revisionID string, after APIClaimChangeCursor, limit int) (rows []asm.APISchemaClaimChange, next *APIClaimChangeCursor, err error) {
	if !apiIDRE.MatchString(sourceID) || !apiIDRE.MatchString(revisionID) || !after.valid() {
		return nil, nil, ErrAPICursor
	}
	n := apiPageLimit(limit)
	r, err := d.QueryContext(ctx, `SELECT parameter_id, claim_kind, slot, kind, added, removed FROM asm_api_claim_changes
WHERE schedule_id = $1 AND source_id = $2 AND revision_id = $3 AND (parameter_id, claim_kind, slot, kind) > ($4, $5, $6, $7)
ORDER BY parameter_id, claim_kind, slot, kind LIMIT $8`, scheduleID, sourceID, revisionID, after.ParameterID, after.ClaimKind, after.Slot, after.Kind, n+1)
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	for r.Next() {
		var c asm.APISchemaClaimChange
		var added, removed []byte
		if err = r.Scan(&c.ParameterID, &c.ClaimKind, &c.Slot, &c.Kind, &added, &removed); err != nil {
			return nil, nil, err
		}
		if err = unmarshalClaimValues(added, &c.Added); err != nil {
			return nil, nil, err
		}
		if err = unmarshalClaimValues(removed, &c.Removed); err != nil {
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
		next = &APIClaimChangeCursor{ParameterID: last.ParameterID, ClaimKind: last.ClaimKind, Slot: last.Slot, Kind: last.Kind}
	}
	return rows, next, nil
}

// unmarshalClaimValues decodes a stored JSON array of claim values; an empty array is nil (as asm.DiffAPISchema emits).
func unmarshalClaimValues(b []byte, out *[]string) error {
	var v []string
	if err := json.Unmarshal(b, &v); err != nil {
		return errors.New("asm api inventory: malformed stored claim values")
	}
	if len(v) > 0 {
		*out = v
	}
	return nil
}

// LoadAPIExportClaims reads the schema claims the exports of #324 carry for the given parameters of one schedule, in one
// deterministic order (parameter, fact, kind, value, source, confidence):
//   - documented claims of the LATEST revision (by sequence, partial or complete coverage) of every specification source
//     only: a newer document replaces the documented claims of its source, so a parameter that revision does not
//     describe completely has no documented claim, whatever an older document said;
//   - observed claims of every kept revision, one row per parameter, source, kind, value and confidence (the newest such
//     row): an observed union only grows;
//   - only the kinds type, requiredness, media_type and format (an allowlisted token), the presence flag constraints
//     (nullable, deprecated, read_only, write_only, unique_items, has_pattern, has_enum, has_default) and the integer
//     bound constraints ("name=N", the reviewed structural bounds of #314). Auth and refs are never read.
//
// More than maxClaims rows is reported as truncated with no rows: an export is whole or refused, never cut.
func (d *DB) LoadAPIExportClaims(ctx context.Context, scheduleID int64, parameterIDs []string, maxClaims int) (rows []asm.APISchemaClaim, truncated bool, err error) {
	if len(parameterIDs) == 0 || maxClaims < 1 {
		return nil, false, nil
	}
	for _, id := range parameterIDs {
		if !apiDigestRE.MatchString(id) {
			return nil, false, ErrAPICursor
		}
	}
	r, err := d.QueryContext(ctx, `WITH latest AS (
  SELECT DISTINCT ON (source_id) source_id, revision_id FROM asm_api_source_revisions
  WHERE schedule_id = $1 AND fact_kind = 'documented' AND coverage IN ('partial', 'complete')
  ORDER BY source_id, seq DESC
), claims AS (
  SELECT c.parameter_id, c.fact_kind, c.claim_kind, c.claim_value, c.confidence, c.source_id, c.revision_id, c.observed_at
  FROM asm_api_schema_claims c JOIN latest l ON l.source_id = c.source_id AND l.revision_id = c.revision_id
  WHERE c.schedule_id = $1 AND c.fact_kind = 'documented' AND c.parameter_id = ANY($2::text[])
    AND (c.claim_kind IN ('type', 'requiredness', 'media_type', 'format') OR (c.claim_kind = 'constraint' AND c.claim_value IN
      ('nullable', 'deprecated', 'read_only', 'write_only', 'unique_items', 'has_pattern', 'has_enum', 'has_default'))
      OR (c.claim_kind = 'constraint' AND c.claim_value ~ '^(minimum|maximum|exclusive_minimum|exclusive_maximum|min_length|max_length|min_items|max_items|min_properties|max_properties|multiple_of)=-?[0-9]{1,9}$'))
  UNION ALL
  SELECT * FROM (SELECT DISTINCT ON (c.parameter_id, c.source_id, c.claim_kind, c.claim_value, c.confidence)
      c.parameter_id, c.fact_kind, c.claim_kind, c.claim_value, c.confidence, c.source_id, c.revision_id, c.observed_at
    FROM asm_api_schema_claims c
    WHERE c.schedule_id = $1 AND c.fact_kind = 'observed' AND c.parameter_id = ANY($2::text[]) AND c.claim_kind IN ('type', 'media_type')
    ORDER BY c.parameter_id, c.source_id, c.claim_kind, c.claim_value, c.confidence, c.observed_at DESC, c.revision_id DESC) o
)
SELECT parameter_id, fact_kind, claim_kind, claim_value, confidence, source_id, revision_id, observed_at FROM claims
ORDER BY parameter_id, fact_kind, claim_kind, claim_value, source_id, confidence LIMIT $3`, scheduleID, pqStringArray(parameterIDs), maxClaims+1)
	if err != nil {
		return nil, false, err
	}
	defer r.Close()
	for r.Next() {
		var c asm.APISchemaClaim
		if err = r.Scan(&c.ParameterID, &c.Fact, &c.Kind, &c.Value, &c.Confidence, &c.SourceID, &c.RevisionID, &c.ObservedAt); err != nil {
			return nil, false, err
		}
		c.ObservedAt = c.ObservedAt.UTC()
		rows = append(rows, c)
	}
	if err = r.Err(); err != nil {
		return nil, false, err
	}
	if len(rows) > maxClaims {
		return nil, true, nil
	}
	return rows, false, nil
}
