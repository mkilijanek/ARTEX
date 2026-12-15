package db

import (
	"context"
	"database/sql"
	"sort"

	"github.com/mkilijanek/artex/asm"
)

// Documented operation claims of the API inventory (migration 5019, issue #442, split out of #323; parent #314).
//
// An operation claim is one sanitized statement about one operation of one specification revision: today only its
// documented authentication, a token of the closed set asm.APIAuthTokens, one row per alternative of the requirement list
// ("none" is the anonymous one). Never a scheme name, a parameter name, a URL, a scope or a description. Claims arrive
// with their operation (APIIngestOperation.Claims), are validated by package asm, are part of the content identity of the
// revision (apiRevisionDigestInput, "api-revision/v4" only when present), are written in the transaction of
// IngestAPIRevision and are pruned with the details of the revision; the ledger row stays.
//
// The changes (asm.DiffAPIOperationClaims) are computed against the baseline of the membership diff when that revision
// carries operation claims too, and record only the values the new revision adds for an operation (#314 A11): a partial
// specification never states a removal, and a replaced value or an operation no longer described is not one. The
// exports read the latest revision of each specification source instead (LoadAPIExportOperationClaims).

const (
	// apiMaxOperationClaimsPerRevision bounds the operation claims of one revision before deduplication: every operation of
	// a revision (apiMaxOperationsPerRevision) with every token of the closed set.
	apiMaxOperationClaimsPerRevision = apiMaxOperationsPerRevision * 10
)

// addOperationClaims attaches the claims of one operation to the revision.
func (p *apiPrepared) addOperationClaims(op string, claims []APIIngestClaim) error {
	for _, c := range claims {
		if len(p.opClaims) >= apiMaxOperationClaimsPerRevision {
			return ErrAPIRevisionInvalid
		}
		p.opClaims = append(p.opClaims, asm.APIOperationClaim{OperationID: op, Kind: c.Kind, Value: c.Value, Confidence: c.Confidence,
			SourceID: p.in.SourceID, RevisionID: p.in.RevisionID, ObservedAt: p.in.ObservedAt})
	}
	return nil
}

// validateOperationClaims refuses operation claims of an observation revision, validates the claims with package asm,
// collapses exact duplicates (the same claim with another confidence is invalid) and sorts them.
func (p *apiPrepared) validateOperationClaims() error {
	if len(p.opClaims) == 0 {
		return nil
	}
	if p.fact != asm.APISchemaFactDocumented {
		return ErrAPIRevisionInvalid
	}
	seen := make(map[apiClaimKey]string, len(p.opClaims))
	out := p.opClaims[:0]
	for _, c := range p.opClaims {
		if asm.ValidateAPIOperationClaim(c) != nil {
			return ErrAPIRevisionInvalid
		}
		k := apiClaimKey{c.OperationID, c.Kind, c.Value}
		if conf, dup := seen[k]; dup {
			if conf != c.Confidence {
				return ErrAPIRevisionInvalid
			}
			continue
		}
		seen[k] = c.Confidence
		out = append(out, c)
	}
	p.opClaims = out
	sort.Slice(p.opClaims, func(i, j int) bool {
		a, b := p.opClaims[i], p.opClaims[j]
		switch {
		case a.OperationID != b.OperationID:
			return a.OperationID < b.OperationID
		case a.Kind != b.Kind:
			return a.Kind < b.Kind
		}
		return a.Value < b.Value
	})
	// The operations are members (each claim came with its operation); the asm contract checks it again.
	if _, err := asm.DiffAPIOperationClaims(nil, nil, p.rev, p.opClaims); err != nil {
		return ErrAPIRevisionInvalid
	}
	return nil
}

type apiOpClaimRec struct {
	OperationID string `json:"operation_id"`
	Kind        string `json:"claim_kind"`
	Value       string `json:"claim_value"`
	Confidence  string `json:"confidence"`
}

// writeOperationClaims stores the operation claims of the revision. The foreign key to the operation observations refuses
// a claim for an operation that is not a member of the revision (or of another schedule); the CHECKs refuse an observed
// fact and any value outside the closed token set.
func (p *apiPrepared) writeOperationClaims(ctx context.Context, tx *sql.Tx) error {
	if len(p.opClaims) == 0 {
		return nil
	}
	recs := make([]apiOpClaimRec, len(p.opClaims))
	for i, c := range p.opClaims {
		recs[i] = apiOpClaimRec{OperationID: c.OperationID, Kind: c.Kind, Value: c.Value, Confidence: c.Confidence}
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO asm_api_operation_claims(schedule_id, source_id, revision_id, operation_id, fact_kind, claim_kind, claim_value, confidence, observed_at)
SELECT $1, $2, $3, r.operation_id, $4, r.claim_kind, r.claim_value, r.confidence, $6
FROM jsonb_to_recordset($5::jsonb) AS r(operation_id text, claim_kind text, claim_value text, confidence text)`,
		p.in.ScheduleID, p.in.SourceID, p.in.RevisionID, p.fact, mustJSON(recs), p.in.ObservedAt)
	return mapAPIError(err)
}

func (p *apiPrepared) writeOperationClaimChanges(ctx context.Context, tx *sql.Tx, changes []asm.APIOperationClaimChange) error {
	if len(changes) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO asm_api_operation_claim_changes(schedule_id, source_id, revision_id, fact_kind, operation_id, claim_kind, kind, added)
SELECT $1, $2, $3, $4, r.operation_id, r.claim_kind, r.kind, r.added
FROM jsonb_to_recordset($5::jsonb) AS r(kind text, operation_id text, claim_kind text, added jsonb)`,
		p.in.ScheduleID, p.in.SourceID, p.in.RevisionID, p.fact, mustJSON(changes))
	return mapAPIError(err)
}

// diffOperationClaims compares the operation claims of the revision with those of prev (the baseline of the membership
// diff) when both carry operation claims; otherwise it records nothing.
func (p *apiPrepared) diffOperationClaims(ctx context.Context, tx *sql.Tx, prev *asm.APIRevision) ([]asm.APIOperationClaimChange, error) {
	if len(p.opClaims) == 0 || prev == nil || p.fact != asm.APISchemaFactDocumented {
		return []asm.APIOperationClaimChange{}, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT operation_id, claim_kind, claim_value, confidence, observed_at FROM asm_api_operation_claims
WHERE schedule_id = $1 AND source_id = $2 AND revision_id = $3`, p.in.ScheduleID, p.in.SourceID, prev.RevisionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var before []asm.APIOperationClaim
	for rows.Next() {
		c := asm.APIOperationClaim{SourceID: p.in.SourceID, RevisionID: prev.RevisionID}
		if err := rows.Scan(&c.OperationID, &c.Kind, &c.Value, &c.Confidence, &c.ObservedAt); err != nil {
			return nil, err
		}
		before = append(before, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(before) == 0 {
		return []asm.APIOperationClaimChange{}, nil
	}
	changes, err := asm.DiffAPIOperationClaims(prev, before, p.rev, p.opClaims)
	if err != nil {
		return nil, ErrAPIRevisionInvalid
	}
	return changes, nil
}

// LoadAPIExportOperationClaims reads the documented operation claims the exports of #324 carry for the given operations of
// one schedule: those of the LATEST revision (by sequence, partial or complete coverage) of every specification source
// only, as for the documented schema claims (LoadAPIExportClaims): a newer document replaces the operation claims of its
// source, so an operation that revision states no security for has no claim, whatever an older document said. Rows are
// ordered by operation, source, kind and value. More than maxClaims rows is reported as truncated with no rows.
func (d *DB) LoadAPIExportOperationClaims(ctx context.Context, scheduleID int64, operationIDs []string, maxClaims int) (rows []asm.APIOperationClaim, truncated bool, err error) {
	if len(operationIDs) == 0 || maxClaims < 1 {
		return nil, false, nil
	}
	for _, id := range operationIDs {
		if !apiDigestRE.MatchString(id) {
			return nil, false, ErrAPICursor
		}
	}
	r, err := d.QueryContext(ctx, `WITH latest AS (
  SELECT DISTINCT ON (source_id) source_id, revision_id FROM asm_api_source_revisions
  WHERE schedule_id = $1 AND fact_kind = 'documented' AND coverage IN ('partial', 'complete')
  ORDER BY source_id, seq DESC
)
SELECT c.operation_id, c.claim_kind, c.claim_value, c.confidence, c.source_id, c.revision_id, c.observed_at
FROM asm_api_operation_claims c JOIN latest l ON l.source_id = c.source_id AND l.revision_id = c.revision_id
WHERE c.schedule_id = $1 AND c.operation_id = ANY($2::text[])
ORDER BY c.operation_id, c.source_id, c.claim_kind, c.claim_value LIMIT $3`, scheduleID, pqStringArray(operationIDs), maxClaims+1)
	if err != nil {
		return nil, false, err
	}
	defer r.Close()
	for r.Next() {
		var c asm.APIOperationClaim
		if err = r.Scan(&c.OperationID, &c.Kind, &c.Value, &c.Confidence, &c.SourceID, &c.RevisionID, &c.ObservedAt); err != nil {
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
