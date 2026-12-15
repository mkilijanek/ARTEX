package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/mkilijanek/artex/asm"
)

// Scoped reads behind the per-operation read routes of the API inventory (issue #486, parent #324/#282): the parameters
// of one operation in schema order with their latest retained evidence, the groups of that order, the claim changes of
// one operation or one revision, and the retained evidence of one parameter. Like the reads of slice 1 every query is
// bound to one schedule in SQL, every list is a keyset page, and nothing here reads evidence content or a raw value:
// the rows hold the stored sanitized tokens and the opaque evidence references only.

// APISchemaGroupRow is one group of the parameters of an operation: request parameters by location and media type,
// response parameters by status (the response selector), media type and location, with the number of parameters.
type APISchemaGroupRow struct {
	Direction  string `json:"direction"`
	Status     string `json:"status,omitempty"`
	MediaType  string `json:"media_type,omitempty"`
	Location   string `json:"location"`
	Parameters int    `json:"parameters"`
}

// ListAPIOperationSchemaGroups returns the groups of the parameters of one operation of one schedule in schema order
// (direction, status, media type, location), at most maxGroups; truncated says more exist.
func (d *DB) ListAPIOperationSchemaGroups(ctx context.Context, scheduleID int64, operationID string, maxGroups int) (rows []APISchemaGroupRow, truncated bool, err error) {
	if !apiDigestRE.MatchString(operationID) || maxGroups < 1 {
		return nil, false, ErrAPINotFound
	}
	r, err := d.QueryContext(ctx, `SELECT direction, response_selector, media_type, location, count(*) FROM asm_api_parameters
WHERE schedule_id = $1 AND operation_id = $2 GROUP BY direction, response_selector, media_type, location
ORDER BY direction, response_selector, media_type, location LIMIT $3`, scheduleID, operationID, maxGroups+1)
	if err != nil {
		return nil, false, err
	}
	defer r.Close()
	for r.Next() {
		var g APISchemaGroupRow
		if err = r.Scan(&g.Direction, &g.Status, &g.MediaType, &g.Location, &g.Parameters); err != nil {
			return nil, false, err
		}
		rows = append(rows, g)
	}
	if err = r.Err(); err != nil {
		return nil, false, err
	}
	if len(rows) > maxGroups {
		return rows[:maxGroups], true, nil
	}
	return rows, false, nil
}

// ListAPIOperationSchemaParameters is a keyset page of the parameters of one operation of one schedule in schema order
// (direction, response selector, media type, location, id), so the members of one group are contiguous across pages.
// Each row carries its latest retained evidence reference, chosen exactly as LoadAPIProjection chooses it. after is the
// id of the last parameter of the previous page ("" for the first); an id that is not a parameter of the operation is
// ErrAPICursor. next is "" on the last page.
func (d *DB) ListAPIOperationSchemaParameters(ctx context.Context, scheduleID int64, operationID, after string, limit int) (rows []APIProjectionParameterRow, next string, err error) {
	if err = apiCursor(after); err != nil {
		return nil, "", err
	}
	if !apiDigestRE.MatchString(operationID) {
		return nil, "", ErrAPICursor
	}
	if after != "" {
		var ok bool
		if err = d.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM asm_api_parameters WHERE schedule_id = $1 AND operation_id = $2 AND parameter_id = $3)`,
			scheduleID, operationID, after).Scan(&ok); err != nil {
			return nil, "", err
		}
		if !ok {
			return nil, "", ErrAPICursor
		}
	}
	n := apiPageLimit(limit)
	r, err := d.QueryContext(ctx, `SELECT p.parameter_id, p.operation_id, p.direction, p.response_selector, p.location, p.name, p.media_type, p.body_path,
p.documented_first_at, p.documented_last_at, p.observed_first_at, p.observed_last_at, COALESCE(e.source_id, ''), COALESCE(e.evidence_ref, '')
FROM asm_api_parameters p
LEFT JOIN LATERAL (SELECT b.source_id, b.evidence_ref FROM asm_api_parameter_observations b
  WHERE b.schedule_id = p.schedule_id AND b.parameter_id = p.parameter_id AND b.evidence_ref <> ''
  ORDER BY b.observed_at DESC, b.source_id, b.revision_id LIMIT 1) e ON true
WHERE p.schedule_id = $1 AND p.operation_id = $2 AND ($3 = '' OR (p.direction, p.response_selector, p.media_type, p.location, p.parameter_id) >
  (SELECT a.direction, a.response_selector, a.media_type, a.location, a.parameter_id FROM asm_api_parameters a
   WHERE a.schedule_id = $1 AND a.operation_id = $2 AND a.parameter_id = $3))
ORDER BY p.direction, p.response_selector, p.media_type, p.location, p.parameter_id LIMIT $4`, scheduleID, operationID, after, n+1)
	if err != nil {
		return nil, "", err
	}
	defer r.Close()
	for r.Next() {
		var q APIProjectionParameterRow
		var bp []byte
		if err = r.Scan(&q.ID, &q.OperationID, &q.Direction, &q.ResponseSelector, &q.Location, &q.Name, &q.MediaType, &bp,
			&q.DocumentedFirstAt, &q.DocumentedLastAt, &q.ObservedFirstAt, &q.ObservedLastAt, &q.SourceID, &q.EvidenceRef); err != nil {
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

// APIOperationParametersIn returns which of ids are parameters of one operation of one schedule (the parents a schema
// page links its nested body fields to).
func (d *DB) APIOperationParametersIn(ctx context.Context, scheduleID int64, operationID string, ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	if !apiDigestRE.MatchString(operationID) {
		return nil, ErrAPICursor
	}
	for _, id := range ids {
		if !apiDigestRE.MatchString(id) {
			return nil, ErrAPICursor
		}
	}
	r, err := d.QueryContext(ctx, `SELECT parameter_id FROM asm_api_parameters WHERE schedule_id = $1 AND operation_id = $2 AND parameter_id = ANY($3::text[])`,
		scheduleID, operationID, pqStringArray(ids))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	for r.Next() {
		var id string
		if err = r.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, r.Err()
}

// APIClaimChangeFilter selects the claim changes ListAPIClaimChangeEntries reads: those of one operation (its parameters'
// schema claim changes and its own auth claim changes), those of a range of revisions of one source (FromSeq < seq <=
// ToSeq: one revision, or every revision after one up to another), or both at once. At least one of OperationID and
// SourceID is set.
type APIClaimChangeFilter struct {
	OperationID string
	SourceID    string
	FromSeq     int64
	ToSeq       int64
}

func (f APIClaimChangeFilter) valid() bool {
	if f.OperationID != "" && !apiDigestRE.MatchString(f.OperationID) {
		return false
	}
	if f.SourceID == "" {
		return f.OperationID != "" && f.FromSeq == 0 && f.ToSeq == 0
	}
	return apiIDRE.MatchString(f.SourceID) && f.FromSeq >= 0 && f.ToSeq > f.FromSeq
}

// APIClaimChangeEntry is one recorded claim change: a schema claim change of a parameter (asm_api_claim_changes, #423)
// or a documented auth claim change of an operation (asm_api_operation_claim_changes, #442), as entity "parameter" or
// "operation". Added and removed are stored claim tokens (an operation claim change has no removal). Each revision
// recorded its changes against the anchor the ingest chose for it (see asm_api_schema.go and asm_api_operation_claims.go),
// never against an arbitrary other revision.
type APIClaimChangeEntry struct {
	SourceID       string   `json:"source_id"`
	ProvenanceKind string   `json:"provenance_kind"` // derived from SourceID (asm.APISourceProvenance), never stored
	RevisionID     string   `json:"revision_id"`
	RevisionSeq    int64    `json:"revision_seq"`
	FactKind       string   `json:"fact_kind"`
	Entity         string   `json:"entity"`
	OperationID    string   `json:"operation_id,omitempty"` // "" when a parameter's operation is not stored
	ParameterID    string   `json:"parameter_id,omitempty"`
	ClaimKind      string   `json:"claim_kind"`
	Slot           string   `json:"slot,omitempty"`
	Kind           string   `json:"kind"`
	Added          []string `json:"added"`
	Removed        []string `json:"removed"`
}

// APIClaimChangeEntryCursor is the position after the last entry of a page of ListAPIClaimChangeEntries.
type APIClaimChangeEntryCursor struct {
	SourceID                                string
	Seq                                     int64
	Entity, EntityID, ClaimKind, Slot, Kind string
}

// Valid reports whether the cursor is the zero cursor or names a position of the order.
func (c APIClaimChangeEntryCursor) Valid() bool {
	if c == (APIClaimChangeEntryCursor{}) {
		return true
	}
	return apiIDRE.MatchString(c.SourceID) && c.Seq >= 1 && (c.Entity == "operation" || c.Entity == "parameter") &&
		apiDigestRE.MatchString(c.EntityID) && apiClaimKinds[c.ClaimKind] && apiClaimSlotRE.MatchString(c.Slot) && apiClaimChangeKinds[c.Kind]
}

// ListAPIClaimChangeEntries is a keyset page of the claim changes of one schedule selected by f, ordered by source,
// revision sequence, entity, entity id, claim kind, slot and kind. Changes of revisions whose details were pruned are
// gone (APIClaimChangesPruned says whether the selection has such revisions).
func (d *DB) ListAPIClaimChangeEntries(ctx context.Context, scheduleID int64, f APIClaimChangeFilter, after APIClaimChangeEntryCursor, limit int) (rows []APIClaimChangeEntry, next *APIClaimChangeEntryCursor, err error) {
	if !after.Valid() || !f.valid() {
		return nil, nil, ErrAPICursor
	}
	n := apiPageLimit(limit)
	r, err := d.QueryContext(ctx, `SELECT source_id, revision_id, seq, fact_kind, entity, entity_id, operation_id, claim_kind, slot, kind, added, removed FROM (
  SELECT c.source_id, c.revision_id, v.seq, c.fact_kind, 'parameter' AS entity, c.parameter_id AS entity_id, COALESCE(p.operation_id, '') AS operation_id,
    c.claim_kind, c.slot, c.kind, c.added, c.removed
  FROM asm_api_claim_changes c
  JOIN asm_api_source_revisions v ON v.schedule_id = c.schedule_id AND v.source_id = c.source_id AND v.revision_id = c.revision_id
  LEFT JOIN asm_api_parameters p ON p.schedule_id = c.schedule_id AND p.parameter_id = c.parameter_id
  WHERE c.schedule_id = $1 AND ($2 = '' OR p.operation_id = $2) AND ($3 = '' OR (c.source_id = $3 AND v.seq > $4 AND v.seq <= $5))
  UNION ALL
  SELECT o.source_id, o.revision_id, v.seq, o.fact_kind, 'operation', o.operation_id, o.operation_id, o.claim_kind, '', o.kind, o.added, '[]'::jsonb
  FROM asm_api_operation_claim_changes o
  JOIN asm_api_source_revisions v ON v.schedule_id = o.schedule_id AND v.source_id = o.source_id AND v.revision_id = o.revision_id
  WHERE o.schedule_id = $1 AND ($2 = '' OR o.operation_id = $2) AND ($3 = '' OR (o.source_id = $3 AND v.seq > $4 AND v.seq <= $5))
) x WHERE (source_id, seq, entity, entity_id, claim_kind, slot, kind) > ($6, $7, $8, $9, $10, $11, $12)
ORDER BY source_id, seq, entity, entity_id, claim_kind, slot, kind LIMIT $13`,
		scheduleID, f.OperationID, f.SourceID, f.FromSeq, f.ToSeq, after.SourceID, after.Seq, after.Entity, after.EntityID, after.ClaimKind, after.Slot, after.Kind, n+1)
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	for r.Next() {
		var e APIClaimChangeEntry
		var entityID string
		var added, removed []byte
		if err = r.Scan(&e.SourceID, &e.RevisionID, &e.RevisionSeq, &e.FactKind, &e.Entity, &entityID, &e.OperationID, &e.ClaimKind, &e.Slot, &e.Kind, &added, &removed); err != nil {
			return nil, nil, err
		}
		if e.Entity == "parameter" {
			e.ParameterID = entityID
		}
		if err = unmarshalClaimValues(added, &e.Added); err != nil {
			return nil, nil, err
		}
		if err = unmarshalClaimValues(removed, &e.Removed); err != nil {
			return nil, nil, err
		}
		if e.Added == nil {
			e.Added = []string{}
		}
		if e.Removed == nil {
			e.Removed = []string{}
		}
		e.ProvenanceKind = asm.APISourceProvenance(e.SourceID)
		rows = append(rows, e)
	}
	if err = r.Err(); err != nil {
		return nil, nil, err
	}
	if len(rows) > n {
		rows = rows[:n]
		k := APIClaimChangeEntryKey(rows[n-1])
		next = &k
	}
	return rows, next, nil
}

// APIClaimChangeEntryKey is the cursor position of an entry of ListAPIClaimChangeEntries.
func APIClaimChangeEntryKey(e APIClaimChangeEntry) APIClaimChangeEntryCursor {
	id := e.ParameterID
	if e.Entity == "operation" {
		id = e.OperationID
	}
	return APIClaimChangeEntryCursor{SourceID: e.SourceID, Seq: e.RevisionSeq, Entity: e.Entity, EntityID: id, ClaimKind: e.ClaimKind, Slot: e.Slot, Kind: e.Kind}
}

// APIClaimChangesPruned reports whether a revision of the selection of f (every source of the schedule when f names
// none) had its details pruned: its claim changes are gone, so a list of the selection is not the whole history.
func (d *DB) APIClaimChangesPruned(ctx context.Context, scheduleID int64, f APIClaimChangeFilter) (bool, error) {
	if !f.valid() {
		return false, ErrAPICursor
	}
	var pruned bool
	err := d.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM asm_api_source_revisions WHERE schedule_id = $1 AND details_pruned_at IS NOT NULL
AND ($2 = '' OR (source_id = $2 AND seq > $3 AND seq <= $4)))`, scheduleID, f.SourceID, f.FromSeq, f.ToSeq).Scan(&pruned)
	return pruned, err
}

// GetAPIParameter returns one parameter of one operation of one schedule, or ErrAPINotFound (a parameter of another
// operation or another schedule included).
func (d *DB) GetAPIParameter(ctx context.Context, scheduleID int64, operationID, parameterID string) (*APIParameterRow, error) {
	if !apiDigestRE.MatchString(operationID) || !apiDigestRE.MatchString(parameterID) {
		return nil, ErrAPINotFound
	}
	var q APIParameterRow
	var bp []byte
	err := d.QueryRowContext(ctx, `SELECT parameter_id, operation_id, direction, response_selector, location, name, media_type, body_path,
documented_first_at, documented_last_at, observed_first_at, observed_last_at
FROM asm_api_parameters WHERE schedule_id = $1 AND operation_id = $2 AND parameter_id = $3`, scheduleID, operationID, parameterID).
		Scan(&q.ID, &q.OperationID, &q.Direction, &q.ResponseSelector, &q.Location, &q.Name, &q.MediaType, &bp, &q.DocumentedFirstAt, &q.DocumentedLastAt, &q.ObservedFirstAt, &q.ObservedLastAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAPINotFound
	}
	if err != nil {
		return nil, err
	}
	q.BodyPath = bp
	return &q, nil
}

// APIParameterEvidenceRow is one retained observation of a parameter with its provenance: the source, its provenance
// kind (derived from the source id, asm.APISourceProvenance; "inferred" has no source of its own today, so it never
// appears), the stored source kind and fact kind of the revision, the revision and its sequence, the run that produced it
// (absent for an import), the opaque evidence reference (never content), when the revision observed it, and the first
// and last time any retained revision of the same source observed the parameter. Pruned revisions no longer appear.
type APIParameterEvidenceRow struct {
	SourceID          string    `json:"source_id"`
	ProvenanceKind    string    `json:"provenance_kind"`
	SourceKind        string    `json:"source_kind"`
	RevisionID        string    `json:"revision_id"`
	RevisionSeq       int64     `json:"revision_seq"`
	RunID             *int64    `json:"run_id,omitempty"`
	FactKind          string    `json:"fact_kind"`
	EvidenceRef       string    `json:"evidence_ref,omitempty"`
	ObservedAt        time.Time `json:"observed_at"`
	SourceFirstSeenAt time.Time `json:"source_first_seen_at"`
	SourceLastSeenAt  time.Time `json:"source_last_seen_at"`
}

// ListAPIParameterEvidence is a keyset page of the retained observations of one parameter of one operation of one
// schedule, ordered by source and revision id.
func (d *DB) ListAPIParameterEvidence(ctx context.Context, scheduleID int64, operationID, parameterID string, after APIObservationCursor, limit int) (rows []APIParameterEvidenceRow, next *APIObservationCursor, err error) {
	if (after.SourceID != "" || after.RevisionID != "") && (!apiIDRE.MatchString(after.SourceID) || !apiIDRE.MatchString(after.RevisionID)) {
		return nil, nil, ErrAPICursor
	}
	if !apiDigestRE.MatchString(operationID) || !apiDigestRE.MatchString(parameterID) {
		return nil, nil, ErrAPICursor
	}
	n := apiPageLimit(limit)
	r, err := d.QueryContext(ctx, `SELECT source_id, revision_id, fact_kind, source_kind, seq, run_id, evidence_ref, observed_at, first_seen, last_seen FROM (
  SELECT o.source_id, o.revision_id, o.fact_kind, v.source_kind, v.seq, v.run_id, o.evidence_ref, o.observed_at,
    min(o.observed_at) OVER (PARTITION BY o.source_id) AS first_seen, max(o.observed_at) OVER (PARTITION BY o.source_id) AS last_seen
  FROM asm_api_parameter_observations o
  JOIN asm_api_source_revisions v ON v.schedule_id = o.schedule_id AND v.source_id = o.source_id AND v.revision_id = o.revision_id
  WHERE o.schedule_id = $1 AND o.operation_id = $2 AND o.parameter_id = $3
) x WHERE (source_id, revision_id) > ($4, $5) ORDER BY source_id, revision_id LIMIT $6`,
		scheduleID, operationID, parameterID, after.SourceID, after.RevisionID, n+1)
	if err != nil {
		return nil, nil, err
	}
	defer r.Close()
	for r.Next() {
		var v APIParameterEvidenceRow
		if err = r.Scan(&v.SourceID, &v.RevisionID, &v.FactKind, &v.SourceKind, &v.RevisionSeq, &v.RunID, &v.EvidenceRef, &v.ObservedAt,
			&v.SourceFirstSeenAt, &v.SourceLastSeenAt); err != nil {
			return nil, nil, err
		}
		v.ObservedAt, v.SourceFirstSeenAt, v.SourceLastSeenAt = v.ObservedAt.UTC(), v.SourceFirstSeenAt.UTC(), v.SourceLastSeenAt.UTC()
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
