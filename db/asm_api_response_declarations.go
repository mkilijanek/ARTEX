package db

import (
	"context"
	"database/sql"
	"regexp"
	"sort"
	"unicode"
	"unicode/utf8"

	"github.com/mkilijanek/artex/asm"
)

// Response declarations of the API inventory (migration 5024, issue #324, owner decision of 2026-12-19, option 3).
//
// A specification revision may state, per operation, whether it declares responses (APIIngestResponseSet.Status) and,
// per declared response, its status selector, whether it declares content and its bounded, sanitized description or the
// reason the description was withheld. The declarations arrive with their operation (APIIngestOperation.Responses), are
// validated here, are part of the content identity of the revision (apiRevisionDigestInput, "api-revision/v5" only when
// present), are written in the transaction of IngestAPIRevision and are pruned with the details of the revision; the
// ledger row stays.
//
// A description is inert, untrusted text: the repository re-checks what the normalizer guarantees (1 to 1024 bytes,
// valid UTF-8, no control or format character, no angle bracket) and refuses the revision otherwise, never repairs it.
// An operation of a revision stored without sets (every revision stored before 5024) has unknown responses; nothing is
// reconstructed for it. No change of the declarations is recorded between revisions: the exports read the latest
// revision of each specification source (LoadAPIExportResponseDeclarations).

const (
	APIResponsesDeclared = "declared"
	APIResponsesNone     = "none"
	APIResponsesInvalid  = "invalid"
	APIResponsesCapped   = "capped"

	// APIMaxResponseDeclarationsPerRevision bounds the response declarations of one revision. The caller stores a
	// revision over it with every set "capped" and no declaration, never a truncated list.
	APIMaxResponseDeclarationsPerRevision = 20000
	// apiMaxResponseDescriptionBytes is asm.OfflineOpenAPIMaxDescriptionBytes, the CHECK of migration 5024.
	apiMaxResponseDescriptionBytes = 1024
)

// APIIngestResponseSet is what one operation of a specification revision declares about its responses.
type APIIngestResponseSet struct {
	Status       string // APIResponsesDeclared, APIResponsesNone, APIResponsesInvalid or APIResponsesCapped
	Declarations []APIIngestResponseDeclaration
}

// APIIngestResponseDeclaration is one declared response: Description is set exactly when DescriptionStatus is
// asm.OfflineOpenAPIDescriptionRetained.
type APIIngestResponseDeclaration struct {
	Selector          string
	DeclaresContent   bool
	DescriptionStatus string
	Description       string
}

var apiResponseSelectorRE = regexp.MustCompile(`^([1-5][0-9][0-9]|[1-5]XX|default)$`)

type apiRespSetRec struct {
	OperationID string `json:"operation_id"`
	Status      string `json:"status"`
}

type apiRespDeclRec struct {
	OperationID       string  `json:"operation_id"`
	Selector          string  `json:"selector"`
	DeclaresContent   bool    `json:"declares_content"`
	DescriptionStatus string  `json:"description_status"`
	Description       *string `json:"description"`
}

// apiValidResponseDescription is the repository's check of a retained description (the CHECK of migration 5024 and
// the normalizer's guarantees): never repaired here.
func apiValidResponseDescription(s string) bool {
	if s == "" || len(s) > apiMaxResponseDescriptionBytes || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == ' ' || r == ' ' || r == '<' || r == '>' {
			return false
		}
	}
	return true
}

// addResponses attaches the response set of one operation to the revision; nil attaches none.
func (p *apiPrepared) addResponses(op string, set *APIIngestResponseSet) error {
	if set == nil {
		return nil
	}
	switch set.Status {
	case APIResponsesDeclared:
	case APIResponsesNone, APIResponsesInvalid, APIResponsesCapped:
		if len(set.Declarations) > 0 {
			return ErrAPIRevisionInvalid
		}
	default:
		return ErrAPIRevisionInvalid
	}
	p.respSets = append(p.respSets, apiRespSetRec{OperationID: op, Status: set.Status})
	seen := make(map[string]bool, len(set.Declarations))
	for _, d := range set.Declarations {
		if len(p.respDecls) >= APIMaxResponseDeclarationsPerRevision || !apiResponseSelectorRE.MatchString(d.Selector) || seen[d.Selector] ||
			!asm.ValidOfflineOpenAPIDescriptionStatus(d.DescriptionStatus) {
			return ErrAPIRevisionInvalid
		}
		seen[d.Selector] = true
		rec := apiRespDeclRec{OperationID: op, Selector: d.Selector, DeclaresContent: d.DeclaresContent, DescriptionStatus: d.DescriptionStatus}
		if d.DescriptionStatus == asm.OfflineOpenAPIDescriptionRetained {
			if !apiValidResponseDescription(d.Description) {
				return ErrAPIRevisionInvalid
			}
			desc := d.Description
			rec.Description = &desc
		} else if d.Description != "" {
			return ErrAPIRevisionInvalid
		}
		p.respDecls = append(p.respDecls, rec)
	}
	return nil
}

// validateResponses refuses response sets of an observation revision (a declaration is never an observed response) and
// sorts the sets and declarations.
func (p *apiPrepared) validateResponses() error {
	if len(p.respSets) == 0 {
		return nil
	}
	if p.fact != asm.APISchemaFactDocumented {
		return ErrAPIRevisionInvalid
	}
	sort.Slice(p.respSets, func(i, j int) bool { return p.respSets[i].OperationID < p.respSets[j].OperationID })
	for i := 1; i < len(p.respSets); i++ {
		if p.respSets[i].OperationID == p.respSets[i-1].OperationID {
			return ErrAPIRevisionInvalid
		}
	}
	sort.Slice(p.respDecls, func(i, j int) bool {
		a, b := p.respDecls[i], p.respDecls[j]
		if a.OperationID != b.OperationID {
			return a.OperationID < b.OperationID
		}
		return a.Selector < b.Selector
	})
	return nil
}

// apiResponseDigest is the part of the content identity the response declarations add (operation, status; operation,
// selector, content flag, description status, description).
func (p *apiPrepared) apiResponseDigest() (sets [][2]string, decls [][5]string) {
	sets = make([][2]string, len(p.respSets))
	for i, s := range p.respSets {
		sets[i] = [2]string{s.OperationID, s.Status}
	}
	decls = make([][5]string, len(p.respDecls))
	for i, d := range p.respDecls {
		content, desc := "0", ""
		if d.DeclaresContent {
			content = "1"
		}
		if d.Description != nil {
			desc = *d.Description
		}
		decls[i] = [5]string{d.OperationID, d.Selector, content, d.DescriptionStatus, desc}
	}
	return sets, decls
}

// writeResponses stores the response sets and declarations of the revision. The foreign key to the operation
// observations refuses a set for an operation that is not a member of the revision; the CHECKs refuse an observed fact,
// a selector, status or description outside the closed forms.
func (p *apiPrepared) writeResponses(ctx context.Context, tx *sql.Tx) error {
	if len(p.respSets) == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO asm_api_response_sets(schedule_id, source_id, revision_id, operation_id, fact_kind, status)
SELECT $1, $2, $3, r.operation_id, $4, r.status FROM jsonb_to_recordset($5::jsonb) AS r(operation_id text, status text)`,
		p.in.ScheduleID, p.in.SourceID, p.in.RevisionID, p.fact, mustJSON(p.respSets)); err != nil {
		return mapAPIError(err)
	}
	if len(p.respDecls) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO asm_api_response_declarations(schedule_id, source_id, revision_id, operation_id, selector,
declares_content, description_status, description)
SELECT $1, $2, $3, r.operation_id, r.selector, r.declares_content, r.description_status, r.description
FROM jsonb_to_recordset($4::jsonb) AS r(operation_id text, selector text, declares_content boolean, description_status text, description text)`,
		p.in.ScheduleID, p.in.SourceID, p.in.RevisionID, mustJSON(p.respDecls))
	return mapAPIError(err)
}

// APIResponseDeclarationRow is one declared response of one operation in the latest revision of one specification
// source.
type APIResponseDeclarationRow struct {
	Selector          string
	DeclaresContent   bool
	DescriptionStatus string
	Description       string
}

// APIResponseSetRow is the response set of one operation in the latest revision of one specification source.
type APIResponseSetRow struct {
	OperationID  string
	SourceID     string
	RevisionID   string
	Status       string
	Declarations []APIResponseDeclarationRow // sorted by selector; empty unless Status is APIResponsesDeclared
}

// LoadAPIExportResponseDeclarations reads the response sets the exports of #324 carry for the given operations of one
// schedule: those of the LATEST revision (by sequence, partial or complete coverage) of every specification source only,
// as for the documented claims (LoadAPIExportOperationClaims). An operation that no such revision holds a set for has
// unknown responses. Sets are ordered by operation and source. More than maxRows rows (a set without declarations counts
// as one row, one with declarations as one row per declaration) is reported as truncated with no sets.
func (d *DB) LoadAPIExportResponseDeclarations(ctx context.Context, scheduleID int64, operationIDs []string, maxRows int) (sets []APIResponseSetRow, truncated bool, err error) {
	if len(operationIDs) == 0 || maxRows < 1 {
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
SELECT s.operation_id, s.source_id, s.revision_id, s.status, d.selector, d.declares_content, d.description_status, d.description
FROM asm_api_response_sets s JOIN latest l ON l.source_id = s.source_id AND l.revision_id = s.revision_id
LEFT JOIN asm_api_response_declarations d ON d.schedule_id = s.schedule_id AND d.source_id = s.source_id
  AND d.revision_id = s.revision_id AND d.operation_id = s.operation_id
WHERE s.schedule_id = $1 AND s.operation_id = ANY($2::text[])
ORDER BY s.operation_id, s.source_id, d.selector COLLATE "C" NULLS FIRST LIMIT $3`, scheduleID, pqStringArray(operationIDs), maxRows+1)
	if err != nil {
		return nil, false, err
	}
	defer r.Close()
	n := 0
	for r.Next() {
		n++
		var op, src, rev, status string
		var sel, dstatus, desc sql.NullString
		var content sql.NullBool
		if err = r.Scan(&op, &src, &rev, &status, &sel, &content, &dstatus, &desc); err != nil {
			return nil, false, err
		}
		if k := len(sets); k == 0 || sets[k-1].OperationID != op || sets[k-1].SourceID != src {
			sets = append(sets, APIResponseSetRow{OperationID: op, SourceID: src, RevisionID: rev, Status: status, Declarations: []APIResponseDeclarationRow{}})
		}
		if sel.Valid {
			last := &sets[len(sets)-1]
			last.Declarations = append(last.Declarations, APIResponseDeclarationRow{Selector: sel.String, DeclaresContent: content.Bool,
				DescriptionStatus: dstatus.String, Description: desc.String})
		}
	}
	if err = r.Err(); err != nil {
		return nil, false, err
	}
	if n > maxRows {
		return nil, true, nil
	}
	return sets, false, nil
}
