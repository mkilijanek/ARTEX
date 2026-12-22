package server

import (
	"context"
	"sort"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Declared responses in the exports (#324, owner decision of 2026-12-19, option 3; migration 5024).
//
// The response sets of the latest revision of every specification source (db.LoadAPIExportResponseDeclarations) are
// merged per operation:
//   - status: "declared" when any source declares responses, else "invalid" or "capped" when any source has one, else
//     "none". A documented operation of the selection that no source holds a set for is "unknown" (its revision predates
//     stored declarations): nothing is reconstructed for it. An operation that is not documented has no entry;
//   - responses: the union of the declared selectors; a selector declares content when any source says so; its
//     description is the retained text when every source that retains one retains the same text, "conflict" when they
//     differ, and otherwise the withholding status of the first source in source order. A retained text that fails the
//     check of the import again (asm.APIDescriptionVerdict with asmAPIDescriptionPolicy, also for a record stored
//     earlier) counts as withheld with the status it fails with, never as text;
//   - hidden: a declared merge beside a capped or invalid set of another source lists "response_set_capped" and
//     "response_set_invalid" (operation-level omissions of openapi.json). A source without a stored set is not listed.
//
// Only api_inventory.json (declared_responses of an operation, with each source's set) and openapi.json
// (asm.BuildAPIOpenAPI31WithResponses) carry them; the graph, SVG and CSV exports never carry a description.

// apiExportMaxResponseRows bounds the response declaration rows one export reads: a selection with more is refused
// (errAPIExportTooLarge), never exported in part.
const apiExportMaxResponseRows = 100000

// apiCanonDeclaredResponses is what the documenting sources of one operation declare about its responses
// (api_inventory.json).
type apiCanonDeclaredResponses struct {
	Status    string                     `json:"status"`
	Responses []apiCanonDeclaredResponse `json:"responses"`
	Sources   []apiCanonResponseSource   `json:"sources"`
}

type apiCanonDeclaredResponse struct {
	Status            string `json:"status"` // the response status selector
	DeclaresContent   bool   `json:"declares_content"`
	DescriptionStatus string `json:"description_status"`
	Description       string `json:"description,omitempty"`
}

type apiCanonResponseSource struct {
	SourceID   string `json:"source_id"`
	RevisionID string `json:"revision_id"`
	Status     string `json:"status"`
}

// apiExportLoadResponses reads and merges the declared responses of the selection's operations into claims.
func apiExportLoadResponses(ctx context.Context, x *apiInvSelected, claims *apiExportClaims) error {
	opIDs := make([]string, 0, len(x.snap.Operations))
	for _, o := range x.snap.Operations {
		opIDs = append(opIDs, o.ID)
	}
	sets, truncated, err := x.pg.LoadAPIExportResponseDeclarations(ctx, x.schedule, opIDs, apiExportMaxResponseRows)
	if err != nil {
		return err
	}
	if truncated {
		return errAPIExportTooLarge
	}
	bySet := map[string][]db.APIResponseSetRow{}
	for _, s := range sets {
		bySet[s.OperationID] = append(bySet[s.OperationID], s)
	}
	claims.declared = map[string]asm.APIDeclaredResponses{}
	claims.responseSources = map[string][]apiCanonResponseSource{}
	for _, o := range x.snap.Operations {
		rows := bySet[o.ID]
		if len(rows) == 0 {
			if o.DocumentedFirstAt != nil {
				claims.declared[o.ID] = asm.APIDeclaredResponses{Status: "unknown"}
			}
			continue
		}
		claims.declared[o.ID] = apiMergeResponseSets(rows)
		for _, r := range rows {
			claims.responseSources[o.ID] = append(claims.responseSources[o.ID], apiCanonResponseSource{SourceID: r.SourceID, RevisionID: r.RevisionID, Status: r.Status})
		}
	}
	return nil
}

// apiMergeResponseSets merges the sets of one operation (in source order) by the rules at the top of this file.
func apiMergeResponseSets(rows []db.APIResponseSetRow) asm.APIDeclaredResponses {
	status := db.APIResponsesNone
	rank := map[string]int{db.APIResponsesNone: 0, db.APIResponsesCapped: 1, db.APIResponsesInvalid: 2, db.APIResponsesDeclared: 3}
	type acc struct {
		content  bool
		texts    map[string]bool
		withheld string
	}
	bySel := map[string]*acc{}
	for _, r := range rows {
		if rank[r.Status] > rank[status] {
			status = r.Status
		}
		for _, d := range r.Declarations {
			a := bySel[d.Selector]
			if a == nil {
				a = &acc{texts: map[string]bool{}}
				bySel[d.Selector] = a
			}
			a.content = a.content || d.DeclaresContent
			// The check of the import, again (also for a record stored earlier): a stored text it rejects is withheld.
			st := d.DescriptionStatus
			if st == asm.OfflineOpenAPIDescriptionRetained {
				st = asm.APIDescriptionVerdict(d.Description, asmAPIDescriptionPolicy)
			}
			if st == asm.OfflineOpenAPIDescriptionRetained {
				a.texts[d.Description] = true
			} else if a.withheld == "" {
				a.withheld = st
			}
		}
	}
	out := asm.APIDeclaredResponses{Status: status}
	if status != db.APIResponsesDeclared {
		return out
	}
	// A declared set beside a capped or invalid one: what that source declares is not in the merge, so it is listed.
	for _, st := range []string{db.APIResponsesCapped, db.APIResponsesInvalid} {
		for _, r := range rows {
			if r.Status == st {
				out.Hidden = append(out.Hidden, "response_set_"+st)
				break
			}
		}
	}
	sels := make([]string, 0, len(bySel))
	for s := range bySel {
		sels = append(sels, s)
	}
	sort.Strings(sels)
	for _, s := range sels {
		a := bySel[s]
		r := asm.APIDeclaredResponse{Selector: s, DeclaresContent: a.content, DescriptionStatus: a.withheld}
		switch len(a.texts) {
		case 0:
		case 1:
			for t := range a.texts {
				r.DescriptionStatus, r.Description = asm.OfflineOpenAPIDescriptionRetained, t
			}
		default:
			r.DescriptionStatus = asm.APIDeclaredDescriptionConflict
		}
		out.Responses = append(out.Responses, r)
	}
	return out
}

// canonicalResponses is the declared_responses entry of one operation (nil for an operation that is not documented).
func (c apiExportClaims) canonicalResponses(op string) *apiCanonDeclaredResponses {
	d, ok := c.declared[op]
	if !ok {
		return nil
	}
	out := &apiCanonDeclaredResponses{Status: d.Status, Responses: []apiCanonDeclaredResponse{}, Sources: []apiCanonResponseSource{}}
	for _, r := range d.Responses {
		out.Responses = append(out.Responses, apiCanonDeclaredResponse{Status: r.Selector, DeclaresContent: r.DeclaresContent,
			DescriptionStatus: r.DescriptionStatus, Description: r.Description})
	}
	out.Sources = append(out.Sources, c.responseSources[op]...)
	return out
}
