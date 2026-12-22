package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Per-operation read routes of the stored ASM API inventory (issue #486, parents #324 and #282): what the analyst UI needs
// to show one operation without downloading an export.
//
//   - GET .../operations/{op}/schema: the request and response parameters of one operation, each exactly the entry
//     api_inventory.json carries for it (apiCanonParameterOf: identity, the schema claims kind by kind with their
//     provenance, documented and observed apart, conflict flags, "not_exported" for a kind no source states, and the
//     latest evidence reference), in schema order (direction, status, media type, location, id) so the members of one
//     group are contiguous across pages; the header carries the operation's canonical entry (its documented
//     authentication included) and the bounded list of its groups. The nesting of body fields is the page's
//     relationships: a contains edge from the enclosing field (wherever it is paged) to each nested field of the page,
//     the edges api_inventory.json draws for them.
//   - GET .../operations/{op}/claim-changes (optionally ?source=&revision=[&from=]) and
//     GET .../sources/{source}/revisions/{revision}/claim-changes (optionally ?from=): the recorded schema claim changes
//     of the parameters (#423) and the documented auth claim changes of the operations (#442), of one operation, one
//     revision, or a revision pair (every revision of the source after from up to the revision). Each revision recorded
//     its changes against the anchor its ingest chose (db/asm_api_schema.go), so every entry is relative to its own
//     revision's anchor, which may precede from, not to from; nothing is diffed on the fly.
//     claim_changes_status says whether a revision of the selection lost its details to retention.
//   - GET .../operations/{op}/parameters/{param}/evidence: the retained observations of one parameter with their
//     provenance (source, provenance kind, revision, run, first and last seen per source, evidence reference).
//
// Same rules as the slice 1 routes: admin-only, the schedule and every id of the path bound to it in SQL (another
// schedule's id is a bare 404), keyset pages of at most db.APIListMax rows with a cursor bound to the schedule, the route
// and its parent. Every page is also bounded in bytes (apiReadMaxBytes) and the schema page in claims (apiReadMaxClaims);
// the declared_responses entry of the schema header counts against the byte bound;
// a page a bound ended says so in truncated_by. Read-only: nothing here contacts a target, reads evidence content or calls
// a model, and only stored sanitized tokens and opaque references are answered.

// apiOperationSchemaName names the shape of the operation schema answer; its parameters follow api_inventory.json of
// schema version apiCanonicalSchemaVersion.
const apiOperationSchemaName = "artex-api-operation-schema/1"

// The bounds are variables so the tests can reach them without storing thousands of rows; production never changes them.
var (
	// apiReadMaxBytes bounds the encoded items of one page of these routes.
	apiReadMaxBytes = 4 << 20
	// apiReadMaxClaims bounds the schema claims one schema page reads; a page over it is shortened.
	apiReadMaxClaims = 20000
	// apiSchemaMaxGroups bounds the groups the schema header lists.
	apiSchemaMaxGroups = 200
)

// errAPIReadTooLarge: a single record exceeds the bounds of one page, so no page can hold it (413, never cut).
var errAPIReadTooLarge = errors.New("a single record exceeds the bounds of one page of an API inventory read")

// apiSchemaHeader is the header of the operation schema answer.
type apiSchemaHeader struct {
	Schema                 string                 `json:"schema"`
	CanonicalSchemaVersion int                    `json:"canonical_schema_version"`
	Operation              apiCanonOperation      `json:"operation"`
	Groups                 []db.APISchemaGroupRow `json:"groups"`
	GroupsTruncated        bool                   `json:"groups_truncated"`
	MaxGroups              int                    `json:"max_groups"`
	MaxClaims              int                    `json:"max_claims"`
	Limitations            []string               `json:"limitations"`
}

// apiReadFit is the number of items whose encoding fits in apiReadMaxBytes; errAPIReadTooLarge when not even the first does.
func apiReadFit[T any](items []T) (int, error) { return apiReadFitAfter(0, items) }

// apiReadFitAfter is apiReadFit with reserved bytes of the page already taken by its header.
func apiReadFitAfter[T any](reserved int, items []T) (int, error) {
	total := reserved
	for i, it := range items {
		b, err := json.Marshal(it)
		if err != nil {
			return 0, err
		}
		total += len(b) + 1
		if total > apiReadMaxBytes {
			if i == 0 {
				return 0, errAPIReadTooLarge
			}
			return i, nil
		}
	}
	return len(items), nil
}

// apiReadHeaderBytes is the encoded size of the declared_responses entry of a page header, counted against the page.
func apiReadHeaderBytes(d *apiCanonDeclaredResponses) int {
	if d == nil {
		return 0
	}
	b, err := json.Marshal(d)
	if err != nil {
		return 0
	}
	return len(b) + 1
}

// apiInvOperationSchema answers the parameters of one operation with their schema claims (see the file comment).
func (s *Server) apiInvOperationSchema(w http.ResponseWriter, r *http.Request) {
	r, cancel := apiExportContext(r)
	defer cancel()
	pg, id, op, ok := s.apiInvOperation(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	snap, err := pg.LoadAPIProjection(ctx, id, db.APIProjectionSelection{OperationID: op.ID}, 1, 1)
	if err == nil && len(snap.Operations) == 0 {
		err = db.ErrAPINotFound
	}
	if err != nil {
		apiInvFailure(w, err)
		return
	}
	opClaims, truncated, err := pg.LoadAPIExportOperationClaims(ctx, id, []string{op.ID}, apiExportMaxOperationClaims)
	if err == nil && truncated {
		err = errAPIReadTooLarge
	}
	var claims apiExportClaims
	var omitted []apiOmission
	if err == nil {
		omitted = apiAddOmissions(nil, "operation_auth", "auth_claim_invalid", claims.addOperationClaims(opClaims))
		// The declared responses (#324), read exactly as the canonical export reads them, so the header equals its entry.
		err = apiExportLoadResponses(ctx, &apiInvSelected{pg: pg, schedule: id, snap: snap}, &claims)
		if errors.Is(err, errAPIExportTooLarge) {
			err = errAPIReadTooLarge
		}
		// The header is not a page of items, so no item bound covers it: the declared responses of the operation (a set per
		// documenting source, each with up to one description per status) must fit one page's bytes, or the read is refused
		// (413), never cut.
		if err == nil {
			var enc []byte
			if enc, err = json.Marshal(claims.canonicalResponses(op.ID)); err == nil && len(enc) > apiReadMaxBytes {
				err = errAPIReadTooLarge
			}
		}
	}
	if err != nil {
		apiInvFailure(w, err)
		return
	}
	origins := map[string]bool{}
	for _, o := range snap.Origins {
		origins[o.ID] = true
	}
	groups, groupsTruncated, err := pg.ListAPIOperationSchemaGroups(ctx, id, op.ID, apiSchemaMaxGroups)
	if err != nil {
		apiInvFailure(w, err)
		return
	}
	// The correlation of the operation, read exactly as the canonical export of the same selection reads it (#431): the
	// authority groups of the snapshot's origins, whole and bounded per group; none for a group without a base-path
	// origin, so the header equals the export's entry.
	corr, err := apiLoadCorrelations(ctx, pg, id, apiAuthorities(snap.Origins))
	if err != nil {
		apiInvFailure(w, err)
		return
	}
	canonOp := apiCanonOperationOf(id, snap.Operations[0], origins, claims)
	canonOp.Correlation = corr.of(canonOp.ID, canonOp.OriginID)
	page := &apiInvPage{MaxBytes: apiReadMaxBytes, Schema: &apiSchemaHeader{Schema: apiOperationSchemaName, CanonicalSchemaVersion: apiCanonicalSchemaVersion,
		Operation: canonOp, Groups: nonNil(groups), GroupsTruncated: groupsTruncated,
		MaxGroups: apiSchemaMaxGroups, MaxClaims: apiReadMaxClaims, Limitations: apiCanonicalLimitations}}
	s.apiInvListIn(w, r, pg, id, "schema", op.ID, page, func(pg *db.DB, id int64, after string, limit int) (any, string, error) {
		rows, next, err := pg.ListAPIOperationSchemaParameters(ctx, id, op.ID, after, limit)
		if err != nil {
			return nil, "", err
		}
		by := ""
		if next != "" {
			by = "limit"
		}
		// The claims of the page: a page whose claims exceed apiReadMaxClaims is halved until they fit; a single
		// parameter over the bound cannot be answered in part and is refused.
		n := len(rows)
		var pc apiExportClaims
		var invalid map[string]bool
		for n > 0 {
			ids := make([]string, 0, n)
			for _, p := range rows[:n] {
				ids = append(ids, p.ID)
			}
			cr, cut, err := pg.LoadAPIExportClaims(ctx, id, ids, apiReadMaxClaims)
			if err != nil {
				return nil, "", err
			}
			if !cut {
				// A claim the export cannot interpret withholds its parameter's claims, as in api_inventory.json (#512).
				kept, bad := apiWithholdInvalidClaims(cr)
				if pc, err = apiExportClaimsOf(kept); err == nil {
					invalid = apiStringSetOf(bad)
					break
				} else if !errors.Is(err, errAPIExportTooLarge) {
					return nil, "", err
				}
			}
			if n == 1 {
				return nil, "", errAPIReadTooLarge
			}
			n /= 2
			by = "max_claims"
		}
		items := make([]apiCanonParameter, 0, n)
		parents := make([]string, 0, n) // the key of the enclosing body field of each item, "" for none
		for _, p := range rows[:n] {
			c, ident, path, verified := apiCanonParameterOf(id, p, pc)
			items = append(items, c)
			parent := ""
			if verified && p.Location == "body" && len(path) > 0 {
				ident.BodyPath = path[:len(path)-1]
				if pk, err := asm.APIParameterKey(ident); err == nil {
					parent = pk
				}
			}
			parents = append(parents, parent)
		}
		fit, err := apiReadFitAfter(apiReadHeaderBytes(canonOp.DeclaredResponses), items)
		if err != nil {
			return nil, "", err
		}
		if fit < len(items) {
			items, by = items[:fit], "max_bytes"
		}
		// The nesting: a contains edge from the enclosing body field (wherever it is paged) to each item of this page, for
		// a stored parent only, exactly as api_inventory.json draws it.
		var want []string
		for _, pk := range parents[:len(items)] {
			if pk != "" {
				want = append(want, pk)
			}
		}
		stored, err := pg.APIOperationParametersIn(ctx, id, op.ID, want)
		if err != nil {
			return nil, "", err
		}
		// The omissions of the page: the operation's withheld authentication and the withheld schemas of its items.
		var withheld []string
		for _, it := range items {
			if invalid[it.ID] {
				withheld = append(withheld, it.ID)
			}
		}
		page.Omissions = apiAddOmissions(append([]apiOmission(nil), omitted...), "parameter_schema", "schema_claim_invalid", withheld)
		page.Relationships = []asm.APIGraphEdge{}
		for i, it := range items {
			if pk := parents[i]; pk != "" && stored[pk] {
				page.Relationships = append(page.Relationships, asm.APIGraphEdge{From: pk, To: it.ID, Kind: "contains"})
			}
		}
		if len(items) < len(rows) {
			next = items[len(items)-1].ID
		}
		if next != "" {
			page.TruncatedBy = by
		}
		return items, next, nil
	})
}

// apiClaimChangePos and apiClaimChangeCursorOf encode and decode the position of a claim-change page.
func apiClaimChangePos(c db.APIClaimChangeEntryCursor) string {
	return strings.Join([]string{c.SourceID, strconv.FormatInt(c.Seq, 10), c.Entity, c.EntityID, c.ClaimKind, c.Slot, c.Kind}, apiCursorSep2)
}

func apiClaimChangeCursorOf(pos string) (db.APIClaimChangeEntryCursor, error) {
	if pos == "" {
		return db.APIClaimChangeEntryCursor{}, nil
	}
	p := strings.Split(pos, apiCursorSep2)
	if len(p) != 7 {
		return db.APIClaimChangeEntryCursor{}, db.ErrAPICursor
	}
	seq, err := strconv.ParseInt(p[1], 10, 64)
	if err != nil || seq < 1 {
		return db.APIClaimChangeEntryCursor{}, db.ErrAPICursor
	}
	c := db.APIClaimChangeEntryCursor{SourceID: p[0], Seq: seq, Entity: p[2], EntityID: p[3], ClaimKind: p[4], Slot: p[5], Kind: p[6]}
	if !c.Valid() {
		return db.APIClaimChangeEntryCursor{}, db.ErrAPICursor
	}
	return c, nil
}

// apiInvClaimRange resolves a revision range of one source for a claim-change list: the revision (the end of the range)
// and, with from, an earlier revision of the same source (the range is every revision after from up to the revision);
// without from the range is the revision alone. A revision or from that is not one of the source (another schedule's
// included) is a bare 404; a from that is not earlier than the revision is refused with 400. It answers and returns
// false on any refusal.
func apiInvClaimRange(w http.ResponseWriter, r *http.Request, pg *db.DB, id int64, f *db.APIClaimChangeFilter, page *apiInvPage, source, revision, from string) bool {
	rev, err := pg.GetAPISourceRevision(r.Context(), id, source, revision)
	if err != nil {
		apiInvFailure(w, err)
		return false
	}
	f.SourceID, f.FromSeq, f.ToSeq = rev.SourceID, rev.Seq-1, rev.Seq
	page.Revision = rev
	page.Selection["source"], page.Selection["revision"] = rev.SourceID, rev.RevisionID
	if from != "" {
		start, err := pg.GetAPISourceRevision(r.Context(), id, source, from)
		if err != nil {
			apiInvFailure(w, err)
			return false
		}
		if start.Seq >= rev.Seq {
			writeErr(w, http.StatusBadRequest, "from must name an earlier revision of the source")
			return false
		}
		f.FromSeq = start.Seq
		page.Selection["from"] = start.RevisionID
	}
	return true
}

// apiInvClaimChanges answers one page of the claim changes of f; parent binds the cursor to the route and its filter.
// claim_changes_status is "recorded", or "details_pruned" when a revision of the selection had its details pruned (its
// changes are gone, so the list is not the whole history; an empty list is then not "nothing changed").
func (s *Server) apiInvClaimChanges(w http.ResponseWriter, r *http.Request, pg *db.DB, id int64, f db.APIClaimChangeFilter, page *apiInvPage) {
	pruned, err := pg.APIClaimChangesPruned(r.Context(), id, f)
	if err != nil {
		apiInvFailure(w, err)
		return
	}
	page.MaxBytes, page.ClaimChangesStatus = apiReadMaxBytes, "recorded"
	if pruned {
		page.ClaimChangesStatus = "details_pruned"
	}
	parent := strings.Join([]string{f.OperationID, f.SourceID, strconv.FormatInt(f.FromSeq, 10), strconv.FormatInt(f.ToSeq, 10)}, apiCursorSep2)
	s.apiInvListIn(w, r, pg, id, "claim-changes", parent, page, func(pg *db.DB, id int64, after string, limit int) (any, string, error) {
		cur, err := apiClaimChangeCursorOf(after)
		if err != nil {
			return nil, "", err
		}
		rows, next, err := pg.ListAPIClaimChangeEntries(r.Context(), id, f, cur, limit)
		if err != nil {
			return nil, "", err
		}
		by := ""
		if next != nil {
			by = "limit"
		}
		fit, err := apiReadFit(rows)
		if err != nil {
			return nil, "", err
		}
		if fit < len(rows) {
			rows, by = rows[:fit], "max_bytes"
			k := db.APIClaimChangeEntryKey(rows[fit-1])
			next = &k
		}
		pos := ""
		if next != nil {
			pos, page.TruncatedBy = apiClaimChangePos(*next), by
		}
		// A stored change with a value the claim model refuses is withheld and listed, never echoed (#512): the change
		// tables keep their values as JSON arrays, which the store does not check against the closed sets.
		kept := make([]db.APIClaimChangeEntry, 0, len(rows))
		var withheld []string
		for _, e := range rows {
			if apiClaimChangeValid(e) {
				kept = append(kept, e)
				continue
			}
			id := e.ParameterID
			if e.Entity == "operation" {
				id = e.OperationID
			}
			withheld = append(withheld, id)
		}
		page.Omissions = apiAddOmissions(nil, "claim_change", "claim_value_invalid", withheld)
		return kept, pos, nil
	})
}

// apiClaimChangeValid reports whether every value of a claim change is one the claim model accepts: an auth token of the
// closed set for an operation, a value of the claim kind for a parameter.
func apiClaimChangeValid(e db.APIClaimChangeEntry) bool {
	for _, vs := range [][]string{e.Added, e.Removed} {
		for _, v := range vs {
			switch e.Entity {
			case "operation":
				if e.ClaimKind != asm.APIOperationClaimKindAuth || !asm.ValidAPIAuthToken(v) {
					return false
				}
			case "parameter":
				if !asm.ValidAPISchemaClaimValue(e.FactKind, e.ClaimKind, v) {
					return false
				}
			default:
				return false
			}
		}
	}
	return true
}

// apiInvOperationClaimChanges answers the claim changes of one operation: its parameters' schema claim changes and its
// own auth claim changes, of every retained revision, or (?source=&revision=, optionally &from=) of a revision range.
func (s *Server) apiInvOperationClaimChanges(w http.ResponseWriter, r *http.Request) {
	pg, id, op, ok := s.apiInvOperation(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	source, revision, from := q.Get("source"), q.Get("revision"), q.Get("from")
	if (source == "") != (revision == "") || (from != "" && source == "") {
		writeErr(w, http.StatusBadRequest, "select a revision with both source and revision (and from only with them)")
		return
	}
	f := db.APIClaimChangeFilter{OperationID: op.ID}
	page := &apiInvPage{Operation: op, Selection: map[string]string{"operation": op.ID}}
	if source != "" && !apiInvClaimRange(w, r, pg, id, &f, page, source, revision, from) {
		return
	}
	s.apiInvClaimChanges(w, r, pg, id, f, page)
}

// apiInvRevisionClaimChanges answers the claim changes one revision recorded or (?from=<earlier revision>) those of the
// revision pair: every revision of the source after from up to the revision. Each revision recorded its changes against
// the anchor its ingest chose; nothing is computed here.
func (s *Server) apiInvRevisionClaimChanges(w http.ResponseWriter, r *http.Request) {
	pg, id, ok := s.apiInvSchedule(w, r)
	if !ok {
		return
	}
	var f db.APIClaimChangeFilter
	page := &apiInvPage{Selection: map[string]string{}}
	if !apiInvClaimRange(w, r, pg, id, &f, page, r.PathValue("source"), r.PathValue("revision"), r.URL.Query().Get("from")) {
		return
	}
	s.apiInvClaimChanges(w, r, pg, id, f, page)
}

// apiInvParameterEvidence answers the retained observations of one parameter of one operation with their provenance.
func (s *Server) apiInvParameterEvidence(w http.ResponseWriter, r *http.Request) {
	pg, id, op, ok := s.apiInvOperation(w, r)
	if !ok {
		return
	}
	param, err := pg.GetAPIParameter(r.Context(), id, op.ID, r.PathValue("param"))
	if err != nil {
		apiInvFailure(w, err)
		return
	}
	page := &apiInvPage{Operation: op, Parameter: param, MaxBytes: apiReadMaxBytes}
	s.apiInvListIn(w, r, pg, id, "parameter-evidence", op.ID+apiCursorSep2+param.ID, page, func(pg *db.DB, id int64, after string, limit int) (any, string, error) {
		var cur db.APIObservationCursor
		if after != "" {
			src, rev, found := strings.Cut(after, apiCursorSep2)
			if !found || src == "" || rev == "" {
				return nil, "", db.ErrAPICursor
			}
			cur = db.APIObservationCursor{SourceID: src, RevisionID: rev}
		}
		rows, next, err := pg.ListAPIParameterEvidence(r.Context(), id, op.ID, param.ID, cur, limit)
		if err != nil {
			return nil, "", err
		}
		by := ""
		if next != nil {
			by = "limit"
		}
		fit, err := apiReadFit(rows)
		if err != nil {
			return nil, "", err
		}
		if fit < len(rows) {
			rows, by = rows[:fit], "max_bytes"
			next = &db.APIObservationCursor{SourceID: rows[fit-1].SourceID, RevisionID: rows[fit-1].RevisionID}
		}
		pos := ""
		if next != nil {
			pos, page.TruncatedBy = next.SourceID+apiCursorSep2+next.RevisionID, by
		}
		return nonNil(rows), pos, nil
	})
}

func apiStringSetOf(in []string) map[string]bool {
	out := make(map[string]bool, len(in))
	for _, v := range in {
		out[v] = true
	}
	return out
}
