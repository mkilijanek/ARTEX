package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Read API of the stored ASM API inventory (issue #324 slice 1, parent #314 sections 10.3 to 10.5).
//
// Every route is GET, admin-only (routeAdmin, like every ASM route) and bound to one schedule: the schedule must exist,
// and every operation, source and revision named in the path must belong to it, otherwise the answer is 404 with no data
// (an id of another schedule is indistinguishable from one that does not exist). Lists are keyset pages of at most
// db.APIListMax rows (db.APIListDefault by default) with an opaque cursor bound to the schedule, the list and its parent,
// so a malformed cursor or one issued for another schedule or list is refused with 400. Responses carry the coverage the
// sources reported and evidence references only: the store holds no raw query, header, cookie or body value and these
// routes read no evidence content. Nothing here contacts a target, starts a scan or calls a model.
//
// The canonical JSON, OpenAPI 3.1 and SVG exports (slice 2) are in asm_api_inventory_export.go. Out of these slices:
// schema claims (#323) and the UI (#282). The per-operation schema, claim-change and parameter evidence routes (#486) are
// in asm_api_read_routes.go.

const (
	// apiGraphMaxOperations and apiGraphMaxParameters bound one graph export (the hard ceilings of #314: 2,000 operations
	// and 20,000 parameter entries). A larger selection is cut at the bound, by id, and the export says so.
	apiGraphMaxOperations = 2000
	apiGraphMaxParameters = 20000
	// apiCursorMaxLen bounds the encoded cursor before it is decoded.
	apiCursorMaxLen = 1024
)

var (
	apiInvDigestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	apiInvIDRE     = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

func (s *Server) registerASMAPIInventoryRoutes(rt *router) {
	const base = "GET /api/asm/schedules/{id}/api-inventory"
	rt.Route(base+"/origins", routeAdmin, s.asmRoute(s.apiInvListOrigins))
	rt.Route(base+"/services", routeAdmin, s.asmRoute(s.apiInvListServices))
	rt.Route(base+"/operations", routeAdmin, s.asmRoute(s.apiInvListOperations))
	rt.Route(base+"/operations/{op}", routeAdmin, s.asmRoute(s.apiInvGetOperation))
	rt.Route(base+"/operations/{op}/parameters", routeAdmin, s.asmRoute(s.apiInvListParameters))
	rt.Route(base+"/sources", routeAdmin, s.asmRoute(s.apiInvListSources))
	rt.Route(base+"/sources/{source}/revisions", routeAdmin, s.asmRoute(s.apiInvListRevisions))
	rt.Route(base+"/sources/{source}/revisions/{revision}/changes", routeAdmin, s.asmRoute(s.apiInvListChanges))
	rt.Route(base+"/graph.json", routeAdmin, s.asmRoute(s.apiInvGraph))
	// The per-operation read routes of #486 (asm_api_read_routes.go): same authorization, schedule binding and paging.
	rt.Route(base+"/operations/{op}/schema", routeAdmin, s.asmRoute(s.apiInvOperationSchema))
	rt.Route(base+"/operations/{op}/claim-changes", routeAdmin, s.asmRoute(s.apiInvOperationClaimChanges))
	rt.Route(base+"/operations/{op}/parameters/{param}/evidence", routeAdmin, s.asmRoute(s.apiInvParameterEvidence))
	rt.Route(base+"/sources/{source}/revisions/{revision}/claim-changes", routeAdmin, s.asmRoute(s.apiInvRevisionClaimChanges))
	// The exports of slice 2 (asm_api_inventory_export.go): same authorization, schedule binding and selection.
	rt.Route(base+"/api_inventory.json", routeAdmin, s.asmRoute(s.apiInvCanonicalExport))
	rt.Route(base+"/openapi.json", routeAdmin, s.asmRoute(s.apiInvOpenAPIExport))
	rt.Route(base+"/graph.svg", routeAdmin, s.asmRoute(s.apiInvSVGExport))
	rt.Route(base+"/api_operations.csv", routeAdmin, s.asmRoute(s.apiInvOperationsCSVExport))
	rt.Route(base+"/api_parameters.csv", routeAdmin, s.asmRoute(s.apiInvParametersCSVExport))
}

// apiInvPage is the envelope of every list. Truncated is true when more rows follow (next_cursor is set). Partial is true
// unless the latest revision of every source reported complete coverage; even then it is what the sources said, not a
// completeness guarantee of the store.
type apiInvPage struct {
	Items         any                      `json:"items"`
	Limit         int                      `json:"limit"`
	NextCursor    string                   `json:"next_cursor,omitempty"`
	Truncated     bool                     `json:"truncated"`
	Partial       bool                     `json:"partial"`
	Coverage      db.APIInventoryCoverage  `json:"coverage"`
	Operation     *db.APIOperationRow      `json:"operation,omitempty"`
	Correlation   *apiOpCorrelation        `json:"correlation,omitempty"`
	Revision      *db.APISourceRevisionRow `json:"revision,omitempty"`
	ChangesStatus string                   `json:"changes_status,omitempty"`
	// The fields below are set by the read routes of #486 only (asm_api_read_routes.go).
	// TruncatedBy says which bound ended a truncated page: "limit" (the page size), "max_claims" (the schema claims one
	// page reads) or "max_bytes" (the encoded items of one page). MaxBytes is that byte bound.
	TruncatedBy string `json:"truncated_by,omitempty"`
	MaxBytes    int    `json:"max_bytes,omitempty"`
	// Schema is the header of the operation schema route; Selection the filter of a claim-change list; Parameter the
	// parameter of an evidence list.
	Schema    *apiSchemaHeader    `json:"schema,omitempty"`
	Selection map[string]string   `json:"selection,omitempty"`
	Parameter *db.APIParameterRow `json:"parameter,omitempty"`
	// ClaimChangesStatus is "recorded", or "details_pruned" when a revision of the selection lost its details (and its
	// claim changes) to retention.
	ClaimChangesStatus string `json:"claim_changes_status,omitempty"`
	// Relationships are the contains edges of the nested body fields of a schema page (nil, so absent, elsewhere).
	Relationships []asm.APIGraphEdge `json:"relationships,omitempty"`
	// Omissions of a read page (#512). A schema page lists them as api_inventory.json does: the operation's
	// authentication withheld ("operation_auth", "auth_claim_invalid") and the withheld schemas of the page's items
	// ("parameter_schema", "schema_claim_invalid"). A claim-change page lists the changes it withheld for a value the
	// claim model refuses ("claim_change", "claim_value_invalid", by parameter or operation id). Absent when there is none.
	Omissions []apiOmission `json:"omissions,omitempty"`
}

func apiInvFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrAPICursor):
		writeErr(w, http.StatusBadRequest, "invalid cursor")
	case errors.Is(err, db.ErrAPINotFound), errors.Is(err, db.ErrASMNotFound), errors.Is(err, db.ErrAPIScheduleNotFound):
		writeErr(w, http.StatusNotFound, "not found")
	case errors.Is(err, errAPIReadTooLarge):
		writeErr(w, http.StatusRequestEntityTooLarge, "a single record exceeds the bounds of one page of this read")
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		writeErr(w, http.StatusServiceUnavailable, "the API inventory read exceeded its time limit")
	default:
		log.Printf("[asm] api inventory read: %v", err)
		writeErr(w, http.StatusInternalServerError, "the API inventory cannot be read")
	}
}

// apiInvSchedule resolves the database and the schedule of the path; it answers and returns false when either is missing.
func (s *Server) apiInvSchedule(w http.ResponseWriter, r *http.Request) (*db.DB, int64, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, 0, false
	}
	id, ok := asmID(w, r)
	if !ok {
		return nil, 0, false
	}
	if _, err := pg.GetASMSchedule(r.Context(), id); err != nil {
		apiInvFailure(w, err)
		return nil, 0, false
	}
	return pg, id, true
}

// apiInvLimit is the page size: db.APIListDefault when absent or not positive, at most db.APIListMax; a non-number is refused.
func apiInvLimit(w http.ResponseWriter, r *http.Request) (int, bool) {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return db.APIListDefault, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "limit must be an integer")
		return 0, false
	}
	if n < 1 {
		return db.APIListDefault, true
	}
	return min(n, db.APIListMax), true
}

// The cursor is opaque to the client: base64url of version, list kind, schedule, parent (operation or source/revision)
// and position, separated by a unit separator. It is not a secret (the position is an id the page already returned), it
// only binds the position to the list it came from, so it cannot be replayed against another schedule or list.
const apiCursorSep = "\x1f"

func apiCursorEncode(kind string, schedule int64, parent, pos string) string {
	if pos == "" {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(strings.Join([]string{"v1", kind, strconv.FormatInt(schedule, 10), parent, pos}, apiCursorSep)))
}

// apiCursorDecode returns the position of the cursor of the request ("" for none) or db.ErrAPICursor.
func apiCursorDecode(r *http.Request, kind string, schedule int64, parent string) (string, error) {
	raw := r.URL.Query().Get("cursor")
	if raw == "" {
		return "", nil
	}
	if len(raw) > apiCursorMaxLen {
		return "", db.ErrAPICursor
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return "", db.ErrAPICursor
	}
	parts := strings.Split(string(b), apiCursorSep)
	if len(parts) != 5 || parts[0] != "v1" || parts[1] != kind || parts[2] != strconv.FormatInt(schedule, 10) || parts[3] != parent || parts[4] == "" {
		return "", db.ErrAPICursor
	}
	return parts[4], nil
}

// apiInvList runs one list read with its cursor, limit and coverage, and writes the page.
func (s *Server) apiInvList(w http.ResponseWriter, r *http.Request, kind, parent string, read func(pg *db.DB, schedule int64, after string, limit int) (items any, next string, err error)) {
	pg, id, ok := s.apiInvSchedule(w, r)
	if !ok {
		return
	}
	s.apiInvListIn(w, r, pg, id, kind, parent, nil, read)
}

func (s *Server) apiInvListIn(w http.ResponseWriter, r *http.Request, pg *db.DB, id int64, kind, parent string, page *apiInvPage,
	read func(pg *db.DB, schedule int64, after string, limit int) (items any, next string, err error)) {
	limit, ok := apiInvLimit(w, r)
	if !ok {
		return
	}
	after, err := apiCursorDecode(r, kind, id, parent)
	if err != nil {
		apiInvFailure(w, err)
		return
	}
	items, next, err := read(pg, id, after, limit)
	if err != nil {
		apiInvFailure(w, err)
		return
	}
	cov, err := pg.APIInventoryCoverageOf(r.Context(), id)
	if err != nil {
		apiInvFailure(w, err)
		return
	}
	if page == nil {
		page = &apiInvPage{}
	}
	page.Items, page.Limit, page.Coverage = items, limit, cov
	page.NextCursor = apiCursorEncode(kind, id, parent, next)
	page.Truncated = page.NextCursor != ""
	page.Partial = cov.Status != "latest_revisions_complete"
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	writeJSON(w, http.StatusOK, page)
}

func nonNil[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

func (s *Server) apiInvListOrigins(w http.ResponseWriter, r *http.Request) {
	s.apiInvList(w, r, "origins", "", func(pg *db.DB, id int64, after string, limit int) (any, string, error) {
		rows, next, err := pg.ListAPIOrigins(r.Context(), id, after, limit)
		return nonNil(rows), next, err
	})
}

func (s *Server) apiInvListServices(w http.ResponseWriter, r *http.Request) {
	s.apiInvList(w, r, "services", "", func(pg *db.DB, id int64, after string, limit int) (any, string, error) {
		rows, next, err := pg.ListAPIServices(r.Context(), id, after, limit)
		return nonNil(rows), next, err
	})
}

func (s *Server) apiInvListOperations(w http.ResponseWriter, r *http.Request) {
	s.apiInvList(w, r, "operations", "", func(pg *db.DB, id int64, after string, limit int) (any, string, error) {
		rows, next, err := pg.ListAPIOperations(r.Context(), id, after, limit)
		return nonNil(rows), next, err
	})
}

func (s *Server) apiInvListSources(w http.ResponseWriter, r *http.Request) {
	s.apiInvList(w, r, "sources", "", func(pg *db.DB, id int64, after string, limit int) (any, string, error) {
		rows, next, err := pg.ListAPISources(r.Context(), id, after, limit)
		return nonNil(rows), next, err
	})
}

// apiInvOperation resolves the operation of the path inside the schedule, or answers 404.
func (s *Server) apiInvOperation(w http.ResponseWriter, r *http.Request) (*db.DB, int64, *db.APIOperationRow, bool) {
	pg, id, ok := s.apiInvSchedule(w, r)
	if !ok {
		return nil, 0, nil, false
	}
	opID := r.PathValue("op")
	if !apiInvDigestRE.MatchString(opID) {
		writeErr(w, http.StatusNotFound, "not found")
		return nil, 0, nil, false
	}
	op, err := pg.GetAPIOperation(r.Context(), id, opID)
	if err != nil {
		apiInvFailure(w, err)
		return nil, 0, nil, false
	}
	return pg, id, op, true
}

// apiInvGetOperation answers the operation with a page of its retained observations (source, revision, fact kind and the
// opaque evidence reference).
func (s *Server) apiInvGetOperation(w http.ResponseWriter, r *http.Request) {
	pg, id, op, ok := s.apiInvOperation(w, r)
	if !ok {
		return
	}
	// Only the operation's own authority group is read (db.LoadAPICorrelationGroups), and only when that authority has a
	// base-path origin.
	var corr apiCorrelations
	if op.OriginID != "" {
		origin, err := pg.GetAPIOrigin(r.Context(), id, op.OriginID)
		if err != nil {
			apiInvFailure(w, err)
			return
		}
		if corr, err = apiLoadCorrelations(r.Context(), pg, id, apiAuthorities([]db.APIOriginRow{*origin})); err != nil {
			apiInvFailure(w, err)
			return
		}
	}
	s.apiInvListIn(w, r, pg, id, "observations", op.ID, &apiInvPage{Operation: op, Correlation: corr.of(op.ID, op.OriginID)}, func(pg *db.DB, id int64, after string, limit int) (any, string, error) {
		var cur db.APIObservationCursor
		if after != "" {
			src, rev, found := strings.Cut(after, apiCursorSep2)
			if !found {
				return nil, "", db.ErrAPICursor
			}
			cur = db.APIObservationCursor{SourceID: src, RevisionID: rev}
		}
		rows, next, err := pg.ListAPIOperationObservations(r.Context(), id, op.ID, cur, limit)
		pos := ""
		if next != nil {
			pos = next.SourceID + apiCursorSep2 + next.RevisionID
		}
		return nonNil(rows), pos, err
	})
}

// apiCursorSep2 separates the parts of a composite position inside a cursor.
const apiCursorSep2 = "\x1e"

func (s *Server) apiInvListParameters(w http.ResponseWriter, r *http.Request) {
	pg, id, op, ok := s.apiInvOperation(w, r)
	if !ok {
		return
	}
	s.apiInvListIn(w, r, pg, id, "parameters", op.ID, &apiInvPage{}, func(pg *db.DB, id int64, after string, limit int) (any, string, error) {
		rows, next, err := pg.ListAPIParameters(r.Context(), id, op.ID, after, limit)
		return nonNil(rows), next, err
	})
}

func (s *Server) apiInvListRevisions(w http.ResponseWriter, r *http.Request) {
	pg, id, ok := s.apiInvSchedule(w, r)
	if !ok {
		return
	}
	source := r.PathValue("source")
	if exists, err := pg.APISourceExists(r.Context(), id, source); err != nil || !exists {
		if err == nil {
			err = db.ErrAPINotFound
		}
		apiInvFailure(w, err)
		return
	}
	s.apiInvListIn(w, r, pg, id, "revisions", source, &apiInvPage{}, func(pg *db.DB, id int64, after string, limit int) (any, string, error) {
		var before int64
		if after != "" {
			n, err := strconv.ParseInt(after, 10, 64)
			if err != nil || n < 1 {
				return nil, "", db.ErrAPICursor
			}
			before = n
		}
		rows, next, err := pg.ListAPISourceRevisions(r.Context(), id, source, before, limit)
		pos := ""
		if next > 0 {
			pos = strconv.FormatInt(next, 10)
		}
		return nonNil(rows), pos, err
	})
}

// apiInvListChanges answers the recorded changes of one revision. changes_status (db.APISourceRevisionRow.ChangesStatus)
// says what the list means: recorded only when the revision was compared with a baseline; no_baseline, incomparable or
// unknown_details_pruned otherwise, so an empty list is never read as "nothing changed" (#422). The revision carries
// baseline_coverage and baseline_details_pruned.
func (s *Server) apiInvListChanges(w http.ResponseWriter, r *http.Request) {
	pg, id, ok := s.apiInvSchedule(w, r)
	if !ok {
		return
	}
	source, revision := r.PathValue("source"), r.PathValue("revision")
	rev, err := pg.GetAPISourceRevision(r.Context(), id, source, revision)
	if err != nil {
		apiInvFailure(w, err)
		return
	}
	page := &apiInvPage{Revision: rev, ChangesStatus: rev.ChangesStatus()}
	s.apiInvListIn(w, r, pg, id, "changes", source+apiCursorSep2+revision, page, func(pg *db.DB, id int64, after string, limit int) (any, string, error) {
		var cur db.APIChangeCursor
		if after != "" {
			parts := strings.Split(after, apiCursorSep2)
			if len(parts) != 3 || (parts[0] != "added_to_source" && parts[0] != "documented_removed") || (parts[1] != "operation" && parts[1] != "parameter") ||
				!apiInvDigestRE.MatchString(parts[2]) {
				return nil, "", db.ErrAPICursor
			}
			cur = db.APIChangeCursor{Kind: parts[0], Entity: parts[1], ID: parts[2]}
		}
		rows, next, err := pg.ListAPIRevisionChanges(r.Context(), id, source, revision, cur, limit)
		pos := ""
		if next != nil {
			pos = strings.Join([]string{next.Kind, next.Entity, next.ID}, apiCursorSep2)
		}
		return nonNil(rows), pos, err
	})
}

// apiOmission names a stored record the graph export left out and why. The export never invents the missing part.
type apiOmission struct {
	Entity string `json:"entity"`
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// apiGraphExport is the graph JSON export of a selection: the projection of asm.BuildAPIInventoryGraph over the stored
// records, with the selection, the bounds, the coverage and the omission manifest. It holds no time of export, so the
// same stored state gives the same bytes.
type apiGraphExport struct {
	Schema     string                  `json:"schema"`
	ScheduleID int64                   `json:"schedule_id"`
	Selection  map[string]string       `json:"selection"`
	Partial    bool                    `json:"partial"`
	Truncated  bool                    `json:"truncated"`
	Bounds     apiGraphBounds          `json:"bounds"`
	Coverage   db.APIInventoryCoverage `json:"coverage"`
	Omitted    []apiOmission           `json:"omitted"`
	Graph      asm.APIInventoryGraph   `json:"graph"`
	// CorrelationOmissions are the operations of the selection that carry no observed_as edge because they matched
	// several declared operations or because their authority group is over the correlation bound (#431). It is absent
	// when there is none, so a schedule without base-path origins exports the same bytes as before.
	CorrelationOmissions []asm.APICorrelationOmission `json:"correlation_omissions,omitempty"`
}

type apiGraphBounds struct {
	MaxOperations       int  `json:"max_operations"`
	MaxParameters       int  `json:"max_parameters"`
	OperationsTruncated bool `json:"operations_truncated"`
	ParametersTruncated bool `json:"parameters_truncated"`
}

// apiInvGraph exports the graph JSON of one operation (?operation=<id>), one service (?service=<id>) or the whole schedule
// (no selection). A selected operation brings its origin and all its stored parameters, not only what a view shows.
//
// Projection limit (#512): the graph carries identities and edges, no schema or auth claim, and it reads none; omitted
// lists what the graph projection leaves out, never a withheld schema ("parameter_schema") or operation auth
// ("operation_auth"), which only api_inventory.json and openapi.json list. A stored claim the exports withhold never
// changes this export.
func (s *Server) apiInvGraph(w http.ResponseWriter, r *http.Request) {
	x, ok := s.apiInvLoadSelection(w, r, apiGraphMaxOperations, apiGraphMaxParameters)
	if !ok {
		return
	}
	id, selection, snap, cov, in, omitted := x.schedule, x.selection, x.snap, x.coverage, x.input, x.omitted
	g, err := asm.BuildAPIInventoryGraph(in, "")
	if err != nil {
		// The input was validated record by record above, so what is left is the byte bound of the projection.
		writeErr(w, http.StatusRequestEntityTooLarge, "the selection exceeds the bounds of a graph export: select a service or an operation")
		return
	}
	out := apiGraphExport{Schema: "artex-api-graph-export/1", ScheduleID: id, Selection: selection, Partial: true,
		Truncated: snap.OperationsTruncated || snap.ParametersTruncated,
		Bounds: apiGraphBounds{MaxOperations: apiGraphMaxOperations, MaxParameters: apiGraphMaxParameters,
			OperationsTruncated: snap.OperationsTruncated, ParametersTruncated: snap.ParametersTruncated},
		Coverage: cov, Omitted: omitted, Graph: g, CorrelationOmissions: x.corr.omissionsIn(x.snap)}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", `attachment; filename="api_graph.json"`)
	writeJSON(w, http.StatusOK, out)
}

// apiInvSelected is one authorized, schedule-bound read of a selection: what every export of the inventory starts from.
type apiInvSelected struct {
	pg        *db.DB
	schedule  int64
	selection map[string]string
	snap      db.APIProjectionSnapshot
	coverage  db.APIInventoryCoverage
	input     asm.APIProjectionInput
	omitted   []apiOmission
	corr      apiCorrelations
}

// apiInvLoadSelection resolves the schedule of the path and the selection of the query (?operation=<id>, ?service=<id> or
// none for the whole schedule) and reads it with LoadAPIProjection under the given bounds. A selection that names nothing
// of the schedule (an id of another schedule included) is answered 404 with no data, both selections at once 400.
func (s *Server) apiInvLoadSelection(w http.ResponseWriter, r *http.Request, maxOperations, maxParameters int) (apiInvSelected, bool) {
	pg, id, ok := s.apiInvSchedule(w, r)
	if !ok {
		return apiInvSelected{}, false
	}
	q := r.URL.Query()
	sel := db.APIProjectionSelection{OperationID: q.Get("operation"), ServiceID: q.Get("service")}
	if sel.OperationID != "" && sel.ServiceID != "" {
		writeErr(w, http.StatusBadRequest, "select an operation or a service, not both")
		return apiInvSelected{}, false
	}
	selection := map[string]string{}
	switch {
	case sel.OperationID != "":
		if !apiInvDigestRE.MatchString(sel.OperationID) {
			writeErr(w, http.StatusNotFound, "not found")
			return apiInvSelected{}, false
		}
		if _, err := pg.GetAPIOperation(r.Context(), id, sel.OperationID); err != nil {
			apiInvFailure(w, err)
			return apiInvSelected{}, false
		}
		selection["operation"] = sel.OperationID
	case sel.ServiceID != "":
		if !apiInvIDRE.MatchString(sel.ServiceID) {
			writeErr(w, http.StatusNotFound, "not found")
			return apiInvSelected{}, false
		}
		selection["service"] = sel.ServiceID
	}
	snap, err := pg.LoadAPIProjection(r.Context(), id, sel, maxOperations, maxParameters)
	if err != nil {
		apiInvFailure(w, err)
		return apiInvSelected{}, false
	}
	if sel.ServiceID != "" && len(snap.Operations) == 0 {
		writeErr(w, http.StatusNotFound, "not found")
		return apiInvSelected{}, false
	}
	cov, err := pg.APIInventoryCoverageOf(r.Context(), id)
	if err != nil {
		apiInvFailure(w, err)
		return apiInvSelected{}, false
	}
	in, omitted := apiProjectionInput(id, snap)
	corr, err := apiLoadCorrelations(r.Context(), pg, id, apiAuthorities(snap.Origins))
	if err != nil {
		apiInvFailure(w, err)
		return apiInvSelected{}, false
	}
	in.Correlations = corr.links
	return apiInvSelected{pg: pg, schedule: id, selection: selection, snap: snap, coverage: cov, input: in, omitted: omitted, corr: corr}, true
}

// apiProjectionInput turns the stored snapshot into the projection input. Every key is recomputed from the stored
// identity and must equal the stored id; a record that does not (or that lacks its origin or an evidence reference, which
// the projection requires) is left out and named in the omission manifest instead of being guessed.
func apiProjectionInput(schedule int64, snap db.APIProjectionSnapshot) (asm.APIProjectionInput, []apiOmission) {
	in := asm.APIProjectionInput{ScheduleID: schedule}
	omitted := []apiOmission{}
	origins := map[string]bool{}
	for _, o := range snap.Origins {
		v, err := asm.NewAPIOrigin(asm.APIOriginIdentity{ScheduleID: schedule, Scheme: o.Scheme, Host: o.Host, Port: o.Port, BasePath: o.BasePath, VHost: o.VHost})
		if err != nil || v.ID != o.ID {
			omitted = append(omitted, apiOmission{Entity: "origin", ID: o.ID, Reason: "identity_mismatch"})
			continue
		}
		origins[o.ID] = true
		in.Origins = append(in.Origins, v)
	}
	ops := map[string]bool{}
	for _, o := range snap.Operations {
		ident := asm.APIOperationIdentity{ScheduleID: schedule, ServiceID: o.ServiceID, Method: o.Method, Kind: o.Kind, SafePath: o.SafePath}
		reason := ""
		switch key, err := asm.APIOperationKey(ident); {
		case err != nil || key != o.ID:
			reason = "identity_mismatch"
		case o.OriginID == "":
			reason = "origin_unknown"
		case !origins[o.OriginID]:
			reason = "origin_unavailable"
		case o.EvidenceRef == "" || o.SourceID == "":
			reason = "no_evidence_reference"
		}
		if reason != "" {
			omitted = append(omitted, apiOmission{Entity: "operation", ID: o.ID, Reason: reason})
			continue
		}
		ops[o.ID] = true
		in.Operations = append(in.Operations, asm.APIProjectionOperation{Identity: ident, OriginID: o.OriginID, SourceID: o.SourceID, EvidenceID: o.EvidenceRef})
	}
	for _, p := range snap.Parameters {
		var path []asm.APIPathSegment
		reason := ""
		if err := json.Unmarshal(p.BodyPath, &path); err != nil {
			reason = "identity_mismatch"
		}
		selector := p.ResponseSelector
		ident := asm.APIParameterIdentity{ScheduleID: schedule, OperationID: p.OperationID, Direction: p.Direction, ResponseSelector: selector,
			Location: p.Location, Name: p.Name, MediaType: p.MediaType, BodyPath: path}
		if reason == "" {
			switch key, err := asm.APIParameterKey(ident); {
			case err != nil || key != p.ID:
				reason = "identity_mismatch"
			case !ops[p.OperationID]:
				reason = "operation_omitted"
			case p.EvidenceRef == "" || p.SourceID == "":
				reason = "no_evidence_reference"
			}
		}
		if reason != "" {
			omitted = append(omitted, apiOmission{Entity: "parameter", ID: p.ID, Reason: reason})
			continue
		}
		in.Parameters = append(in.Parameters, asm.APIProjectionParameter{Identity: ident, SourceID: p.SourceID, EvidenceID: p.EvidenceRef})
	}
	sort.Slice(omitted, func(i, j int) bool {
		if omitted[i].Entity != omitted[j].Entity {
			return omitted[i].Entity < omitted[j].Entity
		}
		return omitted[i].ID < omitted[j].ID
	})
	return in, omitted
}
