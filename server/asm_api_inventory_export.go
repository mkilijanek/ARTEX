package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Exports of the stored ASM API inventory (issue #324 slice 2, parent #314 sections 10.3 and 10.4): the canonical
// api_inventory.json, a reconstructed OpenAPI 3.1 document per origin, an inert SVG drawing of the graph, and the
// formula-safe CSV tables api_operations.csv and api_parameters.csv (#314 A18).
//
// Every export has the authorization, schedule binding and selection of the graph JSON export of slice 1
// (apiInvLoadSelection): admin-only, ?operation=<id>, ?service=<id> or the whole schedule, an id of another schedule is a
// bare 404. Unlike the graph JSON, these exports are never cut: a selection over the bounds below (or a document over
// apiExportMaxBytes, or an SVG over apiSVGMaxNodes nodes) is refused with 413 and an explicit message, never answered with
// a truncated document. A read or build that overruns apiExportTimeout is refused with 503. Nothing here contacts a target,
// starts a scan, reads evidence content or calls a model; the same stored state gives the same bytes (no export time).

const (
	// apiExportMaxBytes bounds one encoded export (the projection bound of package asm).
	apiExportMaxBytes = 16 << 20
	// apiSVGMaxNodes bounds the nodes one SVG drawing holds; a larger selection is refused, not drawn in part.
	apiSVGMaxNodes = 5000
	// apiExportMaxSources bounds the source list a canonical export carries.
	apiExportMaxSources = 2000

	apiCanonicalSchema = "artex-api-inventory/4"
	// apiCanonicalSchemaVersion is the schema_version of api_inventory.json. 2: parameters carry their schema claims
	// (#323) instead of the not_exported placeholders of version 1. 3: the parameter schema also carries the format, the
	// presence-flag constraints and the integer bounds (#323, offline-openapi/2). 4: operations carry their documented
	// auth claims (authentication_claims) and authentication is built from them (#442).
	apiCanonicalSchemaVersion = 4
	// apiExportMaxClaims bounds the schema claims one export reads (the hard input cap of asm.AggregateAPISchemaClaims);
	// a selection with more is refused, never exported with a cut claim set.
	apiExportMaxClaims = 100000
	// apiExportMaxOperationClaims bounds the documented operation claims one export reads: every token of the closed set
	// for every exported operation of every specification source the export lists; a selection with more is refused.
	apiExportMaxOperationClaims = 100000
)

// The bounds are variables so the tests can reach them without storing thousands of rows; production never changes them.
var (
	apiExportMaxOperations = apiGraphMaxOperations
	apiExportMaxParameters = apiGraphMaxParameters
	apiExportTimeout       = 10 * time.Second
)

var errAPIExportTooLarge = errors.New("the selection exceeds the bounds of an API inventory export")

// apiExportBounds states the bounds an export was produced under.
type apiExportBounds struct {
	MaxOperations int `json:"max_operations"`
	MaxParameters int `json:"max_parameters"`
	MaxBytes      int `json:"max_bytes"`
}

func apiExportBoundsOf() apiExportBounds {
	return apiExportBounds{MaxOperations: apiExportMaxOperations, MaxParameters: apiExportMaxParameters, MaxBytes: apiExportMaxBytes}
}

// apiExportComplete refuses a snapshot a bound cut: these exports are whole or not at all.
func apiExportComplete(x apiInvSelected) error {
	if x.snap.OperationsTruncated || x.snap.ParametersTruncated {
		return errAPIExportTooLarge
	}
	return nil
}

// apiExportContext bounds the whole export (reads and build) by apiExportTimeout.
func apiExportContext(r *http.Request) (*http.Request, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(r.Context(), apiExportTimeout)
	return r.WithContext(ctx), cancel
}

// apiExportFailure answers an export that could not be produced.
func apiExportFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errAPIExportTooLarge):
		writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the selection exceeds the bounds of this export (%d operations, %d parameters, %d bytes, %d SVG nodes): select a service or an operation",
			apiExportMaxOperations, apiExportMaxParameters, apiExportMaxBytes, apiSVGMaxNodes))
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		writeErr(w, http.StatusServiceUnavailable, "the API inventory export exceeded its time limit")
	default:
		apiInvFailure(w, err)
	}
}

// apiExportWrite answers a built export as an attachment.
func apiExportWrite(w http.ResponseWriter, r *http.Request, body []byte, err error, contentType, filename string) {
	if err == nil {
		err = r.Context().Err()
	}
	if err != nil {
		apiExportFailure(w, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// apiExportLoad is the common start of an export: the deadline, then the authorized selection under the export bounds.
func (s *Server) apiExportLoad(w http.ResponseWriter, r *http.Request) (*http.Request, context.CancelFunc, apiInvSelected, bool) {
	r, cancel := apiExportContext(r)
	if err := r.Context().Err(); err != nil {
		apiExportFailure(w, err)
		return r, cancel, apiInvSelected{}, false
	}
	x, ok := s.apiInvLoadSelection(w, r, apiExportMaxOperations, apiExportMaxParameters)
	return r, cancel, x, ok
}

// ---- canonical api_inventory.json ----

// apiCanonicalExport is api_inventory.json, the canonical export of a selection of the stored inventory: every stored
// operation and parameter of the selection and the origins they name, those the graph and OpenAPI projections leave out
// included (with the reason in projection_omissions). What it does not carry is listed in limitations, never implied.
//
// Schema "artex-api-inventory/4" (schema_version 4; version 3 had authentication "unknown" on every operation and no
// authentication_claims, version 2 had no format, no bounds and no flag constraints other than nullable, version 1 had
// requiredness and type "not_exported" on every parameter):
//   - schedule_id, selection ({"operation": id} or {"service": id} or {} for the whole schedule), bounds;
//   - partial: false only when every source's latest revision reported complete coverage and every operation has an origin;
//   - coverage: what the sources reported (db.APIInventoryCoverage), sources: every source of the schedule;
//   - origins, services, operations, parameters: the stored records ordered by id, with first/last documented and
//     observed times, identity ("verified" when the stored id equals the key recomputed from the stored identity,
//     otherwise "mismatch") and the latest retained evidence reference (source and opaque reference, never content);
//     operation origin_status is "unknown" when nothing stored says otherwise;
//   - operation authentication (#442): authentication_claims holds the documented auth claims of the operation (tokens of
//     the closed set asm.APIAuthTokens, one per alternative of its requirement list, "none" for the anonymous one) of the
//     latest revision of each specification source (db.LoadAPIExportOperationClaims), each with its source, revision and
//     confidence, status "claimed" or "not_exported"; authentication is "documented" when the documenting sources agree,
//     "conflict" when they state different sets, and "unknown" when no source states one or when a stored claim of the
//     operation could not be interpreted (its claims are then withheld and listed as "operation_auth", #512). Scheme
//     names, parameter names, URLs and scopes are never stored, so never exported;
//   - parameter schema (apiCanonSchema): per parameter, the stored schema claims of #323 for type, requiredness, media
//     type, format and the presence-flag constraints (nullable, deprecated, read_only, write_only, unique_items,
//     has_pattern, has_enum, has_default; never a pattern, an enum member or a default) and the integer bounds (bounds,
//     by bound name, each value "name=N"), each claim with its provenance (documented or observed), confidence and source
//     (LoadAPIExportClaims says which claims); a kind with no claim is "not_exported", never guessed. A parameter with a
//     stored claim the export cannot interpret has every claim withheld and is listed in projection_omissions (entity
//     "parameter_schema", reason "schema_claim_invalid", #512);
//   - relationships: typed edges exposes (origin to operation), has_parameter (operation to parameter), contains
//     (body field to nested field) and observed_as (declared to observed operation, #431), ordered by from, to, kind; no
//     edge names a record outside the export;
//   - operation correlation (optional, absent when the operation has none; #431): declared_by and basis on an observed
//     operation correlated with a declared base-path operation, observed_as on the declared one, reason and candidates
//     when the match is ambiguous, reason candidates_truncated when the operation's authority group is over the
//     correlation bound (apiOpCorrelation). It is derived over the whole authority group at export time, so the
//     counterpart it names may be outside the selection; the identities and ids stay those of the stored records.
//     An operation of an authority without a base-path origin never has it;
//     The field is optional, so the schema version is unchanged and an export without correlations has the same bytes;
//   - limitations: what this version does not carry.
//
// It holds no export time: the same stored state gives the same bytes. A change of shape is a new schema version.
type apiCanonicalExport struct {
	Schema              string                  `json:"schema"`
	SchemaVersion       int                     `json:"schema_version"`
	ScheduleID          int64                   `json:"schedule_id"`
	Selection           map[string]string       `json:"selection"`
	Partial             bool                    `json:"partial"`
	Bounds              apiExportBounds         `json:"bounds"`
	Coverage            db.APIInventoryCoverage `json:"coverage"`
	Sources             []db.APISourceRow       `json:"sources"`
	Origins             []apiCanonOrigin        `json:"origins"`
	Services            []apiCanonService       `json:"services"`
	Operations          []apiCanonOperation     `json:"operations"`
	Parameters          []apiCanonParameter     `json:"parameters"`
	Relationships       []asm.APIGraphEdge      `json:"relationships"`
	ProjectionOmissions []apiOmission           `json:"projection_omissions"`
	Limitations         []string                `json:"limitations"`
}

type apiCanonOrigin struct {
	db.APIOriginRow
	URL      string `json:"url,omitempty"`
	Identity string `json:"identity"`
}

type apiCanonService struct {
	ID         string   `json:"id"`
	Operations []string `json:"operation_ids"`
}

type apiCanonEvidence struct {
	SourceID string `json:"source_id"`
	// ProvenanceKind is derived from SourceID (asm.APISourceProvenance): documented-discovered, documented-imported,
	// observed or unknown.
	ProvenanceKind string `json:"provenance_kind"`
	EvidenceRef    string `json:"evidence_ref"`
}

type apiCanonOperation struct {
	db.APIOperationRow
	OriginStatus         string            `json:"origin_status"`
	Identity             string            `json:"identity"`
	Authentication       string            `json:"authentication"`
	AuthenticationClaims apiCanonClaimSet  `json:"authentication_claims"`
	Evidence             *apiCanonEvidence `json:"latest_evidence"`
	Correlation          *apiOpCorrelation `json:"correlation,omitempty"`
}

type apiCanonParameter struct {
	db.APIParameterRow
	Identity string            `json:"identity"`
	Schema   apiCanonSchema    `json:"schema"`
	Evidence *apiCanonEvidence `json:"latest_evidence"`
}

// apiCanonSchema is what the stored schema claims say about one parameter, kind by kind. Requiredness is documented only
// (an observation never proves it); the summary requiredness is required or optional only when every documenting source
// agrees, unknown when they disagree, and not_exported when no source documents it.
type apiCanonSchema struct {
	Requiredness      string           `json:"requiredness"`
	Type              apiCanonClaimSet `json:"type"`
	RequirednessClaim apiCanonClaimSet `json:"requiredness_claims"`
	MediaType         apiCanonClaimSet `json:"media_type"`
	Nullable          apiCanonClaimSet `json:"nullable"`
	Format            apiCanonClaimSet `json:"format"`
	Deprecated        apiCanonClaimSet `json:"deprecated"`
	ReadOnly          apiCanonClaimSet `json:"read_only"`
	WriteOnly         apiCanonClaimSet `json:"write_only"`
	UniqueItems       apiCanonClaimSet `json:"unique_items"`
	HasPattern        apiCanonClaimSet `json:"has_pattern"`
	HasEnum           apiCanonClaimSet `json:"has_enum"`
	HasDefault        apiCanonClaimSet `json:"has_default"`
	// Bounds holds one claim set per bound name of the claim model (apiCanonBoundNames), each value "name=N".
	Bounds map[string]apiCanonClaimSet `json:"bounds"`
}

// apiCanonBoundNames are the integer bound constraints of the claim model (asm.APISchemaClaim, "name=N").
var apiCanonBoundNames = []string{"minimum", "maximum", "exclusive_minimum", "exclusive_maximum", "min_length", "max_length",
	"min_items", "max_items", "min_properties", "max_properties", "multiple_of"}

// apiCanonClaimSet holds the claims of one kind: status "claimed" or "not_exported" (no claim), conflict true when
// documenting sources state different values, and the claims, documented first, each in a fixed order.
type apiCanonClaimSet struct {
	Status   string          `json:"status"`
	Conflict bool            `json:"conflict"`
	Claims   []apiCanonClaim `json:"claims"`
}

// apiCanonClaim is one claim: a closed token (never a sample), its provenance (documented or observed), the confidence of
// its source and the source; a documented claim also names the revision of the document that states it.
type apiCanonClaim struct {
	Value      string `json:"value"`
	Provenance string `json:"provenance"`
	Confidence string `json:"confidence"`
	SourceID   string `json:"source_id"`
	// ProvenanceKind is the kind of SourceID (asm.APISourceProvenance): a documented claim of a discovered document is
	// documented-discovered, never documented-imported.
	ProvenanceKind string `json:"provenance_kind"`
	RevisionID     string `json:"revision_id,omitempty"`
}

var apiCanonicalLimitations = []string{
	"Schema claims are exported for type, requiredness, media type, format, the presence flags nullable, deprecated, read_only, write_only, unique_items, has_pattern, has_enum and has_default, and the integer bounds only; parameter-level auth claims and references are not exported, and no sample, example, pattern, enum member or default value is stored.",
	"Documented claims are those of the latest revision of each specification source: a parameter that revision does not describe completely has none, even if an older document did, and re-importing an older document unchanged replays it without making it the latest again.",
	"Observed claims are the union over the retained revisions of each observation source; an observation never establishes requiredness.",
	"An import over the claim limit is stored without claims, so the parameters of that source are not_exported until a document within the limit is imported.",
	"Operation authentication is only what a specification documents, as the kind of each security scheme (closed tokens); scheme names, parameter names, URLs, flows and scopes are not stored, an alternative that combines several schemes is not claimed, and an operation no source documents stays unknown, never assumed.",
	"Only the latest retained evidence reference of each record is exported; the observation history is at /operations/{op}.",
	"Origins are those named by the exported operations; an origin no operation names is not listed.",
	"Evidence is named by its opaque reference only; evidence content and observed values are not exported.",
	"Coverage is what the sources reported, not a completeness guarantee of the inventory.",
}

func apiCanonEvidenceOf(source, ref string) *apiCanonEvidence {
	if source == "" || ref == "" {
		return nil
	}
	return &apiCanonEvidence{SourceID: source, ProvenanceKind: asm.APISourceProvenance(source), EvidenceRef: ref}
}

func apiIdentityStatus(ok bool) string {
	if ok {
		return "verified"
	}
	return "mismatch"
}

// apiCanonicalDocument builds api_inventory.json from the stored rows of the selection (not from the graph projection, so
// nothing the projection omits is lost).
func apiCanonicalDocument(x apiInvSelected, sources []db.APISourceRow, claims apiExportClaims) ([]byte, error) {
	if err := apiExportComplete(x); err != nil {
		return nil, err
	}
	id, snap := x.schedule, x.snap
	out := apiCanonicalExport{Schema: apiCanonicalSchema, SchemaVersion: apiCanonicalSchemaVersion, ScheduleID: id, Selection: x.selection,
		Partial: x.coverage.Status != "latest_revisions_complete", Bounds: apiExportBoundsOf(), Coverage: x.coverage,
		Sources: nonNil(sources), Origins: []apiCanonOrigin{}, Services: []apiCanonService{}, Operations: []apiCanonOperation{},
		Parameters: []apiCanonParameter{}, Relationships: []asm.APIGraphEdge{}, ProjectionOmissions: nonNil(x.omitted),
		Limitations: apiCanonicalLimitations}
	if out.Selection == nil {
		out.Selection = map[string]string{}
	}
	origins := map[string]bool{}
	for _, o := range snap.Origins {
		v, err := asm.NewAPIOrigin(asm.APIOriginIdentity{ScheduleID: id, Scheme: o.Scheme, Host: o.Host, Port: o.Port, BasePath: o.BasePath, VHost: o.VHost})
		c := apiCanonOrigin{APIOriginRow: o, Identity: apiIdentityStatus(err == nil && v.ID == o.ID)}
		if c.Identity == "verified" {
			c.URL = v.URL
		}
		origins[o.ID] = true
		out.Origins = append(out.Origins, c)
	}
	services := map[string][]string{}
	for _, o := range snap.Operations {
		c := apiCanonOperationOf(id, o, origins, claims)
		c.Correlation = x.corr.of(o.ID, o.OriginID)
		if c.OriginStatus == "unknown" {
			out.Partial = true
		} else {
			out.Relationships = append(out.Relationships, asm.APIGraphEdge{From: o.OriginID, To: o.ID, Kind: "exposes"})
		}
		services[o.ServiceID] = append(services[o.ServiceID], o.ID)
		out.Operations = append(out.Operations, c)
	}
	svcIDs := make([]string, 0, len(services))
	for s := range services {
		svcIDs = append(svcIDs, s)
	}
	sort.Strings(svcIDs)
	for _, s := range svcIDs {
		ops := services[s]
		sort.Strings(ops)
		out.Services = append(out.Services, apiCanonService{ID: s, Operations: ops})
	}
	params := map[string]bool{}
	for _, p := range snap.Parameters {
		params[p.ID] = true
	}
	for _, p := range snap.Parameters {
		c, ident, path, verified := apiCanonParameterOf(id, p, claims)
		out.Parameters = append(out.Parameters, c)
		out.Relationships = append(out.Relationships, asm.APIGraphEdge{From: p.OperationID, To: p.ID, Kind: "has_parameter"})
		if verified && p.Location == "body" && len(path) > 0 {
			parent := ident
			parent.BodyPath = path[:len(path)-1]
			if pk, err := asm.APIParameterKey(parent); err == nil && params[pk] {
				out.Relationships = append(out.Relationships, asm.APIGraphEdge{From: pk, To: p.ID, Kind: "contains"})
			}
		}
	}
	out.Relationships = append(out.Relationships, x.corr.edgesIn(snap)...)
	sort.Slice(out.Relationships, func(i, j int) bool {
		a, b := out.Relationships[i], out.Relationships[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To != b.To {
			return a.To < b.To
		}
		return a.Kind < b.Kind
	})
	data, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	if len(data) > apiExportMaxBytes {
		return nil, errAPIExportTooLarge
	}
	return data, nil
}

// apiCanonOperationOf is the canonical entry of one stored operation: what api_inventory.json and the operation schema
// read route (#486) both answer for it. origins holds the ids of the stored origins read with it; an operation whose
// origin is not among them has origin_status "unknown".
func apiCanonOperationOf(schedule int64, o db.APIProjectionOperationRow, origins map[string]bool, claims apiExportClaims) apiCanonOperation {
	key, err := asm.APIOperationKey(asm.APIOperationIdentity{ScheduleID: schedule, ServiceID: o.ServiceID, Method: o.Method, Kind: o.Kind, SafePath: o.SafePath})
	auth, authClaims := claims.authentication(o.ID)
	c := apiCanonOperation{APIOperationRow: o.APIOperationRow, OriginStatus: "known", Identity: apiIdentityStatus(err == nil && key == o.ID),
		Authentication: auth, AuthenticationClaims: authClaims, Evidence: apiCanonEvidenceOf(o.SourceID, o.EvidenceRef)}
	if o.OriginID == "" || !origins[o.OriginID] {
		c.OriginStatus = "unknown"
	}
	return c
}

// apiCanonParameterOf is the canonical entry of one stored parameter (api_inventory.json and the operation schema read
// route), with the identity recomputed from the stored fields, its body path and whether the stored id equals its key.
func apiCanonParameterOf(schedule int64, p db.APIProjectionParameterRow, claims apiExportClaims) (apiCanonParameter, asm.APIParameterIdentity, []asm.APIPathSegment, bool) {
	var path []asm.APIPathSegment
	ident := asm.APIParameterIdentity{ScheduleID: schedule, OperationID: p.OperationID, Direction: p.Direction, ResponseSelector: p.ResponseSelector,
		Location: p.Location, Name: p.Name, MediaType: p.MediaType}
	verified := json.Unmarshal(p.BodyPath, &path) == nil
	if verified {
		ident.BodyPath = path
		key, err := asm.APIParameterKey(ident)
		verified = err == nil && key == p.ID
	}
	return apiCanonParameter{APIParameterRow: p.APIParameterRow, Identity: apiIdentityStatus(verified), Schema: claims.canonical(p.ID),
		Evidence: apiCanonEvidenceOf(p.SourceID, p.EvidenceRef)}, ident, path, verified
}

// apiExportSources reads every source of the schedule, page by page, up to apiExportMaxSources.
func apiExportSources(ctx context.Context, pg *db.DB, schedule int64) ([]db.APISourceRow, error) {
	var all []db.APISourceRow
	after := ""
	for {
		rows, next, err := pg.ListAPISources(ctx, schedule, after, db.APIListMax)
		if err != nil {
			return nil, err
		}
		all = append(all, rows...)
		if len(all) > apiExportMaxSources {
			return nil, errAPIExportTooLarge
		}
		if next == "" {
			return all, nil
		}
		after = next
	}
}

func (s *Server) apiInvCanonicalExport(w http.ResponseWriter, r *http.Request) {
	r, cancel, x, ok := s.apiExportLoad(w, r)
	defer cancel()
	if !ok {
		return
	}
	sources, err := apiExportSources(r.Context(), x.pg, x.schedule)
	if err != nil {
		apiExportFailure(w, err)
		return
	}
	claims, err := apiExportLoadClaims(r.Context(), &x)
	if err != nil {
		apiExportFailure(w, err)
		return
	}
	body, err := apiCanonicalDocument(x, sources, claims)
	apiExportWrite(w, r, body, err, "application/json", "api_inventory.json")
}

// ---- schema claims ----

// apiExportClaims are the schema claims of the parameters of a selection (db.LoadAPIExportClaims): their aggregate
// (documented slots, conflicts, requiredness) and, by parameter, the observed claims with their confidence, which the
// aggregate does not keep.
type apiExportClaims struct {
	agg      asm.APISchemaAggregate
	fields   map[string]*asm.APISchemaField
	observed map[string][]asm.APISchemaClaim
	// ops are the documented operation claims (#442) of the selection's operations, by operation, in the order of
	// db.LoadAPIExportOperationClaims (source, kind, value).
	ops map[string][]asm.APIOperationClaim
}

// apiExportLoadClaims reads and aggregates the claims of the selection's parameters. A selection with more claims than
// an export carries, or whose aggregate had to drop any, is refused (errAPIExportTooLarge), never exported in part.
// A stored claim the export cannot interpret (#512) withholds every claim of its parameter or operation, so that schema
// or authentication is unknown, never half-stated (an operation's auth is never read as "none"): the record is added to
// x.omitted as entity "parameter_schema", reason "schema_claim_invalid" (asm.ValidAPISchemaClaim), or entity
// "operation_auth", reason "auth_claim_invalid" (asm.ValidateAPIOperationClaim).
func apiExportLoadClaims(ctx context.Context, x *apiInvSelected) (apiExportClaims, error) {
	if err := apiExportComplete(*x); err != nil {
		return apiExportClaims{}, err
	}
	ids := make([]string, 0, len(x.snap.Parameters))
	for _, p := range x.snap.Parameters {
		ids = append(ids, p.ID)
	}
	rows, truncated, err := x.pg.LoadAPIExportClaims(ctx, x.schedule, ids, apiExportMaxClaims)
	if err != nil {
		return apiExportClaims{}, err
	}
	if truncated {
		return apiExportClaims{}, errAPIExportTooLarge
	}
	rows, invalid := apiWithholdInvalidClaims(rows)
	x.omitted = apiAddOmissions(x.omitted, "parameter_schema", "schema_claim_invalid", invalid)
	out, err := apiExportClaimsOf(rows)
	if err != nil {
		return apiExportClaims{}, err
	}
	opIDs := make([]string, 0, len(x.snap.Operations))
	for _, o := range x.snap.Operations {
		opIDs = append(opIDs, o.ID)
	}
	opRows, truncated, err := x.pg.LoadAPIExportOperationClaims(ctx, x.schedule, opIDs, apiExportMaxOperationClaims)
	if err != nil {
		return apiExportClaims{}, err
	}
	if truncated {
		return apiExportClaims{}, errAPIExportTooLarge
	}
	x.omitted = apiAddOmissions(x.omitted, "operation_auth", "auth_claim_invalid", out.addOperationClaims(opRows))
	return out, nil
}

// apiWithholdInvalidClaims drops every claim of a parameter that has a claim asm.ValidAPISchemaClaim refuses; invalid are
// those parameters, sorted.
func apiWithholdInvalidClaims(rows []asm.APISchemaClaim) (kept []asm.APISchemaClaim, invalid []string) {
	bad := map[string]bool{}
	for _, c := range rows {
		if !asm.ValidAPISchemaClaim(c) {
			bad[c.ParameterID] = true
		}
	}
	if len(bad) == 0 {
		return rows, nil
	}
	kept = make([]asm.APISchemaClaim, 0, len(rows))
	for _, c := range rows {
		if !bad[c.ParameterID] {
			kept = append(kept, c)
		}
	}
	return kept, apiSortedKeys(bad)
}

func apiSortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// apiAddOmissions adds one omission per id to list, in the order of apiProjectionInput (entity, then id).
func apiAddOmissions(list []apiOmission, entity, reason string, ids []string) []apiOmission {
	if len(ids) == 0 {
		return list
	}
	for _, id := range ids {
		list = append(list, apiOmission{Entity: entity, ID: id, Reason: reason})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Entity != list[j].Entity {
			return list[i].Entity < list[j].Entity
		}
		return list[i].ID < list[j].ID
	})
	return list
}

// addOperationClaims adds the documented operation claims, each validated by the operation claim model. An operation with
// a claim the model refuses keeps none of its claims, so its authentication stays "unknown" (never "none"); those
// operations are returned, sorted, for the caller's omissions (#512).
func (c *apiExportClaims) addOperationClaims(rows []asm.APIOperationClaim) (invalid []string) {
	bad := map[string]bool{}
	for _, r := range rows {
		if asm.ValidateAPIOperationClaim(r) != nil {
			bad[r.OperationID] = true
		}
	}
	c.ops = map[string][]asm.APIOperationClaim{}
	for _, r := range rows {
		if !bad[r.OperationID] {
			c.ops[r.OperationID] = append(c.ops[r.OperationID], r)
		}
	}
	return apiSortedKeys(bad)
}

// apiExportAuthSets groups the documented auth values of one operation by source and reports whether the sources state
// different sets; tokens is the agreed set (nil on a conflict or without any claim).
func (c apiExportClaims) apiExportAuthSets(op string) (tokens []string, conflict, claimed bool) {
	bySource := map[string]map[string]bool{}
	var sources []string
	for _, r := range c.ops[op] {
		if r.Kind != asm.APIOperationClaimKindAuth {
			continue
		}
		if bySource[r.SourceID] == nil {
			bySource[r.SourceID] = map[string]bool{}
			sources = append(sources, r.SourceID)
		}
		bySource[r.SourceID][r.Value] = true
	}
	if len(sources) == 0 {
		return nil, false, false
	}
	sort.Strings(sources)
	join := func(m map[string]bool) string {
		out := make([]string, 0, len(m))
		for v := range m {
			out = append(out, v)
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	first := join(bySource[sources[0]])
	for _, s := range sources[1:] {
		if join(bySource[s]) != first {
			return nil, true, true
		}
	}
	return strings.Fields(first), false, true
}

// authentication is the canonical authentication of one operation: "unknown" without a documented auth claim,
// "conflict" when the documenting sources state different sets, "documented" otherwise, with the claims themselves.
func (c apiExportClaims) authentication(op string) (string, apiCanonClaimSet) {
	set := apiCanonClaimSet{Status: "not_exported", Claims: []apiCanonClaim{}}
	_, conflict, claimed := c.apiExportAuthSets(op)
	if !claimed {
		return "unknown", set
	}
	for _, r := range c.ops[op] {
		if r.Kind == asm.APIOperationClaimKindAuth {
			set.Claims = append(set.Claims, apiCanonClaim{Value: r.Value, Provenance: asm.APISchemaFactDocumented, Confidence: r.Confidence,
				SourceID: r.SourceID, RevisionID: r.RevisionID})
		}
	}
	sort.SliceStable(set.Claims, func(i, j int) bool {
		a, b := set.Claims[i], set.Claims[j]
		if a.SourceID != b.SourceID {
			return a.SourceID < b.SourceID
		}
		return a.Value < b.Value
	})
	set.Status, set.Conflict = "claimed", conflict
	if conflict {
		return "conflict", set
	}
	return "documented", set
}

// projectionAuth is the documented authentication of the operations for the OpenAPI projection.
func (c apiExportClaims) projectionAuth() map[string]asm.APIOperationAuth {
	out := map[string]asm.APIOperationAuth{}
	for op := range c.ops {
		if tokens, conflict, claimed := c.apiExportAuthSets(op); claimed {
			out[op] = asm.APIOperationAuth{Tokens: tokens, Conflict: conflict}
		}
	}
	return out
}

func apiExportClaimsOf(rows []asm.APISchemaClaim) (apiExportClaims, error) {
	agg, err := asm.AggregateAPISchemaClaims(rows)
	if err != nil {
		return apiExportClaims{}, err
	}
	if agg.Partial {
		return apiExportClaims{}, errAPIExportTooLarge
	}
	out := apiExportClaims{agg: agg, fields: make(map[string]*asm.APISchemaField, len(agg.Fields)), observed: map[string][]asm.APISchemaClaim{}}
	for i := range out.agg.Fields {
		out.fields[out.agg.Fields[i].ParameterID] = &out.agg.Fields[i]
	}
	for _, c := range rows {
		if c.Fact == asm.APISchemaFactObserved {
			out.observed[c.ParameterID] = append(out.observed[c.ParameterID], c)
		}
	}
	return out, nil
}

// canonical is the apiCanonSchema of one parameter.
func (c apiExportClaims) canonical(param string) apiCanonSchema {
	f := c.fields[param]
	set := func(kind, name string) apiCanonClaimSet {
		s := apiCanonClaimSet{Status: "not_exported", Claims: []apiCanonClaim{}}
		if f != nil {
			for _, slot := range f.Documented {
				if slot.Kind != kind || slot.Name != name {
					continue
				}
				s.Conflict = slot.Conflict
				for _, src := range slot.Sources {
					for _, v := range src.Values {
						s.Claims = append(s.Claims, apiCanonClaim{Value: v.Value, Provenance: asm.APISchemaFactDocumented, Confidence: v.Confidence,
							SourceID: src.SourceID, ProvenanceKind: asm.APISourceProvenance(src.SourceID), RevisionID: src.RevisionID})
					}
				}
			}
		}
		if name == "" {
			var obs []apiCanonClaim
			for _, o := range c.observed[param] {
				if o.Kind == kind {
					obs = append(obs, apiCanonClaim{Value: o.Value, Provenance: asm.APISchemaFactObserved, Confidence: o.Confidence, SourceID: o.SourceID,
						ProvenanceKind: asm.APISourceProvenance(o.SourceID)})
				}
			}
			sort.Slice(obs, func(i, j int) bool {
				a, b := obs[i], obs[j]
				if a.Value != b.Value {
					return a.Value < b.Value
				}
				if a.SourceID != b.SourceID {
					return a.SourceID < b.SourceID
				}
				return a.Confidence < b.Confidence
			})
			s.Claims = append(s.Claims, obs...)
		}
		if len(s.Claims) > 0 {
			s.Status = "claimed"
		}
		return s
	}
	out := apiCanonSchema{Requiredness: "not_exported", Type: set(asm.APISchemaKindType, ""), RequirednessClaim: set(asm.APISchemaKindRequiredness, ""),
		MediaType: set(asm.APISchemaKindMediaType, ""), Nullable: set(asm.APISchemaKindConstraint, "nullable"), Format: set(asm.APISchemaKindFormat, ""),
		Deprecated: set(asm.APISchemaKindConstraint, "deprecated"), ReadOnly: set(asm.APISchemaKindConstraint, "read_only"),
		WriteOnly: set(asm.APISchemaKindConstraint, "write_only"), UniqueItems: set(asm.APISchemaKindConstraint, "unique_items"),
		HasPattern: set(asm.APISchemaKindConstraint, "has_pattern"), HasEnum: set(asm.APISchemaKindConstraint, "has_enum"),
		HasDefault: set(asm.APISchemaKindConstraint, "has_default"), Bounds: map[string]apiCanonClaimSet{}}
	for _, b := range apiCanonBoundNames {
		out.Bounds[b] = set(asm.APISchemaKindConstraint, b)
	}
	if out.RequirednessClaim.Status == "claimed" {
		out.Requiredness = f.Requiredness
	}
	return out
}

// ---- OpenAPI 3.1 ----

// apiOpenAPIDocument is the OpenAPI 3.1 projection (asm.BuildAPIOpenAPI31) of the selection for one origin, with the
// export context added to its x-artex-inventory extension: the schedule, the selection, the coverage and the records left
// out before the projection, with the parameters whose stored schema was withheld (export_omissions, entity
// "parameter_schema": the parameter is in the document with an unknown schema; the projection's own losses stay in
// omissions). export_omissions are those of this origin only (apiOriginOmissions, #536); the canonical
// api_inventory.json keeps the selection's whole list. An origin with a documented operation also lists the no-content
// response notice (apiNoContentResponseOmission, #324). The caller checked the origin is one of the selection.
func apiOpenAPIDocument(x apiInvSelected, originID string, claims apiExportClaims) ([]byte, error) {
	if err := apiExportComplete(x); err != nil {
		return nil, err
	}
	proj, err := asm.BuildAPIOpenAPI31WithAuth(x.input, originID, claims.agg.Fields, claims.projectionAuth())
	if err != nil {
		// The records were validated one by one (apiProjectionInput) and the origin is known: what is left is a bound.
		return nil, errAPIExportTooLarge
	}
	var doc map[string]any
	if err := json.Unmarshal(proj.Document, &doc); err != nil {
		return nil, err
	}
	inv, ok := doc["x-artex-inventory"].(map[string]any)
	if !ok {
		return nil, errors.New("the OpenAPI projection lacks its inventory extension")
	}
	selection := x.selection
	if selection == nil {
		selection = map[string]string{}
	}
	inv["schedule_id"] = x.schedule
	inv["selection"] = selection
	inv["coverage"] = x.coverage
	inv["export_omissions"] = apiNoContentResponseOmission(x, originID, apiOriginOmissions(x, originID))
	inv["canonical_export"] = "api_inventory.json"
	data, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	if len(data) > apiExportMaxBytes {
		return nil, errAPIExportTooLarge
	}
	return data, nil
}

// apiNoContentResponseReason names a store limitation (#324): a documented response declared without content (a 204, or
// a description-only 404) leaves no stored record, because the import stores a response only through its header and body
// parameters (asmSpecRevision) and never reads a description (asm.NormalizeOfflineOpenAPI). The projection cannot emit
// such a response, and inventing its description is refused (A26).
const apiNoContentResponseReason = "response/no_content_not_retained"

// apiNoContentResponseOmission appends to list one entry, entity "responses" and the id of originID, when the selection
// holds a documented operation of that origin: any response such an operation declared without content may be absent
// from the document. It names neither a status nor an operation, because none is stored. An origin with only observed
// operations gets none. A new list: list is unchanged.
func apiNoContentResponseOmission(x apiInvSelected, originID string, list []apiOpenAPIOmission) []apiOpenAPIOmission {
	for _, o := range x.snap.Operations {
		if o.OriginID == originID && o.DocumentedFirstAt != nil {
			out := make([]apiOpenAPIOmission, 0, len(list)+1)
			out = append(out, list...)
			return append(out, apiOpenAPIOmission{Entity: "responses", ID: originID, Reason: apiNoContentResponseReason})
		}
	}
	return list
}

// apiOpenAPIOmission is an export omission of one origin's OpenAPI document. Scope is "selection" on an entry that cannot
// be attributed to one origin that has a document (apiOriginOmissions), and absent otherwise.
type apiOpenAPIOmission struct {
	Entity string `json:"entity"`
	ID     string `json:"id"`
	Reason string `json:"reason"`
	Scope  string `json:"scope,omitempty"`
}

// apiOriginOmissions are the omissions of the selection (x.omitted, in its order) that belong to originID, by the stored
// links of the records they name: an "origin" entry is that origin; an "operation" or "operation_auth" entry is the
// stored origin of the operation; a "parameter" or "parameter_schema" entry is the stored origin of the parameter's
// operation. An entry whose origin is unknown (an operation stored without an origin, a parameter of such an operation or
// of an operation that is not in the selection) or names an origin without a document (an origin left out of the
// projection, so of no document) cannot be attributed to a document: it is in every origin's document, scope
// "selection", never dropped. An entry of another documented origin is left out. A new list: x.omitted is unchanged.
func apiOriginOmissions(x apiInvSelected, originID string) []apiOpenAPIOmission {
	documented := map[string]bool{}
	for _, o := range x.input.Origins {
		documented[o.ID] = true
	}
	opOrigin := make(map[string]string, len(x.snap.Operations))
	for _, o := range x.snap.Operations {
		opOrigin[o.ID] = o.OriginID
	}
	paramOp := make(map[string]string, len(x.snap.Parameters))
	for _, p := range x.snap.Parameters {
		paramOp[p.ID] = p.OperationID
	}
	out := []apiOpenAPIOmission{}
	for _, o := range x.omitted {
		origin := ""
		switch o.Entity {
		case "origin":
			origin = o.ID
		case "operation", "operation_auth":
			origin = opOrigin[o.ID]
		case "parameter", "parameter_schema":
			if op, ok := paramOp[o.ID]; ok {
				origin = opOrigin[op]
			}
		}
		e := apiOpenAPIOmission{Entity: o.Entity, ID: o.ID, Reason: o.Reason}
		switch {
		case origin == "" || !documented[origin]:
			e.Scope = "selection"
		case origin != originID:
			continue
		}
		out = append(out, e)
	}
	return out
}

// apiInvOpenAPIExport answers the OpenAPI 3.1 document of one origin of the selection: ?origin=<id>, which may be left out
// when the selection has exactly one origin. Origins are never mixed in one document; an origin that is not one of the
// selection (another schedule's included) is a bare 404, and a selection without any origin has no document (404).
func (s *Server) apiInvOpenAPIExport(w http.ResponseWriter, r *http.Request) {
	r, cancel, x, ok := s.apiExportLoad(w, r)
	defer cancel()
	if !ok {
		return
	}
	originID := r.URL.Query().Get("origin")
	known := map[string]bool{}
	for _, o := range x.input.Origins {
		known[o.ID] = true
	}
	switch {
	case originID != "":
		if !apiInvDigestRE.MatchString(originID) || !known[originID] {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
	case len(x.input.Origins) == 1:
		originID = x.input.Origins[0].ID
	case len(x.input.Origins) == 0:
		writeErr(w, http.StatusNotFound, "not found")
		return
	default:
		writeErr(w, http.StatusBadRequest, "the selection spans several origins: select one with ?origin=<id>")
		return
	}
	claims, err := apiExportLoadClaims(r.Context(), &x)
	if err != nil {
		apiExportFailure(w, err)
		return
	}
	body, err := apiOpenAPIDocument(x, originID, claims)
	apiExportWrite(w, r, body, err, "application/json", "openapi-"+originID[:16]+".json")
}

// ---- inert SVG ----

// The SVG drawing is inert by construction: it is written element by element from fixed markup (svg, title, desc, g,
// rect, line, text) with fixed numeric or literal attributes; it has no script, no event attribute, no foreignObject, no
// link, no href, no id and no style element. Stored text (origins, paths, names, media types) appears only as element text,
// XML-escaped. It is served as an attachment with a CSP that forbids every fetch and script.
//
// Projection limit (#512): the drawing holds no schema or auth claim and reads none, so a stored claim the exports withhold
// never changes it; its "records omitted from the graph" count is that of the graph projection (graph.json omitted) and
// excludes withheld schemas and auth, which only api_inventory.json and openapi.json list.
const (
	apiSVGWidth   = 1300
	apiSVGColumn  = 420
	apiSVGBoxW    = 400
	apiSVGRow     = 28
	apiSVGBoxH    = 22
	apiSVGTop     = 70
	apiSVGMarginX = 20
)

const apiSVGCSP = "default-src 'none'; style-src 'unsafe-inline'"

func apiSVGColumnOf(kind string) int {
	switch kind {
	case "origin":
		return 0
	case "operation":
		return 1
	default:
		return 2
	}
}

// apiSVGLabel is the drawn text of a node, unescaped.
func apiSVGLabel(n asm.APIGraphNode) string {
	switch {
	case n.Origin != nil:
		l := n.Origin.URL
		if n.Origin.VHost != "" {
			l += " (vhost " + n.Origin.VHost + ")"
		}
		return l
	case n.Operation != nil:
		return n.Operation.Identity.Method + " " + n.Operation.Identity.SafePath + " [" + n.Operation.Identity.Kind + "]"
	case n.Parameter != nil:
		p := n.Parameter.Identity
		var b strings.Builder
		b.WriteString(p.Direction)
		if p.Direction == "response" {
			b.WriteString(" " + p.ResponseSelector)
		}
		b.WriteString(" " + p.Location + " ")
		if p.Location == "body" {
			b.WriteString(p.MediaType)
			for _, seg := range p.BodyPath {
				if seg.Kind == "array_item" {
					b.WriteString("[]")
				} else {
					b.WriteString("." + seg.Name)
				}
			}
		} else {
			b.WriteString(p.Name)
		}
		return b.String()
	}
	return n.Kind
}

func apiSVGText(b *bytes.Buffer, s string) {
	_ = xml.EscapeText(b, []byte(s))
}

// apiGraphSVG draws the graph: origins, operations and parameters in three columns, each in id order, and every edge as a
// line (contains edges dashed). It refuses a graph over apiSVGMaxNodes nodes or apiExportMaxBytes bytes.
func apiGraphSVG(schedule int64, g asm.APIInventoryGraph, omitted int) ([]byte, error) {
	if len(g.Nodes) > apiSVGMaxNodes {
		return nil, errAPIExportTooLarge
	}
	type pos struct{ col, row int }
	at := make(map[string]pos, len(g.Nodes))
	rows := [3]int{}
	for _, n := range g.Nodes {
		c := apiSVGColumnOf(n.Kind)
		at[n.ID] = pos{c, rows[c]}
		rows[c]++
	}
	maxRows := max(rows[0], rows[1], rows[2], 1)
	height := apiSVGTop + maxRows*apiSVGRow + 20
	x := func(col int) int { return apiSVGMarginX + col*apiSVGColumn }
	y := func(row int) int { return apiSVGTop + row*apiSVGRow }

	var b bytes.Buffer
	fmt.Fprintf(&b, `<?xml version="1.0" encoding="UTF-8"?>`+"\n"+
		`<svg xmlns="http://www.w3.org/2000/svg" version="1.1" width="%d" height="%d" viewBox="0 0 %d %d" font-family="monospace" font-size="11">`+"\n",
		apiSVGWidth, height, apiSVGWidth, height)
	b.WriteString("<title>ARTEX API inventory graph</title>\n<desc>")
	apiSVGText(&b, fmt.Sprintf("Schedule %d: %d nodes, %d edges, reconstructed and partial; %d records omitted from the graph are listed in api_inventory.json.",
		schedule, len(g.Nodes), len(g.Edges), omitted))
	b.WriteString("</desc>\n")
	fmt.Fprintf(&b, `<rect x="0" y="0" width="%d" height="%d" fill="#ffffff"/>`+"\n", apiSVGWidth, height)
	fmt.Fprintf(&b, `<text x="%d" y="24" font-size="14" fill="#111111">`, apiSVGMarginX)
	apiSVGText(&b, fmt.Sprintf("ARTEX API inventory graph, schedule %d (reconstructed, partial)", schedule))
	b.WriteString("</text>\n")
	fmt.Fprintf(&b, `<text x="%d" y="46" fill="#444444">`, apiSVGMarginX)
	apiSVGText(&b, fmt.Sprintf("%d nodes, %d edges; %d records omitted from the graph (see api_inventory.json)", len(g.Nodes), len(g.Edges), omitted))
	b.WriteString("</text>\n")

	b.WriteString(`<g stroke="#8a8a8a" stroke-width="1" fill="none">` + "\n")
	for _, e := range g.Edges {
		from, okF := at[e.From]
		to, okT := at[e.To]
		if !okF || !okT {
			continue
		}
		mid := apiSVGBoxH / 2
		if from.col == to.col {
			xr := x(from.col) + apiSVGBoxW + 6
			fmt.Fprintf(&b, `<line x1="%d" y1="%d" x2="%d" y2="%d" stroke-dasharray="3 2"/>`+"\n", xr, y(from.row)+mid, xr, y(to.row)+mid)
			continue
		}
		fmt.Fprintf(&b, `<line x1="%d" y1="%d" x2="%d" y2="%d"/>`+"\n", x(from.col)+apiSVGBoxW, y(from.row)+mid, x(to.col), y(to.row)+mid)
	}
	b.WriteString("</g>\n")

	fill := [3]string{"#e8f0fe", "#e6f4ea", "#fef7e0"}
	for _, n := range g.Nodes {
		p := at[n.ID]
		b.WriteString("<g><title>")
		apiSVGText(&b, n.Kind+" "+n.ID)
		b.WriteString("</title>")
		fmt.Fprintf(&b, `<rect x="%d" y="%d" width="%d" height="%d" rx="3" fill="%s" stroke="#5f6368"/>`, x(p.col), y(p.row), apiSVGBoxW, apiSVGBoxH, fill[p.col])
		fmt.Fprintf(&b, `<text x="%d" y="%d" fill="#111111">`, x(p.col)+6, y(p.row)+15)
		apiSVGText(&b, apiSVGLabel(n))
		b.WriteString("</text></g>\n")
		if b.Len() > apiExportMaxBytes {
			return nil, errAPIExportTooLarge
		}
	}
	b.WriteString("</svg>\n")
	if b.Len() > apiExportMaxBytes {
		return nil, errAPIExportTooLarge
	}
	return b.Bytes(), nil
}

// apiInvSVGExport answers the SVG drawing of the graph of the selection (the graph of graph.json, never cut).
func (s *Server) apiInvSVGExport(w http.ResponseWriter, r *http.Request) {
	r, cancel, x, ok := s.apiExportLoad(w, r)
	defer cancel()
	if !ok {
		return
	}
	var body []byte
	err := apiExportComplete(x)
	if err == nil {
		var g asm.APIInventoryGraph
		if g, err = asm.BuildAPIInventoryGraph(x.input, ""); err != nil {
			err = errAPIExportTooLarge
		} else {
			body, err = apiGraphSVG(x.schedule, g, len(x.omitted))
		}
	}
	if err == nil {
		w.Header().Set("Content-Security-Policy", apiSVGCSP)
	}
	apiExportWrite(w, r, body, err, "image/svg+xml", "api_graph.svg")
}

// ---- CSV: api_operations.csv and api_parameters.csv ----

// The CSV exports are two flat tables of the same authorized projection as api_inventory.json: the same selection
// (?operation=<id>, ?service=<id> or the whole schedule), the same bounds (413, never a cut file), the same deadline (503)
// and, for the parameters, the same schema claims (apiExportClaims.canonical). They carry stable ids and allowlisted
// structural fields only: no evidence reference, no source, no constraint, format or other claim value, no example,
// default or observed value. They carry no envelope either: coverage, the partial flag, sources, relationships and the
// projection omissions are in api_inventory.json, the complete record; a CSV is a view of it, never a completeness claim.
//
// Projection limit (#512): neither table carries an omission manifest. A parameter whose stored schema was withheld as
// uninterpretable (api_inventory.json and openapi.json list it as "parameter_schema", "schema_claim_invalid") has the
// row a parameter without claims has: requiredness not_exported, no type, type_conflict false. The CSV cannot tell the two
// apart and never states the withheld claim; api_inventory.json says which it is. api_operations.csv carries no claim, so
// a withheld schema or operation auth claim never changes it.
//
// Encoding: RFC 4180 (encoding/csv, CRLF line ends, quoting where needed), UTF-8 without a byte order mark, one header
// row. Every cell that starts with "=", "+", "-", "@", a tab or a carriage return is prefixed with "'" so a spreadsheet
// reads it as text, never as a formula (apiCSVCell). Rows are ordered by their stable id, times are RFC 3339 UTC and empty
// when never set: the same stored state gives the same bytes.
//
// api_operations.csv, one row per operation of the selection:
//
//	operation_id      stable operation id (64 hex)
//	service_id        service id
//	origin_id         origin id (64 hex), empty when the operation has none
//	origin_status     known, or unknown when the operation names no origin of the export
//	method            HTTP method (or "unknown")
//	kind              declared_template or observed_safe_path
//	safe_path         the stored safe path or template (never a query, fragment or raw concrete value)
//	identity          verified when the id equals the key recomputed from the stored identity, otherwise mismatch
//	parameter_count   number of exported parameters of the operation
//	documented_first_at, documented_last_at, observed_first_at, observed_last_at
//	correlated_operation_ids  the derived counterpart (#431): on an observed operation the declared base-path operation it
//	                  is correlated with, on a declared one the correlated observed operations sorted and joined with "|";
//	                  empty when there is none (ambiguity and the reason are in api_inventory.json)
//
// api_parameters.csv, one row per parameter of the selection:
//
//	parameter_id      stable parameter id (64 hex)
//	operation_id      the operation it belongs to
//	direction         request or response
//	response_selector response status selector (response only)
//	location          path, query, header, cookie or body
//	name              parameter name (non-body)
//	media_type        media type (body only)
//	body_path         the stored typed body path as JSON (body only; "[]" for the body root)
//	identity          verified or mismatch, as for operations
//	requiredness      required, optional, unknown (documenting sources disagree) or not_exported (none documents it, or
//	                  the parameter's stored claims were withheld as uninterpretable: see the projection limit above)
//	type_documented   documented type tokens, sorted and joined with "|"
//	type_observed     observed type tokens, sorted and joined with "|"
//	type_conflict     true when documenting sources state different types
//	documented_first_at, documented_last_at, observed_first_at, observed_last_at

var apiCSVOperationColumns = []string{"operation_id", "service_id", "origin_id", "origin_status", "method", "kind", "safe_path", "identity",
	"parameter_count", "documented_first_at", "documented_last_at", "observed_first_at", "observed_last_at", "correlated_operation_ids",
	"latest_provenance_kind"}

var apiCSVParameterColumns = []string{"parameter_id", "operation_id", "direction", "response_selector", "location", "name", "media_type",
	"body_path", "identity", "requiredness", "type_documented", "type_observed", "type_conflict",
	"documented_first_at", "documented_last_at", "observed_first_at", "observed_last_at", "latest_provenance_kind"}

// apiCSVCell makes one cell inert in a spreadsheet: a leading "=", "+", "-", "@", tab or carriage return gets a "'".
func apiCSVCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func apiCSVTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// apiCSVEncode writes the header and the rows, every cell through apiCSVCell, and refuses a file over apiExportMaxBytes.
func apiCSVEncode(header []string, rows [][]string) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.UseCRLF = true
	cells := make([]string, len(header))
	write := func(row []string) error {
		if len(row) != len(header) {
			return errors.New("an API inventory CSV row does not match its header")
		}
		for i, c := range row {
			cells[i] = apiCSVCell(c)
		}
		return w.Write(cells)
	}
	if err := write(header); err != nil {
		return nil, err
	}
	for _, r := range rows {
		if err := write(r); err != nil {
			return nil, err
		}
		if b.Len() > apiExportMaxBytes {
			return nil, errAPIExportTooLarge
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	if b.Len() > apiExportMaxBytes {
		return nil, errAPIExportTooLarge
	}
	return b.Bytes(), nil
}

// apiOperationsCSV builds api_operations.csv from the stored rows of the selection.
func apiOperationsCSV(x apiInvSelected) ([]byte, error) {
	if err := apiExportComplete(x); err != nil {
		return nil, err
	}
	origins := map[string]bool{}
	for _, o := range x.snap.Origins {
		origins[o.ID] = true
	}
	counts := map[string]int{}
	for _, p := range x.snap.Parameters {
		counts[p.OperationID]++
	}
	ops := append([]db.APIProjectionOperationRow(nil), x.snap.Operations...)
	sort.Slice(ops, func(i, j int) bool { return ops[i].ID < ops[j].ID })
	rows := make([][]string, 0, len(ops))
	for _, o := range ops {
		key, err := asm.APIOperationKey(asm.APIOperationIdentity{ScheduleID: x.schedule, ServiceID: o.ServiceID, Method: o.Method, Kind: o.Kind, SafePath: o.SafePath})
		status := "known"
		if o.OriginID == "" || !origins[o.OriginID] {
			status = "unknown"
		}
		rows = append(rows, []string{o.ID, o.ServiceID, o.OriginID, status, o.Method, o.Kind, o.SafePath, apiIdentityStatus(err == nil && key == o.ID),
			strconv.Itoa(counts[o.ID]), apiCSVTime(o.DocumentedFirstAt), apiCSVTime(o.DocumentedLastAt), apiCSVTime(o.ObservedFirstAt), apiCSVTime(o.ObservedLastAt),
			x.corr.counterparts(o.ID), apiCSVProvenance(o.SourceID)})
	}
	return apiCSVEncode(apiCSVOperationColumns, rows)
}

// apiCSVProvenance is the provenance kind of the latest evidence source of a record ("" when it has none). The CSV
// carries the closed kind token only, never the source id.
func apiCSVProvenance(source string) string {
	if source == "" {
		return ""
	}
	return asm.APISourceProvenance(source)
}

// apiCSVTypes splits the type claims of a parameter into its documented and observed tokens, each sorted and distinct.
func apiCSVTypes(set apiCanonClaimSet) (documented, observed string) {
	by := map[string]map[string]bool{}
	for _, c := range set.Claims {
		if by[c.Provenance] == nil {
			by[c.Provenance] = map[string]bool{}
		}
		by[c.Provenance][c.Value] = true
	}
	join := func(m map[string]bool) string {
		out := make([]string, 0, len(m))
		for v := range m {
			out = append(out, v)
		}
		sort.Strings(out)
		return strings.Join(out, "|")
	}
	return join(by[asm.APISchemaFactDocumented]), join(by[asm.APISchemaFactObserved])
}

// apiParametersCSV builds api_parameters.csv from the stored rows of the selection and their schema claims.
func apiParametersCSV(x apiInvSelected, claims apiExportClaims) ([]byte, error) {
	if err := apiExportComplete(x); err != nil {
		return nil, err
	}
	params := append([]db.APIProjectionParameterRow(nil), x.snap.Parameters...)
	sort.Slice(params, func(i, j int) bool { return params[i].ID < params[j].ID })
	rows := make([][]string, 0, len(params))
	for _, p := range params {
		var path []asm.APIPathSegment
		verified := json.Unmarshal(p.BodyPath, &path) == nil
		if verified {
			key, err := asm.APIParameterKey(asm.APIParameterIdentity{ScheduleID: x.schedule, OperationID: p.OperationID, Direction: p.Direction,
				ResponseSelector: p.ResponseSelector, Location: p.Location, Name: p.Name, MediaType: p.MediaType, BodyPath: path})
			verified = err == nil && key == p.ID
		}
		bodyPath := ""
		if p.Location == "body" {
			bodyPath = string(p.BodyPath)
		}
		schema := claims.canonical(p.ID)
		documented, observed := apiCSVTypes(schema.Type)
		rows = append(rows, []string{p.ID, p.OperationID, p.Direction, p.ResponseSelector, p.Location, p.Name, p.MediaType, bodyPath,
			apiIdentityStatus(verified), schema.Requiredness, documented, observed, strconv.FormatBool(schema.Type.Conflict),
			apiCSVTime(p.DocumentedFirstAt), apiCSVTime(p.DocumentedLastAt), apiCSVTime(p.ObservedFirstAt), apiCSVTime(p.ObservedLastAt),
			apiCSVProvenance(p.SourceID)})
	}
	return apiCSVEncode(apiCSVParameterColumns, rows)
}

const apiCSVContentType = "text/csv; charset=utf-8"

func (s *Server) apiInvOperationsCSVExport(w http.ResponseWriter, r *http.Request) {
	r, cancel, x, ok := s.apiExportLoad(w, r)
	defer cancel()
	if !ok {
		return
	}
	body, err := apiOperationsCSV(x)
	apiExportWrite(w, r, body, err, apiCSVContentType, "api_operations.csv")
}

func (s *Server) apiInvParametersCSVExport(w http.ResponseWriter, r *http.Request) {
	r, cancel, x, ok := s.apiExportLoad(w, r)
	defer cancel()
	if !ok {
		return
	}
	claims, err := apiExportLoadClaims(r.Context(), &x)
	if err != nil {
		apiExportFailure(w, err)
		return
	}
	body, err := apiParametersCSV(x, claims)
	apiExportWrite(w, r, body, err, apiCSVContentType, "api_parameters.csv")
}
