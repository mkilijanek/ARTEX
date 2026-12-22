package asm

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Offline OpenAPI 3.0/3.1 structural normalization.
//
// The input is JSON from a trusted caller that has already approved the origin
// mapping. Nothing here performs I/O: references are resolved only inside the
// supplied document (#/components/{schemas,parameters,requestBodies,responses,
// headers}/Name), and the document's own servers, externalDocs, examples,
// defaults, enums, descriptions, links, callbacks, webhooks and vendor
// extensions are inert and never copied to the result, with one exception
// (#324, owner decision of 2026-12-19): the description of a declared response
// is retained as inert, untrusted text when it passes APIDescriptionVerdict
// (bounded, valid, free of control, format and markup characters and approved
// by the policy, a best-effort value filter with known limits), and is
// otherwise withheld whole with its reason (OfflineOpenAPIResponse). Of a schema, only the
// allowlisted format, the integer bounds the claim model accepts and the
// presence of a pattern, enum or default (never its content) are carried.
//
// Security requirements (#442) are reduced to the closed token set of
// APIOperationClaim (OfflineOpenAPIOperation.Auth): an operation's own
// "security" overrides the root one, an empty list is "none", and every
// alternative names exactly one scheme of components.securitySchemes whose
// type (and, for apiKey, its "in"; for http, its "scheme") is classified. The
// scheme names, the apiKey parameter name, URLs, flows, scopes and
// descriptions are never read into the result. An undefined, referenced,
// unknown or malformed scheme, or an alternative that combines several
// schemes, makes the operation's security partial with no token.
//
// The result contains declared facts only (Basis "declared"). It is never
// merged with APIObservedShape data and never asserts that the live API is
// complete or that anything not declared exists.

const (
	OfflineOpenAPIComplete = "complete"
	OfflineOpenAPIPartial  = "partial"
	OfflineOpenAPIUnknown  = "unknown"

	offlineOpenAPIBasis = "declared"

	// OfflineOpenAPISource names the source family for comparable-source
	// reconciliation. OfflineOpenAPIParserVersion must change whenever output
	// semantics change, so a differently parsed revision is never compared as
	// if it were the same one.
	OfflineOpenAPISource = "offline_openapi"
	// offline-openapi/2 (#323) adds the declared format (closed allowlist), the
	// integer bounds and the presence flags of a schema node; every import keys
	// a new revision once. offline-openapi/3 (#324) adds the response
	// declarations: each operation's response status (ResponsesStatus) and, per
	// declared response, whether it declares content and its bounded, sanitized
	// description or the reason it was withheld; every import keys a new
	// revision once more.
	OfflineOpenAPIParserVersion = "offline-openapi/3"

	// OfflineOpenAPIMaxDescriptionBytes bounds a retained response description
	// after whitespace normalization. A longer one is withheld, never truncated.
	OfflineOpenAPIMaxDescriptionBytes = 1024

	oaMaxPathSegments = 64 // APIParameterKey body path ceiling
	// oaMaxSecurityAlternatives bounds the alternatives of one security
	// requirement list; a longer list makes the operation's security partial.
	oaMaxSecurityAlternatives = 16
)

// OfflineOpenAPILimits adds semantic budgets to the structural JSON limits.
// Values above the #314 ceilings are rejected rather than clamped.
type OfflineOpenAPILimits struct {
	JSON           OfflineAPIJSONLimits
	MaxOperations  int // <= 2000
	MaxParameters  int // <= 20000, parameters and response headers
	MaxSchemaNodes int // <= 20000
	MaxRefs        int // <= 20000 reference resolutions
	MaxRefDepth    int // <= 32 reference hops in one chain

	// RejectOnBudget selects the #314 MVP policy "reject atomically": when any
	// count budget or identity ceiling (operations, parameters, schema nodes,
	// refs, ref depth, 64-segment or 4 KiB schema path) is exceeded, an error
	// without content is returned instead of a truncated partial result.
	RejectOnBudget bool
}

// DefaultOfflineOpenAPILimits returns the #314 initial hard ceilings with the
// #314 MVP policy: an oversized import is rejected atomically (RejectOnBudget).
// Truncate-with-coverage is an explicit opt-out for callers under a reviewed policy.
func DefaultOfflineOpenAPILimits() OfflineOpenAPILimits {
	return OfflineOpenAPILimits{
		JSON:          OfflineAPIJSONLimits{MaxBytes: 2 << 20, MaxDepth: 64, MaxNodes: 50000},
		MaxOperations: 2000, MaxParameters: 20000, MaxSchemaNodes: 20000, MaxRefs: 20000, MaxRefDepth: 32,
		RejectOnBudget: true,
	}
}

func (l OfflineOpenAPILimits) valid() bool {
	in := func(v, max int) bool { return v > 0 && v <= max }
	return in(l.JSON.MaxBytes, 2<<20) && in(l.JSON.MaxDepth, 64) && in(l.JSON.MaxNodes, 50000) &&
		in(l.MaxOperations, 2000) && in(l.MaxParameters, 20000) && in(l.MaxSchemaNodes, 20000) &&
		in(l.MaxRefs, 20000) && in(l.MaxRefDepth, 32)
}

// OfflineOpenAPIPolicy is trusted server code. ApprovePath receives a
// syntactically safe path template; ApproveName receives an isolated copy of
// the parent schema path (nil for parameter and header names). A false result
// suppresses the item and, for properties, its whole subtree.
type OfflineOpenAPIPolicy struct {
	ApprovePath func(path string) bool
	ApproveName func(parent []APIPathSegment, name string) bool
	// ApproveDescription (#324) receives a response description that is
	// already bounded, valid and free of control and format characters, with
	// its whitespace collapsed (APIDescriptionVerdict, the one check, which
	// also runs it again at export time). It is a best-effort filter for
	// values, not a guarantee that none is retained. It returns "" to retain it, or the
	// withholding status (OfflineOpenAPIDescriptionRedacted or
	// OfflineOpenAPIDescriptionSourcePolicy) to withhold it whole. Nil withholds
	// every description as OfflineOpenAPIDescriptionSourcePolicy.
	ApproveDescription func(description string) string
}

// Response declarations (#324). ResponsesStatus says what an operation
// declares about its responses; a response's DescriptionStatus says whether
// its description was retained or why it was withheld. The value is inert,
// untrusted text: it is never interpreted, rendered or followed, and it is
// withheld whole, never edited, when it fails the checks.
const (
	OfflineOpenAPIResponsesDeclared = "declared" // a responses object was read
	OfflineOpenAPIResponsesNone     = "none"     // the operation declares no responses object
	OfflineOpenAPIResponsesInvalid  = "invalid"  // the responses object is not an object

	OfflineOpenAPIDescriptionRetained     = "retained"
	OfflineOpenAPIDescriptionAbsent       = "absent"        // the response declares none (or an empty one)
	OfflineOpenAPIDescriptionTooLong      = "too_long"      // over OfflineOpenAPIMaxDescriptionBytes
	OfflineOpenAPIDescriptionUnsafe       = "unsafe"        // not a string, invalid UTF-8, control or format characters
	OfflineOpenAPIDescriptionMarkup       = "markup"        // markup or a script-capable URL scheme
	OfflineOpenAPIDescriptionRedacted     = "redacted"      // looks like it carries a value (policy)
	OfflineOpenAPIDescriptionSourcePolicy = "source_policy" // the source does not retain descriptions
	OfflineOpenAPIDescriptionUnresolved   = "unresolved"    // the response object could not be read
)

// ValidOfflineOpenAPIDescriptionStatus reports a member of the closed set of
// description statuses.
func ValidOfflineOpenAPIDescriptionStatus(s string) bool {
	switch s {
	case OfflineOpenAPIDescriptionRetained, OfflineOpenAPIDescriptionAbsent, OfflineOpenAPIDescriptionTooLong,
		OfflineOpenAPIDescriptionUnsafe, OfflineOpenAPIDescriptionMarkup, OfflineOpenAPIDescriptionRedacted,
		OfflineOpenAPIDescriptionSourcePolicy, OfflineOpenAPIDescriptionUnresolved:
		return true
	}
	return false
}

type OfflineOpenAPISchemaNode struct {
	ID       string           `json:"id"`
	Path     []APIPathSegment `json:"path"`
	Types    []string         `json:"types"`
	Nullable bool             `json:"nullable"`
	Required bool             `json:"required"`
	Status   string           `json:"status"`
	Reasons  []string         `json:"reasons"`
	// Format is the declared format only when it is a member of the claim
	// model's closed format allowlist; any other format is not carried.
	Format string `json:"format,omitempty"`
	// Constraints are the sorted constraint claims the node declares, in the
	// claim model's spelling: the presence flags deprecated, has_default,
	// has_enum, has_pattern, read_only, unique_items, write_only (never the
	// pattern, enum members or default themselves) and the integer bounds
	// "name=N" (minimum, maximum, exclusive_minimum, exclusive_maximum,
	// min_length, max_length, min_items, max_items, min_properties,
	// max_properties, multiple_of). Nullable is the Nullable field.
	Constraints []string `json:"constraints,omitempty"`
}

type OfflineOpenAPIParameter struct {
	ID       string                   `json:"id"`
	Location string                   `json:"location"`
	Name     string                   `json:"name"` // header names are lower-case
	Required bool                     `json:"required"`
	Schema   OfflineOpenAPISchemaNode `json:"schema"` // root node only, never nested
}

type OfflineOpenAPIBody struct {
	MediaType      string                     `json:"media_type"`
	SchemaDeclared bool                       `json:"schema_declared"`
	Nodes          []OfflineOpenAPISchemaNode `json:"nodes"` // preorder, root first
}

type OfflineOpenAPIRequestBody struct {
	Required bool                 `json:"required"` // independent of property requiredness
	Status   string               `json:"status"`
	Reasons  []string             `json:"reasons"`
	Bodies   []OfflineOpenAPIBody `json:"bodies"`
}

type OfflineOpenAPIResponse struct {
	Selector string                    `json:"selector"` // 100..599, 1XX..5XX or default
	Status   string                    `json:"status"`
	Reasons  []string                  `json:"reasons"`
	Headers  []OfflineOpenAPIParameter `json:"headers"`
	Bodies   []OfflineOpenAPIBody      `json:"bodies"`
	// DeclaresContent is set when the response declares at least one media
	// type ("content" a non-empty object), whether or not any body was kept:
	// "content": {} or no content is a bodyless response (#324).
	DeclaresContent bool `json:"declares_content"`
	// DescriptionStatus is OfflineOpenAPIDescriptionRetained with Description,
	// or the reason it was withheld (Description empty).
	DescriptionStatus string `json:"description_status"`
	Description       string `json:"description,omitempty"`
}

type OfflineOpenAPIOperation struct {
	ID          string                     `json:"id"`
	Method      string                     `json:"method"`
	Path        string                     `json:"path"`
	Status      string                     `json:"status"`
	Parameters  []OfflineOpenAPIParameter  `json:"parameters"`
	RequestBody *OfflineOpenAPIRequestBody `json:"request_body,omitempty"`
	Responses   []OfflineOpenAPIResponse   `json:"responses"`
	// ResponsesStatus (#324) is OfflineOpenAPIResponsesDeclared (Responses holds
	// every declared response with a valid selector), OfflineOpenAPIResponsesNone
	// or OfflineOpenAPIResponsesInvalid.
	ResponsesStatus string `json:"responses_status"`
	// Auth is the documented security of the operation (#442); nil when
	// neither the operation nor the document root declares "security".
	Auth *OfflineOpenAPIAuth `json:"auth,omitempty"`
}

// OfflineOpenAPIAuth is the documented security requirement of one
// operation. Status "complete" carries the sorted, distinct tokens of the
// closed set (one per alternative, APIAuthNone for the anonymous one);
// "partial" carries none and names why in Reasons.
type OfflineOpenAPIAuth struct {
	Status  string   `json:"status"`
	Reasons []string `json:"reasons"`
	Tokens  []string `json:"tokens,omitempty"`
}

type OfflineOpenAPIOmission struct {
	Code  string `json:"code"`
	Count int    `json:"count"`
}

type OfflineOpenAPICoverage struct {
	// Partial is always true: a declared document cannot prove completeness.
	Partial           bool                     `json:"partial"`
	Truncated         bool                     `json:"truncated"` // a count budget was hit
	Redacted          bool                     `json:"redacted"`  // policy suppressed names or paths
	OperationsEmitted int                      `json:"operations_emitted"`
	OperationsOmitted int                      `json:"operations_omitted"` // operation budget only
	Omissions         []OfflineOpenAPIOmission `json:"omissions"`
}

type OfflineOpenAPIResult struct {
	Basis         string                    `json:"basis"`
	Source        string                    `json:"source"`
	ParserVersion string                    `json:"parser_version"`
	Version       string                    `json:"version"` // 3.0 or 3.1
	Origin        APIOrigin                 `json:"origin"`
	Operations    []OfflineOpenAPIOperation `json:"operations"`
	Coverage      OfflineOpenAPICoverage    `json:"coverage"`
}

// CanonicalJSON is deterministic: all collections are sorted at construction.
func (r OfflineOpenAPIResult) CanonicalJSON() ([]byte, error) { return json.Marshal(r) }

type oaNormalizer struct {
	lim        OfflineOpenAPILimits
	pol        OfflineOpenAPIPolicy
	origin     APIOrigin
	v31        bool
	components map[string]map[string]any
	omissions  map[string]int
	omitTotal  int
	refs       int
	params     int
	nodes      int // emitted schema nodes
	work       int // schema entries examined, including suppressed ones
	ctx        context.Context
	truncated  bool
	redacted   bool
	// rootSecurity is the document's root "security" (hasRootSecurity says it
	// is declared); schemes are components.securitySchemes (nil when absent).
	rootSecurity    any
	hasRootSecurity bool
	schemes         map[string]any
}

func offlineAPISupportedVersion(version string) bool {
	parts := strings.Split(version, ".")
	if len(parts) != 3 || parts[0] != "3" || (parts[1] != "0" && parts[1] != "1") || len(parts[2]) == 0 || len(parts[2]) > 6 {
		return false
	}
	for _, c := range parts[2] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func (n *oaNormalizer) omit(code string) { n.omissions[code]++; n.omitTotal++ }

// charge accounts for schema work that does not emit a node (examined names,
// required entries, visits), so shared references cannot amplify cost.
func (n *oaNormalizer) charge(k int) bool {
	if n.work > 4*n.lim.MaxSchemaNodes-k || n.ctx.Err() != nil {
		if n.work <= 4*n.lim.MaxSchemaNodes {
			n.work = 4*n.lim.MaxSchemaNodes + 1
			n.limit("schema_node_limit")
		}
		return false
	}
	n.work += k
	return true
}

func (n *oaNormalizer) limit(code string) { n.truncated = true; n.omit(code) }

var oaMethods = []string{"delete", "get", "head", "options", "patch", "post", "put", "trace"}

// NormalizeOfflineOpenAPI normalizes an OpenAPI 3.0/3.1 JSON document into a
// bounded declared-facts result. Structural violations (size, depth, node
// count, duplicate keys, trailing data, invalid UTF-8, unsupported version)
// return an error without echoing document content. Count budgets truncate
// deterministically and are reported through Coverage.
func NormalizeOfflineOpenAPI(ctx context.Context, data []byte, limits OfflineOpenAPILimits, origin APIOriginIdentity, policy OfflineOpenAPIPolicy) (OfflineOpenAPIResult, error) {
	if ctx == nil || !limits.valid() || policy.ApprovePath == nil || policy.ApproveName == nil {
		return OfflineOpenAPIResult{}, errors.New("invalid offline OpenAPI policy")
	}
	if err := ctx.Err(); err != nil {
		return OfflineOpenAPIResult{}, err
	}
	o, err := NewAPIOrigin(origin)
	if err != nil {
		return OfflineOpenAPIResult{}, err
	}
	doc, err := decodeOfflineAPIJSON(data, limits.JSON)
	if err != nil {
		return OfflineOpenAPIResult{}, err
	}
	version, ok := doc["openapi"].(string)
	if !ok || !offlineAPISupportedVersion(version) {
		return OfflineOpenAPIResult{}, errors.New("unsupported OpenAPI version")
	}
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		return OfflineOpenAPIResult{}, errors.New("missing or invalid OpenAPI paths")
	}
	n := &oaNormalizer{lim: limits, pol: policy, origin: o, v31: strings.HasPrefix(version, "3.1"),
		components: map[string]map[string]any{}, omissions: map[string]int{}, ctx: ctx}
	comps, _ := doc["components"].(map[string]any)
	for _, kind := range []string{"schemas", "parameters", "requestBodies", "responses", "headers"} {
		if m, ok := comps[kind].(map[string]any); ok {
			n.components[kind] = m
		}
	}
	// Inert metadata is never interpreted; make its absence from the result explicit.
	for _, k := range []string{"servers", "webhooks"} {
		if _, ok := doc[k]; ok {
			n.omit(map[string]string{"servers": "servers_ignored", "webhooks": "webhooks_ignored"}[k])
		}
	}
	// Security is classified per operation (n.security); only the scheme objects are kept for lookup.
	n.rootSecurity, n.hasRootSecurity = doc["security"]
	n.schemes, _ = comps["securitySchemes"].(map[string]any)

	res := OfflineOpenAPIResult{Basis: offlineOpenAPIBasis, Source: OfflineOpenAPISource, ParserVersion: OfflineOpenAPIParserVersion, Version: version[:3], Origin: o, Operations: []OfflineOpenAPIOperation{}}
	opsOmitted := 0
	keys := make([]string, 0, len(paths))
	for p := range paths {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	for _, p := range keys {
		if err := ctx.Err(); err != nil {
			return OfflineOpenAPIResult{}, err
		}
		if !oaPathTemplate(p) {
			n.omit("path_invalid")
			continue
		}
		if !policy.ApprovePath(p) {
			n.redacted = true
			n.omit("path_unapproved")
			continue
		}
		item, ok := paths[p].(map[string]any)
		if !ok {
			n.omit("path_item_invalid")
			continue
		}
		if _, ref := item["$ref"]; ref {
			n.omit("path_ref")
			continue
		}
		if _, override := item["servers"]; override {
			// A different server context needs its own explicit origin mapping.
			n.omit("server_override")
			continue
		}
		for k := range item {
			if !oaKnownPathItemKey(k) {
				n.omit("path_item_key_ignored")
			}
		}
		var pathParams oaParamSet
		built := false
		for _, method := range oaMethods {
			raw, present := item[method]
			if !present {
				continue
			}
			opm, ok := raw.(map[string]any)
			if !ok {
				n.omit("operation_invalid")
				continue
			}
			if _, override := opm["servers"]; override {
				n.omit("server_override")
				continue
			}
			if len(res.Operations) >= limits.MaxOperations {
				n.limit("operation_limit")
				opsOmitted++
				continue
			}
			if !built {
				pathParams = n.readParams(item["parameters"])
				built = true
			}
			op, err := n.operation(strings.ToUpper(method), p, opm, pathParams)
			if err != nil {
				return OfflineOpenAPIResult{}, err
			}
			res.Operations = append(res.Operations, op)
		}
	}
	if err := ctx.Err(); err != nil {
		return OfflineOpenAPIResult{}, err
	}
	if limits.RejectOnBudget && (n.truncated || n.omissions["depth_limit"] > 0 || n.omissions["schema_path_unkeyable"] > 0) {
		return OfflineOpenAPIResult{}, errors.New("offline OpenAPI exceeds processing limits")
	}
	codes := make([]string, 0, len(n.omissions))
	for c := range n.omissions {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	om := make([]OfflineOpenAPIOmission, 0, len(codes))
	for _, c := range codes {
		om = append(om, OfflineOpenAPIOmission{Code: c, Count: n.omissions[c]})
	}
	res.Coverage = OfflineOpenAPICoverage{Partial: true, Truncated: n.truncated, Redacted: n.redacted,
		OperationsEmitted: len(res.Operations), OperationsOmitted: opsOmitted, Omissions: om}
	return res, nil
}

func oaKnownPathItemKey(k string) bool {
	switch k {
	case "$ref", "summary", "description", "servers", "parameters",
		"get", "put", "post", "delete", "options", "head", "patch", "trace":
		return true
	}
	return strings.HasPrefix(k, "x-")
}

// oaPathTemplate checks the safe-path representation and balanced, non-empty
// template expressions.
func oaPathTemplate(p string) bool {
	if !apiSafePath(p) {
		return false
	}
	open, size := false, 0
	for _, c := range p {
		switch {
		case c == '{' && !open:
			open, size = true, 0
		case c == '}' && open && size > 0:
			open = false
		case c == '{' || c == '}':
			return false
		case open:
			size++
		}
	}
	return !open
}

func (n *oaNormalizer) operation(method, path string, opm map[string]any, pathParams oaParamSet) (OfflineOpenAPIOperation, error) {
	id, err := APIOperationKey(APIOperationIdentity{ScheduleID: n.origin.ScheduleID, ServiceID: n.origin.ID,
		Method: method, Kind: APIDeclaredTemplate, SafePath: path})
	if err != nil {
		return OfflineOpenAPIOperation{}, err
	}
	before := n.omitTotal
	op := OfflineOpenAPIOperation{ID: id, Method: method, Path: path, Status: OfflineOpenAPIComplete,
		Parameters: []OfflineOpenAPIParameter{}, Responses: []OfflineOpenAPIResponse{}, ResponsesStatus: OfflineOpenAPIResponsesNone}
	if _, ok := opm["callbacks"]; ok {
		n.omit("callbacks_ignored")
	}
	op.Auth = n.security(opm)
	merged := map[string]*oaParam{}
	for k, p := range pathParams.items {
		merged[k] = p
	}
	own := n.readParams(opm["parameters"])
	for k := range own.ambiguous {
		delete(merged, k)
	}
	for k, p := range own.items {
		merged[k] = p
	}
	ordered := make([]*oaParam, 0, len(merged))
	for _, p := range merged {
		ordered = append(ordered, p)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].loc != ordered[j].loc {
			return ordered[i].loc < ordered[j].loc
		}
		return ordered[i].name < ordered[j].name
	})
	for _, p := range ordered {
		if pr, ok := n.parameter(id, "request", "", p); ok {
			op.Parameters = append(op.Parameters, pr)
		}
	}
	base := APIParameterIdentity{ScheduleID: n.origin.ScheduleID, OperationID: id, Direction: "request"}
	if raw, ok := opm["requestBody"]; ok {
		op.RequestBody = n.requestBody(raw, base)
	}
	if raw, ok := opm["responses"]; ok {
		rs, ok := raw.(map[string]any)
		if !ok {
			n.omit("responses_invalid")
			op.ResponsesStatus = OfflineOpenAPIResponsesInvalid
		} else {
			op.Responses = n.responses(rs, id)
			op.ResponsesStatus = OfflineOpenAPIResponsesDeclared
		}
	}
	if n.omitTotal != before {
		op.Status = OfflineOpenAPIPartial
	}
	for _, p := range op.Parameters {
		if p.Schema.Status != OfflineOpenAPIComplete {
			op.Status = OfflineOpenAPIPartial
		}
	}
	return op, nil
}

type oaParam struct {
	loc, name string
	required  bool
	schema    any
	hasSchema bool
	content   bool
}

type oaParamSet struct {
	items     map[string]*oaParam
	ambiguous map[string]bool
}

func oaParamKey(loc, name string) string { return loc + "\x00" + name }

var (
	oaRequestIgnored  = map[string]bool{"accept": true, "content-type": true, "authorization": true}
	oaResponseIgnored = map[string]bool{"content-type": true, "set-cookie": true}
)

// readParams validates one parameter list. Duplicate (location, name) pairs
// are ambiguous and dropped entirely; no claim is chosen between them.
func (n *oaNormalizer) readParams(list any) oaParamSet {
	set := oaParamSet{items: map[string]*oaParam{}, ambiguous: map[string]bool{}}
	if list == nil {
		return set
	}
	arr, ok := list.([]any)
	if !ok {
		n.omit("parameter_invalid")
		return set
	}
	for _, el := range arr {
		m, ok := el.(map[string]any)
		if !ok {
			n.omit("parameter_invalid")
			continue
		}
		m, _, fail := n.deref(m, "parameters", nil)
		if fail != "" {
			continue
		}
		loc, _ := m["in"].(string)
		name, _ := m["name"].(string)
		switch loc {
		case "path", "query", "header", "cookie":
		default:
			n.omit("parameter_invalid")
			continue
		}
		if name == "" || !apiSafeText(name, 256) || (loc == "header" && !apiToken(name)) {
			n.omit("parameter_invalid")
			continue
		}
		if loc == "header" {
			name = strings.ToLower(name)
			if oaRequestIgnored[name] {
				n.omit("parameter_ignored")
				continue
			}
		}
		if !n.pol.ApproveName(nil, name) {
			n.redacted = true
			n.omit("name_unapproved")
			continue
		}
		key := oaParamKey(loc, name)
		if set.ambiguous[key] {
			continue
		}
		if _, dup := set.items[key]; dup {
			delete(set.items, key)
			set.ambiguous[key] = true
			n.omit("parameter_ambiguous")
			continue
		}
		req, _ := m["required"].(bool)
		sch, has := m["schema"]
		_, content := m["content"]
		set.items[key] = &oaParam{loc: loc, name: name, required: req, schema: sch, hasSchema: has, content: content}
	}
	return set
}

func (n *oaNormalizer) parameter(opID, direction, selector string, p *oaParam) (OfflineOpenAPIParameter, bool) {
	if n.params >= n.lim.MaxParameters {
		n.limit("parameter_limit")
		return OfflineOpenAPIParameter{}, false
	}
	id, err := APIParameterKey(APIParameterIdentity{ScheduleID: n.origin.ScheduleID, OperationID: opID,
		Direction: direction, ResponseSelector: selector, Location: p.loc, Name: p.name})
	if err != nil {
		n.omit("parameter_invalid")
		return OfflineOpenAPIParameter{}, false
	}
	n.params++
	out := OfflineOpenAPIParameter{ID: id, Location: p.loc, Name: p.name, Required: p.required}
	switch {
	case p.hasSchema:
		var nodes []OfflineOpenAPISchemaNode
		n.walk(&oaSchemaOut{nodes: &nodes}, p.schema, []APIPathSegment{}, false, nil)
		if len(nodes) > 0 {
			out.Schema = nodes[0]
		}
	case p.content:
		out.Schema.Reasons = []string{"parameter_content_unsupported"}
		n.omit("parameter_content_unsupported")
	default:
		out.Schema.Reasons = []string{"schema_missing"}
		n.omit("schema_missing")
	}
	if out.Schema.Status == "" { // missing schema or node budget exhausted
		out.Schema.Status = OfflineOpenAPIUnknown
		if len(out.Schema.Reasons) == 0 {
			out.Schema.Reasons = []string{"schema_node_limit"}
		}
	}
	out.Schema.ID, out.Schema.Path = id, []APIPathSegment{}
	if out.Schema.Types == nil {
		out.Schema.Types = []string{}
	}
	return out, true
}

func (n *oaNormalizer) requestBody(raw any, base APIParameterIdentity) *OfflineOpenAPIRequestBody {
	rb := &OfflineOpenAPIRequestBody{Status: OfflineOpenAPIComplete, Reasons: []string{}, Bodies: []OfflineOpenAPIBody{}}
	m, ok := raw.(map[string]any)
	if !ok {
		n.omit("request_body_invalid")
		rb.Status, rb.Reasons = OfflineOpenAPIUnknown, []string{"request_body_invalid"}
		return rb
	}
	m, _, fail := n.deref(m, "requestBodies", nil)
	if fail != "" {
		rb.Status, rb.Reasons = OfflineOpenAPIUnknown, []string{fail}
		return rb
	}
	rb.Required, _ = m["required"].(bool)
	rb.Bodies = n.content(m["content"], base)
	return rb
}

func (n *oaNormalizer) responses(rs map[string]any, opID string) []OfflineOpenAPIResponse {
	out := []OfflineOpenAPIResponse{}
	sels := make([]string, 0, len(rs))
	for s := range rs {
		sels = append(sels, s)
	}
	sort.Strings(sels)
	for _, sel := range sels {
		if !oaSelector(sel) {
			n.omit("response_selector_invalid")
			continue
		}
		r := OfflineOpenAPIResponse{Selector: sel, Status: OfflineOpenAPIComplete, Reasons: []string{},
			Headers: []OfflineOpenAPIParameter{}, Bodies: []OfflineOpenAPIBody{}, DescriptionStatus: OfflineOpenAPIDescriptionUnresolved}
		m, ok := rs[sel].(map[string]any)
		if !ok {
			n.omit("response_invalid")
			r.Status, r.Reasons = OfflineOpenAPIUnknown, []string{"response_invalid"}
			out = append(out, r)
			continue
		}
		// A 3.1 Reference Object may carry its own description, which overrides the referenced one; 3.0 ignores it.
		refDesc, hasRefDesc := m["description"]
		_, isRef := m["$ref"]
		m, _, fail := n.deref(m, "responses", nil)
		if fail != "" {
			r.Status, r.Reasons = OfflineOpenAPIUnknown, []string{fail}
			out = append(out, r)
			continue
		}
		desc, hasDesc := m["description"]
		if isRef && n.v31 && hasRefDesc {
			desc, hasDesc = refDesc, true
		}
		r.Description, r.DescriptionStatus = n.description(desc, hasDesc)
		if cm, ok := m["content"].(map[string]any); ok && len(cm) > 0 {
			r.DeclaresContent = true
		}
		if hs, ok := m["headers"].(map[string]any); ok {
			names := make([]string, 0, len(hs))
			for h := range hs {
				names = append(names, h)
			}
			sort.Strings(names)
			for _, h := range names {
				if p, ok := n.responseHeader(opID, sel, h, hs[h]); ok {
					r.Headers = append(r.Headers, p)
				}
			}
			sort.Slice(r.Headers, func(i, j int) bool { return r.Headers[i].Name < r.Headers[j].Name })
		}
		r.Bodies = n.content(m["content"], APIParameterIdentity{ScheduleID: n.origin.ScheduleID,
			OperationID: opID, Direction: "response", ResponseSelector: sel})
		out = append(out, r)
	}
	return out
}

func (n *oaNormalizer) responseHeader(opID, sel, name string, raw any) (OfflineOpenAPIParameter, bool) {
	m, ok := raw.(map[string]any)
	if !ok || name == "" || !apiSafeText(name, 256) || !apiToken(name) {
		n.omit("parameter_invalid")
		return OfflineOpenAPIParameter{}, false
	}
	name = strings.ToLower(name)
	if oaResponseIgnored[name] {
		n.omit("parameter_ignored")
		return OfflineOpenAPIParameter{}, false
	}
	m, _, fail := n.deref(m, "headers", nil)
	if fail != "" {
		return OfflineOpenAPIParameter{}, false
	}
	if !n.pol.ApproveName(nil, name) {
		n.redacted = true
		n.omit("name_unapproved")
		return OfflineOpenAPIParameter{}, false
	}
	req, _ := m["required"].(bool)
	sch, has := m["schema"]
	_, content := m["content"]
	return n.parameter(opID, "response", sel, &oaParam{loc: "header", name: name, required: req, schema: sch, hasSchema: has, content: content})
}

// description bounds, checks and normalizes one declared response description
// (#324). Runs of whitespace become one space and the ends are trimmed; nothing
// else is changed. A description that fails a check is withheld whole, with
// the reason, never truncated or rewritten.
func (n *oaNormalizer) description(raw any, has bool) (string, string) {
	if !has {
		return "", OfflineOpenAPIDescriptionAbsent
	}
	if n.pol.ApproveDescription == nil {
		// The source does not retain descriptions: whatever the text, it is never read.
		return "", OfflineOpenAPIDescriptionSourcePolicy
	}
	s, ok := raw.(string)
	if !ok || !utf8.ValidString(s) {
		n.omit("response_description_unsafe")
		return "", OfflineOpenAPIDescriptionUnsafe
	}
	s = strings.Join(strings.Fields(s), " ")
	status := APIDescriptionVerdict(s, n.pol.ApproveDescription)
	switch status {
	case OfflineOpenAPIDescriptionRetained:
		return s, status
	case OfflineOpenAPIDescriptionTooLong, OfflineOpenAPIDescriptionUnsafe, OfflineOpenAPIDescriptionMarkup:
		n.omit("response_description_" + status)
	case OfflineOpenAPIDescriptionRedacted:
		n.redacted = true
		n.omit("response_description_redacted")
	}
	// Absent (an empty text) and source_policy are not counted as a loss of the document.
	return "", status
}

// APIDescriptionVerdict is the one check of a declared response description, applied when it is imported and again
// when it is exported (also to a record stored earlier, by an older rule or outside the import). s has its whitespace
// collapsed. It returns OfflineOpenAPIDescriptionRetained when the text may be kept, else the status it is withheld
// with: absent (empty), too_long, unsafe (control or format characters), redacted or source_policy (the answer of
// approve, a best-effort value filter that can miss a value and can refuse harmless text; nil approves everything) or
// markup (oaDescriptionMarkupRE). The value filter decides before the markup rule, so a URL reads as redacted.
func APIDescriptionVerdict(s string, approve func(string) string) string {
	switch {
	case s == "":
		return OfflineOpenAPIDescriptionAbsent
	case len(s) > OfflineOpenAPIMaxDescriptionBytes:
		return OfflineOpenAPIDescriptionTooLong
	case !apiSafeText(s, OfflineOpenAPIMaxDescriptionBytes):
		return OfflineOpenAPIDescriptionUnsafe
	}
	if approve != nil {
		switch st := approve(s); st {
		case "":
		case OfflineOpenAPIDescriptionRedacted:
			return st
		default:
			// The source does not retain descriptions (or the filter answered something else).
			return OfflineOpenAPIDescriptionSourcePolicy
		}
	}
	if oaDescriptionMarkupRE.MatchString(s) {
		return OfflineOpenAPIDescriptionMarkup
	}
	return OfflineOpenAPIDescriptionRetained
}

// oaDescriptionMarkupRE finds what a CommonMark, GFM or HTML viewer of the export could render as markup, a link or an
// image, or follow as a script-capable link. The export keeps a description as inert text, so a text with any of these
// is withheld whole, never escaped (escaping would rewrite the source text):
//   - "<" and ">": raw HTML, autolinks;
//   - "&": entity and character references, which CommonMark decodes in link destinations ("javascript&colon;");
//   - a backtick: code spans and fences;
//   - "](": a link or image destination (also "] (" after whitespace);
//   - "//": a protocol-relative or absolute URL ("//host/x", "https://host/x");
//   - "www.": a GFM extended autolink;
//   - javascript:, vbscript: and data: schemes, with optional whitespace before the colon.
var oaDescriptionMarkupRE = regexp.MustCompile(`(?i)[<>&\x60]|\]\s*\(|//|\bwww\.|\b(?:javascript|vbscript|data)\s*:`)

func oaSelector(s string) bool {
	if s == "default" {
		return true
	}
	if len(s) != 3 || s[0] < '1' || s[0] > '5' {
		return false
	}
	return s[1:] == "XX" || (s[1] >= '0' && s[1] <= '9' && s[2] >= '0' && s[2] <= '9')
}

// content normalizes media types (parameters stripped, lower-cased). Wildcards
// cannot be keyed and are omitted; two keys normalizing to the same type are
// ambiguous and both dropped.
func (n *oaNormalizer) content(raw any, base APIParameterIdentity) []OfflineOpenAPIBody {
	out := []OfflineOpenAPIBody{}
	if raw == nil {
		return out
	}
	cm, ok := raw.(map[string]any)
	if !ok {
		n.omit("content_invalid")
		return out
	}
	keys := make([]string, 0, len(cm))
	for k := range cm {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	byType := map[string][]string{}
	for _, k := range keys {
		if !apiSafeText(k, 256) {
			n.omit("media_type_invalid")
			continue
		}
		mt, params, err := mime.ParseMediaType(k)
		if err != nil || strings.Count(mt, "/") != 1 || strings.HasPrefix(mt, "/") || strings.HasSuffix(mt, "/") {
			n.omit("media_type_invalid")
			continue
		}
		if strings.Contains(mt, "*") {
			n.omit("media_type_wildcard")
			continue
		}
		if len(params) > 0 {
			n.omit("media_type_params_dropped")
		}
		byType[mt] = append(byType[mt], k)
	}
	types := make([]string, 0, len(byType))
	for mt := range byType {
		types = append(types, mt)
	}
	sort.Strings(types)
	for _, mt := range types {
		if len(byType[mt]) > 1 {
			n.omit("media_type_duplicate")
			continue
		}
		body := OfflineOpenAPIBody{MediaType: mt, Nodes: []OfflineOpenAPISchemaNode{}}
		entry, _ := cm[byType[mt][0]].(map[string]any)
		schema, has := entry["schema"]
		if !has {
			n.omit("schema_missing")
			out = append(out, body)
			continue
		}
		body.SchemaDeclared = true
		ident := base
		ident.Location, ident.MediaType = "body", mt
		o := &oaSchemaOut{nodes: &body.Nodes, descend: true, key: func(p []APIPathSegment) (string, error) {
			id := ident
			id.BodyPath = p
			return APIParameterKey(id)
		}}
		n.walk(o, schema, []APIPathSegment{}, false, nil)
		out = append(out, body)
	}
	return out
}

var oaComponentName = func(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// deref follows local component references only. A failure reason is
// recorded once in the coverage omissions and returned to the caller.
func (n *oaNormalizer) deref(m map[string]any, kind string, stack []string) (map[string]any, []string, string) {
	for {
		raw, has := m["$ref"]
		if !has {
			return m, stack, ""
		}
		fail := func(code string) (map[string]any, []string, string) {
			if code == "ref_limit" || code == "ref_depth_limit" {
				n.limit(code)
			} else {
				n.omit(code)
			}
			return nil, stack, code
		}
		ref, ok := raw.(string)
		if !ok {
			return fail("ref_unsupported")
		}
		if !strings.HasPrefix(ref, "#") {
			return fail("ref_external") // URLs, files and relative documents are never fetched
		}
		prefix := "#/components/" + kind + "/"
		name := strings.TrimPrefix(ref, prefix)
		if !strings.HasPrefix(ref, prefix) || !oaComponentName(name) {
			return fail("ref_unsupported")
		}
		n.refs++
		if n.refs > n.lim.MaxRefs {
			return fail("ref_limit")
		}
		if len(stack) >= n.lim.MaxRefDepth {
			return fail("ref_depth_limit")
		}
		key := kind + "/" + name
		for _, s := range stack {
			if s == key {
				return fail("ref_cycle")
			}
		}
		target, ok := n.components[kind][name].(map[string]any)
		if !ok {
			return fail("ref_missing")
		}
		stack = append(append([]string{}, stack...), key)
		m = target
	}
}

type oaSchemaOut struct {
	nodes   *[]OfflineOpenAPISchemaNode
	key     func([]APIPathSegment) (string, error) // nil: no identity
	descend bool
}

var (
	oaValidTypes   = map[string]bool{"array": true, "boolean": true, "integer": true, "null": true, "number": true, "object": true, "string": true}
	oaComposition  = []string{"allOf", "anyOf", "else", "if", "not", "oneOf", "then"}
	oaUnsupported3 = []string{"$dynamicRef", "contains", "dependentSchemas", "patternProperties", "prefixItems", "propertyNames", "unevaluatedItems", "unevaluatedProperties"}
)

// walk records a typed schema node and, when descending, its declared
// properties and array item. Compositions and unsupported keywords are never
// flattened: they only lower the node status.
func (n *oaNormalizer) walk(o *oaSchemaOut, v any, path []APIPathSegment, required bool, stack []string) {
	if n.nodes >= n.lim.MaxSchemaNodes {
		n.limit("schema_node_limit")
		return
	}
	if !n.charge(1) {
		return
	}
	id := ""
	if o.key != nil {
		var err error
		if id, err = o.key(path); err != nil {
			n.omit("schema_path_unkeyable")
			return
		}
	}
	n.nodes++
	idx := len(*o.nodes)
	*o.nodes = append(*o.nodes, OfflineOpenAPISchemaNode{})
	node := OfflineOpenAPISchemaNode{ID: id, Path: append([]APIPathSegment{}, path...), Required: required,
		Types: []string{}, Reasons: []string{}, Status: OfflineOpenAPIComplete}
	reasons := map[string]bool{} // value: counted by the node (not by deref)
	finish := func(status string) {
		if status != "" {
			node.Status = status
		} else if len(reasons) > 0 {
			node.Status = OfflineOpenAPIPartial
		}
		for r, count := range reasons {
			node.Reasons = append(node.Reasons, r)
			if count {
				n.omit(r)
			}
		}
		sort.Strings(node.Reasons)
		(*o.nodes)[idx] = node
	}
	m, ok := v.(map[string]any)
	if !ok {
		reasons["schema_not_object"] = true
		finish(OfflineOpenAPIUnknown)
		return
	}
	if _, has := m["$ref"]; has {
		for k := range m {
			if k != "$ref" && k != "description" && k != "summary" && !strings.HasPrefix(k, "x-") {
				reasons["ref_siblings_ignored"] = true
				break
			}
		}
		var fail string
		m, stack, fail = n.deref(m, "schemas", stack)
		if fail != "" {
			reasons = map[string]bool{fail: false}
			finish(OfflineOpenAPIUnknown)
			return
		}
	}
	node.Types, node.Nullable = n.schemaTypes(m, reasons)
	node.Format, node.Constraints = oaSchemaAnnotations(m, reasons, n.v31)
	composed := false
	for _, k := range oaComposition {
		if _, has := m[k]; has {
			reasons["composition_"+k] = true
			composed = true
		}
	}
	for _, k := range oaUnsupported3 {
		if _, has := m[k]; has {
			reasons["unsupported_keyword"] = true
		}
	}
	props, hasProps := m["properties"].(map[string]any)
	items, hasItems := m["items"]
	if _, ap := m["additionalProperties"].(map[string]any); ap {
		reasons["additional_properties_schema"] = true
	}
	status := ""
	if len(node.Types) == 0 {
		switch {
		case hasProps || hasItems:
			reasons["type_not_declared"] = true
		case composed:
			status = OfflineOpenAPIUnknown
		default:
			reasons["type_not_declared"] = true
			status = OfflineOpenAPIUnknown
		}
	}
	if (hasProps || hasItems) && !o.descend {
		reasons["nested_not_recorded"] = true
	}
	if o.descend && (hasProps || hasItems) && len(path) >= oaMaxPathSegments {
		reasons["depth_limit"] = true
		hasProps, hasItems = false, false
	}
	if !o.descend {
		hasProps, hasItems = false, false
	}
	if hasProps {
		req := map[string]bool{}
		if rl, has := m["required"]; has {
			list, ok := rl.([]any)
			if ok && !n.charge(len(list)) {
				list = nil
			}
			if !ok {
				reasons["required_invalid"] = true
			}
			for _, e := range list {
				if s, ok := e.(string); ok {
					req[s] = true
				} else {
					reasons["required_invalid"] = true
				}
			}
		}
		names := make([]string, 0, len(props))
		for name := range props {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if !n.charge(1) {
				break
			}
			if !apiSafeText(name, 256) || !n.pol.ApproveName(append([]APIPathSegment{}, path...), name) {
				n.redacted = true
				n.omit("name_unapproved")
				reasons["properties_redacted"] = false
				continue
			}
			child := append(append([]APIPathSegment{}, path...), APIPathSegment{Kind: "property", Name: name})
			n.walk(o, props[name], child, req[name], stack)
		}
	}
	if hasItems {
		if _, ok := items.(map[string]any); ok {
			n.walk(o, items, append(append([]APIPathSegment{}, path...), APIPathSegment{Kind: "array_item"}), false, stack)
		} else {
			reasons["items_unsupported"] = true
		}
	}
	finish(status)
}

// schemaTypes returns only whitelisted declared types. 3.0 uses a scalar type
// plus nullable; 3.1 additionally allows a type array that may contain "null".
func (n *oaNormalizer) schemaTypes(m map[string]any, reasons map[string]bool) ([]string, bool) {
	var declared []string
	switch t := m["type"].(type) {
	case nil:
		if _, has := m["type"]; has {
			reasons["type_unsupported"] = true
		}
	case string:
		declared = []string{t}
	case []any:
		if !n.v31 {
			reasons["type_unsupported"] = true
			break
		}
		for _, e := range t {
			s, ok := e.(string)
			if !ok {
				reasons["type_unsupported"] = true
				continue
			}
			declared = append(declared, s)
		}
	default:
		reasons["type_unsupported"] = true
	}
	nullable := false
	if !n.v31 {
		nullable, _ = m["nullable"].(bool)
	}
	seen := map[string]bool{}
	types := []string{}
	for _, t := range declared {
		switch {
		case !oaValidTypes[t]:
			reasons["type_unsupported"] = true
		case t == "null":
			nullable = true
		case !seen[t]:
			seen[t] = true
			types = append(types, t)
		}
	}
	sort.Strings(types)
	if len(types) == 0 && nullable && len(declared) > 0 {
		types = []string{"null"}
	}
	return types, nullable
}

// oaFlagKeywords maps a schema keyword to the claim model's presence flag. A
// boolean keyword documents its flag only when it is true; a value keyword
// (pattern, enum, default) documents only that the document declares one.
var oaFlagKeywords = []struct {
	key, flag string
	boolean   bool
}{
	{"default", "has_default", false}, {"deprecated", "deprecated", true}, {"enum", "has_enum", false},
	{"pattern", "has_pattern", false}, {"readOnly", "read_only", true}, {"uniqueItems", "unique_items", true},
	{"writeOnly", "write_only", true},
}

// oaBoundKeywords maps a numeric schema keyword to the claim model's bound
// constraint name; the JSON Schema range of each (apiSchemaBoundFloor) is the
// claim model's.
var oaBoundKeywords = []struct{ key, name string }{
	{"maxItems", "max_items"}, {"maxLength", "max_length"}, {"maxProperties", "max_properties"},
	{"maximum", "maximum"}, {"minItems", "min_items"}, {"minLength", "min_length"},
	{"minProperties", "min_properties"}, {"minimum", "minimum"}, {"multipleOf", "multiple_of"},
}

// oaBound returns the claim spelling "name=N" of a declared bound, or false
// when the value is not an integer literal the claim model accepts (a
// fraction, an exponent, more than 9 digits, a value outside the keyword's
// range such as a negative length or a multipleOf of 0).
func oaBound(name string, raw any) (string, bool) {
	num, ok := raw.(json.Number)
	if !ok {
		return "", false
	}
	v, err := strconv.ParseInt(num.String(), 10, 64)
	if err != nil {
		return "", false
	}
	c := name + "=" + strconv.FormatInt(v, 10)
	return c, validAPISchemaConstraint(c)
}

// oaSchemaAnnotations returns the allowlisted declared format and the sorted
// constraint claims (presence flags and integer bounds) of a schema object.
// Of a pattern, enum or default only its presence is read. A format outside the
// allowlist is simply not carried, while a keyword of the wrong kind (a
// non-string format or pattern, a non-array enum, a non-boolean flag, a bound
// that is not an integer in the claim model's range) is malformed and makes
// the node partial ("format_invalid", "constraint_invalid"), so the node
// carries no claim at all. exclusiveMinimum/exclusiveMaximum are numbers in
// 3.1 and booleans qualifying minimum/maximum in 3.0; both are spelled as the
// 3.1 bound (exclusive_minimum=N).
func oaSchemaAnnotations(m map[string]any, reasons map[string]bool, v31 bool) (string, []string) {
	format := ""
	if raw, has := m["format"]; has {
		f, ok := raw.(string)
		switch {
		case !ok:
			reasons["format_invalid"] = true
		case apiSchemaFormats[f]:
			format = f
		}
	}
	var flags []string
	for _, k := range oaFlagKeywords {
		raw, has := m[k.key]
		if !has {
			continue
		}
		ok, set := true, true
		switch {
		case k.boolean:
			set, ok = raw.(bool)
		case k.key == "pattern":
			_, ok = raw.(string)
		case k.key == "enum":
			_, ok = raw.([]any)
		}
		if !ok {
			reasons["constraint_invalid"] = true
			continue
		}
		if set && validAPISchemaConstraint(k.flag) {
			flags = append(flags, k.flag)
		}
	}
	bounds := map[string]string{} // keyword -> claim
	for _, k := range oaBoundKeywords {
		raw, has := m[k.key]
		if !has {
			continue
		}
		c, ok := oaBound(k.name, raw)
		if !ok {
			reasons["constraint_invalid"] = true
			continue
		}
		bounds[k.key] = c
	}
	for _, ex := range []struct{ key, base, name string }{{"exclusiveMinimum", "minimum", "exclusive_minimum"}, {"exclusiveMaximum", "maximum", "exclusive_maximum"}} {
		raw, has := m[ex.key]
		if !has {
			continue
		}
		if v31 {
			c, ok := oaBound(ex.name, raw)
			if !ok {
				reasons["constraint_invalid"] = true
				continue
			}
			bounds[ex.key] = c
			continue
		}
		on, ok := raw.(bool)
		if !ok {
			reasons["constraint_invalid"] = true
			continue
		}
		if base, has := bounds[ex.base]; on && has {
			delete(bounds, ex.base)
			bounds[ex.key] = ex.name + "=" + strings.TrimPrefix(base, ex.base+"=")
		}
	}
	for _, c := range bounds {
		flags = append(flags, c)
	}
	sort.Strings(flags)
	return format, flags
}

// security classifies the documented security requirement of one operation:
// its own "security" when declared, otherwise the root one, otherwise none at
// all (nil: no statement, never "none"). Every failure is counted once as an
// omission of the operation, so the operation is partial too.
func (n *oaNormalizer) security(opm map[string]any) *OfflineOpenAPIAuth {
	raw, has := opm["security"]
	if !has {
		if !n.hasRootSecurity {
			return nil
		}
		raw = n.rootSecurity
	}
	fail := func(code string) *OfflineOpenAPIAuth {
		n.omit(code)
		return &OfflineOpenAPIAuth{Status: OfflineOpenAPIPartial, Reasons: []string{code}}
	}
	list, ok := raw.([]any)
	if !ok {
		return fail("security_invalid")
	}
	if len(list) > oaMaxSecurityAlternatives {
		return fail("security_alternatives_limit")
	}
	tokens := map[string]bool{}
	if len(list) == 0 {
		tokens[APIAuthNone] = true
	}
	for _, el := range list {
		req, ok := el.(map[string]any)
		switch {
		case !ok:
			return fail("security_invalid")
		case len(req) == 0:
			tokens[APIAuthNone] = true // the anonymous alternative
			continue
		case len(req) > 1:
			// All of these schemes are required at once: one token cannot say that, and two would say "any of".
			return fail("security_combined_schemes")
		}
		for name, scopes := range req {
			if _, ok := scopes.([]any); !ok {
				return fail("security_invalid")
			}
			tok, code := n.schemeToken(name)
			if code != "" {
				return fail(code)
			}
			tokens[tok] = true
		}
	}
	return &OfflineOpenAPIAuth{Status: OfflineOpenAPIComplete, Reasons: []string{}, Tokens: apiSchemaSortedSet(tokens)}
}

// schemeToken classifies the security scheme the requirement names. It reads
// only "type", "in" (apiKey) and "scheme" (http); it returns a token of the
// closed set, or the omission code of the failure.
func (n *oaNormalizer) schemeToken(name string) (string, string) {
	sch, ok := n.schemes[name].(map[string]any)
	if !ok {
		return "", "security_scheme_undefined"
	}
	if _, ref := sch["$ref"]; ref {
		return "", "security_scheme_ref_unsupported"
	}
	typ, _ := sch["type"].(string)
	switch typ {
	case "apiKey":
		switch in, _ := sch["in"].(string); in {
		case "header":
			return APIAuthAPIKeyHeader, ""
		case "query":
			return APIAuthAPIKeyQuery, ""
		case "cookie":
			return APIAuthAPIKeyCookie, ""
		}
		return "", "security_scheme_invalid"
	case "http":
		s, ok := sch["scheme"].(string)
		if !ok || len(s) > 64 || !apiToken(s) {
			return "", "security_scheme_invalid"
		}
		switch strings.ToLower(s) {
		case "basic":
			return APIAuthHTTPBasic, ""
		case "bearer":
			return APIAuthHTTPBearer, ""
		}
		return APIAuthHTTPOther, ""
	case "oauth2":
		return APIAuthOAuth2, ""
	case "openIdConnect":
		return APIAuthOpenIDConnect, ""
	case "mutualTLS":
		if n.v31 {
			return APIAuthMutualTLS, ""
		}
	}
	return "", "security_scheme_unsupported"
}
