package asm

import (
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
)

// APIProjectionOmission describes a loss from the OpenAPI representation;
// the corresponding record remains in the canonical graph.
type APIProjectionOmission struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
	// Status is the response status selector of an omission of one declared response (#324), absent otherwise.
	Status string `json:"status,omitempty"`
}

type APIOpenAPIProjection struct {
	Document  []byte
	Omissions []APIProjectionOmission
}

// apiOpenAPIPath returns a path relative to the evidenced application base.
// A relative path (see BuildAPIOpenAPI31WithClaims) is used as it is; an
// absolute one has the base stripped. An exact base-path operation cannot be
// represented without changing its trailing slash, and a base path that ends
// in a slash would double it when a path is appended, so both are
// intentionally omitted rather than rewritten.
func apiOpenAPIPath(origin APIOrigin, op APIOperationIdentity, relative bool) (string, []string, string, bool) {
	p := op.SafePath
	if origin.BasePath != "/" {
		if strings.HasSuffix(origin.BasePath, "/") {
			return "", nil, "", false
		}
		if !relative {
			if !strings.HasPrefix(p, origin.BasePath+"/") {
				return "", nil, "", false
			}
			p = p[len(origin.BasePath):]
		}
	}
	if !apiSafePath(p) {
		return "", nil, "", false
	}
	var shape strings.Builder
	var variables []string
	seen := map[string]bool{}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '{' {
			if op.Kind != APIDeclaredTemplate {
				return "", nil, "", false
			}
			j := strings.IndexByte(p[i+1:], '}')
			if j < 0 {
				return "", nil, "", false
			}
			j += i + 1
			name := p[i+1 : j]
			if !apiOpaqueID(name) || seen[name] {
				return "", nil, "", false
			}
			seen[name] = true
			variables = append(variables, name)
			shape.WriteString("{}")
			i = j
			continue
		}
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/-._~!$&'()*+,;=:@%", rune(c))) {
			return "", nil, "", false
		}
		shape.WriteByte(c)
	}
	return p, variables, shape.String(), true
}

func apiOpenAPIMethod(m string) (string, bool) {
	switch m {
	case "GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE":
		return strings.ToLower(m), true
	default:
		return "", false
	}
}

type apiOpenAPICandidate struct {
	node   APIGraphNode
	path   string
	method string
	shape  string
	vars   []string
}

// BuildAPIOpenAPI31 is a conservative projection of the current identity
// graph, for exactly one authorized origin. It has no network or renderer.
// It emits unknown schemas, not guessed types, and lists unsupported or
// conflicting records. The canonical graph retains the entire known structure.
// The caller must enforce evidence ACL and sanitization before invoking it.
func BuildAPIOpenAPI31(in APIProjectionInput, originID string) (APIOpenAPIProjection, error) {
	return BuildAPIOpenAPI31WithClaims(in, originID, nil)
}

// BuildAPIOpenAPI31WithClaims is BuildAPIOpenAPI31 with the aggregated schema
// claims of the parameters (AggregateAPISchemaClaims, at most one field per
// parameter). Only DOCUMENTED claims are normative (#324): a documented type
// slot without conflict becomes the schema "type" (a 3.1 type array with
// "null" when the nullable flag is documented without conflict), and a
// documented "required" sets "required" on a parameter, a response header and
// the request body (when every request body media type is required).
// Observed types never become "type": they are listed in the schema extension
// x-artex-observed-types. Nested body records are inlined under their root
// body schema (apiOpenAPINested). A field of a parameter outside the input is
// ignored.
func BuildAPIOpenAPI31WithClaims(in APIProjectionInput, originID string, fields []APISchemaField) (APIOpenAPIProjection, error) {
	return BuildAPIOpenAPI31WithAuth(in, originID, fields, nil)
}

// APIOperationAuth is the documented authentication of one operation for the
// OpenAPI projection (#442): the tokens of the closed set its documenting
// sources agree on, or Conflict when they state different sets.
type APIOperationAuth struct {
	Tokens   []string
	Conflict bool
}

// apiAuthSchemeName is the synthetic security scheme name of a token. The
// document's own scheme names are never stored, so they cannot be restored.
func apiAuthSchemeName(tok string) string {
	return "artex_" + strings.ToLower(strings.ReplaceAll(tok, "-", "_"))
}

// apiAuthSchemeObject is the synthetic security scheme of a token. A field
// OpenAPI requires but the claim never stores (the apiKey parameter name, the
// scheme of http-other, the OAuth2 flows, the OpenID Connect URL) is a fixed
// placeholder named by an x-artex-*-not-stored marker; re-normalizing the
// object gives the same token.
func apiAuthSchemeObject(tok string) map[string]any {
	m := map[string]any{"x-artex-synthetic": true}
	switch tok {
	case APIAuthAPIKeyHeader, APIAuthAPIKeyQuery, APIAuthAPIKeyCookie:
		m["type"], m["in"] = "apiKey", strings.TrimPrefix(tok, "apiKey-")
		m["name"], m["x-artex-name-not-stored"] = "artex-name-not-stored", true
	case APIAuthHTTPBasic, APIAuthHTTPBearer:
		m["type"], m["scheme"] = "http", strings.TrimPrefix(tok, "http-")
	case APIAuthHTTPOther:
		m["type"], m["scheme"], m["x-artex-scheme-not-stored"] = "http", "artex-other", true
	case APIAuthOAuth2:
		m["type"], m["flows"], m["x-artex-flows-not-stored"] = "oauth2", map[string]any{}, true
	case APIAuthOpenIDConnect:
		m["type"], m["openIdConnectUrl"], m["x-artex-url-not-stored"] = "openIdConnect", "https://artex.invalid/openid-connect-url-not-stored", true
	case APIAuthMutualTLS:
		m["type"] = "mutualTLS"
	default:
		return nil
	}
	return m
}

// BuildAPIOpenAPI31WithAuth is BuildAPIOpenAPI31WithClaims with the documented
// authentication of the operations (by operation id, #442). An operation with
// agreed tokens gets an operation-level "security" with one alternative per
// token ("none" is the anonymous alternative {}, and "none" alone is an empty
// list) under synthetic scheme names, declared in components.securitySchemes;
// x-artex-authentication is "documented". Conflicting sources give no
// "security" and x-artex-authentication "conflict"; an operation without an
// entry stays "unknown". A root "security" is never emitted, so an operation
// without claims inherits nothing. An entry with a token outside the closed set
// is refused.
func BuildAPIOpenAPI31WithAuth(in APIProjectionInput, originID string, fields []APISchemaField, auth map[string]APIOperationAuth) (APIOpenAPIProjection, error) {
	return buildAPIOpenAPI31(in, originID, fields, auth, apiOpenAPIDefaultNestedBounds())
}

// BuildAPIOpenAPI31WithResponses is BuildAPIOpenAPI31WithAuth with the declared responses of the documented operations
// (#324, by operation id; see apiOpenAPIApplyDeclared). An operation without an entry gets no declared response.
func BuildAPIOpenAPI31WithResponses(in APIProjectionInput, originID string, fields []APISchemaField, auth map[string]APIOperationAuth,
	declared map[string]APIDeclaredResponses) (APIOpenAPIProjection, error) {
	return buildAPIOpenAPI31Declared(in, originID, fields, auth, declared, apiOpenAPIDefaultNestedBounds())
}

func buildAPIOpenAPI31(in APIProjectionInput, originID string, fields []APISchemaField, auth map[string]APIOperationAuth, bounds apiOpenAPINestedBounds) (APIOpenAPIProjection, error) {
	return buildAPIOpenAPI31Declared(in, originID, fields, auth, nil, bounds)
}

func buildAPIOpenAPI31Declared(in APIProjectionInput, originID string, fields []APISchemaField, auth map[string]APIOperationAuth,
	declared map[string]APIDeclaredResponses, bounds apiOpenAPINestedBounds) (APIOpenAPIProjection, error) {
	for _, d := range declared {
		if !apiValidDeclaredResponses(d) {
			return APIOpenAPIProjection{}, apiProjectionError()
		}
	}
	for _, a := range auth {
		if !a.Conflict && len(a.Tokens) == 0 {
			return APIOpenAPIProjection{}, apiProjectionError()
		}
		for _, tok := range a.Tokens {
			if !ValidAPIAuthToken(tok) {
				return APIOpenAPIProjection{}, apiProjectionError()
			}
		}
	}
	g, err := BuildAPIInventoryGraph(in, "")
	if err != nil {
		return APIOpenAPIProjection{}, err
	}
	claims := make(map[string]*APISchemaField, len(fields))
	for i := range fields {
		if _, dup := claims[fields[i].ParameterID]; dup {
			return APIOpenAPIProjection{}, apiProjectionError()
		}
		claims[fields[i].ParameterID] = &fields[i]
	}
	var origin *APIOrigin
	origins := map[string]*APIOrigin{}
	params := map[string][]APIGraphNode{}
	for _, n := range g.Nodes {
		if n.Kind == "origin" {
			origins[n.ID] = n.Origin
		}
		if n.Kind == "origin" && n.ID == originID {
			origin = n.Origin
		}
		if n.Kind == "parameter" {
			params[n.Parameter.Identity.OperationID] = append(params[n.Parameter.Identity.OperationID], n)
		}
	}
	if origin == nil {
		return APIOpenAPIProjection{}, errors.New("unknown API origin")
	}
	omissions := []APIProjectionOmission{}
	omit := func(id, reason string) { omissions = append(omissions, APIProjectionOmission{ID: id, Reason: reason}) }
	candidates := []apiOpenAPICandidate{}
	pathMethods := map[string]int{}
	shapePaths := map[string]map[string]bool{}
	for _, n := range g.Nodes {
		if n.Kind != "operation" || n.Operation.originOf() != originID {
			continue
		}
		op := n.Operation.Identity
		method, ok := apiOpenAPIMethod(op.Method)
		if !ok {
			omit(n.ID, "unsupported_or_unknown_method")
			continue
		}
		// The frame of a path (#431). An observed safe path is the absolute request path. A declared template whose
		// service is keyed by an origin (the offline import's shape: the importer keeps the document's path keys and
		// ignores its servers) is relative to the base path of that origin, so it is kept as it is; served by an origin
		// with another base path, its absolute path is not known. Any other declared template is absolute.
		relative := false
		if decl, keyed := origins[op.ServiceID]; keyed && op.Kind == APIDeclaredTemplate {
			if decl.BasePath != origin.BasePath {
				omit(n.ID, "conflicting_base_path")
				continue
			}
			relative = true
		}
		path, vars, shape, ok := apiOpenAPIPath(*origin, op, relative)
		if !ok {
			omit(n.ID, "unrepresentable_path_or_base")
			continue
		}
		candidates = append(candidates, apiOpenAPICandidate{node: n, path: path, method: method, shape: shape, vars: vars})
		pathMethods[path+"\x00"+method]++
		if shapePaths[shape] == nil {
			shapePaths[shape] = map[string]bool{}
		}
		shapePaths[shape][path] = true
	}
	paths := map[string]any{}
	schemes := map[string]any{}
	nested := &apiOpenAPINested{claims: claims, bounds: bounds, omit: omit}
	for _, c := range candidates {
		id := c.node.ID
		if pathMethods[c.path+"\x00"+c.method] != 1 || len(shapePaths[c.shape]) > 1 {
			omit(id, "conflicting_operation_or_template")
			continue
		}
		knownPath := map[string]bool{}
		for _, n := range params[id] {
			p := n.Parameter.Identity
			if p.Direction == "request" && p.Location == "path" {
				knownPath[p.Name] = true
			}
		}
		valid := len(knownPath) == len(c.vars)
		for _, v := range c.vars {
			valid = valid && knownPath[v]
		}
		if !valid {
			omit(id, "path_parameter_mismatch")
			continue
		}
		operation := map[string]any{"operationId": "artex_" + id, "x-artex-id": id,
			"x-artex-source": c.node.Operation.SourceID, "x-artex-source-kind": APISourceProvenance(c.node.Operation.SourceID),
			"x-artex-evidence":       c.node.Operation.EvidenceID,
			"x-artex-identity-kind":  c.node.Operation.Identity.Kind,
			"x-artex-authentication": "unknown"}
		if a, ok := auth[id]; ok && a.Conflict {
			operation["x-artex-authentication"] = "conflict"
		} else if ok {
			operation["x-artex-authentication"] = "documented"
			security := []any{}
			if len(a.Tokens) != 1 || a.Tokens[0] != APIAuthNone {
				for _, tok := range apiSchemaSortedSet(apiStringSet(a.Tokens)) {
					if tok == APIAuthNone {
						security = append(security, map[string]any{})
						continue
					}
					name := apiAuthSchemeName(tok)
					schemes[name] = apiAuthSchemeObject(tok)
					security = append(security, map[string]any{name: []any{}})
				}
			}
			operation["security"] = security
		}
		parameters := []any{}
		requestContent := map[string]any{}
		var requestRequired []string
		responses := map[string]any{}
		bodies := map[apiOpenAPIBodyKey]*apiOpenAPIBodyNode{}
		for _, n := range params[id] {
			p := n.Parameter.Identity
			provenance := apiOpenAPIProvenance(n)
			if p.Direction == "request" && p.Location != "body" {
				if p.Location == "header" {
					switch strings.ToLower(p.Name) {
					case "accept", "content-type", "authorization":
						omit(n.ID, "reserved_openapi_request_header")
						continue
					}
				}
				provenance["name"] = p.Name
				provenance["in"] = p.Location
				provenance["schema"] = apiOpenAPISchema(claims[n.ID])
				req := apiOpenAPIRequiredness(claims[n.ID])
				provenance["x-artex-requiredness"] = req
				if p.Location == "path" || req == APISchemaRequired {
					provenance["required"] = true
				}
				parameters = append(parameters, provenance)
				continue
			}
			if p.Direction == "response" && (p.ResponseSelector == "" || p.ResponseSelector == "unknown") {
				omit(n.ID, "unknown_response_selector")
				continue
			}
			if p.Location == "body" {
				// Every body record joins the tree of its media type; the trees are rendered below, in sorted order.
				k := apiOpenAPIBodyKey{direction: p.Direction, selector: p.ResponseSelector, media: p.MediaType}
				if bodies[k] == nil {
					bodies[k] = &apiOpenAPIBodyNode{}
				}
				bodies[k].insert(p.BodyPath, n)
			} else if p.Direction == "response" && p.Location == "header" {
				if strings.EqualFold(p.Name, "content-type") {
					omit(n.ID, "reserved_openapi_response_header")
					continue
				}
				r := apiOpenAPIResponse(responses, p.ResponseSelector)
				headers, ok := r["headers"].(map[string]any)
				if !ok {
					headers = map[string]any{}
					r["headers"] = headers
				}
				provenance["schema"] = apiOpenAPISchema(claims[n.ID])
				req := apiOpenAPIRequiredness(claims[n.ID])
				provenance["x-artex-requiredness"] = req
				if req == APISchemaRequired {
					provenance["required"] = true
				}
				headers[strings.ToLower(p.Name)] = provenance
			}
		}
		for _, k := range apiOpenAPISortedBodyKeys(bodies) {
			root := bodies[k]
			entry := map[string]any{"x-artex-placeholder": true}
			req := APISchemaRequirednessNone
			if root.param != nil {
				entry = apiOpenAPIProvenance(*root.param)
				req = apiOpenAPIRequiredness(claims[root.param.ID])
			}
			entry["schema"] = nested.schema(root, 0)
			if k.direction == "request" {
				requestContent[k.media] = entry
				requestRequired = append(requestRequired, req)
				continue
			}
			r := apiOpenAPIResponse(responses, k.selector)
			content, ok := r["content"].(map[string]any)
			if !ok {
				content = map[string]any{}
				r["content"] = content
			}
			content[k.media] = entry
		}
		if len(parameters) > 0 {
			operation["parameters"] = parameters
		}
		if len(requestContent) > 0 {
			body := map[string]any{"content": requestContent, "x-artex-requiredness": "unknown"}
			// The request body is required only when the document declares it for every media type it lists.
			all := true
			for _, r := range requestRequired {
				all = all && r == APISchemaRequired
			}
			if all {
				body["required"] = true
				body["x-artex-requiredness"] = APISchemaRequired
			}
			operation["requestBody"] = body
		}
		if d, ok := declared[id]; ok {
			bodySelectors := map[string]bool{}
			for k := range bodies {
				if k.direction == "response" {
					bodySelectors[k.selector] = true
				}
			}
			apiOpenAPIApplyDeclared(operation, responses, d, bodySelectors, func(status, reason string) {
				omissions = append(omissions, APIProjectionOmission{ID: id, Reason: reason, Status: status})
			})
		}
		if len(responses) == 0 {
			responses["default"] = map[string]any{"description": "Response metadata not known", "x-artex-placeholder": true}
		}
		operation["responses"] = responses
		pathItem, ok := paths[c.path].(map[string]any)
		if !ok {
			pathItem = map[string]any{}
			paths[c.path] = pathItem
		}
		pathItem[c.method] = operation
	}
	sort.Slice(omissions, func(i, j int) bool {
		if omissions[i].ID != omissions[j].ID {
			return omissions[i].ID < omissions[j].ID
		}
		if omissions[i].Reason != omissions[j].Reason {
			return omissions[i].Reason < omissions[j].Reason
		}
		return omissions[i].Status < omissions[j].Status
	})
	// Server URL has exactly one application base. Remove only the root slash
	// to avoid a doubled slash when paths are appended.
	serverURL := origin.URL
	if origin.BasePath == "/" {
		serverURL = strings.TrimSuffix(serverURL, "/")
	}
	doc := map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]any{"title": "ARTEX reconstructed API inventory", "version": "inventory-1"},
		"servers": []any{map[string]any{"url": serverURL, "x-artex-origin-id": origin.ID}},
		"paths":   paths,
		"x-artex-inventory": map[string]any{"reconstructed": true, "partial": true,
			"origin_id": origin.ID, "omissions": omissions, "schema_projection": "identity_and_documented_claims",
			"limitation": "Known identities; type, format, required, the integer bounds and the boolean keywords deprecated, readOnly, writeOnly and uniqueItems come only from documented schema claims (the latest revision of each specification source); a declared pattern, enum or default is named in x-artex-documented-constraints without its value; observed types only from x-artex-observed-types, never as type; operation security comes only from documented auth claims, under synthetic scheme names with no scopes, parameter names or URLs (x-artex-authentication is unknown without a claim); nested body schemas are inlined from the stored body paths as properties and items (no $ref), with no type, format or requiredness beyond the documented claims of each nested record; a nested property is in its parent's required list only when documented as required; a nested schema without a documented type, or standing for a record that is not stored, is an x-artex-placeholder; a nested record without a documented type, under a record that is not stored, or cut by the depth or node bound, is listed in omissions; declared responses (status, whether content is declared, description) come only from the latest revision of each specification source: a retained description is the source's own text, inert and untrusted (x-artex-description documented), a withheld or conflicting one is never invented and its response is listed in omissions with its status, and x-artex-declared-responses is unknown for a documented operation whose revision predates stored declarations."},
	}
	if len(schemes) > 0 {
		doc["components"] = map[string]any{"securitySchemes": schemes}
	}
	data, err := json.Marshal(doc)
	if err != nil || len(data) > apiProjectionMaxBytes {
		return APIOpenAPIProjection{}, apiProjectionError()
	}
	return APIOpenAPIProjection{Document: data, Omissions: omissions}, nil
}

func apiOpenAPIResponse(responses map[string]any, selector string) map[string]any {
	r, ok := responses[selector].(map[string]any)
	if !ok {
		r = map[string]any{"description": "Response metadata in inventory"}
		responses[selector] = r
	}
	return r
}

// apiOpenAPIDocumentedValues returns the values of the documented slot
// kind/name when it is stated without conflict, otherwise nil.
func apiOpenAPIDocumentedValues(f *APISchemaField, kind, name string) []string {
	if f == nil {
		return nil
	}
	for _, slot := range f.Documented {
		if slot.Kind != kind || slot.Name != name || slot.Conflict || len(slot.Sources) == 0 {
			continue
		}
		out := make([]string, 0, len(slot.Sources[0].Values))
		for _, v := range slot.Sources[0].Values {
			out = append(out, v.Value)
		}
		return out
	}
	return nil
}

// apiOpenAPISchema is the schema object of one parameter: "type" from the
// documented type slot without conflict only, "format" from a documented format
// slot without conflict holding one value, the boolean keywords of documented
// presence flags, the numeric keywords of documented integer bounds, x-artex-observed-types for the observed union, and explicit
// conflict markers. Nothing is guessed: no field means an empty (unknown)
// schema.
func apiOpenAPISchema(f *APISchemaField) map[string]any {
	s := map[string]any{}
	if f == nil {
		return s
	}
	types := apiOpenAPIDocumentedValues(f, APISchemaKindType, "")
	if len(types) > 0 {
		nullable := false
		for _, v := range apiOpenAPIDocumentedValues(f, APISchemaKindConstraint, "nullable") {
			nullable = nullable || v == "nullable"
		}
		set := map[string]bool{}
		for _, t := range types {
			set[t] = true
		}
		if nullable {
			set["null"] = true
		}
		sorted := apiSchemaSortedSet(set)
		if len(sorted) == 1 {
			s["type"] = sorted[0]
		} else {
			s["type"] = sorted
		}
	}
	if formats := apiOpenAPIDocumentedValues(f, APISchemaKindFormat, ""); len(formats) == 1 {
		s["format"] = formats[0]
	}
	// A documented presence flag without conflict becomes its JSON Schema keyword
	// when the keyword is boolean; a flag whose keyword needs a value (pattern,
	// enum, default) is listed in x-artex-documented-constraints instead, since
	// the value is never stored.
	var valueless []string
	for _, flag := range []string{"deprecated", "has_default", "has_enum", "has_pattern", "read_only", "unique_items", "write_only"} {
		if len(apiOpenAPIDocumentedValues(f, APISchemaKindConstraint, flag)) == 0 {
			continue
		}
		if kw := apiOpenAPIFlagKeywords[flag]; kw != "" {
			s[kw] = true
		} else {
			valueless = append(valueless, flag)
		}
	}
	if len(valueless) > 0 {
		s["x-artex-documented-constraints"] = valueless
	}
	// A documented integer bound without conflict, stated once, becomes its
	// numeric keyword (3.1 spelling: exclusiveMinimum is a number).
	for _, b := range apiOpenAPIBoundKeywords {
		vals := apiOpenAPIDocumentedValues(f, APISchemaKindConstraint, b[0])
		if len(vals) != 1 {
			continue
		}
		_, bound, _ := strings.Cut(vals[0], "=")
		if n, err := strconv.ParseInt(bound, 10, 64); err == nil {
			s[b[1]] = n
		}
	}
	for _, slot := range f.Documented {
		if slot.Kind == APISchemaKindType && slot.Conflict {
			s["x-artex-documented-type-conflict"] = true
		}
		if slot.Kind == APISchemaKindFormat && slot.Conflict {
			s["x-artex-documented-format-conflict"] = true
		}
	}
	if len(f.ObservedTypes) > 0 {
		s["x-artex-observed-types"] = append([]string{}, f.ObservedTypes...)
	}
	return s
}

// apiOpenAPIBoundKeywords maps a bound constraint name to its JSON Schema keyword.
var apiOpenAPIBoundKeywords = [][2]string{
	{"minimum", "minimum"}, {"maximum", "maximum"}, {"exclusive_minimum", "exclusiveMinimum"}, {"exclusive_maximum", "exclusiveMaximum"},
	{"min_length", "minLength"}, {"max_length", "maxLength"}, {"min_items", "minItems"}, {"max_items", "maxItems"},
	{"min_properties", "minProperties"}, {"max_properties", "maxProperties"}, {"multiple_of", "multipleOf"},
}

// apiOpenAPIFlagKeywords maps a boolean presence flag to its JSON Schema keyword.
var apiOpenAPIFlagKeywords = map[string]string{
	"deprecated": "deprecated", "read_only": "readOnly", "write_only": "writeOnly", "unique_items": "uniqueItems",
}

// apiOpenAPIRequiredness is the documented requiredness of a parameter
// (required or optional, agreed by every documenting source) or unknown.
// Observations never set it.
func apiOpenAPIRequiredness(f *APISchemaField) string {
	if f == nil || (f.Requiredness != APISchemaRequired && f.Requiredness != APISchemaOptional) {
		return APISchemaRequirednessNone
	}
	return f.Requiredness
}

func apiStringSet(in []string) map[string]bool {
	out := make(map[string]bool, len(in))
	for _, v := range in {
		out[v] = true
	}
	return out
}
