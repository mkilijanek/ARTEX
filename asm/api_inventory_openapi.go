package asm

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

// APIProjectionOmission describes a loss from the OpenAPI representation;
// the corresponding record remains in the canonical graph.
type APIProjectionOmission struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

type APIOpenAPIProjection struct {
	Document  []byte
	Omissions []APIProjectionOmission
}

// apiOpenAPIPath returns a path relative to the evidenced application base.
// An exact base-path operation cannot be represented without changing its
// trailing slash, so it is intentionally omitted rather than rewritten.
func apiOpenAPIPath(origin APIOrigin, op APIOperationIdentity) (string, []string, string, bool) {
	p := op.SafePath
	if origin.BasePath != "/" {
		if strings.HasSuffix(origin.BasePath, "/") || !strings.HasPrefix(p, origin.BasePath+"/") {
			return "", nil, "", false
		}
		p = p[len(origin.BasePath):]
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
	g, err := BuildAPIInventoryGraph(in, "")
	if err != nil {
		return APIOpenAPIProjection{}, err
	}
	var origin *APIOrigin
	params := map[string][]APIGraphNode{}
	for _, n := range g.Nodes {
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
		if n.Kind != "operation" || n.Operation.Identity.ServiceID != originID {
			continue
		}
		op := n.Operation.Identity
		method, ok := apiOpenAPIMethod(op.Method)
		if !ok {
			omit(n.ID, "unsupported_or_unknown_method")
			continue
		}
		path, vars, shape, ok := apiOpenAPIPath(*origin, op)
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
			"x-artex-source": c.node.Operation.SourceID, "x-artex-evidence": c.node.Operation.EvidenceID,
			"x-artex-identity-kind":  c.node.Operation.Identity.Kind,
			"x-artex-authentication": "unknown"}
		parameters := []any{}
		requestContent := map[string]any{}
		responses := map[string]any{}
		for _, n := range params[id] {
			p := n.Parameter.Identity
			provenance := map[string]any{"x-artex-id": n.ID, "x-artex-source": n.Parameter.SourceID, "x-artex-evidence": n.Parameter.EvidenceID}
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
				provenance["schema"] = map[string]any{}
				provenance["x-artex-requiredness"] = "unknown"
				if p.Location == "path" {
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
				if len(p.BodyPath) != 0 {
					omit(n.ID, "nested_schema_projection_pending")
					continue
				}
				provenance["schema"] = map[string]any{}
				if p.Direction == "request" {
					requestContent[p.MediaType] = provenance
				} else {
					r := apiOpenAPIResponse(responses, p.ResponseSelector)
					content, ok := r["content"].(map[string]any)
					if !ok {
						content = map[string]any{}
						r["content"] = content
					}
					content[p.MediaType] = provenance
				}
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
				provenance["schema"] = map[string]any{}
				headers[strings.ToLower(p.Name)] = provenance
			}
		}
		if len(parameters) > 0 {
			operation["parameters"] = parameters
		}
		if len(requestContent) > 0 {
			operation["requestBody"] = map[string]any{"content": requestContent, "x-artex-requiredness": "unknown"}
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
		return omissions[i].Reason < omissions[j].Reason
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
			"origin_id": origin.ID, "omissions": omissions, "schema_projection": "identity_only",
			"limitation": "Known identities only; types, requiredness, authentication and nested schemas are not reconstructed by this slice."},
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
