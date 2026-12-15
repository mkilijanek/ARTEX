package asm

import "sort"

// Nested body schemas of the OpenAPI projection (#511, #314 A25/A26). The stored body records of one operation, direction,
// response selector and media type form a tree keyed by their body paths: the record with the empty path is the root, a
// "property" segment is a member of its parent's "properties" and an "array_item" segment is its parent's "items". The
// tree is a projection of stored identities only: a path names its parent by construction, so the tree has no shared or
// cyclic node, and every schema is inlined without $ref. Each schema keeps only what the documented claims of its own
// record state (apiOpenAPISchema); the structure keywords never imply a type.

// apiOpenAPIBodySchemaDepth is the JSON depth of a response body schema in the document, counted as decodeOfflineAPIJSON
// counts it (the document is 1): document, paths, path item, operation, responses, response, content, media type, schema.
// A request body schema is one level higher.
const apiOpenAPIBodySchemaDepth = 9

// apiOpenAPINestedBounds bounds the nested body schemas of one document: depth is the longest rendered body path, nodes
// the number of rendered nested schemas.
type apiOpenAPINestedBounds struct {
	depth, nodes int
}

// apiOpenAPIDefaultNestedBounds takes the offline importer's default limits. The depth bound keeps every rendered body
// schema within the importer's JSON depth limit: a body path segment adds at most two JSON levels (properties, then the
// member schema) and a schema's own arrays (type, required, x-artex-*) two more. The node bound is the importer's schema
// node ceiling. The importer's byte and JSON node limits are not bounds of the projection: a large document may still
// exceed them.
func apiOpenAPIDefaultNestedBounds() apiOpenAPINestedBounds {
	lim := DefaultOfflineOpenAPILimits()
	return apiOpenAPINestedBounds{depth: (lim.JSON.MaxDepth - apiOpenAPIBodySchemaDepth - 2) / 2, nodes: lim.MaxSchemaNodes}
}

type apiOpenAPIBodyKey struct {
	direction, selector, media string
}

func apiOpenAPISortedBodyKeys(m map[apiOpenAPIBodyKey]*apiOpenAPIBodyNode) []apiOpenAPIBodyKey {
	keys := make([]apiOpenAPIBodyKey, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.direction != b.direction {
			return a.direction < b.direction
		}
		if a.selector != b.selector {
			return a.selector < b.selector
		}
		return a.media < b.media
	})
	return keys
}

// apiOpenAPIBodyNode is one body path of the tree; param is nil when no record is stored at that path.
type apiOpenAPIBodyNode struct {
	seg      APIPathSegment
	param    *APIGraphNode
	children map[APIPathSegment]*apiOpenAPIBodyNode
}

// insert places a record at its body path, creating the intermediate paths. Record identities are unique, so a path holds
// at most one record.
func (t *apiOpenAPIBodyNode) insert(path []APIPathSegment, n APIGraphNode) {
	cur := t
	for _, seg := range path {
		if cur.children == nil {
			cur.children = map[APIPathSegment]*apiOpenAPIBodyNode{}
		}
		next := cur.children[seg]
		if next == nil {
			next = &apiOpenAPIBodyNode{seg: seg}
			cur.children[seg] = next
		}
		cur = next
	}
	cur.param = &n
}

// sorted returns the children in a fixed order: array_item before property, properties by name.
func (t *apiOpenAPIBodyNode) sorted() []*apiOpenAPIBodyNode {
	out := make([]*apiOpenAPIBodyNode, 0, len(t.children))
	for _, c := range t.children {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].seg.Kind != out[j].seg.Kind {
			return out[i].seg.Kind < out[j].seg.Kind
		}
		return out[i].seg.Name < out[j].seg.Name
	})
	return out
}

// apiOpenAPIProvenance is the x-artex provenance of one parameter record.
func apiOpenAPIProvenance(n APIGraphNode) map[string]any {
	return map[string]any{"x-artex-id": n.ID, "x-artex-source": n.Parameter.SourceID,
		"x-artex-source-kind": APISourceProvenance(n.Parameter.SourceID), "x-artex-evidence": n.Parameter.EvidenceID}
}

// apiOpenAPINested renders the body trees of one document under one node budget.
type apiOpenAPINested struct {
	claims map[string]*APISchemaField
	bounds apiOpenAPINestedBounds
	nodes  int
	omit   func(id, reason string)
}

// schema renders the schema of a body path at depth (the length of its path) and, in sorted depth-first order, its
// children. A child past the depth bound, or once the node bound is spent, is not rendered: every stored record of its
// subtree is listed in the omissions and the parent names the cut in x-artex-nested-cut.
func (r *apiOpenAPINested) schema(t *apiOpenAPIBodyNode, depth int) map[string]any {
	var s map[string]any
	switch {
	case t.param == nil:
		s = map[string]any{"x-artex-placeholder": true, "x-artex-record": "not_stored"}
	case depth == 0:
		s = apiOpenAPISchema(r.claims[t.param.ID]) // the root's provenance is on its media type entry
	default:
		s = apiOpenAPISchema(r.claims[t.param.ID])
		for k, v := range apiOpenAPIProvenance(*t.param) {
			s[k] = v
		}
		s["x-artex-requiredness"] = apiOpenAPIRequiredness(r.claims[t.param.ID])
		if _, typed := s["type"]; !typed {
			s["x-artex-placeholder"] = true
			r.omit(t.param.ID, "nested_schema_type_unknown")
		}
	}
	props := map[string]any{}
	var required []string
	cuts := map[string]bool{}
	for _, c := range t.sorted() {
		reason := ""
		switch {
		case depth+1 > r.bounds.depth:
			reason = "nested_schema_depth_bound"
		case r.nodes >= r.bounds.nodes:
			reason = "nested_schema_node_bound"
		}
		if reason != "" {
			cuts[reason] = true
			r.cut(c, reason)
			continue
		}
		r.nodes++
		if c.param != nil && t.param == nil {
			r.omit(c.param.ID, "nested_schema_parent_not_stored")
		}
		cs := r.schema(c, depth+1)
		if c.seg.Kind == "array_item" {
			s["items"] = cs
			continue
		}
		props[c.seg.Name] = cs
		if c.param != nil && apiOpenAPIRequiredness(r.claims[c.param.ID]) == APISchemaRequired {
			required = append(required, c.seg.Name)
		}
	}
	if len(props) > 0 {
		s["properties"] = props
	}
	if len(required) > 0 {
		sort.Strings(required)
		s["required"] = required
	}
	if len(cuts) > 0 {
		s["x-artex-nested-cut"] = apiSchemaSortedSet(cuts)
	}
	return s
}

// cut lists every stored record of a subtree that is not rendered.
func (r *apiOpenAPINested) cut(t *apiOpenAPIBodyNode, reason string) {
	if t.param != nil {
		r.omit(t.param.ID, reason)
	}
	for _, c := range t.sorted() {
		r.cut(c, reason)
	}
}
