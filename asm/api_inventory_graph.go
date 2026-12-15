package asm

import (
	"encoding/json"
	"errors"
	"sort"
)

const apiProjectionMaxOperations = 2000
const apiProjectionMaxParameters = 20000
const apiProjectionMaxBytes = 16 << 20

// APIProjectionInput is a single authorized schedule snapshot of reviewed
// metadata. Every record must already have been scope/ACL and redaction checked
// by the caller. This is not a storage, discovery or authorization API.
type APIProjectionInput struct {
	ScheduleID int64
	Origins    []APIOrigin
	Operations []APIProjectionOperation
	Parameters []APIProjectionParameter
	// Correlations are the derived observed/declared links of the schedule (CorrelateAPIOperations over whole
	// authority groups, not over this selection). A link becomes an observed_as edge only when both operations are in the input
	// and the projection is not of one selected operation; a link naming an operation outside the input is skipped.
	Correlations []APIOperationCorrelation
}

type APIProjectionOperation struct {
	Identity APIOperationIdentity
	// OriginID names the stored origin that serves the operation. The service ID is an opaque, separately keyed
	// identifier, so it is only used as the origin when OriginID is empty (callers that key services by origin).
	OriginID   string `json:",omitempty"`
	SourceID   string
	EvidenceID string
	// SourceKind is the provenance kind of SourceID (APISourceProvenance), set by BuildAPIInventoryGraph; never input.
	SourceKind string `json:",omitempty"`
}

// originOf is the origin node an operation hangs off: OriginID when it is set, otherwise the service ID.
func (o APIProjectionOperation) originOf() string {
	if o.OriginID != "" {
		return o.OriginID
	}
	return o.Identity.ServiceID
}

type APIProjectionParameter struct {
	Identity   APIParameterIdentity
	SourceID   string
	EvidenceID string
	// SourceKind is the provenance kind of SourceID (APISourceProvenance), set by BuildAPIInventoryGraph; never input.
	SourceKind string `json:",omitempty"`
}

type APIGraphNode struct {
	ID        string                  `json:"id"`
	Kind      string                  `json:"kind"`
	Origin    *APIOrigin              `json:"origin,omitempty"`
	Operation *APIProjectionOperation `json:"operation,omitempty"`
	Parameter *APIProjectionParameter `json:"parameter,omitempty"`
}

type APIGraphEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

type APIInventoryGraph struct {
	Schema     string         `json:"schema"`
	ScheduleID int64          `json:"schedule_id"`
	Partial    bool           `json:"partial"`
	Nodes      []APIGraphNode `json:"nodes"`
	Edges      []APIGraphEdge `json:"edges"`
}

func apiProjectionError() error { return errors.New("invalid or oversized API inventory projection") }

func apiProjectionOrigin(v APIOrigin) bool {
	canonical, err := NewAPIOrigin(APIOriginIdentity{ScheduleID: v.ScheduleID, Scheme: v.Scheme,
		Host: v.Host, Port: v.Port, BasePath: v.BasePath, VHost: v.VHost})
	return err == nil && canonical == v
}

func apiProjectionSource(source, evidence string) bool {
	return apiOpaqueID(source) && apiOpaqueID(evidence)
}

// BuildAPIInventoryGraph returns a deterministic structural projection. A selected
// operation includes its origin and all supplied parameters, not just visible
// UI nodes. This initial projection deliberately marks coverage partial: it
// cannot establish complete discovery or verify provenance on its own.
// Empty selectedOperation returns the whole supplied authorized snapshot.
func BuildAPIInventoryGraph(in APIProjectionInput, selectedOperation string) (APIInventoryGraph, error) {
	if in.ScheduleID <= 0 || len(in.Origins) > apiProjectionMaxOperations ||
		len(in.Operations) > apiProjectionMaxOperations || len(in.Parameters) > apiProjectionMaxParameters {
		return APIInventoryGraph{}, apiProjectionError()
	}
	g := APIInventoryGraph{Schema: "artex-api-graph/1", ScheduleID: in.ScheduleID, Partial: true,
		Nodes: []APIGraphNode{}, Edges: []APIGraphEdge{}}
	origins := make(map[string]APIOrigin)
	ops := make(map[string]APIProjectionOperation)
	params := make(map[string]APIProjectionParameter)
	for _, o := range in.Origins {
		if o.ScheduleID != in.ScheduleID || !apiProjectionOrigin(o) {
			return APIInventoryGraph{}, apiProjectionError()
		}
		if _, exists := origins[o.ID]; exists {
			return APIInventoryGraph{}, apiProjectionError()
		}
		origins[o.ID] = o
	}
	for _, o := range in.Operations {
		id, err := APIOperationKey(o.Identity)
		if err != nil || o.Identity.ScheduleID != in.ScheduleID ||
			!apiProjectionSource(o.SourceID, o.EvidenceID) {
			return APIInventoryGraph{}, apiProjectionError()
		}
		if _, exists := origins[o.originOf()]; !exists {
			return APIInventoryGraph{}, apiProjectionError()
		}
		if _, exists := ops[id]; exists {
			return APIInventoryGraph{}, apiProjectionError()
		}
		o.SourceKind = APISourceProvenance(o.SourceID)
		ops[id] = o
	}
	for _, p := range in.Parameters {
		id, err := APIParameterKey(p.Identity)
		if err != nil || p.Identity.ScheduleID != in.ScheduleID ||
			!apiProjectionSource(p.SourceID, p.EvidenceID) {
			return APIInventoryGraph{}, apiProjectionError()
		}
		if _, exists := ops[p.Identity.OperationID]; !exists {
			return APIInventoryGraph{}, apiProjectionError()
		}
		if _, exists := params[id]; exists {
			return APIInventoryGraph{}, apiProjectionError()
		}
		// Copy typed path, so callers cannot mutate the returned graph by modifying input.
		p.Identity.BodyPath = append([]APIPathSegment{}, p.Identity.BodyPath...)
		p.SourceKind = APISourceProvenance(p.SourceID)
		params[id] = p
	}
	originFilter := ""
	if selectedOperation != "" {
		o, exists := ops[selectedOperation]
		if !exists {
			return APIInventoryGraph{}, apiProjectionError()
		}
		originFilter = o.originOf()
	}
	for id, origin := range origins {
		if originFilter != "" && id != originFilter {
			continue
		}
		o := origin
		g.Nodes = append(g.Nodes, APIGraphNode{ID: id, Kind: "origin", Origin: &o})
	}
	for id, op := range ops {
		if selectedOperation != "" && id != selectedOperation {
			continue
		}
		o := op
		g.Nodes = append(g.Nodes, APIGraphNode{ID: id, Kind: "operation", Operation: &o})
		g.Edges = append(g.Edges, APIGraphEdge{From: op.originOf(), To: id, Kind: "exposes"})
	}
	for id, param := range params {
		if selectedOperation != "" && param.Identity.OperationID != selectedOperation {
			continue
		}
		p := param
		g.Nodes = append(g.Nodes, APIGraphNode{ID: id, Kind: "parameter", Parameter: &p})
		g.Edges = append(g.Edges, APIGraphEdge{From: p.Identity.OperationID, To: id, Kind: "has_parameter"})
		if p.Identity.Location == "body" && len(p.Identity.BodyPath) > 0 {
			parent := p.Identity
			parent.BodyPath = parent.BodyPath[:len(parent.BodyPath)-1]
			parentID, err := APIParameterKey(parent)
			if err != nil {
				return APIInventoryGraph{}, apiProjectionError()
			}
			if _, exists := params[parentID]; exists {
				g.Edges = append(g.Edges, APIGraphEdge{From: parentID, To: id, Kind: "contains"})
			}
		}
	}
	if len(in.Correlations) > apiProjectionMaxOperations {
		return APIInventoryGraph{}, apiProjectionError()
	}
	linked := map[string]bool{}
	for _, c := range in.Correlations {
		// An observed operation has at most one declared counterpart.
		if linked[c.Observed] {
			return APIInventoryGraph{}, apiProjectionError()
		}
		linked[c.Observed] = true
	}
	if selectedOperation == "" {
		for _, c := range in.Correlations {
			obs, okO := ops[c.Observed]
			decl, okD := ops[c.Declared]
			if !okO || !okD {
				continue
			}
			// The edge is derived from the identities in the input, never trusted from the caller.
			if basis, ok := CorrelateAPIOperation(origins[obs.originOf()], obs.Identity, origins[decl.originOf()], decl.Identity); !ok || basis != c.Basis {
				return APIInventoryGraph{}, apiProjectionError()
			}
			g.Edges = append(g.Edges, APIGraphEdge{From: c.Declared, To: c.Observed, Kind: "observed_as"})
		}
	}
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].ID < g.Nodes[j].ID })
	sort.Slice(g.Edges, func(i, j int) bool {
		a, b := g.Edges[i], g.Edges[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To != b.To {
			return a.To < b.To
		}
		return a.Kind < b.Kind
	})
	// Bound actual normalized projection, not just record count. Marshal each
	// node/edge independently so this check does not allocate the entire output.
	size := 256
	for _, n := range g.Nodes {
		b, err := json.Marshal(n)
		if err != nil {
			return APIInventoryGraph{}, apiProjectionError()
		}
		size += len(b) + 1
		if size > apiProjectionMaxBytes {
			return APIInventoryGraph{}, apiProjectionError()
		}
	}
	for _, e := range g.Edges {
		b, err := json.Marshal(e)
		if err != nil {
			return APIInventoryGraph{}, apiProjectionError()
		}
		size += len(b) + 1
		if size > apiProjectionMaxBytes {
			return APIInventoryGraph{}, apiProjectionError()
		}
	}
	return g, nil
}
