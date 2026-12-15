package server

import (
	"context"
	"sort"
	"strings"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Derived correlation of observed and declared base-path operations (#431 requirement 2). A scan of /api/v2/x on the root
// origin and an import of x under the /api/v2 base-path origin keep their own identities (ServiceID, Kind, SafePath and so
// the operation id all differ); asm.CorrelateAPIOperations links them at read time as declared_by (on the observed
// operation) and observed_as (on the declared one). Nothing is stored: no migration, no key, revision, coverage or removal
// change. The correlation is computed over the whole schedule, never over a selection, so that a selection cannot hide a
// competing template and turn an ambiguous match into a link.

// apiCorrelationMaxOperations bounds the operations a schedule-wide correlation reads. A schedule over it is not
// correlated (reason candidates_truncated), never correlated in part. A variable so the tests can reach it.
var apiCorrelationMaxOperations = apiGraphMaxOperations

const apiCorrelationTruncated = "candidates_truncated"

// apiCorrelations is the correlation of one schedule.
type apiCorrelations struct {
	unavailable string // why the schedule was not correlated; "" when it was
	links       []asm.APIOperationCorrelation
	declaredBy  map[string]asm.APIOperationCorrelation
	observedAs  map[string][]string
	omitted     map[string]asm.APICorrelationOmission
}

// apiOpCorrelation is the correlation of one operation as the read API and the canonical export show it: declared_by and
// basis on an observed operation linked to a declared one, observed_as (sorted ids) on a declared operation, reason and
// candidates on an observed operation that matched several declared operations (ambiguous_template or
// conflicting_base_path) or on every operation of a schedule that could not be correlated (candidates_truncated). A
// counterpart may be outside the selection: it is named by its id only.
type apiOpCorrelation struct {
	DeclaredBy string   `json:"declared_by,omitempty"`
	Basis      string   `json:"basis,omitempty"`
	ObservedAs []string `json:"observed_as,omitempty"`
	Reason     string   `json:"reason,omitempty"`
	Candidates []string `json:"candidates,omitempty"`
}

// apiLoadCorrelations correlates the schedule. snap is reused when it is the whole schedule (whole) and was not cut;
// otherwise the whole schedule is read under apiCorrelationMaxOperations. Only records whose stored id equals the key
// recomputed from the stored identity and whose origin is stored take part.
func apiLoadCorrelations(ctx context.Context, pg *db.DB, schedule int64, snap db.APIProjectionSnapshot, whole bool) (apiCorrelations, error) {
	c := apiCorrelations{declaredBy: map[string]asm.APIOperationCorrelation{}, observedAs: map[string][]string{},
		omitted: map[string]asm.APICorrelationOmission{}}
	if !whole || snap.OperationsTruncated {
		var err error
		// Parameters are not needed: the smallest bound reads at most two of them.
		if snap, err = pg.LoadAPIProjection(ctx, schedule, db.APIProjectionSelection{}, apiCorrelationMaxOperations, 1); err != nil {
			return c, err
		}
	}
	if snap.OperationsTruncated || len(snap.Operations) > apiCorrelationMaxOperations {
		c.unavailable = apiCorrelationTruncated
		return c, nil
	}
	origins := make([]asm.APIOrigin, 0, len(snap.Origins))
	known := map[string]bool{}
	for _, o := range snap.Origins {
		v, err := asm.NewAPIOrigin(asm.APIOriginIdentity{ScheduleID: schedule, Scheme: o.Scheme, Host: o.Host, Port: o.Port, BasePath: o.BasePath, VHost: o.VHost})
		if err != nil || v.ID != o.ID {
			continue
		}
		known[o.ID] = true
		origins = append(origins, v)
	}
	ops := make([]asm.APIProjectionOperation, 0, len(snap.Operations))
	for _, o := range snap.Operations {
		ident := asm.APIOperationIdentity{ScheduleID: schedule, ServiceID: o.ServiceID, Method: o.Method, Kind: o.Kind, SafePath: o.SafePath}
		if key, err := asm.APIOperationKey(ident); err != nil || key != o.ID || !known[o.OriginID] {
			continue
		}
		ops = append(ops, asm.APIProjectionOperation{Identity: ident, OriginID: o.OriginID})
	}
	set, err := asm.CorrelateAPIOperations(schedule, origins, ops)
	if err != nil {
		return c, err
	}
	c.links = set.Links
	for _, l := range set.Links {
		c.declaredBy[l.Observed] = l
		c.observedAs[l.Declared] = append(c.observedAs[l.Declared], l.Observed)
	}
	for _, ids := range c.observedAs {
		sort.Strings(ids)
	}
	for _, o := range set.Omissions {
		c.omitted[o.ID] = o
	}
	return c, nil
}

// of is the correlation of one operation, or nil when it has none.
func (c apiCorrelations) of(op string) *apiOpCorrelation {
	if c.unavailable != "" {
		return &apiOpCorrelation{Reason: c.unavailable}
	}
	var out apiOpCorrelation
	if l, ok := c.declaredBy[op]; ok {
		out.DeclaredBy, out.Basis = l.Declared, l.Basis
	}
	out.ObservedAs = c.observedAs[op]
	if o, ok := c.omitted[op]; ok {
		out.Reason, out.Candidates = o.Reason, o.Candidates
	}
	if out.DeclaredBy == "" && len(out.ObservedAs) == 0 && out.Reason == "" {
		return nil
	}
	return &out
}

// counterparts is the cell of api_operations.csv: the declared operation of an observed one, or the observed operations
// of a declared one joined with "|".
func (c apiCorrelations) counterparts(op string) string {
	if l, ok := c.declaredBy[op]; ok {
		return l.Declared
	}
	return strings.Join(c.observedAs[op], "|")
}

// omissionsIn lists the ambiguous observed operations of the snapshot, ordered by id; nil when there is none.
func (c apiCorrelations) omissionsIn(snap db.APIProjectionSnapshot) []asm.APICorrelationOmission {
	var out []asm.APICorrelationOmission
	for _, o := range snap.Operations {
		if om, ok := c.omitted[o.ID]; ok {
			out = append(out, om)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// edgesIn are the observed_as edges whose two operations are both in the snapshot (no edge names a record outside an
// export).
func (c apiCorrelations) edgesIn(snap db.APIProjectionSnapshot) []asm.APIGraphEdge {
	in := make(map[string]bool, len(snap.Operations))
	for _, o := range snap.Operations {
		in[o.ID] = true
	}
	var out []asm.APIGraphEdge
	for _, l := range c.links {
		if in[l.Observed] && in[l.Declared] {
			out = append(out, asm.APIGraphEdge{From: l.Declared, To: l.Observed, Kind: "observed_as"})
		}
	}
	return out
}
