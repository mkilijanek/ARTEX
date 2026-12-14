package asm

import (
	"sort"
	"strings"
)

// Field-level claim change kinds. They are a separate type from
// APIRevisionChange and are stored apart from membership changes (D2).
//
//   - type_added: a field without observed types gains its first ones.
//   - type_union_changed: a field with observed types gains further ones.
//     Observed unions only grow: absence in a later sample is never removal,
//     so neither kind ever carries removed types.
//   - documented_changed: the diffed source states other values for a slot.
//     Removed values appear only when negative statements are allowed.
//   - conflict_opened / conflict_resolved: a slot change of the diffed source
//     opens or resolves a disagreement with other sources. Resolution relies
//     on a value disappearing, so it is gated like any removal.
const (
	APISchemaTypeAdded         = "type_added"
	APISchemaTypeUnionChanged  = "type_union_changed"
	APISchemaDocumentedChanged = "documented_changed"
	APISchemaConflictOpened    = "conflict_opened"
	APISchemaConflictResolved  = "conflict_resolved"
)

// APISchemaSnapshot is one source revision with the claims visible after it.
// Claims belong to Revision.SourceID: documented claims only of this
// revision; observed claims of this and earlier revisions (history), since a
// sample adds to a union and never replaces it. Context holds other sources'
// current claims, used only to detect conflicts.
type APISchemaSnapshot struct {
	Revision APIRevision
	Claims   []APISchemaClaim
	Context  []APISchemaClaim
}

type APISchemaClaimChange struct {
	Kind        string   `json:"kind"`
	ParameterID string   `json:"parameter_id"`
	ClaimKind   string   `json:"claim_kind"`
	Slot        string   `json:"slot,omitempty"`
	Added       []string `json:"added,omitempty"`
	Removed     []string `json:"removed,omitempty"`
}

type APISchemaDiff struct {
	Comparison      string                 `json:"comparison"`
	BaselineID      string                 `json:"baseline_id,omitempty"`
	RevisionID      string                 `json:"revision_id"`
	NegativeAllowed bool                   `json:"negative_allowed"`
	Partial         bool                   `json:"partial"`
	Changes         []APISchemaClaimChange `json:"changes"`
}

func validateAPISchemaSnapshot(s APISchemaSnapshot) error {
	idx, err := indexAPIRevision(s.Revision)
	if err != nil {
		return err
	}
	fact := APISchemaFactObserved
	if s.Revision.SourceKind == "specification" {
		fact = APISchemaFactDocumented
	}
	for _, c := range s.Claims {
		if err := validateAPISchemaClaim(c); err != nil {
			return err
		}
		if c.SourceID != s.Revision.SourceID || c.Fact != fact {
			return apiSchemaError()
		}
		current := c.RevisionID == s.Revision.RevisionID
		if fact == APISchemaFactDocumented && !current {
			return apiSchemaError()
		}
		if _, member := idx.params[c.ParameterID]; current && !member {
			return apiSchemaError()
		}
	}
	for _, c := range s.Context {
		if err := validateAPISchemaClaim(c); err != nil {
			return err
		}
		if c.SourceID == s.Revision.SourceID {
			return apiSchemaError()
		}
	}
	return nil
}

func apiSchemaJoin(a, b []APISchemaClaim) []APISchemaClaim {
	out := make([]APISchemaClaim, 0, len(a)+len(b))
	return append(append(out, a...), b...)
}

// ownAPISchemaClaims returns the canonical claims of exactly this revision.
func ownAPISchemaClaims(s APISchemaSnapshot) ([]apiSchemaCanonical, error) {
	var own []APISchemaClaim
	for _, c := range s.Claims {
		if c.RevisionID == s.Revision.RevisionID {
			own = append(own, c)
		}
	}
	return canonicalAPISchemaClaims(own)
}

func sameAPISchemaCanonical(a, b []apiSchemaCanonical) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].key != b[i].key || a[i].confidence != b[i].confidence {
			return false
		}
	}
	return true
}

func apiSchemaSourceSlotValues(f *APISchemaField, source string) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	if f == nil {
		return out
	}
	for _, slot := range f.Documented {
		for _, sv := range slot.Sources {
			if sv.SourceID != source {
				continue
			}
			set := map[string]bool{}
			for _, v := range sv.Values {
				set[v.Value] = true
			}
			out[slot.Kind+"\x00"+slot.Name] = set
		}
	}
	return out
}

func apiSchemaSlotConflict(f *APISchemaField, key string) bool {
	if f == nil {
		return false
	}
	for _, slot := range f.Documented {
		if slot.Kind+"\x00"+slot.Name == key {
			return slot.Conflict
		}
	}
	return false
}

func apiSchemaMinus(a, b map[string]bool) []string {
	var out []string
	for v := range a {
		if !b[v] {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

// DiffAPISchema compares the claims of one source revision with its previous
// revision, following DiffAPIRevision: no baseline means initial, and an
// incomparable pair (comparableAPIRevision false, failed/not_tested coverage)
// publishes no events. The same revision ID with other content is an error.
// Additions need comparability only. Anything that relies on a value
// disappearing (documented removal, conflict_resolved) additionally needs a
// complete specification on both sides and an uncapped aggregate. Observed
// sources never produce removal, whatever their coverage.
func DiffAPISchema(previous *APISchemaSnapshot, current APISchemaSnapshot) (APISchemaDiff, error) {
	if err := validateAPISchemaSnapshot(current); err != nil {
		return APISchemaDiff{}, err
	}
	out := APISchemaDiff{Comparison: "initial", RevisionID: current.Revision.RevisionID,
		Changes: []APISchemaClaimChange{}}
	if previous == nil {
		return out, nil
	}
	if err := validateAPISchemaSnapshot(*previous); err != nil {
		return APISchemaDiff{}, err
	}
	prevRev, curRev := previous.Revision, current.Revision
	if prevRev.ScheduleID != curRev.ScheduleID {
		return APISchemaDiff{}, apiSchemaError()
	}
	out.BaselineID = prevRev.RevisionID
	if !comparableAPIRevision(prevRev, curRev) {
		out.Comparison = "incomparable"
		return out, nil
	}
	if prevRev.RevisionID == curRev.RevisionID {
		oldIdx, _ := indexAPIRevision(prevRev)
		newIdx, _ := indexAPIRevision(curRev)
		if !equalAPIRevisionMembership(oldIdx, newIdx) {
			return APISchemaDiff{}, apiSchemaError()
		}
		a, err := ownAPISchemaClaims(*previous)
		if err != nil {
			return APISchemaDiff{}, err
		}
		b, err := ownAPISchemaClaims(current)
		if err != nil {
			return APISchemaDiff{}, err
		}
		if prevRev.Coverage != curRev.Coverage || !sameAPISchemaCanonical(a, b) {
			return APISchemaDiff{}, apiSchemaError()
		}
		out.Comparison = "replay"
		return out, nil
	}
	switch {
	case prevRev.Coverage == "failed", prevRev.Coverage == "not_tested",
		curRev.Coverage == "failed", curRev.Coverage == "not_tested":
		out.Comparison = "incomparable"
		return out, nil
	}
	before, err := AggregateAPISchemaClaims(apiSchemaJoin(previous.Claims, previous.Context))
	if err != nil {
		return APISchemaDiff{}, err
	}
	after, err := AggregateAPISchemaClaims(apiSchemaJoin(current.Claims, current.Context))
	if err != nil {
		return APISchemaDiff{}, err
	}
	own, err := ownAPISchemaClaims(current)
	if err != nil {
		return APISchemaDiff{}, err
	}
	out.Comparison = "compared"
	out.Partial = before.Partial || after.Partial
	out.NegativeAllowed = !out.Partial &&
		prevRev.SourceKind == "specification" && prevRev.Coverage == "complete" &&
		curRev.SourceKind == "specification" && curRev.Coverage == "complete"

	// Observed types are attributed to this revision only: a type already
	// seen, or contributed by another source, is not a change of this one.
	ownTypes := map[string]map[string]bool{}
	for _, c := range own {
		if c.key.fact == APISchemaFactObserved && c.key.kind == APISchemaKindType {
			if ownTypes[c.key.param] == nil {
				ownTypes[c.key.param] = map[string]bool{}
			}
			ownTypes[c.key.param][c.key.value] = true
		}
	}
	beforeByID := map[string]*APISchemaField{}
	afterByID := map[string]*APISchemaField{}
	params := map[string]bool{}
	for i := range before.Fields {
		beforeByID[before.Fields[i].ParameterID] = &before.Fields[i]
		params[before.Fields[i].ParameterID] = true
	}
	for i := range after.Fields {
		afterByID[after.Fields[i].ParameterID] = &after.Fields[i]
		params[after.Fields[i].ParameterID] = true
	}
	for _, id := range apiSchemaSortedSet(params) {
		b, a := beforeByID[id], afterByID[id]
		if a != nil && len(ownTypes[id]) > 0 {
			had := map[string]bool{}
			if b != nil {
				for _, t := range b.ObservedTypes {
					had[t] = true
				}
			}
			var added []string
			for _, t := range a.ObservedTypes {
				if !had[t] && ownTypes[id][t] {
					added = append(added, t)
				}
			}
			if len(added) > 0 {
				kind := APISchemaTypeUnionChanged
				if len(had) == 0 {
					kind = APISchemaTypeAdded
				}
				out.Changes = append(out.Changes, APISchemaClaimChange{Kind: kind, ParameterID: id,
					ClaimKind: APISchemaKindType, Added: added})
			}
		}
		if curRev.SourceKind != "specification" {
			continue
		}
		oldSlots := apiSchemaSourceSlotValues(b, curRev.SourceID)
		newSlots := apiSchemaSourceSlotValues(a, curRev.SourceID)
		keys := map[string]bool{}
		for k := range oldSlots {
			keys[k] = true
		}
		for k := range newSlots {
			keys[k] = true
		}
		for _, k := range apiSchemaSortedSet(keys) {
			added := apiSchemaMinus(newSlots[k], oldSlots[k])
			var removed []string
			if out.NegativeAllowed {
				removed = apiSchemaMinus(oldSlots[k], newSlots[k])
			}
			if len(added) == 0 && len(removed) == 0 {
				continue
			}
			claimKind, slot, _ := strings.Cut(k, "\x00")
			out.Changes = append(out.Changes, APISchemaClaimChange{Kind: APISchemaDocumentedChanged,
				ParameterID: id, ClaimKind: claimKind, Slot: slot, Added: added, Removed: removed})
			wasConflict, isConflict := apiSchemaSlotConflict(b, k), apiSchemaSlotConflict(a, k)
			switch {
			case !wasConflict && isConflict:
				out.Changes = append(out.Changes, APISchemaClaimChange{Kind: APISchemaConflictOpened,
					ParameterID: id, ClaimKind: claimKind, Slot: slot})
			case wasConflict && !isConflict && out.NegativeAllowed:
				out.Changes = append(out.Changes, APISchemaClaimChange{Kind: APISchemaConflictResolved,
					ParameterID: id, ClaimKind: claimKind, Slot: slot})
			}
		}
	}
	sort.SliceStable(out.Changes, func(i, j int) bool {
		x, y := out.Changes[i], out.Changes[j]
		switch {
		case x.ParameterID != y.ParameterID:
			return x.ParameterID < y.ParameterID
		case x.ClaimKind != y.ClaimKind:
			return x.ClaimKind < y.ClaimKind
		case x.Slot != y.Slot:
			return x.Slot < y.Slot
		}
		return x.Kind < y.Kind
	})
	return out, nil
}
