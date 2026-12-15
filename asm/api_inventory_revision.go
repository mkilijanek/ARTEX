package asm

import (
	"encoding/hex"
	"errors"
	"sort"
	"strings"
)

// APIRevision is the bounded membership of a single, already authorized
// source revision. It contains only stable sanitized identity keys, not raw
// observations. A repository must verify the source, scope and completeness
// before setting these fields. A scanner cannot declare spec completeness.
type APIRevision struct {
	ScheduleID     int64
	SourceID       string
	SourceKind     string // specification or observation
	RevisionID     string
	ScopeRevision  string
	ParserRevision string
	PolicyRevision string
	Coverage       string // complete, partial, failed, not_tested
	Operations     []string
	Parameters     []APIRevisionParameter
}

type APIRevisionParameter struct {
	ID          string
	OperationID string
}

type APIRevisionChange struct {
	Kind     string `json:"kind"`
	Entity   string `json:"entity"`
	ID       string `json:"id"`
	ParentID string `json:"parent_id,omitempty"`
}

type APIRevisionDiff struct {
	Comparison      string              `json:"comparison"`
	BaselineID      string              `json:"baseline_id,omitempty"`
	RevisionID      string              `json:"revision_id"`
	NegativeAllowed bool                `json:"negative_allowed"`
	Changes         []APIRevisionChange `json:"changes"`
}

const (
	apiRevisionMaxOps    = 2000
	apiRevisionMaxParams = 20000
)

type apiRevisionIndex struct {
	ops    map[string]bool
	params map[string]string
}

func apiRevisionError() error { return errors.New("invalid API source revision") }

func apiRevisionDigest(s string) bool {
	if len(s) != 64 || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func indexAPIRevision(v APIRevision) (apiRevisionIndex, error) {
	out := apiRevisionIndex{ops: make(map[string]bool), params: make(map[string]string)}
	if v.ScheduleID <= 0 ||
		!apiOpaqueID(v.SourceID) || !apiOpaqueID(v.RevisionID) ||
		!apiOpaqueID(v.ScopeRevision) || !apiOpaqueID(v.ParserRevision) ||
		!apiOpaqueID(v.PolicyRevision) ||
		len(v.Operations) > apiRevisionMaxOps || len(v.Parameters) > apiRevisionMaxParams {
		return apiRevisionIndex{}, apiRevisionError()
	}
	switch v.SourceKind {
	case "specification", "observation":
	default:
		return apiRevisionIndex{}, apiRevisionError()
	}
	switch v.Coverage {
	case "complete", "partial", "failed", "not_tested":
	default:
		return apiRevisionIndex{}, apiRevisionError()
	}
	if (v.Coverage == "failed" || v.Coverage == "not_tested") &&
		(len(v.Operations) != 0 || len(v.Parameters) != 0) {
		// If there are usable observations, the producer must use partial.
		return apiRevisionIndex{}, apiRevisionError()
	}
	for _, id := range v.Operations {
		if !apiRevisionDigest(id) || out.ops[id] {
			return apiRevisionIndex{}, apiRevisionError()
		}
		out.ops[id] = true
	}
	for _, p := range v.Parameters {
		if !apiRevisionDigest(p.ID) || !out.ops[p.OperationID] {
			return apiRevisionIndex{}, apiRevisionError()
		}
		if _, exists := out.params[p.ID]; exists || out.ops[p.ID] {
			return apiRevisionIndex{}, apiRevisionError()
		}
		out.params[p.ID] = p.OperationID
	}
	return out, nil
}

func comparableAPIRevision(a, b APIRevision) bool {
	return a.ScheduleID == b.ScheduleID && a.SourceID == b.SourceID &&
		a.SourceKind == b.SourceKind && a.ScopeRevision == b.ScopeRevision &&
		a.ParserRevision == b.ParserRevision && a.PolicyRevision == b.PolicyRevision
}

func equalAPIRevisionMembership(a, b apiRevisionIndex) bool {
	if len(a.ops) != len(b.ops) || len(a.params) != len(b.params) {
		return false
	}
	for id := range a.ops {
		if !b.ops[id] {
			return false
		}
	}
	for id, parent := range a.params {
		if b.params[id] != parent {
			return false
		}
	}
	return true
}

// DiffAPIRevision compares a source only with its own comparable baseline.
// A specification is compared only with a complete baseline. An observation
// source (a scan, always partial) is also compared with a partial baseline
// (#422, ADR 0021 2.3), which the repository builds from what the source
// already knew: against it only additions are recorded, never a removal.
// Additions are source-relative (not globally new inventory).
// Absence can establish documented removal ONLY between complete revisions
// of the same specification. Even a complete scan cannot prove removal.
// Initial or incomparable input publishes no invented change events.
// The caller retains observations/history independently of this projection.
func DiffAPIRevision(previous *APIRevision, current APIRevision) (APIRevisionDiff, error) {
	now, err := indexAPIRevision(current)
	if err != nil {
		return APIRevisionDiff{}, err
	}
	out := APIRevisionDiff{Comparison: "initial", RevisionID: current.RevisionID, Changes: []APIRevisionChange{}}
	if previous == nil {
		return out, nil
	}
	old, err := indexAPIRevision(*previous)
	if err != nil {
		return APIRevisionDiff{}, err
	}
	if previous.ScheduleID != current.ScheduleID {
		return APIRevisionDiff{}, apiRevisionError()
	}
	out.BaselineID = previous.RevisionID
	if !comparableAPIRevision(*previous, current) {
		out.Comparison = "incomparable"
		return out, nil
	}
	if previous.RevisionID == current.RevisionID {
		if previous.Coverage != current.Coverage || !equalAPIRevisionMembership(old, now) {
			return APIRevisionDiff{}, apiRevisionError()
		}
		out.Comparison = "replay"
		return out, nil
	}
	switch {
	case current.Coverage == "failed", current.Coverage == "not_tested":
		out.Comparison = "incomparable"
		return out, nil
	case previous.Coverage == "complete":
	case previous.Coverage == "partial" && current.SourceKind == "observation":
		// Positive changes only: NegativeAllowed below is false for every observation source.
	default:
		out.Comparison = "incomparable"
		return out, nil
	}
	out.Comparison = "compared"
	out.NegativeAllowed = current.SourceKind == "specification" && current.Coverage == "complete" && previous.Coverage == "complete"
	for id := range now.ops {
		if !old.ops[id] {
			out.Changes = append(out.Changes, APIRevisionChange{Kind: "added_to_source", Entity: "operation", ID: id})
		}
	}
	for id, parent := range now.params {
		if oldParent, exists := old.params[id]; !exists {
			out.Changes = append(out.Changes, APIRevisionChange{Kind: "added_to_source", Entity: "parameter", ID: id, ParentID: parent})
		} else if oldParent != parent {
			return APIRevisionDiff{}, apiRevisionError()
		}
	}
	if out.NegativeAllowed {
		for id := range old.ops {
			if !now.ops[id] {
				out.Changes = append(out.Changes, APIRevisionChange{Kind: "documented_removed", Entity: "operation", ID: id})
			}
		}
		for id, parent := range old.params {
			if _, exists := now.params[id]; !exists {
				out.Changes = append(out.Changes, APIRevisionChange{Kind: "documented_removed", Entity: "parameter", ID: id, ParentID: parent})
			}
		}
	}
	sort.Slice(out.Changes, func(i, j int) bool {
		a, b := out.Changes[i], out.Changes[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Entity != b.Entity {
			return a.Entity < b.Entity
		}
		return a.ID < b.ID
	})
	return out, nil
}
