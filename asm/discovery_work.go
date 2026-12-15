package asm

import (
	"errors"
	"fmt"
	"sort"
)

// Durable discovery work items (issue #388, #246 step 5, ADR 0022 section 2.5 and C5). A DurableWorkItem is the
// restart-safe form of one accepted WorkItem of a run: the database stores it (db.EnqueueASMWork and the functions
// beside it) and every change of its state goes through the methods below, so the database and this model cannot
// disagree about what a transition means. Pure: no network access, no clock, no randomness; no executor (#389).
//
//   - Identity. ID is a digest of WorkKeyVersion, the schedule, the effective scope and policy revision and the item's
//     Key (for endpoint_probe the EndpointKey of #382, so two virtual hosts on one ip:port are two items). Enqueueing
//     the same item again under the same revision is the same item (a replay); under another revision it is another
//     item, so nothing completed under an old revision ever counts under a new one (ADR 0021, mode C invalidation).
//   - Attribution. ScheduleID and RunID: the run that planned the item and the only run that may claim it.
//   - Lifecycle. planned -> running (Claim); running -> done | failed | skipped | planned (Settle: planned again is a
//     retry within the bound); planned -> skipped (Skip, Truncate). done, failed and skipped are terminal: nothing
//     leaves them (no done -> planned).
//   - Retry bound. Every claim is one attempt; MaxAttempts (1 to MaxWorkAttempts) bounds them. A retryable outcome
//     (failed, timeout, interrupted, budget_exhausted) makes the item planned again while attempts remain and failed
//     when they are spent.
//   - Claim fence. The attempt number of a claim is its generation: Settle names it, and a settle that names another
//     attempt than the current claim's is ErrWorkFenced. A worker whose claim was interrupted and re-claimed can never
//     settle the newer claim.
//   - Resume. Only a planned item of the current revision is resumable (Resumable); an item of another revision is
//     stale: it is never claimed under the new revision, and can be closed as skipped with WorkDetailStaleRevision.
//   - Coverage. Outcome is the coverage outcome of the last settled attempt (not_run before any); Detail an optional
//     fixed token and Evidence an optional opaque evidence reference, with the shapes of a CoverageEntry.

// WorkState is the lifecycle state of a durable work item (ADR 0022 C5).
type WorkState string

const (
	WorkPlanned WorkState = "planned"
	WorkRunning WorkState = "running"
	WorkDone    WorkState = "done"
	WorkFailed  WorkState = "failed"
	WorkSkipped WorkState = "skipped"
)

// Valid reports whether s is one of the five states.
func (s WorkState) Valid() bool {
	switch s {
	case WorkPlanned, WorkRunning, WorkDone, WorkFailed, WorkSkipped:
		return true
	}
	return false
}

// Terminal reports whether nothing leaves s.
func (s WorkState) Terminal() bool { return s == WorkDone || s == WorkFailed || s == WorkSkipped }

// workTransitions is the closed set of lifecycle transitions.
var workTransitions = map[WorkState][]WorkState{
	WorkPlanned: {WorkRunning, WorkSkipped},
	WorkRunning: {WorkPlanned, WorkDone, WorkFailed, WorkSkipped},
}

// ValidWorkTransition returns nil when an item may go from one state to the other, ErrWorkTransition otherwise.
func ValidWorkTransition(from, to WorkState) error {
	for _, s := range workTransitions[from] {
		if s == to {
			return nil
		}
	}
	return fmt.Errorf("%w: %s -> %s", ErrWorkTransition, from, to)
}

// Retry bounds of a durable work item. The attempts of one item are bounded like the retained attempts of one coverage
// pair, so every attempt of an item can be recorded in the coverage manifest.
const (
	DefaultWorkAttempts = 3
	MaxWorkAttempts     = MaxCoverageAttempts
)

// WorkKeyVersion namespaces the durable work item identity. It is hashed into every ID.
const WorkKeyVersion = "asm-work/v1"

// Fixed detail tokens of the model's own transitions.
const (
	WorkDetailTruncated     = "TRUNCATED"      // refused for the cap of the run: skipped, budget_exhausted
	WorkDetailStaleRevision = "STALE_REVISION" // planned under another scope or policy revision: skipped, not_run
)

// Errors of the durable work model.
var (
	ErrWorkTransition    = errors.New("asm: work item transition not allowed")
	ErrWorkFenced        = errors.New("asm: the work item was claimed again since this claim")
	ErrWorkStale         = errors.New("asm: the work item was planned under another scope or policy revision")
	ErrWorkCrossSchedule = errors.New("asm: the work item belongs to another schedule or run")
	ErrWorkRetryBound    = errors.New("asm: the work item has spent its attempts")
	ErrWorkInvalid       = errors.New("asm: invalid work item")
)

// WorkRevision is the effective revision a work item was planned under: the scope revision (an APIScopeRevision-style
// key) and the policy revision. Both are opaque tokens of 1 to 128 characters (A-Z, a-z, 0-9, '_', '-').
type WorkRevision struct {
	Scope  string
	Policy string
}

// Valid reports whether both revisions are well-formed tokens.
func (r WorkRevision) Valid() bool { return apiOpaqueID(r.Scope) && apiOpaqueID(r.Policy) }

// DurableWorkItem is one durable discovery work item (see the package comment above). Attempts is also the claim
// generation of the current or last claim.
type DurableWorkItem struct {
	ID          string
	ScheduleID  int64
	RunID       int64
	Item        WorkItem
	Revision    WorkRevision
	State       WorkState
	Attempts    int
	MaxAttempts int
	Outcome     CoverageOutcome
	Detail      string
	Evidence    string
}

// maxWorkOriginLen bounds Origin (the Key of the producing item: a kind and a host name or an endpoint key).
const maxWorkOriginLen = 320

// WorkItemID returns the identity of the item of schedule scheduleID planned under rev, after normalizeWorkItem.
func WorkItemID(scheduleID int64, rev WorkRevision, it WorkItem) (string, error) {
	if scheduleID <= 0 || !rev.Valid() {
		return "", ErrWorkInvalid
	}
	n, reason := normalizeWorkItem(it, scheduleID)
	if reason == PushCrossSchedule {
		return "", ErrWorkCrossSchedule
	}
	if reason != "" {
		return "", fmt.Errorf("%w: %s", ErrWorkInvalid, reason)
	}
	return apiKey(WorkKeyVersion, "work", scheduleID, rev.Scope, rev.Policy, n.Key())
}

// NewDurableWork returns the planned durable form of it, planned by run runID of schedule scheduleID under rev, with
// at most maxAttempts attempts (<= 0: DefaultWorkAttempts; above MaxWorkAttempts: MaxWorkAttempts). The item is
// normalized; its depth must be within [0, MaxDiscoveryDepth]. It does not decide scope: only items a DiscoveryQueue
// (with the run's classifier) accepted are meant to be made durable, and every claim is checked again by the gate when
// it runs (ADR 0021 rule 7).
func NewDurableWork(scheduleID, runID int64, rev WorkRevision, it WorkItem, maxAttempts int) (DurableWorkItem, error) {
	if runID <= 0 {
		return DurableWorkItem{}, ErrWorkInvalid
	}
	id, err := WorkItemID(scheduleID, rev, it)
	if err != nil {
		return DurableWorkItem{}, err
	}
	n, _ := normalizeWorkItem(it, scheduleID)
	if n.Depth < 0 || n.Depth > MaxDiscoveryDepth || len(n.Origin) > maxWorkOriginLen || !apiSafeText(n.Origin, maxWorkOriginLen) {
		return DurableWorkItem{}, fmt.Errorf("%w: depth or origin", ErrWorkInvalid)
	}
	if maxAttempts <= 0 {
		maxAttempts = DefaultWorkAttempts
	}
	if maxAttempts > MaxWorkAttempts {
		maxAttempts = MaxWorkAttempts
	}
	return DurableWorkItem{ID: id, ScheduleID: scheduleID, RunID: runID, Item: n, Revision: rev, State: WorkPlanned,
		MaxAttempts: maxAttempts, Outcome: CoverageNotRun}, nil
}

// retryableWork are the outcomes after which an item is planned again while attempts remain.
func retryableWork(o CoverageOutcome) bool {
	switch o {
	case CoverageFailed, CoverageTimeout, CoverageInterrupted, CoverageBudgetExhausted:
		return true
	}
	return false
}

// Validate checks that w is a consistent durable item: its ID is the identity of its schedule, revision and item, the
// item is canonical, its state, attempts and outcome agree. Used on every item read back from storage.
func (w DurableWorkItem) Validate() error {
	if w.RunID <= 0 {
		return fmt.Errorf("%w: run", ErrWorkInvalid)
	}
	n, err := NewDurableWork(w.ScheduleID, w.RunID, w.Revision, w.Item, w.MaxAttempts)
	if err != nil {
		return err
	}
	if n.ID != w.ID || n.Item != w.Item || n.MaxAttempts != w.MaxAttempts {
		return fmt.Errorf("%w: identity, canonical item or attempt bound", ErrWorkInvalid)
	}
	if !w.State.Valid() || w.Attempts < 0 || w.Attempts > w.MaxAttempts || !w.Outcome.Valid() ||
		!validCoverageDetail(w.Detail) || !validCoverageEvidence(w.Evidence) {
		return fmt.Errorf("%w: state, attempts or outcome", ErrWorkInvalid)
	}
	ok := false
	switch w.State {
	case WorkPlanned:
		ok = w.Attempts < w.MaxAttempts && (w.Attempts == 0 && w.Outcome == CoverageNotRun || w.Attempts > 0 && retryableWork(w.Outcome))
	case WorkRunning:
		ok = w.Attempts >= 1
	case WorkDone:
		ok = w.Attempts >= 1 && (w.Outcome == CoverageOK || w.Outcome == CoverageEmpty || w.Outcome == CoveragePartial)
	case WorkFailed:
		ok = w.Attempts == w.MaxAttempts && retryableWork(w.Outcome)
	case WorkSkipped:
		ok = w.Outcome == CoverageOutOfScope || w.Outcome == CoverageNotRun || w.Outcome == CoverageBudgetExhausted
	}
	if !ok {
		return fmt.Errorf("%w: state %s with %d of %d attempts and outcome %s", ErrWorkInvalid, w.State, w.Attempts, w.MaxAttempts, w.Outcome)
	}
	return nil
}

// Resumable reports whether w may be claimed by its run under the current revision rev: it is planned and was planned
// under rev. An item of another revision is stale and never resumable.
func (w DurableWorkItem) Resumable(rev WorkRevision) bool {
	return w.State == WorkPlanned && w.Revision == rev
}

// Claim starts the next attempt of w for run runID of schedule scheduleID under the current revision rev: running,
// one more attempt (its generation). ErrWorkCrossSchedule for another schedule or run, ErrWorkStale for another
// revision, ErrWorkTransition when w is not planned, ErrWorkRetryBound when its attempts are spent.
func (w DurableWorkItem) Claim(scheduleID, runID int64, rev WorkRevision) (DurableWorkItem, error) {
	if scheduleID != w.ScheduleID || runID != w.RunID {
		return w, ErrWorkCrossSchedule
	}
	if rev != w.Revision {
		return w, ErrWorkStale
	}
	if err := ValidWorkTransition(w.State, WorkRunning); err != nil {
		return w, err
	}
	if w.Attempts >= w.MaxAttempts {
		return w, ErrWorkRetryBound
	}
	w.State = WorkRunning
	w.Attempts++
	return w, nil
}

// Settle ends the claim of generation attempt with a coverage outcome: ok, empty and partial make w done,
// out_of_scope skipped, and a retryable outcome planned again while attempts remain or failed when they are spent.
// not_run is not an outcome of an attempt. detail and evidence are optional tokens of the CoverageEntry shapes.
// ErrWorkTransition when w is not running (a terminal item never changes), ErrWorkFenced when attempt is not the
// current claim's generation.
func (w DurableWorkItem) Settle(attempt int, outcome CoverageOutcome, detail, evidence string) (DurableWorkItem, error) {
	if w.State != WorkRunning {
		return w, fmt.Errorf("%w: settle of a %s item", ErrWorkTransition, w.State)
	}
	if attempt != w.Attempts {
		return w, ErrWorkFenced
	}
	if !outcome.Valid() || outcome == CoverageNotRun || !validCoverageDetail(detail) || !validCoverageEvidence(evidence) {
		return w, fmt.Errorf("%w: outcome, detail or evidence", ErrWorkInvalid)
	}
	switch {
	case outcome == CoverageOK || outcome == CoverageEmpty || outcome == CoveragePartial:
		w.State = WorkDone
	case outcome == CoverageOutOfScope:
		w.State = WorkSkipped
	case w.Attempts < w.MaxAttempts:
		w.State = WorkPlanned
	default:
		w.State = WorkFailed
	}
	w.Outcome, w.Detail, w.Evidence = outcome, detail, evidence
	return w, nil
}

// Interrupt ends the current claim of w as interrupted (the claiming process is gone, for example after a restart):
// planned again while attempts remain, failed otherwise. ErrWorkTransition when w is not running.
func (w DurableWorkItem) Interrupt() (DurableWorkItem, error) {
	return w.Settle(w.Attempts, CoverageInterrupted, "", "")
}

// Skip closes a planned item without an attempt: outcome out_of_scope (the gate refused it when it was due) or not_run
// with a fixed detail token (for example WorkDetailStaleRevision). ErrWorkTransition when w is not planned.
func (w DurableWorkItem) Skip(outcome CoverageOutcome, detail string) (DurableWorkItem, error) {
	if w.State != WorkPlanned {
		return w, fmt.Errorf("%w: skip of a %s item", ErrWorkTransition, w.State)
	}
	if outcome != CoverageOutOfScope && outcome != CoverageNotRun || !validCoverageDetail(detail) {
		return w, fmt.Errorf("%w: skip outcome or detail", ErrWorkInvalid)
	}
	w.State, w.Outcome, w.Detail, w.Evidence = WorkSkipped, outcome, detail, ""
	return w, nil
}

// Truncate records a new planned item that the run's cap refused: skipped, budget_exhausted, WorkDetailTruncated, so
// that the truncation is explicit item by item and never silent.
func (w DurableWorkItem) Truncate() (DurableWorkItem, error) {
	if w.State != WorkPlanned || w.Attempts != 0 {
		return w, fmt.Errorf("%w: truncation of a %s item", ErrWorkTransition, w.State)
	}
	w.State, w.Outcome, w.Detail, w.Evidence = WorkSkipped, CoverageBudgetExhausted, WorkDetailTruncated, ""
	return w, nil
}

// SortWork orders items as a DiscoveryQueue yields them (depth, kind, target, then the endpoint fields), then by ID.
func SortWork(items []DurableWorkItem) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if workLess(a.Item, b.Item) {
			return true
		}
		if workLess(b.Item, a.Item) {
			return false
		}
		return a.ID < b.ID
	})
}

// ResumableWork returns the items of items that are resumable under rev, in the order of SortWork.
func ResumableWork(items []DurableWorkItem, rev WorkRevision) []DurableWorkItem {
	var out []DurableWorkItem
	for _, w := range items {
		if w.Resumable(rev) {
			out = append(out, w)
		}
	}
	SortWork(out)
	return out
}
