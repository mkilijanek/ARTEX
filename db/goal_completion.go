package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Goal proof and task completion (issue #249).
//
// ProveGoal links a piece of evidence to a goal and marks the goal met in ONE
// transaction, after the server (not the model) has validated the goal and the
// evidence. GoalCompletion is the single, server-owned predicate for "all goals of
// this task are met"; it reads the whole goal set, never a truncated page.
//
// Neither function trusts a model-supplied reason. A fact's declared `source` is
// only one input of the evidence check: it is combined with the server-set `origin`
// column, the node state and the stored confidence.

// Machine-readable reasons returned by ProveGoal and GoalCompletion. They are stable
// strings: tools, logs and tests match on them.
const (
	GoalReasonGoalNotFound       = "goal_not_found"
	GoalReasonEvidenceNotFound   = "evidence_not_found"
	GoalReasonEvidenceNotVisible = "evidence_not_visible"
	GoalReasonEvidenceKind       = "evidence_kind"
	GoalReasonEvidenceIneligible = "evidence_ineligible"
	GoalReasonGoalsOpen          = "goals_open"
	GoalReasonNoGoals            = "no_goals"
)

// GoalProofError is a refusal with a stable code. A refusal changes nothing.
type GoalProofError struct {
	Code   string
	Detail string
}

func (e *GoalProofError) Error() string {
	if e.Detail == "" {
		return e.Code
	}
	return e.Code + ": " + e.Detail
}

// GoalProofCode returns the stable code of a refusal, or "" for any other error.
func GoalProofCode(err error) string {
	var pe *GoalProofError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func goalRefuse(code, detail string) error { return &GoalProofError{Code: code, Detail: detail} }

// GoalProofResult reports what ProveGoal did.
type GoalProofResult struct {
	// Changed is false when the same proof was already stored and the goal was already
	// met (an idempotent retry): nothing was written.
	Changed bool
	// EdgeAdded / StateChanged say which of the two writes happened.
	EdgeAdded    bool
	StateChanged bool
}

// factSourcesAsEvidence are the declared fact sources that name an observation of the
// target or of the world. `inference` (also the default for a fact with no source) and
// anything unknown is an assertion, not an observation.
var factSourcesAsEvidence = map[string]bool{
	"target_response":   true,
	"tool_output":       true,
	"third_party_intel": true,
}

// nonWorkerOrigins are the server-set writers that are not a worker: the planner that
// judges the goal, the operator and the main agent (`operator`, `main_agent`, legacy `human`), the orchestrator and
// the system. Worker names are built by the engine ("work#N"), so a prefix cannot be
// used; an unknown writer name is treated as a worker and the other checks still apply.
var nonWorkerOrigins = map[string]bool{"": true, "planner": true, "system": true, "main": true,
	OriginOperator: true, OriginMainAgent: true, OriginOrchestrator: true, OriginLegacyHuman: true, "goals": true, "seed": true}

func workerOrigin(origin string) bool {
	return !nonWorkerOrigins[strings.ToLower(strings.TrimSpace(origin))]
}

// EvidenceEligibility decides, from server-held metadata only, whether a stored node
// may prove a goal. It returns "" when eligible, otherwise a short reason. The model's
// reason string never reaches it.
//
//   - finding: written by a worker, and needs a findings row that was not triaged away (false positive, ignored,
//     duplicate). The row is written by report_finding, not by the declared payload.
//   - fact: not the task root; written by a worker (server-set origin, see workerOrigin); a declared
//     source that names an observation (not inference); confidence "observed".
//
// A node that fails is review-required, not rejected as false: the operator can still
// complete the task by hand.
func EvidenceEligibility(kind, state, origin string, payload json.RawMessage, findingStatus string, hasFindingRow bool) string {
	switch kind {
	case KindFinding:
		if !workerOrigin(origin) {
			return "finding was not written by a worker"
		}
		if !hasFindingRow {
			return "finding has no stored finding record"
		}
		switch findingStatus {
		case FindingFalsePositive, FindingIgnored, FindingDuplicate:
			return "finding is triaged as " + findingStatus
		}
		return ""
	case KindFact:
		if state == StateOrigin {
			return "the task root fact is operator input, not evidence"
		}
		if !workerOrigin(origin) {
			return "fact was not written by a worker"
		}
		var p struct {
			Source     string `json:"source"`
			Confidence string `json:"confidence"`
		}
		_ = json.Unmarshal(payload, &p)
		if !factSourcesAsEvidence[strings.ToLower(strings.TrimSpace(p.Source))] {
			return "fact source is not an observation (inference or unknown)"
		}
		if strings.ToLower(strings.TrimSpace(p.Confidence)) != "observed" {
			return "fact confidence is not observed"
		}
		return ""
	}
	return "node kind cannot be evidence"
}

// ProveGoal validates goalID (a goal of this exploration) and evidenceID (a fact or
// finding of this exploration or of a directly related task), then, in one
// transaction, inserts the proves edge and marks the goal met. Any failure rolls back
// both writes. The goal row is locked for the duration, so concurrent proofs of one
// goal serialize and a retry is idempotent. Eligibility refusals are *GoalProofError.
func (s *ExplorationStore) ProveGoal(ctx context.Context, goalID, evidenceID int64) (GoalProofResult, error) {
	var res GoalProofResult
	sources, err := s.DirectSourceStores()
	if err != nil {
		return res, fmt.Errorf("resolve related tasks: %w", err)
	}
	visible := map[int64]bool{s.expID: true}
	for _, src := range sources {
		visible[src.Task.ExplorationID] = true
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()

	var goalState string
	err = tx.QueryRowContext(ctx, `SELECT state FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind=$3 FOR UPDATE`, goalID, s.expID, KindGoal).Scan(&goalState)
	if err == sql.ErrNoRows {
		return res, goalRefuse(GoalReasonGoalNotFound, "goal_id must be a goal node of this task")
	}
	if err != nil {
		return res, err
	}

	var evExp int64
	var evKind, evState, evOrigin string
	var evPayload []byte
	err = tx.QueryRowContext(ctx, `SELECT exploration_id, kind, state, COALESCE(origin,''), payload
FROM exploration_nodes WHERE id=$1 FOR SHARE`, evidenceID).Scan(&evExp, &evKind, &evState, &evOrigin, &evPayload)
	if err == sql.ErrNoRows {
		return res, goalRefuse(GoalReasonEvidenceNotFound, "evidence_id does not exist")
	}
	if err != nil {
		return res, err
	}
	if !visible[evExp] {
		// Same answer as a missing node: do not reveal that it exists elsewhere.
		return res, goalRefuse(GoalReasonEvidenceNotVisible, "evidence must belong to this task or a directly related task")
	}
	if evKind != KindFact && evKind != KindFinding {
		return res, goalRefuse(GoalReasonEvidenceKind, "evidence_id must be a fact or finding node")
	}
	var findingStatus string
	hasRow := false
	if evKind == KindFinding {
		err = tx.QueryRowContext(ctx, `SELECT status FROM findings WHERE node_id=$1 ORDER BY id LIMIT 1`, evidenceID).Scan(&findingStatus)
		if err == nil {
			hasRow = true
		} else if err != sql.ErrNoRows {
			return res, err
		}
	}
	if why := EvidenceEligibility(evKind, evState, evOrigin, evPayload, findingStatus, hasRow); why != "" {
		return res, goalRefuse(GoalReasonEvidenceIneligible, why)
	}

	r, err := tx.ExecContext(ctx, `
INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4)
ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`, s.expID, evidenceID, RelProves, goalID)
	if err != nil {
		return res, fmt.Errorf("link proof: %w", err)
	}
	if n, _ := r.RowsAffected(); n > 0 {
		res.EdgeAdded = true
	}
	if goalState != "met" {
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET state='met', blocked_reason=NULL, content_version=content_version+1
WHERE id=$1 AND exploration_id=$2 AND kind=$3`, goalID, s.expID, KindGoal); err != nil {
			return res, fmt.Errorf("mark goal met: %w", err)
		}
		res.StateChanged = true
	}
	if err := tx.Commit(); err != nil {
		return GoalProofResult{}, err
	}
	res.Changed = res.EdgeAdded || res.StateChanged
	return res, nil
}

// GoalCompletionVerdict is the server's answer to "may this task be judged complete
// from its goals".
type GoalCompletionVerdict struct {
	Complete bool `json:"complete"`
	// Reason is "" when Complete, else GoalReasonNoGoals or GoalReasonGoalsOpen.
	Reason string `json:"reason,omitempty"`
	Total  int    `json:"total"`
	Open   int    `json:"open"`
	// MetWithoutProof counts met goals with no proves edge: historical rows written
	// before ProveGoal was atomic. They are reported, never reopened and never block.
	MetWithoutProof int `json:"met_without_proof"`
}

// GoalCompletion reads the authoritative goal set of this exploration in a single
// statement (one snapshot, no page limit). A task with no goals is never complete:
// absence of goals is not success, so it needs an operator decision.
func (s *ExplorationStore) GoalCompletion(ctx context.Context) (GoalCompletionVerdict, error) {
	return goalCompletion(ctx, s.db, s.expID)
}

// goalCompletionQuerier is satisfied by *DB and *sql.Tx, so the terminal transition
// (CompleteTaskIfGoalsMet) evaluates the same predicate inside its own transaction.
type goalCompletionQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func goalCompletion(ctx context.Context, q goalCompletionQuerier, expID int64) (GoalCompletionVerdict, error) {
	var v GoalCompletionVerdict
	err := q.QueryRowContext(ctx, `
SELECT count(*),
       count(*) FILTER (WHERE g.state <> 'met'),
       count(*) FILTER (WHERE g.state = 'met' AND NOT EXISTS (
           SELECT 1 FROM exploration_edges e
           WHERE e.exploration_id=g.exploration_id AND e.dst_id=g.id AND e.rel=$2))
FROM exploration_nodes g WHERE g.exploration_id=$1 AND g.kind=$3`, expID, RelProves, KindGoal).Scan(&v.Total, &v.Open, &v.MetWithoutProof)
	if err != nil {
		return v, err
	}
	switch {
	case v.Total == 0:
		v.Reason = GoalReasonNoGoals
	case v.Open > 0:
		v.Reason = GoalReasonGoalsOpen
	default:
		v.Complete = true
	}
	return v, nil
}
