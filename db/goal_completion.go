package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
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
	// GoalReasonValidationRequired: the evidence was observed, but only as content a target
	// returned (one observation); it needs a second, independent observation or the
	// operator's approval before it can complete a goal (#966).
	GoalReasonValidationRequired = "validation_required"
	GoalReasonGoalsOpen          = "goals_open"
	GoalReasonNoGoals            = "no_goals"
)

// GoalProofError is a refusal with a stable code. A refusal changes nothing.
type GoalProofError struct {
	Code   string
	Detail string
	// Review is set with GoalReasonValidationRequired: what the operator would be asked
	// to approve, and the digest that binds an approval to exactly that content.
	Review *ProofReview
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
//
// target_response is not among them: content the target returned can be planted by the
// target itself, so it never proves a goal on its own (#842, upstream #124); a
// vulnerability it shows is reported as a finding, which has its own checks.
var factSourcesAsEvidence = map[string]bool{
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
//     source that names an observation (not inference, not target_response); confidence "observed".
//     ProveGoal additionally requires factEvidenceBinding (recorded tool output of its intent).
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
		src := strings.ToLower(strings.TrimSpace(p.Source))
		if src == "target_response" {
			return "fact source is target_response: content the target returned could have been planted by it; report a finding instead"
		}
		if !factSourcesAsEvidence[src] {
			return "fact source is not an observation (inference or unknown)"
		}
		if strings.ToLower(strings.TrimSpace(p.Confidence)) != "observed" {
			return "fact confidence is not observed"
		}
		return ""
	}
	return "node kind cannot be evidence"
}

// minBoundEvidenceRunes is the shortest evidence line that can bind a fact to a tool
// result: shorter fragments ("200", "OK") occur in almost any output.
const minBoundEvidenceRunes = 8

// factEvidenceLines splits a fact's evidence and detail into candidate lines: one per
// text line, and the parts of a line around the separators models use to put a command
// and its output on one line ("→", "->", " | ").
func factEvidenceLines(texts ...string) []string {
	var out []string
	seen := map[string]bool{}
	for _, text := range texts {
		for _, line := range strings.Split(text, "\n") {
			parts := []string{line}
			for _, sep := range []string{"\u2192", "->", " | "} {
				var next []string
				for _, p := range parts {
					next = append(next, strings.Split(p, sep)...)
				}
				parts = next
			}
			for _, p := range parts {
				p = strings.TrimSpace(p)
				if utf8.RuneCountInString(p) >= minBoundEvidenceRunes && !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		}
	}
	return out
}

// jsonStringForms returns how line appears inside a JSON-encoded tool input: the raw
// text, and its JSON string escaping with and without HTML escaping.
func jsonStringForms(line string) []string {
	forms := []string{line}
	for _, html := range []bool{true, false} {
		var b strings.Builder
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(html)
		if err := enc.Encode(line); err == nil {
			f := strings.TrimSuffix(b.String(), "\n")
			f = strings.TrimSuffix(strings.TrimPrefix(f, `"`), `"`)
			if f != line {
				forms = append(forms, f)
			}
		}
	}
	return forms
}

// Origins of an observation (#966). "target" is content a tool fetched from outside
// ARTEX (a shell command, a fetch, an HTTP custom tool, a browser, an MCP server, any
// tool not listed below): the target can have planted it. "artex" is ARTEX's own state
// read back by a tool that reports nothing from a target.
const (
	OriginTarget = "target"
	OriginARTEX  = "artex"
)

// artexDerivedTools is the allowlist of tools whose output is ARTEX's own state and can carry
// no text a model or a target wrote. It is empty on purpose: list_goals returns the goal text
// the planner wrote, the graph and worker-trace tools return worker text quoting the target, and
// every other tool reads the outside world. An entry is added only with a review of what its
// output can contain. Every tool not listed, including one this list has never heard of, is
// target-derived: the classification fails closed.
var artexDerivedTools = map[string]bool{}

// ObservationOrigin classifies the tool that produced a recorded result.
func ObservationOrigin(tool string) string {
	if artexDerivedTools[strings.ToLower(strings.TrimSpace(tool))] {
		return OriginARTEX
	}
	return OriginTarget
}

// Validation says what let an evidence pass.
const (
	ValidationARTEX       = "artex_state"              // an observation of ARTEX's own state
	ValidationIndependent = "independent_observations" // two observations by different tools or intents
	ValidationApproval    = "operator_approval"        // the operator approved exactly this evidence
)

// EvidenceObservation is one recorded tool result that quotes the fact's evidence.
type EvidenceObservation struct {
	ActivityID int64  `json:"activity_id"`
	IntentID   int64  `json:"intent_id"`
	Tool       string `json:"tool"`
	Origin     string `json:"origin"`
}

// ProofReview is the server-derived provenance of a fact's evidence: read from the
// recorded activity rows, never from anything the model wrote on the fact.
type ProofReview struct {
	EvidenceID   int64                 `json:"evidence_id"`
	Observations []EvidenceObservation `json:"observations"`
	// Digest binds an approval to this goal, this fact content and these observations.
	Digest string `json:"digest"`
}

// validated reports how the observations validate the evidence, or "" when they do not:
// an ARTEX-derived observation, or two observations that differ in tool or in intent.
func (r ProofReview) validated() string {
	keys := map[string]bool{}
	for _, o := range r.Observations {
		if o.Origin == OriginARTEX {
			return ValidationARTEX
		}
		keys[fmt.Sprintf("%s\x00%d", strings.ToLower(strings.TrimSpace(o.Tool)), o.IntentID)] = true
	}
	if len(keys) >= 2 {
		return ValidationIndependent
	}
	return ""
}

// maxObservations bounds how many matching results one evidence line is collected from.
const maxObservations = 50

// factEvidenceBinding is the server-side provenance check of a fact used as goal
// evidence (#842, GHSA-592j-hmmj-89jw class). The declared source and confidence are
// the model's words; this ties them to what the platform recorded:
//
//   - the fact must be yielded by an intent (intent -yields-> fact) of its exploration;
//   - at least one evidence/detail line must occur verbatim in a successful tool_result
//     activity recorded for that intent;
//   - that line must not occur in any tool_use input recorded in the exploration before
//     that result (raw or JSON-escaped): text the agent itself fed to a tool (echo, printf,
//     a heredoc, a file it wrote) is not an observation when it comes back. Inputs after
//     the result (the record_fact call quoting it, prove_goal) are not considered.
//
// It returns "" when bound, else a reason, and every such observation with its tool,
// intent and origin (#966). It reads only recorded rows; the model's reason string never
// reaches it.
func factEvidenceBinding(ctx context.Context, tx *sql.Tx, expID, factID int64, payload json.RawMessage) (string, []EvidenceObservation, error) {
	var p struct {
		Evidence string `json:"evidence"`
		Detail   string `json:"detail"`
	}
	_ = json.Unmarshal(payload, &p)
	lines := factEvidenceLines(p.Evidence, p.Detail)
	if len(lines) == 0 {
		return fmt.Sprintf("fact has no evidence line of at least %d characters quoting recorded tool output", minBoundEvidenceRunes), nil, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT src_id FROM exploration_edges WHERE exploration_id=$1 AND dst_id=$2 AND rel=$3`,
		expID, factID, RelYields)
	if err != nil {
		return "", nil, err
	}
	var intents []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return "", nil, err
		}
		intents = append(intents, id)
	}
	if err := rows.Close(); err != nil {
		return "", nil, err
	}
	if len(intents) == 0 {
		return "fact is not linked to the intent that produced it, so its evidence cannot be tied to recorded tool output", nil, nil
	}
	type result struct {
		id, intent int64
		tool       string
	}
	echoed := false
	var obs []EvidenceObservation
	seen := map[int64]bool{}
	for _, line := range lines {
		rows, err := tx.QueryContext(ctx, `SELECT id, node_id, COALESCE(tool,'') FROM activity
WHERE exploration_id=$1 AND node_id = ANY($2::bigint[]) AND kind='tool_result' AND NOT is_error
  AND strpos(COALESCE(detail,''), $3) > 0
ORDER BY id LIMIT $4`, expID, intents, line, maxObservations)
		if err != nil {
			return "", nil, err
		}
		var results []result
		for rows.Next() {
			var r result
			if err := rows.Scan(&r.id, &r.intent, &r.tool); err != nil {
				_ = rows.Close()
				return "", nil, err
			}
			results = append(results, r)
		}
		if err := rows.Close(); err != nil {
			return "", nil, err
		}
		for _, r := range results {
			var inInput bool
			for _, form := range jsonStringForms(line) {
				if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM activity
WHERE exploration_id=$1 AND kind='tool_use' AND id < $3 AND strpos(COALESCE(detail,''), $2) > 0)`, expID, form, r.id).Scan(&inInput); err != nil {
					return "", nil, err
				}
				if inInput {
					break
				}
			}
			if inInput {
				echoed = true
				continue
			}
			if !seen[r.id] {
				seen[r.id] = true
				obs = append(obs, EvidenceObservation{ActivityID: r.id, IntentID: r.intent, Tool: r.tool, Origin: ObservationOrigin(r.tool)})
			}
		}
	}
	if len(obs) > 0 {
		sort.Slice(obs, func(i, j int) bool { return obs[i].ActivityID < obs[j].ActivityID })
		return "", obs, nil
	}
	if echoed {
		return "the evidence quotes text that was written into a tool's input in this task; text the agent supplied is not an observation", nil, nil
	}
	return "the evidence does not quote any line of the recorded tool output of the fact's intent", nil, nil
}

// proofDigest binds an approval to the goal's text, the fact's content (and version) and
// the observations the operator was shown.
func proofDigest(goalID int64, goalPayload []byte, factID int64, factPayload []byte, version int, obs []EvidenceObservation) string {
	b, _ := json.Marshal(struct {
		Goal    int64                 `json:"goal"`
		GoalP   json.RawMessage       `json:"goal_payload"`
		Fact    int64                 `json:"fact"`
		FactP   json.RawMessage       `json:"fact_payload"`
		Version int                   `json:"version"`
		Obs     []EvidenceObservation `json:"obs"`
	}{goalID, json.RawMessage(goalPayload), factID, json.RawMessage(factPayload), version, obs})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// GoalProofOptions are the inputs of ProveGoalWith that are not the goal and evidence.
type GoalProofOptions struct {
	// ApprovedDigest is the ProofReview.Digest the operator approved. Evidence that is
	// only target-derived and unvalidated passes when, and only when, the digest computed
	// in the proof's own transaction equals it.
	ApprovedDigest string
}

// ProveGoal validates goalID (a goal of this exploration) and evidenceID (a fact or
// finding of this exploration or of a directly related task), then, in one
// transaction, inserts the proves edge and marks the goal met. Any failure rolls back
// both writes. The goal row is locked for the duration, so concurrent proofs of one
// goal serialize and a retry is idempotent. Eligibility refusals are *GoalProofError.
func (s *ExplorationStore) ProveGoal(ctx context.Context, goalID, evidenceID int64) (GoalProofResult, error) {
	return s.ProveGoalWith(ctx, goalID, evidenceID, GoalProofOptions{})
}

// ProveGoalWith is ProveGoal with the operator's approval, if there is one. Evidence
// whose only support is content a target returned completes a goal only through
// independent validation (a second observation by a different tool or intent) or an
// approval of exactly this goal, fact content and set of observations (#966,
// GHSA-592j-hmmj-89jw): a refusal carries GoalReasonValidationRequired and the review to
// show the operator.
func (s *ExplorationStore) ProveGoalWith(ctx context.Context, goalID, evidenceID int64, opts GoalProofOptions) (GoalProofResult, error) {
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
	var goalPayload []byte
	err = tx.QueryRowContext(ctx, `SELECT state, payload FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind=$3 FOR UPDATE`, goalID, s.expID, KindGoal).Scan(&goalState, &goalPayload)
	if err == sql.ErrNoRows {
		return res, goalRefuse(GoalReasonGoalNotFound, "goal_id must be a goal node of this task")
	}
	if err != nil {
		return res, err
	}

	var evExp int64
	var evKind, evState, evOrigin string
	var evPayload []byte
	var evVersion int
	err = tx.QueryRowContext(ctx, `SELECT exploration_id, kind, state, COALESCE(origin,''), payload, content_version
FROM exploration_nodes WHERE id=$1 FOR SHARE`, evidenceID).Scan(&evExp, &evKind, &evState, &evOrigin, &evPayload, &evVersion)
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
	var proof map[string]any
	if evKind == KindFact {
		why, obs, err := factEvidenceBinding(ctx, tx, evExp, evidenceID, evPayload)
		if err != nil {
			return res, err
		}
		if why != "" {
			return res, goalRefuse(GoalReasonEvidenceIneligible, why)
		}
		review := ProofReview{EvidenceID: evidenceID, Observations: obs,
			Digest: proofDigest(goalID, goalPayload, evidenceID, evPayload, evVersion, obs)}
		validation := review.validated()
		if validation == "" {
			if opts.ApprovedDigest == "" || opts.ApprovedDigest != review.Digest {
				e := goalRefuse(GoalReasonValidationRequired, "the evidence is content the target returned and has one observation; it needs a second observation by a different tool or intent, or the operator's approval").(*GoalProofError)
				e.Review = &review
				return res, e
			}
			validation = ValidationApproval
		}
		proof = map[string]any{"evidence_id": evidenceID, "validation": validation, "observations": obs}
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
		// The provenance of the evidence is stored with the goal it completed (JSON in the
		// existing payload column, no schema change); only the server writes it.
		pj := []byte("null")
		if proof != nil {
			pj, _ = json.Marshal(proof)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET state='met', blocked_reason=NULL, content_version=content_version+1,
  payload = CASE WHEN $4::jsonb = 'null'::jsonb THEN payload ELSE payload || jsonb_build_object('proof', $4::jsonb) END
WHERE id=$1 AND exploration_id=$2 AND kind=$3`, goalID, s.expID, KindGoal, string(pj)); err != nil {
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
