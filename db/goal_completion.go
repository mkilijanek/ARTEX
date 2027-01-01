package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Goal proof and task completion (issue #249).
//
// ProveGoal links a piece of evidence to a goal and marks the goal met in ONE
// transaction, after the server (not the model) has validated the goal and the
// evidence. GoalCompletion is the single, server-owned predicate for "all goals of
// this task are met"; it reads the whole goal set, never a truncated page.
//
// No path marks a goal met on its own: observed tool output is not trustworthy evidence by
// itself, so every proof needs a person's approval of exactly that evidence (#966). The
// automatic checks can only refuse; they run before anyone is asked.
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
	// GoalReasonValidationRequired: the evidence passed the automatic filters; only a
	// person's approval of exactly this evidence can complete the goal (#966).
	GoalReasonValidationRequired = "validation_required"
	// GoalReasonEvidenceDenied: a person already rejected this evidence for this goal.
	GoalReasonEvidenceDenied = "evidence_denied"
	GoalReasonGoalsOpen      = "goals_open"
	GoalReasonNoGoals        = "no_goals"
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

// nonEvidenceTools produce no evidence (#966): their results are ARTEX's own state read
// back (a goal's text returned by list_goals is not an observation of it), text a model
// wrote (a subagent's answer), or local files, which the agent may have written first.
// Names are lower case. The list only refuses: a tool that is not listed gets no trust
// from that, every proof still needs a person's approval. A new ARTEX tool must be added
// here (agent and server tests enumerate the registered tools).
var nonEvidenceTools = map[string]bool{}

func init() {
	for _, n := range strings.Fields(`
		graph_overview list_goals list_facts list_findings node_detail expand_digest get_worker_output get_worker_trace
		list_worker_traces search_all_worker_traces add_hint add_intent kill_work steer_work prove_goal goal_met
		record_fact report_finding set_goals set_constraints insert_assets list_assets list_companies add_company_scope
		add_task_scope list_untested_assets save_task_credential list_task_credentials

		list_tasks get_task_graph get_task_node_detail list_task_findings list_task_worker_traces get_task_worker_trace
		search_task_worker_traces spawn_task add_task_hint pause_task ask_operator list_llm_profiles delete_assets_by_host
		bind_finding_traffic get_finding_traffic update_finding_report create_skill update_skill_file create_mcp update_mcp
		mcp_status create_custom_tool update_custom_tool get_detection_trace get_detection_traffic
		get_finding_detection_context record_detection_rule record_detection_result get_finding_retest_context
		record_finding_retest_result asm_get_context asm_get_baseline asm_record_asset asm_record_finding asm_finish_run
		traffic_search traffic_get traffic_blob

		read grep glob ls write edit multiedit todowrite tasklist taskstop agent askuserquestion skill searchextratools sleep`) {
		nonEvidenceTools[n] = true
	}
}

// CountsAsEvidence reports whether a recorded result of tool may be quoted as goal
// evidence. A result with no tool name does not.
func CountsAsEvidence(tool string) bool {
	t := strings.ToLower(strings.TrimSpace(tool))
	return t != "" && !nonEvidenceTools[t]
}

// ValidationApproval is the only thing that lets an evidence complete a goal.
const ValidationApproval = "operator_approval"

// ApprovalToolName is the tool name of a goal-proof approval row (intercept_pending).
const ApprovalToolName = "prove_goal"

// GoalApprovalMessage is the reason of a goal-proof approval row. The store accepts only
// rows that carry it: an approval of another prove_goal row (an interception rule's or the
// model judge's "ask" about a raw tool call, whose input the model wrote) is not a decision
// about any evidence.
const GoalApprovalMessage = "A goal would be marked met. Observed tool output is not proof on its own (a target can plant it, and the agent wrote the summary), so a person must approve exactly the evidence shown."

// EvidenceObservation is one recorded tool result that quotes the fact's evidence.
type EvidenceObservation struct {
	ActivityID   int64  `json:"activity_id"`
	IntentID     int64  `json:"intent_id"`
	Tool         string `json:"tool"`
	ResultSHA256 string `json:"result_sha256"`
}

// ProofReview is what a person is asked to approve. Observations and lines are read from
// the recorded activity rows, never from anything the model wrote on the fact; Finding is
// the stored finding record, which the model did write.
type ProofReview struct {
	EvidenceID   int64                 `json:"evidence_id"`
	EvidenceKind string                `json:"evidence_kind"`
	Observations []EvidenceObservation `json:"observations"`
	QuotedLines  []string              `json:"quoted_lines,omitempty"`
	Finding      map[string]string     `json:"finding,omitempty"`
	// Digest binds an approval to this goal, this evidence content and these observations.
	Digest string `json:"digest"`
	// GoalDigest and EvidenceDigest key a rejection: the goal (id and text) and what was
	// quoted, whichever fact node quotes it.
	GoalDigest     string `json:"goal_digest"`
	EvidenceDigest string `json:"evidence_digest"`
}

// maxObservations bounds how many matching results one evidence line is collected from.
const maxObservations = 50

// adjacentLiterals are the seams of a string built from literal pieces: "a""b", 'a' + 'b'.
var adjacentLiterals = regexp.MustCompile(`["'][ \t]*\+?[ \t]*["']`)

var quoteChars = strings.NewReplacer(`"`, "", `'`, "", `\`, "")

// unquoted drops the quoting and escaping a shell or a script removes from a literal.
func unquoted(s string) string {
	return quoteChars.Replace(strings.ReplaceAll(s, "\\\n", ""))
}

// inputTexts returns the forms of a recorded tool input the echo check searches: the raw
// text, every decoded JSON string (so a \uXXXX escape hides nothing) and each of them
// unquoted, with and without joining adjacent literals. It is a heuristic that only
// refuses: text assembled at run time (base64, variables, printf formats) passes it and
// is left to the person who decides.
func inputTexts(detail string) (raw string, normal string) {
	texts := []string{detail}
	var v any
	if json.Unmarshal([]byte(detail), &v) == nil {
		var walk func(any)
		walk = func(x any) {
			switch x := x.(type) {
			case string:
				texts = append(texts, x)
			case []any:
				for _, e := range x {
					walk(e)
				}
			case map[string]any:
				for k, e := range x {
					texts = append(texts, k)
					walk(e)
				}
			}
		}
		walk(v)
	}
	var n strings.Builder
	for _, t := range texts {
		n.WriteString(unquoted(t))
		n.WriteByte('\n')
		n.WriteString(unquoted(adjacentLiterals.ReplaceAllString(t, "")))
		n.WriteByte('\n')
	}
	return strings.Join(texts, "\n"), n.String()
}

// echoedSince returns, per line, the id of the first tool_use input before maxID that
// contains it: text the agent itself fed to a tool is not an observation when it comes
// back.
func echoedSince(ctx context.Context, tx *sql.Tx, expID, maxID int64, lines []string) (map[string]int64, error) {
	first := map[string]int64{}
	rows, err := tx.QueryContext(ctx, `SELECT id, COALESCE(detail,'') FROM activity
WHERE exploration_id=$1 AND kind='tool_use' AND id < $2 ORDER BY id`, expID, maxID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for len(first) < len(lines) && rows.Next() {
		var id int64
		var detail string
		if err := rows.Scan(&id, &detail); err != nil {
			return nil, err
		}
		raw, normal := inputTexts(detail)
		for _, line := range lines {
			if first[line] == 0 && (strings.Contains(raw, line) || strings.Contains(normal, unquoted(line))) {
				first[line] = id
			}
		}
	}
	return first, rows.Err()
}

func proofHash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// factEvidenceBinding is the server-side provenance check of a fact used as goal
// evidence (#842, GHSA-592j-hmmj-89jw class). The declared source and confidence are
// the model's words; this ties them to what the platform recorded:
//
//   - the fact must be yielded by an intent (intent -yields-> fact) of its exploration;
//   - at least one evidence/detail line must occur verbatim in a successful tool_result
//     activity recorded for that intent, of a tool whose results count (CountsAsEvidence);
//   - that line must not occur in any tool_use input recorded in the exploration before
//     that result (see inputTexts). Inputs after the result (the record_fact call quoting
//     it, prove_goal) are not considered.
//
// It returns "" when bound, else a reason, with every such observation and the lines they
// quote. Passing it proves nothing: it only decides what a person may be asked about.
func factEvidenceBinding(ctx context.Context, tx *sql.Tx, expID, factID int64, payload json.RawMessage) (string, []EvidenceObservation, []string, error) {
	var p struct {
		Evidence string `json:"evidence"`
		Detail   string `json:"detail"`
	}
	_ = json.Unmarshal(payload, &p)
	lines := factEvidenceLines(p.Evidence, p.Detail)
	if len(lines) == 0 {
		return fmt.Sprintf("fact has no evidence line of at least %d characters quoting recorded tool output", minBoundEvidenceRunes), nil, nil, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT src_id FROM exploration_edges WHERE exploration_id=$1 AND dst_id=$2 AND rel=$3`,
		expID, factID, RelYields)
	if err != nil {
		return "", nil, nil, err
	}
	var intents []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return "", nil, nil, err
		}
		intents = append(intents, id)
	}
	if err := rows.Close(); err != nil {
		return "", nil, nil, err
	}
	if len(intents) == 0 {
		return "fact is not linked to the intent that produced it, so its evidence cannot be tied to recorded tool output", nil, nil, nil
	}
	excluded := make([]string, 0, len(nonEvidenceTools))
	for n := range nonEvidenceTools {
		excluded = append(excluded, n)
	}
	type hit struct {
		line string
		obs  EvidenceObservation
	}
	var hits []hit
	var maxID int64
	for _, line := range lines {
		rows, err := tx.QueryContext(ctx, `SELECT id, node_id, tool, detail FROM activity
WHERE exploration_id=$1 AND node_id = ANY($2::bigint[]) AND kind='tool_result' AND NOT is_error
  AND COALESCE(trim(tool),'') <> '' AND lower(trim(tool)) <> ALL($5::text[])
  AND strpos(COALESCE(detail,''), $3) > 0
ORDER BY id LIMIT $4`, expID, intents, line, maxObservations, excluded)
		if err != nil {
			return "", nil, nil, err
		}
		for rows.Next() {
			var o EvidenceObservation
			var detail string
			if err := rows.Scan(&o.ActivityID, &o.IntentID, &o.Tool, &detail); err != nil {
				_ = rows.Close()
				return "", nil, nil, err
			}
			o.ResultSHA256 = proofHash([]byte(detail))
			hits = append(hits, hit{line, o})
			maxID = max(maxID, o.ActivityID)
		}
		if err := rows.Close(); err != nil {
			return "", nil, nil, err
		}
	}
	if len(hits) == 0 {
		return "the evidence does not quote any line of the recorded tool output of the fact's intent (results of ARTEX's own tools, subagents and local file reads do not count)", nil, nil, nil
	}
	echo, err := echoedSince(ctx, tx, expID, maxID, lines)
	if err != nil {
		return "", nil, nil, err
	}
	var obs []EvidenceObservation
	var quoted []string
	seenObs, seenLine := map[int64]bool{}, map[string]bool{}
	for _, h := range hits {
		if at := echo[h.line]; at != 0 && at < h.obs.ActivityID {
			continue
		}
		if !seenObs[h.obs.ActivityID] {
			seenObs[h.obs.ActivityID] = true
			obs = append(obs, h.obs)
		}
		if !seenLine[h.line] {
			seenLine[h.line] = true
			quoted = append(quoted, h.line)
		}
	}
	if len(obs) == 0 {
		return "the evidence quotes text that was written into a tool's input in this task; text the agent supplied is not an observation", nil, nil, nil
	}
	sort.Slice(obs, func(i, j int) bool { return obs[i].ActivityID < obs[j].ActivityID })
	sort.Strings(quoted)
	return "", obs, quoted, nil
}

// goalText is the text of a goal payload (legacy goals use summary).
func goalText(payload []byte) string {
	var p struct{ Text, Summary string }
	_ = json.Unmarshal(payload, &p)
	if p.Text != "" {
		return p.Text
	}
	return p.Summary
}

func digestOf(v ...any) string {
	b, _ := json.Marshal(v)
	return proofHash(b)
}

// seal computes the review's digests. The goal's proof key is left out (it is written by
// the approval itself); superseded_proofs stays in, so an approval given before a met
// goal was reopened does not apply to it again.
func (r *ProofReview) seal(goalID int64, goalPayload, evPayload []byte, version int) {
	var goal map[string]any
	_ = json.Unmarshal(goalPayload, &goal)
	delete(goal, "proof")
	r.Digest = digestOf(goalID, goal, r.EvidenceID, json.RawMessage(evPayload), version, r.Observations, r.QuotedLines, r.Finding)
	r.GoalDigest = digestOf(goalID, goalText(goalPayload))
	quoted := r.QuotedLines
	if r.EvidenceKind == KindFinding {
		text := r.Finding["evidence"]
		if strings.TrimSpace(text) == "" {
			text = r.Finding["summary"]
		}
		quoted = []string{strings.Join(strings.Fields(text), " ")}
	}
	r.EvidenceDigest = digestOf(r.EvidenceKind, quoted)
}

// personDecided is the condition of an approval row that a person settled: timeouts,
// cancellations and rules record no actor.
const personDecided = `tool_name=$1 AND reason=$2 AND rule_id IS NULL AND COALESCE(decided_via,'') <> ''`

// ProveGoal validates goalID (a goal of this exploration) and evidenceID (a fact or
// finding of this exploration or of a directly related task), then, in one
// transaction, inserts the proves edge and marks the goal met. Any failure rolls back
// both writes. The goal row is locked for the duration, so concurrent proofs of one
// goal serialize and a retry is idempotent. Eligibility refusals are *GoalProofError.
//
// It never succeeds on the evidence alone (#966, GHSA-592j-hmmj-89jw): it needs an
// approval row of exactly this review, allowed by a person. The store reads that row
// itself, so no caller can assert an approval. Without one the refusal carries
// GoalReasonValidationRequired and the review to show the person.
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
	var goalPayload []byte
	err = tx.QueryRowContext(ctx, `SELECT state, payload FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind=$3 FOR UPDATE`, goalID, s.expID, KindGoal).Scan(&goalState, &goalPayload)
	if err == sql.ErrNoRows {
		return res, goalRefuse(GoalReasonGoalNotFound, "goal_id must be a goal node of this task")
	}
	if err != nil {
		return res, err
	}

	// An idempotent retry writes nothing, so it needs no new decision.
	if goalState == "met" {
		var linked bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 AND dst_id=$4)`,
			s.expID, evidenceID, RelProves, goalID).Scan(&linked); err != nil {
			return res, err
		}
		if linked {
			return res, nil
		}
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
	review := ProofReview{EvidenceID: evidenceID, EvidenceKind: evKind, Observations: []EvidenceObservation{}}
	var findingStatus string
	hasRow := false
	if evKind == KindFinding {
		var vulnclass, name, severity, summary, evidence string
		err = tx.QueryRowContext(ctx, `SELECT status, vulnclass, name, severity, summary, evidence FROM findings WHERE node_id=$1 ORDER BY id LIMIT 1 FOR SHARE`,
			evidenceID).Scan(&findingStatus, &vulnclass, &name, &severity, &summary, &evidence)
		if err == nil {
			hasRow = true
			review.Finding = map[string]string{"vulnclass": vulnclass, "name": name, "severity": severity, "summary": summary, "evidence": evidence, "status": findingStatus}
		} else if err != sql.ErrNoRows {
			return res, err
		}
	}
	if why := EvidenceEligibility(evKind, evState, evOrigin, evPayload, findingStatus, hasRow); why != "" {
		return res, goalRefuse(GoalReasonEvidenceIneligible, why)
	}
	if evKind == KindFact {
		why, obs, quoted, err := factEvidenceBinding(ctx, tx, evExp, evidenceID, evPayload)
		if err != nil {
			return res, err
		}
		if why != "" {
			return res, goalRefuse(GoalReasonEvidenceIneligible, why)
		}
		review.Observations, review.QuotedLines = obs, quoted
	}
	review.seal(goalID, goalPayload, evPayload, evVersion)

	var denied bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM intercept_pending WHERE `+personDecided+`
  AND status='denied' AND tool_input->>'goal_digest'=$3 AND tool_input->>'evidence_digest'=$4)`,
		ApprovalToolName, GoalApprovalMessage, review.GoalDigest, review.EvidenceDigest).Scan(&denied); err != nil {
		return res, err
	}
	if denied {
		return res, goalRefuse(GoalReasonEvidenceDenied, "a person already rejected this evidence for this goal; it is not asked again")
	}
	var approvalID int64
	var decidedAt time.Time
	var via, approver string
	err = tx.QueryRowContext(ctx, `SELECT id, decided_at, decided_via, COALESCE(approver_ref,'') FROM intercept_pending WHERE `+personDecided+`
  AND status='allowed' AND tool_input->>'digest'=$3 ORDER BY id DESC LIMIT 1`, ApprovalToolName, GoalApprovalMessage, review.Digest).Scan(&approvalID, &decidedAt, &via, &approver)
	if err == sql.ErrNoRows {
		e := goalRefuse(GoalReasonValidationRequired, "observed output is not proof on its own; a person must approve exactly this evidence before the goal can be met").(*GoalProofError)
		e.Review = &review
		return res, e
	}
	if err != nil {
		return res, err
	}
	// The provenance of the proof is stored with the goal it completes: who approved, when,
	// and the digests of what they saw.
	proof := map[string]any{"evidence_id": evidenceID, "validation": ValidationApproval,
		"approval_id": approvalID, "approved_at": decidedAt.UTC().Format(time.RFC3339Nano),
		"approved_by":  map[string]string{"via": via, "ref": approver},
		"digests":      map[string]string{"proof": review.Digest, "evidence": review.EvidenceDigest},
		"observations": review.Observations}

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
		// The provenance goes into the existing payload column (no schema change); only the
		// server writes it.
		pj, err := json.Marshal(proof)
		if err != nil {
			return res, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET state='met', blocked_reason=NULL, content_version=content_version+1,
  payload = payload || jsonb_build_object('proof', $4::jsonb)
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
