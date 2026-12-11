package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// InterceptContextEntry is a bounded, recorded session event, not model reasoning.
type InterceptContextEntry struct {
	Kind      string `json:"kind"`
	Tool      string `json:"tool,omitempty"`
	ToolUseID string `json:"tool_use_id,omitempty"`
	Text      string `json:"text"`
	IsError   bool   `json:"is_error,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// InterceptAudit is captured at review time. It is deliberately excluded from
// polling/list responses; old rows have no audit instead of reconstructed data.
type InterceptAudit struct {
	RunID            string                  `json:"run_id,omitempty"`
	ToolUseID        string                  `json:"tool_use_id,omitempty"`
	Correlation      string                  `json:"correlation"` // exact | ambiguous | unavailable
	InputDigest      string                  `json:"input_digest"`
	UserMessage      string                  `json:"user_message"`
	UserTruncated    bool                    `json:"user_truncated,omitempty"`
	Context          []InterceptContextEntry `json:"context"`
	ContextTruncated bool                    `json:"context_truncated,omitempty"`
	CapturedAt       time.Time               `json:"captured_at"`
	ModelFallback    bool                    `json:"model_fallback,omitempty"`
	ModelInput       json.RawMessage         `json:"model_input,omitempty"`
	ModelInputDigest string                  `json:"model_input_digest,omitempty"`
	InitialAction    string                  `json:"initial_action"`
	InitialReason    string                  `json:"initial_reason"`
	EffectiveAction  string                  `json:"effective_action,omitempty"`
	DecisionReason   string                  `json:"decision_reason,omitempty"`
	RuleName         string                  `json:"rule_name,omitempty"`
	ConfigDigest     string                  `json:"config_digest,omitempty"`
	ProfileID        int64                   `json:"profile_id,omitempty"`
	ExecutionStatus  string                  `json:"execution_status"`
	Output           string                  `json:"output,omitempty"`
	OutputTruncated  bool                    `json:"output_truncated,omitempty"`
	ExecutionEndedAt *time.Time              `json:"execution_ended_at,omitempty"`
	// DecidedVia and ApproverRef say who settled the request when a person did (ADR 0017, phase A0): the channel
	// ("web", "chat:telegram", "chat:signal", "chat:signal-group") and, for a chat, a keyed hash of the approver's account id.
	DecidedVia  string `json:"decided_via,omitempty"`
	ApproverRef string `json:"approver_ref,omitempty"`
	// ChatRef is a keyed hash of the chat a chat decision came from, ApprovalID the chat_bridge_approvals row that
	// authorized it.
	ChatRef    string `json:"chat_ref,omitempty"`
	ApprovalID int64  `json:"approval_id,omitempty"`
}

type InterceptDetail struct {
	InterceptApprovalRow
	Audit *InterceptAudit `json:"audit"`
}

func (d *DB) GetInterceptDetail(id int64) (*InterceptDetail, error) {
	var out InterceptDetail
	var raw []byte
	err := d.QueryRow(approvalRowSelectWithAudit+` WHERE ip.id=$1`, id).Scan(
		&out.ID, &out.RuleID, &out.ConversationID, &out.TaskID, &out.AgentName,
		&out.ToolName, &out.ToolInput, &out.Status, &out.Reason, &out.DecidedAt, &out.CreatedAt,
		&out.DecisionSource, &out.ConvTitle, &out.ConvAgentKey, &out.RuleName, &raw,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out.Audit); err != nil {
			return nil, err
		}
	}
	return &out, nil
}

// InterceptActor says who made a human decision on a pending request. The zero value is "nobody": a rule, the
// model, a timeout or a cancelled run.
type InterceptActor struct {
	// Via is the channel: "web", "chat:signal" or "chat:signal-group".
	Via string
	// ApproverRef is an opaque reference to the person, already hashed by the caller (for a chat, a keyed hash of the
	// account UUID). Never a phone number or a profile name. For the web it is "user:<account id>", and empty when the request carried no account.
	ApproverRef string
	// ChatRef (a keyed hash of the chat) and ApprovalID (the chat_bridge_approvals row that authorized the decision)
	// are written to the audit JSON only. Zero values are left out.
	ChatRef    string
	ApprovalID int64
}

// Limits of the actor values: both land in a text column and in the audit JSON.
const (
	maxInterceptViaLen         = 32
	maxInterceptApproverRefLen = 128
)

// ResolveIntercept atomically settles a pending request. A timeout cannot
// overwrite a human decision and repeat decisions cannot rewrite history.
func (d *DB) ResolveIntercept(id int64, status, action, reason string) (bool, error) {
	return d.ResolveInterceptBy(id, status, action, reason, InterceptActor{})
}

// ResolveInterceptBy is ResolveIntercept for a human decision: the channel and the approver reference are written in
// the same statement that settles the row, so a decision never exists without its actor. An oversized value is refused
// before the row is touched.
func (d *DB) ResolveInterceptBy(id int64, status, action, reason string, actor InterceptActor) (bool, error) {
	if len(actor.Via) > maxInterceptViaLen || len(actor.ApproverRef) > maxInterceptApproverRefLen || len(actor.ChatRef) > maxInterceptApproverRefLen {
		return false, fmt.Errorf("intercept decision actor is too long")
	}
	execution := "not_executed"
	if action == "allow" {
		execution = "awaiting_result"
	}
	fields := map[string]any{
		"effective_action": action, "decision_reason": reason, "execution_status": execution,
	}
	if actor.Via != "" {
		fields["decided_via"] = actor.Via
	}
	if actor.ApproverRef != "" {
		fields["approver_ref"] = actor.ApproverRef
	}
	if actor.ChatRef != "" {
		fields["chat_ref"] = actor.ChatRef
	}
	if actor.ApprovalID > 0 {
		fields["approval_id"] = actor.ApprovalID
	}
	patch, err := json.Marshal(fields)
	if err != nil {
		return false, err
	}
	r, err := d.Exec(`UPDATE intercept_pending SET status=$2, decided_at=NOW(),
		decided_via=NULLIF($5,''), approver_ref=NULLIF($6,''),
		audit=CASE WHEN audit IS NULL THEN NULL ELSE audit || $3::jsonb ||
        CASE WHEN $4='allow' AND audit->>'correlation' IS DISTINCT FROM 'exact'
        THEN '{"execution_status":"unknown"}'::jsonb ELSE '{}'::jsonb END END
        WHERE id=$1 AND status='pending'`, id, status, patch, action, actor.Via, actor.ApproverRef)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

// CompleteIntercept only updates the exact recorded call after it was allowed.
// A blocked tool_result must never be presented as a failed execution.
func (d *DB) CompleteIntercept(id int64, runID, toolUseID, status, output string, truncated bool) error {
	patch, err := json.Marshal(map[string]any{
		"execution_status": status, "output": output, "output_truncated": truncated,
		"execution_ended_at": time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	_, err = d.Exec(`UPDATE intercept_pending SET audit=audit || $4::jsonb
		WHERE id=$1 AND audit->>'run_id'=$2 AND audit->>'tool_use_id'=$3
		AND audit->>'effective_action'='allow' AND audit->>'execution_status'='awaiting_result'`,
		id, runID, toolUseID, patch)
	return err
}
