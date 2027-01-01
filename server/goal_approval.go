package server

import (
	"context"
	"encoding/json"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// goalApprovalTimeoutSeconds is how long a goal-proof approval waits for the operator.
// A timeout rejects the proof. A variable so tests can shorten it.
var goalApprovalTimeoutSeconds = 1800

// goalApprovalMessage is the reason shown on the approval record.
const goalApprovalMessage = "A goal would be marked met. Observed tool output is not proof on its own (a target can plant it, and the agent wrote the summary), so a person must approve exactly the evidence shown."

// requireGoalApproval blocks until the operator decides on a goal proof (#966,
// GHSA-592j-hmmj-89jw). Like requirePlatformApproval it calls
// HandleAsk directly with a code-built "ask" decision: it does not depend on the
// interceptor's rules, enabled-tool list or judge, and a timeout, a rejection, a failure
// to record or a missing interceptor all deny. record is stored whole as the approval's
// tool input.
func (s *Server) requireGoalApproval(ctx context.Context, record map[string]any) bool {
	if s == nil || s.m == nil || s.m.interceptor == nil {
		return false
	}
	rendered, err := json.Marshal(record)
	if err != nil {
		return false
	}
	dec := intercept.Decision{
		Action:         "ask",
		Message:        goalApprovalMessage,
		TimeoutEnabled: true,
		TimeoutSeconds: goalApprovalTimeoutSeconds,
		TimeoutAction:  "deny",
	}
	return s.m.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, db.ApprovalToolName, rendered)
}
