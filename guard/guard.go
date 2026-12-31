// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [built-in] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"encoding/json"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/mkilijanek/Norma/hook"
	"github.com/mkilijanek/artex/intercept"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// Input whose command the rules, the records and the tool would read differently is refused first, with or
	// without an interceptor (GHSA-cv78-933w-hmmg).
	if reason := ambiguousInput(ev.ToolName, ev.Input); reason != "" {
		return g.block(ev.ToolName, systemBlockMessage(reason), "")
	}
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text). Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	var cmd string
	switch ev.ToolName {
	case "Bash", "shell_open", "Monitor":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmd = in.Command
	case "shell_send":
		// What is typed, hex bytes and keys included.
		if p, ok := shellSendPayload(ev.Input); ok {
			cmd, _ = typedText(p)
		}
	}
	g.record(ev.ToolName, "allow", "", cmd)
	return g.applyIntercept(ctx, ev)
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Both rules and the fallback judge receive the complete tool input.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	// Monitor runs its command with bash on the host, as Bash does, so it is governed as Bash: by Bash's place in the
	// intercepted tool set and by Bash's rules, tool-name rules included (GHSA-x74w-mcqq-g9jv). A saved
	// intercept_enabled_tools list that predates this does not name Monitor; Bash's entry covers it.
	policyTool := ev.ToolName
	if policyTool == "Monitor" {
		policyTool = "Bash"
	}
	if !g.interceptor.IsToolEnabled(ev.ToolName) && !g.interceptor.IsToolEnabled(policyTool) {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	dec, matched := g.shellSendDecision(ev)
	if !matched {
		dec, matched = g.interceptor.Match(policyTool, ev.Input)
	}
	if !matched {
		// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
		// or unwired, keep current behavior and allow.
		d, judged := g.interceptor.Judge(ctx, policyTool, ev.Input)
		if !judged {
			return hook.Result{}
		}
		dec = d
	}
	switch dec.Action {
	case "deny":
		// Note: a deny hit does not block for approval; it directly logs a denied entry (visible on the history / task interception pages).
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("work cancelled; platform safety controls blocked execution"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("manual approval not granted (user rejected or approval timed out)"), "")
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// shellSendUncheckedWait is how long a shell_send whose typed text cannot be followed waits for a person before it is
// denied.
const shellSendUncheckedWait = 300

// shellSendDecision applies the deny and ask rules to the text a shell_send call really types: hex bytes, named keys
// and paste decoded, backspaces applied (GHSA-x74w-mcqq-g9jv). The raw input is matched afterwards as for any tool.
// When the call types text with line-editing bytes that the decoding cannot follow, and a rule or the judge could
// stop a call, it fails closed: a person decides, and no answer denies.
func (g *Guard) shellSendDecision(ev hook.Event) (intercept.Decision, bool) {
	if ev.ToolName != "shell_send" {
		return intercept.Decision{}, false
	}
	payload, ok := shellSendPayload(ev.Input)
	if !ok {
		// Not an object, or an unknown key: the tool itself refuses it and types nothing.
		return intercept.Decision{}, false
	}
	text, checkable := typedText(payload)
	var in struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(ev.Input, &in)
	decoded, _ := json.Marshal(map[string]string{"session_id": in.SessionID, "text": text})
	if dec, matched := g.interceptor.MatchRestrictive(ev.ToolName, decoded); matched {
		return dec, true
	}
	if checkable || !g.interceptor.Restricts() {
		return intercept.Decision{}, false
	}
	shown := text
	if r := []rune(shown); len(r) > 200 {
		shown = string(r[:200]) + "…"
	}
	return intercept.Decision{
		RuleName:       "shell_send input not checkable",
		Action:         "ask",
		Message:        "shell_send types text together with line-editing or control keys, so the command the shell runs cannot be checked against the intercept rules; typed text without the editing keys: " + strconv.Quote(shown),
		TimeoutEnabled: true,
		TimeoutSeconds: shellSendUncheckedWait,
		TimeoutAction:  "deny",
	}, true
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("this tool is forbidden" / "user rejected") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "[ARTEX platform control, not target defense] This call was intercepted by the platform. " +
		"Reason: " + reason + ". This operation is forbidden."
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// RecordBlock adds a refusal made outside the guard's own hooks to the audit, so that it shows up in GET /api/audit
// beside the guard's blocks: the task-scope refusals of #794 (a tool the task's authorised scope cannot confine). It
// takes no command or input, only the tool and the reason.
func (g *Guard) RecordBlock(tool, reason string) {
	if g == nil {
		return
	}
	g.record(tool, "block", reason, "")
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
