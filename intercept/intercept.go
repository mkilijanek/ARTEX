// Package intercept implements the user-configurable tool-call interception layer.
// Rules are loaded from the database, cached in memory, and evaluated in priority
// order (highest first) on every PreToolUse event. Three actions are supported:
//
//   - allow: immediately permits the call, skipping lower-priority rules.
//   - deny:  blocks the call and returns a message to the model.
//   - ask:   blocks the call, creates an intercept_pending record, writes an
//     activity to the active conversation, then waits for the user to approve or
//     deny via the /api/intercept/pending/{id}/decide endpoint.
//
// The timeout behaviour is configurable at runtime via SetTimeoutConfig.
package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/mkilijanek/artex/cmdpolicy"
	"github.com/mkilijanek/artex/db"
)

// ctxKey is the unexported context key type to avoid collisions.
type ctxKey int

// ConvIDKey stores the active conversation ID in a context.Context so the
// interceptor can associate "ask" pending records with the right conversation.
const ConvIDKey ctxKey = 0

// WithConvID returns a child context carrying convID.
func WithConvID(ctx context.Context, convID int64) context.Context {
	return context.WithValue(ctx, ConvIDKey, convID)
}

// ConvIDFromContext extracts the conversation ID (0 if absent).
func ConvIDFromContext(ctx context.Context) int64 {
	v, _ := ctx.Value(ConvIDKey).(int64)
	return v
}

// taskCtxKey is a separate unexported key type for task context values.
type taskCtxKey int

const (
	taskInfoCtxKey taskCtxKey = 1
	taskEmitCtxKey taskCtxKey = 2
)

type taskCtxInfo struct{ taskID, agentName string }

// WithTaskContext injects task metadata and an emit function into ctx so that
// HandleAsk can tag pending records and write intercept_request activities to
// the task's exploration stream (making them appear inline in session transcripts).
func WithTaskContext(ctx context.Context, taskID, agentName string, emit func(db.Activity)) context.Context {
	ctx = context.WithValue(ctx, taskInfoCtxKey, taskCtxInfo{taskID, agentName})
	if emit != nil {
		ctx = context.WithValue(ctx, taskEmitCtxKey, emit)
	}
	return ctx
}

func taskInfoFromCtx(ctx context.Context) (taskID, agentName string) {
	if v, ok := ctx.Value(taskInfoCtxKey).(taskCtxInfo); ok {
		return v.taskID, v.agentName
	}
	return "", ""
}

func taskEmitFromCtx(ctx context.Context) func(db.Activity) {
	f, _ := ctx.Value(taskEmitCtxKey).(func(db.Activity))
	return f
}

// compiledRule is an InterceptRule with the regex pre-compiled (nil for string rules).
type compiledRule struct {
	db.InterceptRule
	re *regexp.Regexp
	// programs are the program names a tool_input regex rule is anchored on
	// (cmdpolicy.RulePrograms); empty for content rules.
	programs []string
}

// IncompleteArgPolicy says what a deny/ask tool_input rule does with a shell command
// one of whose arguments is only partly known before it runs (an environment
// variable, a substitution whose output cannot be derived from the command text).
// Concrete candidate values (an unset variable as empty, ${v:-w} as w, a value
// assigned earlier in the command, ...) are always matched; this decides the
// remaining, unknown part.
type IncompleteArgPolicy int

const (
	// FailClosedOnIncompleteArg refuses (with the rule's action) whenever any
	// argument is incomplete and a deny/ask tool_input rule is in force.
	FailClosedOnIncompleteArg IncompleteArgPolicy = iota
	// FailClosedWhenProgramNamed refuses only when a deny/ask rule names the
	// program the command runs (cmdpolicy.RulePrograms: rm, dd, curl, kill, ...)
	// and an argument of that command is incomplete. Rules that name no program
	// (SQL keywords inside a script, endpoint paths) stay content matches on the
	// decoded forms.
	FailClosedWhenProgramNamed
)

// IncompleteArgs is the policy in force: a single switch, pending the owner's
// decision on the trade-off between the two modes (#887).
var IncompleteArgs = FailClosedWhenProgramNamed

// undecodedRuleName names fail-closed refusals in the audit log: the reason is the
// command, not the rule whose evaluation was incomplete.
const undecodedRuleName = "[fail-closed] shell command could not be fully decoded"

// pendingManager tracks in-flight "ask" requests via per-request channels.
type pendingManager struct {
	mu sync.Mutex
	ch map[int64]chan bool
}

func newPendingManager() *pendingManager { return &pendingManager{ch: map[int64]chan bool{}} }

func (p *pendingManager) add(id int64) chan bool {
	ch := make(chan bool, 1)
	p.mu.Lock()
	p.ch[id] = ch
	p.mu.Unlock()
	return ch
}

func (p *pendingManager) resolve(id int64, allowed bool) {
	p.mu.Lock()
	ch, ok := p.ch[id]
	delete(p.ch, id)
	p.mu.Unlock()
	if ok {
		ch <- allowed
	}
}

func (p *pendingManager) remove(id int64) {
	p.mu.Lock()
	delete(p.ch, id)
	p.mu.Unlock()
}

// Reviewer runs the LLM fallback judge for one tool call and returns its verdict
// as a Decision (Action ∈ allow|ask|deny; empty Action means the reply could not
// be parsed). It is injected by the server layer so the intercept package stays
// free of any llm dependency. profileID == 0 means "use the active/default profile".
type Reviewer func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error)

// Interceptor loads intercept rules from the database and evaluates them on
// tool calls. It is safe for concurrent use.
type Interceptor struct {
	db           *db.DB
	mu           sync.RWMutex
	cached       []compiledRule  // sorted by priority DESC; nil means not loaded yet
	enabledTools map[string]bool // nil means not loaded yet
	// enabledAll gates every tool: the saved intercept_enabled_tools setting could not
	// be parsed, so the scope is unknown and fails closed (GHSA-3gwj).
	enabledAll bool
	// enabledMCP gates every MCP tool (mcp__server__tool); set whenever the scope loaded.
	enabledMCP bool
	pending    *pendingManager
	reviewer   Reviewer // nil = LLM fallback judge not wired
	onPending  func(PendingInfo)
}

// PendingInfo describes a request that now waits for a person: what an approval push to a chat app needs, and no more.
// Input is the raw tool input; it is model-influenced text and must be filtered before it goes anywhere.
type PendingInfo struct {
	ID       int64
	TaskID   string
	ToolName string
	Input    []byte
	// Timeout is how long the request waits before its own timeout policy applies; zero when it has none. A chat
	// code never outlives it and never changes what happens at the end of it.
	Timeout time.Duration
}

// SetOnPending installs the callback that is told about every new request that waits for a decision (ADR 0017, phase
// S6: the push to a chat app). It runs in its own goroutine after the row exists and the request is still pending, so
// it can neither delay nor change the decision. Passing nil removes it.
func (i *Interceptor) SetOnPending(f func(PendingInfo)) {
	i.mu.Lock()
	i.onPending = f
	i.mu.Unlock()
}

func (i *Interceptor) announcePending(info PendingInfo) {
	i.mu.RLock()
	f := i.onPending
	i.mu.RUnlock()
	if f != nil {
		go f(info)
	}
}

// SetReviewer installs the LLM fallback judge callback. Passing nil disables it.
func (i *Interceptor) SetReviewer(r Reviewer) {
	i.mu.Lock()
	i.reviewer = r
	i.mu.Unlock()
}

func compileRule(r db.InterceptRule) (compiledRule, error) {
	cr := compiledRule{InterceptRule: r}
	if r.MatchType == "regex" {
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return cr, err
		}
		cr.re = re
		if r.MatchTarget == "tool_input" {
			cr.programs = cmdpolicy.RulePrograms(r.Pattern)
		}
	}
	return cr, nil
}

// defaultEnabledTools is the hard-coded set of tools that enter the intercept
// rule system when no intercept_enabled_tools setting has been saved. Every MCP
// tool (mcp__*) and every custom tool is gated in addition, with the default and
// with a saved list alike (GHSA-3gwj): they run code or reach targets the same way
// the built-ins do.
var defaultEnabledTools = []string{
	"Bash", "WebFetch", "web_search",
	"shell_open", "shell_send",
	"Write", "Edit", "MultiEdit",
	"Monitor", "ExecuteExtraTool",
}

const mcpToolPrefix = "mcp__"

// New creates an Interceptor backed by d. The rule cache is lazy-loaded on
// first use.
func New(d *db.DB) *Interceptor {
	return &Interceptor{db: d, pending: newPendingManager()}
}

// Invalidate clears the in-memory rule cache and the enabled-tools cache.
// The next call to Match or IsToolEnabled will reload from the database.
// Call this after any CRUD operation on rules or tool config.
func (i *Interceptor) Invalidate() {
	i.mu.Lock()
	i.cached = nil
	i.enabledTools = nil
	i.mu.Unlock()
}

func (i *Interceptor) loadLocked() error {
	rules, err := i.db.ListInterceptRules()
	if err != nil {
		return err
	}
	var out []compiledRule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		cr, err := compileRule(r)
		if err != nil {
			continue // skip rules with bad regex rather than crashing
		}
		out = append(out, cr)
	}
	i.cached = out

	// Load enabled-tools set from settings, falling back to hard-coded defaults.
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil {
		return err
	}
	// MCP tools and custom tools are always gated, whatever list was saved
	// (GHSA-3gwj): the saved list is a set of built-in tool names, and a save from
	// the tool-config page must not drop tools it never listed.
	custom, err := i.db.ListCustomTools()
	if err != nil {
		return err
	}
	var names []string
	i.enabledAll, i.enabledMCP = false, true
	if !ok {
		names = defaultEnabledTools
	} else if json.Unmarshal([]byte(val), &names) != nil {
		// An unreadable scope must not switch gating off: gate every tool.
		log.Printf("[intercept] intercept_enabled_tools setting is not a JSON list of tool names: every tool call is gated until it is saved again")
		names = nil
		i.enabledAll = true
	}
	m := make(map[string]bool, len(names)+len(custom))
	for _, n := range names {
		m[n] = true
	}
	for _, t := range custom {
		m[t.Key] = true
	}
	i.enabledTools = m
	return nil
}

func (i *Interceptor) rules() ([]compiledRule, error) {
	i.mu.RLock()
	if i.cached != nil {
		out := i.cached
		i.mu.RUnlock()
		return out, nil
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.cached != nil {
		return i.cached, nil
	}
	if err := i.loadLocked(); err != nil {
		return nil, err
	}
	return i.cached, nil
}

// Ready loads the rule set and reports whether it could be read. Match treats a rule set it cannot read as no
// match; a caller that must fail closed (the custom tool test endpoint) checks Ready first.
func (i *Interceptor) Ready() error {
	_, err := i.rules()
	return err
}

// IsToolEnabled returns true if the named tool is in the intercept-enabled set
// (i.e. it should enter the rule-matching path). Uses the same double-check lock
// pattern as rules().
func (i *Interceptor) IsToolEnabled(name string) bool {
	i.mu.RLock()
	if i.enabledTools != nil {
		v := i.toolEnabledLocked(name)
		i.mu.RUnlock()
		return v
	}
	i.mu.RUnlock()

	i.mu.Lock()
	defer i.mu.Unlock()
	if i.enabledTools == nil {
		if err := i.loadLocked(); err != nil {
			// Unknown scope: gate the call, and Match then refuses it (GHSA-3gwj).
			log.Printf("[intercept] intercept configuration could not be loaded (%s): tool %s is gated", errClass(err), logSafe(name))
			return true
		}
	}
	return i.toolEnabledLocked(name)
}

func (i *Interceptor) toolEnabledLocked(name string) bool {
	return i.enabledAll || i.enabledTools[name] || (i.enabledMCP && strings.HasPrefix(name, mcpToolPrefix))
}

// GetEnabledTools returns the ordered list of tool names that are currently
// configured to enter the intercept rule system. When the setting has never been
// saved the hard-coded default list is returned.
func (i *Interceptor) GetEnabledTools() ([]string, error) {
	val, ok, err := i.db.GetSetting("intercept_enabled_tools")
	if err != nil {
		return nil, err
	}
	if !ok {
		out := make([]string, len(defaultEnabledTools))
		copy(out, defaultEnabledTools)
		return out, nil
	}
	var names []string
	if err := json.Unmarshal([]byte(val), &names); err != nil {
		return nil, errors.New("intercept_enabled_tools setting is malformed; every tool call is gated until the list is saved again")
	}
	return names, nil
}

// SetEnabledTools persists the list of tool names that should enter the intercept
// rule system, then invalidates the cache so the next call picks up the new list.
func (i *Interceptor) SetEnabledTools(tools []string) error {
	b, err := json.Marshal(tools)
	if err != nil {
		return err
	}
	if err := i.db.SetSetting("intercept_enabled_tools", string(b)); err != nil {
		return err
	}
	i.Invalidate()
	return nil
}

// Decision is the outcome of a successful rule match.
type Decision struct {
	ModelInput       json.RawMessage
	ModelInputDigest string
	ModelFallback    bool
	RuleName         string
	ConfigDigest     string
	ProfileID        int64
	Action           string // "allow" | "deny" | "ask"
	Message          string
	RuleID           int64
	TimeoutEnabled   bool
	TimeoutSeconds   int
	TimeoutAction    string // "deny" | "allow"
}

// --- LLM fallback judge ---

// Judge settings keys (stored in the settings KV table). See docs §3.
const (
	settingJudgeEnabled          = "llm_judge_enabled"
	settingJudgeProfileID        = "llm_judge_profile_id"
	settingJudgePrompt           = "llm_judge_prompt"
	settingJudgeTimeoutSecs      = "llm_judge_timeout_seconds"
	settingJudgeFailAction       = "llm_judge_fail_action"
	settingJudgeAskTimeoutSecs   = "llm_judge_ask_timeout_seconds"
	settingJudgeAskTimeoutAction = "llm_judge_ask_timeout_action"
)

// Judge default values.
const (
	defaultJudgeTimeoutSecs      = 15
	defaultJudgeFailAction       = "allow"
	defaultJudgeAskTimeoutSecs   = 300
	defaultJudgeAskTimeoutAction = "deny"
)

// JudgeConfig is the resolved LLM-fallback-judge configuration. Prompt is always
// non-empty (falls back to DefaultJudgePrompt).
type JudgeConfig struct {
	Enabled           bool   `json:"enabled"`
	ProfileID         int64  `json:"profile_id"` // 0 = follow active/default
	Prompt            string `json:"prompt"`
	TimeoutSeconds    int    `json:"timeout_seconds"`
	FailAction        string `json:"fail_action"` // allow|ask|deny
	AskTimeoutSeconds int    `json:"ask_timeout_seconds"`
	AskTimeoutAction  string `json:"ask_timeout_action"` // allow|deny
}

// judgeConfig reads the judge configuration from settings, applying defaults for
// missing/invalid keys. Read fresh on each fallback judgement — the LLM call that
// follows dwarfs a few KV reads, and freshness avoids a cache-invalidation path.
func (i *Interceptor) judgeConfig() JudgeConfig {
	c := JudgeConfig{
		Enabled:           i.db.GetBool(settingJudgeEnabled, false),
		ProfileID:         int64(i.getSettingInt(settingJudgeProfileID, 0)),
		TimeoutSeconds:    i.getSettingInt(settingJudgeTimeoutSecs, defaultJudgeTimeoutSecs),
		FailAction:        i.getSettingChoice(settingJudgeFailAction, defaultJudgeFailAction, "allow", "ask", "deny"),
		AskTimeoutSeconds: i.getSettingInt(settingJudgeAskTimeoutSecs, defaultJudgeAskTimeoutSecs),
		AskTimeoutAction:  i.getSettingChoice(settingJudgeAskTimeoutAction, defaultJudgeAskTimeoutAction, "allow", "deny"),
	}
	// Prompt: stored value if non-empty, else the built-in template.
	if v, ok, _ := i.db.GetSetting(settingJudgePrompt); ok && strings.TrimSpace(v) != "" {
		c.Prompt = v
	} else {
		c.Prompt = DefaultJudgePrompt
	}
	if c.TimeoutSeconds <= 0 {
		c.TimeoutSeconds = defaultJudgeTimeoutSecs
	}
	if c.AskTimeoutSeconds <= 0 {
		c.AskTimeoutSeconds = defaultJudgeAskTimeoutSecs
	}
	return c
}

func (i *Interceptor) getSettingInt(key string, def int) int {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func (i *Interceptor) getSettingChoice(key, def string, allowed ...string) string {
	v, ok, err := i.db.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	v = strings.TrimSpace(v)
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return def
}

// GetJudgeConfig returns the resolved judge configuration for the API/UI. Prompt
// is the effective prompt (built-in template when unset), so the UI can prefill.
func (i *Interceptor) GetJudgeConfig() JudgeConfig { return i.judgeConfig() }

// SetJudgeConfig persists the judge configuration. An empty Prompt clears the
// override (the built-in template is used again).
func (i *Interceptor) SetJudgeConfig(c JudgeConfig) error {
	if err := i.db.SetBool(settingJudgeEnabled, c.Enabled); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeProfileID, strconv.FormatInt(c.ProfileID, 10)); err != nil {
		return err
	}
	// Store the prompt only when it differs from the built-in template, so version
	// updates to DefaultJudgePrompt flow through for users who never customized it.
	promptToStore := ""
	if strings.TrimSpace(c.Prompt) != "" && strings.TrimSpace(c.Prompt) != strings.TrimSpace(DefaultJudgePrompt) {
		promptToStore = c.Prompt
	}
	if err := i.db.SetSetting(settingJudgePrompt, promptToStore); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeTimeoutSecs, strconv.Itoa(c.TimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeFailAction, c.FailAction); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutSecs, strconv.Itoa(c.AskTimeoutSeconds)); err != nil {
		return err
	}
	if err := i.db.SetSetting(settingJudgeAskTimeoutAction, c.AskTimeoutAction); err != nil {
		return err
	}
	return nil
}

// Judge runs the LLM fallback judge for a tool call that matched no rule. It
// returns (Decision, true) when the judge produced a terminal verdict, or
// (Decision{}, false) when the fallback is disabled or not wired (caller then
// keeps the current behavior: allow). On model error or an unparseable reply it
// falls back to the configured FailAction. Ask verdicts carry the human-approval
// timeout so the existing HandleAsk consumes them unchanged.
func (i *Interceptor) Judge(ctx context.Context, tool string, arguments json.RawMessage) (Decision, bool) {
	cfg := i.judgeConfig()
	i.mu.RLock()
	rv := i.reviewer
	i.mu.RUnlock()
	if !cfg.Enabled || rv == nil {
		return Decision{}, false
	}

	cctx := ctx
	if cfg.TimeoutSeconds > 0 {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
		defer cancel()
	}

	input, contextErr := BuildReviewInput(cctx, tool, arguments)
	cfg.Prompt = EffectiveJudgePrompt(cfg.Prompt)
	var out Decision
	var err error
	var modelInput []byte
	if contextErr != nil {
		// Invalid current arguments cannot be reviewed faithfully, regardless of
		// the configured model-failure strategy. A human must resolve the input.
		out = Decision{Action: "ask", ModelFallback: true, Message: "review context incomplete, manual confirmation required: " + contextErr.Error()}
	} else {
		modelInput, _ = json.Marshal(input)
		out, err = rv(cctx, cfg.ProfileID, cfg.Prompt, input)
	}
	if err != nil {
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "model review failed, applying failure policy: " + err.Error()}
	}
	switch out.Action {
	case "allow", "ask", "deny":
		// valid verdict
	default:
		out = Decision{ProfileID: out.ProfileID, ModelFallback: true, Action: cfg.FailAction, Message: "model output unparsable, applying failure policy"}
	}
	// A model verdict never carries a rule; keep RuleID 0 (→ NULL) for history.
	out.RuleID = 0
	if len(modelInput) > 0 {
		out.ModelInput = modelInput
		out.ModelInputDigest = digestInput(modelInput)
	}
	if out.ProfileID != 0 {
		cfg.ProfileID = out.ProfileID
	}
	out.ProfileID = cfg.ProfileID
	configJSON, _ := json.Marshal(cfg)
	out.ConfigDigest = digestInput(configJSON)
	if out.Message == "" {
		out.Message = db.ModelReasonPrefix + " " + judgeActionLabel(out.Action)
	} else if !strings.HasPrefix(out.Message, db.ModelReasonPrefix) {
		out.Message = db.ModelReasonPrefix + " " + out.Message
	}
	if out.Action == "ask" {
		out.TimeoutEnabled = true
		out.TimeoutSeconds = cfg.AskTimeoutSeconds
		out.TimeoutAction = cfg.AskTimeoutAction
	}
	return out, true
}

func judgeActionLabel(action string) string {
	switch action {
	case "allow":
		return "allow"
	case "deny":
		return "block"
	case "ask":
		return "escalated to manual approval"
	default:
		return action
	}
}

// Match evaluates the rule list (priority DESC) against a tool call.
// Returns (Decision, true) for the first matching enabled rule, or
// (Decision{}, false) if no rule matches. A rule set that cannot be read denies.
func (i *Interceptor) Match(toolName string, input []byte) (Decision, bool) {
	dec, ok, err := i.MatchCall([]string{toolName}, [][]byte{input})
	if err != nil {
		// The rules cannot be read, so no rule can be evaluated: refuse rather than
		// let the call run unchecked (GHSA-3gwj).
		log.Printf("[intercept] intercept rules could not be loaded (%s): tool %s denied", errClass(err), logSafe(toolName))
		return Decision{Action: "deny", Message: "intercept rules could not be loaded, so this call cannot be checked and is refused"}, true
	}
	return dec, ok
}

// MatchCall is Match for one call that can be read in more than one way: every name the call answers to (a custom
// tool's own key and the built-in tool its operation equals) and every rendering of its input (the JSON the tool
// receives, and the decoded text of its structured fields, see HTTPCallText). A rule matches when it matches any
// name (target tool_name) or any rendering (target tool_input); rules are tried in priority order and the first
// match decides, exactly as Match does. A deny or ask rule on the input also sees the decoded shell command of every
// rendering a shell name would run. With no name or no rendering nothing can match. Unlike Match, a rule set that
// cannot be read is returned as an error: the caller must refuse.
//
// One case is not decided by the first match: the ask of a rule that could not evaluate the command (fail closed) is
// no operator's rule, so a deny rule further down that does match refuses the call.
func (i *Interceptor) MatchCall(toolNames []string, inputs [][]byte) (Decision, bool, error) {
	rules, err := i.rules()
	if err != nil {
		return Decision{}, false, err
	}
	if len(rules) == 0 {
		return Decision{}, false, nil
	}
	var forms []*shellForms // decoded lazily, only when a restrictive rule needs it
	var unsure *Decision    // the first decision, when it is a fail-closed ask
	for _, r := range rules {
		if unsure != nil && r.Action != "deny" {
			continue
		}
		dec, ok, closed := Decision{}, ruleMatchesCall(r, toolNames, inputs), false
		if ok {
			dec = ruleDecision(r, "")
		} else if r.MatchTarget == "tool_input" && r.Action != "allow" {
			// Deny and ask rules also see the decoded shell command, so quoting, brace
			// expansion, padding and wrappers cannot move a command out of their reach.
			// Allow rules keep matching the raw input only: a decoded form must never
			// turn a call that a lower rule would stop into an allowed one.
			if forms == nil {
				forms = decodeCall(toolNames, inputs)
			}
			dec, ok, closed = matchForms(r, forms)
		}
		switch {
		case !ok:
		case unsure == nil && closed && dec.Action == "ask":
			unsure = &dec
		case unsure == nil || !closed:
			return dec, true, nil
		}
	}
	if unsure != nil {
		return *unsure, true, nil
	}
	return Decision{}, false, nil
}

// decodeCall decodes every rendering as every name of the call would run it (see decodeShell).
func decodeCall(toolNames []string, inputs [][]byte) []*shellForms {
	out := make([]*shellForms, 0, len(toolNames)*len(inputs))
	for _, n := range toolNames {
		for _, in := range inputs {
			out = append(out, decodeShell(n, in))
		}
	}
	return out
}

// matchForms evaluates a deny or ask rule on the decoded shell commands of a call. A match
// in any of them wins over a fail-closed refusal of another. closed says that the decision is
// a fail-closed one: the rule could not be evaluated, it did not match.
func matchForms(r compiledRule, forms []*shellForms) (dec Decision, ok, closed bool) {
	for _, f := range forms {
		if f.matches(r) {
			return ruleDecision(r, ""), true, false
		}
	}
	for _, f := range forms {
		if f.err != nil {
			// This rule could not be evaluated against what the command really runs
			// (a program name only known at run time, a script piped in from an
			// unknown producer, unbalanced quoting, a work limit): fail closed with the
			// rule's own action, in the worker and on the host shell alike.
			return failClosed(r, "the shell command could not be fully decoded ("+f.err.Error()+")"), true, true
		}
		if len(f.wild) > 0 {
			switch IncompleteArgs {
			case FailClosedWhenProgramNamed:
				if prog, ok := f.namedProgram(r); ok {
					return failClosed(r, "an argument of "+prog+" is only known at run time (an unresolved variable or substitution), and intercept rules restrict "+prog), true, true
				}
			default:
				return failClosed(r, "an argument is only known at run time (an unresolved variable or substitution)"), true, true
			}
		}
	}
	return Decision{}, false, false
}

func ruleMatchesCall(r compiledRule, toolNames []string, inputs [][]byte) bool {
	switch r.MatchTarget {
	case "tool_name":
		for _, n := range toolNames {
			if ruleMatches(r, n, nil) {
				return true
			}
		}
	case "tool_input":
		for _, in := range inputs {
			if ruleMatches(r, "", in) {
				return true
			}
		}
	}
	return false
}

// failClosed refuses a call whose command could not be checked completely, with the
// action of the deny/ask rule that could not be evaluated (deny, or ask for a person
// to decide). The decision names the reason, not that rule.
func failClosed(r compiledRule, reason string) Decision {
	d := ruleDecision(r, "")
	d.RuleName = undecodedRuleName
	d.RuleID = 0 // recorded as no rule (NULL), as for a model verdict
	// Nobody deciding a fail-closed ask must not let the call run, whatever the
	// rule's own timeout says.
	d.TimeoutAction = "deny"
	d.Message = "the call cannot be checked against the intercept rules: " + reason + ". Rewrite the command with literal values, a literal program name, balanced quoting and no script piped into a shell"
	return d
}

func ruleDecision(r compiledRule, msg string) Decision {
	if msg == "" {
		msg = r.Message
	}
	if msg == "" {
		msg = defaultMessage(r.Action, r.Name)
	}
	configJSON, _ := json.Marshal(r.InterceptRule)
	return Decision{
		RuleName: r.Name, ConfigDigest: digestInput(configJSON),
		Action:         r.Action,
		Message:        msg,
		RuleID:         r.ID,
		TimeoutEnabled: r.TimeoutEnabled,
		TimeoutSeconds: r.TimeoutSeconds,
		TimeoutAction:  r.TimeoutAction,
	}
}

// shellForms is the decoded form of a shell tool call's command (cmdpolicy.Forms).
type shellForms struct {
	forms []string
	wild  []string // forms with run-time parts (cmdpolicy.Wild)
	err   error    // non-nil: the command could not be fully decoded
}

// namedProgram returns the program of a command with incomplete arguments that r
// is anchored on, if any.
func (f *shellForms) namedProgram(r compiledRule) (string, bool) {
	if len(r.programs) == 0 {
		return "", false
	}
	for _, s := range f.wild {
		if p := cmdpolicy.FormProgram(s); cmdpolicy.NamesProgram(r.programs, p) {
			return p, true
		}
	}
	return "", false
}

func (f *shellForms) matches(r compiledRule) bool {
	for _, s := range f.forms {
		if r.MatchType == "regex" {
			if r.re != nil && r.re.MatchString(s) {
				return true
			}
		} else if strings.Contains(s, r.Pattern) {
			return true
		}
	}
	return false
}

func ruleMatches(r compiledRule, toolName string, input []byte) bool {
	var subject string
	switch r.MatchTarget {
	case "tool_name":
		subject = toolName
	case "tool_input":
		subject = string(input)
	default:
		return false
	}
	if r.MatchType == "regex" {
		return r.re != nil && r.re.MatchString(subject)
	}
	return strings.Contains(subject, r.Pattern)
}

func defaultMessage(action, name string) string {
	switch action {
	case "deny":
		return "intercept rule [" + name + "] forbids executing this tool"
	case "ask":
		return "intercept rule [" + name + "] requires user approval, please wait"
	default:
		return ""
	}
}

// Log records an allow/deny rule or model decision into intercept_pending as an ALREADY-decided
// row (status = "allowed" | "denied"), for observability. Unlike HandleAsk it does NOT
// block and needs no user action — it makes explicit review decisions visible on the history
// page (GET /api/intercept/history) and the task's intercept list. Best-effort: a DB
// error is swallowed so logging never changes the tool call's outcome. The pending list
// (status='pending') is unaffected, so it still shows only asks awaiting a decision.
func (i *Interceptor) Log(ctx context.Context, convID int64, dec Decision, toolName string, input []byte, status string) {
	taskID, agentName := taskInfoFromCtx(ctx)
	audit := auditFor(ctx, dec, input, status)
	id, err := i.db.CreateDecidedIntercept(dec.RuleID, convID, taskID, agentName, toolName, input, status, dec.Message, audit)
	if err == nil {
		i.bindResult(ctx, id, audit)
	}
}

// logSafe keeps a model-chosen string (a tool name) from forging log lines: control characters
// become '?' and the length is capped.
func logSafe(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

// errClass names a failure for a log line without its text, which can echo row content.
func errClass(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline exceeded"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	return fmt.Sprintf("%T", err)
}

// HandleAsk creates a pending approval record and blocks until the user decides
// (via /api/intercept/pending/{id}/decide) or the per-rule timeout elapses.
// Returns true if the user approved.
//
// convID == 0 means no active conversation (background pentest task). The
// pending record is still created (conversation_id = NULL) so the approvals
// page shows it and the sidebar badge lights up. The worker thread blocks just
// like in a chat session — the user must visit the approvals page to unblock it.
func (i *Interceptor) HandleAsk(ctx context.Context, convID int64, dec Decision, toolName string, input []byte) bool {
	ruleID := dec.RuleID
	taskID, agentName := taskInfoFromCtx(ctx)
	taskEmit := taskEmitFromCtx(ctx)

	audit := auditFor(ctx, dec, input, "pending")
	pendingID, err := i.db.CreateInterceptPending(ruleID, convID, taskID, agentName, toolName, input, dec.Message, audit)
	if err != nil {
		// No row exists to mark: the call is denied, and the log is the only trace of why.
		log.Printf("[intercept] approval request for tool %s could not be recorded (%s): denied", logSafe(toolName), errClass(err))
		return false
	}

	i.bindResult(ctx, pendingID, audit)
	ch := i.pending.add(pendingID)
	defer i.pending.remove(pendingID)
	// Polling clients can decide after INSERT commits but before the channel is
	// registered. Re-read after registration so that decision cannot be lost;
	// later decisions will be delivered through ch.
	if saved, err := i.db.GetInterceptDetail(pendingID); err == nil && saved != nil && saved.Status != "pending" {
		return saved.Status == "allowed" || (saved.Audit != nil && saved.Audit.EffectiveAction == "allow")
	}

	var wait time.Duration
	if dec.TimeoutEnabled {
		secs := dec.TimeoutSeconds
		if secs <= 0 {
			secs = 60
		}
		wait = time.Duration(secs) * time.Second
	}
	i.announcePending(PendingInfo{ID: pendingID, TaskID: taskID, ToolName: toolName, Input: append([]byte(nil), input...), Timeout: wait})

	detail, _ := json.Marshal(map[string]any{
		"pending_id": pendingID,
		"tool":       toolName,
		"input":      json.RawMessage(input),
	})
	activity := db.Activity{
		Kind:    "intercept_request",
		Summary: fmt.Sprintf("tool %s requests approval (#%d)", toolName, pendingID),
		Detail:  string(detail),
	}

	if convID != 0 {
		// Chat session: write inline card to the conversation stream.
		_, _ = i.db.AppendConvActivity(convID, activity)
	} else if taskEmit != nil {
		// Task worker: emit to the exploration activity stream so it appears
		// inline in the session transcript (the emit fn stamps NodeID + Worker).
		taskEmit(activity)
	}

	if !dec.TimeoutEnabled {
		// No timeout: wait indefinitely until user decides or worker stops.
		select {
		case allowed := <-ch:
			return allowed
		case <-ctx.Done():
			_, _ = i.db.ResolveIntercept(pendingID, "denied", "deny", "work cancelled")
			_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "work cancelled before execution", false)
			return false
		}
	}

	secs := dec.TimeoutSeconds
	if secs <= 0 {
		secs = 60
	}
	timer := time.NewTimer(time.Duration(secs) * time.Second)
	defer timer.Stop()
	select {
	case allowed := <-ch:
		return allowed
	case <-timer.C:
		allowed := dec.TimeoutAction == "allow"
		action := "deny"
		if allowed {
			action = "allow"
		}
		resolved, err := i.db.ResolveIntercept(pendingID, "timeout", action, "approval timed out, applying timeout policy")
		if err != nil {
			// The policy cannot be applied: deny, and try once to close the row as a denial so
			// it does not stay pending for ever.
			log.Printf("[intercept] timeout resolution failed for tool %s (%s): denied", logSafe(toolName), errClass(err))
			if _, err2 := i.db.ResolveIntercept(pendingID, "timeout", "deny", "approval timed out, the timeout policy could not be applied"); err2 != nil {
				log.Printf("[intercept] the pending row of tool %s could not be marked resolved (%s)", logSafe(toolName), errClass(err2))
			}
			return false
		}
		if !resolved {
			detail, err := i.db.GetInterceptDetail(pendingID)
			if err != nil {
				log.Printf("[intercept] timeout of tool %s: the row was decided elsewhere and could not be read (%s): denied", logSafe(toolName), errClass(err))
			}
			return err == nil && detail != nil && (detail.Status == "allowed" || (detail.Audit != nil && detail.Audit.EffectiveAction == "allow"))
		}
		return allowed
	case <-ctx.Done():
		_, _ = i.db.ResolveIntercept(pendingID, "denied", "deny", "work cancelled")
		_ = i.db.CompleteIntercept(pendingID, audit.RunID, audit.ToolUseID, "not_executed", "work cancelled before execution", false)
		return false
	}
}

var ErrAlreadyDecided = errors.New("approval already decided or does not exist; please refresh the list")

// Decide resolves a pending request on behalf of a person. The actor (the web, or a chat approver) is recorded on the
// row in the same statement that settles it. An actor that does not fit its channel is refused with ErrBadActor and the
// request stays pending. Called by the HTTP decide endpoint.
func (i *Interceptor) Decide(pendingID int64, allowed bool, actor Actor) error {
	if err := actor.validate(); err != nil {
		return err
	}
	status := "denied"
	if allowed {
		status = "allowed"
	}
	action, reason := "deny", "user rejected execution"
	if allowed {
		action, reason = "allow", "user approved execution"
	}
	resolved, err := i.db.ResolveInterceptBy(pendingID, status, action, reason, db.InterceptActor{Via: actor.Via, ApproverRef: actor.ApproverRef, ChatRef: actor.ChatRef, ApprovalID: actor.ApprovalID})
	if err != nil {
		return err
	}
	if !resolved {
		return ErrAlreadyDecided
	}
	i.pending.resolve(pendingID, allowed)
	return nil
}
