package intercept

import "encoding/json"

// MatchRestrictive is Match limited to deny and ask rules. The guard uses it on a decoded form of a tool call (the
// bytes shell_send really types, GHSA-x74w-mcqq-g9jv): a decoded form may only make a call stricter, never let an
// allow rule decide a call that a lower deny rule would stop.
func (i *Interceptor) MatchRestrictive(toolName string, input []byte) (Decision, bool) {
	rules, err := i.rules()
	if err != nil {
		return Decision{}, false
	}
	for _, r := range rules {
		if r.Action != "deny" && r.Action != "ask" {
			continue
		}
		if !ruleMatches(r, toolName, input) {
			continue
		}
		msg := r.Message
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
		}, true
	}
	return Decision{}, false
}

// Restricts reports whether anything could stop a call: an enabled deny or ask rule, or the fallback judge. When
// nothing could, a call whose input cannot be decoded for the rules needs no fail-closed handling. An unreadable rule
// set counts as restricting.
func (i *Interceptor) Restricts() bool {
	rules, err := i.rules()
	if err != nil {
		return true
	}
	for _, r := range rules {
		if r.Action == "deny" || r.Action == "ask" {
			return true
		}
	}
	i.mu.RLock()
	rv := i.reviewer
	i.mu.RUnlock()
	return rv != nil && i.judgeConfig().Enabled
}
