package intercept

import "log"

// MatchRestrictive is Match limited to deny and ask rules. The guard uses it on a decoded form of a tool call (the
// bytes shell_send really types, GHSA-x74w-mcqq-g9jv): a decoded form may only make a call stricter, never let an
// allow rule decide a call that a lower deny rule would stop. It takes Match's path for those rules: the raw input,
// then the decoded shell command (cmdpolicy), and a command that cannot be decoded takes the rule's own action. A
// rule set that cannot be read denies (GHSA-3gwj).
func (i *Interceptor) MatchRestrictive(toolName string, input []byte) (Decision, bool) {
	rules, err := i.rules()
	if err != nil {
		log.Printf("[intercept] intercept rules could not be loaded (%s): tool %s denied", errClass(err), logSafe(toolName))
		return Decision{Action: "deny", Message: "intercept rules could not be loaded, so this call cannot be checked and is refused"}, true
	}
	var forms *shellForms
	for _, r := range rules {
		if r.Action != "deny" && r.Action != "ask" {
			continue
		}
		if ruleMatches(r, toolName, input) {
			return ruleDecision(r, ""), true
		}
		if r.MatchTarget != "tool_input" {
			continue
		}
		if forms == nil {
			forms = decodeShell(toolName, input)
		}
		if forms.matches(r) {
			return ruleDecision(r, ""), true
		}
		if forms.err != nil {
			return ruleDecision(r, "intercept rule ["+r.Name+"] could not be evaluated because the shell command could not be fully decoded ("+forms.err.Error()+"), so the call is not run unchecked. Rewrite the command with a literal program name, balanced quoting and no script piped into a shell"), true
		}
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
