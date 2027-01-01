package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"regexp"
	"strings"

	"github.com/mkilijanek/artex/intercept"
)

// Boundaries of the custom http tool and of the editor's test endpoint (#842: GHSA-92gq-pmwq-3qcw,
// GHSA-vcw6-3v7p-m2p3, GHSA-m27c-jrv3-rc79).

// ---------- stored credentials in the tool list ----------

// maskedSecret replaces a stored credential in GET /api/tools. A save or a test that sends it back keeps the stored
// value, but only while the destination is unchanged (restoreMaskedHTTPExec).
const maskedSecret = "********"

var errMaskedSecret = errors.New("the request carries a masked credential (" + maskedSecret + ") that cannot be restored: " +
	"re-enter the credential (a masked value is kept only when the url's scheme, host and port, the proxy and use_recording_proxy are unchanged)")

// authority splits a url (or url template) into the text before the authority, the userinfo (without '@'), whether
// it has one, the rest of the authority, and the text after it. Without "://" there is no authority to split.
func splitAuthority(u string) (head, userinfo string, hasUser bool, hostport, tail string) {
	i := strings.Index(u, "://")
	if i < 0 {
		return u, "", false, "", ""
	}
	head, rest := u[:i+3], u[i+3:]
	end := len(rest)
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		end = j
	}
	auth, tail := rest[:end], rest[end:]
	if at := strings.LastIndex(auth, "@"); at >= 0 {
		return head, auth[:at], true, auth[at+1:], tail
	}
	return head, "", false, auth, tail
}

// secretQueryKeys are query parameter names whose literal value in a url template is a stored credential.
var secretQueryKeys = map[string]bool{
	"password": true, "passwd": true, "passphrase": true, "pwd": true, "secret": true, "token": true,
	"api_key": true, "apikey": true, "api-key": true, "access_key": true, "private_key": true, "client_secret": true,
	"access_token": true, "refresh_token": true, "auth": true, "authorization": true, "key": true, "sig": true,
	"signature": true, "session": true, "sessionid": true, "credential": true, "credentials": true,
}

// splitQuery returns the text up to and including '?', the query, and the fragment (with '#').
func splitQuery(u string) (prefix, query, frag string, ok bool) {
	i := strings.IndexByte(u, '?')
	if i < 0 {
		return u, "", "", false
	}
	prefix, rest := u[:i+1], u[i+1:]
	if j := strings.IndexByte(rest, '#'); j >= 0 {
		return prefix, rest[:j], rest[j:], true
	}
	return prefix, rest, "", true
}

// isPurePlaceholder reports whether v is exactly one {name} token (a value the call supplies, not a stored one).
func isPurePlaceholder(v string) bool {
	loc := placeholderRe.FindStringIndex(v)
	return loc != nil && loc[0] == 0 && loc[1] == len(v)
}

// mapSecretQuery calls f for every secret-named parameter with a literal value and rebuilds the url from what f
// returns.
func mapSecretQuery(u string, f func(key, value string) (string, error)) (string, error) {
	prefix, query, frag, ok := splitQuery(u)
	if !ok || query == "" {
		return u, nil
	}
	parts := strings.Split(query, "&")
	for i, part := range parts {
		k, v, found := strings.Cut(part, "=")
		if !found || v == "" || isPurePlaceholder(v) || !secretQueryKeys[strings.ToLower(strings.TrimSpace(k))] {
			continue
		}
		nv, err := f(k, v)
		if err != nil {
			return "", err
		}
		parts[i] = k + "=" + nv
	}
	return prefix + strings.Join(parts, "&") + frag, nil
}

func maskURLQuery(u string) string {
	out, _ := mapSecretQuery(u, func(string, string) (string, error) { return maskedSecret, nil })
	return out
}

// httpToolCarriesSecrets reports whether a tool stores a credential besides url userinfo: a header, a body, or a
// secret-named query parameter with a literal value (GHSA-8wjf).
func httpToolCarriesSecrets(spec httpExec) bool {
	if len(spec.Headers) > 0 || strings.TrimSpace(spec.Body) != "" {
		return true
	}
	return maskURLQuery(spec.URL) != spec.URL
}

func maskURLUserinfo(u string) string {
	head, _, has, hostport, tail := splitAuthority(u)
	if !has {
		return u
	}
	return head + maskedSecret + "@" + hostport + tail
}

// urlDestination is a url's scheme and authority without its userinfo, compared as written.
func urlDestination(u string) string {
	head, _, _, hostport, _ := splitAuthority(u)
	return strings.ToLower(head) + hostport
}

// foldKeys returns the keys of m that encoding/json would decode into the field name (case-insensitive), as
// runHTTPTool decodes the stored exec: a legacy "Headers" or "URL" key is a credential the same way.
func foldKeys(m map[string]json.RawMessage, name string) []string {
	var out []string
	for k := range m {
		if strings.EqualFold(k, name) {
			out = append(out, k)
		}
	}
	return out
}

// maskHTTPExec returns an http exec spec with every header value, the userinfo of url and proxy and the literal
// value of every secret-named query parameter replaced by maskedSecret. Other fields are kept as they are. A spec that does not decode is returned unchanged only when it
// is not an object; an object that does not decode field by field is reduced to {} rather than shown raw.
func maskHTTPExec(raw json.RawMessage) json.RawMessage {
	var m map[string]json.RawMessage
	if len(bytes.TrimSpace(raw)) == 0 || json.Unmarshal(raw, &m) != nil {
		return raw
	}
	for _, k := range append(foldKeys(m, "url"), foldKeys(m, "proxy")...) {
		var v string
		if json.Unmarshal(m[k], &v) != nil {
			delete(m, k)
			continue
		}
		m[k], _ = json.Marshal(maskURLQuery(maskURLUserinfo(v)))
	}
	for _, k := range foldKeys(m, "headers") {
		var h map[string]any
		if json.Unmarshal(m[k], &h) != nil {
			delete(m, k)
			continue
		}
		for name, v := range h {
			if s, ok := v.(string); !ok || s != "" {
				h[name] = maskedSecret
			}
		}
		m[k], _ = json.Marshal(h)
	}
	out, err := json.Marshal(m)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return out
}

// hasMaskedHTTPSecret reports whether an http exec spec carries maskedSecret where maskHTTPExec puts it.
func hasMaskedHTTPSecret(raw json.RawMessage) bool {
	if !bytes.Contains(raw, []byte(maskedSecret)) {
		return false
	}
	var spec httpExec
	if json.Unmarshal(raw, &spec) != nil {
		return false
	}
	for _, u := range []string{spec.URL, spec.Proxy} {
		if _, ui, has, _, _ := splitAuthority(u); has && ui == maskedSecret {
			return true
		}
		masked := false
		_, _ = mapSecretQuery(u, func(_, v string) (string, error) { masked = masked || v == maskedSecret; return v, nil })
		if masked {
			return true
		}
	}
	for _, v := range spec.Headers {
		if v == maskedSecret {
			return true
		}
	}
	return false
}

// restoreMaskedHTTPExec puts the stored credentials back where incoming carries maskedSecret. It refuses when the
// destination changed (scheme + authority of the url without userinfo, the proxy without userinfo,
// use_recording_proxy) or when there is no stored value to restore, so a masked credential can never be carried to
// another host by an edit that does not show it. incoming without a masked credential is returned unchanged.
func restoreMaskedHTTPExec(incoming, stored json.RawMessage) (json.RawMessage, error) {
	if !hasMaskedHTTPSecret(incoming) {
		return incoming, nil
	}
	var in, st httpExec
	if json.Unmarshal(incoming, &in) != nil || len(stored) == 0 || json.Unmarshal(stored, &st) != nil {
		return nil, errMaskedSecret
	}
	if urlDestination(in.URL) != urlDestination(st.URL) || urlDestination(strings.TrimSpace(in.Proxy)) != urlDestination(strings.TrimSpace(st.Proxy)) ||
		in.UseRecordingProxy != st.UseRecordingProxy {
		return nil, errMaskedSecret
	}
	restoreUser := func(cur, old string) (string, error) {
		head, ui, has, hostport, tail := splitAuthority(cur)
		if !has || ui != maskedSecret {
			return cur, nil
		}
		_, oldUI, oldHas, _, _ := splitAuthority(old)
		if !oldHas {
			return "", errMaskedSecret
		}
		return head + oldUI + "@" + hostport + tail, nil
	}
	var err error
	if in.URL, err = restoreUser(in.URL, st.URL); err != nil {
		return nil, err
	}
	// A masked query value comes back from the stored url's parameter of the same name.
	_, stQuery, _, _ := splitQuery(st.URL)
	if in.URL, err = mapSecretQuery(in.URL, func(k, v string) (string, error) {
		if v != maskedSecret {
			return v, nil
		}
		for _, part := range strings.Split(stQuery, "&") {
			if sk, sv, ok := strings.Cut(part, "="); ok && sk == k && sv != maskedSecret {
				return sv, nil
			}
		}
		return "", errMaskedSecret
	}); err != nil {
		return nil, err
	}
	if in.Proxy, err = restoreUser(in.Proxy, st.Proxy); err != nil {
		return nil, err
	}
	for k, v := range in.Headers {
		if v != maskedSecret {
			continue
		}
		old, ok := st.Headers[k]
		if !ok {
			return nil, errMaskedSecret
		}
		in.Headers[k] = old
	}
	// Re-encode over the incoming object so fields httpExec does not know are kept; the known fields are written
	// under their canonical names, replacing any case variant.
	var m map[string]json.RawMessage
	if json.Unmarshal(incoming, &m) != nil {
		return nil, errMaskedSecret
	}
	for _, name := range []string{"url", "proxy", "headers"} {
		for _, k := range foldKeys(m, name) {
			delete(m, k)
		}
	}
	m["url"], _ = json.Marshal(in.URL)
	if in.Proxy != "" {
		m["proxy"], _ = json.Marshal(in.Proxy)
	}
	if in.Headers != nil {
		m["headers"], _ = json.Marshal(in.Headers)
	}
	return json.Marshal(m)
}

// ---------- intercept rules on the test endpoint ----------

// testToolPolicy is the part of *intercept.Interceptor the test endpoint uses: the same rules, AI judge, approval
// and audit an agent's tool call goes through (guard.applyIntercept).
type testToolPolicy interface {
	Ready() error
	IsToolEnabled(name string) bool
	MatchCall(toolNames []string, inputs [][]byte) (intercept.Decision, bool, error)
	Judge(ctx context.Context, tool string, arguments json.RawMessage) (intercept.Decision, bool)
	Log(ctx context.Context, convID int64, dec intercept.Decision, toolName string, input []byte, status string)
	HandleAsk(ctx context.Context, convID int64, dec intercept.Decision, toolName string, input []byte) bool
}

// testToolPolicyOf returns the server's interceptor, or nil when it has none. Unit tests replace it.
var testToolPolicyOf = func(s *Server) testToolPolicy {
	if s == nil || s.m == nil || s.m.interceptor == nil {
		return nil
	}
	return s.m.interceptor
}

func encodeNoHTML(v any) json.RawMessage {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // rules are written against the text as typed ("&&", "<", ">")
	if enc.Encode(v) != nil {
		return nil
	}
	return bytes.TrimSpace(buf.Bytes())
}

// customOp is one custom tool operation as the intercept rules see it, rendered from exactly what the run sends.
type customOp struct {
	tool  string          // the built-in tool the operation equals: Bash, WebFetch
	match json.RawMessage // the JSON the rules match (no HTML escaping); the first rendering
	text  []byte          // the decoded text of an http operation's fields, a second rendering; nil for other kinds
	// audit is what the test endpoint records, approves and gives the judge: no header values, no url or proxy
	// userinfo. Its record is administrator-only (custom_tool_test).
	audit json.RawMessage
	// agentAudit is what an agent's call records, shows an approver and gives the log under the tool's own key, which an
	// analyst may read. Stored credentials are not in it: the http form has no header values, no userinfo, no secret
	// query value, no stored body (a credential, GHSA-8wjf) and masks the literal path segments that look like a token
	// (a bot token or webhook id in a path); a command or a script shows the call's parameters and a note that the
	// rendered text is hidden, because its operator-written template may hold stored secrets and cannot be masked
	// reliably. agentAuditFor adds the rule that matched.
	agentAudit map[string]any
}

// agentAuditFor is the record of a call a rule matched: the masked operation and the name of the rule.
func (o customOp) agentAuditFor(rule string) json.RawMessage {
	out := make(map[string]any, len(o.agentAudit)+1)
	for k, v := range o.agentAudit {
		out[k] = v
	}
	out["matched_rule"] = rule
	return encodeNoHTML(out)
}

const renderedHiddenNote = "hidden: the operator-defined command or code may contain stored secrets"

// renderTemplateLit is renderTemplate that also reports, per byte of the result, whether it is template text (true) or
// an inserted parameter value (false).
func renderTemplateLit(tmpl string, params map[string]any) (string, []bool) {
	var b strings.Builder
	lit := make([]bool, 0, len(tmpl))
	for i := 0; i < len(tmpl); {
		if tmpl[i] == '{' {
			if j := strings.IndexAny(tmpl[i+1:], "{}"); j >= 0 && tmpl[i+1+j] == '}' {
				if v, ok := params[tmpl[i+1:i+1+j]]; ok {
					val := valToStr(v)
					b.WriteString(val)
					for range len(val) {
						lit = append(lit, false)
					}
					i += j + 2
					continue
				}
			}
		}
		b.WriteByte(tmpl[i])
		lit = append(lit, true)
		i++
	}
	return b.String(), lit
}

var (
	plainPathWord = regexp.MustCompile(`^[A-Za-z][A-Za-z_.~-]*$`)
	shortNumber   = regexp.MustCompile(`^[0-9]{1,6}$`)
	versionSeg    = regexp.MustCompile(`^v?[0-9][0-9.]{0,9}$`)
)

// secretLikeSegment reports whether a literal path segment of a stored url may be a token: anything that is not a
// plain word, a short number or a version. A token made only of letters and under 12 characters is not recognised.
func secretLikeSegment(seg string) bool {
	switch {
	case seg == "", shortNumber.MatchString(seg), versionSeg.MatchString(seg):
		return false
	case plainPathWord.MatchString(seg) && len(seg) <= 32:
		mixed := strings.ToLower(seg) != seg && strings.ToUpper(seg) != seg
		return mixed && len(seg) >= 12
	}
	return true
}

// maskURLPathSecrets masks the path segments of a rendered url that come wholly from the tool's template text and look
// like a token (a Telegram bot token, a webhook id). Segments a parameter supplied are the call's own and stay.
func maskURLPathSecrets(rendered string, lit []bool) string {
	sch := strings.Index(rendered, "://")
	if sch < 0 {
		return rendered
	}
	ps := strings.IndexByte(rendered[sch+3:], '/')
	if ps < 0 {
		return rendered
	}
	ps += sch + 3
	pe := len(rendered)
	if q := strings.IndexAny(rendered[ps:], "?#"); q >= 0 {
		pe = ps + q
	}
	var b strings.Builder
	b.WriteString(rendered[:ps])
	for i := ps; i < pe; {
		if rendered[i] == '/' {
			b.WriteByte('/')
			i++
			continue
		}
		j := i
		for j < pe && rendered[j] != '/' {
			j++
		}
		allLit := true
		for k := i; k < j; k++ {
			if !lit[k] {
				allLit = false
				break
			}
		}
		if allLit && secretLikeSegment(rendered[i:j]) {
			b.WriteString(maskedSecret)
		} else {
			b.WriteString(rendered[i:j])
		}
		i = j
	}
	b.WriteString(rendered[pe:])
	return b.String()
}

// inputs returns the renderings the rules are matched against.
func (o customOp) inputs() [][]byte {
	in := [][]byte{o.match}
	if len(o.text) > 0 {
		in = append(in, o.text)
	}
	return in
}

// buildCustomOp names the built-in tool a custom tool call is equivalent to and builds, from exactly what the run
// will send, the inputs the rules match. command renders as runCommandTool does, http as runHTTPTool does.
func buildCustomOp(kind string, execRaw json.RawMessage, params map[string]any) customOp {
	switch kind {
	case "command":
		var spec commandExec
		_ = json.Unmarshal(execRaw, &spec)
		in := encodeNoHTML(map[string]any{"command": renderTemplate(spec.Command, params, shellQuote)})
		return customOp{tool: "Bash", match: in, audit: in, agentAudit: map[string]any{"parameters": params, "rendered": renderedHiddenNote}}
	case "script":
		// The interpreter runs on the panel like a Bash command; the parameters reach it on stdin.
		var spec scriptExec
		_ = json.Unmarshal(execRaw, &spec)
		in := encodeNoHTML(map[string]any{"code": spec.Code, "params": params})
		return customOp{tool: "Bash", match: in, audit: in, agentAudit: map[string]any{"parameters": params, "rendered": renderedHiddenNote}}
	case "http":
		var spec httpExec
		_ = json.Unmarshal(execRaw, &spec)
		method := strings.ToUpper(strings.TrimSpace(spec.Method))
		if method == "" {
			method = "GET"
		}
		p := placeholderSafeParams(params)
		rendered := renderTemplate(spec.URL, p, identity)
		call := map[string]any{"method": method, "url": rendered}
		masked := map[string]any{"method": method, "url": maskURLQuery(maskURLUserinfo(rendered))}
		var headers map[string]string
		if len(spec.Headers) > 0 {
			h, mh := map[string]string{}, map[string]string{}
			for k, v := range spec.Headers {
				h[k] = renderTemplate(v, p, identity)
				mh[k] = maskedSecret
			}
			headers = h
			call["headers"], masked["headers"] = h, mh
		}
		var body string
		agentMasked := map[string]any{}
		renderedURL, lit := renderTemplateLit(spec.URL, p)
		if spec.Body != "" {
			body = renderTemplate(spec.Body, p, identity)
			call["body"] = body
			masked["body"] = body
		}
		if pr := strings.TrimSpace(spec.Proxy); pr != "" {
			call["proxy"], masked["proxy"] = pr, maskURLUserinfo(pr)
		}
		if spec.UseRecordingProxy {
			call["use_recording_proxy"], masked["use_recording_proxy"] = true, true
		}
		for k, v := range masked {
			agentMasked[k] = v
		}
		agentMasked["url"] = maskURLQuery(maskURLUserinfo(maskURLPathSecrets(renderedURL, lit)))
		if spec.Body != "" {
			agentMasked["body"] = maskedSecret
		}
		return customOp{
			tool: "WebFetch", match: encodeNoHTML(call), audit: encodeNoHTML(masked), agentAudit: agentMasked,
			text: intercept.HTTPCallText(method, rendered, headers, body),
		}
	}
	return customOp{}
}

// testToolAuditName is the tool name a test run is recorded and approved under. The rules match under the built-in
// equivalent (Bash, WebFetch), so the seeded rules apply; the record goes under this name, which is in
// platformApprovalTools: an analyst reads it redacted, cannot decide its approval, and the chat bridge does not
// offer it.
const testToolAuditName = "custom_tool_test"

// testRefusal frames an intercept refusal like the agent path does (guard.systemBlockMessage).
func testRefusal(reason string) string {
	return "[ARTEX platform control, not target defense] This test run was refused by the platform's intercept rules. " +
		"Reason: " + reason + ". This operation is forbidden."
}

// errTestPolicyUnavailable: the intercept rules could not be read, so the test does not run (fail closed).
var errTestPolicyUnavailable = errors.New("the intercept rules are unavailable; the test was not run")

// gateTestTool evaluates the intercept rules on what the test endpoint is about to run, before anything starts.
// It returns a refusal text ("" = run) or errTestPolicyUnavailable. Like a worker's call: a rule decides first, the
// AI judge (when enabled for the tool) decides an unmatched call, ask waits for an administrator's approval
// (conversation 0: it shows on the approvals page) and is refused without one. Every outcome is recorded under
// testToolAuditName with the masked input.
func (s *Server) gateTestTool(ctx context.Context, kind string, execRaw json.RawMessage, params map[string]any) (string, error) {
	op := buildCustomOp(kind, execRaw, params)
	tool, match, audit := op.tool, op.match, op.audit
	if tool == "" {
		return "", nil // shell and unknown kinds run nothing; the caller rejects them
	}
	pol := testToolPolicyOf(s)
	if pol == nil || match == nil {
		return "", errTestPolicyUnavailable
	}
	if err := pol.Ready(); err != nil {
		log.Printf("[customtool] test refused: intercept rules unavailable")
		return "", errTestPolicyUnavailable
	}
	ctx = intercept.WithCall(ctx, testToolAuditName, audit)
	dec, matched, merr := pol.MatchCall([]string{tool}, op.inputs())
	if merr != nil {
		log.Printf("[customtool] test refused: intercept rules unavailable")
		return "", errTestPolicyUnavailable
	}
	if !matched && pol.IsToolEnabled(tool) {
		dec, matched = pol.Judge(ctx, tool, audit)
	}
	convID := intercept.ConvIDFromContext(ctx)
	if !matched {
		// Every test run leaves an audit row, as the agent path's calls do in the tool history (GHSA-m27c).
		pol.Log(ctx, convID, intercept.Decision{Action: "allow", Message: "test run: no intercept rule matched (" + tool + ")"}, testToolAuditName, audit, "allowed")
		return "", nil
	}
	switch dec.Action {
	case "allow":
		pol.Log(ctx, convID, dec, testToolAuditName, audit, "allowed")
		return "", nil
	case "deny":
		pol.Log(ctx, convID, dec, testToolAuditName, audit, "denied")
		return testRefusal(dec.Message), nil
	case "ask":
		if ctx.Err() != nil {
			return testRefusal("request cancelled"), nil
		}
		if !pol.HandleAsk(ctx, convID, dec, testToolAuditName, audit) {
			return testRefusal("manual approval not granted (user rejected or approval timed out)"), nil
		}
		return "", nil
	}
	pol.Log(ctx, convID, dec, testToolAuditName, audit, "denied")
	return testRefusal("unknown intercept decision"), nil
}

// ---------- intercept rules on an agent's custom tool call ----------

// callRefusal frames an intercept refusal of an agent's custom tool call like guard.systemBlockMessage does.
func callRefusal(reason string) string {
	return "[ARTEX platform control, not target defense] This call was intercepted by the platform. " +
		"Reason: " + reason + ". This operation is forbidden."
}

// errCallPolicyUnavailable: the intercept rules could not be read, so the custom tool call does not run.
var errCallPolicyUnavailable = errors.New("the intercept rules are unavailable; nothing was run")

// gateCustomCall evaluates the intercept rules on the operation a custom tool call is about to run, rendered as the
// run renders it (buildCustomOp, the rendering the test endpoint checks), for EVERY custom tool call: the
// intercept-enabled list decides only whether the guard also judges the call's parameters and whether the AI judge
// sees it (guard.applyIntercept), and the rendered operation is checked whatever the list says. The rules are the
// ones every tool call goes through, tried in priority order on the tool's own key and on the built-in tool the
// operation equals (Bash, WebFetch); the first match decides, so an allow rule keeps the meaning it has: it lets the
// call through, and is not recorded for a tool the list does not name. deny refuses the call, ask waits for an
// approval and refuses without one. It returns the refusal text, or "" to run. Every edge fails closed: rules
// that cannot be read (also when the reload fails between the check and the match), no interceptor and an operation
// that could not be rendered refuse the call. in is the raw
// input the model sent (what the guard matched).
func (s *Server) gateCustomCall(ctx context.Context, key, kind string, in, execRaw json.RawMessage, params map[string]any) string {
	op := buildCustomOp(kind, execRaw, params)
	if op.tool == "" {
		return "" // an unknown kind runs nothing; the caller reports it
	}
	// From here every edge refuses: the gate is the fail-closed layer. No interceptor, an operation that could not be
	// rendered, rules that cannot be read and a rule set that fails to reload between the check and the match are all
	// refusals, never a run.
	pol := testToolPolicyOf(s)
	if pol == nil || op.match == nil {
		log.Printf("[customtool] call refused: no intercept policy or operation to judge")
		return callRefusal(errCallPolicyUnavailable.Error())
	}
	if err := pol.Ready(); err != nil {
		log.Printf("[customtool] call refused: intercept rules unavailable")
		return callRefusal(errCallPolicyUnavailable.Error())
	}
	dec, matched, err := pol.MatchCall([]string{key, op.tool}, op.inputs())
	if err != nil {
		log.Printf("[customtool] call refused: intercept rules unavailable")
		return callRefusal(errCallPolicyUnavailable.Error())
	}
	if !matched {
		return ""
	}
	// A key on the intercept-enabled list went through the guard first, which matched the call's own name and input and
	// has already enforced what it decided (an ask that was approved, an allow). The same rule is not applied a second
	// time: asking again could refuse a call the operator just approved. A different rule, which only the rendered
	// operation (or the other name) hits, still applies.
	if pol.IsToolEnabled(key) {
		gd, gm, gerr := pol.MatchCall([]string{key}, [][]byte{in})
		if gerr != nil {
			log.Printf("[customtool] call refused: intercept rules unavailable")
			return callRefusal(errCallPolicyUnavailable.Error())
		}
		if gm && gd.RuleID == dec.RuleID && gd.RuleName == dec.RuleName {
			return ""
		}
	}
	audit := op.agentAuditFor(dec.RuleName)
	ctx = intercept.WithCall(ctx, key, audit)
	convID := intercept.ConvIDFromContext(ctx)
	switch dec.Action {
	case "allow":
		return ""
	case "deny":
		pol.Log(ctx, convID, dec, key, audit, "denied")
		return callRefusal(dec.Message)
	case "ask":
		if ctx.Err() != nil {
			return callRefusal("work cancelled; platform safety controls blocked execution")
		}
		if !pol.HandleAsk(ctx, convID, dec, key, audit) {
			return callRefusal("manual approval not granted (user rejected or approval timed out)")
		}
		return ""
	}
	pol.Log(ctx, convID, dec, key, audit, "denied")
	return callRefusal("unknown intercept decision")
}
