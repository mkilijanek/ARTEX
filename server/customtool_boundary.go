package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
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
	Match(toolName string, input []byte) (intercept.Decision, bool)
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

// testToolCall names the built-in tool a test run is equivalent to and builds, from exactly what the run will send,
// the input the rules match (match) and the input the audit, the approval and the AI judge see (audit: no header
// values, no url or proxy userinfo). command renders as runCommandTool does, http as runHTTPTool does.
func testToolCall(kind string, execRaw json.RawMessage, params map[string]any) (tool string, match, audit json.RawMessage) {
	switch kind {
	case "command":
		var spec commandExec
		_ = json.Unmarshal(execRaw, &spec)
		in := encodeNoHTML(map[string]any{"command": renderTemplate(spec.Command, params, shellQuote)})
		return "Bash", in, in
	case "script":
		// The interpreter runs on the panel like a Bash command; the parameters reach it on stdin.
		var spec scriptExec
		_ = json.Unmarshal(execRaw, &spec)
		in := encodeNoHTML(map[string]any{"code": spec.Code, "params": params})
		return "Bash", in, in
	case "http":
		var spec httpExec
		_ = json.Unmarshal(execRaw, &spec)
		method := strings.ToUpper(strings.TrimSpace(spec.Method))
		if method == "" {
			method = "GET"
		}
		p := placeholderSafeParams(params)
		call := map[string]any{"method": method, "url": renderTemplate(spec.URL, p, identity)}
		masked := map[string]any{"method": method, "url": maskURLQuery(maskURLUserinfo(renderTemplate(spec.URL, p, identity)))}
		if len(spec.Headers) > 0 {
			h, mh := map[string]string{}, map[string]string{}
			for k, v := range spec.Headers {
				h[k] = renderTemplate(v, p, identity)
				mh[k] = maskedSecret
			}
			call["headers"], masked["headers"] = h, mh
		}
		if spec.Body != "" {
			call["body"] = renderTemplate(spec.Body, p, identity)
			masked["body"] = call["body"]
		}
		if pr := strings.TrimSpace(spec.Proxy); pr != "" {
			call["proxy"], masked["proxy"] = pr, maskURLUserinfo(pr)
		}
		if spec.UseRecordingProxy {
			call["use_recording_proxy"], masked["use_recording_proxy"] = true, true
		}
		return "WebFetch", encodeNoHTML(call), encodeNoHTML(masked)
	}
	return "", nil, nil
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
	tool, match, audit := testToolCall(kind, execRaw, params)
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
	dec, matched := pol.Match(tool, match)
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
