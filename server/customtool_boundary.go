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

// maskHTTPExec returns an http exec spec with every header value and the userinfo of url and proxy replaced by
// maskedSecret. Other fields are kept as they are. A spec that does not decode is returned unchanged only when it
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
		m[k], _ = json.Marshal(maskURLUserinfo(v))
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
		masked := map[string]any{"method": method, "url": maskURLUserinfo(renderTemplate(spec.URL, p, identity))}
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

// testRefusal frames an intercept refusal like the agent path does (guard.systemBlockMessage).
func testRefusal(reason string) string {
	return "[ARTEX platform control, not target defense] This test run was refused by the platform's intercept rules. " +
		"Reason: " + reason + ". This operation is forbidden."
}

// errTestPolicyUnavailable: the intercept rules could not be read, so the test does not run (fail closed).
var errTestPolicyUnavailable = errors.New("the intercept rules are unavailable; the test was not run")

// gateTestTool evaluates the intercept rules on what the test endpoint is about to run, before anything starts.
// It returns a refusal text ("" = run) or errTestPolicyUnavailable. Like a worker's call: a rule decides first, the
// AI judge (when enabled for the tool) decides an unmatched call, deny and allow are logged, ask waits for a human
// approval (conversation 0: it shows on the approvals page) and is refused without one.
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
	ctx = intercept.WithCall(ctx, tool, audit)
	dec, matched := pol.Match(tool, match)
	if !matched && pol.IsToolEnabled(tool) {
		dec, matched = pol.Judge(ctx, tool, audit)
	}
	if !matched {
		return "", nil
	}
	convID := intercept.ConvIDFromContext(ctx)
	switch dec.Action {
	case "allow":
		pol.Log(ctx, convID, dec, tool, audit, "allowed")
		return "", nil
	case "deny":
		pol.Log(ctx, convID, dec, tool, audit, "denied")
		return testRefusal(dec.Message), nil
	case "ask":
		if ctx.Err() != nil {
			return testRefusal("request cancelled"), nil
		}
		if !pol.HandleAsk(ctx, convID, dec, tool, audit) {
			return testRefusal("manual approval not granted (user rejected or approval timed out)"), nil
		}
		return "", nil
	}
	return testRefusal("unknown intercept decision"), nil
}
