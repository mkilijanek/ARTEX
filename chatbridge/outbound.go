package chatbridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

// A chat app is an external data surface: messages leave the deployment,
// sit on the chat provider's servers and on every member's phone. What the
// bridge sends is therefore fixed wording, titles, statuses, counts and links
// by default (issue #9). Free-form text, such as a main-agent answer, goes
// out only when the operator turns on excerpts for the bridge, and then only
// through SafeText. SafeText is deliberately blunt:
//
//   - Code is dropped: fenced blocks (``` and ~~~) and indented blocks.
//     Agents put requests, responses, tool output and payloads there, which is
//     exactly the evidence that stays in ARTEX.
//   - Known secrets passed by the caller (the task's stored credentials) are
//     replaced wherever they appear.
//   - Common credential shapes are masked: private key blocks, credentials in
//     URLs, Authorization and Cookie headers, bearer tokens, JWTs, well-known
//     API key formats, curl -u, session cookies and key=value pairs whose key
//     names a password, secret, token or key, quoted values included, also
//     when the quotes are backslash-escaped (JSON inside a string, GHSA-hx8x).
//
// Pattern masking cannot know every shape a credential takes. That is why
// excerpts are an opt-in and the full text stays in ARTEX.

// Redacted replaces a masked value.
const Redacted = "[redacted]"

// CodeOmitted replaces a dropped code block.
const CodeOmitted = "[code block omitted, open ARTEX to see it]"

const secretKey = `[a-z0-9_.-]*(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|credential|sessid|session[_-]?id|auth)[a-z0-9_.-]*`

var (
	fencedCodeRe   = regexp.MustCompile("(?s)(```|~~~).*?(```|~~~|$)")
	indentedCodeRe = regexp.MustCompile(`(?m)(?:^(?: {4}|\t)[^\n]*(?:\n|$))+`)
	privateKeyRe   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	urlUserinfoRe  = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^\s/?#@]+@`)
	authHeaderRe   = regexp.MustCompile(`(?im)\b((?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token)(\s*:\s*)[^\r\n]+`)
	bearerRe       = regexp.MustCompile(`(?i)\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=-]{8,}`)
	curlUserRe     = regexp.MustCompile(`(?i)((?:^|\s)(?:-u|--user|--proxy-user)(?:\s+|=))(?:"[^"\n]*"|'[^'\n]*'|\S+)`)
	jwtRe          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`)
	apiKeyRe       = regexp.MustCompile(`\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})`)
	sessionIDRe    = regexp.MustCompile(`(?i)\b((?:[a-z0-9_-]+\.)?sid|[a-z0-9_]*sess[a-z0-9_]*)(\s*=\s*)[^\s"',;&]+`)
	// The quotes around key and value may be backslash-escaped any number of times: \"password\":\"...\" is how a
	// credential looks inside a JSON string (GHSA-hx8x).
	secretKVRe = regexp.MustCompile(`(?i)\b(` + secretKey + `)(\\*["']?\s*[:=]\s*)(\\*"[^"\n]*?\\*"|\\*'[^'\n]*?\\*'|[^\s"',;&\\]+)`)
	// secretNameRe is a JSON key or header name whose value is a credential.
	secretNameRe = regexp.MustCompile(`(?i)^(?:` + secretKey + `|(?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token)$`)
)

// SafeText prepares untrusted text for a chat message: it drops code, masks
// secrets and cuts the result to maxRunes runes (0 = no cut), marking a cut
// with an ellipsis.
func SafeText(text string, secrets []string, maxRunes int) string {
	out, _ := safeText(text, secrets, maxRunes)
	return out
}

// safeText is SafeText that also reports whether it removed anything: code, a
// masked value or the tail of a cut. Whitespace changes do not count.
func safeText(text string, secrets []string, maxRunes int) (string, bool) {
	out := strings.ReplaceAll(text, "\r\n", "\n")
	changed := false
	apply := func(next string) {
		if next != out {
			changed = true
			out = next
		}
	}
	apply(fencedCodeRe.ReplaceAllString(out, CodeOmitted))
	apply(indentedCodeRe.ReplaceAllString(out, CodeOmitted+"\n"))
	apply(privateKeyRe.ReplaceAllString(out, Redacted))
	for _, form := range secretForms(secrets) {
		apply(strings.ReplaceAll(out, form, Redacted))
	}
	apply(urlUserinfoRe.ReplaceAllString(out, "${1}"+Redacted+"@"))
	apply(authHeaderRe.ReplaceAllString(out, "${1}${2}"+Redacted))
	apply(bearerRe.ReplaceAllString(out, "${1}${2}"+Redacted))
	apply(curlUserRe.ReplaceAllString(out, "${1}"+Redacted))
	apply(jwtRe.ReplaceAllString(out, Redacted))
	apply(apiKeyRe.ReplaceAllString(out, Redacted))
	apply(sessionIDRe.ReplaceAllString(out, "${1}${2}"+Redacted))
	apply(secretKVRe.ReplaceAllString(out, "${1}${2}"+Redacted))
	out = strings.TrimSpace(out)
	if maxRunes > 0 && utf8.RuneCountInString(out) > maxRunes {
		r := []rune(out)
		out = strings.TrimSpace(string(r[:maxRunes-1])) + "…"
		changed = true
	}
	return out, changed
}

// secretForms are the spellings of the known secrets to mask: each value as it is and as JSON writes it inside a
// string, once and twice (a value with a quote or a backslash is stored escaped in tool input). Very short values (a
// PIN, "admin") would mask ordinary words and are left out.
func secretForms(secrets []string) []string {
	var forms []string
	for _, s := range secrets {
		if s = strings.TrimSpace(s); utf8.RuneCountInString(s) < 4 {
			continue
		}
		e1 := jsonStringBody(s)
		forms = append(forms, s)
		if e1 != s {
			forms = append(forms, e1, jsonStringBody(e1))
		}
	}
	return forms
}

func jsonStringBody(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	b := bytes.TrimSpace(buf.Bytes())
	return string(b[1 : len(b)-1])
}

// excerptMaxDepth bounds the nesting of the tool input, counting a string that holds JSON as one more level.
const excerptMaxDepth = 32

// ApprovalExcerpt is the excerpt of a tool input (JSON) for a remote approval push (GHSA-hx8x, GHSA-6rjm). It masks on
// the structure, not on the serialized text, so an escaped or re-encoded credential is seen as what it is:
//
//   - the value of a key that names a credential or an auth header is replaced whole, whatever its type, and so is
//     the value next to a {"name": "Authorization", "value": ...} pair;
//   - a string that holds JSON (encoded twice or more) is decoded and masked the same way;
//   - every other string, and every key, goes through SafeText with the known secrets.
//
// complete reports that the excerpt shows the whole input unchanged: nothing masked, dropped or cut. A caller must not
// ask a person to allow on an excerpt that is not complete. Input that is not one JSON value, or that is nested too
// deep, gets no excerpt at all ("", false): fail closed.
func ApprovalExcerpt(raw []byte, secrets []string, maxRunes int) (excerpt string, complete bool) {
	v, ok := decodeJSON(raw)
	if !ok {
		return "", false
	}
	masked, changed, ok := maskJSON(v, secrets, 0)
	if !ok {
		return "", false
	}
	// Keys that repeat (also in another case) collapse into one when decoded, so the excerpt would hide the others.
	changed = changed || repeatsKeys(raw)
	b, ok := encodeJSON(masked)
	if !ok {
		return "", false
	}
	out := string(b)
	// Last guard: a known secret in any spelling must not survive, whatever path it took.
	for _, form := range secretForms(secrets) {
		if strings.Contains(out, form) {
			return "", false
		}
	}
	if maxRunes > 0 && utf8.RuneCountInString(out) > maxRunes {
		r := []rune(out)
		out = string(r[:maxRunes-1]) + "…"
		changed = true
	}
	return out, !changed
}

func decodeJSON(raw []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return v, true
}

func encodeJSON(v any) ([]byte, bool) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, false
	}
	return bytes.TrimSpace(buf.Bytes()), true
}

// repeatsKeys reports whether a JSON object in raw has a key twice, compared without case. A tool may read either
// spelling (Go's encoding/json matches keys without case), and a decoded map keeps only one.
func repeatsKeys(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	type frame struct {
		object bool
		seen   map[string]bool
		key    bool // the next token of an object is a key
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		top := (*frame)(nil)
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.key {
			if k, isKey := tok.(string); isKey {
				lk := strings.ToLower(k)
				if top.seen[lk] {
					return true
				}
				top.seen[lk] = true
				top.key = false
				continue
			}
		}
		switch tok {
		case json.Delim('{'):
			if top != nil && top.object {
				top.key = true
			}
			stack = append(stack, &frame{object: true, seen: map[string]bool{}, key: true})
			continue
		case json.Delim('['):
			if top != nil && top.object {
				top.key = true
			}
			stack = append(stack, &frame{})
			continue
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return false
			}
			continue
		}
		if top != nil && top.object {
			top.key = true
		}
	}
}

// pairNameKeys are the keys that name the header or field of a name/value pair.
var pairNameKeys = map[string]bool{"name": true, "key": true, "header": true, "field": true}

// maskJSON returns v with its credentials masked and whether anything changed. ok is false when v is nested deeper
// than excerptMaxDepth.
func maskJSON(v any, secrets []string, depth int) (out any, changed, ok bool) {
	if depth > excerptMaxDepth {
		return nil, true, false
	}
	switch t := v.(type) {
	case map[string]any:
		// A name/value pair whose name is a credential field: every other member is its value.
		pairSecret := false
		for k, val := range t {
			if s, isStr := val.(string); isStr && pairNameKeys[strings.ToLower(k)] && secretNameRe.MatchString(strings.TrimSpace(s)) {
				pairSecret = true
			}
		}
		m := make(map[string]any, len(t))
		for k, val := range t {
			key, kch := safeText(k, secrets, 0)
			changed = changed || kch
			switch {
			case secretNameRe.MatchString(strings.TrimSpace(k)):
				m[key], changed = Redacted, true
			case pairSecret && !pairNameKeys[strings.ToLower(k)]:
				m[key], changed = Redacted, true
			default:
				mv, vch, vok := maskJSON(val, secrets, depth+1)
				if !vok {
					return nil, true, false
				}
				m[key], changed = mv, changed || vch
			}
		}
		return m, changed, true
	case []any:
		a := make([]any, len(t))
		for i, val := range t {
			mv, vch, vok := maskJSON(val, secrets, depth+1)
			if !vok {
				return nil, true, false
			}
			a[i], changed = mv, changed || vch
		}
		return a, changed, true
	case string:
		if trimmed := strings.TrimSpace(t); strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, `"`) {
			if inner, isJSON := decodeJSON([]byte(trimmed)); isJSON {
				mv, vch, vok := maskJSON(inner, secrets, depth+1)
				if !vok {
					return nil, true, false
				}
				b, eok := encodeJSON(mv)
				if !eok {
					return nil, true, false
				}
				return string(b), vch || repeatsKeys([]byte(trimmed)), true
			}
		}
		s, ch := safeText(t, secrets, 0)
		return s, ch, true
	case json.Number:
		for _, form := range secretForms(secrets) {
			if t.String() == form {
				return Redacted, true, true
			}
		}
		return t, false, true
	default: // bool, nil
		return t, false, true
	}
}
