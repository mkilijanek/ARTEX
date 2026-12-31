package chatbridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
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
//     when the quotes are backslash-escaped (JSON inside a string, GHSA-hx8x),
//     and command-line password forms (mysql -p, --password VALUE, sshpass -p,
//     redis-cli -a, /p:, -U user%pass, user:pass@host).
//   - Invisible format characters are dropped and the text is NFKC-normalized
//     first, so they can neither split a key or a secret nor hide text.
//
// Pattern masking cannot know every shape a credential takes. That is why
// excerpts are an opt-in and the full text stays in ARTEX.

// Redacted replaces a masked value.
const Redacted = "[redacted]"

// CodeOmitted replaces a dropped code block.
const CodeOmitted = "[code block omitted, open ARTEX to see it]"

const secretKey = `[a-z0-9_.-]*(?:password|passwd|passphrase|passcode|pwd|secret|token|api[_ .-]?key|access[_ .-]?key|private[_ .-]?key|client[_ .-]?secret|credential|sessid|session[_ .-]?id|auth)[a-z0-9_.-]*`

// secretWord are short credential names that are matched only as a whole word (pass, not bypass).
const secretWord = `pass|pw|pin|otp`

var (
	indentedCodeRe = regexp.MustCompile(`(?m)(?:^(?: {4}|\t)[^\n]*(?:\n|$))+`)
	privateKeyRe   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	urlUserinfoRe  = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^\s/?#@]+@`)
	authHeaderRe   = regexp.MustCompile(`(?i)\b(?:proxy-)?(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*`)
	bearerRe       = regexp.MustCompile(`(?i)\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=-]{8,}`)
	curlUserRe     = regexp.MustCompile(`(?i)(?:^|\s)(?:-u|--user|--proxy-user)(?:\s+|=)`)
	jwtRe          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`)
	apiKeyRe       = regexp.MustCompile(`\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})`)
	sessionIDRe    = regexp.MustCompile(`(?i)\b(?:(?:[a-z0-9_-]+\.)?sid|[a-z0-9_]*sess[a-z0-9_]*)\s*=\s*`)
	// Command-line password forms: a credential flag with its value as the next word, mysql -pVALUE, the -p/-a value
	// of tools that take a password that way, xfreerdp /p:VALUE, smbclient -U user%VALUE and user:VALUE@host
	// (impacket, ssh-style targets).
	// Each of these matches only up to where the value starts; secretValueEnd reads the value itself.
	cliSecretFlagRe = regexp.MustCompile(`(?i)(?:^|\s)--?(?:` + secretKey + `|` + secretWord + `)\s+`)
	mysqlPwRe       = regexp.MustCompile(`(?i:\b(?:mysql|mysqldump|mysqladmin|mysqlshow|mysqlimport|mysqlcheck|mariadb[a-z-]*))\b[^\n;|&]*?\s-p`)
	toolPwFlagRe    = regexp.MustCompile(`(?i:\b(?:sshpass|hydra|nxc|netexec|crackmapexec|cme|medusa|ncrack|patator|evil-winrm|smbmap|kerbrute|rdesktop|wmiexec|psexec|smbexec))\b[^\n;|&]*?\s-p\s*`)
	redisPwRe       = regexp.MustCompile(`(?i:\bredis-cli)\b[^\n;|&]*?\s-a\s*`)
	slashPwRe       = regexp.MustCompile(`(?i)(?:^|\s)/p(?:assword)?:`)
	smbUserRe       = regexp.MustCompile(`(?:^|\s)-U\s*`)
	userPassAtRe    = regexp.MustCompile(`\b([A-Za-z0-9_.$-]+(?:/[A-Za-z0-9_.$-]+)?):([^@\s/:'"]+)@([A-Za-z0-9\[])`)
	// secretPairKeyRe finds a credential key and its separator; maskSecretPairs then reads the value. The quotes around
	// key and value may be backslash-escaped any number of times: \"password\":\"...\" is how a credential looks
	// inside a JSON string (GHSA-hx8x).
	secretPairKeyRe = regexp.MustCompile(`(?i)\b(?:` + secretKey + `|(?:` + secretWord + `)\b)\\*["']?\s*[:=]\s*`)
)

// credentialNames are the normalized names (folded, letters and digits only) that make a JSON key or header a
// credential when the name contains them; credentialWords when the name is exactly one of them.
var (
	credentialNames = []string{"password", "passwd", "passphrase", "passcode", "pwd", "secret", "token", "apikey",
		"accesskey", "privatekey", "credential", "sessid", "sessionid", "auth", "cookie", "bearer", "jwt", "signature"}
	credentialWords = map[string]bool{"pass": true, "pw": true, "pin": true, "otp": true, "totp": true, "sid": true}
)

// normalizeName is a key or header name as compared with the credential names: NFKC, letters and digits only (spaces,
// separators and invisible characters dropped), each letter case-folded over its whole Unicode fold orbit, as JSON
// key matching does.
func normalizeName(name string) string {
	var b strings.Builder
	for _, r := range norm.NFKC.String(name) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(foldRune(r))
		}
	}
	return b.String()
}

// foldRune maps r to one representative of its case-fold orbit (s, S and ſ give the same rune).
func foldRune(r rune) rune {
	m := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if f < m {
			m = f
		}
	}
	return unicode.ToLower(m)
}

// IsSecretName reports whether a JSON key or header name names a credential.
func IsSecretName(name string) bool {
	n := normalizeName(name)
	if n == "" {
		return false
	}
	if credentialWords[n] {
		return true
	}
	for _, c := range credentialNames {
		if strings.Contains(n, c) {
			return true
		}
	}
	return false
}

// maskValuesAfter masks the value that follows every match of prefix, a pattern that ends where a credential value
// starts (a key and its separator, a flag). The extent of the value is secretValueEnd's, the same for every pattern.
// keep, when set, decides whether a found value is one to mask.
func maskValuesAfter(s string, prefix *regexp.Regexp, keep func(string) bool) string {
	var out strings.Builder
	pos := 0
	for pos < len(s) {
		loc := prefix.FindStringIndex(s[pos:])
		if loc == nil {
			break
		}
		vs := pos + loc[1]
		ve := secretValueEnd(s, vs)
		out.WriteString(s[pos:vs])
		if ve > vs && (keep == nil || keep(s[vs:ve])) {
			out.WriteString(Redacted)
		} else {
			out.WriteString(s[vs:ve])
		}
		if ve <= pos { // an empty match at pos: copy one byte and move on
			out.WriteByte(s[pos])
			ve = pos + 1
		}
		pos = ve
	}
	out.WriteString(s[pos:])
	return out.String()
}

// secretValueEnd is where the credential value that starts at i ends, read as a shell word: up to whitespace or one
// of , ; &, and a quoted part, anywhere in the word, runs to the same quote with the same number of backslashes
// before it as the opening one, across lines; a quote that is never closed runs to the end of the text. So a value
// cannot end inside an escaped quote of a later pair or at a line break inside quotes (review of #903).
func secretValueEnd(s string, i int) int {
	j := i
	for j < len(s) {
		n := 0
		for j+n < len(s) && s[j+n] == '\\' {
			n++
		}
		if j+n < len(s) && (s[j+n] == '"' || s[j+n] == '\'') {
			j = quotedEnd(s, j+n, n)
			continue
		}
		if n > 0 {
			j += n
			continue
		}
		if strings.IndexByte(" \t\r\n,;&", s[j]) >= 0 {
			break
		}
		j++
	}
	return j
}

// quotedEnd is the index after the quote that closes the one at q, which has n backslashes before it; len(s) when
// none does.
func quotedEnd(s string, q, n int) int {
	for j := q + 1; j < len(s); j++ {
		if s[j] != s[q] {
			continue
		}
		k := 0
		for j-1-k > q && s[j-1-k] == '\\' {
			k++
		}
		if k == n {
			return j + 1
		}
	}
	return len(s)
}

// maskHeaderValues masks the value of an auth header: the rest of its line, and when the header sits inside a quote
// that opened earlier on the line (curl -H "Authorization: ..."), up to that quote's close, across lines.
func maskHeaderValues(s string) string {
	var out strings.Builder
	pos := 0
	for pos < len(s) {
		loc := authHeaderRe.FindStringIndex(s[pos:])
		if loc == nil {
			break
		}
		ks, vs := pos+loc[0], pos+loc[1]
		ve := strings.IndexByte(s[vs:], '\n')
		if ve < 0 {
			ve = len(s)
		} else {
			ve += vs
		}
		lineStart := strings.LastIndexByte(s[:ks], '\n') + 1
		for _, q := range []byte{'"', '\''} {
			if open := strings.LastIndexByte(s[lineStart:ks], q); open >= 0 && strings.Count(s[lineStart:ks], string(q))%2 == 1 {
				n := 0
				for o := lineStart + open - 1; o >= lineStart && s[o] == '\\'; o-- {
					n++
				}
				ve = max(ve, quotedEnd(s, lineStart+open, n))
			}
		}
		out.WriteString(s[pos:vs])
		if ve > vs {
			out.WriteString(Redacted)
		}
		pos = ve
	}
	out.WriteString(s[pos:])
	return out.String()
}

// dropFencedCode replaces fenced code with CodeOmitted (GHSA-mrv3). A fence is a run of three or more backticks or
// tildes anywhere in the text, info string or not; it is closed only by a later run of the same character that is at
// least as long, so a longer fence around a shorter one, a tilde fence inside a backtick fence and the other way round
// all stay hidden. A fence that is never closed hides everything after it: fail closed.
func dropFencedCode(s string) string {
	var out strings.Builder
	i := 0
	for i < len(s) {
		open, n := nextFence(s, i, 0, 0)
		if open < 0 {
			break
		}
		c := s[open]
		out.WriteString(s[i:open])
		out.WriteString(CodeOmitted)
		closeAt, m := nextFence(s, open+n, c, n)
		if closeAt < 0 {
			return out.String()
		}
		i = closeAt + m
	}
	out.WriteString(s[i:])
	return out.String()
}

// nextFence finds the next run of three or more backticks or tildes from i. With c set, only runs of c at least min
// long count. It returns the start and the length of the run, or -1.
func nextFence(s string, i int, c byte, min int) (int, int) {
	for i < len(s) {
		b := s[i]
		if b != '`' && b != '~' {
			i++
			continue
		}
		j := i
		for j < len(s) && s[j] == b {
			j++
		}
		if n := j - i; n >= 3 && (c == 0 || (b == c && n >= min)) {
			return i, n
		}
		i = j
	}
	return -1, 0
}

// invisible drops format characters (zero-width spaces and joiners, bidi controls, soft hyphens): they can split a
// key name or a secret and hide text from the person who reads the excerpt.
func invisible(r rune) rune {
	if unicode.Is(unicode.Cf, r) {
		return -1
	}
	return r
}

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
	forms := secretForms(secrets)
	for _, form := range forms {
		apply(strings.ReplaceAll(out, form, Redacted))
	}
	apply(norm.NFKC.String(strings.Map(invisible, out)))
	apply(dropFencedCode(out))
	apply(indentedCodeRe.ReplaceAllString(out, CodeOmitted+"\n"))
	apply(privateKeyRe.ReplaceAllString(out, Redacted))
	for _, form := range forms {
		apply(strings.ReplaceAll(out, form, Redacted))
	}
	apply(urlUserinfoRe.ReplaceAllString(out, "${1}"+Redacted+"@"))
	apply(maskHeaderValues(out))
	apply(bearerRe.ReplaceAllString(out, "${1}${2}"+Redacted))
	apply(maskValuesAfter(out, curlUserRe, nil))
	apply(maskValuesAfter(out, mysqlPwRe, nil))
	apply(maskValuesAfter(out, toolPwFlagRe, nil))
	apply(maskValuesAfter(out, redisPwRe, nil))
	apply(maskValuesAfter(out, slashPwRe, nil))
	apply(maskValuesAfter(out, smbUserRe, func(v string) bool { return strings.Contains(v, "%") }))
	apply(userPassAtRe.ReplaceAllString(out, "${1}:"+Redacted+"@${3}"))
	apply(maskValuesAfter(out, cliSecretFlagRe, nil))
	apply(jwtRe.ReplaceAllString(out, Redacted))
	apply(apiKeyRe.ReplaceAllString(out, Redacted))
	apply(maskValuesAfter(out, sessionIDRe, nil))
	apply(maskValuesAfter(out, secretPairKeyRe, nil))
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
		for _, v := range []string{s, norm.NFKC.String(strings.Map(invisible, s))} {
			e1 := jsonStringBody(v)
			forms = append(forms, v)
			if e1 != v {
				forms = append(forms, e1, jsonStringBody(e1))
			}
		}
	}
	// Longest first, so a longer spelling is not cut by a shorter one it contains.
	slices.SortStableFunc(forms, func(a, b string) int { return len(b) - len(a) })
	return slices.Compact(forms)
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
				lk := foldKey(k)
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

// foldKey is a key as JSON matches keys: each rune folded over its case orbit (encoding/json treats ſ as s and the
// Kelvin sign as k).
func foldKey(k string) string {
	return strings.Map(foldRune, k)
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
			if s, isStr := val.(string); isStr && pairNameKeys[normalizeName(k)] && IsSecretName(s) {
				pairSecret = true
			}
		}
		m := make(map[string]any, len(t))
		for k, val := range t {
			key, kch := safeText(k, secrets, 0)
			changed = changed || kch
			switch {
			case IsSecretName(k):
				m[key], changed = Redacted, true
			case pairSecret && !pairNameKeys[normalizeName(k)]:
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
