package traffic

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/mkilijanek/artex/chatbridge"
)

// RedactedSecret replaces the value of a protected request header in what the
// store keeps (head and full-text index).
const RedactedSecret = "[REDACTED by ARTEX: custom tool secret]"

// protectedHeaders is the set of request header values that must not be
// stored: the operator-configured headers of an HTTP custom tool sent through
// the recording proxy (GHSA-g4mw-cg56-22h8). Entries are reference-counted so
// overlapping calls with the same header can release independently.
type protectedHeaders struct {
	mu sync.Mutex
	n  map[string]int
}

func protectedKey(name, value string) string {
	return http.CanonicalHeaderKey(strings.TrimSpace(name)) + "\x00" + value
}

// ProtectRequestHeaders keeps the given header values out of recorded
// exchanges until release is called: a recorded request carrying one of these
// headers with exactly this value stores RedactedSecret in its place. Callers
// register before sending and release once the response has been received (the
// proxy records an exchange before it answers the client).
func (t *Traffic) ProtectRequestHeaders(headers map[string]string) (release func()) {
	if t == nil || len(headers) == 0 {
		return func() {}
	}
	keys := make([]string, 0, len(headers))
	for k, v := range headers {
		if strings.TrimSpace(k) == "" || v == "" {
			continue
		}
		keys = append(keys, protectedKey(k, v))
	}
	p := &t.protected
	p.mu.Lock()
	if p.n == nil {
		p.n = map[string]int{}
	}
	for _, k := range keys {
		p.n[k]++
	}
	p.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			for _, k := range keys {
				if p.n[k]--; p.n[k] <= 0 {
					delete(p.n, k)
				}
			}
		})
	}
}

// redactProtected replaces protected header values in h (an observed copy).
func (t *Traffic) redactProtected(h http.Header) {
	p := &t.protected
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.n) == 0 {
		return
	}
	for name, values := range h {
		for i, v := range values {
			if p.n[protectedKey(name, v)] > 0 {
				values[i] = RedactedSecret
			}
		}
	}
}

// Secrets of a custom-tool call in what the recorder stores (#914, GHSA-g4mw-cg56-22h8).
//
// A custom HTTP tool that goes through the recording proxy registers its call
// (BeginToolCall). The proxy address it is given carries a call marker (task_scope.go), so
// the recorder knows which exchanges belong to the call, across redirects, and removes the
// call's secrets before anything is stored or indexed:
//
//   - the URL: userinfo, and the value of every query parameter whose name is a
//     credential name (chatbridge.IsSecretName, the list chat bridge masking uses);
//   - the request headers: the tool's configured headers and the Authorization header
//     net/http derives from URL userinfo;
//   - the request body: form fields and JSON keys named like credentials. A body that
//     cannot be redacted safely (another content type, invalid or ambiguous JSON, a
//     form with ";" separators, a charset other than UTF-8) is not stored at all; the
//     exchange keeps only its metadata (method, host, path, status, sizes, content type);
//   - the registered secret values, wherever they occur in the stored request and
//     response, also in their query-, path- and JSON-escaped forms. A value shorter than
//     minScrubLen cannot be removed from text without destroying it, so an exchange
//     that contains one loses that URL query or body.
//
// Agent traffic that is not a registered custom-tool call is recorded as before.

// minScrubLen is the shortest secret removed by text replacement.
const minScrubLen = 8

// RedactedValue replaces a secret value in a stored URL query, form or JSON body.
const RedactedValue = "[REDACTED by ARTEX: secret]"

// bodyNotStored replaces a request body that could not be redacted safely.
const bodyNotStored = "[body not stored by ARTEX: it cannot be redacted safely; only the metadata is kept]"

// ToolCall describes a custom-tool request for the recorder.
type ToolCall struct {
	// Headers are the request headers whose values must not be stored (name to value as sent).
	Headers map[string]string
	// Secrets are secret values the request carries or may echo: configured header values,
	// URL userinfo, and any other value the caller knows is secret.
	Secrets []string
}

type callProtection struct {
	headers map[string]string // canonical name -> value
	forms   []string          // secrets (>= minScrubLen) in every form they are stored in
	short   []string          // secrets shorter than minScrubLen
}

func validCallID(s string) bool {
	if len(s) != 16 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// BeginToolCall registers a custom-tool call of taskID (0 = none) and returns the recording
// proxy address the call must use, and the function that ends the registration. The address
// holds a credential of this process and must not be logged or shown to a model. It returns
// "" when the store cannot mark the call; the caller then has no protected proxy and must
// not record the request (fail closed), not fall back to an unmarked address.
func (t *Traffic) BeginToolCall(taskID int64, c ToolCall) (addr string, end func()) {
	if t == nil {
		return "", func() {}
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", func() {}
	}
	call := hex.EncodeToString(b[:])
	addr = t.callProxyAddr(taskID, call)
	if addr == "" {
		return "", func() {}
	}
	p := &callProtection{headers: map[string]string{}}
	for k, v := range c.Headers {
		if strings.TrimSpace(k) != "" && v != "" {
			p.headers[http.CanonicalHeaderKey(strings.TrimSpace(k))] = v
		}
	}
	seen := map[string]bool{}
	for _, s := range c.Secrets {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		if utf8.RuneCountInString(s) < minScrubLen {
			p.short = append(p.short, s)
			continue
		}
		p.forms = append(p.forms, secretForms(s)...)
	}
	sort.Slice(p.forms, func(i, j int) bool { return len(p.forms[i]) > len(p.forms[j]) }) // longest first
	t.calls.Store(call, p)
	var once sync.Once
	return addr, func() { once.Do(func() { t.calls.Delete(call) }) }
}

// secretForms returns s as it can be stored in a URL, a form or a JSON string.
func secretForms(s string) []string {
	forms := []string{s, url.QueryEscape(s), url.PathEscape(s)}
	if j, err := json.Marshal(s); err == nil && len(j) >= 2 {
		forms = append(forms, string(j[1:len(j)-1]))
	}
	uniq := forms[:0:0]
	seen := map[string]bool{}
	for _, f := range forms {
		if f != "" && !seen[f] {
			seen[f] = true
			uniq = append(uniq, f)
		}
	}
	return uniq
}

// callProtection returns the registration of a call. A valid marker whose call has ended
// gets an empty one: the structure-based redaction still applies (never less).
func (t *Traffic) callProtection(call string) *callProtection {
	if v, ok := t.calls.Load(call); ok {
		return v.(*callProtection)
	}
	return &callProtection{headers: map[string]string{}}
}

func (p *callProtection) scrub(s string) string {
	for _, f := range p.forms {
		if strings.Contains(s, f) {
			s = strings.ReplaceAll(s, f, RedactedValue)
		}
	}
	return s
}

func (p *callProtection) scrubBytes(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	for _, f := range p.forms {
		if bytes.Contains(b, []byte(f)) {
			b = bytes.ReplaceAll(b, []byte(f), []byte(RedactedValue))
		}
	}
	return b
}

// hasShort reports whether a secret too short to scrub occurs in s.
func (p *callProtection) hasShort(s string) bool {
	for _, v := range p.short {
		for _, f := range secretForms(v) {
			if strings.Contains(s, f) {
				return true
			}
		}
	}
	return false
}

// redactHeaders replaces the protected header values of h (an observed copy) and any value
// that holds a registered secret.
func (p *callProtection) redactHeaders(h http.Header) {
	for name, values := range h {
		for i, v := range values {
			if want, ok := p.headers[http.CanonicalHeaderKey(name)]; ok && want == v {
				values[i] = RedactedSecret
				continue
			}
			v = p.scrub(v)
			if p.hasShort(v) {
				v = RedactedSecret
			}
			values[i] = v
		}
	}
}

// redactURL returns a copy of u without its userinfo, with credential query values
// replaced and registered secrets removed. A query that cannot be read safely is dropped.
func (p *callProtection) redactURL(u *url.URL) *url.URL {
	c := *u
	if c.User != nil {
		c.User = url.User("REDACTED")
	}
	c.Fragment, c.RawFragment = "", ""
	if c.RawQuery != "" {
		q, ok := RedactForm(c.RawQuery)
		if !ok {
			q = ""
		}
		c.RawQuery = p.scrub(q)
		if p.hasShort(c.RawQuery) {
			c.RawQuery = ""
		}
	}
	if path := p.scrub(c.EscapedPath()); path != c.EscapedPath() {
		c.Path, c.RawPath = path, ""
	}
	return &c
}

// redactRequestBody returns the body to store: redacted, or a marker when it cannot be.
func (p *callProtection) redactRequestBody(body []byte, contentType string) []byte {
	if len(body) == 0 {
		return body
	}
	out, ok := RedactBody(body, contentType)
	if !ok {
		return []byte(bodyNotStored)
	}
	out = p.scrubBytes(out)
	if p.hasShort(string(out)) {
		return []byte(bodyNotStored)
	}
	return out
}

// RedactForm replaces the value of every form field (or query parameter) whose name is a
// credential name. ok is false when the text cannot be read with certainty: a ";" separator
// (servers disagree on it), a name that does not unescape, or a NUL byte.
func RedactForm(s string) (string, bool) {
	if strings.ContainsAny(s, ";\x00") {
		return "", false
	}
	if s == "" {
		return "", true
	}
	segs := strings.Split(s, "&")
	for i, seg := range segs {
		name, _, hasEq := strings.Cut(seg, "=")
		n, err := url.QueryUnescape(name)
		if err != nil {
			return "", false
		}
		if chatbridge.IsSecretName(n) {
			_ = hasEq // a bare "password" segment is replaced too: it may be the value of a one-field form
			segs[i] = name + "=" + url.QueryEscape(RedactedValue)
		}
	}
	return strings.Join(segs, "&"), true
}

// RedactBody redacts a request or response body by its content type: a form body or a JSON
// document has the values of credential-named fields and keys replaced. ok is false for a
// body this cannot read with certainty (any other content type, no content type, a charset
// other than UTF-8, invalid JSON, a repeated key, nesting beyond 64 levels, trailing data);
// the caller then keeps only metadata.
func RedactBody(body []byte, contentType string) (out []byte, ok bool) {
	mt, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, false
	}
	if cs, has := params["charset"]; has && !strings.EqualFold(cs, "utf-8") && !strings.EqualFold(cs, "utf8") {
		return nil, false
	}
	switch {
	case mt == "application/x-www-form-urlencoded":
		s, ok := RedactForm(string(body))
		return []byte(s), ok
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		return redactJSON(body)
	}
	return nil, false
}

const maxJSONDepth = 64

func redactJSON(b []byte) ([]byte, bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out bytes.Buffer
	if !rewriteJSON(dec, &out, 0) {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return out.Bytes(), true
}

func jsonString(out *bytes.Buffer, s string) {
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	out.Truncate(out.Len() - 1) // the newline Encode adds
}

// rewriteJSON copies one value from dec to out, replacing the value of every credential-named key.
func rewriteJSON(dec *json.Decoder, out *bytes.Buffer, depth int) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch t := tok.(type) {
	case json.Delim:
		if depth >= maxJSONDepth {
			return false
		}
		switch t {
		case '{':
			out.WriteByte('{')
			seen := map[string]bool{}
			first := true
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return false
				}
				key, isStr := kt.(string)
				if !isStr {
					return false
				}
				fold := strings.ToLower(key)
				if seen[fold] {
					return false // repeated key: parsers disagree on which one counts
				}
				seen[fold] = true
				if !first {
					out.WriteByte(',')
				}
				first = false
				jsonString(out, key)
				out.WriteByte(':')
				if chatbridge.IsSecretName(key) {
					if !skipJSONValue(dec) {
						return false
					}
					jsonString(out, RedactedValue)
					continue
				}
				if !rewriteJSON(dec, out, depth+1) {
					return false
				}
			}
			if _, err := dec.Token(); err != nil {
				return false
			}
			out.WriteByte('}')
		case '[':
			out.WriteByte('[')
			first := true
			for dec.More() {
				if !first {
					out.WriteByte(',')
				}
				first = false
				if !rewriteJSON(dec, out, depth+1) {
					return false
				}
			}
			if _, err := dec.Token(); err != nil {
				return false
			}
			out.WriteByte(']')
		default:
			return false
		}
	case string:
		jsonString(out, t)
	case json.Number:
		out.WriteString(t.String())
	case bool:
		if t {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case nil:
		out.WriteString("null")
	default:
		return false
	}
	return true
}

// skipJSONValue consumes one value.
func skipJSONValue(dec *json.Decoder) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	d, ok := tok.(json.Delim)
	if !ok || (d != '{' && d != '[') {
		return true
	}
	for depth := 1; depth > 0; {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			default:
				depth--
			}
		}
	}
	return true
}
