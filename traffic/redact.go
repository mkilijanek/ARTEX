package traffic

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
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
//   - credential-named query and fragment values of URLs inside headers (Referer,
//     Location, ...);
//   - the registered secret values, wherever they occur in the stored request and
//     response, also in their query-, path-, HTML- and JSON-escaped forms. A response
//     with a Content-Encoding is decoded first.
//
// When that is not possible the exchange keeps only safe metadata (method, host, status,
// sizes, content type, and the path if it holds no secret): a secret shorter than
// minScrubLen cannot be removed from text without destroying it, a secret may remain in a
// form replacement does not cover (found by decoding what would be stored), or the body
// may be in an encoding or charset that cannot be read. This deliberately over-drops: a
// short credential that is also a common word ("admin") empties every exchange of the
// call that mentions it.
//
// Agent traffic that is not a registered custom-tool call is recorded as before.

// minScrubLen is the shortest secret removed by text replacement.
const minScrubLen = 8

// RedactedValue replaces a secret value in a stored URL query, form or JSON body.
const RedactedValue = "[REDACTED by ARTEX: secret]"

// RedactedIngest replaces credential values in an ingested exchange.
const RedactedIngest = "[REDACTED by ARTEX ingest]"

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
	secrets []string          // every registered secret, as given
	forms   []string          // secrets (>= minScrubLen) in the forms they are replaced in
	marker  string            // what replaces a secret
}

// newProtection is the protection of the given secret values; marker replaces them.
func newProtection(marker string, secrets []string) *callProtection {
	p := &callProtection{headers: map[string]string{}, marker: marker}
	seen := map[string]bool{}
	for _, s := range secrets {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		p.secrets = append(p.secrets, s)
		if utf8.RuneCountInString(s) >= minScrubLen {
			p.forms = append(p.forms, secretForms(s)...)
		}
	}
	sort.Slice(p.forms, func(i, j int) bool { return len(p.forms[i]) > len(p.forms[j]) }) // longest first
	return p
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
	p := newProtection(RedactedValue, c.Secrets)
	for k, v := range c.Headers {
		if strings.TrimSpace(k) != "" && v != "" {
			p.headers[http.CanonicalHeaderKey(strings.TrimSpace(k))] = v
		}
	}
	t.calls.Store(call, p)
	var once sync.Once
	return addr, func() { once.Do(func() { t.calls.Delete(call) }) }
}

// secretForms returns s as it is usually stored in a URL, a form, HTML or a JSON string.
// Forms it does not list (arbitrary \uXXXX or percent escapes) are found by leaks, which
// drops what holds them.
func secretForms(s string) []string {
	forms := []string{s, url.QueryEscape(s), url.PathEscape(s), html.EscapeString(s)}
	var lit bytes.Buffer
	jsonString(&lit, s) // quote and backslash escaped, <, > and & literal
	jsons := []string{lit.String()[1 : lit.Len()-1]}
	if j, err := json.Marshal(s); err == nil && len(j) >= 2 {
		jsons = append(jsons, string(j[1:len(j)-1])) // <, > and & as \u003c, \u003e, \u0026
	}
	for _, j := range jsons {
		forms = append(forms, j, strings.ReplaceAll(j, "/", `\/`))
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
	return newProtection(RedactedValue, nil)
}

func (p *callProtection) scrub(s string) string {
	for _, f := range p.forms {
		if strings.Contains(s, f) {
			s = strings.ReplaceAll(s, f, p.marker)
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
			b = bytes.ReplaceAll(b, []byte(f), []byte(p.marker))
		}
	}
	return b
}

// leaks reports whether a registered secret can still be read in s, as it is or after
// undoing percent, JSON, HTML and UTF-16 escaping. Redaction markers do not count. It is
// the last check of everything stored: what replacement could not remove is not stored.
func (p *callProtection) leaks(s string) bool {
	if len(p.secrets) == 0 || s == "" {
		return false
	}
	for _, m := range redactionMarkers {
		s = strings.ReplaceAll(s, m, "\x01")
	}
	holds := func(v string) bool {
		for _, sec := range p.secrets {
			if strings.Contains(v, sec) {
				return true
			}
		}
		return false
	}
	starts := []string{s}
	if strings.Contains(s, "+") { // a form or query writes a space as "+"
		starts = append(starts, strings.ReplaceAll(s, "+", " "))
	}
	for _, v := range starts {
		if holds(v) {
			return true
		}
		for round := 0; round < 4; round++ {
			prev := v
			for _, decode := range []func(string) string{unescapePercent, unescapeJSON, html.UnescapeString, dropNUL} {
				if next := decode(v); next != v {
					if v = next; holds(v) {
						return true
					}
				}
			}
			if v == prev {
				break
			}
		}
	}
	return false
}

func dropNUL(s string) string { return strings.ReplaceAll(s, "\x00", "") }

func hexValue(s string) (rune, bool) {
	n, err := strconv.ParseUint(s, 16, 16) // two or four digits: always a valid rune
	return rune(n), err == nil
}

// unescapePercent decodes every well-formed %XX and leaves the rest.
func unescapePercent(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if c, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(c))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// unescapeJSON decodes the backslash escapes of a JSON (or script) string wherever they
// stand, and leaves anything else.
func unescapeJSON(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		switch c := s[i+1]; c {
		case '"', '\\', '/', '\'':
			b.WriteByte(c)
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'x':
			if i+3 < len(s) {
				if r, ok := hexValue(s[i+2 : i+4]); ok {
					b.WriteRune(r)
					i += 3
					continue
				}
			}
			b.WriteByte('\\')
			continue
		case 'u':
			if i+5 < len(s) {
				if r, ok := hexValue(s[i+2 : i+6]); ok {
					i += 5
					if utf16.IsSurrogate(r) && i+6 < len(s) && s[i+1] == '\\' && s[i+2] == 'u' {
						if r2, ok := hexValue(s[i+3 : i+7]); ok {
							r = utf16.DecodeRune(r, r2)
							i += 6
						}
					}
					b.WriteRune(r)
					continue
				}
			}
			b.WriteByte('\\')
			continue
		default:
			b.WriteByte('\\')
			continue
		}
		i++
	}
	return b.String()
}

// urlHeaders are the headers whose whole value is or carries a URL, relative or absolute.
var urlHeaders = map[string]bool{"referer": true, "location": true, "content-location": true, "refresh": true, "link": true}

var (
	headerURLToken    = regexp.MustCompile(`[^\s<>"']+`)
	headerURLUserinfo = regexp.MustCompile(`://[^/?#\s]*@`)
)

// redactHeaderURLs redacts the URLs a header value carries: userinfo, credential-named
// query values and the fragment (dropped, as for the request URL). Headers outside
// urlHeaders are read only where a token looks like an absolute URL or a path.
func redactHeaderURLs(name, value string) string {
	known := urlHeaders[strings.ToLower(strings.TrimSpace(name))]
	return headerURLToken.ReplaceAllStringFunc(value, func(tok string) string {
		if !known && !strings.Contains(tok, "://") && !strings.HasPrefix(tok, "/") {
			return tok
		}
		return redactURLText(tok, 0)
	})
}

// redactURLText is redactHeaderURLs for one URL, read as text so that a malformed one is
// still redacted. A query value that is itself a URL is redacted too.
func redactURLText(raw string, depth int) string {
	raw = headerURLUserinfo.ReplaceAllString(raw, "://REDACTED@")
	raw, _, _ = strings.Cut(raw, "#")
	base, query, has := strings.Cut(raw, "?")
	if !has {
		return raw
	}
	q, ok := RedactForm(query)
	if !ok {
		return base
	}
	segs := strings.Split(q, "&")
	for i, seg := range segs {
		name, val, eq := strings.Cut(seg, "=")
		v, err := url.QueryUnescape(val)
		if !eq || err != nil || !strings.ContainsAny(v, "?#") || depth >= 3 {
			continue
		}
		if redactURLText(v, depth+1) != v {
			segs[i] = name + "=" + url.QueryEscape(RedactedValue)
		}
	}
	return base + "?" + strings.Join(segs, "&")
}

// redactHeaders redacts h (an observed copy) in place: configured header values, URLs, and
// registered secrets. A value that still holds one is replaced whole, and a header whose
// name holds one is removed.
func (p *callProtection) redactHeaders(h http.Header) {
	for name, values := range h {
		if p.leaks(name) {
			delete(h, name)
			continue
		}
		for i, v := range values {
			if want, ok := p.headers[http.CanonicalHeaderKey(name)]; ok && want == v {
				values[i] = RedactedSecret
				continue
			}
			v = p.scrub(redactHeaderURLs(name, v))
			if p.leaks(v) {
				v = RedactedSecret
			}
			values[i] = v
		}
	}
}

// redactURL returns a copy of u without its userinfo and fragment, with credential query
// values replaced and registered secrets removed. A query that cannot be read safely is
// dropped. safe is false when the path or query still holds a secret: both are then cut.
func (p *callProtection) redactURL(u *url.URL) (out *url.URL, safe bool) {
	c := *u
	safe = true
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
		if p.leaks(c.RawQuery) {
			c.RawQuery, safe = "", false
		}
	}
	if path := p.scrub(c.EscapedPath()); path != c.EscapedPath() {
		c.Path, c.RawPath = path, ""
	}
	if p.leaks(c.EscapedPath()) {
		c.Path, c.RawPath, c.RawQuery, safe = "/", "", "", false
	}
	return &c, safe
}

// The limits of decoding one body to inspect it. A target controls the response, so they
// hold for the whole body, not per layer: without them a small response of many nested
// codings costs gigabytes and seconds.
const (
	// maxDecodedBody bounds the output of all layers together. A response on the wire is
	// at most 5 MiB (go-mitmproxy buffers no more), and the tool reads 1 MiB of it.
	maxDecodedBody = 16 << 20
	// maxContentCodings bounds the layers. A server applies one; a proxy or CDN that
	// compresses an already compressed response makes two; more has no ordinary use.
	maxContentCodings = 2
	// maxDecodeTime bounds the time, for input that is expensive without producing output
	// (a long run of empty gzip members).
	maxDecodeTime = 2 * time.Second
)

var errDecodeTime = errors.New("decoding took too long")

// deadlineReader fails once deadline has passed, so a decoder that reads much and returns
// nothing still stops.
type deadlineReader struct {
	r        io.Reader
	deadline time.Time
}

func (d deadlineReader) Read(b []byte) (int, error) {
	if time.Now().After(d.deadline) {
		return 0, errDecodeTime
	}
	return d.r.Read(b)
}

// codings are the codings of a Content-Encoding header, without identity.
func codings(encoding string) []string {
	var out []string
	for _, c := range strings.Split(encoding, ",") {
		if c = strings.ToLower(strings.TrimSpace(c)); c != "" && c != "identity" {
			out = append(out, c)
		}
	}
	return out
}

// decodeBody undoes a Content-Encoding. ok is false for a coding this does not know, a
// damaged body, more than maxContentCodings layers, or one that exceeds maxDecodedBody or
// maxDecodeTime over all layers together.
func decodeBody(body []byte, encoding string) (out []byte, ok bool) {
	layers := codings(encoding)
	if len(layers) > maxContentCodings {
		return nil, false
	}
	budget, deadline := maxDecodedBody, time.Now().Add(maxDecodeTime)
	for i := len(layers) - 1; i >= 0; i-- {
		var r io.Reader
		var err error
		src := deadlineReader{bytes.NewReader(body), deadline}
		switch layers[i] {
		case "gzip", "x-gzip":
			r, err = gzip.NewReader(src)
		case "deflate": // zlib-wrapped by the standard, raw from some servers
			if r, err = zlib.NewReader(src); err != nil {
				r, err = flate.NewReader(deadlineReader{bytes.NewReader(body), deadline}), nil
			}
		case "br":
			r = brotli.NewReader(src)
		case "zstd":
			var d *zstd.Decoder
			if d, err = zstd.NewReader(src, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxDecodedBody)); err == nil {
				defer d.Close()
				r = d
			}
		default:
			return nil, false
		}
		if err != nil {
			return nil, false
		}
		body, err = io.ReadAll(io.LimitReader(deadlineReader{r, deadline}, int64(budget)+1))
		if err != nil || len(body) > budget {
			return nil, false
		}
		budget -= len(body)
	}
	return body, true
}

// readableCharset reports whether leaks can read a body of this content type.
func (p *callProtection) readableCharset(contentType string) bool {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return true
	}
	switch cs := strings.ToLower(params["charset"]); {
	case cs == "" || cs == "utf-8" || cs == "utf8" || cs == "us-ascii":
		return true
	case strings.HasPrefix(cs, "utf-16") || strings.HasPrefix(cs, "utf-32") || cs == "utf-7":
		return false
	}
	for _, s := range p.secrets { // other charsets agree with UTF-8 only on ASCII
		for i := 0; i < len(s); i++ {
			if s[i] >= utf8.RuneSelf {
				return false
			}
		}
	}
	return true
}

// redactRequestBody returns the body to store: the redacted one, or a marker when it cannot
// be redacted structurally. safe is false when a secret remains or the body cannot be read.
// A body in which nothing was redacted is returned as sent; decoded reports that the
// returned one no longer has its Content-Encoding.
func (p *callProtection) redactRequestBody(body []byte, contentType, encoding string) (out []byte, decoded, safe bool) {
	if len(body) == 0 {
		return body, false, true
	}
	plain, ok := decodeBody(body, encoding)
	if !ok {
		return []byte(bodyNotStored), true, len(p.secrets) == 0
	}
	red, ok := RedactBody(plain, contentType)
	if !ok {
		return []byte(bodyNotStored), true, true // nothing of it is stored
	}
	red = p.scrubBytes(red)
	if p.leaks(string(red)) || !p.readableCharset(contentType) && len(p.secrets) > 0 {
		return []byte(bodyNotStored), true, false
	}
	if !redacted(red) && !p.leaks(string(plain)) {
		return body, false, true
	}
	return red, true, true
}

// redactResponseBody is redactRequestBody for a response, which is redacted for registered
// secrets only: it is decoded to look for them, and stored as received when it holds none.
func (p *callProtection) redactResponseBody(body []byte, contentType, encoding string) (out []byte, decoded, safe bool) {
	// Too many layers are not kept even when there is no secret to look for.
	if len(body) > 0 && len(codings(encoding)) > maxContentCodings {
		return []byte(bodyNotStored), true, false
	}
	if len(body) == 0 || len(p.secrets) == 0 {
		return body, false, true
	}
	plain, ok := decodeBody(body, encoding)
	if !ok || !p.readableCharset(contentType) {
		return []byte(bodyNotStored), true, false
	}
	red := p.scrubBytes(plain)
	if p.leaks(string(red)) {
		return []byte(bodyNotStored), true, false
	}
	if bytes.Equal(red, plain) && !p.leaks(string(body)) { // body: also a gzip name or comment
		return body, false, true
	}
	return red, true, true
}

// recordedExchange is what the recorder may store of a custom-tool exchange.
type recordedExchange struct {
	url               *url.URL
	reqHead, respHead http.Header
	reqBody, respBody []byte
	contentType       string
}

// maxConcurrentRedactions bounds how many custom-tool exchanges (and ingested ones) are
// decoded and scanned at once: each can hold a few times maxDecodedBody in memory, and
// targets decide how many arrive together. An exchange that gets no slot within
// redactionWait keeps only its metadata; it is never stored unredacted.
const maxConcurrentRedactions = 4

var (
	redactionSlots = make(chan struct{}, maxConcurrentRedactions)
	redactionWait  = 2 * time.Second
)

// redactionSlot takes a slot, waiting at most redactionWait. release is never nil.
func redactionSlot() (release func(), ok bool) {
	release = func() { <-redactionSlots }
	select {
	case redactionSlots <- struct{}{}:
		return release, true
	default:
	}
	wait := time.NewTimer(redactionWait)
	defer wait.Stop()
	select {
	case redactionSlots <- struct{}{}:
		return release, true
	case <-wait.C:
		return func() {}, false
	}
}

// redactExchange applies the call's protection to one observed exchange. reqHead is
// redacted in place; respHead is copied. When any part cannot be redacted safely the
// whole exchange is cut down to safe metadata.
func (p *callProtection) redactExchange(u *url.URL, reqHead, respHead http.Header, reqType, reqEncoding string, reqBody, respBody []byte) recordedExchange {
	respType, respEncoding := respHead.Get("Content-Type"), strings.Join(respHead.Values("Content-Encoding"), ",")
	e := recordedExchange{reqHead: reqHead, respHead: respHead.Clone(), contentType: respType}
	if e.respHead == nil {
		e.respHead = http.Header{}
	}
	ru, urlSafe := p.redactURL(u)
	e.url = ru
	var reqDecoded, respDecoded, reqSafe, respSafe bool
	e.reqBody, reqDecoded, reqSafe = p.redactRequestBody(reqBody, reqType, reqEncoding)
	e.respBody, respDecoded, respSafe = p.redactResponseBody(respBody, respType, respEncoding)
	if reqDecoded {
		e.reqHead.Del("Content-Encoding")
		e.reqHead.Del("Content-Length")
	}
	if respDecoded {
		e.respHead.Del("Content-Encoding")
		e.respHead.Del("Content-Length")
	}
	p.redactHeaders(e.reqHead)
	p.redactHeaders(e.respHead)
	if p.leaks(e.contentType) {
		e.contentType = ""
	}
	if urlSafe && reqSafe && respSafe {
		return e
	}
	e.keepMetadata(len(reqBody), len(respBody))
	return e
}

// redactMetadata is redactExchange without reading the bodies: the URL and the headers are
// redacted as always, and only safe metadata is kept.
func (p *callProtection) redactMetadata(u *url.URL, reqHead, respHead http.Header, reqLen, respLen int) recordedExchange {
	e := p.redactExchange(u, reqHead, respHead, "", "", nil, nil)
	e.keepMetadata(reqLen, respLen)
	return e
}

// keepMetadata cuts a redacted exchange down to safe metadata.
func (e *recordedExchange) keepMetadata(reqLen, respLen int) {
	typeOnly := func(h http.Header) http.Header {
		out := http.Header{}
		if v := h.Get("Content-Type"); v != "" && v != RedactedSecret {
			out.Set("Content-Type", v)
		}
		return out
	}
	c := *e.url
	c.RawQuery = ""
	e.url, e.reqHead, e.respHead = &c, typeOnly(e.reqHead), typeOnly(e.respHead)
	e.reqBody, e.respBody = nil, nil
	if reqLen > 0 {
		e.reqBody = []byte(bodyNotStored)
	}
	if respLen > 0 {
		e.respBody = []byte(bodyNotStored)
	}
}

// redactionMarkers are the texts redaction puts in place of what it removes.
var redactionMarkers = []string{RedactedValue, url.QueryEscape(RedactedValue), RedactedSecret, bodyNotStored, RedactedIngest}

// redacted reports whether b holds a redaction marker.
func redacted(b []byte) bool {
	for _, m := range redactionMarkers {
		if bytes.Contains(b, []byte(m)) {
			return true
		}
	}
	return false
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
