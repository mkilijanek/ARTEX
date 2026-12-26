// Package httpimport parses operator-supplied HAR and Burp Suite XML exports
// into redacted request/response evidence (issue #580).
//
// It is a pure parser: it reads one bounded io.Reader and returns values. It
// opens no file or socket, touches no database, resolves no XML entity, and
// replays or executes nothing. Nothing calls it yet; authorization, preview,
// confirmation and storage belong to the caller that will.
//
// Contract:
//
//   - A document is accepted or rejected as a whole. Every rejection is an
//     *Error whose text is fixed wording and never quotes the input. The one
//     exception is an entry whose URL scheme is not http or https (a WebSocket,
//     data: or extension URL, normal in a browser HAR): it is listed in
//     Result.Skipped.
//   - A missing response is reported as StatusKnown == false. A status is never
//     made up.
//   - Credentials are masked before anything is returned; see redact.go.
//   - Bodies are omitted by default: only length and SHA-256 are returned. With
//     Options.IncludeBodies they are returned as exported, cut to the limit and
//     NOT redacted, so an operator must review them before they are stored.
//   - Values are untrusted text. A caller must escape them for display.
package httpimport

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Hard limits. Options can lower them, never raise them. The input and body
// limits are those of the browser ingest path (server/traffic_ingest.go).
const (
	MaxInputBytes  = 32 << 20  // whole document
	MaxEntries     = 1000      // entries of one document, skipped ones included
	MaxBodyBytes   = 256 << 10 // kept bytes of one body; longer bodies are cut and marked
	MaxHeaders     = 256       // headers of one message
	MaxHeaderBytes = 256 << 10 // names and values of one message
	MaxURLBytes    = 16 << 10

	maxMethodBytes = 32
)

// Provenance labels every result: evidence an operator supplied, never traffic
// ARTEX observed.
const Provenance = "operator_import"

// Format names the kind of export a result came from.
type Format string

const (
	FormatHAR  Format = "har"
	FormatBurp Format = "burp"
)

// Options tunes one parse. The zero value applies the hard limits and omits
// bodies. A limit that is not positive, or above the hard limit, means the hard
// limit.
type Options struct {
	MaxInputBytes int
	MaxEntries    int
	MaxBodyBytes  int
	IncludeBodies bool
}

func (o Options) normalized() Options {
	limit := func(v *int, hard int) {
		if *v <= 0 || *v > hard {
			*v = hard
		}
	}
	limit(&o.MaxInputBytes, MaxInputBytes)
	limit(&o.MaxEntries, MaxEntries)
	limit(&o.MaxBodyBytes, MaxBodyBytes)
	return o
}

// Result is one parsed document.
type Result struct {
	Provenance      string     `json:"provenance"`
	Format          Format     `json:"format"`
	SourceSHA256    string     `json:"source_sha256"` // of the document as supplied
	SourceBytes     int        `json:"source_bytes"`
	RedactionPolicy string     `json:"redaction_policy"`
	Exchanges       []Exchange `json:"exchanges"`
	Skipped         []Skipped  `json:"skipped,omitempty"`
}

// Skipped is an entry that is well formed but not importable.
type Skipped struct {
	Index  int    `json:"index"`
	Reason string `json:"reason"`
}

// SkipUnsupportedScheme is the reason of an entry that is not http or https.
const SkipUnsupportedScheme = "unsupported_scheme"

// Exchange is one request/response pair. It carries the fields of
// traffic.ExternalExchange, keeps repeated headers and header order, and says
// what is unknown, cut or redacted. Source document hash plus Index identify it.
type Exchange struct {
	Index           int        `json:"index"` // 0-based position in the document
	CapturedAt      *time.Time `json:"captured_at,omitempty"`
	Method          string     `json:"method"`
	URL             string     `json:"url"`
	Status          int        `json:"status"` // 0 unless StatusKnown
	StatusKnown     bool       `json:"status_known"`
	RequestHeaders  []Header   `json:"request_headers"`
	RequestBody     Body       `json:"request_body"`
	ResponseHeaders []Header   `json:"response_headers"`
	ResponseBody    Body       `json:"response_body"`
	Redacted        []string   `json:"redacted,omitempty"` // places a value was masked, without the value
}

// Header is one header field; Name is an RFC 9110 token and Value holds no
// control byte except HTAB.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Body describes one message body as the export holds it. A Burp body is not
// de-chunked or decompressed; a HAR body is what the exporter decoded.
type Body struct {
	Length      int    `json:"length"`           // full length after base64 decoding
	SHA256      string `json:"sha256,omitempty"` // of the full body, empty for an empty one
	Data        []byte `json:"data,omitempty"`   // only with Options.IncludeBodies
	Omitted     bool   `json:"omitted,omitempty"`
	Truncated   bool   `json:"truncated,omitempty"`
	Unavailable bool   `json:"unavailable,omitempty"` // the export says there was a body but does not hold it
}

func newBody(b []byte, o Options) Body {
	if len(b) == 0 {
		return Body{}
	}
	out := Body{Length: len(b), SHA256: hexSHA256(b)}
	if !o.IncludeBodies {
		out.Omitted = true
		return out
	}
	if len(b) > o.MaxBodyBytes {
		b = b[:o.MaxBodyBytes]
		out.Truncated = true
	}
	out.Data = bytes.Clone(b)
	return out
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// readInput reads the whole document within the limit and starts its result.
func readInput(r io.Reader, o Options, f Format) ([]byte, *Result, error) {
	data, err := io.ReadAll(io.LimitReader(r, int64(o.MaxInputBytes)+1))
	if err != nil {
		return nil, nil, &Error{Kind: ErrRead, Entry: -1, cause: err}
	}
	if len(data) > o.MaxInputBytes {
		return nil, nil, docErr(ErrTooLarge, "input")
	}
	res := &Result{
		Provenance: Provenance, Format: f, SourceSHA256: hexSHA256(data), SourceBytes: len(data),
		RedactionPolicy: RedactionPolicyVersion, Exchanges: []Exchange{},
	}
	return bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), res, nil
}

func decodeBase64(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, ErrBadBase64
	}
	return b, nil
}

var schemeRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*):`)

// unsupportedScheme reports whether raw is a URL of a scheme other than http(s).
func unsupportedScheme(raw string) bool {
	m := schemeRe.FindStringSubmatch(raw)
	return m != nil && !strings.EqualFold(m[1], "http") && !strings.EqualFold(m[1], "https")
}

// setRequest validates and stores method, URL and headers of the request.
func (e *Exchange) setRequest(method, rawURL string, headers []Header) error {
	if len(method) > maxMethodBytes || !isToken(method) {
		return &Error{Kind: ErrMalformed, Entry: e.Index, Detail: "request method"}
	}
	if len(rawURL) > MaxURLBytes {
		return &Error{Kind: ErrBadURL, Entry: e.Index, Detail: "too long"}
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || unsupportedScheme(rawURL) || u.Scheme == "" {
		return &Error{Kind: ErrBadURL, Entry: e.Index}
	}
	e.Method = method
	e.URL = e.redactURL(u)
	e.RequestHeaders, err = e.cleanHeaders("request", headers)
	return err
}

// setResponse validates and stores status and headers of a response that exists.
func (e *Exchange) setResponse(status int, headers []Header) error {
	if status < 100 || status > 999 {
		return &Error{Kind: ErrMalformed, Entry: e.Index, Detail: "response status"}
	}
	e.Status, e.StatusKnown = status, true
	var err error
	e.ResponseHeaders, err = e.cleanHeaders("response", headers)
	return err
}

// cleanHeaders validates and redacts the headers of one message. Validation is
// what keeps redaction honest: a name that is not a token, or a line break in a
// kept value, could turn into another header once written as text.
func (e *Exchange) cleanHeaders(side string, in []Header) ([]Header, error) {
	if len(in) > MaxHeaders {
		return nil, &Error{Kind: ErrHeaderLimit, Entry: e.Index, Detail: side}
	}
	out := make([]Header, 0, len(in))
	size := 0
	for _, h := range in {
		if size += len(h.Name) + len(h.Value); size > MaxHeaderBytes {
			return nil, &Error{Kind: ErrHeaderLimit, Entry: e.Index, Detail: side}
		}
		if isPseudoHeader(h.Name) {
			continue // HTTP/2 framing a browser HAR lists as headers; method and URL already hold it
		}
		if !isToken(h.Name) {
			return nil, &Error{Kind: ErrBadHeader, Entry: e.Index, Detail: side + " header name"}
		}
		value, masked := redactHeader(h.Name, h.Value)
		if hasControl(value) {
			return nil, &Error{Kind: ErrBadHeader, Entry: e.Index, Detail: side + " header value"}
		}
		if masked {
			e.noteRedacted(side + ".header:" + strings.ToLower(h.Name))
		}
		out = append(out, Header{Name: h.Name, Value: strings.ToValidUTF8(value, "\uFFFD")})
	}
	return out, nil
}

func (e *Exchange) noteRedacted(place string) {
	for _, p := range e.Redacted {
		if p == place {
			return
		}
	}
	e.Redacted = append(e.Redacted, place)
}

func isPseudoHeader(name string) bool {
	switch name {
	case ":method", ":scheme", ":authority", ":path", ":status", ":protocol":
		return true
	}
	return false
}

// isToken reports whether s is a non-empty RFC 9110 token.
func isToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') &&
			strings.IndexByte("!#$%&'*+-.^_`|~", c) < 0 {
			return false
		}
	}
	return s != ""
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if (s[i] < 0x20 && s[i] != '\t') || s[i] == 0x7f {
			return true
		}
	}
	return false
}
