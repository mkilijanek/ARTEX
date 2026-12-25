// Package httphead holds the two request-header policies of #656, shared by the
// traffic store and the finding evidence read path. It is a leaf package with
// no artex imports, so db, evidence, traffic and server can all call the same
// functions and cannot drift apart.
//
// There are two policies, and they answer different questions:
//
//   - Forwarding (HopHeaders): what a proxy passes on to the next hop. This is
//     the RFC 9110 §7.6.1 hop-by-hop list plus every header named in
//     Connection. The recording proxy and the egress forwarder strip it before
//     a request leaves; Proxy-Authorization never reaches a target.
//   - Evidence (EvidenceRemovedHeaders): what a stored or served request head
//     may hold. Only proxy-authentication material is removed. Connection,
//     Transfer-Encoding, TE, Upgrade, Content-Length, Keep-Alive, Trailer,
//     Proxy-Connection, Proxy-Authenticate and the headers named in Connection
//     stay, because they are the protocol evidence of request-smuggling,
//     h2c/WebSocket and framing findings.
//
// A head filtered by the evidence policy is a sanitized derivative of the
// observed request, never a wire-exact copy; see EvidenceView.
package httphead

import "strings"

// HopHeaders are the hop-by-hop headers of RFC 9110 §7.6.1 (the same list
// net/http/httputil.ReverseProxy drops). They describe one connection, not the
// exchange, so a proxy never passes them on. This is the forwarding policy
// only: stored evidence keeps them (see EvidenceRemovedHeaders).
var HopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// EvidenceRemovedHeaders are the headers the evidence policy removes from a
// stored or served request head: the credentials a client presents to a proxy
// (Proxy-Authorization, RFC 9110 §11.7.2) and the proxy's authentication
// parameters (Proxy-Authentication-Info, RFC 9110 §11.7.3, which can carry a
// next nonce or a response digest). Proxy-Authenticate is a challenge with no
// secret in it and stays, like every other hop-by-hop header.
var EvidenceRemovedHeaders = []string{"Proxy-Authorization", "Proxy-Authentication-Info"}

// EvidencePolicyVersion names the evidence redaction policy implemented by
// SanitizeRequestHead and SanitizeStoredHead. It is served with every sanitized
// head so a reader can tell which rules produced it. Change it whenever the
// rules change.
//
// v2 (#670 review R3, R8): a dropped header is also continued by a line whose
// text before the first colon is not a token, past an injected blank line of a
// database head too; Proxy-Authentication-Info is removed from response heads.
const EvidencePolicyVersion = "artex/evidence-redaction/v2"

// ReqHeadObserved is EvidenceView.ReqHeadSource for a head that records the
// request as the recording proxy (or the browser extension) observed it, before
// the forwarding policy stripped anything.
const ReqHeadObserved = "observed_request"

// ReqHeadUnknown is EvidenceView.ReqHeadSource for a head recorded before the
// build that introduced this policy: it may be the observed request (before
// #662) or the forwarded one (a build with #662 and without #670), and nothing
// stored tells which.
const ReqHeadUnknown = "forwarded_or_unknown"

// EvidenceView describes a served request head. It is carried beside the
// evidence (on a finding traffic binding, a tool result, an export manifest),
// never inside the hashed snapshot, so no snapshot identity changes.
type EvidenceView struct {
	// Sanitized is always true: the evidence redaction policy was applied.
	Sanitized bool `json:"sanitized"`
	// RedactionPolicy is EvidencePolicyVersion.
	RedactionPolicy string `json:"redaction_policy"`
	// HeadModified reports whether the served head differs from the stored
	// original, that is whether the policy removed something from it.
	HeadModified bool `json:"head_modified"`
	// WireExact is always false. A recorded head is the request as Go's HTTP
	// parser presented it (canonical names, Host synthesised, Transfer-Encoding
	// restored from the parsed framing), filtered by the evidence policy; it is
	// not a byte copy of what was on the wire.
	WireExact bool `json:"wire_exact"`
	// ReqHeadSource says which request the head records: ReqHeadObserved when
	// the exchange was recorded by a build with this policy, otherwise
	// ReqHeadUnknown.
	ReqHeadSource string `json:"req_head_source"`
}

// NewEvidenceView returns the view of served heads; modified reports whether
// the policy removed something from the stored originals, source is
// ReqHeadObserved or ReqHeadUnknown.
func NewEvidenceView(modified bool, source string) EvidenceView {
	return EvidenceView{Sanitized: true, RedactionPolicy: EvidencePolicyVersion, HeadModified: modified, ReqHeadSource: source}
}

// ReqHeadSourceOf returns the provenance label of an exchange from its traffic
// ID ("<unix seconds>-<n>", the time it was recorded) and the time from which
// this deployment records observed heads (observedSince, unix seconds; 0 when
// unknown). An exchange recorded before that, or one whose time cannot be
// read, is ReqHeadUnknown.
func ReqHeadSourceOf(trafficID string, observedSince int64) string {
	ts, _, ok := strings.Cut(trafficID, "-")
	if !ok || observedSince <= 0 {
		return ReqHeadUnknown
	}
	var sec int64
	for _, c := range ts {
		if c < '0' || c > '9' {
			return ReqHeadUnknown
		}
		sec = sec*10 + int64(c-'0')
		if sec > 1<<40 {
			return ReqHeadUnknown
		}
	}
	if ts == "" || sec < observedSince {
		return ReqHeadUnknown
	}
	return ReqHeadObserved
}

// IsEvidenceRemoved reports whether name (any case, surrounding whitespace and
// stray non-token characters ignored) is one of EvidenceRemovedHeaders.
func IsEvidenceRemoved(name string) bool {
	name = trimNonToken(name)
	for _, k := range EvidenceRemovedHeaders {
		if strings.EqualFold(name, k) {
			return true
		}
	}
	return false
}

// SanitizeRequestHead applies the evidence policy to a request head in its
// stored text form ("METHOD URI PROTO" followed by "Name: value" lines, then
// optionally a blank line and a legacy body, as in a legacy request.http file).
// Inside the head it drops every line that names one of
// EvidenceRemovedHeaders, matching the name case-insensitively and ignoring
// whitespace and stray non-token bytes around it, together with the lines that
// continue it (an obs-fold line, or a line not shaped like a header line: one
// without a colon, or whose text before the first colon is not a token; before
// ca787a25 a bare LF in an extension value split a credential over two lines). A folded line
// that is itself shaped like a removed header is dropped too, and so is a
// segment of a line that a lone CR splits off. Lines after the first blank
// line (a legacy body) are kept unchanged, as are the line endings of the lines
// that stay.
//
// The function is idempotent: SanitizeRequestHead(SanitizeRequestHead(h)) ==
// SanitizeRequestHead(h). The historical-data remediation relies on that to be
// a no-op when it runs again.
func SanitizeRequestHead(head string) string {
	lines := strings.SplitAfter(head, "\n")
	return filterLines(lines, 0, headEnd(lines), true)
}

// SanitizeStoredHead is SanitizeRequestHead for a head read back from a
// database column (traffic req_head, a finding evidence snapshot). Such a head
// has no body of its own, yet before #656 a browser-extension header value
// holding a blank line could end it early, so that a Proxy-Authorization line
// after the blank line passed SanitizeRequestHead as "legacy body". This
// variant also drops every line after the first blank line that names one of
// EvidenceRemovedHeaders, with its continuations by the same rule as inside the
// head (obs-fold, or a segment not shaped like a header line): a database head
// has no body, so whatever follows an injected blank line is header text too.
// It is idempotent too. It must not be used for a legacy request.http file,
// whose body follows the blank line; use SanitizeRequestHead there.
func SanitizeStoredHead(head string) string {
	head = SanitizeRequestHead(head)
	lines := strings.SplitAfter(head, "\n")
	end := headEnd(lines)
	if end == len(lines) {
		return head
	}
	return filterLines(lines, end+1, len(lines), true)
}

// SanitizeResponseHead applies the evidence policy to a response head read from
// a database column or built from a recorded response (#670 review R8): an
// upstream proxy's Proxy-Authentication-Info (and any Proxy-Authorization) is
// removed, with the same variant handling as SanitizeStoredHead; the status
// line and every other header stay. A legacy response.http file, which has a
// body, goes through SanitizeRequestHead instead.
func SanitizeResponseHead(head string) string { return SanitizeStoredHead(head) }

// headEnd returns the index of the first blank line after the request line, or
// len(lines).
func headEnd(lines []string) int {
	for i := 1; i < len(lines); i++ {
		if strings.TrimRight(lines[i], "\r\n") == "" {
			return i
		}
	}
	return len(lines)
}

// filterLines drops removed headers from lines[from:to] and keeps every other
// line unchanged. The request line (index 0) is never dropped as a whole.
// split selects whether a line not shaped like a header line continues a
// dropped header (see continuation).
func filterLines(lines []string, from, to int, split bool) string {
	var b strings.Builder
	dropping := false
	for i, line := range lines {
		if i < from || i >= to {
			b.WriteString(line)
			continue
		}
		body, eol := splitEOL(line)
		// A lone CR (one not followed by LF) ends a line for some parsers and
		// displays, so each CR-separated segment is judged on its own.
		segs := strings.Split(body, "\r")
		kept := make([]string, 0, len(segs))
		for j, seg := range segs {
			if i == 0 && j == 0 {
				kept = append(kept, seg)
				continue
			}
			if dropping && continuation(seg, split) {
				continue
			}
			dropping = false
			if removedHeaderLine(seg) {
				dropping = true
				continue
			}
			kept = append(kept, seg)
		}
		switch {
		case len(kept) == len(segs):
			b.WriteString(line)
		case len(kept) > 0:
			b.WriteString(strings.Join(kept, "\r"))
			b.WriteString(eol)
		}
	}
	return b.String()
}

// splitEOL splits line into its text and its terminator ("\r\n", "\n" or "").
func splitEOL(line string) (string, string) {
	switch {
	case strings.HasSuffix(line, "\r\n"):
		return line[:len(line)-2], "\r\n"
	case strings.HasSuffix(line, "\n"):
		return line[:len(line)-1], "\n"
	}
	return line, ""
}

// removedHeaderLine reports whether seg is shaped like a header line (possibly
// folded, that is with leading whitespace) whose name is one of
// EvidenceRemovedHeaders.
func removedHeaderLine(seg string) bool {
	name, _, ok := strings.Cut(seg, ":")
	return ok && IsEvidenceRemoved(name)
}

// continuation reports whether seg continues the header line before it rather
// than starting a header of its own: an obs-fold line (leading SP or HTAB), or,
// with split, a non-blank segment that is not shaped like a header line, that
// is one without a colon or whose text before the first colon is not an RFC
// 9110 token (a bare-LF split of a Digest value such as
// `uri="/a:b", response="..."` has a colon, but `uri="/a` is no header name).
func continuation(seg string, split bool) bool {
	if seg == "" {
		return false
	}
	if seg[0] == ' ' || seg[0] == '\t' {
		return true
	}
	if !split {
		return false
	}
	name, _, ok := strings.Cut(seg, ":")
	return !ok || !isToken(name)
}

// isToken reports whether s is a non-empty RFC 9110 token.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isTchar(s[i]) {
			return false
		}
	}
	return true
}

func isTchar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// trimNonToken trims, from both ends of name, every byte that is not an RFC 9110
// tchar: whitespace, control bytes, quotes and the like that a malformed or
// injected line may carry around a header name.
func trimNonToken(name string) string {
	start, end := 0, len(name)
	for start < end && !isTchar(name[start]) {
		start++
	}
	for end > start && !isTchar(name[end-1]) {
		end--
	}
	return name[start:end]
}
