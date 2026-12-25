// Package httphead holds the stored-request-head filter shared by the traffic
// store and the finding evidence read path (#656). It is a leaf package with
// no artex imports, so db, evidence, traffic and server can all call the same
// function and cannot drift apart.
package httphead

import "strings"

// HopHeaders are the hop-by-hop headers of RFC 9110 §7.6.1 (the same list
// net/http/httputil.ReverseProxy drops). They describe one connection, not the
// exchange, so a proxy never passes them on. Proxy-Authorization in particular
// carries the credential a client presented to a proxy: it is for the proxy
// alone and must never reach the target, a stored record, the full-text index
// or an evidence export (#656).
var HopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// SanitizeRequestHead filters a stored request head, the text form written to
// req_head ("METHOD URI PROTO" followed by "Name: value" lines). It drops the
// hop-by-hop headers and every header named in Connection, matching names
// case-insensitively, because heads also arrive from outside the proxy
// (browser-extension ingest keeps the extension's lowercase names, archives and
// legacy request.http files are stored verbatim). Lines after the first blank
// line (a legacy body) are kept unchanged, as are the line endings of the lines
// that stay. End-to-end headers such as Authorization and Cookie are kept.
//
// The function is idempotent: SanitizeRequestHead(SanitizeRequestHead(h)) ==
// SanitizeRequestHead(h). The historical-data remediation relies on that to be
// a no-op when it runs again.
func SanitizeRequestHead(head string) string {
	lines := strings.SplitAfter(head, "\n")
	end := len(lines)
	for i := 1; i < len(lines); i++ {
		if strings.TrimRight(lines[i], "\r\n") == "" {
			end = i
			break
		}
	}
	drop := map[string]bool{}
	for _, k := range HopHeaders {
		drop[strings.ToLower(k)] = true
	}
	for _, line := range lines[1:end] {
		name, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "Connection") {
			continue
		}
		for _, token := range strings.Split(value, ",") {
			if token = strings.ToLower(strings.TrimSpace(token)); token != "" {
				drop[token] = true
			}
		}
	}
	var b strings.Builder
	b.Grow(len(head))
	dropping := false
	for i, line := range lines {
		if i > 0 && i < end {
			if dropping && continuation(line, true) {
				continue
			}
			dropping = false
			if name, _, ok := strings.Cut(line, ":"); ok && drop[strings.ToLower(strings.TrimSpace(name))] {
				dropping = true
				continue
			}
		}
		b.WriteString(line)
	}
	return b.String()
}

// continuation reports whether line continues the header line before it rather
// than starting a header of its own: an obs-fold line (leading SP or HTAB), or,
// with noColon, a non-blank line with no colon. Before #656 a header value could
// hold a bare LF (browser-extension ingest before ca787a25), which split a
// credential over two lines; the tail of a dropped header must go with it.
// Past the first blank line a colon-less line may be a real legacy body line,
// so there only obs-fold lines count.
func continuation(line string, noColon bool) bool {
	if strings.TrimRight(line, "\r\n") == "" {
		return false
	}
	return line[0] == ' ' || line[0] == '\t' || (noColon && !strings.Contains(line, ":"))
}

// SanitizeStoredHead is SanitizeRequestHead for a head read back from a
// database column (traffic req_head, a finding evidence snapshot). Such a head
// has no body of its own, yet before #656 a browser-extension header value
// holding a blank line could end it early, so that a Proxy-Authorization line
// after the blank line passed SanitizeRequestHead as "legacy body". This
// variant also drops every line after the first blank line whose name is one
// of HopHeaders. A head imported from a legacy archive can carry a body there;
// a body line shaped like a hop-by-hop header is dropped with it, which is the
// conservative choice. It is idempotent too.
func SanitizeStoredHead(head string) string {
	head = SanitizeRequestHead(head)
	lines := strings.SplitAfter(head, "\n")
	end := len(lines)
	for i := 1; i < len(lines); i++ {
		if strings.TrimRight(lines[i], "\r\n") == "" {
			end = i
			break
		}
	}
	if end == len(lines) {
		return head
	}
	drop := map[string]bool{}
	for _, k := range HopHeaders {
		drop[strings.ToLower(k)] = true
	}
	var b strings.Builder
	b.Grow(len(head))
	dropping := false
	for i, line := range lines {
		if i > end {
			if dropping && continuation(line, false) {
				continue
			}
			dropping = false
			if name, _, ok := strings.Cut(line, ":"); ok && drop[strings.ToLower(strings.TrimSpace(name))] {
				dropping = true
				continue
			}
		}
		b.WriteString(line)
	}
	return b.String()
}
