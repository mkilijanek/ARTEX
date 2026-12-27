package traffic

import (
	"net/http"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// hopHeaders are the hop-by-hop headers of RFC 9110 §7.6.1 (the same list
// net/http/httputil.ReverseProxy drops). They describe one connection, not the
// exchange, so a proxy never passes them on. Proxy-Authorization in particular
// carries the credential a client presented to a proxy: it is for the proxy
// alone and must never reach the target, a stored record, the full-text index
// or an evidence export (#656).
//
// The egress forwarder strips them in both directions. The recording proxy
// strips them from the request before it is forwarded (sink.Requestheaders),
// and every stored request head is filtered the same way (sanitizeRequestHead),
// so a recorded req_head shows the headers the target received, except that
// the forwarded request keeps "TE: trailers" (see stripForwardHeaders) and the
// store filter drops TE like every other hop-by-hop header.
var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// proxyHeaders are the hop-by-hop headers that belong to the client-to-proxy
// leg rather than to the HTTP exchange. They are removed even from a WebSocket
// handshake, where Connection and Upgrade must survive.
var proxyHeaders = []string{"Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization"}

// stripHop removes every hop-by-hop header and every header named in
// Connection from h.
func stripHop(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

// isWebSocketUpgrade matches go-mitmproxy's own test for a WebSocket handshake
// (attacker.ServeHTTP): such a request is relayed by its WebSocket handler,
// which reads Connection and Upgrade from the same header map and removes the
// handshake headers from the upstream dial itself.
func isWebSocketUpgrade(h http.Header) bool {
	return strings.EqualFold(h.Get("Connection"), "Upgrade") && strings.EqualFold(h.Get("Upgrade"), "websocket")
}

// stripForwardHeaders prepares a request the recording proxy is about to
// forward. Ordinary requests lose every hop-by-hop header and every header
// named in Connection. A WebSocket handshake keeps Upgrade and a Connection
// reduced to the single token "Upgrade", which the WebSocket relay needs, but
// still loses the proxy credentials, the other hop-by-hop headers and every
// other header named in Connection.
//
// As net/http/httputil.ReverseProxy does, a request that offered "TE: trailers"
// is forwarded with exactly "TE: trailers": the token only says the client
// accepts trailer fields, some servers (gRPC) require it, and it carries no
// credential. Every other TE value is dropped.
func stripForwardHeaders(h http.Header) {
	trailers := httpguts.HeaderValuesContainsToken(h.Values("Te"), "trailers")
	if isWebSocketUpgrade(h) {
		for _, v := range h.Values("Connection") {
			for _, name := range strings.Split(v, ",") {
				name = strings.TrimSpace(name)
				if name == "" || strings.EqualFold(name, "Upgrade") || strings.EqualFold(name, "Connection") {
					continue
				}
				h.Del(name)
			}
		}
		for _, k := range hopHeaders {
			if k != "Connection" && k != "Upgrade" {
				h.Del(k)
			}
		}
		h.Set("Connection", "Upgrade")
	} else {
		stripHop(h)
	}
	if trailers {
		h.Set("Te", "trailers")
	}
}

// sanitizeRequestHead filters a stored request head, the text form written to
// req_head ("METHOD URI PROTO" followed by "Name: value" lines). It drops the
// same headers stripHop drops, matching names case-insensitively, because
// heads also arrive from outside the proxy (browser-extension ingest keeps the
// extension's lowercase names, archives and legacy request.http files are
// stored verbatim). Lines after the first blank line (a legacy body) are kept
// unchanged, as are the line endings of the lines that stay.
func sanitizeRequestHead(head string) string {
	lines := strings.SplitAfter(head, "\n")
	end := len(lines)
	for i := 1; i < len(lines); i++ {
		if strings.TrimRight(lines[i], "\r\n") == "" {
			end = i
			break
		}
	}
	drop := map[string]bool{}
	for _, k := range hopHeaders {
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
	for i, line := range lines {
		if i > 0 && i < end {
			if name, _, ok := strings.Cut(line, ":"); ok && drop[strings.ToLower(strings.TrimSpace(name))] {
				continue
			}
		}
		b.WriteString(line)
	}
	return b.String()
}
