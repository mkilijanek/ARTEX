package traffic

import (
	"net/http"
	"sort"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"golang.org/x/net/http/httpguts"

	"github.com/mkilijanek/artex/httphead"
)

// hopHeaders are the hop-by-hop headers of RFC 9110 §7.6.1; the list lives
// in the leaf package httphead next to the evidence policy (#656).
//
// Forwarding and evidence are separate policies. The egress forwarder strips
// hopHeaders in both directions, and the recording proxy strips them from the
// request before it is forwarded (sink.Requestheaders), so Proxy-Authorization
// never reaches a target. A stored request head is not the forwarded request:
// it records the request as observed, filtered by the evidence policy only
// (observedHeaders, sanitizeRequestHead), so Connection, Transfer-Encoding,
// TE, Upgrade and the headers named in Connection stay as evidence.
var hopHeaders = httphead.HopHeaders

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

// observedHeaders returns the request's headers as the proxy observed them,
// filtered by the evidence policy: a copy without EvidenceRemovedHeaders
// (Proxy-Authorization, Proxy-Authentication-Info). Go's HTTP server moves a
// chunked Transfer-Encoding out of the header map into Request.TransferEncoding
// (and Trailer into Request.Trailer) before any addon runs; they are put back
// here, so the stored head shows the framing the client asked for. The result is never a wire-exact copy (names
// are canonicalised, a duplicate Content-Length is merged by the parser).
func observedHeaders(req *mproxy.Request) http.Header {
	h := req.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	for k := range h {
		if httphead.IsEvidenceRemoved(k) {
			delete(h, k)
		}
	}
	raw := req.Raw()
	if raw == nil {
		return h
	}
	if len(raw.TransferEncoding) > 0 && len(h.Values("Transfer-Encoding")) == 0 {
		h["Transfer-Encoding"] = append([]string(nil), raw.TransferEncoding...)
	}
	// The parser also moves the Trailer declaration into Request.Trailer. Only
	// the declared names are restored, never trailer values.
	if len(raw.Trailer) > 0 && len(h.Values("Trailer")) == 0 {
		names := make([]string, 0, len(raw.Trailer))
		for k := range raw.Trailer {
			names = append(names, k)
		}
		sort.Strings(names)
		h["Trailer"] = []string{strings.Join(names, ", ")}
	}
	return h
}

// sanitizeRequestHead applies the evidence policy to a request head; see
// httphead.SanitizeRequestHead.
func sanitizeRequestHead(head string) string { return httphead.SanitizeRequestHead(head) }

// sanitizeStoredHead applies the evidence policy to a head read from
// exchange_bodies.req_head or an archive; see httphead.SanitizeStoredHead.
// Legacy request.http files, which carry a real body after the blank line, use
// sanitizeRequestHead.
func sanitizeStoredHead(head string) string { return httphead.SanitizeStoredHead(head) }

// sanitizeResponseHead applies the evidence policy to a response head; see
// httphead.SanitizeResponseHead. A legacy response.http file (head and body)
// goes through sanitizeRequestHead, which keeps the body.
func sanitizeResponseHead(head string) string { return httphead.SanitizeResponseHead(head) }
