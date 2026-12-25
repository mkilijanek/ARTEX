package traffic

import (
	"net/http"
	"strings"

	"github.com/mkilijanek/artex/httphead"
)

// hopHeaders are the hop-by-hop headers of RFC 9110 §7.6.1; the list lives
// in the leaf package httphead so the finding evidence read path filters
// exactly the same names (#656).
//
// The egress forwarder strips them in both directions. The recording proxy
// strips them from the request before it is forwarded (sink.Requestheaders),
// and every stored request head is filtered the same way (sanitizeRequestHead),
// so a recorded req_head shows the headers the target received.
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
// forward. Ordinary requests lose every hop-by-hop header. A WebSocket
// handshake keeps Connection and Upgrade, which the WebSocket relay needs,
// but still loses the proxy credentials and the other hop-by-hop headers.
func stripForwardHeaders(h http.Header) {
	if !isWebSocketUpgrade(h) {
		stripHop(h)
		return
	}
	for _, k := range hopHeaders {
		if k != "Connection" && k != "Upgrade" {
			h.Del(k)
		}
	}
}

// sanitizeRequestHead filters a stored request head; see
// httphead.SanitizeRequestHead.
func sanitizeRequestHead(head string) string { return httphead.SanitizeRequestHead(head) }

// sanitizeStoredHead filters a head read from exchange_bodies.req_head or an
// archive; see httphead.SanitizeStoredHead. Legacy request.http files, which
// carry a real body after the blank line, use sanitizeRequestHead.
func sanitizeStoredHead(head string) string { return httphead.SanitizeStoredHead(head) }
