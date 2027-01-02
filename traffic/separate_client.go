package traffic

import (
	"net/http"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// otherUpstream reports whether a plain-HTTP request names another host:port
// than the upstream connection go-mitmproxy keeps for its client connection
// (GHSA-q37j-63cc-cr7p).
//
// go-mitmproxy v1.9.2 dials that connection for the host of the first
// plain-HTTP request of a client connection and sends every later request of
// the client connection over it. A keep-alive client (Go, curl) shares one
// proxy connection across plain-HTTP hosts, so a request for host b, with b's
// Cookie and Authorization, would be delivered to host a. Such a request takes
// go-mitmproxy's separate client instead (Flow.UseSeparateClient), which dials
// the request's own host through the same upstream setting (recorderUpstream)
// and is recorded the same way. Requests inside an intercepted TLS tunnel are
// left alone: the tunnel names its server.
func otherUpstream(f *mproxy.Flow) bool {
	if f == nil || f.Request == nil || f.Request.URL == nil || f.ConnContext == nil {
		return false
	}
	cc := f.ConnContext
	if cc.ServerConn == nil || (cc.ClientConn != nil && cc.ClientConn.Tls) ||
		f.Request.Method == http.MethodConnect || !strings.EqualFold(f.Request.URL.Scheme, "http") {
		return false
	}
	return passKey(f.Request.URL.Host, "http") != passKey(cc.ServerConn.Address, "http")
}
