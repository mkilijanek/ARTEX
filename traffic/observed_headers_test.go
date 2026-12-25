package traffic

import (
	"net/http"
	"strings"
	"testing"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// TestObservedHeadersDropsProxyCredentialsAtOnce: the observed clone that
// sink.Requestheaders keeps for record() must not hold proxy authentication
// material, even before record() re-filters the rendered head (the clone can
// live until the flow ends, and a flow without a response is never recorded).
// It keeps every other header, including the hop-by-hop evidence, and leaves the
// request's own map, which the forwarding strip works on, untouched.
func TestObservedHeadersDropsProxyCredentialsAtOnce(t *testing.T) {
	req := &mproxy.Request{Header: http.Header{
		"Proxy-Authorization":       {"Basic " + synthProxyCred},
		"Proxy-Authentication-Info": {"nextnonce=" + synthProxyCred},
		"Connection":                {"close, X-Hop"},
		"X-Hop":                     {"1"},
		"Proxy-Authenticate":        {"Basic realm=r"},
		"Te":                        {"trailers"},
	}}
	got := observedHeaders(req)
	for k, vs := range got {
		for _, v := range vs {
			if strings.Contains(v, synthProxyCred) {
				t.Fatalf("observed clone keeps proxy authentication material under %s", k)
			}
		}
	}
	for _, k := range []string{"Connection", "X-Hop", "Proxy-Authenticate", "Te"} {
		if got.Get(k) == "" {
			t.Errorf("observed clone lost %s", k)
		}
	}
	if req.Header.Get("Proxy-Authorization") == "" {
		t.Error("observedHeaders modified the request's own header map")
	}
}
