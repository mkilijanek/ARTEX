package traffic

import (
	"errors"
	"net/http"
	"net/url"
)

// errUpstreamUnusable fails every recorded request while the configured global
// egress proxy cannot be applied (GHSA-mrm4-399q-c43x): the recorder never
// falls back to dialing targets directly, which would disclose the source
// address the operator routes through the proxy to hide.
var errUpstreamUnusable = errors.New("the configured global egress proxy is not usable; the recording proxy refuses requests until a valid one is saved")

// guardedUpstream is the upstream rule go-mitmproxy is given for every
// request, on the intercepted, tunneled and separate-client paths.
func (t *Traffic) guardedUpstream(req *http.Request) (*url.URL, error) {
	if t.upstreamBlocked.Load() {
		return nil, errUpstreamUnusable
	}
	return t.recorderUpstream(req)
}
