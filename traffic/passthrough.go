package traffic

import (
	"errors"
	"log"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"golang.org/x/net/http2"
)

// Passthrough is the recorder's fallback for a target it cannot intercept:
// after an interception failure the proxy itself may have caused (HTTP/2
// handling, a body on a HEAD response), connections to that target are
// tunneled to it unrecorded instead of failing.
//
// The target controls the bytes that cause such a failure, so the fallback is
// an evidence-integrity event, never a silent or lasting one
// (GHSA-gxx4-23m5-fg37):
//   - it applies to the one host:port that failed, not to the hostname on
//     every port;
//   - it lasts passthroughTTL, then the target is intercepted and recorded
//     again;
//   - a host:port gets at most maxPassthroughArms windows per process; after
//     that it stays intercepted (its broken requests fail, visibly, instead of
//     leaving the record);
//   - every window and every connection tunneled unrecorded is logged and
//     counted, and the active windows are reported in MaintenanceStatus
//     (GET /api/traffic, /api/traffic/maintenance, /api/stats).
//
// A garbage response ("malformed HTTP response/status") is the target's fault,
// not the proxy's, and never arms the fallback.

// passthroughTTL is how long one passthrough window lasts.
var passthroughTTL = time.Minute

// maxPassthroughArms is the number of windows one host:port may get per
// process. It is 0: automatic passthrough is off (owner decision, option B,
// as upstream): every target stays intercepted and recorded, and a request
// that breaks interception fails with 502 instead of reaching the target
// unrecorded. Each such failure is counted (refused_total) and logged. The
// bounded-window mechanism stays for explicit entries' reporting and tests.
var maxPassthroughArms = 0

// maxPassthroughTargets bounds the number of host:port entries kept for the
// arm count. When it is reached no new window is opened: the target stays
// recorded (fail closed for evidence).
var maxPassthroughTargets = 4096

// passNow is the clock of the passthrough windows; tests replace it.
var passNow = time.Now

type passEntry struct {
	reason   string
	since    time.Time
	until    time.Time
	arms     int
	tunneled int64
}

// passState holds the automatic passthrough windows. The zero value is ready.
type passState struct {
	mu       sync.Mutex
	entries  map[string]*passEntry // canonical host:port
	armed    int64
	refused  int64
	tunneled int64
	// explicitTunneled counts connections tunneled for an entry of Traffic.pass.
	explicitTunneled map[string]int64
}

// PassthroughStatus reports unrecorded passthrough to the operator.
type PassthroughStatus struct {
	// Active lists the targets currently tunneled unrecorded.
	Active []PassthroughEntry `json:"active"`
	// ArmedTotal counts windows opened since the process started.
	ArmedTotal int64 `json:"armed_total"`
	// RefusedTotal counts interception failures that did not open a window
	// because the target had used up its windows or the table was full.
	RefusedTotal int64 `json:"refused_total"`
	// TunneledTotal counts connections tunneled unrecorded since start.
	TunneledTotal int64 `json:"tunneled_connections_total"`
}

// PassthroughEntry is one target tunneled unrecorded.
type PassthroughEntry struct {
	// Target is host:port, or a bare hostname for an explicit entry.
	Target string `json:"target"`
	// Reason is the class of the interception failure (never target text).
	Reason string    `json:"reason"`
	Since  time.Time `json:"since,omitempty"`
	// Until is when interception resumes; nil for an explicit entry.
	Until    *time.Time `json:"until,omitempty"`
	Arms     int        `json:"arms,omitempty"`
	Tunneled int64      `json:"tunneled_connections"`
	Explicit bool       `json:"explicit,omitempty"`
}

// passKey returns the canonical host:port of a target, the port defaulting by
// scheme, so a CONNECT authority ("h:443") and a request URL ("https://h/")
// name the same key.
func passKey(hostport, scheme string) string {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = hostport, ""
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if port == "" {
		port = "443"
		if strings.EqualFold(scheme, "http") {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

// passReason classifies an interception failure the proxy may have caused,
// or returns "" for any other failure (a target down, filtered, timing out or
// answering garbage), which must keep the target intercepted and recorded.
//
// The target controls part of many error texts: Go's HTTP/1 parser quotes the
// bytes it rejected (malformed HTTP response "...", malformed HTTP status code
// "..."), and a GOAWAY carries the server's debug data. So any error whose text
// says "malformed" or carries a quoted part is target-caused, checked FIRST:
// a target that answers "HTTP2 protocol error" must not open a window. Then
// the HTTP/2 error types decide; only then the fixed texts of the bundled
// HTTP/2 transport (whose error types are not exported).
func passReason(err error) string {
	if err == nil {
		return ""
	}
	// The client's request URL, which *url.Error quotes, is not the
	// target's text: look at what the request failed with.
	inner := err
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		inner = ue.Err
	}
	s := inner.Error()
	if strings.ContainsAny(s, "\"`") || strings.Contains(strings.ToLower(s), "malformed") {
		return ""
	}
	var se http2.StreamError
	var ce http2.ConnectionError
	var ge http2.GoAwayError
	switch {
	case errors.As(err, &se):
		if se.Code == http2.ErrCodeProtocol {
			return "protocol_error"
		}
		return "http2"
	case errors.As(err, &ce):
		if http2.ErrCode(ce) == http2.ErrCodeProtocol {
			return "protocol_error"
		}
		return "http2"
	case errors.As(err, &ge):
		return "http2"
	}
	l := strings.ToLower(s)
	switch {
	case strings.Contains(l, "head request"):
		return "head_response_body"
	case strings.Contains(l, "http2"), strings.Contains(l, "http/2"):
		return "http2"
	case strings.Contains(l, "protocol error"), strings.Contains(l, "protocol_error"):
		return "protocol_error"
	}
	return ""
}

// proxyCausedErr reports whether err may have been caused by the interception
// layer rather than the target.
func proxyCausedErr(err error) bool { return passReason(err) != "" }

// maybePassthrough opens a passthrough window for the host:port of f after an
// interception failure the proxy may have caused; see the comment at the top.
func (t *Traffic) maybePassthrough(f *mproxy.Flow, err error) {
	if err == nil || f == nil || f.Request == nil || f.Request.URL == nil {
		return
	}
	reason := passReason(err)
	u := f.Request.URL
	// Only an intercepted HTTPS connection can be tunneled instead.
	if reason == "" || u.Hostname() == "" || !strings.EqualFold(u.Scheme, "https") {
		return
	}
	key := passKey(u.Host, u.Scheme)
	now := passNow()
	p := &t.auto
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[key]
	if e != nil && now.Before(e.until) {
		return // already open
	}
	arms := 0
	if e != nil {
		arms = e.arms
	}
	if arms >= maxPassthroughArms {
		p.refused++
		log.Printf("[traffic] evidence integrity: MITM with %s failed (%s); no passthrough window left (%d per target), so it stays intercepted and recorded (requests that break fail)", key, reason, maxPassthroughArms)
		return
	}
	if e == nil && len(p.entries) >= maxPassthroughTargets {
		p.refused++
		log.Printf("[traffic] evidence integrity: MITM with %s failed (%s); passthrough table full, the target stays intercepted and recorded", key, reason)
		return
	}
	if p.entries == nil {
		p.entries = map[string]*passEntry{}
	}
	if e == nil {
		e = &passEntry{}
		p.entries[key] = e
	}
	e.arms++
	e.reason, e.since, e.until = reason, now, now.Add(passthroughTTL)
	p.armed++
	log.Printf("[traffic] evidence integrity: MITM with %s failed (%s); connections to it are tunneled UNRECORDED until %s (window %d of %d)", key, reason, e.until.UTC().Format(time.RFC3339), e.arms, maxPassthroughArms)
}

// tunnelUnrecorded reports whether the CONNECT to hostport is to be tunneled
// past the recorder, and counts and logs it when it is. Explicit entries of
// Traffic.pass (a bare hostname) and open automatic windows qualify.
func (t *Traffic) tunnelUnrecorded(hostport string) bool {
	host := hostOnly(hostport)
	_, explicit := t.pass.Load(host)
	key := passKey(hostport, "https")
	now := passNow()
	p := &t.auto
	p.mu.Lock()
	defer p.mu.Unlock()
	if explicit {
		if p.explicitTunneled == nil {
			p.explicitTunneled = map[string]int64{}
		}
		p.explicitTunneled[host]++
		p.tunneled++
		log.Printf("[traffic] evidence integrity: connection to %s tunneled UNRECORDED (explicit passthrough)", hostport)
		return true
	}
	e := p.entries[key]
	if e == nil || !now.Before(e.until) {
		return false
	}
	e.tunneled++
	p.tunneled++
	log.Printf("[traffic] evidence integrity: connection to %s tunneled UNRECORDED (passthrough window until %s)", key, e.until.UTC().Format(time.RFC3339))
	return true
}

// passthroughStatus is the PassthroughStatus part of MaintenanceStatus.
func (t *Traffic) passthroughStatus() *PassthroughStatus {
	now := passNow()
	st := &PassthroughStatus{Active: []PassthroughEntry{}}
	p := &t.auto
	p.mu.Lock()
	st.ArmedTotal, st.RefusedTotal, st.TunneledTotal = p.armed, p.refused, p.tunneled
	for k, e := range p.entries {
		if !now.Before(e.until) {
			continue
		}
		until := e.until
		st.Active = append(st.Active, PassthroughEntry{Target: k, Reason: e.reason, Since: e.since, Until: &until, Arms: e.arms, Tunneled: e.tunneled})
	}
	explicit := make(map[string]int64, len(p.explicitTunneled))
	for h, n := range p.explicitTunneled {
		explicit[h] = n
	}
	p.mu.Unlock()
	t.pass.Range(func(k, _ any) bool {
		h, _ := k.(string)
		st.Active = append(st.Active, PassthroughEntry{Target: h, Reason: "explicit", Tunneled: explicit[h], Explicit: true})
		return true
	})
	sort.Slice(st.Active, func(i, j int) bool { return st.Active[i].Target < st.Active[j].Target })
	return st
}
