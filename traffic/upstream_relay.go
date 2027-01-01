package traffic

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
)

// The recorder's private relay to an https:// global egress proxy (CVE-2026-162809, #868).
//
// go-mitmproxy dials the upstream proxy itself, and it applies Options.SslInsecure — which the
// recorder needs, because it must reach targets whatever certificate they present — to the TLS
// handshake with an https:// upstream proxy as well. Left alone, the recorder would send CONNECT
// and the proxy's credentials to any server on the proxy's address. The two policies are split
// here: while the global proxy is https://, go-mitmproxy is pointed at a loopback relay instead —
// a Forwarder (forwarder.go) that verifies the proxy's certificate chain and name against the
// system roots before it sends anything, then adds the proxy's credentials itself. Target-side
// TLS is untouched: go-mitmproxy still makes the target handshake, through the tunnel.
//
// The relay listens on an ephemeral loopback port and answers only a client that presents a
// random per-process ticket (Forwarder.clientAuth), so no other local process can use the
// proxy's credentials through it. It reads the global proxy on every connection and refuses
// anything but an https:// one: a switch of the global proxy takes effect on the next
// connection, without stale trust or credentials, and there is no direct route.

// relayUser is the user name in the relay URL go-mitmproxy is given; the ticket is the password.
const relayUser = "artex-relay"

// recorderUpstream is the upstream proxy go-mitmproxy uses for one request: nil (direct) when no
// global proxy is set, the global proxy itself for http:// and socks5://, and the verifying relay
// for https://. An error fails the request; it never falls back to a direct connection.
func (t *Traffic) recorderUpstream(*http.Request) (*url.URL, error) {
	u := t.upstream.Load()
	if u == blockedUpstream {
		return nil, ErrUnusableUpstream
	}
	if u == nil || !strings.EqualFold(u.Scheme, "https") {
		return u, nil
	}
	return t.upstreamRelay()
}

// httpsUpstream is the relay's view of the global proxy: the current https:// proxy, or "" (the
// relay then refuses) when the global proxy was cleared or switched to another scheme.
func (t *Traffic) httpsUpstream() string {
	u := t.upstream.Load()
	if u == nil || !strings.EqualFold(u.Scheme, "https") {
		return ""
	}
	return u.String()
}

// upstreamRelay starts the relay on first use and returns its URL, ticket included.
func (t *Traffic) upstreamRelay() (*url.URL, error) {
	t.relayOnce.Do(func() {
		t.relayErr = t.startUpstreamRelay()
	})
	if t.relayErr != nil {
		return nil, t.relayErr
	}
	return t.relayURL, nil
}

func (t *Traffic) startUpstreamRelay() error {
	if t.stopping() {
		return errors.New("the recorder is closing")
	}
	f, err := NewForwarder("127.0.0.1:0", t.httpsUpstream)
	if err != nil {
		return err
	}
	f.logf = func(format string, a ...any) {
		log.Printf(strings.Replace(format, "[egress]", "[traffic] upstream proxy relay:", 1), a...)
	}
	if t.upstreamRoots != nil {
		f.proxyTLS = &tls.Config{RootCAs: t.upstreamRoots}
	}
	// Plain-HTTP requests go through f.tr, which makes the TLS handshake with an https://
	// proxy itself: it gets the same verified configuration as the CONNECT path.
	f.tr.TLSClientConfig = f.proxyTLSConfig("")
	ticket := rand.Text()
	f.clientAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(relayUser+":"+ticket))
	if err := f.Listen(); err != nil {
		return err
	}
	go func() {
		if err := f.Serve(); err != nil {
			log.Printf("[traffic] upstream proxy relay stopped: %v", err)
		}
	}()
	t.relay = f
	t.relayURL = &url.URL{Scheme: "http", User: url.UserPassword(relayUser, ticket), Host: f.Addr()}
	return nil
}

// closeUpstreamRelay stops the relay, if it was started.
func (t *Traffic) closeUpstreamRelay() {
	// Taking the Once makes a later first use fail instead of starting a relay after Close.
	t.relayOnce.Do(func() { t.relayErr = errors.New("the recorder is closed") })
	if t.relay != nil {
		_ = t.relay.Close()
	}
}
