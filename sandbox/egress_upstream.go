package sandbox

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// UpstreamError is a connection the upstream proxy did not make. Only Refused is evidence about the target; without it
// the outcome is unknown. The text names neither the proxy nor the login: a worker can read it.
type UpstreamError struct {
	refused, asked bool
	text           string
}

// Refused reports a complete SOCKS5 answer with code 5: the target refused the connection.
func (e *UpstreamError) Refused() bool { return e.refused }

// Asked reports that the proxy took the login and got the request; without it the next target would fail the same way.
func (e *UpstreamError) Asked() bool { return e.asked }

var errUpstreamNoAnswer = &UpstreamError{asked: true, text: "no complete answer from the proxy"}

func (e *UpstreamError) Error() string { return "egress upstream: " + e.text }

// NewUpstreamDialer returns a dialer through the SOCKS5 proxy raw (see EnvEgressUpstream) and the proxy's host:port for
// the log. It takes only a checked "ip:port", never a name, so scope and DNS pinning stay with the caller. Private and
// other reserved addresses are dialled directly: a caller asks for one only when the scope lists it, and the proxy
// cannot reach it. Every other address, IPv6 included, goes through the proxy or fails.
func NewUpstreamDialer(raw string) (func(ctx context.Context, network, addr string) (net.Conn, error), string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !validUpstream(u) {
		return nil, "", errors.New("want socks5://[user:password@]host:port") // never the value, it may hold a password
	}
	direct := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return nil, &UpstreamError{text: "the target is not an address and a port"}
		}
		ip := ap.Addr().Unmap().WithZone("")
		if isReservedAddr(ip) {
			return direct.DialContext(ctx, network, addr)
		}
		ctx, cancel := context.WithTimeout(ctx, direct.Timeout)
		defer cancel()
		c, err := direct.DialContext(ctx, "tcp", u.Host)
		if err != nil {
			return nil, &UpstreamError{text: "the proxy cannot be reached"}
		}
		stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) }) // ends a wait for the proxy
		err = socksConnect(c, u.User, netip.AddrPortFrom(ip, ap.Port()))
		if !stop() && err == nil {
			err = errUpstreamNoAnswer // the deadline is set on c already
		}
		if err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	}
	return dial, u.Host, nil
}

func validUpstream(u *url.URL) bool {
	if u.User != nil { // RFC 1929: both are 1 to 255 bytes
		pass, _ := u.User.Password()
		if n, p := len(u.User.Username()), len(pass); n < 1 || n > 255 || p < 1 || p > 255 {
			return false
		}
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	return err == nil && port > 0 && u.Scheme == "socks5" && u.Hostname() != "" &&
		strings.Trim(u.Path, "/") == "" && u.RawQuery == "" && u.Fragment == ""
}

// socksConnect asks the SOCKS5 proxy on c to connect to target (RFC 1928; login: RFC 1929). golang.org/x/net/proxy
// reports the answer only as text, and an answer about a target must not be read from text.
func socksConnect(c net.Conn, login *url.Userinfo, target netip.AddrPort) error {
	b := make([]byte, 257) // the longest answer part: a 255-byte name and a port
	ask := func(req []byte, n int) bool {
		if _, err := c.Write(req); err != nil {
			return false
		}
		_, err := io.ReadFull(c, b[:n])
		return err == nil
	}

	methods := []byte{5, 1, 0}
	if login != nil {
		methods = []byte{5, 2, 0, 2}
	}
	if !ask(methods, 2) || b[0] != 5 {
		return &UpstreamError{text: "the proxy did not answer as SOCKS5"}
	}
	switch {
	case b[1] == 0:
	case b[1] == 2 && login != nil:
		pass, _ := login.Password()
		req := append([]byte{1, byte(len(login.Username()))}, login.Username()...)
		req = append(append(req, byte(len(pass))), pass...)
		if !ask(req, 2) || b[0] != 1 || b[1] != 0 {
			return &UpstreamError{text: "the proxy did not accept the login"}
		}
	default:
		return &UpstreamError{text: "the proxy wants another login method"}
	}

	req := []byte{5, 1, 0, 1}
	if target.Addr().Is6() {
		req[3] = 4
	}
	req = append(req, target.Addr().AsSlice()...)
	req = binary.BigEndian.AppendUint16(req, target.Port())
	if !ask(req, 4) || b[0] != 5 || b[2] != 0 {
		return errUpstreamNoAnswer
	}
	code, n := b[1], 0
	switch b[3] { // the bound address: read, not used
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		if _, err := io.ReadFull(c, b[:1]); err != nil {
			return errUpstreamNoAnswer
		}
		n = int(b[0])
	default:
		return errUpstreamNoAnswer
	}
	if _, err := io.ReadFull(c, b[:n+2]); err != nil {
		return errUpstreamNoAnswer
	}
	switch code {
	case 0:
		return nil
	case 5:
		return &UpstreamError{asked: true, refused: true, text: "the target refused the connection"}
	}
	return &UpstreamError{asked: true, text: fmt.Sprintf("the proxy answered code %d", code)}
}
