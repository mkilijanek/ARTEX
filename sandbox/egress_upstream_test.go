package sandbox

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"
)

// socksOK is a SOCKS5 answer to CONNECT with code 0 and the bound address 0.0.0.0:0.
var socksOK = []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}

// fakeSOCKS5 is a SOCKS5 proxy with the login asm/s3cret. Once it has read a CONNECT it hands the connection and the
// "ip:port" it was asked for to answer. Synthetic data only.
func fakeSOCKS5(t *testing.T, answer func(c net.Conn, target string)) (addr string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				read := func(n int) []byte { b := make([]byte, n); io.ReadFull(c, b); return b }
				read(int(read(2)[1])) // the offered login methods
				c.Write([]byte{5, 2})
				user := read(int(read(2)[1]))
				pass := read(int(read(1)[0]))
				if string(user) != "asm" || string(pass) != "s3cret" {
					c.Write([]byte{1, 1})
					return
				}
				c.Write([]byte{1, 0})
				n, ok := map[byte]int{1: 4, 4: 16}[read(4)[3]] // the dialer never sends a name
				if !ok {
					return
				}
				ip, _ := netip.AddrFromSlice(read(n))
				answer(c, netip.AddrPortFrom(ip, binary.BigEndian.Uint16(read(2))).String())
			}()
		}
	}()
	return ln.Addr().String()
}

func upstreamDialer(t *testing.T, raw string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	t.Helper()
	dial, _, err := NewUpstreamDialer(raw)
	if err != nil {
		t.Fatal(err)
	}
	return dial
}

func TestEgressUpstreamDialer(t *testing.T) {
	up := fakeSOCKS5(t, func(c net.Conn, target string) { c.Write(append(socksOK, "via:"+target...)) })
	dial, where, err := NewUpstreamDialer("socks5://asm:s3cret@" + up)
	if err != nil || where != up {
		t.Fatalf("dialer: %v %q", err, where)
	}

	// A public target goes through the upstream, as an address, and so does a public IPv6 target of the scope.
	for target, want := range map[string]string{
		"192.0.2.10:443": "via:192.0.2.10:443", "[2001:db8::10]:443": "via:[2001:db8::10]:443", "[::ffff:192.0.2.10]:443": "via:192.0.2.10:443",
	} {
		c, err := dial(t.Context(), "tcp", target)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := c.(*net.TCPConn); !ok {
			t.Errorf("%s: %T: the relay of the egress proxy cannot half-close it", target, c)
		}
		if b, _ := io.ReadAll(c); string(b) != want {
			t.Errorf("%s: %q", target, b)
		}
		c.Close()
	}

	// A private target (in scope, or the policy would have refused it) is dialled directly.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Write([]byte("direct"))
			c.Close()
		}
	}()
	c, err := dial(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(c); string(b) != "direct" {
		t.Fatalf("private target: %q", b)
	}
	c.Close()

	// A name is never handed to the upstream.
	var ue *UpstreamError
	if _, err := dial(t.Context(), "tcp", "example.test:443"); !errors.As(err, &ue) || ue.Refused() {
		t.Fatalf("a name was dialled: %v", err)
	}

	long := strings.Repeat("x", 256)
	for _, raw := range []string{"", "http://h:1", "socks5h://h:1080", "socks5://h", "socks5://:1080", "socks5://h:0", "socks5://h:65536",
		"socks5://h:1080/x", "socks5://h:1080?x=1", "socks5://h:1080#x", "socks5://u@h:1080", "socks5://:p@h:1080", "socks5://" + long + ":p@h:1080",
		"socks5://u:" + long + "@h:1080"} {
		if _, _, err := NewUpstreamDialer(raw); err == nil {
			t.Errorf("%q accepted", raw)
		}
	}
}

// Private and metadata addresses are the only ones dialled around the upstream; a public IPv6 address is not one.
func TestReservedAddrIsNotEveryIPv6(t *testing.T) {
	for addr, want := range map[string]bool{
		"10.1.2.3": true, "169.254.169.254": true, "168.63.129.16": true, "::ffff:10.1.2.3": true, "::1": true, "fd00::1": true, "fe80::1": true,
		"192.0.2.10": false, "::ffff:192.0.2.10": false, "2001:db8::10": false,
	} {
		ip := netip.MustParseAddr(addr)
		if got := isReservedAddr(ip); got != want {
			t.Errorf("%s: reserved %v, want %v", addr, got, want)
		}
		if ip.Unmap().Is6() && !isDefaultDeniedAddr(ip) {
			t.Errorf("%s: IPv6 is no longer denied by default", addr)
		}
	}
}

// Only a complete SOCKS5 answer is evidence about the target. Everything else is unknown, and no error can be taken
// for a refused or a timed-out connection to the target.
func TestEgressUpstreamErrors(t *testing.T) {
	const wait = 500 * time.Millisecond // of the cases that wait for an answer; the others end by themselves
	slow := map[string]bool{"no answer": true, "late answer": true, "success only after a trickle": true}
	send := func(b ...byte) func(net.Conn, string) { return func(c net.Conn, _ string) { c.Write(b) } }
	bound := func(n int, head ...byte) []byte { return append(head, make([]byte, n)...) }
	cases := map[string]struct {
		answer         func(net.Conn, string)
		refused, asked bool
	}{
		"refused":                      {send(bound(6, 5, 5, 0, 1)...), true, true},
		"refused, IPv6 bound address":  {send(bound(18, 5, 5, 0, 4)...), true, true},
		"refused, name as address":     {send(bound(2, 5, 5, 0, 3, 1, 'x')...), true, true},
		"no answer":                    {func(c net.Conn, _ string) { io.Copy(io.Discard, c) }, false, true},
		"late answer":                  {func(c net.Conn, _ string) { time.Sleep(2 * wait); c.Write(socksOK) }, false, true},
		"closed without an answer":     {send(), false, true},
		"refused, cut after the code":  {send(5, 5), false, true},
		"refused, cut in the address":  {send(bound(5, 5, 5, 0, 1)...), false, true},
		"success, cut in the address":  {send(bound(5, 5, 0, 0, 1)...), false, true},
		"another version":              {send(bound(6, 4, 5, 0, 1)...), false, true},
		"reserved byte set":            {send(bound(6, 5, 5, 1, 1)...), false, true},
		"unknown address type":         {send(bound(6, 5, 5, 0, 9)...), false, true},
		"text instead of an answer":    {func(c net.Conn, _ string) { io.WriteString(c, "connection refused\r\n") }, false, true},
		"success only after a trickle": {func(c net.Conn, _ string) { c.Write(socksOK[:4]); time.Sleep(2 * wait); c.Write(socksOK[4:]) }, false, true},
	}
	for _, code := range []byte{1, 2, 3, 4, 6, 7, 8, 9, 255} {
		cases[fmt.Sprintf("code %d", code)] = struct {
			answer         func(net.Conn, string)
			refused, asked bool
		}{send(bound(6, 5, code, 0, 1)...), false, true}
	}
	check := func(t *testing.T, dial func(context.Context, string, string) (net.Conn, error), timeout time.Duration, refused, asked bool) {
		t.Helper()
		for range 2 { // the outcome does not depend on an earlier one
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			c, err := dial(ctx, "tcp", "192.0.2.10:443")
			cancel()
			var up *UpstreamError
			var ne net.Error
			if c != nil || !errors.As(err, &up) || up.Refused() != refused || up.Asked() != asked {
				t.Fatalf("conn %v, error %#v, want refused %v asked %v", c, err, refused, asked)
			}
			if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) {
				t.Errorf("%v looks like an error of the target's own connection", err)
			}
			if strings.Contains(err.Error(), "s3cre") || strings.Contains(err.Error(), "127.0.0.1") {
				t.Errorf("the error shows the login or the address of the proxy: %v", err)
			}
		}
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			timeout := 10 * time.Second
			if slow[name] {
				timeout = wait
			}
			check(t, upstreamDialer(t, "socks5://asm:s3cret@"+fakeSOCKS5(t, c.answer)), timeout, c.refused, c.asked)
		})
	}

	// The proxy itself fails: the request was never made.
	up := fakeSOCKS5(t, send(socksOK...))
	notSOCKS, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer notSOCKS.Close()
	go func() {
		for {
			c, err := notSOCKS.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
			c.Close()
		}
	}()
	// It takes the connection, or answers the first parts of the exchange, and then says nothing.
	for name, parts := range map[string][]string{"silent at once": nil, "silent after the method": {"\x05\x02"}} {
		silent, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer silent.Close()
		go func() {
			for {
				c, err := silent.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					for _, p := range parts {
						io.WriteString(c, p)
					}
					io.Copy(io.Discard, c)
				}()
			}
		}()
		t.Run(name, func(t *testing.T) {
			check(t, upstreamDialer(t, "socks5://asm:s3cret@"+silent.Addr().String()), wait, false, false)
		})
	}
	for name, raw := range map[string]string{
		"wrong password": "socks5://asm:s3cre7@" + up, "no login": "socks5://" + up,
		"not a SOCKS5 proxy": "socks5://" + notSOCKS.Addr().String(), "nothing listens": "socks5://127.0.0.1:1",
	} {
		t.Run(name, func(t *testing.T) { check(t, upstreamDialer(t, raw), 10*time.Second, false, false) })
	}

	// A cancelled caller does not wait for the proxy.
	ctx, cancel := context.WithCancel(t.Context())
	dial := upstreamDialer(t, "socks5://asm:s3cret@"+fakeSOCKS5(t, func(c net.Conn, _ string) { cancel(); io.Copy(io.Discard, c) }))
	start := time.Now()
	var ue *UpstreamError
	if _, err := dial(ctx, "tcp", "192.0.2.10:443"); !errors.As(err, &ue) || ue.Refused() || time.Since(start) > 5*time.Second {
		t.Fatalf("cancelled after %v: %v", time.Since(start), err)
	}
}

// The policy dials through the dialer it is given, with the pinned address (no name reaches it).
func TestEgressPolicyUsesUpstreamDialer(t *testing.T) {
	asked := make(chan string, 1)
	up := fakeSOCKS5(t, func(c net.Conn, target string) { asked <- target; c.Write(socksOK) })
	pol, err := NewEgressPolicy("t", nil, []string{"2001:db8::/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Dialer = upstreamDialer(t, "socks5://asm:s3cret@"+up)
	c, addr, err := pol.DialPinned(t.Context(), "2001:db8::20", 8443, "socks5")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if addr.String() != "2001:db8::20" || <-asked != "[2001:db8::20]:8443" {
		t.Fatalf("pinned %s", addr)
	}
}

// The path of a worker's request: the task's egress proxy, then a real SOCKS5 server (the one of this package) as the
// upstream, which allows only 192.0.2.0/24.
func TestEgressProxyThroughUpstream(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "target "+r.Host) }))
	defer web.Close()
	policy := func(cidr string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *EgressProxy {
		pol, err := NewEgressPolicy("t", nil, []string{cidr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		pol.Dialer = dial
		return NewEgressProxy(pol)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go policy("192.0.2.0/24", func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, web.Listener.Addr().String())
	}).ServeSOCKS5(t.Context(), ln)
	task := httptest.NewServer(policy("0.0.0.0/0", upstreamDialer(t, "socks5://"+ln.Addr().String())))
	defer task.Close()
	pu, _ := url.Parse(task.URL)
	cl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
	for target, want := range map[string]string{
		"http://192.0.2.10/": "200 target 192.0.2.10", "http://198.51.100.7/": "403 egress upstream: the proxy answered code 2\n",
	} {
		resp, err := cl.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if got := fmt.Sprintf("%d %s", resp.StatusCode, b); got != want {
			t.Errorf("%s: %q, want %q", target, got, want)
		}
	}
}
