package server

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// asmUpstream is a SOCKS5 proxy on loopback with the login scan/s3cret. It answers a CONNECT for a port of the host
// 203.0.113.10 with the bytes of answer, or never when there are none. A banner follows an answer with code 0.
type asmUpstream struct {
	addr string

	answer   map[int]string // by port; 0 is every other port
	delay    time.Duration
	onAccept func() // called for each connection, which then gets no answer at all

	mu    sync.Mutex
	conns int
	asked []int
}

func (u *asmUpstream) seen() (conns int, asked []int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.conns, slices.Clone(u.asked)
}

const (
	asmSOCKSOpen    = "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"
	asmSOCKSRefused = "\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00"
)

func startASMUpstream(t *testing.T, u *asmUpstream) *asmUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	u.addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go u.serve(c)
		}
	}()
	return u
}

func (u *asmUpstream) serve(c net.Conn) {
	defer c.Close()
	u.mu.Lock()
	u.conns++
	u.mu.Unlock()
	if u.onAccept != nil {
		u.onAccept()
		io.Copy(io.Discard, c)
		return
	}
	read := func(n int) string { b := make([]byte, n); io.ReadFull(c, b); return string(b) }
	read(int(read(2)[1])) // the offered login methods
	c.Write([]byte{5, 2})
	if read(13) != "\x01\x04scan\x06s3cret" {
		c.Write([]byte{1, 1})
		return
	}
	c.Write([]byte{1, 0})
	req := read(10)
	if !strings.HasPrefix(req, "\x05\x01\x00\x01\xcb\x00\x71\x0a") {
		return
	}
	port := int(binary.BigEndian.Uint16([]byte(req[8:])))
	u.mu.Lock()
	u.asked = append(u.asked, port)
	a, ok := u.answer[port]
	if !ok {
		a = u.answer[0]
	}
	u.mu.Unlock()
	if a == "" {
		io.Copy(io.Discard, c) // until the client gives up
		return
	}
	time.Sleep(u.delay)
	io.WriteString(c, a)
	if a == asmSOCKSOpen {
		io.WriteString(c, "220 ready")
	}
}

// dialer is the production dialer with this proxy.
func (u *asmUpstream) dialer(t *testing.T, login string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	t.Helper()
	dial, _, err := sandbox.NewUpstreamDialer("socks5://" + login + "@" + u.addr)
	if err != nil {
		t.Fatal(err)
	}
	return dial
}

// The class decides what a port scan stores: only the SOCKS5 codes 0 and 5 of a complete answer say something about the
// port.
func TestASMEgressUpstreamDialClasses(t *testing.T) {
	for name, c := range map[string]struct {
		answer string
		delay  time.Duration
		login  string
		want   asmDialClass
	}{
		"open":                 {answer: asmSOCKSOpen, want: asmDialOpen},
		"port refused":         {answer: asmSOCKSRefused, want: asmDialRefused},
		"no answer":            {want: asmDialCut},
		"late answer":          {answer: asmSOCKSRefused, delay: time.Second, want: asmDialCut},
		"cut answer":           {answer: asmSOCKSRefused[:6], want: asmDialCut},
		"malformed answer":     {answer: "connection refused", want: asmDialCut},
		"general failure":      {answer: "\x05\x01" + asmSOCKSOpen[2:], want: asmDialCut},
		"target not allowed":   {answer: "\x05\x02" + asmSOCKSOpen[2:], want: asmDialCut},
		"host unreachable":     {answer: "\x05\x04" + asmSOCKSOpen[2:], want: asmDialCut},
		"time to live expired": {answer: "\x05\x06" + asmSOCKSOpen[2:], want: asmDialCut},
		"wrong password":       {answer: asmSOCKSOpen, login: "scan:s3cre7", want: asmDialCut},
	} {
		up := startASMUpstream(t, &asmUpstream{answer: map[int]string{0: c.answer}, delay: c.delay})
		login := c.login
		if login == "" {
			login = "scan:s3cret"
		}
		s := &Server{}
		WithEgressUpstream(up.dialer(t, login))(s)
		timeout := 10 * time.Second
		if c.answer == "" || c.delay > 0 { // the client has to give up
			timeout = 500 * time.Millisecond
		}
		conn, err := s.asmRT().dialTCP(t.Context(), "203.0.113.10:25", timeout)
		if got := asmClassifyDial(err, nil); got != c.want {
			t.Errorf("%s: class %d, want %d (%v)", name, got, c.want, err)
		}
		if conn != nil {
			if b, _ := io.ReadAll(conn); string(b) != "220 ready" {
				t.Errorf("%s: banner %q", name, b)
			}
			conn.Close()
		}
	}
}

// The prompt's placeholder names the address that targets see.
func TestASMPromptNamesTheEgressThatTargetsSee(t *testing.T) {
	sched := &db.ASMSchedule{Name: "s", Prompt: "Scans come from [scanner egress IPs]."}
	direct := (&Server{}).asmPromptBody(sched, asm.Limits{}, time.Now())
	if !strings.Contains(direct, "from the egress address of this ARTEX server (") {
		t.Errorf("direct: %s", direct)
	}
	s := &Server{}
	WithEgressUpstream((&net.Dialer{}).DialContext)(s)
	if up := s.asmPromptBody(sched, asm.Limits{}, time.Now()); !strings.Contains(up, "for public targets the egress address of the upstream SOCKS5 proxy") {
		t.Errorf("upstream: %s", up)
	}
}

// asmUpstreamLimits scans the top ports 80, 443 and 22 and the custom port 2222, one at a time.
const asmUpstreamLimits = `{"user_agent":"` + asmActiveUA + `","top_ports":3,"max_conns_per_host":1,"rps_per_host":10,"rps_global":20}`

// Without a clear answer of the upstream a scan is partial, and what the asset knows stays, also after a repeated scan.
func TestASMPortScanKeepsKnownPortsWithoutAClearUpstreamAnswer(t *testing.T) {
	const host = "www.asm-t.example"
	type fault struct {
		answer, login string
		stops         bool // the first probe ends the scan: the next one would fail the same way
	}
	cases := map[string]fault{
		"no answer":        {login: "scan:s3cret"},
		"cut answer":       {answer: asmSOCKSRefused[:4], login: "scan:s3cret"},
		"malformed answer": {answer: "HTTP/1.1 502 Bad Gateway\r\n\r\n", login: "scan:s3cret"},
		"wrong password":   {answer: asmSOCKSRefused, login: "scan:s3cre7", stops: true},
	}
	for _, code := range []byte{1, 2, 3, 4, 6, 7, 8} {
		cases[fmt.Sprintf("code %d", code)] = fault{answer: "\x05" + string(rune(code)) + asmSOCKSOpen[2:], login: "scan:s3cret"}
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			a := newASMActive(t, asmUpstreamLimits)
			a.record(host)
			a.mustOK(a.ctx, "asm_port_scan", `{"host":"`+host+`"}`)
			known := a.openPorts(host)
			if !slices.Equal(known, []int{22, 80, 443}) {
				t.Fatalf("known ports: %v", known)
			}
			up := startASMUpstream(t, &asmUpstream{answer: map[int]string{0: c.answer}})
			a.s.asmRT().dial = up.dialer(t, c.login)
			a.s.asmRT().connectTimeout = 10 * time.Second
			if c.answer == "" { // the client has to give up
				a.s.asmRT().connectTimeout = 500 * time.Millisecond
			}
			for _, probe := range []string{"0", ""} { // with 3 top ports both are full scans, which drop every known port that did not answer
				t.Setenv("ARTEX_ASM_FILTERED_PROBE", probe)
				out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"`+host+`"}`)
				if out["stopped_early"] != asmStopProxy || out["complete"] != false || out["scanned"] != float64(0) || out["filtered"] != nil {
					t.Fatalf("scan: %v", out)
				}
				if got := a.openPorts(host); !slices.Equal(got, known) {
					t.Fatalf("known ports: %v, want %v", got, known)
				}
			}
			if e := a.covEntry(a.run, asm.CheckPortScan, host); asmCovStr(e) != "partial/EGRESS_PROXY" {
				t.Errorf("coverage %+v", e)
			}
			if conns, asked := up.seen(); c.stops && conns != 2 || !c.stops && len(asked) != 8 {
				t.Errorf("two scans: %d connections, %d ports asked", conns, len(asked))
			}
			for _, l := range a.scanLines()[1:] {
				if !strings.Contains(l, "stopped=EGRESS_PROXY (egress upstream: ") || strings.Contains(l, "127.0.0.1") || strings.Contains(l, "s3cre") {
					t.Errorf("log line %q", l)
				}
			}
		})
	}
}

// A port the upstream is silent about does not hide the clear answers about the others, also when the silence starts after
// the first K ports have answered.
func TestASMPortScanMixesUpstreamAnswers(t *testing.T) {
	const host = "www.asm-t.example"
	t.Setenv("ARTEX_ASM_FILTERED_PROBE", "2") // 80 and 443 answer, then 22 is silent
	a := newASMActive(t, asmUpstreamLimits)
	a.record(host)
	a.mustOK(a.ctx, "asm_port_scan", `{"host":"`+host+`"}`)
	up := startASMUpstream(t, &asmUpstream{answer: map[int]string{0: asmSOCKSRefused, 22: "", 80: asmSOCKSOpen, 2222: asmSOCKSOpen}})
	a.s.asmRT().dial = up.dialer(t, "scan:s3cret")
	a.s.asmRT().connectTimeout = 2 * time.Second // only 22 waits for it
	out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"`+host+`"}`)
	if out["stopped_early"] != asmStopProxy || out["complete"] != false || out["scanned"] != float64(3) {
		t.Fatalf("scan: %v", out)
	}
	if got := a.openPorts(host); !slices.Equal(got, []int{22, 80, 2222}) { // 443 was refused, 22 is unknown
		t.Fatalf("ports: %v", got)
	}
}

// When the upstream is silent about each of the first K ports, the rest of the top ports is skipped as on a filtered
// host, but the host is not called filtered: the silence may be the proxy's.
func TestASMPortScanSilentUpstreamSkipsTheTopPorts(t *testing.T) {
	const host = "www.asm-t.example"
	t.Setenv("ARTEX_ASM_FILTERED_PROBE", "4")
	a := newASMActive(t, asmFilterLimits)
	a.record(host)
	up := startASMUpstream(t, &asmUpstream{})
	a.s.asmRT().dial = up.dialer(t, "scan:s3cret")
	a.s.asmRT().connectTimeout = 500 * time.Millisecond
	out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"`+host+`"}`)
	if out["stopped_early"] != asmStopProxy || out["filtered"] != nil || a.counters()["filtered_hosts"] != 0 {
		t.Fatalf("scan: %v", out)
	}
	if _, asked := up.seen(); len(asked) != 5 || !slices.Contains(asked, 2222) {
		t.Fatalf("%d ports asked: %v", len(asked), asked)
	}
}

// A scan stopped while the upstream is silent is an interrupted scan, not a failure of the proxy.
func TestASMPortScanStopDuringASilentUpstream(t *testing.T) {
	const host = "www.asm-t.example"
	a := newASMActive(t, asmUpstreamLimits)
	a.record(host)
	a.mustOK(a.ctx, "asm_port_scan", `{"host":"`+host+`"}`)
	ctx, cancel := context.WithCancel(a.ctx)
	defer cancel()
	up := startASMUpstream(t, &asmUpstream{onAccept: cancel})
	a.s.asmRT().dial = up.dialer(t, "scan:s3cret")
	a.s.asmRT().connectTimeout = time.Minute // only the context can end a dial
	out, ref := a.call(ctx, "asm_port_scan", `{"host":"`+host+`"}`)
	if ref != "" || out["stopped_early"] == asmStopProxy || out["scanned"] != float64(0) {
		t.Fatalf("scan: %v %q", out, ref)
	}
	if got := a.openPorts(host); !slices.Equal(got, []int{22, 80, 443}) {
		t.Fatalf("known ports: %v", got)
	}
	if l := a.scanLines()[1]; !strings.Contains(l, "tool=asm_port_scan interrupted ") || strings.Contains(l, asmStopProxy) {
		t.Fatalf("log line %q", l)
	}
}

// Runs whose upstream gives no clear answer close no port, count no miss and resolve nothing, however often they repeat;
// the ports are carried over as unverified. A run through a working upstream then finds what the first run found.
func TestASMRunsWithASilentUpstreamCloseNothing(t *testing.T) {
	const host = "www.asm-t.example"
	a := newASMActive(t, asmUpstreamLimits)
	var cov asmCovRuns
	cov.install(a.asmFixture)
	pass := func(ctx context.Context, run *db.ASMRun, stopped any) {
		t.Helper()
		if out := a.mustOK(ctx, "asm_port_scan", `{"host":"`+host+`"}`); out["stopped_early"] != stopped {
			t.Fatalf("scan: %v", out)
		}
		a.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
		a.asmCover(run, asm.CheckDNS, host, asm.CoverageOK, "")
		if out := a.mustOK(ctx, "asm_finish_run", `{"summary":"pass"}`); out["status"] != "complete" {
			t.Fatalf("finish: %v", out)
		}
	}
	a.record(host)
	pass(a.ctx, &db.ASMRun{ID: a.run}, nil)

	up := startASMUpstream(t, &asmUpstream{})
	a.s.asmRT().dial = up.dialer(t, "scan:s3cret")
	a.s.asmRT().connectTimeout = 500 * time.Millisecond
	for i := range 3 {
		ctx, run := a.asmFixture.run()
		cov.mark(run)
		a.mustOK(ctx, "asm_record_asset", `{"host":"`+host+`"}`)
		pass(ctx, run, asmStopProxy)
		ch, _ := a.changesOf(run)
		if n := len(ch.ClosedPorts) + len(ch.RemovedAssets) + len(ch.PendingRemoval) + len(ch.ResolvedFindings); n != 0 {
			t.Fatalf("run %d changed something: %+v", i, ch)
		}
		got, _ := a.assetOf(run, host)
		var ports []int
		for _, p := range got.Ports {
			ports = append(ports, p.Port)
		}
		slices.Sort(ports)
		if !slices.Equal(ports, []int{22, 80, 443}) || got.MissedRuns != 0 {
			t.Fatalf("run %d: ports %v missed_runs %d", i, ports, got.MissedRuns)
		}
		us := unverifiedOf(ch, asm.FactPort, host)
		if len(us) != 3 {
			t.Fatalf("run %d: unverified %+v", i, us)
		}
		for _, u := range us {
			if u.Reason != asm.AbsenceReasonIncomplete || u.Outcome != asm.CoveragePartial {
				t.Errorf("run %d: port %d reason %s outcome %s", i, u.Port, u.Reason, u.Outcome)
			}
		}
	}

	healthy := startASMUpstream(t, &asmUpstream{answer: map[int]string{0: asmSOCKSRefused, 22: asmSOCKSOpen, 80: asmSOCKSOpen, 443: asmSOCKSOpen}})
	a.s.asmRT().dial = healthy.dialer(t, "scan:s3cret")
	a.s.asmRT().connectTimeout = 10 * time.Second
	ctx, run := a.asmFixture.run()
	cov.mark(run)
	a.mustOK(ctx, "asm_record_asset", `{"host":"`+host+`"}`)
	pass(ctx, run, nil)
	ch, _ := a.changesOf(run)
	if n := len(ch.ClosedPorts) + len(ch.OpenedPorts) + len(unverifiedOf(ch, asm.FactPort, host)); n != 0 {
		t.Fatalf("working upstream: %+v", ch)
	}
	if got := a.openPorts(host); !slices.Equal(got, []int{22, 80, 443}) {
		t.Fatalf("working upstream: ports %v", got)
	}
}
