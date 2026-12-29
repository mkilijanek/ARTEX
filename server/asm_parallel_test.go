package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Parallel asm_port_scan calls across hosts (#337, slice S3 of #330). Synthetic names under asm-par.example.test that
// resolve into 203.0.113.0/24 only.

const asmParDomain = "asm-par.example.test"

const asmParScope = `{"seed_domains":["` + asmParDomain + `"],"owned_cidrs":["203.0.113.0/24"]}`

func asmParHost(i int) string { return fmt.Sprintf("h%d.%s", i, asmParDomain) }

// AC1: in the tool list a restricted ASM session is built with (after the panic guard and the capability profile),
// asm_port_scan is the one tool Norma may run concurrently.
func TestASMToolConcurrencyFlags(t *testing.T) {
	s := &Server{}
	s.registerASMProfile()
	tools, err := agent.RestrictedSessionTools(db.ASMAgentKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != len(asmToolNames) {
		t.Fatalf("%d tools, want %d", len(tools), len(asmToolNames))
	}
	seen := map[string]bool{}
	for _, tl := range tools {
		seen[tl.Name()] = true
		want := tl.Name() == "asm_port_scan"
		if got := tl.IsConcurrencySafe([]byte(`{"host":"h1.` + asmParDomain + `"}`)); got != want {
			t.Errorf("%s: IsConcurrencySafe %v, want %v", tl.Name(), got, want)
		}
	}
	for _, n := range asmToolNames {
		if !seen[n] {
			t.Errorf("%s is missing from the session's tools", n)
		}
	}
}

func TestASMParallelScansCap(t *testing.T) {
	l := func(perHost, global float64) asm.Limits { return asm.Limits{RPSPerHost: perHost, RPSGlobal: global} }
	cases := []struct {
		env  string
		lim  asm.Limits
		want int
	}{
		{"", l(2, 20), 10},  // the defaults
		{"", l(2, 6), 3},    // floor(6/2)
		{"", l(3, 10), 3},   // floor(3.33)
		{"", l(10, 10), 1},  // one host fills the global bucket
		{"", l(1, 100), 10}, // clamped to 10
		{"", l(0, 20), 1},   // invalid limits: serial
		{"1", l(2, 20), 1},  // the kill switch
		{"4", l(2, 20), 4},
		{" 7 ", l(2, 20), 7},
		{"0", l(2, 20), 1},    // clamped up: serial
		{"-3", l(2, 20), 1},   // clamped up: serial
		{"50", l(2, 6), 10},   // clamped down
		{"abc", l(2, 6), 3},   // not a number: the computed value
		{"2.5", l(2, 20), 10}, // not a whole number: the computed value
	}
	for _, c := range cases {
		if got := asmParseParallelScans(c.env, c.lim); got != c.want {
			t.Errorf("env %q limits %v/%v: %d, want %d", c.env, c.lim.RPSPerHost, c.lim.RPSGlobal, got, c.want)
		}
	}
}

// asmParDial is a dialer that holds every attempt for hold (real time) and then refuses it (a closed port: never a
// timeout, so the filtered-host stop cannot change the counts). It records, per checked IP, the dials in flight and the
// fake-clock time of each dial, the highest number of distinct IPs with a dial in flight, and the highest number of
// places of the run's scan slot taken at any dial.
type asmParDial struct {
	hold  time.Duration
	clock *asmFakeClock
	slot  func() int // places of the run's scan slot taken now

	mu          sync.Mutex
	inflight    map[string]int
	maxPerIP    map[string]int
	maxDistinct int
	maxSlot     int
	times       map[string][]time.Time
	all         []time.Time
	// round, when set (gate), holds every dial until the test releases the round (rounds): the dials end in rounds the
	// test controls, not after hold, so what runs at once does not depend on the host's load (#732).
	round    *asmParRound
	released map[string]int // per checked IP, the dials that ended because their round was released
}

// asmParRound is one round of a gated asmParDial: the dials waiting in it, per checked IP, until release is closed.
type asmParRound struct {
	release chan struct{}
	ips     map[string]int
}

func newASMParRound() *asmParRound {
	return &asmParRound{release: make(chan struct{}), ips: map[string]int{}}
}

func newASMParDialer(hold time.Duration, clock *asmFakeClock, slot func() int) *asmParDial {
	return &asmParDial{hold: hold, clock: clock, slot: slot, inflight: map[string]int{}, maxPerIP: map[string]int{}, times: map[string][]time.Time{}}
}

func (d *asmParDial) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	ip, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	now := d.clock.Now()
	d.mu.Lock()
	d.inflight[ip]++
	d.maxPerIP[ip] = max(d.maxPerIP[ip], d.inflight[ip])
	d.maxDistinct = max(d.maxDistinct, len(d.inflight))
	if d.slot != nil {
		d.maxSlot = max(d.maxSlot, d.slot())
	}
	d.times[ip] = append(d.times[ip], now)
	d.all = append(d.all, now)
	r := d.round
	if r != nil {
		r.ips[ip]++
	}
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		if d.inflight[ip]--; d.inflight[ip] == 0 {
			delete(d.inflight, ip)
		}
		d.mu.Unlock()
	}()
	if r != nil {
		select {
		case <-r.release:
			d.mu.Lock()
			d.released[ip]++
			d.mu.Unlock()
		case <-ctx.Done():
			d.mu.Lock()
			if r.ips[ip]--; r.ips[ip] == 0 {
				delete(r.ips, ip)
			}
			d.mu.Unlock()
			return nil, &net.OpError{Op: "dial", Net: network, Err: ctx.Err()}
		}
		return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	}
	select {
	case <-time.After(d.hold):
	case <-ctx.Done():
		return nil, &net.OpError{Op: "dial", Net: network, Err: ctx.Err()}
	}
	return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
}

// gate makes every later dial wait in a round until rounds releases it.
func (d *asmParDial) gate() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.round, d.released = newASMParRound(), map[string]int{}
}

// ungate releases the dials waiting now and lets every later dial run on its hold. It may be called more than once.
func (d *asmParDial) ungate() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.round != nil {
		close(d.round.release)
		d.round = nil
	}
}

// asmParRoundWait bounds the wait for one round of a gated dialer. A round needs only the scans to reach their next
// dial, which takes milliseconds; a round that does not fill in this time is the failure it reports, not load.
const asmParRoundWait = 30 * time.Second

// rounds drives a gated dialer until every address of ips has had ports dials released, then ungates it. Each round
// is released only when the dials waiting in it come from min(parallel, unfinished) distinct addresses, unfinished
// being the addresses with fewer than ports dials released: whenever hosts are left to scan, as many of them as the
// scan slot allows have a dial in flight at once, from the first round to the last. A scan that runs serially, or
// that runs in parallel only for a while, leaves a round short of addresses: rounds then fails after asmParRoundWait
// with the round, the addresses waiting in it and the dials released so far. It returns the rounds released.
func (d *asmParDial) rounds(ips []string, ports, parallel int) (int, error) {
	defer d.ungate()
	n := 0
	for {
		end := time.Now().Add(asmParRoundWait)
		for {
			d.mu.Lock()
			if d.round == nil {
				d.mu.Unlock()
				return n, errors.New("the dialer was ungated before every scan ended")
			}
			unfinished := 0
			for _, ip := range ips {
				if d.released[ip] < ports {
					unfinished++
				}
			}
			if unfinished == 0 {
				d.mu.Unlock()
				return n, nil
			}
			want, waiting := min(parallel, unfinished), maps.Clone(d.round.ips)
			if len(waiting) >= want {
				old := d.round
				d.round = newASMParRound()
				close(old.release)
				d.mu.Unlock()
				n++
				break
			}
			released := maps.Clone(d.released)
			d.mu.Unlock()
			if time.Now().After(end) {
				return n, fmt.Errorf("round %d: the dials waiting at once came from %d distinct addresses %v, want %d (%d of %d hosts have not had their %d ports dialled; dials released per address: %v)",
					n+1, len(waiting), waiting, want, unfinished, len(ips), ports, released)
			}
			time.Sleep(time.Millisecond)
		}
	}
}

func (d *asmParDial) stats() (maxDistinct, maxSlot int, maxPerIP map[string]int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.maxDistinct, d.maxSlot, maps.Clone(d.maxPerIP)
}

// asmRateOK reports whether the dial times ts keep a token bucket of rate per second (burst ceil(rate)): in every
// window [ts[i], ts[j]], at most burst + rate * (ts[j]-ts[i]) dials, plus slack. The dial time is read after the rate
// wait, and the fake clock moves with every waiter's sleep, so a dial can be stamped later than its token: slack is the
// number of connections that can hold a token without having dialled yet (max_conns_per_host per host).
func asmRateOK(ts []time.Time, rate float64, slack int) (bool, string) {
	ts = slices.Clone(ts)
	slices.SortFunc(ts, func(a, b time.Time) int { return a.Compare(b) })
	burst := math.Max(1, math.Ceil(rate))
	for i := range ts {
		for j := i; j < len(ts); j++ {
			n := float64(j - i + 1)
			if limit := burst + rate*ts[j].Sub(ts[i]).Seconds() + float64(slack); n > limit+1e-9 {
				return false, fmt.Sprintf("%v dials in %s at %v/s (limit %v)", n, ts[j].Sub(ts[i]), rate, limit)
			}
		}
	}
	return true, ""
}

// newASMParallel builds a run with n recorded hosts h1..hn of asm-par.example.test at 203.0.113.(10+i), unless ips
// names other addresses, and the hold dialer.
func newASMParallel(t *testing.T, limits string, n int, ips map[int]string, hold time.Duration) (*asmActive, *asmParDial) {
	t.Helper()
	a := newASMActiveScope(t, limits, asmParScope)
	t.Cleanup(func() { _, _ = a.s.m.pg.Exec(`DELETE FROM assets WHERE domain LIKE $1`, "%"+asmParDomain) })
	for i := 1; i <= n; i++ {
		ip := fmt.Sprintf("203.0.113.%d", 10+i)
		if v, ok := ips[i]; ok {
			ip = v
		}
		a.res.mu.Lock()
		a.res.names[asmParHost(i)] = []string{ip}
		a.res.mu.Unlock()
	}
	rt := a.s.asmRT()
	rt.connectTimeout = 5 * time.Second // the hold, not the connect timeout, ends a dial
	run := a.run
	d := newASMParDialer(hold, a.clock, func() int {
		rt.mu.Lock()
		defer rt.mu.Unlock()
		return len(rt.scanSlots[run])
	})
	for i := 1; i <= n; i++ {
		a.record(asmParHost(i))
	}
	rt.dial = d.dial
	return a, d
}

// scanAll starts one asm_port_scan per host at once and returns the wall time until the last one answered.
func (a *asmActive) scanAll(hosts ...string) (time.Duration, []map[string]any) {
	a.t.Helper()
	outs := make([]map[string]any, len(hosts))
	refs := make([]string, len(hosts))
	var wg sync.WaitGroup
	start := time.Now()
	for i, h := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			outs[i], refs[i] = a.call(a.ctx, "asm_port_scan", fmt.Sprintf(`{"host":%q}`, h))
		}()
	}
	wg.Wait()
	el := time.Since(start)
	for i, r := range refs {
		if r != "" {
			a.t.Fatalf("scan of %s refused: %s", hosts[i], r)
		}
		if outs[i]["complete"] != true {
			a.t.Fatalf("scan of %s: %v", hosts[i], outs[i])
		}
	}
	return el, outs
}

// Eight ports at two connections per host: four rounds of the hold per scan.
const asmParLimits = `{"user_agent":"` + asmActiveUA + `","top_ports":8,"max_conns_per_host":2,"rps_per_host":2,"rps_global":20}`

const asmParHold = 300 * time.Millisecond

// AC2: six scans of six hosts started at once run in parallel: no more than the cap hold a scan slot, and as long as
// hosts are left to scan, min(cap, hosts left) of them have a dial in flight at once, from the first dial to the last.
// With a cap below six (rps_global 6 / rps_per_host 2 = 3) exactly the cap scan at once, so the six scans run in two
// waves of three.
//
// The dials of the six scans are released in rounds by the test (asmParDial.rounds), not after a wall-clock hold
// compared with the wall time of one scan alone (#732): that ratio of two timings taken at different moments failed on
// loaded runners (3.10 against 3.0) although the scans ran in parallel. A round counts the scans with a dial in it,
// which load cannot change; scans that run serially, or in parallel only for a while, leave a round short and fail.
func TestASMPortScanRunsInParallelAcrossHosts(t *testing.T) {
	for _, c := range []struct {
		name   string
		limits string
		cap    int
	}{
		{"cap 10", asmParLimits, 10},
		{"cap 3", `{"user_agent":"` + asmActiveUA + `","top_ports":8,"max_conns_per_host":2,"rps_per_host":2,"rps_global":6}`, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, d := newASMParallel(t, c.limits, 7, nil, asmParHold)
			ctx := a.mustOK(a.ctx, "asm_get_context", `{}`)
			if got := ctx["limits"].(map[string]any)["parallel_scans"]; got != float64(c.cap) {
				t.Fatalf("parallel_scans %v, want %d", got, c.cap)
			}
			// One scan alone (h7), on the hold: a scan that runs by itself.
			a.scanAll(asmParHost(7))
			d.mu.Lock()
			d.maxDistinct, d.maxSlot = 0, 0
			d.mu.Unlock()
			hosts, ips := make([]string, 6), make([]string, 6)
			for i := range hosts {
				hosts[i], ips[i] = asmParHost(i+1), fmt.Sprintf("203.0.113.%d", 11+i)
			}
			// The rounds, not the connect timeout, end a dial: a dial may wait for the other scans' next dial.
			a.s.asmRT().connectTimeout = 2 * asmParRoundWait
			d.gate()
			t.Cleanup(d.ungate)
			type roundsResult struct {
				n   int
				err error
			}
			done := make(chan roundsResult, 1)
			go func() {
				n, err := d.rounds(ips, 8, c.cap)
				done <- roundsResult{n, err}
			}()
			_, outs := a.scanAll(hosts...)
			if r := <-done; r.err != nil {
				t.Fatalf("the six scans did not run in parallel: %v", r.err)
			} else {
				t.Logf("six scans: %d rounds of dials", r.n)
			}
			distinct, slot, perIP := d.stats()
			want := min(6, c.cap)
			if distinct < want || distinct > c.cap {
				t.Fatalf("at most %d distinct addresses had a dial in flight at once, want %d (cap %d)", distinct, want, c.cap)
			}
			if slot > c.cap || slot < want {
				t.Fatalf("%d scans held the scan slot at once, want %d..%d", slot, want, c.cap)
			}
			for ip, n := range perIP {
				if n > 2 {
					t.Fatalf("%d dials in flight to %s, max_conns_per_host is 2", n, ip)
				}
			}
			for i, o := range outs {
				if o["scanned"] != float64(8) || o["host"] != hosts[i] {
					t.Fatalf("scan %d: %v", i, o)
				}
			}
			cnt := a.counters()
			if cnt["active_probes"] != 7 || cnt["tool_calls"] != 7+7+1 || cnt["interrupted"] != 0 { // 7 records, 7 scans, get_context
				t.Fatalf("counters: %v", cnt)
			}
			if n := len(a.scanLines()); n != 7 {
				t.Fatalf("%d scan lines, want 7", n)
			}
		})
	}
}

// AC2 kill switch: ARTEX_ASM_PARALLEL_SCANS=1 scans one host at a time.
func TestASMPortScanParallelKillSwitch(t *testing.T) {
	t.Setenv("ARTEX_ASM_PARALLEL_SCANS", "1") // before the run's first scan or asm_get_context makes its slot
	a, d := newASMParallel(t, asmParLimits, 4, nil, 50*time.Millisecond)
	ctx := a.mustOK(a.ctx, "asm_get_context", `{}`)
	if got := ctx["limits"].(map[string]any)["parallel_scans"]; got != float64(1) {
		t.Fatalf("parallel_scans %v, want 1", got)
	}
	a.scanAll(asmParHost(1), asmParHost(2), asmParHost(3), asmParHost(4))
	distinct, slot, _ := d.stats()
	if distinct != 1 || slot != 1 {
		t.Fatalf("kill switch: %d addresses in flight at once, %d scans in the slot; want 1 and 1", distinct, slot)
	}
	if c := a.counters(); c["active_probes"] != 4 || c["interrupted"] != 0 {
		t.Fatalf("counters: %v", c)
	}
}

// AC3: two recorded names of one address scanned at once share its limits: never more than max_conns_per_host dials in
// flight to it, and its dials keep rps_per_host (fake clock). All the scans together keep rps_global.
func TestASMPortScanParallelKeepsPerHostLimits(t *testing.T) {
	t.Setenv("ARTEX_ASM_PARALLEL_SCANS", "4") // every scan at once, so rps_global is what binds
	const shared = "203.0.113.21"
	limits := `{"user_agent":"` + asmActiveUA + `","top_ports":8,"max_conns_per_host":2,"rps_per_host":2,"rps_global":4}`
	a, d := newASMParallel(t, limits, 4, map[int]string{1: shared, 2: shared, 3: "203.0.113.22", 4: "203.0.113.23"}, 30*time.Millisecond)
	a.scanAll(asmParHost(1), asmParHost(2), asmParHost(3), asmParHost(4))
	_, slot, perIP := d.stats()
	if slot < 2 {
		t.Fatalf("the scans did not overlap: %d in the slot at most", slot)
	}
	if perIP[shared] > 2 {
		t.Fatalf("%d dials in flight to %s, max_conns_per_host is 2", perIP[shared], shared)
	}
	d.mu.Lock()
	times := maps.Clone(d.times) // the slices are not appended to any more
	all := slices.Clone(d.all)
	d.mu.Unlock()
	if len(times[shared]) != 16 || len(all) != 32 {
		t.Fatalf("%d dials to %s and %d in all, want 16 and 32", len(times[shared]), shared, len(all))
	}
	for ip, ts := range times {
		if ok, why := asmRateOK(ts, 2, 2); !ok {
			t.Fatalf("rps_per_host of %s: %s", ip, why)
		}
	}
	if ok, why := asmRateOK(all, 4, 2*3); !ok { // three addresses with two connections each
		t.Fatalf("rps_global: %s", why)
	}
	// The two names have one bucket: sixteen dials at 2/s need at least (16-2-2)/2 = 6 s of the fake clock.
	ts := slices.Clone(times[shared])
	slices.SortFunc(ts, func(a, b time.Time) int { return a.Compare(b) })
	if el := ts[len(ts)-1].Sub(ts[0]); el < 6*time.Second {
		t.Fatalf("sixteen dials to %s within %s: the two names do not share the per-host rate", shared, el)
	}
}

// The window closes mid-batch: two scans dial, three wait on the scan slot, and one more call is queued in the harness.
// Every call is counted exactly once: five interrupted with their host (the three that never got the slot too), one not
// started, and no more than two addresses were ever dialled at once.
func TestASMPortScanParallelWindowCloseCountsEveryCallOnce(t *testing.T) {
	f := newRunFixture(t, func(in *db.ASMScheduleInput) {
		in.Scope = []byte(asmParScope)
		in.Limits = []byte(`{"user_agent":"` + asmActiveUA + `","top_ports":8,"max_conns_per_host":2,"rps_per_host":2,"rps_global":4}`) // cap 2
	})
	f.modelOnly() // the subject is the model's own calls at the window's end
	t.Cleanup(func() { _, _ = f.s.m.pg.Exec(`DELETE FROM assets WHERE domain LIKE $1`, "%"+asmParDomain) })
	f.shortWindow(3 * time.Second)
	const scans = 5
	for i := 1; i <= scans; i++ {
		f.res.mu.Lock()
		f.res.names[asmParHost(i)] = []string{fmt.Sprintf("203.0.113.%d", 10+i)}
		f.res.mu.Unlock()
	}
	var (
		mu       sync.Mutex
		inflight = map[string]int{}
		maxIPs   int
		dialled  = map[string]bool{}
	)
	f.s.asmRT().dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
		ip, _, _ := net.SplitHostPort(addr)
		mu.Lock()
		inflight[ip]++
		dialled[ip] = true
		maxIPs = max(maxIPs, len(inflight))
		mu.Unlock()
		<-ctx.Done() // in flight until the run's deadline
		mu.Lock()
		if inflight[ip]--; inflight[ip] == 0 {
			delete(inflight, ip)
		}
		mu.Unlock()
		return nil, ctx.Err()
	}
	f.driveEmit(func(ctx context.Context, c *db.Conversation, emit func(db.Activity)) error {
		for i := 1; i <= scans; i++ {
			if text, isErr := f.toolID(ctx, fmt.Sprintf("toolu_rec%d", i), "asm_record_asset", fmt.Sprintf(`{"host":%q}`, asmParHost(i))); isErr {
				return errors.New(text)
			}
		}
		for i := 1; i <= scans; i++ {
			emit(asmToolUse(fmt.Sprintf("toolu_s%d", i), "asm_port_scan", fmt.Sprintf(`{"host":%q}`, asmParHost(i))))
		}
		emit(asmToolUse("toolu_q", "asm_port_scan", fmt.Sprintf(`{"host":%q}`, asmParHost(1))))
		var wg sync.WaitGroup
		for i := 1; i <= scans; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				id := fmt.Sprintf("toolu_s%d", i)
				text, isErr := f.toolID(ctx, id, "asm_port_scan", fmt.Sprintf(`{"host":%q}`, asmParHost(i)))
				emit(asmToolResult(id, "asm_port_scan", isErr, text))
			}()
		}
		led := f.ledgerFor(ctx, c)
		if led == nil || !asmWaitFor(2*time.Second, func() bool { n, _ := led.state(); return n == scans }) {
			return errors.New("the scans did not all enter before the deadline")
		}
		<-ctx.Done()
		wg.Wait()
		emit(asmToolResult("toolu_q", "asm_port_scan", true, "tool execution interrupted"))
		return ctx.Err()
	})
	run := f.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunPartial || run.StopReason != "window_closed" {
		t.Fatalf("run: %s %s", run.Status, run.StopReason)
	}
	run = f.reload(run)
	got := f.artifact(run, "actions.log")
	if n := asmLines(got, "tool=asm_port_scan interrupted WINDOW_CLOSED host=h"); n != scans {
		t.Errorf("%d interrupted scans with their host, want %d:\n%s", n, scans, got)
	}
	if n := asmLines(got, "tool=asm_port_scan interrupted WINDOW_CLOSED not_started"); n != 1 {
		t.Errorf("%d not-started scans, want 1:\n%s", n, got)
	}
	if n := asmLines(got, "tool=asm_port_scan"); n != scans+1 {
		t.Errorf("%d asm_port_scan lines, want one per call (%d):\n%s", n, scans+1, got)
	}
	c := parseASMCounters(run.Counters)
	if c["interrupted"] != scans+1 || c["interrupted_not_started"] != 1 || int(c["interrupted"]) != asmLines(got, " interrupted ") {
		t.Errorf("counters %v", c)
	}
	if c["tool_calls"] != 2*scans { // five records and five scans; the queued call never started
		t.Errorf("tool_calls %d", c["tool_calls"])
	}
	if c["active_probes"] != 2 { // only the two scans that held the slot probed
		t.Errorf("active_probes %d", c["active_probes"])
	}
	mu.Lock()
	defer mu.Unlock()
	if maxIPs != 2 || len(dialled) != 2 {
		t.Errorf("%d addresses in flight at once, %d dialled: want 2 and 2 (the cap)", maxIPs, len(dialled))
	}
}
