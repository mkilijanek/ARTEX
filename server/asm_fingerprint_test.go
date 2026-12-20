package server

// Tests of the deterministic fingerprint executor (asm_fingerprint.go, #391 [ASM-CORE-F2]). They drive
// asmRunFingerprint on the active fixture (asm_active_test.go): www.asm-t.example is 203.0.113.10 with ssh on 22, http
// on 80 and TLS on 443, served by local listeners through the recording dialer; cdn.asm-t.example is outside the owned
// CIDR; no LLM is involved. Synthetic data only.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

const fpOnePathScope = `{"seed_domains":["asm-t.example"],"owned_cidrs":["203.0.113.0/24"],"owned_asns":["AS64500"],"exclusions":{"domains":["secret.asm-t.example"],"ips":["203.0.113.99"]},"sensitive_paths":["/.env"],"custom_ports":[2222]}`

// fpFixture is an active fixture with www recorded (by the model's tool, as discovery would) and the session of its run.
func fpFixture(t *testing.T, scope string) (*asmActive, *asmSession) {
	t.Helper()
	a := newASMActiveScope(t, "", scope)
	a.record("www.asm-t.example")
	return a, fpSession(t, a)
}

func fpSession(t *testing.T, a *asmActive) *asmSession {
	t.Helper()
	ses, err := a.s.asmSessionForRun(a.ctx, a.reload(&db.ASMRun{ID: a.run}))
	if err != nil {
		t.Fatal(err)
	}
	return ses
}

// fpEP is the endpoint key the tools give (host www, address 203.0.113.10) to port with scheme.
func fpEP(a *asmActive, port int, scheme string) string {
	return asmEndpointTarget(a.sched.ID, "www.asm-t.example", netip.MustParseAddr("203.0.113.10"), port, scheme)
}

// fpItemKey is the EndpointKey of the executor's item of port with scheme (virtual host www).
func fpItemKey(t *testing.T, a *asmActive, port int, scheme string) string {
	t.Helper()
	ak, err := asm.AssetKey(a.sched.ID, "www.asm-t.example")
	if err != nil {
		t.Fatal(err)
	}
	k, err := asm.EndpointKey(asm.EndpointIdentity{ScheduleID: a.sched.ID, AssetKey: ak, IP: netip.MustParseAddr("203.0.113.10"),
		Port: port, Transport: "tcp", Scheme: scheme, VHost: "www.asm-t.example"})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// fpItems is the run's endpoint items by "port/scheme".
func fpItems(t *testing.T, a *asmActive) map[string]asm.DurableWorkItem {
	t.Helper()
	items, _, err := a.s.m.pg.ASMRunWork(context.Background(), a.run)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]asm.DurableWorkItem{}
	for _, w := range items {
		if w.Item.Kind == asm.WorkEndpointProbe {
			out[fmt.Sprintf("%d/%s", w.Item.Endpoint.Port, w.Item.Endpoint.Scheme)] = w
		}
	}
	return out
}

func fpSummary(t *testing.T, a *asmActive) []string {
	t.Helper()
	var out []string
	for k, w := range fpItems(t, a) {
		out = append(out, fmt.Sprintf("%s %s %s/%s attempts=%d", k, w.State, w.Outcome, w.Detail, w.Attempts))
	}
	slices.Sort(out)
	return out
}

// fpCov is the stored coverage of the run as "check target outcome/detail attempts=n" lines, the endpoint keys named.
func fpCov(t *testing.T, a *asmActive) []string {
	t.Helper()
	names := map[string]string{}
	for _, p := range []int{22, 80, 443, 21, 25, 2222} {
		for _, sc := range []string{"", "http", "https"} {
			names[fpEP(a, p, sc)] = fmt.Sprintf("ep:%d/%s", p, sc)
			names[fpItemKey(t, a, p, sc)] = fmt.Sprintf("item:%d/%s", p, sc)
		}
	}
	var out []string
	for _, e := range a.coverage(a.run).Entries {
		tg := e.Target
		if n, ok := names[tg]; ok {
			tg = n
		}
		out = append(out, fmt.Sprintf("%s %s %s attempts=%d", e.Check, tg, asmCovStr(e), len(e.Attempts)))
	}
	slices.Sort(out)
	return out
}

func fpCovEntry(t *testing.T, a *asmActive, check, target string) asm.CoverageEntry {
	t.Helper()
	return a.covEntry(a.run, check, target)
}

// The full plan of www, with the LLM disabled and with the token budget spent: one port scan, a service step per open
// port, the scheme from the probe's evidence only (TLS on 443, an HTTP answer on 80, a banner on 22), then tls, http
// and the path step of each schemed endpoint; accounting and coverage match the steps.
func TestASMFingerprintRunsThePlanWithoutTheLLM(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  func() context.Context
	}{
		{"llm_disabled", context.Background},
		{"token_budget_spent", func() context.Context {
			ctx, cancel := context.WithCancelCause(context.Background())
			cancel(errASMTokenBudget)
			return ctx
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, ses := fpFixture(t, fpOnePathScope)
			before := a.counters()["tool_calls"]
			if err := a.s.asmRunFingerprint(tc.ctx(), ses); err != nil {
				t.Fatal(err)
			}
			got := fpSummary(t, a)
			want := []string{
				"22/ done ok/ attempts=1", "443/ done ok/ attempts=1", "443/https done ok/ attempts=1",
				"80/ done ok/ attempts=1", "80/http done ok/ attempts=1",
			}
			if !slices.Equal(got, want) {
				t.Fatalf("items %v, want %v", got, want)
			}
			// 1 scan + 3 service + tls/http/path on 443 + http/path on 80, then the declared-metadata fetches (#463) of
			// the approved paths from the two HTTP(S) origins the plan observed.
			docs := a.counters()["api_doc_fetches"]
			if n := a.counters()["tool_calls"] - before; n != 9+docs || docs != 8 {
				t.Fatalf("tool calls %d, want 9 plan calls + 8 document fetches: %v", n, a.counters())
			}
			if e := fpCovEntry(t, a, asm.CheckPortScan, "www.asm-t.example"); e.Outcome != asm.CoverageOK {
				t.Fatalf("port scan %+v", e)
			}
			for _, p := range []int{22, 80, 443} {
				w := fpItems(t, a)[fmt.Sprintf("%d/", p)]
				e := fpCovEntry(t, a, asm.CheckService, fpEP(a, p, ""))
				if e.Outcome != asm.CoverageOK || e.Evidence != w.Evidence || len(e.Attempts) != 1 {
					t.Fatalf("service %d: %+v item %+v", p, e, w)
				}
			}
			if e := fpCovEntry(t, a, asm.CheckTLS, fpEP(a, 443, "")); e.Outcome != asm.CoverageOK {
				t.Fatalf("tls %+v", e)
			}
			for _, sc := range []struct {
				port   int
				scheme string
			}{{80, "http"}, {443, "https"}} {
				h := fpCovEntry(t, a, asm.CheckHTTP, fpEP(a, sc.port, sc.scheme))
				p := fpCovEntry(t, a, asm.CheckPath, fpEP(a, sc.port, sc.scheme))
				if h.Outcome != asm.CoverageOK || p.Outcome != asm.CoverageOK || !strings.HasSuffix(p.Evidence, "-s2") && sc.port == 443 {
					t.Fatalf("%d: http %+v path %+v", sc.port, h, p)
				}
			}
			// No TLS step on the plain HTTP endpoint and nothing for the scheme of a port that never proved one.
			for _, e := range a.coverage(a.run).Entries {
				if e.Check == asm.CheckTLS && e.Target != fpEP(a, 443, "") || e.Target == fpEP(a, 22, "http") || e.Target == fpEP(a, 22, "https") {
					t.Fatalf("unexpected entry %+v", e)
				}
			}
		})
	}
}

// The same fixture twice gives the same items, outcomes and coverage.
func TestASMFingerprintIsDeterministic(t *testing.T) {
	a, ses := fpFixture(t, fpOnePathScope)
	if err := a.s.asmRunFingerprint(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	items1, cov1, inv1 := fpSummary(t, a), fpCov(t, a), fpInventory(t, a)
	if _, err := a.s.m.pg.FailASMRun(context.Background(), a.run, "test"); err != nil { // one active run per schedule
		t.Fatal(err)
	}
	a.ctx, a.run = func() (context.Context, int64) { ctx, run := a.asmFixture.run(); return ctx, run.ID }()
	a.record("www.asm-t.example")
	if err := a.s.asmRunFingerprint(context.Background(), fpSession(t, a)); err != nil {
		t.Fatal(err)
	}
	items2, cov2, inv2 := fpSummary(t, a), fpCov(t, a), fpInventory(t, a)
	if !slices.Equal(items1, items2) || !slices.Equal(cov1, cov2) || !slices.Equal(inv1, inv2) {
		t.Fatalf("runs differ:\n%v\n%v\n%v\n%v\n%v\n%v", items1, items2, cov1, cov2, inv1, inv2)
	}
	if len(inv1) != 1 || !strings.Contains(inv1[0], "22/tcp/ssh") || !strings.Contains(inv1[0], "443/tcp/") {
		t.Fatalf("inventory %v", inv1)
	}
}

// fpInventory is the run's recorded assets with their ports and services (assets.json).
func fpInventory(t *testing.T, a *asmActive) []string {
	t.Helper()
	snap, err := asm.ParseSnapshot([]byte(a.assets()), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, as := range snap.Assets {
		var ps []string
		for _, p := range as.Ports {
			ps = append(ps, fmt.Sprintf("%d/%s/%s/%s", p.Port, p.Proto, p.Service, p.Version))
		}
		out = append(out, fmt.Sprintf("%s %s %v %v", as.Host, as.Ownership, as.IPs, ps))
	}
	slices.Sort(out)
	return out
}

// fpDialHook wraps the fixture's dialer: hook runs before each dial with the number of earlier dials to the address.
func fpDialHook(a *asmActive, hook func(ctx context.Context, addr string, n int) error) {
	var mu sync.Mutex
	seen := map[string]int{}
	a.s.asmRT().dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		n := seen[addr]
		seen[addr]++
		mu.Unlock()
		if err := hook(ctx, addr, n); err != nil {
			return nil, err
		}
		return a.nf.dial(ctx, network, addr)
	}
}

// The window closes during a step: that step is interrupted, the endpoint's remaining steps are not_run WINDOW_CLOSED
// without a call, and nothing is dialled after the window.
func TestASMFingerprintWindowCloseMidPlan(t *testing.T) {
	a, ses := fpFixture(t, fpOnePathScope)
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	var after atomic.Int64
	var shut atomic.Bool
	// Port 80 is dialled by the scan, its service step, then the http step of its schemed item: cut there.
	fpDialHook(a, func(dctx context.Context, addr string, n int) error {
		if shut.Load() {
			after.Add(1)
		}
		if addr == "203.0.113.10:80" && n == 2 {
			a.clock.set(a.window)
			shut.Store(true)
			cancel(context.DeadlineExceeded)
			<-dctx.Done()
			return dctx.Err()
		}
		return nil
	})
	if err := a.s.asmRunFingerprint(ctx, ses); err != nil {
		t.Fatal(err)
	}
	items := fpItems(t, a)
	if w := items["80/http"]; w.State != asm.WorkPlanned || w.Outcome != asm.CoverageInterrupted || w.Detail != asm.ReasonWindowClosed {
		t.Fatalf("cut item %+v", w)
	}
	if e := fpCovEntry(t, a, asm.CheckHTTP, fpEP(a, 80, "http")); e.Outcome != asm.CoverageInterrupted || e.Detail != asm.ReasonWindowClosed {
		t.Fatalf("http coverage %+v", e)
	}
	if e := fpCovEntry(t, a, asm.CheckPath, fpEP(a, 80, "http")); e.Outcome != asm.CoverageNotRun || e.Detail != asm.ReasonWindowClosed {
		t.Fatalf("path coverage %+v", e)
	}
	if n := after.Load(); n != 0 {
		t.Fatalf("%d dials after the window", n)
	}
}

// The breaker stops the host (three 5xx on the sensitive paths): the step refused HOST_STOPPED and every remaining step
// of the host's endpoints is budget_exhausted HOST_STOPPED, without a call.
func TestASMFingerprintBreakerStoppedHost(t *testing.T) {
	a, ses := fpFixture(t, asmActiveScope) // paths /.env, /boom, /boom2, /boom3, /slow
	if err := a.s.asmRunFingerprint(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	stopped := 0
	for _, e := range a.coverage(a.run).Entries {
		if e.Outcome == asm.CoverageBudgetExhausted && e.Detail == asm.ReasonHostStopped {
			stopped++
		}
	}
	if stopped == 0 {
		t.Fatalf("no step was stopped: %v", fpCov(t, a))
	}
	// The endpoint probed after the stop (port 80, after 443 in the claim order) makes at most the one refused call.
	h := fpCovEntry(t, a, asm.CheckHTTP, fpEP(a, 80, "http"))
	p := fpCovEntry(t, a, asm.CheckPath, fpEP(a, 80, "http"))
	if h.Outcome != asm.CoverageBudgetExhausted || p.Outcome != asm.CoverageBudgetExhausted || p.Detail != asm.ReasonHostStopped {
		t.Fatalf("after the stop: http %+v path %+v", h, p)
	}
	for _, d := range a.nf.addrs() {
		if d == "203.0.113.10:80" {
			continue
		}
		if !strings.HasPrefix(d, "203.0.113.10:") {
			t.Fatalf("dialled %s", d)
		}
	}
	// The stopped host's items are closed, not retried: a second pass makes no call at all.
	if w := fpItems(t, a)["80/http"]; w.State != asm.WorkSkipped || w.Outcome != asm.CoverageNotRun || w.Detail != asm.ReasonHostStopped || w.Attempts != 1 {
		t.Fatalf("item after the stop %+v", w)
	}
	c1, dials := a.counters(), a.nf.count()
	if err := a.s.asmRunFingerprint(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	if c2 := a.counters(); c2["tool_calls"] != c1["tool_calls"] || c2["refusals"] != c1["refusals"] || a.nf.count() != dials {
		t.Fatalf("calls after the stop: %v -> %v", c1, c2)
	}
}

// Out-of-scope and excluded endpoints are refused by the gate before any dial.
func TestASMFingerprintNeverProbesAnExcludedOrOutOfScopeAddress(t *testing.T) {
	a, ses := fpFixture(t, fpOnePathScope)
	rev, err := asmDiscoveryRevision(ses)
	if err != nil {
		t.Fatal(err)
	}
	ep := func(host, ip string, port int, scheme string) asm.WorkItem {
		ak, err := asm.AssetKey(a.sched.ID, host)
		if err != nil {
			t.Fatal(err)
		}
		ad := netip.MustParseAddr(ip)
		return asm.WorkItem{Kind: asm.WorkEndpointProbe, Depth: asmFPDepth, Endpoint: asm.EndpointIdentity{ScheduleID: a.sched.ID,
			AssetKey: ak, IP: ad, Port: port, Transport: "tcp", Scheme: scheme, VHost: host}}
	}
	bad := []asm.WorkItem{ep("www.asm-t.example", "203.0.113.99", 443, ""), ep("www.asm-t.example", "203.0.113.99", 443, "https"),
		ep("cdn.asm-t.example", "198.51.100.7", 80, ""), ep("cdn.asm-t.example", "198.51.100.7", 80, "http")}
	if _, err := a.s.m.pg.EnqueueASMWork(context.Background(), a.run, rev, 0, asm.DefaultWorkAttempts, bad); err != nil {
		t.Fatal(err)
	}
	if err := a.s.asmRunFingerprint(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	for _, d := range a.nf.addrs() {
		if strings.HasPrefix(d, "203.0.113.99:") || strings.HasPrefix(d, "198.51.100.") {
			t.Fatalf("dialled %s: %v", d, a.nf.addrs())
		}
	}
	if a.cdn.hits.Load() != 0 {
		t.Fatal("the out-of-scope server was reached")
	}
	items, _, err := a.s.m.pg.ASMRunWork(context.Background(), a.run)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, w := range items {
		if w.Item.Kind == asm.WorkEndpointProbe && !strings.HasPrefix(w.Item.Target, "203.0.113.10:") {
			n++
			if w.State != asm.WorkSkipped || w.Outcome != asm.CoverageOutOfScope {
				t.Fatalf("%s/%s: %+v", w.Item.Target, w.Item.Endpoint.Scheme, w)
			}
		}
	}
	if n != 4 {
		t.Fatalf("%d refused items, want 4", n)
	}
}

// A stop in the middle of a schemed endpoint's plan, then a restart: nothing finished is repeated (the scan, the
// service steps, the tls and http steps of the cut item), the cut item resumes at the step that was cut.
func TestASMFingerprintRestartDoesNotRepeatWork(t *testing.T) {
	a, ses := fpFixture(t, fpOnePathScope)
	ctx, cancel := context.WithCancelCause(context.Background())
	// Stop at the path step of 443's schemed item: its tls and http steps are finished by then.
	var cut atomic.Bool
	fpDialHook(a, func(dctx context.Context, addr string, _ int) error {
		if addr != "203.0.113.10:443" || cut.Load() {
			return nil
		}
		var done int
		for _, e := range a.coverage(a.run).Entries {
			if (e.Check == asm.CheckTLS && e.Target == fpEP(a, 443, "") || e.Check == asm.CheckHTTP && e.Target == fpEP(a, 443, "https")) && e.Outcome == asm.CoverageOK {
				done++
			}
		}
		if done == 2 {
			cut.Store(true)
			cancel(errors.New("operator stop"))
			<-dctx.Done()
			return dctx.Err()
		}
		return nil
	})
	if err := a.s.asmRunFingerprint(ctx, ses); !errors.Is(err, context.Canceled) {
		t.Fatalf("stopped executor: %v", err)
	}
	if w := fpItems(t, a)["443/https"]; w.State != asm.WorkPlanned || w.Outcome != asm.CoverageInterrupted || w.Attempts != 1 {
		t.Fatalf("cut item %+v", w)
	}
	a.s.asmRT().dial = a.nf.dial
	if err := a.s.asmRunFingerprint(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	for k, w := range fpItems(t, a) {
		if w.State != asm.WorkDone {
			t.Fatalf("%s: %+v", k, w)
		}
	}
	if w := fpItems(t, a)["443/https"]; w.Attempts != 2 {
		t.Fatalf("resumed item %+v", w)
	}
	once := [][2]string{{asm.CheckPortScan, "www.asm-t.example"}, {asm.CheckTLS, fpEP(a, 443, "")},
		{asm.CheckService, fpEP(a, 22, "")}, {asm.CheckService, fpEP(a, 80, "")}, {asm.CheckService, fpEP(a, 443, "")}}
	for _, c := range once {
		if e := fpCovEntry(t, a, c[0], c[1]); len(e.Attempts) != 1 {
			t.Fatalf("%s repeated: %+v", c[0], e)
		}
	}
	if e := fpCovEntry(t, a, asm.CheckHTTP, fpEP(a, 443, "https")); e.Outcome != asm.CoverageOK || len(e.Attempts) != 1 {
		t.Fatalf("http of 443 repeated: %+v", e)
	}
	// The cut path step ran again (its entry keeps both attempts; the manifest's precedence keeps interrupted as the
	// entry's outcome, #376).
	if e := fpCovEntry(t, a, asm.CheckPath, fpEP(a, 443, "https")); len(e.Attempts) != 2 || e.Attempts[0].Outcome != asm.CoverageInterrupted || e.Attempts[1].Outcome != asm.CoverageOK {
		t.Fatalf("path of 443 %+v", e)
	}
	n21 := 0
	for _, d := range a.nf.addrs() {
		if d == "203.0.113.10:21" {
			n21++
		}
	}
	if n21 != 1 {
		t.Fatalf("the port scan ran %d times", n21)
	}
}

// Two executors of one run (the scan already done by the model): every endpoint item is claimed and executed once.
func TestASMFingerprintConcurrentExecutorsClaimEachItemOnce(t *testing.T) {
	a, ses := fpFixture(t, fpOnePathScope)
	a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	ses2 := fpSession(t, a)
	// The breaker measures latency on the fixture's shared fake clock, which the other executor's rate waits advance
	// while a request is in flight; that can read as a latency stop (HOST_STOPPED) that has nothing to do with claiming.
	// A one-hour baseline median for the target keeps the latency rule out of this claim-once test (#558).
	b := a.s.asmRT().breaker(ses)
	for range 3 {
		if info := b.Record("203.0.113.10", asm.Observation{Status: 200, Latency: time.Hour}); info != nil {
			t.Fatalf("seeding the breaker baseline stopped the host: %+v", info)
		}
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, s := range []*asmSession{ses, ses2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = a.s.asmRunFingerprint(context.Background(), s)
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	for k, w := range fpItems(t, a) {
		if w.State != asm.WorkDone || w.Attempts != 1 {
			t.Fatalf("%s: %+v", k, w)
		}
	}
	for _, p := range []int{22, 80, 443} {
		if e := fpCovEntry(t, a, asm.CheckService, fpEP(a, p, "")); len(e.Attempts) != 1 {
			t.Fatalf("service %d probed %d times", p, len(e.Attempts))
		}
	}
}

// The diff mapping (#381): a service the executor probed is qualified by its probe (a cleared service on 22 is
// accepted), a mapped port whose service step never ran stays unverified, and an unmapped port stays no_target.
func TestASMFingerprintEndpointTargetsQualifyServiceAbsences(t *testing.T) {
	a, ses := fpFixture(t, fpOnePathScope)
	if err := a.s.asmRunFingerprint(context.Background(), ses); err != nil {
		t.Fatal(err)
	}
	// An endpoint item planned but never run (8443).
	rev, err := asmDiscoveryRevision(ses)
	if err != nil {
		t.Fatal(err)
	}
	ak, _ := asm.AssetKey(a.sched.ID, "www.asm-t.example")
	never := asm.WorkItem{Kind: asm.WorkEndpointProbe, Depth: asmFPDepth, Endpoint: asm.EndpointIdentity{ScheduleID: a.sched.ID,
		AssetKey: ak, IP: netip.MustParseAddr("203.0.113.10"), Port: 8443, Transport: "tcp", VHost: "www.asm-t.example"}}
	if _, err := a.s.m.pg.EnqueueASMWork(context.Background(), a.run, rev, 0, asm.DefaultWorkAttempts, []asm.WorkItem{never}); err != nil {
		t.Fatal(err)
	}
	targets, err := a.s.asmEndpointTargets(context.Background(), a.run)
	if err != nil {
		t.Fatal(err)
	}
	if targets[asm.PortRef{Asset: "www.asm-t.example", Port: 22, Proto: "tcp"}] != fpEP(a, 22, "") || len(targets) != 4 {
		t.Fatalf("targets %v", targets)
	}
	m := a.coverage(a.run)
	port := func(p int, svc string) asm.Port { return asm.Port{Port: p, Proto: "tcp", Service: svc} }
	base := asm.Snapshot{Assets: []asm.Asset{{Host: "www.asm-t.example", Ownership: asm.OwnershipOwned,
		Ports: []asm.Port{port(22, "ssh"), port(8443, "https"), port(9000, "x")}}}}
	cur := asm.Snapshot{Assets: []asm.Asset{{Host: "www.asm-t.example", Ownership: asm.OwnershipOwned,
		Ports: []asm.Port{port(22, ""), port(8443, ""), port(9000, "")}}}}
	res := asm.Diff(base, cur, asm.DiffOptions{Complete: true, CoverageVersion: asm.DiffCoverageVersion, Coverage: &m, EndpointTargets: targets})
	reasons := map[int]string{}
	for _, u := range res.Unverified {
		if u.Kind == asm.FactService {
			reasons[u.Port] = u.Reason
		}
	}
	if _, ok := reasons[22]; ok || reasons[8443] == "" || reasons[8443] == asm.AbsenceReasonNoTarget || reasons[9000] != asm.AbsenceReasonNoTarget {
		t.Fatalf("service absences %v (all: %+v)", reasons, res.Unverified)
	}
}

// A host scan cut by a stop is scanned again once at the restart, and never again after its finished attempt (the
// entry's outcome stays interrupted by precedence, #376; a finished attempt is what counts).
func TestASMFingerprintCutScanIsRepeatedOnlyUntilFinished(t *testing.T) {
	a, ses := fpFixture(t, fpOnePathScope)
	ctx, cancel := context.WithCancelCause(context.Background())
	fpDialHook(a, func(dctx context.Context, addr string, n int) error {
		if addr == "203.0.113.10:21" && n == 0 {
			cancel(errors.New("operator stop"))
			<-dctx.Done()
			return dctx.Err()
		}
		return nil
	})
	if err := a.s.asmRunFingerprint(ctx, ses); !errors.Is(err, context.Canceled) {
		t.Fatalf("stopped executor: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := a.s.asmRunFingerprint(context.Background(), ses); err != nil {
			t.Fatal(err)
		}
	}
	n21 := 0
	for _, d := range a.nf.addrs() {
		if d == "203.0.113.10:21" {
			n21++
		}
	}
	e := fpCovEntry(t, a, asm.CheckPortScan, "www.asm-t.example")
	if n21 != 1 || len(e.Attempts) != 2 || e.Attempts[0].Outcome != asm.CoverageInterrupted {
		t.Fatalf("port 21 dialled %d times (the cut dial is refused before the fixture), scan %+v", n21, e)
	}
}

// The host scans the run's tool budget cuts are each recorded, not only the first.
func TestASMScanPlanRecordsEveryCutHost(t *testing.T) {
	var eps []asm.EndpointIdentity
	for i, h := range []string{"a.example.test", "b.example.test", "c.example.test"} {
		ak, err := asm.AssetKey(7, h)
		if err != nil {
			t.Fatal(err)
		}
		eps = append(eps, asm.EndpointIdentity{ScheduleID: 7, AssetKey: ak, IP: netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i)}), Port: 1, Transport: "tcp", VHost: h})
	}
	steps, cut := asmScanPlan(eps, asm.Limits{RunMaxToolCalls: 1})
	if len(steps) != 1 || len(cut) != 2 {
		t.Fatalf("steps %v cut %v", steps, cut)
	}
	for _, st := range append(steps, cut...) {
		if st.Kind != asm.ProbePortScan || st.Args["host"] == "" {
			t.Fatalf("step %+v", st)
		}
	}
	if steps, cut := asmScanPlan(eps, asm.Limits{RunMaxToolCalls: 10}); len(steps) != 3 || len(cut) != 0 {
		t.Fatalf("uncut plan %v %v", steps, cut)
	}
}
