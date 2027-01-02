package server

// Seed addresses of the scope (seed_ips): owned addresses no DNS name points at. Synthetic data only (asm-t.example,
// 203.0.113.0/24); every dial goes to a recorded fixture dialer.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

const (
	seedOpen   = "203.0.113.20" // answers on 22 and 80
	seedSilent = "203.0.113.21" // no open port
	seedScope  = `{"seed_domains":["asm-t.example"],"seed_ips":["203.0.113.20","203.0.113.21"],"owned_cidrs":["203.0.113.0/24"],"owned_asns":["AS64500"],"exclusions":{"domains":["secret.asm-t.example"],"ips":["203.0.113.99"]},"sensitive_paths":["/.env"]}`
)

// seedNoDNS fails when anything the run stored claims a DNS fact for a seed address.
func seedNoDNS(t *testing.T, f *asmFixture, runID int64) {
	t.Helper()
	for k := range f.covMap(runID) {
		if strings.HasPrefix(k, asm.CheckDNS+" 203.") {
			t.Errorf("DNS coverage for an address: %s", k)
		}
	}
	for _, o := range e2eObservations(f, runID) {
		if strings.Contains(o, " dns_a") && strings.Contains(o, " 203.0.113.2") {
			t.Errorf("DNS observation of an address: %s", o)
		}
	}
}

// Three runs of the production pipeline with the LLM disabled: a seed address is listed, scanned and probed; it is an
// asset from its first open port on, keeps its identity and its first_seen, and is never removed when it goes silent. A
// fourth run has another seed list.
func TestASMSeedIPsAreListedAndScannedAcrossRuns(t *testing.T) {
	f := newRunFixture(t, func(in *db.ASMScheduleInput) {
		in.Limits = json.RawMessage(`{"user_agent":"` + asmActiveUA + `","top_ports":5}`)
		in.Scope = json.RawMessage(seedScope)
	})
	f.look.ct = []string{"www.asm-t.example"}
	nf := &asmNetFix{routes: map[string]string{}}
	plain := httptest.NewServer(&asmWeb{clock: f.clock})
	t.Cleanup(plain.Close)
	ssh := asmBannerServer(t, "SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n")
	nf.route("203.0.113.10:80", plain)
	nf.route(seedOpen+":80", plain)
	nf.route(seedOpen+":22", ssh)
	rt := f.s.asmRT()
	rt.dial = nf.dial
	rt.bannerTimeout = 300 * time.Millisecond
	rt.connectTimeout = time.Second
	f.noLLM()

	run := func() *db.ASMRun {
		t.Helper()
		r := f.mustRun(ASMRunRequest{})
		if r.Status != db.ASMRunComplete || !r.Complete || r.StopReason != "" {
			t.Fatalf("run: %+v counters %s", r, r.Counters)
		}
		seedNoDNS(t, f, r.ID)
		work := f.workStates(r.ID)
		for _, ip := range []string{seedOpen, seedSilent} {
			if e := f.covEntry(r.ID, asm.CheckPortScan, ip); !asmStepFinished(e.Outcome) || len(e.Attempts) != 1 {
				t.Fatalf("port_scan of %s: %+v", ip, e)
			}
			if got := work["host_scan:"+ip]; !strings.HasPrefix(got, "done ") || !strings.HasSuffix(got, " attempts=1") {
				t.Fatalf("scan item of %s: %q in %v", ip, got, work)
			}
			if n := strings.Count(f.artifact(r, "actions.log"), "host="+ip+" source=discovery"); n != 1 {
				t.Fatalf("%s listed %d times:\n%s", ip, n, f.artifact(r, "actions.log"))
			}
		}
		if _, ok := f.assetOf(r, seedSilent); ok {
			t.Fatal("an address without an observation is an asset: a listing is not presence")
		}
		return r
	}

	first := run()
	a, ok := f.assetOf(first, seedOpen)
	if !ok || a.Ownership != asm.OwnershipOwned || a.ThirdParty || !slices.Equal(e2ePorts(f, first, seedOpen), []int{22, 80}) {
		t.Fatalf("seed address asset: %+v %v (hosts %v)", a, ok, e2eHosts(f, first))
	}
	ids := e2eIdentities(f)

	shut := func(addr string) { nf.mu.Lock(); delete(nf.routes, addr); nf.mu.Unlock() }
	shut(seedOpen + ":22")
	fewer := run()
	if ch, _ := f.changesOf(fewer); len(ch.ClosedPorts) != 1 || ch.ClosedPorts[0].Asset != seedOpen || ch.ClosedPorts[0].Port != 22 || len(ch.NewAssets) != 0 {
		t.Fatalf("changes of the run with one port closed: %+v", ch)
	}
	// Silent: only listed again, so its baseline entry is carried as it was (ADR 0022 C7), neither present nor missed.
	shut(seedOpen + ":80")
	silent := run()
	b, ok := f.assetOf(silent, seedOpen)
	if !ok || !b.FirstSeen.Equal(a.FirstSeen) || b.MissedRuns != 0 || !slices.Equal(e2ePorts(f, silent, seedOpen), []int{80}) {
		t.Fatalf("the silent seed address: %+v %v, want the baseline entry unchanged", b, ok)
	}
	if ch, _ := f.changesOf(silent); len(ch.NewAssets)+len(ch.RemovedAssets)+len(ch.PendingRemoval)+len(ch.ClosedPorts) != 0 {
		t.Fatalf("changes of the silent run: %+v", ch)
	}
	if got := e2eIdentities(f); !slices.Equal(got, ids) {
		t.Fatalf("identities changed across runs:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(ids, "\n"))
	}
	// Taken out of seed_ips: neither listed nor scanned, and its entry stays. Another address, which a name points at, is an
	// asset of its own next to the name.
	if _, err := f.s.m.pg.Exec(`UPDATE asm_schedules SET scope = jsonb_set(scope, '{seed_ips}', '["203.0.113.10"]') WHERE id = $1`, f.sched.ID); err != nil {
		t.Fatal(err)
	}
	www, _ := f.assetOf(silent, "www.asm-t.example")
	other := f.mustRun(ASMRunRequest{})
	if c, ok := f.assetOf(other, seedOpen); !ok || other.Status != db.ASMRunComplete || !c.FirstSeen.Equal(a.FirstSeen) || c.MissedRuns != 0 || f.covMap(other.ID)[asm.CheckPortScan+" "+seedOpen] != "" || strings.Contains(f.artifact(other, "actions.log"), seedOpen) {
		t.Fatalf("an address taken out of seed_ips: %+v %v, run %+v", c, ok, other)
	}
	named, ok := f.assetOf(other, "203.0.113.10")
	if w, _ := f.assetOf(other, "www.asm-t.example"); !ok || !slices.Equal(e2ePorts(f, other, "203.0.113.10"), []int{80}) || named.FirstSeen.Equal(www.FirstSeen) || !w.FirstSeen.Equal(www.FirstSeen) {
		t.Fatalf("a seed address with a name: %+v %v, the name %+v, before %+v", named, ok, w, www)
	}
	if ch, _ := f.changesOf(other); len(ch.NewAssets) != 1 || len(ch.RemovedAssets)+len(ch.PendingRemoval)+len(ch.ClosedPorts) != 0 {
		t.Fatalf("changes of the run with another seed list: %+v", ch)
	}
	seedNoDNS(t, f, other.ID)
	for _, d := range nf.addrs() {
		if !strings.HasPrefix(d, "203.0.113.10:") && !strings.HasPrefix(d, seedOpen+":") && !strings.HasPrefix(d, seedSilent+":") {
			t.Fatalf("out-of-scope dial %s (all: %v)", d, nf.addrs())
		}
	}
}

// A scan of a seed address cut by a stop is resumed in the same run: the address is not listed again and the finished scan
// is not repeated.
func TestASMSeedIPsResume(t *testing.T) {
	a := newASMActiveScope(t, "", strings.Replace(seedScope, `,"`+seedSilent+`"`, "", 1)) // one scan, so the cut one
	a.nf.route(seedOpen+":80", httptest.NewServer(a.web))
	ctx, cancel := context.WithCancelCause(context.Background())
	fpDialHook(a, func(dctx context.Context, addr string, n int) error {
		if ctx.Err() == nil {
			cancel(errors.New("operator stop"))
			<-dctx.Done()
			return dctx.Err()
		}
		return nil
	})
	if err := a.s.asmRunDiscovery(ctx, fpSession(t, a)); err != nil {
		t.Fatal(err)
	}
	if err := a.s.asmRunFingerprint(ctx, fpSession(t, a)); err == nil {
		t.Fatal("the stopped executor returned no error")
	}
	if e := a.covEntry(a.run, asm.CheckPortScan, seedOpen); e.Outcome != asm.CoverageInterrupted {
		t.Fatalf("the cut scan %+v", e)
	}
	for range 2 { // the second pass finds everything done
		if err := errors.Join(a.s.asmRunDiscovery(context.Background(), fpSession(t, a)), a.s.asmRunFingerprint(context.Background(), fpSession(t, a))); err != nil {
			t.Fatal(err)
		}
	}
	if got := a.workStates(a.run)["host_scan:"+seedOpen]; got != "done ok/ attempts=2" {
		t.Fatalf("the resumed scan %q", got)
	}
	if n := strings.Count(a.log(), "host="+seedOpen+" source=discovery"); n != 1 {
		t.Fatalf("listed %d times, want once:\n%s", n, a.log())
	}
	seedNoDNS(t, a.asmFixture, a.run)
}

// Without tool budget a seed address is not dialled and has an explicit outcome, never a finished one.
func TestASMSeedIPsWithoutBudget(t *testing.T) {
	a := newASMActiveScope(t, "", seedScope)
	if err := a.s.asmAddCounters(context.Background(), a.run, asmCounters{"tool_calls": asm.MaxToolCalls}); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(a.s.asmRunDiscovery(context.Background(), fpSession(t, a)), a.s.asmRunFingerprint(context.Background(), fpSession(t, a))); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{seedOpen, seedSilent} {
		if got := a.workStates(a.run)["dns_resolve:"+ip]; got != "skipped not_run/"+asmReasonBudget+" attempts=0" {
			t.Errorf("item of %s: %q", ip, got)
		}
		if got := a.covMap(a.run)[asm.CheckDNS+" "+ip]; got != "budget_exhausted/"+asmReasonBudget {
			t.Errorf("entry of %s: %q", ip, got)
		}
	}
	if a.nf.count() != 0 {
		t.Errorf("dialled %v", a.nf.addrs())
	}
}

// Only a seed address is in scope as a bare address: for the classifier of the queues (discovery, baseline, endpoint
// probes) and for the executor, which reads the scope again at each call. Any other one (owned, moved from seed_ips to
// the exclusions after the item was planned, excluded, foreign, private, link-local) is refused before the call.
func TestASMSeedIPsAreTheOnlyAddressesInScope(t *testing.T) {
	a := newASMActiveScope(t, "", seedScope)
	if sc := a.mustOK(a.ctx, "asm_get_context", `{}`)["scope"].(map[string]any); fmt.Sprint(sc["seed_ips"], sc["seed_ip_count"]) != "[203.0.113.20 203.0.113.21] 2" {
		t.Fatalf("the model's view of the scope: %v", sc)
	}
	others := []string{"203.0.113.30", "203.0.113.99", "198.51.100.7", "10.0.0.1", "127.0.0.1", "169.254.169.254", "::1"}
	in := asmDiscoveryInScope(fpSession(t, a).base)
	if !in(seedOpen) || !in(seedSilent) || !in("www.asm-t.example") || !in(seedOpen+":80") {
		t.Fatal("a seed address, a name or an owned endpoint is not in scope")
	}
	for _, ip := range others {
		if in(ip) {
			t.Errorf("%s is in scope", ip)
		}
	}
	if _, err := a.s.m.pg.Exec(`UPDATE asm_schedules SET scope = jsonb_set(jsonb_set(scope, '{seed_ips}', '["203.0.113.20"]'), '{exclusions,ips}', '["203.0.113.99","203.0.113.21"]') WHERE id = $1`, a.sched.ID); err != nil {
		t.Fatal(err)
	}
	for _, ip := range append(others, seedSilent) {
		ex := a.s.asmExecWork(a.ctx, asm.DurableWorkItem{ID: strings.Repeat("a", 64), RunID: a.run, Attempts: 1, Item: asm.WorkItem{Kind: asm.WorkDNSResolve, Target: ip, Depth: 1}})
		if ex.outcome != asm.CoverageOutOfScope || ex.detail != asm.ReasonOutOfScope {
			t.Errorf("%s: %+v, want refused out of scope", ip, ex)
		}
	}
	if cur, err := a.s.asmCurrent(a.ctx, a.run); err != nil || len(cur.Assets) != 0 || a.nf.count() != 0 {
		t.Fatalf("recorded %+v, dialled %v, %v", cur.Assets, a.nf.addrs(), err)
	}
}
