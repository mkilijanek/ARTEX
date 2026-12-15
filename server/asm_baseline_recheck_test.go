package server

// The deterministic pipeline re-checks the hosts of the run's baseline and maps an authoritative NXDOMAIN to a
// qualifying absence (#480 [ASM-CORE-D4], ADR 0022 C1, C2, C8). Every run is started with StartASMRun on the pipeline
// fixture with the LLM disabled (noLLM): no model call takes part in any removal. Synthetic data only.

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// asmDNSAnswers is the guard's resolver with a scripted answer for some names: an error (NXDOMAIN, SERVFAIL, timeout)
// instead of the fake resolver's addresses. Every call is still recorded by the fake resolver.
type asmDNSAnswers struct {
	*asmFakeResolver
	mu        sync.Mutex
	errs      map[string]error
	cnameErrs map[string]error
}

// setCNAME scripts the name's own CNAME check: a target (a dangling CNAME), or an error.
func (r *asmDNSAnswers) setCNAME(name, target string, err error) {
	r.asmFakeResolver.mu.Lock()
	if r.asmFakeResolver.cnames == nil {
		r.asmFakeResolver.cnames = map[string]string{}
	}
	r.asmFakeResolver.cnames[name] = target
	r.asmFakeResolver.mu.Unlock()
	r.mu.Lock()
	if err == nil {
		delete(r.cnameErrs, name)
	} else {
		r.cnameErrs[name] = err
	}
	r.mu.Unlock()
}

func (r *asmDNSAnswers) LookupCNAME(ctx context.Context, name string) (string, error) {
	r.mu.Lock()
	err, ok := r.cnameErrs[name]
	r.mu.Unlock()
	if ok {
		return "", err
	}
	return r.asmFakeResolver.LookupCNAME(ctx, name)
}

func (r *asmDNSAnswers) set(name string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		delete(r.errs, name)
		return
	}
	r.errs[name] = err
}

func (r *asmDNSAnswers) Resolve(ctx context.Context, name string) (asm.Resolution, error) {
	r.mu.Lock()
	err, ok := r.errs[name]
	r.mu.Unlock()
	if !ok {
		return r.asmFakeResolver.Resolve(ctx, name)
	}
	r.asmFakeResolver.mu.Lock()
	r.asmFakeResolver.calls = append(r.asmFakeResolver.calls, name)
	r.asmFakeResolver.mu.Unlock()
	return asm.Resolution{}, err
}

func asmInstallDNSAnswers(f *asmFixture) *asmDNSAnswers {
	r := &asmDNSAnswers{asmFakeResolver: f.res, errs: map[string]error{}, cnameErrs: map[string]error{}}
	f.s.asmRT().resolver = r
	return r
}

// The resolver answers of the tests, as net.Resolver reports them.
var (
	asmNXDOMAIN = &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}
	asmSERVFAIL = &net.DNSError{Err: "server misbehaving", Name: "x", IsTemporary: true}
	asmDNSTO    = &net.DNSError{Err: "i/o timeout", Name: "x", IsTimeout: true, IsTemporary: true}
)

// The one mapping of a resolution to a coverage outcome, for asm_dns_query and the guard's resolution alike.
func TestASMDNSOutcomeMapping(t *testing.T) {
	for _, c := range []struct {
		name     string
		err      error
		records  int
		qualifyN bool
		want     asm.CoverageOutcome
		detail   string
	}{
		{"records", nil, 2, true, asm.CoverageOK, ""},
		{"nxdomain resolver", asmNXDOMAIN, 0, true, asm.CoverageEmpty, "NXDOMAIN"},
		{"nxdomain provider", errASMNoData, 0, false, asm.CoverageEmpty, "NXDOMAIN"},
		{"nodata both families", nil, 0, true, asm.CoverageEmpty, "NODATA"},
		{"nodata one family", nil, 0, false, asm.CoveragePartial, "NODATA"},
		{"servfail", asmSERVFAIL, 0, true, asm.CoverageFailed, "F"},
		{"timeout", asmDNSTO, 0, true, asm.CoverageTimeout, "F"},
		{"deadline", context.DeadlineExceeded, 0, true, asm.CoverageTimeout, "F"},
		{"refused", &net.OpError{Op: "dial", Err: errors.New("connection refused")}, 0, true, asm.CoverageFailed, "F"},
		{"not found but temporary", &net.DNSError{IsNotFound: true, IsTemporary: true}, 0, true, asm.CoverageFailed, "F"},
		{"other", errors.New("nxdomain"), 0, true, asm.CoverageFailed, "F"},
	} {
		if o, d := asmDNSOutcome(c.err, c.records, c.qualifyN, "F"); o != c.want || d != c.detail {
			t.Errorf("%s: %s/%s, want %s/%s", c.name, o, d, c.want, c.detail)
		}
	}
}

// recheckFixture is the pipeline fixture with gone.asm-t.example (owned, no listener) in CT and the scripted resolver.
func recheckFixture(t *testing.T) (*asmFixture, *asmNetFix, *asmDNSAnswers) {
	t.Helper()
	f, nf := newPipelineFixture(t, "")
	f.noLLM()
	f.res.mu.Lock()
	f.res.names["gone.asm-t.example"] = []string{"203.0.113.22"}
	f.res.mu.Unlock()
	f.look.mu.Lock()
	f.look.ct = []string{"www.asm-t.example", "gone.asm-t.example"}
	f.look.mu.Unlock()
	return f, nf, asmInstallDNSAnswers(f)
}

// recheckRun runs the next run a minute after the previous one and checks it completes.
func recheckRun(t *testing.T, f *asmFixture, i int, start time.Time) (*db.ASMRun, asm.Changes) {
	t.Helper()
	f.clock.set(start.Add(time.Duration(i) * time.Minute))
	run := f.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunComplete || !run.Complete {
		t.Fatalf("run %d: %+v counters %s", i, run, run.Counters)
	}
	if c := f.counters(run); c[asmCtrLLMCalls] != 0 {
		t.Fatalf("run %d made model calls: %v", i, c)
	}
	ch, _ := f.changesOf(run)
	return run, ch
}

func recheckMissed(t *testing.T, f *asmFixture, run *db.ASMRun, host string) int {
	t.Helper()
	a, ok := f.assetOf(run, host)
	if !ok {
		return -1
	}
	return a.MissedRuns
}

// LLM disabled: a baseline host that has left CT and now answers NXDOMAIN is re-checked by the pipeline, pending
// removal after the first qualifying miss and removed at the threshold (asm.DefaultRemovalRuns = 2).
func TestASMBaselineRecheckNXDOMAINRemovedAfterThreshold(t *testing.T) {
	f, _, dns := recheckFixture(t)
	start := f.clock.Now()
	run1, _ := recheckRun(t, f, 0, start)
	if recheckMissed(t, f, run1, "gone.asm-t.example") != 0 {
		t.Fatalf("baseline lacks gone: %s", f.artifact(run1, "assets.json"))
	}
	f.look.mu.Lock()
	f.look.ct = []string{"www.asm-t.example"}
	f.look.mu.Unlock()
	dns.set("gone.asm-t.example", asmNXDOMAIN)

	run2, ch2 := recheckRun(t, f, 1, start)
	if o := f.covMap(run2.ID)[asm.CheckDNS+" gone.asm-t.example"]; o != string(asm.CoverageEmpty)+"/NXDOMAIN" {
		t.Fatalf("run 2: dns_resolve gone = %q", o)
	}
	if n := recheckMissed(t, f, run2, "gone.asm-t.example"); n != 1 || !slices.Equal(ch2.PendingRemoval, []asm.PendingRemoval{{Asset: "gone.asm-t.example", MissedRuns: 1}}) ||
		len(ch2.RemovedAssets) != 0 {
		t.Fatalf("run 2: missed %d pending %+v removed %v", n, ch2.PendingRemoval, ch2.RemovedAssets)
	}
	if w, ok := f.assetOf(run2, "www.asm-t.example"); !ok || w.MissedRuns != 0 || len(w.Ports) != 3 {
		t.Fatalf("run 2: www %+v", w)
	}

	run3, ch3 := recheckRun(t, f, 2, start)
	if !slices.Equal(ch3.RemovedAssets, []string{"gone.asm-t.example"}) || recheckMissed(t, f, run3, "gone.asm-t.example") != -1 {
		t.Fatalf("run 3: removed %v pending %+v", ch3.RemovedAssets, ch3.PendingRemoval)
	}
}

// A SERVFAIL or timeout re-check never removes the host and neither counts nor resets its miss counter (C2): after
// one qualifying miss, two failed re-checks keep it at 1, and the next qualifying miss removes it.
func TestASMBaselineRecheckFailedNeverRemovesOrResets(t *testing.T) {
	f, nf, dns := recheckFixture(t)
	start := f.clock.Now()
	recheckRun(t, f, 0, start)
	f.look.mu.Lock()
	f.look.ct = []string{"www.asm-t.example"}
	f.look.mu.Unlock()

	dns.set("gone.asm-t.example", asmNXDOMAIN)
	run, ch := recheckRun(t, f, 1, start)
	if recheckMissed(t, f, run, "gone.asm-t.example") != 1 {
		t.Fatalf("run 1: pending %+v", ch.PendingRemoval)
	}
	for i, c := range []struct {
		err  error
		cov  string
		name string
	}{
		{asmSERVFAIL, string(asm.CoverageFailed) + "/" + asm.ReasonResolveFailed, "SERVFAIL"},
		{asmDNSTO, string(asm.CoverageTimeout) + "/" + asm.ReasonResolveFailed, "timeout"},
	} {
		dns.set("gone.asm-t.example", c.err)
		dials := nf.count()
		run, ch = recheckRun(t, f, 2+i, start)
		if o := f.covMap(run.ID)[asm.CheckDNS+" gone.asm-t.example"]; o != c.cov {
			t.Fatalf("%s: dns_resolve gone = %q", c.name, o)
		}
		if n := recheckMissed(t, f, run, "gone.asm-t.example"); n != 1 || len(ch.RemovedAssets) != 0 || len(ch.PendingRemoval) != 0 {
			t.Fatalf("%s: missed %d removed %v pending %+v", c.name, n, ch.RemovedAssets, ch.PendingRemoval)
		}
		if got := e2eUnverified(ch, asm.FactAsset, "gone.asm-t.example"); !slices.Equal(got, []string{asm.AbsenceReasonFailed}) {
			t.Fatalf("%s: unverified %v", c.name, got)
		}
		for _, d := range nf.addrs()[dials:] {
			if strings.HasPrefix(d, "203.0.113.22:") {
				t.Fatalf("%s: a host that did not resolve was dialled: %s", c.name, d)
			}
		}
	}
	dns.set("gone.asm-t.example", asmNXDOMAIN)
	_, ch = recheckRun(t, f, 4, start)
	if !slices.Equal(ch.RemovedAssets, []string{"gone.asm-t.example"}) {
		t.Fatalf("the second qualifying miss did not remove gone: removed %v pending %+v", ch.RemovedAssets, ch.PendingRemoval)
	}
}

// A baseline host that has left CT but still resolves is kept and fingerprinted again: the same ports, a fresh port
// scan and fresh durable observations of this run.
func TestASMBaselineRecheckDroppedFromCTStillResolving(t *testing.T) {
	f, nf, _ := recheckFixture(t)
	start := f.clock.Now()
	run1, _ := recheckRun(t, f, 0, start)
	f.look.mu.Lock()
	f.look.ct = []string{"gone.asm-t.example"} // www is no longer in CT
	f.look.mu.Unlock()
	dials := nf.count()
	run2, ch := recheckRun(t, f, 1, start)
	if o := f.covMap(run2.ID)[asm.CheckPortScan+" www.asm-t.example"]; o != string(asm.CoverageOK)+"/" {
		t.Fatalf("www was not scanned again: %q", o)
	}
	if w, ok := f.assetOf(run2, "www.asm-t.example"); !ok || w.MissedRuns != 0 {
		t.Fatalf("www: %+v", w)
	}
	if a, b := f.inventory(run1), f.inventory(run2); !slices.Equal(a, b) {
		t.Fatalf("inventory changed:\n %v\n %v", a, b)
	}
	if len(ch.ClosedPorts) != 0 || len(ch.RemovedAssets) != 0 || len(ch.PendingRemoval) != 0 {
		t.Fatalf("changes: %+v", ch)
	}
	if !slices.ContainsFunc(nf.addrs()[dials:], func(d string) bool { return strings.HasPrefix(d, "203.0.113.10:") }) {
		t.Fatal("www was not dialled in run 2")
	}
	obs := strings.Join(e2eObservations(f, run2.ID), "\n")
	for _, k := range []string{" dns_a www.asm-t.example ", " port_open www.asm-t.example ", " service www.asm-t.example "} {
		if !strings.Contains(obs, k) {
			t.Fatalf("run 2 has no %q observation:\n%s", k, obs)
		}
	}
}

// An excluded baseline host (by name) is neither resolved nor dialled, and it is not removed on that basis; a host of
// the baseline outside the seed domains is not re-checked either.
func TestASMBaselineRecheckExcludedHostNotProbed(t *testing.T) {
	f, nf := newPipelineFixture(t, "")
	f.noLLM()
	pg, bg := f.s.m.pg, context.Background()
	at := f.clock.Now().Add(-24 * time.Hour).UTC()
	prev, err := pg.CreateASMRun(bg, db.ASMRun{ScheduleID: f.sched.ID, Status: db.ASMRunComplete, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	assets, err := asm.MarshalAssets([]asm.Asset{
		{Host: "secret.asm-t.example", IPs: []string{"203.0.113.12"}, Ownership: asm.OwnershipOwned, FirstSeen: at, LastSeen: at,
			Ports: []asm.Port{{Port: 22, Proto: "tcp"}}},
		{Host: "other.example", IPs: []string{"203.0.113.13"}, Ownership: asm.OwnershipUnverified, FirstSeen: at, LastSeen: at},
		{Host: "hidden2.asm-t.example", IPs: []string{"203.0.113.99"}, Ownership: asm.OwnershipOwned, FirstSeen: at, LastSeen: at,
			Ports: []asm.Port{{Port: 22, Proto: "tcp"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string][]byte{"assets.json": assets, "findings.json": []byte("[]")} {
		if _, err := pg.PutASMRunArtifact(bg, prev.ID, name, c); err != nil {
			t.Fatal(err)
		}
	}
	f.res.mu.Lock()
	f.res.names["hidden2.asm-t.example"] = []string{"203.0.113.99"} // under the seed, resolves to an excluded address
	f.res.mu.Unlock()
	run := f.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunComplete {
		t.Fatalf("run: %+v", run)
	}
	for _, name := range []string{"secret.asm-t.example", "other.example"} {
		if slices.Contains(f.resolverCalls(), name) {
			t.Fatalf("%s was resolved: %v", name, f.resolverCalls())
		}
		if _, ok := f.covMap(run.ID)[asm.CheckDNS+" "+name]; ok {
			t.Fatalf("%s has a dns_resolve entry", name)
		}
	}
	for _, d := range nf.addrs() {
		if strings.HasPrefix(d, "203.0.113.12:") || strings.HasPrefix(d, "203.0.113.13:") || strings.HasPrefix(d, "203.0.113.99:") {
			t.Fatalf("dialled %s", d)
		}
	}
	ch, _ := f.changesOf(run)
	for _, h := range []string{"secret.asm-t.example", "hidden2.asm-t.example"} {
		if slices.Contains(ch.RemovedAssets, h) || slices.ContainsFunc(ch.PendingRemoval, func(p asm.PendingRemoval) bool { return p.Asset == h }) {
			t.Fatalf("the excluded host %s is being removed: %+v", h, ch)
		}
	}
	// The host excluded by address is re-checked by name (its resolution is the guard's), refused before any dial, and
	// its absence never qualifies.
	if o := f.covMap(run.ID)[asm.CheckDNS+" hidden2.asm-t.example"]; o != string(asm.CoverageOutOfScope)+"/"+asm.ReasonExcluded {
		t.Fatalf("hidden2: dns_resolve %q", o)
	}
	if got := e2eUnverified(ch, asm.FactAsset, "hidden2.asm-t.example"); !slices.Equal(got, []string{asm.AbsenceReasonOutOfScope}) {
		t.Fatalf("hidden2: unverified %v", got)
	}
}

// The model path shares the mapping (an LLM-enabled run): asm_record_asset of a baseline host that answers NXDOMAIN
// records nothing, its dns_resolve is empty NXDOMAIN, and the removal goes on as without the model.
func TestASMBaselineRecheckModelRecordOfAGoneHost(t *testing.T) {
	f, _, dns := recheckFixture(t)
	start := f.clock.Now()
	recheckRun(t, f, 0, start)
	f.look.mu.Lock()
	f.look.ct = []string{"www.asm-t.example"}
	f.look.mu.Unlock()
	dns.set("gone.asm-t.example", asmNXDOMAIN)
	var out string
	var refused bool
	f.drive(func(ctx context.Context, _ *db.Conversation) error {
		out, refused = f.tool(ctx, "asm_record_asset", `{"host":"gone.asm-t.example"}`)
		return f.callAll(ctx, [2]string{"asm_finish_run", `{"summary":"gone"}`})
	})
	f.clock.set(start.Add(time.Minute))
	run := f.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunComplete || f.counters(run)[asmCtrLLMStage+asmLLMFinished] != 1 {
		t.Fatalf("run: %+v counters %s", run, run.Counters)
	}
	if refused || !strings.Contains(out, `"recorded":false`) || !strings.Contains(out, `"no_such_name":true`) {
		t.Fatalf("asm_record_asset of a gone host: refused=%v %s", refused, out)
	}
	if o := f.covMap(run.ID)[asm.CheckDNS+" gone.asm-t.example"]; o != string(asm.CoverageEmpty)+"/NXDOMAIN" {
		t.Fatalf("dns_resolve gone = %q", o)
	}
	ch, _ := f.changesOf(run)
	if n := recheckMissed(t, f, run, "gone.asm-t.example"); n != 1 || !slices.Equal(ch.PendingRemoval, []asm.PendingRemoval{{Asset: "gone.asm-t.example", MissedRuns: 1}}) {
		t.Fatalf("missed %d pending %+v", n, ch.PendingRemoval)
	}
}

// A dangling CNAME (the name's own CNAME points to a target that does not exist) is a name that still exists, the
// subdomain-takeover precondition: its re-check is partial DANGLING_CNAME and it is never removed, whatever the number
// of runs; its miss counter is not counted. A failed CNAME check is failed and never removed or reset either; once the
// name itself is NXDOMAIN without a CNAME, two qualifying misses remove it as before.
func TestASMBaselineRecheckDanglingCNAMENeverRemoved(t *testing.T) {
	f, nf, dns := recheckFixture(t)
	start := f.clock.Now()
	recheckRun(t, f, 0, start)
	f.look.mu.Lock()
	f.look.ct = []string{"www.asm-t.example"}
	f.look.mu.Unlock()
	dns.set("gone.asm-t.example", asmNXDOMAIN)
	dns.setCNAME("gone.asm-t.example", "gone-app.cloud-host.example", nil)
	dials := nf.count()
	for i := 1; i <= 4; i++ {
		run, ch := recheckRun(t, f, i, start)
		if o := f.covMap(run.ID)[asm.CheckDNS+" gone.asm-t.example"]; o != string(asm.CoveragePartial)+"/"+asmDetailDangling {
			t.Fatalf("run %d: dns_resolve gone = %q", i, o)
		}
		if n := recheckMissed(t, f, run, "gone.asm-t.example"); n != 0 || len(ch.RemovedAssets) != 0 || len(ch.PendingRemoval) != 0 {
			t.Fatalf("run %d: a dangling CNAME is being removed: missed %d removed %v pending %+v", i, n, ch.RemovedAssets, ch.PendingRemoval)
		}
		if got := e2eUnverified(ch, asm.FactAsset, "gone.asm-t.example"); !slices.Equal(got, []string{asm.AbsenceReasonIncomplete}) {
			t.Fatalf("run %d: unverified %v", i, got)
		}
		if !strings.Contains(f.artifact(run, "actions.log"), "dangling_cname=gone-app.cloud-host.example") {
			t.Fatalf("run %d: actions.log does not name the dangling target", i)
		}
	}
	for _, d := range nf.addrs()[dials:] {
		if strings.HasPrefix(d, "203.0.113.22:") {
			t.Fatalf("a dangling name was dialled: %s", d)
		}
	}

	// One qualifying miss, then a failed CNAME check: kept, counter unchanged; then the second miss removes it.
	dns.setCNAME("gone.asm-t.example", "", nil)
	run, _ := recheckRun(t, f, 5, start)
	if recheckMissed(t, f, run, "gone.asm-t.example") != 1 {
		t.Fatalf("NXDOMAIN without a CNAME did not count: %s", f.covMap(run.ID)[asm.CheckDNS+" gone.asm-t.example"])
	}
	dns.setCNAME("gone.asm-t.example", "", asmSERVFAIL)
	run, ch := recheckRun(t, f, 6, start)
	if o := f.covMap(run.ID)[asm.CheckDNS+" gone.asm-t.example"]; o != string(asm.CoverageFailed)+"/"+asmDetailCNAMELookup {
		t.Fatalf("failed CNAME check: dns_resolve gone = %q", o)
	}
	if n := recheckMissed(t, f, run, "gone.asm-t.example"); n != 1 || len(ch.RemovedAssets) != 0 {
		t.Fatalf("failed CNAME check: missed %d removed %v", n, ch.RemovedAssets)
	}
	dns.setCNAME("gone.asm-t.example", "", nil)
	_, ch = recheckRun(t, f, 7, start)
	if !slices.Equal(ch.RemovedAssets, []string{"gone.asm-t.example"}) {
		t.Fatalf("the second qualifying miss did not remove gone: %+v", ch)
	}
}

// The model's tools share the mapping: asm_dns_query and asm_record_asset of a name that does not resolve give the
// same outcome as the pipeline: empty NXDOMAIN without a CNAME, partial DANGLING_CNAME with one, failed when the CNAME
// check fails.
func TestASMBaselineRecheckModelPathSameOutcomes(t *testing.T) {
	for _, c := range []struct {
		name, target string
		cnameErr     error
		want         string
	}{
		{"nxdomain", "", nil, string(asm.CoverageEmpty) + "/NXDOMAIN"},
		{"dangling", "gone-app.cloud-host.example", nil, string(asm.CoveragePartial) + "/" + asmDetailDangling},
		{"cname failed", "", asmSERVFAIL, string(asm.CoverageFailed) + "/" + asmDetailCNAMELookup},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newASMFixture(t, "")
			dns := asmInstallDNSAnswers(f)
			dns.set("gone.asm-t.example", asmNXDOMAIN)
			dns.setCNAME("gone.asm-t.example", c.target, c.cnameErr)
			for _, tool := range []string{"asm_dns_query", "asm_record_asset"} {
				ctx, run := f.run()
				arg := `{"name":"gone.asm-t.example"}`
				if tool == "asm_record_asset" {
					arg = `{"host":"gone.asm-t.example"}`
				}
				text, _ := f.tool(ctx, tool, arg)
				e := f.covEntry(run.ID, asm.CheckDNS, "gone.asm-t.example")
				if got := string(e.Outcome) + "/" + e.Detail; got != c.want {
					t.Fatalf("%s: dns_resolve %q, want %q (%s)", tool, got, c.want, text)
				}
				if c.target != "" && !strings.Contains(text, c.target) {
					t.Fatalf("%s does not name the dangling target: %s", tool, text)
				}
			}
		})
	}
}
