package server

// Tests of the run pipeline (asm_pipeline.go, #392 [ASM-CORE-L1]): deterministic stages first, the LLM stage optional,
// one shared window. The full-run tests start runs with StartASMRun on the run fixture with the active fixture's
// listeners (www.asm-t.example is 203.0.113.10 with ssh on 22, http on 80 and TLS on 443; cdn.asm-t.example is outside
// the owned CIDR). Synthetic data only; no test dials out.

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// asmHookLookups calls onCT before each CT lookup of the fake lookups.
type asmHookLookups struct {
	*asmFakeLookups
	onCT func()
}

func (h *asmHookLookups) CT(ctx context.Context, d string) ([]string, error) {
	if h.onCT != nil {
		h.onCT()
	}
	return h.asmFakeLookups.CT(ctx, d)
}

// newPipelineFixture is the run fixture with the active listeners of www and five top ports. CT also names an excluded
// name and a name outside the seed domains, which no stage may resolve or dial.
func newPipelineFixture(t *testing.T, limits string) (*asmFixture, *asmNetFix) {
	t.Helper()
	if limits == "" {
		limits = `{"user_agent":"` + asmActiveUA + `","top_ports":5}`
	}
	f := newRunFixture(t, func(in *db.ASMScheduleInput) { in.Limits = json.RawMessage(limits) })
	f.look.ct = []string{"www.asm-t.example", "cdn.asm-t.example", "secret.asm-t.example", "other.example"}
	nf := &asmNetFix{routes: map[string]string{}}
	web := &asmWeb{clock: f.clock}
	plain := httptest.NewServer(web)
	secure := httptest.NewTLSServer(web)
	ssh := asmBannerServer(t, "SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n")
	t.Cleanup(func() { plain.Close(); secure.Close() })
	nf.route("203.0.113.10:80", plain)
	nf.route("203.0.113.10:443", secure)
	nf.route("203.0.113.10:22", ssh)
	rt := f.s.asmRT()
	rt.dial = nf.dial
	rt.bannerTimeout = 300 * time.Millisecond
	rt.connectTimeout = time.Second
	return f, nf
}

// modelOnly replaces the run's deterministic stages with nothing, for the tests whose subject is the model's own calls
// at the window's end (the pipeline would otherwise use that window first, ADR 0022 C8). Production has no such switch.
func (f *asmFixture) modelOnly() {
	f.s.asmRT().pipeline = func(context.Context, *asmSession) string { return "" }
}

// windowClosesInDiscovery makes the next run's window close at its first CT lookup (a deterministic stage is cut, so
// the run ends partial window_closed); restore puts the lookups and the clock back.
func (f *asmFixture) windowClosesInDiscovery() (restore func()) {
	rt, start := f.s.asmRT(), f.clock.Now()
	rt.lookups = &asmHookLookups{asmFakeLookups: f.look, onCT: func() { f.clock.set(f.window.Add(time.Second)) }}
	return func() { rt.lookups = f.look; f.clock.set(start) }
}

// noLLM states "no LLM" on the real driver: no chat agent and no scripted driver.
func (f *asmFixture) noLLM() {
	f.s.cfgMu.Lock()
	f.s.chatAgent = nil
	f.s.cfgMu.Unlock()
	f.s.asmRT().drive = nil
}

func (f *asmFixture) counters(run *db.ASMRun) asmCounters {
	f.t.Helper()
	return parseASMCounters(f.reload(run).Counters)
}

// covMap is the run's coverage as "check target" -> "outcome/detail".
func (f *asmFixture) covMap(runID int64) map[string]string {
	f.t.Helper()
	out := map[string]string{}
	for _, e := range f.coverage(runID).Entries {
		out[e.Check+" "+e.Target] = asmCovStr(e)
	}
	return out
}

// workStates is the run's work items as key -> "state outcome/detail attempts=n".
func (f *asmFixture) workStates(runID int64) map[string]string {
	f.t.Helper()
	items, _, err := f.s.m.pg.ASMRunWork(context.Background(), runID)
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[string]string{}
	for _, w := range items {
		out[w.Item.Key()] = string(w.State) + " " + string(w.Outcome) + "/" + w.Detail + " attempts=" + strconv.Itoa(w.Attempts)
	}
	return out
}

// inventory is the run's assets.json reduced to what the deterministic stages establish: host, ownership, ports.
func (f *asmFixture) inventory(run *db.ASMRun) []string {
	f.t.Helper()
	var assets []asm.Asset
	if err := json.Unmarshal([]byte(f.artifact(run, "assets.json")), &assets); err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, a := range assets {
		line := a.Host + " " + string(a.Ownership)
		for _, p := range a.Ports {
			line += " " + p.Proto + "/" + strings.TrimSpace(p.Service) + ":" + strconv.Itoa(p.Port)
		}
		out = append(out, line)
	}
	slices.Sort(out)
	return out
}

// assertNoOutOfScopeDial fails when anything but an owned, non-excluded address of www was dialled.
func assertNoOutOfScopeDial(t *testing.T, nf *asmNetFix) {
	t.Helper()
	if len(nf.addrs()) == 0 {
		t.Fatal("nothing was dialled: the fingerprint stage did not run")
	}
	for _, a := range nf.addrs() {
		if !strings.HasPrefix(a, "203.0.113.10:") {
			t.Fatalf("out-of-scope dial %s (all: %v)", a, nf.addrs())
		}
	}
}

// assertDeterministicCore checks what the deterministic stages of a run established on the pipeline fixture.
func assertDeterministicCore(t *testing.T, f *asmFixture, run *db.ASMRun) {
	t.Helper()
	cov := f.covMap(run.ID)
	for _, k := range []string{asmCheckCT + " asm-t.example", asm.CheckDNS + " www.asm-t.example", asm.CheckPortScan + " www.asm-t.example"} {
		if o := cov[k]; !strings.HasPrefix(o, string(asm.CoverageOK)) && !strings.HasPrefix(o, string(asm.CoverageEmpty)) {
			t.Fatalf("coverage %s = %q (all: %v)", k, o, cov)
		}
	}
	for k, st := range f.workStates(run.ID) {
		if strings.HasPrefix(st, string(asm.WorkPlanned)) || strings.HasPrefix(st, string(asm.WorkRunning)) {
			t.Fatalf("work item %s left %s", k, st)
		}
	}
	for _, name := range []string{"secret.asm-t.example", "other.example"} {
		if _, ok := cov[asm.CheckDNS+" "+name]; ok {
			t.Fatalf("%s was resolved by the pipeline", name)
		}
	}
	inv := strings.Join(f.inventory(run), "\n")
	if !strings.Contains(inv, "www.asm-t.example owned") || !strings.Contains(inv, ":22") || !strings.Contains(inv, ":443") {
		t.Fatalf("inventory: %s", inv)
	}
}

// With the LLM disabled (no chat agent, the real driver) the run completes on its deterministic stages: inventory,
// coverage, diff and summary, the LLM stage recorded as unavailable, and zero out-of-scope dials.
func TestASMPipelineLLMDisabledCompletes(t *testing.T) {
	f, nf := newPipelineFixture(t, "")
	f.noLLM()
	run := f.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunComplete || !run.Complete || run.StopReason != "" {
		t.Fatalf("run: %+v counters %s", run, run.Counters)
	}
	c := f.counters(run)
	if c[asmCtrLLMStage+asmLLMUnavailable] != 1 || c[asmCtrDetIncomplete] != 0 || c[asmCtrLLMCalls] != 0 {
		t.Fatalf("counters: %v", c)
	}
	for _, n := range db.ASMArtifactNames {
		if f.artifact(run, n) == "" {
			t.Errorf("artifact %s is empty", n)
		}
	}
	if sum := f.artifact(run, "summary.md"); !strings.Contains(sum, "Status: complete") || !strings.Contains(sum, "LLM analysis (optional): unavailable") {
		t.Fatalf("summary: %s", sum)
	}
	assertDeterministicCore(t, f, run)
	assertNoOutOfScopeDial(t, nf)
	if b, _ := f.s.m.pg.LatestCompleteASMRun(context.Background(), f.sched.ID, 0); b == nil || b.ID != run.ID {
		t.Fatalf("the complete deterministic run is not the baseline: %+v", b)
	}
}

// With the LLM enabled the run has the same deterministic inventory and coverage as without it, plus the model's
// findings; the model gets the window the deterministic stages left.
func TestASMPipelineLLMEnabledAddsFindingsToTheSameCore(t *testing.T) {
	f, _ := newPipelineFixture(t, "")
	start := f.clock.Now()
	f.noLLM()
	off := f.mustRun(ASMRunRequest{})

	f.clock.set(start)
	var sawCore bool
	f.drive(func(ctx context.Context, c *db.Conversation) error {
		run, err := f.s.m.pg.ASMRunForConversation(ctx, c.ID)
		if err != nil {
			return err
		}
		// The deterministic stages are done before the model's first call: www's host scan is already recorded.
		m, cerr := f.s.m.pg.ASMRunCoverage(ctx, run.ID)
		_, scanned := asmCovLookup(m, asm.CheckPortScan, "www.asm-t.example")
		sawCore = cerr == nil && scanned
		return f.callAll(ctx,
			[2]string{"asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_admin_console","port":443,"detail":"admin","title":"Admin console","evidence":"/admin 200"}`},
			[2]string{"asm_finish_run", `{"summary":"interpreted the deterministic inventory"}`})
	})
	on := f.mustRun(ASMRunRequest{})
	if !sawCore {
		t.Fatal("the LLM stage did not run after the deterministic stages")
	}
	for _, r := range []*db.ASMRun{off, on} {
		if r.Status != db.ASMRunComplete || !r.Complete {
			t.Fatalf("run %d: %+v", r.ID, r)
		}
	}
	if c := f.counters(on); c[asmCtrLLMStage+asmLLMFinished] != 1 {
		t.Fatalf("LLM run counters: %v", c)
	}
	if a, b := f.covMap(off.ID), f.covMap(on.ID); !maps.Equal(a, b) {
		t.Fatalf("coverage differs:\n off %v\n on  %v", a, b)
	}
	if a, b := f.inventory(off), f.inventory(on); !slices.Equal(a, b) {
		t.Fatalf("inventory differs:\n off %v\n on  %v", a, b)
	}
	var offF, onF []asm.Finding
	_ = json.Unmarshal([]byte(f.artifact(off, "findings.json")), &offF)
	_ = json.Unmarshal([]byte(f.artifact(on, "findings.json")), &onF)
	if len(onF) != len(offF)+1 || !slices.ContainsFunc(onF, func(x asm.Finding) bool { return x.Title == "Admin console" }) {
		t.Fatalf("findings: off %d, on %+v", len(offF), onF)
	}
	assertDeterministicCore(t, f, on)
}

// The LLM token budget spent, and the model failing, leave the deterministic run complete; neither is the run's stop.
func TestASMPipelineLLMBudgetAndErrorDoNotDecideTheRun(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		drive        func(f *asmFixture) func(context.Context, *db.Conversation) error
	}{
		{"token_budget_spent", asmLLMTokens, func(f *asmFixture) func(context.Context, *db.Conversation) error {
			return func(ctx context.Context, _ *db.Conversation) error {
				acct := asmTokensFrom(ctx)
				if acct == nil {
					return errors.New("no token account")
				}
				acct.observe(db.LLMUsage{InputTokens: 7, OutputTokens: 3}) // the first call crosses the budget of 1
				if !errors.Is(context.Cause(ctx), errASMTokenBudget) {
					return errors.New("the budget did not stop the model")
				}
				return ctx.Err()
			}
		}},
		{"model_error", asmLLMError, func(f *asmFixture) func(context.Context, *db.Conversation) error {
			return func(ctx context.Context, _ *db.Conversation) error {
				_ = f.callAll(ctx, [2]string{"asm_get_context", `{}`})
				return errors.New("provider exploded")
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, nf := newPipelineFixture(t, `{"user_agent":"`+asmActiveUA+`","top_ports":5,"run_max_tokens":1}`)
			f.drive(tc.drive(f))
			run := f.mustRun(ASMRunRequest{})
			if run.Status != db.ASMRunComplete || !run.Complete || run.StopReason != "" {
				t.Fatalf("run: %+v", run)
			}
			if c := f.counters(run); c[asmCtrLLMStage+tc.status] != 1 || c[asmCtrDetIncomplete] != 0 {
				t.Fatalf("counters: %v", c)
			}
			assertDeterministicCore(t, f, run)
			assertNoOutOfScopeDial(t, nf)
		})
	}
}

// One window for every stage: the model's time is what the deterministic stages left (nothing reserved for it), and a
// window that closes during the LLM stage still gets a full finalize after it; it cuts only the LLM stage, so the run
// is complete on its deterministic coverage.
func TestASMPipelineSharesTheWindowAndFinalizeIsNotStarved(t *testing.T) {
	f, _ := newPipelineFixture(t, "")
	f.s.asmRT().lookups = &asmHookLookups{asmFakeLookups: f.look, onCT: func() { f.clock.set(f.clock.Now().Add(time.Hour)) }}
	var got, want time.Duration
	f.s.asmRT().drive = func(ctx context.Context, c *db.Conversation, _ string, _ int, d time.Duration, _ func(db.Activity)) (string, error) {
		got, want = d, f.window.Sub(f.clock.Now())
		f.clock.set(f.window.Add(time.Minute)) // the model works past the window
		return "", nil
	}
	run := f.mustRun(ASMRunRequest{})
	if got != want || got > 2*time.Hour || got <= 0 {
		t.Fatalf("the LLM stage got %v, the window had %v left after the deterministic stages (1h of 3h used)", got, want)
	}
	// The window only cut the optional LLM stage: the run is decided by its deterministic coverage (C8).
	if run.Status != db.ASMRunComplete || !run.Complete || run.StopReason != "" || run.FinishedAt == nil {
		t.Fatalf("run: %+v", run)
	}
	for _, n := range db.ASMArtifactNames {
		if f.artifact(run, n) == "" {
			t.Errorf("artifact %s is empty: finalize was starved", n)
		}
	}
	if c := f.counters(run); c[asmCtrDetIncomplete] != 0 || c[asmCtrDetDone] != 1 || c[asmCtrLLMStage+asmLLMWindow] != 1 {
		t.Fatalf("counters: %v", c)
	}
}

// The window closes during discovery: the run ends partial window_closed, the items never attempted are skipped not_run
// WINDOW_CLOSED with a not_run coverage attempt, no item is left planned, the LLM stage is not started, and the run is
// still finalized with every artifact.
func TestASMPipelineWindowCloseMidDiscovery(t *testing.T) {
	f, nf := newPipelineFixture(t, "")
	f.s.asmRT().lookups = &asmHookLookups{asmFakeLookups: f.look, onCT: func() { f.clock.set(f.window.Add(time.Second)) }}
	called := false
	f.drive(func(context.Context, *db.Conversation) error { called = true; return nil })
	run := f.mustRun(ASMRunRequest{})
	if called {
		t.Fatal("the LLM stage ran after the window")
	}
	if run.Status != db.ASMRunPartial || run.Complete || run.StopReason != "window_closed" {
		t.Fatalf("run: %+v", run)
	}
	c := f.counters(run)
	if c[asmCtrDetIncomplete] != 1 || c[asmCtrDetStop+"window_closed"] != 1 || c[asmCtrLLMStage+asmLLMNoWindow] != 1 {
		t.Fatalf("counters: %v", c)
	}
	notRun := 0
	for k, st := range f.workStates(run.ID) {
		switch {
		case strings.HasPrefix(st, string(asm.WorkPlanned)), strings.HasPrefix(st, string(asm.WorkRunning)):
			t.Fatalf("work item %s left %s", k, st)
		case strings.HasPrefix(st, string(asm.WorkSkipped)+" "+string(asm.CoverageNotRun)+"/"+asm.ReasonWindowClosed):
			notRun++
		}
	}
	if notRun == 0 {
		t.Fatalf("no item closed not_run WINDOW_CLOSED: %v", f.workStates(run.ID))
	}
	if o := f.covMap(run.ID)[asm.CheckDNS+" www.asm-t.example"]; o != string(asm.CoverageNotRun)+"/"+asm.ReasonWindowClosed {
		t.Fatalf("dns www = %q", o)
	}
	if len(nf.addrs()) != 0 {
		t.Fatalf("dialled after the window: %v", nf.addrs())
	}
	for _, n := range db.ASMArtifactNames {
		if f.artifact(run, n) == "" {
			t.Errorf("artifact %s is empty", n)
		}
	}
}

// The model's asm_finish_run cannot make a run complete when a deterministic stage was cut.
func TestASMPipelineCutStageBlocksTheModelsComplete(t *testing.T) {
	a, _ := fpFixture(t, fpOnePathScope)
	if err := a.s.asmAddCounters(context.Background(), a.run, asmCounters{asmCtrDetIncomplete: 1, asmCtrDetStop + asmStopToolBudget: 1}); err != nil {
		t.Fatal(err)
	}
	a.mustOK(a.ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	out := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"done"}`)
	if out["status"] != db.ASMRunPartial || out["complete"] != false || out["stop_reason"] != asmStopToolBudget {
		t.Fatalf("finish: %v", out)
	}
}

// Two (and more) fingerprint executors of one run started together scan each host once (-race).
func TestASMPipelineOnePortScanPerHostUnderConcurrency(t *testing.T) {
	a, _ := fpFixture(t, fpOnePathScope)
	const n = 4
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		ses := fpSession(t, a)
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = a.s.asmRunFingerprint(context.Background(), ses)
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if e := fpCovEntry(t, a, asm.CheckPortScan, "www.asm-t.example"); len(e.Attempts) != 1 || e.Outcome != asm.CoverageOK {
		t.Fatalf("port_scan %+v", e)
	}
	if got := strings.Count(a.log(), "tool=asm_port_scan"); got != 1 {
		t.Fatalf("%d port scans in actions.log", got)
	}
	n21 := 0
	for _, d := range a.nf.addrs() {
		if d == "203.0.113.10:21" {
			n21++
		}
	}
	if n21 != 1 {
		t.Fatalf("port 21 dialled %d times", n21)
	}
}

// A pipeline stopped mid-fingerprint and run again resumes: no done discovery item, no CT or RDAP lookup and no
// finished scan is repeated, and the second pass reaches the end.
func TestASMPipelineResumesWithoutRepeatingDoneItems(t *testing.T) {
	a, _ := fpFixture(t, fpOnePathScope)
	a.look.ct = []string{"www.asm-t.example"}
	ctx, cancel := context.WithCancelCause(context.Background())
	fpDialHook(a, func(dctx context.Context, addr string, n int) error {
		if addr == "203.0.113.10:443" && n == 1 { // the service step of 443, after the scan
			cancel(errors.New("operator stop"))
			<-dctx.Done()
			return dctx.Err()
		}
		return nil
	})
	if stop := a.s.asmRunPipeline(ctx, fpSession(t, a)); stop != "stopped" {
		t.Fatalf("stopped pipeline: %q", stop)
	}
	done := map[string]string{}
	for k, st := range a.workStates(a.run) {
		if strings.HasPrefix(st, string(asm.WorkDone)) || strings.HasPrefix(st, string(asm.WorkFailed)) {
			done[k] = st
		}
	}
	if len(done) == 0 {
		t.Fatal("nothing finished before the stop")
	}
	lookups := a.look.count()
	scan := fpCovEntry(t, a, asm.CheckPortScan, "www.asm-t.example")

	if stop := a.s.asmRunPipeline(context.Background(), fpSession(t, a)); stop != "" {
		t.Fatalf("resumed pipeline: %q (work %v)", stop, a.workStates(a.run))
	}
	after := a.workStates(a.run)
	for k, st := range done {
		if after[k] != st {
			t.Fatalf("done item %s repeated: %s -> %s", k, st, after[k])
		}
	}
	if a.look.count() != lookups {
		t.Fatalf("lookups repeated: %d -> %d (%v)", lookups, a.look.count(), a.look.calls)
	}
	if e := fpCovEntry(t, a, asm.CheckPortScan, "www.asm-t.example"); len(e.Attempts) != len(scan.Attempts) {
		t.Fatalf("finished scan repeated: %d -> %d attempts", len(scan.Attempts), len(e.Attempts))
	}
	for k, st := range after {
		if strings.HasPrefix(st, string(asm.WorkPlanned)) || strings.HasPrefix(st, string(asm.WorkRunning)) {
			t.Fatalf("item %s left %s", k, st)
		}
	}
}

// The LLM's absence never removes what the model observed (ADR 0022 C1, C8): a finding the model recorded in an
// LLM-enabled run is neither resolved nor dropped by the complete runs without the LLM that follow it, because no
// capable check of those runs covers it.
func TestASMPipelineLLMOffNeverResolvesTheModelsFindings(t *testing.T) {
	f, _ := newPipelineFixture(t, "")
	start := f.clock.Now()
	f.drive(func(ctx context.Context, _ *db.Conversation) error {
		return f.callAll(ctx,
			[2]string{"asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_admin_console","port":443,"detail":"admin","title":"Admin console","evidence":"/admin 200"}`},
			[2]string{"asm_finish_run", `{"summary":"found the admin console"}`})
	})
	on := f.mustRun(ASMRunRequest{})
	if on.Status != db.ASMRunComplete {
		t.Fatalf("LLM run: %+v", on)
	}
	f.noLLM()
	for i := 0; i < 3; i++ { // more than one run: a miss threshold above 1 would be reached too
		f.clock.set(start.Add(time.Duration(i+1) * time.Minute))
		off := f.mustRun(ASMRunRequest{})
		if off.Status != db.ASMRunComplete || !off.Complete {
			t.Fatalf("run %d without the LLM: %+v", i, off)
		}
		var ch asm.Changes
		if err := json.Unmarshal([]byte(f.artifact(off, "changes.json")), &ch); err != nil {
			t.Fatal(err)
		}
		if len(ch.ResolvedFindings) != 0 {
			t.Fatalf("run %d without the LLM resolved %v", i, ch.ResolvedFindings)
		}
		var fs []asm.Finding
		if err := json.Unmarshal([]byte(f.artifact(off, "findings.json")), &fs); err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(fs, func(x asm.Finding) bool { return x.Title == "Admin console" && x.Status != asm.StatusResolved }) {
			t.Fatalf("run %d without the LLM dropped the model's finding: %+v", i, fs)
		}
	}
}

// A deterministic call that ignores the window (a dial held past it) does not starve finalize: the run ends partial
// window_closed, with every artifact, while the call is still held; the call is settled like a model's call.
func TestASMPipelineFinalizeBoundsAHeldScan(t *testing.T) {
	f := newRunFixture(t, nil)
	f.shortWindow(15 * time.Second)
	rt := f.s.asmRT()
	rt.settleGrace = 500 * time.Millisecond
	h := newASMHoldDial()
	rt.dial = h.dial
	rt.connectTimeout = time.Minute
	f.drive(func(context.Context, *db.Conversation) error { return nil })
	run, err := f.start(ASMRunRequest{})
	if err != nil {
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			close(h.release)
		}
	}()
	select {
	case <-h.entered:
	case <-time.After(60 * time.Second):
		t.Fatal("the pipeline's scan never dialled")
	}
	if !asmWaitFor(60*time.Second, func() bool { return f.reload(run).Status != db.ASMRunRunning }) {
		t.Fatal("finalize waited for a held deterministic call")
	}
	close(h.release)
	released = true
	run = f.runDone(run)
	if run.Status != db.ASMRunPartial || run.StopReason != "window_closed" {
		t.Fatalf("run: %+v", run)
	}
	for _, n := range db.ASMArtifactNames {
		if f.artifact(run, n) == "" {
			t.Errorf("artifact %s is empty", n)
		}
	}
}

// A window that closes while the model works does not make the run partial when the deterministic stages reached their
// end (ADR 0022 C8): the LLM stage is window_closed, the model's finding is kept, and a late asm_finish_run of the model
// also leaves the run to its deterministic coverage.
func TestASMPipelineWindowCutLLMStageKeepsTheRunComplete(t *testing.T) {
	for _, late := range []bool{false, true} {
		f, _ := newPipelineFixture(t, "")
		f.drive(func(ctx context.Context, _ *db.Conversation) error {
			err := f.callAll(ctx, [2]string{"asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_admin_console","port":443,"detail":"admin","title":"Admin console","evidence":"/admin 200"}`})
			f.clock.set(f.window.Add(time.Minute))
			if late {
				err = errors.Join(err, f.callAll(ctx, [2]string{"asm_finish_run", `{"summary":"late"}`}))
			}
			return err
		})
		run := f.mustRun(ASMRunRequest{})
		if run.Status != db.ASMRunComplete || !run.Complete || run.StopReason != "" {
			t.Fatalf("late finish %v: run %+v", late, run)
		}
		want := asmLLMWindow
		if late {
			want = asmLLMFinished
		}
		if c := f.counters(run); c[asmCtrLLMStage+want] != 1 || c[asmCtrDetDone] != 1 {
			t.Fatalf("late finish %v: counters %v", late, c)
		}
		var fs []asm.Finding
		_ = json.Unmarshal([]byte(f.artifact(run, "findings.json")), &fs)
		if !slices.ContainsFunc(fs, func(x asm.Finding) bool { return x.Title == "Admin console" }) {
			t.Fatalf("late finish %v: the model's finding is lost: %+v", late, fs)
		}
	}
}
