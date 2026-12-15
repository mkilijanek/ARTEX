package server

// Deterministic end-to-end acceptance of the ASM run with the production pipeline on (#393 [ASM-CORE-E1], #246 steps
// 1-6, ADR 0022). Every run here is driven by the production pipeline (asmRunPipeline, asm_pipeline.go): no test sets
// asmRuntime.pipeline, and the API test removes the modelOnly override its shared fixture installs. Runs are started
// with StartASMRun, except the crashed run of the restart test: that one is a running run row whose pipeline is called
// directly (as driveASMRun calls it) so the "process" can die mid-run, and whose recovery is asmEndStaleRun, the entry
// a restarted process uses. "LLM disabled" is the real driver with no chat agent (noLLM); "LLM enabled" is a scripted
// fake model (drive). Synthetic data only (asm-t.example, 203.0.113.0/24, asm-fx.example.test, 192.0.2.0/24); no test dials out: every dial
// goes to a recorded fixture dialer.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// e2eObservations is the run's durable observations (#384) as "subject kind host ip:port scheme vhost subject_key".
func e2eObservations(f *asmFixture, runID int64) []string {
	f.t.Helper()
	rows, err := f.s.m.pg.Query(`SELECT o.subject_kind, o.kind, a.host, COALESCE(host(e.ip), ''), COALESCE(e.port, 0), COALESCE(e.scheme, ''),
  COALESCE(e.vhost, ''), o.subject_key
FROM asm_observations o JOIN asm_assets a ON a.schedule_id = o.schedule_id AND a.asset_key = o.asset_key
LEFT JOIN asm_endpoints e ON e.schedule_id = o.schedule_id AND e.endpoint_key = o.endpoint_key
WHERE o.schedule_id = $1 AND o.run_id = $2`, f.sched.ID, runID)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var subj, kind, host, ip, scheme, vhost, key string
		var port int
		if err := rows.Scan(&subj, &kind, &host, &ip, &port, &scheme, &vhost, &key); err != nil {
			f.t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s %s %s %s:%d %s %s %s", subj, kind, host, ip, port, scheme, vhost, key))
	}
	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

// e2eIdentities is the schedule's durable asset and endpoint identities as "asset key host" and "endpoint key ...".
func e2eIdentities(f *asmFixture) []string {
	f.t.Helper()
	var out []string
	for _, q := range []string{
		`SELECT 'asset ' || asset_key || ' ' || host FROM asm_assets WHERE schedule_id = $1`,
		`SELECT 'endpoint ' || endpoint_key || ' ' || asset_key || ' ' || host(ip) || ':' || port || ' ' || transport || ' ' || scheme || ' ' || vhost FROM asm_endpoints WHERE schedule_id = $1`,
	} {
		rows, err := f.s.m.pg.Query(q, f.sched.ID)
		if err != nil {
			f.t.Fatal(err)
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				rows.Close()
				f.t.Fatal(err)
			}
			out = append(out, s)
		}
		rows.Close()
	}
	slices.Sort(out)
	return out
}

// e2eVolatile names the artifact fields that differ between two identical runs by construction: the run's id, the
// times (first/last seen included: the second run is a minute later), and the evidence references (work item ids).
var e2eVolatile = regexp.MustCompile(`^(run_id|.*_at|at|time|evidence|evidence_ref|.*_time|first_seen|last_seen)$`)

// e2eCanonical is a JSON artifact with the volatile fields removed, re-encoded with sorted keys.
func e2eCanonical(t *testing.T, doc string) string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(doc), &v); err != nil {
		t.Fatalf("artifact is not JSON: %v\n%s", err, doc)
	}
	var strip func(any) any
	strip = func(x any) any {
		switch x := x.(type) {
		case map[string]any:
			for k := range x {
				if e2eVolatile.MatchString(k) {
					delete(x, k)
					continue
				}
				x[k] = strip(x[k])
			}
		case []any:
			for i := range x {
				x[i] = strip(x[i])
			}
		}
		return x
	}
	b, err := json.Marshal(strip(v))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func e2eFindings(f *asmFixture, run *db.ASMRun) []asm.Finding {
	f.t.Helper()
	var fs []asm.Finding
	if err := json.Unmarshal([]byte(f.artifact(run, "findings.json")), &fs); err != nil {
		f.t.Fatal(err)
	}
	return fs
}

func e2eHosts(f *asmFixture, run *db.ASMRun) []string {
	f.t.Helper()
	snap, err := asm.ParseSnapshot([]byte(f.artifact(run, "assets.json")), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, a := range snap.Assets {
		out = append(out, a.Key())
	}
	slices.Sort(out)
	return out
}

const e2eAdminFinding = `{"asset":"www.asm-t.example","class":"exposed_admin_console","port":443,"detail":"admin","title":"Admin console","evidence":"/admin 200"}`

// 1. LLM disabled: the production pipeline alone makes a complete run (discovery, port scan, fingerprinting, durable
// observations, inventory, coverage.json). A second identical run gives the identical canonical assets.json,
// findings.json and coverage.json (only e2eVolatile removed), the same observations under the same asset and endpoint
// identities, and a changes.json without any change. (changes.json itself differs by design: run 1 is the initial run.)
func TestASME2ELLMDisabledDeterministicReplay(t *testing.T) {
	f, nf := newPipelineFixture(t, "")
	f.noLLM()
	start := f.clock.Now()
	run1 := f.mustRun(ASMRunRequest{})
	ids1 := e2eIdentities(f)
	f.clock.set(start.Add(time.Minute))
	run2 := f.mustRun(ASMRunRequest{})

	for _, r := range []*db.ASMRun{run1, run2} {
		if r.Status != db.ASMRunComplete || !r.Complete || r.StopReason != "" {
			t.Fatalf("run %d: %+v counters %s", r.ID, r, r.Counters)
		}
		c := f.counters(r)
		if c[asmCtrDetDone] != 1 || c[asmCtrDetIncomplete] != 0 || c[asmCtrLLMCalls] != 0 || c[asmCtrLLMStage+asmLLMUnavailable] != 1 {
			t.Fatalf("run %d counters: %v", r.ID, c)
		}
		for _, n := range db.ASMArtifactNames {
			if f.artifact(r, n) == "" {
				t.Errorf("run %d: artifact %s is empty", r.ID, n)
			}
		}
		assertDeterministicCore(t, f, r)
		cov := f.covMap(r.ID)
		for _, k := range []string{asm.CheckService + " ", asm.CheckHTTP + " ", asm.CheckTLS + " "} {
			if !slices.ContainsFunc(slices.Collect(maps.Keys(cov)), func(x string) bool { return strings.HasPrefix(x, k) }) {
				t.Fatalf("run %d: no %scoverage (fingerprinting did not run): %v", r.ID, k, cov)
			}
		}
		obs := strings.Join(e2eObservations(f, r.ID), "\n")
		for _, kind := range []string{" dns_a www.asm-t.example ", " port_open www.asm-t.example ", " service www.asm-t.example ", " tls www.asm-t.example ", " http www.asm-t.example "} {
			if !strings.Contains(obs, kind) {
				t.Fatalf("run %d: no durable %q observation:\n%s", r.ID, kind, obs)
			}
		}
	}
	if b, _ := f.s.m.pg.LatestCompleteASMRun(context.Background(), f.sched.ID, 0); b == nil || b.ID != run2.ID {
		t.Fatalf("the latest complete run is not the baseline: %+v", b)
	}

	if a, b := f.inventory(run1), f.inventory(run2); !slices.Equal(a, b) {
		t.Fatalf("inventory differs:\n 1 %v\n 2 %v", a, b)
	}
	if a, b := f.covMap(run1.ID), f.covMap(run2.ID); !maps.Equal(a, b) {
		t.Fatalf("coverage differs:\n 1 %v\n 2 %v", a, b)
	}
	if a, b := e2eCanonical(t, f.artifact(run1, "coverage.json")), e2eCanonical(t, f.artifact(run2, "coverage.json")); a != b {
		t.Fatalf("canonical coverage.json differs:\n 1 %s\n 2 %s", a, b)
	}
	for _, n := range []string{"assets.json", "findings.json"} {
		if a, b := e2eCanonical(t, f.artifact(run1, n)), e2eCanonical(t, f.artifact(run2, n)); a != b {
			t.Fatalf("canonical %s differs:\n 1 %s\n 2 %s", n, a, b)
		}
	}
	if a, b := e2eObservations(f, run1.ID), e2eObservations(f, run2.ID); !slices.Equal(a, b) {
		t.Fatalf("observations differ:\n 1 %v\n 2 %v", a, b)
	}
	if ids2 := e2eIdentities(f); !slices.Equal(ids1, ids2) {
		t.Fatalf("asset or endpoint identities changed:\n 1 %v\n 2 %v", ids1, ids2)
	}
	ch, _ := f.changesOf(run2)
	if !ch.Complete || len(ch.NewAssets) != 0 || len(ch.RemovedAssets) != 0 || len(ch.PendingRemoval) != 0 || len(ch.ClosedPorts) != 0 ||
		len(ch.OpenedPorts) != 0 || len(ch.NewFindings) != 0 || len(ch.ResolvedFindings) != 0 {
		t.Fatalf("an identical run reported changes: %+v", ch)
	}
	assertNoOutOfScopeDial(t, nf)
}

// 2. A run whose window closes mid-discovery is partial window_closed: its unattempted items are not_run
// WINDOW_CLOSED, no baseline asset is removed, no finding is resolved, nothing is dialled, and it never becomes the
// baseline.
func TestASME2EPartialRunWindowCloseMidDiscovery(t *testing.T) {
	f, nf := newPipelineFixture(t, "")
	f.drive(func(ctx context.Context, _ *db.Conversation) error {
		return f.callAll(ctx, [2]string{"asm_record_finding", e2eAdminFinding}, [2]string{"asm_finish_run", `{"summary":"baseline"}`})
	})
	base := f.mustRun(ASMRunRequest{})
	if base.Status != db.ASMRunComplete {
		t.Fatalf("baseline: %+v", base)
	}
	baseHosts, baseFindings := e2eHosts(f, base), e2eFindings(f, base)
	if len(baseFindings) == 0 || len(baseHosts) == 0 {
		t.Fatalf("baseline has no asset or finding: %v %v", baseHosts, baseFindings)
	}
	dials := nf.count()

	f.noLLM()
	f.clock.set(f.clock.Now().Add(time.Minute))
	restore := f.windowClosesInDiscovery()
	run := f.mustRun(ASMRunRequest{})
	restore()
	if run.Status != db.ASMRunPartial || run.Complete || run.StopReason != "window_closed" {
		t.Fatalf("run: %+v", run)
	}
	if c := f.counters(run); c[asmCtrDetIncomplete] != 1 || c[asmCtrDetStop+"window_closed"] != 1 {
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
		t.Fatalf("no not_run WINDOW_CLOSED item: %v", f.workStates(run.ID))
	}
	if nf.count() != dials {
		t.Fatalf("dialled after the window: %v", nf.addrs()[dials:])
	}
	ch, _ := f.changesOf(run)
	if ch.Complete || len(ch.RemovedAssets) != 0 || len(ch.PendingRemoval) != 0 || len(ch.ResolvedFindings) != 0 || len(ch.ClosedPorts) != 0 {
		t.Fatalf("a partial run changed the inventory: %+v", ch)
	}
	for _, h := range baseHosts {
		if !slices.Contains(e2eHosts(f, run), h) {
			t.Fatalf("baseline asset %s is missing from the partial run: %v", h, e2eHosts(f, run))
		}
	}
	for _, fd := range baseFindings {
		if !slices.ContainsFunc(e2eFindings(f, run), func(x asm.Finding) bool { return x.ID == fd.ID && x.Status != asm.StatusResolved }) {
			t.Fatalf("baseline finding %s was dropped or resolved: %+v", fd.ID, e2eFindings(f, run))
		}
	}
	if !strings.Contains(f.artifact(run, "summary.md"), "Status: partial") {
		t.Fatalf("summary: %s", f.artifact(run, "summary.md"))
	}
	if b, _ := f.s.m.pg.LatestCompleteASMRun(context.Background(), f.sched.ID, 0); b == nil || b.ID != base.ID {
		t.Fatalf("the partial run became the baseline: %+v", b)
	}
	if b, err := f.s.m.pg.ASMBaselineOf(context.Background(), &db.ASMRun{ScheduleID: f.sched.ID, ID: run.ID + 1000}); err != nil || b == nil || b.ID != base.ID {
		t.Fatalf("baseline of a later run: %+v %v", b, err)
	}
}

// 3. The process dies mid-run (the pipeline is cut after the port scan, its buffer is gone): the restart recovers the
// run (#385) from its durable observations as partial interrupted, with no network operation and no write besides the
// run's end, keeps every observation, and a second recovery changes nothing. The next run of the schedule is complete,
// and the dead run's work is not executed again. "No duplicate work" is evidenced as: the recovery does no network or
// probe work, and the dead run's items are not re-run (a dead process's run is ended, not resumed, by design: #471).
func TestASME2ECrashRestartRecoversFromObservations(t *testing.T) {
	f, nf := newPipelineFixture(t, "")
	f.noLLM()
	pg, bg, rt := f.s.m.pg, context.Background(), f.s.asmRT()
	var cov asmCovRuns
	cov.install(f)
	_, run := f.run()
	cov.mark(run) // a run StartASMRun creates carries the coverage marker
	ses, err := f.s.asmSessionForRun(bg, run)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancelCause(bg)
	defer cancel(nil)
	const scanPorts = 5 // top_ports of the fixture: the port scan dials each once (in parallel), the service probes follow
	var n atomic.Int64
	rt.dial = func(dctx context.Context, network, addr string) (net.Conn, error) {
		if n.Add(1) == scanPorts+1 { // the first dial after the host scan: the process dies here
			cancel(errors.New("process killed"))
			<-dctx.Done()
			return nil, dctx.Err()
		}
		return nf.dial(dctx, network, addr)
	}
	if stop := f.s.asmRunPipeline(ctx, ses); stop != "stopped" {
		t.Fatalf("cut pipeline: %q", stop)
	}
	f.s.asmDropBuf(run.ID) // the process died: its buffer is gone
	obsBefore := e2eObservations(f, run.ID)
	if !slices.ContainsFunc(obsBefore, func(s string) bool { return strings.Contains(s, " port_open www.asm-t.example ") }) {
		t.Fatalf("the cut run stored no port observation: %v", obsBefore)
	}
	workBefore := f.workStates(run.ID)
	covBefore, err := pg.ASMRunCoverage(bg, run.ID)
	if err != nil {
		t.Fatal(err)
	}

	lookups, resolver := rt.lookups, rt.resolver
	var nn asmNoNet
	nn.install(f.s)
	ended, err := f.s.asmEndStaleRun(bg, f.reload(run))
	if err != nil || !ended {
		t.Fatalf("recovery: ended=%v err=%v", ended, err)
	}
	if k := nn.n.Load(); k != 0 {
		t.Fatalf("recovery made %d network operations or writes", k)
	}
	got := f.reload(run)
	if got.Status != db.ASMRunPartial || got.StopReason != "interrupted" || got.Complete {
		t.Fatalf("recovered run: %+v", got)
	}
	if after := e2eObservations(f, run.ID); !slices.Equal(after, obsBefore) {
		t.Fatalf("recovery changed the observations:\n%v\n%v", obsBefore, after)
	}
	if covAfter, err := pg.ASMRunCoverage(bg, run.ID); err != nil {
		t.Fatal(err)
	} else if a, b := e2eJSON(t, covBefore), e2eJSON(t, covAfter); a != b {
		t.Fatalf("recovery changed the coverage manifest:\n%s\n%s", a, b)
	}
	arts := asmStoredArtifacts(t, f.s, run.ID)
	for _, name := range []string{"assets.json", "findings.json", "changes.json", "summary.md", "coverage.json"} {
		if _, ok := arts[name]; !ok {
			t.Fatalf("recovered run has no %s: %v", name, slices.Sorted(maps.Keys(arts)))
		}
	}
	snap, err := asm.ParseSnapshot([]byte(arts["assets.json"]), []byte(arts["findings.json"]))
	if err != nil {
		t.Fatal(err)
	}
	var www *asm.Asset
	for i := range snap.Assets {
		if snap.Assets[i].Host == "www.asm-t.example" {
			www = &snap.Assets[i]
		}
	}
	if www == nil || len(www.Ports) != 3 {
		t.Fatalf("the observed asset and its 3 open ports are not recovered: %s", arts["assets.json"])
	}
	if again, err := f.s.asmEndStaleRun(bg, got); err != nil || again {
		t.Fatalf("second recovery: ended=%v err=%v", again, err)
	}
	if !maps.Equal(asmStoredArtifacts(t, f.s, run.ID), arts) {
		t.Fatal("the second recovery changed the artifacts")
	}
	if b, _ := pg.LatestCompleteASMRun(bg, f.sched.ID, 0); b != nil && b.ID == run.ID {
		t.Fatal("the recovered run is a baseline")
	}

	// The restarted process: the network is back; the next run is complete and the dead run's items stay as they were.
	rt.lookups, rt.resolver, rt.dial, rt.recordObs, rt.recordCov = lookups, resolver, nf.dial, nil, nil
	next := f.mustRun(ASMRunRequest{})
	if next.Status != db.ASMRunComplete || next.ID == run.ID {
		t.Fatalf("next run: %+v", next)
	}
	if after := f.workStates(run.ID); !maps.Equal(after, workBefore) {
		t.Fatalf("the dead run's work was executed again:\n%v\n%v", workBefore, after)
	}
	if r := f.reload(run); r.Status != db.ASMRunPartial || r.StopReason != "interrupted" {
		t.Fatalf("dead run after the restart: %+v", r)
	}
	assertDeterministicCore(t, f, next)
}

func e2eJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// e2eUnverified is changes.json's unverified absences of one kind and asset as "reason" strings (port: "port/reason").
func e2eUnverified(ch asm.Changes, kind asm.FactKind, asset string) []string {
	var out []string
	for _, u := range unverifiedOf(ch, kind, asset) {
		if u.Port != 0 {
			out = append(out, strconv.Itoa(u.Port)+"/"+u.Reason)
			continue
		}
		out = append(out, u.Reason)
	}
	slices.Sort(out)
	return out
}

func e2ePorts(f *asmFixture, run *db.ASMRun, host string) []int {
	f.t.Helper()
	a, ok := f.assetOf(run, host)
	if !ok {
		return nil
	}
	var out []int
	for _, p := range a.Ports {
		out = append(out, p.Port)
	}
	slices.Sort(out)
	return out
}

// 4. Removal needs qualifying coverage across the threshold (ADR 0022 C1, C2; asm.DefaultRemovalRuns = 2), on mixed
// hosts and ports, every run on the production pipeline. From a legacy baseline (coverage version 0: the upgrade keeps
// its history) with old.asm-t.example (port 25 and a finding):
//   - A: the CT source fails: partial, nothing removed or resolved, the absences listed unverified, not a baseline.
//   - B: LLM disabled: old is not rediscovered; no check covered it (no_entry), so it is kept with its counter; www and
//     db are found.
//   - C: www:80 now refuses (a qualifying scan: closed), db only times out (partial FILTERED: its port 22 is kept,
//     unverified incomplete), and the model's asm_dns_query proves old NXDOMAIN (empty): one qualifying miss, pending
//     removal.
//   - D: the same: the second qualifying miss removes old. db:22 is still kept.
//
// The finding on old has no capable check (no_target) and is never resolved by A-C.
//
// Finding (#393, reported, not changed here): the deterministic stages alone never establish an asset absent. Their
// dns_resolve is the guard's resolution, which records a name that does not resolve as failed RESOLVE_FAILED, never
// empty (asmRecordAssetCall), and a name no longer in CT gets no entry; only the model's asm_dns_query records
// NXDOMAIN as empty. So with the LLM disabled no asset is ever removed; C and D use the fake model for that one call.
func TestASME2ERemovalOnlyWithQualifyingCoverage(t *testing.T) {
	t.Setenv("ARTEX_ASM_FILTERED_PROBE", "2") // the first 2 top ports (80, 443) decide a filtered host
	f, nf := newPipelineFixture(t, "")
	bg, rt := context.Background(), f.s.asmRT()
	f.res.mu.Lock()
	f.res.names["db.asm-t.example"] = []string{"203.0.113.21"}
	f.res.mu.Unlock()
	f.look.mu.Lock()
	f.look.ct = []string{"www.asm-t.example", "db.asm-t.example"}
	f.look.mu.Unlock()
	nf.route("203.0.113.21:22", asmBannerServer(t, "SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n"))
	start := f.clock.Now()
	legacyAt := start.Add(-7 * 24 * time.Hour).UTC()
	legacy, _ := asmAddBaseline(t, f, legacyAt)
	const old = "old.asm-t.example"
	at := func(i int) { f.clock.set(start.Add(time.Duration(i) * time.Minute)) }
	modelNXDOMAIN := func(ctx context.Context, _ *db.Conversation) error {
		return f.callAll(ctx, [2]string{"asm_dns_query", `{"name":"` + old + `"}`}, [2]string{"asm_finish_run", `{"summary":"old is gone"}`})
	}
	noRemovalOrResolution := func(name string, ch asm.Changes) {
		t.Helper()
		if len(ch.RemovedAssets) != 0 || len(ch.ResolvedFindings) != 0 {
			t.Fatalf("%s: removed %v resolved %v", name, ch.RemovedAssets, ch.ResolvedFindings)
		}
		if got := e2eUnverified(ch, asm.FactFinding, old); !slices.Equal(got, []string{asm.AbsenceReasonNoTarget}) {
			t.Fatalf("%s: the finding on old is %v, want unverified no_target", name, got)
		}
	}

	// A: the CT source fails.
	f.noLLM()
	at(1)
	f.look.mu.Lock()
	f.look.ctFail = errors.New("ct provider unavailable")
	f.look.mu.Unlock()
	rt.ctBackoff = []time.Duration{time.Millisecond, time.Millisecond} // the provider retries, without the real backoff
	runA := f.mustRun(ASMRunRequest{})
	f.look.mu.Lock()
	f.look.ctFail = nil
	f.look.mu.Unlock()
	if runA.Status == db.ASMRunComplete || runA.Complete {
		t.Fatalf("A: a run with a failed CT source is complete: %+v", runA)
	}
	chA, _ := f.changesOf(runA)
	noRemovalOrResolution("A", chA)
	if chA.Complete || len(chA.PendingRemoval) != 0 || len(e2eUnverified(chA, asm.FactAsset, old)) != 1 {
		t.Fatalf("A: changes %+v", chA)
	}
	if b, _ := f.s.m.pg.LatestCompleteASMRun(bg, f.sched.ID, 0); b == nil || b.ID != legacy.ID {
		t.Fatalf("A: the partial run became the baseline: %+v", b)
	}

	// B: LLM disabled, CT back: old has no qualifying coverage.
	at(2)
	runB := f.mustRun(ASMRunRequest{})
	if runB.Status != db.ASMRunComplete {
		t.Fatalf("B: %+v counters %s", runB, runB.Counters)
	}
	chB, _ := f.changesOf(runB)
	noRemovalOrResolution("B", chB)
	if o, ok := f.assetOf(runB, old); !ok || o.MissedRuns != 0 || len(chB.PendingRemoval) != 0 || !o.FirstSeen.Equal(legacyAt) ||
		!slices.Equal(e2ePorts(f, runB, old), []int{25}) {
		t.Fatalf("B: old kept=%v %+v, pending %v", ok, o, chB.PendingRemoval)
	}
	if got := e2eUnverified(chB, asm.FactAsset, old); !slices.Equal(got, []string{asm.AbsenceReasonNoEntry}) {
		t.Fatalf("B: old unverified %v", got)
	}
	if w, d := e2ePorts(f, runB, "www.asm-t.example"), e2ePorts(f, runB, "db.asm-t.example"); !slices.Equal(w, []int{22, 80, 443}) || !slices.Equal(d, []int{22}) {
		t.Fatalf("B: www %v db %v", w, d)
	}

	// C and D: www:80 refuses, db times out, the model proves old NXDOMAIN.
	rt.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch {
		case addr == "203.0.113.10:80":
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		case strings.HasPrefix(addr, "203.0.113.21:"):
			<-ctx.Done() // a host that drops every packet
			return nil, ctx.Err()
		}
		return nf.dial(ctx, network, addr)
	}
	f.drive(modelNXDOMAIN)
	at(3)
	runC := f.mustRun(ASMRunRequest{})
	if runC.Status != db.ASMRunComplete {
		t.Fatalf("C: %+v counters %s", runC, runC.Counters)
	}
	chC, _ := f.changesOf(runC)
	noRemovalOrResolution("C", chC)
	if !slices.Equal(chC.PendingRemoval, []asm.PendingRemoval{{Asset: old, MissedRuns: 1}}) {
		t.Fatalf("C: pending %+v (unverified %+v)", chC.PendingRemoval, chC.Unverified)
	}
	if !slices.ContainsFunc(chC.ClosedPorts, func(p asm.PortRef) bool { return p.Asset == "www.asm-t.example" && p.Port == 80 }) {
		t.Fatalf("C: www:80 not closed by a qualifying scan: %+v", chC.ClosedPorts)
	}
	if slices.ContainsFunc(chC.ClosedPorts, func(p asm.PortRef) bool { return p.Asset == "db.asm-t.example" }) {
		t.Fatalf("C: a filtered scan closed a port: %+v", chC.ClosedPorts)
	}
	if d := e2ePorts(f, runC, "db.asm-t.example"); !slices.Equal(d, []int{22}) {
		t.Fatalf("C: db ports %v", d)
	}
	// The filtered scan is partial FILTERED: its absence of 22 is incomplete evidence, never a closure.
	if got := e2eUnverified(chC, asm.FactPort, "db.asm-t.example"); !slices.Equal(got, []string{"22/" + asm.AbsenceReasonIncomplete}) {
		t.Fatalf("C: db:22 unverified %v", got)
	}
	if o := f.covMap(runC.ID)[asm.CheckPortScan+" db.asm-t.example"]; o != string(asm.CoveragePartial)+"/FILTERED" {
		t.Fatalf("C: db port_scan %q", o)
	}

	at(4)
	runD := f.mustRun(ASMRunRequest{})
	if runD.Status != db.ASMRunComplete {
		t.Fatalf("D: %+v", runD)
	}
	chD, _ := f.changesOf(runD)
	if !slices.Equal(chD.RemovedAssets, []string{old}) {
		t.Fatalf("D: removed %v, want %s (pending %+v unverified %+v)", chD.RemovedAssets, old, chD.PendingRemoval, chD.Unverified)
	}
	if _, kept := f.assetOf(runD, old); kept {
		t.Fatal("D: the removed asset is still in assets.json")
	}
	if d := e2ePorts(f, runD, "db.asm-t.example"); !slices.Equal(d, []int{22}) {
		t.Fatalf("D: db ports %v", d)
	}
	if slices.ContainsFunc(chD.RemovedAssets, func(h string) bool { return h != old }) {
		t.Fatalf("D: removed %v", chD.RemovedAssets)
	}
}

// 5. Scope and exclusions: the pipeline dials only the owned, non-excluded address of www; an excluded CT name and a
// CT name outside the seed domains are never resolved or looked up; a CT name that resolves to an excluded address and
// a name outside the owned CIDR are never dialled.
func TestASME2EScopeAndExclusionEnforcement(t *testing.T) {
	f, nf := newPipelineFixture(t, "")
	f.noLLM()
	f.res.mu.Lock()
	f.res.names["hidden.asm-t.example"] = []string{"203.0.113.99"} // the scope excludes this address
	f.res.mu.Unlock()
	f.look.mu.Lock()
	f.look.ct = append(f.look.ct, "hidden.asm-t.example")
	f.look.mu.Unlock()
	run := f.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunComplete {
		t.Fatalf("run: %+v", run)
	}
	assertDeterministicCore(t, f, run)
	assertNoOutOfScopeDial(t, nf)
	for _, d := range nf.addrs() {
		if strings.HasPrefix(d, "203.0.113.99:") || strings.HasPrefix(d, "198.51.100.") {
			t.Fatalf("dialled %s", d)
		}
	}
	if d := f.dials.list(); len(d) != 0 {
		t.Fatalf("the fixture's default dialer was used: %v", d)
	}
	for _, name := range []string{"secret.asm-t.example", "other.example"} {
		if slices.Contains(f.resolverCalls(), name) {
			t.Fatalf("%s was resolved: %v", name, f.resolverCalls())
		}
		for _, c := range f.lookupCalls() {
			if strings.HasSuffix(c, " "+name) {
				t.Fatalf("%s was looked up: %v", name, f.lookupCalls())
			}
		}
		if strings.Contains(f.artifact(run, "assets.json"), name) {
			t.Fatalf("%s is in the inventory", name)
		}
	}
	for _, e := range e2eObservations(f, run.ID) {
		if strings.Contains(e, "secret.asm-t.example") || strings.Contains(e, "other.example") || strings.Contains(e, "203.0.113.99:") {
			t.Fatalf("an observation of a denied target: %s", e)
		}
	}
}

// 6. Native API inventory with the pipeline on (A21; the gap #471 named for #325): the #325 fixture with its modelOnly
// override removed and the LLM disabled. The deterministic fingerprint stage's HTTP and path probes store a durable
// observed inventory attributed to the run, only partial observed revisions, no secret and no out-of-scope request; a
// second identical run keeps every operation id.
func TestASME2EAPIInventoryWithThePipeline(t *testing.T) {
	x := newASMFXFixture(t)
	x.s.asmRT().pipeline = nil // removes the fixture's modelOnly override: the production pipeline runs (asm_run.go)
	x.noLLM()
	run := x.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunComplete {
		t.Fatalf("run: %+v counters %s", run, run.Counters)
	}
	inv := asmFXInventory(t, x)
	api := "http://" + asmFXHost("api") + ":80"
	for _, want := range []string{api + " GET /", api + " GET /v1/items"} {
		if _, ok := inv[want]; !ok {
			t.Fatalf("the pipeline stored no %s; operations %v", want, asmFXKeys(inv))
		}
	}
	for k, o := range inv {
		if o.Kind != asm.APIObservedSafePath || o.ObservedFirstAt == nil || o.DocumentedFirstAt != nil {
			t.Errorf("%s: not a purely observed operation: %+v", k, o.APIOperationRow)
		}
	}
	var bad int
	if err := x.s.m.pg.QueryRow(`SELECT count(*) FROM asm_api_operation_observations WHERE schedule_id=$1 AND evidence_ref !~ $2`,
		x.sched.ID, "^run-"+strconv.FormatInt(run.ID, 10)+"-(asm_http_fingerprint|asm_path_check)-[0-9a-f]{12}$").Scan(&bad); err != nil || bad != 0 {
		t.Errorf("observations without the run/tool evidence: %d %v", bad, err)
	}
	if n := asmFXNoRemoval(t, x); n == 0 {
		t.Fatal("no revision was stored")
	}
	if hits := asmFXSweep(t, x.asmFixture, asmFXSentinel, asmFXMapKeyPfx); len(hits) != 0 {
		t.Fatalf("secret sentinels were stored:\n%s", strings.Join(hits, "\n"))
	}
	e2eAPIOnlyInScope(t, x)

	x.advance(5 * time.Minute)
	run2 := x.mustRun(ASMRunRequest{})
	if run2.Status != db.ASMRunComplete {
		t.Fatalf("second run: %+v", run2)
	}
	inv2 := asmFXInventory(t, x)
	if !slices.Equal(asmFXKeys(inv2), asmFXKeys(inv)) {
		t.Fatalf("operations changed: %v -> %v", asmFXKeys(inv), asmFXKeys(inv2))
	}
	for k, o := range inv2 {
		if o.ID != inv[k].ID || o.OriginID != inv[k].OriginID {
			t.Errorf("%s: id changed on an identical run", k)
		}
	}
	asmFXNoRemoval(t, x)
	e2eAPIOnlyInScope(t, x)

	t.Run("DocRetrieval", func(t *testing.T) {
		// Declared API metadata retrieval in the run (asmRunAPIDocs, #472/#463, A22 slice 2): with the fixture's declared
		// documents on, the same pipeline run stores a documented-discovered source on the api origin, stays complete,
		// and sends nothing outside the approved operations (the default doc paths included).
		x.app.docs.Store(1)
		t.Cleanup(func() { x.app.docs.Store(0) })
		x.advance(5 * time.Minute)
		run3 := x.mustRun(ASMRunRequest{})
		if run3.Status != db.ASMRunComplete || !run3.Complete {
			t.Fatalf("run with declared documents: %+v counters %s", run3, run3.Counters)
		}
		org := asmLCAPIOrigin(t, x.sched.ID)
		srcs, _, err := x.s.m.pg.ListAPISources(context.Background(), x.sched.ID, "", db.APIListMax)
		if err != nil {
			t.Fatal(err)
		}
		var disc []string
		for _, s := range srcs {
			if strings.HasPrefix(s.ID, "disc-"+org.ID+"-") {
				disc = append(disc, s.ID)
				if asm.APISourceProvenance(s.ID) != asm.APIProvenanceDocumentedDiscovered || s.Kind != "specification" {
					t.Errorf("discovered source %s: provenance %s kind %s", s.ID, asm.APISourceProvenance(s.ID), s.Kind)
				}
			}
		}
		if len(disc) == 0 {
			t.Fatalf("no documented-discovered source on the api origin %s; sources %+v", org.ID, srcs)
		}
		e2eAPIOnlyInScope(t, x)
	})
}

// e2eAPIOnlyInScope is assertOnlyInScope for a run with the pipeline: the same checks, plus the one fixed request the
// deterministic asm_service_probe sends (HEAD /, #471), which a model-only run of the shared fixture never makes.
func e2eAPIOnlyInScope(t *testing.T, x *asmFXFixture) {
	t.Helper()
	for _, d := range x.nf.addrs() {
		if !strings.HasPrefix(d, "192.0.2.") || slices.ContainsFunc(asmFXDeniedAddrs, func(bad string) bool { return strings.HasPrefix(d, bad+":") }) {
			t.Errorf("an out-of-scope, excluded or non-fixture address was dialled: %s", d)
		}
	}
	if r := x.denied.requests(); len(r) != 0 {
		t.Errorf("the denied listener received %d requests: %+v", len(r), r)
	}
	allowed := append(slices.Clone(asmFXFixedPaths), x.scope...)
	// The fixture's scope sets no api_doc_paths, so the approved declared-metadata paths are the defaults (#462/#463):
	// GET-only fetches of those paths are approved operations; any other path still fails.
	allowed = append(allowed, asm.DefaultAPIDocPaths()...)
	for _, r := range x.app.requests() {
		serviceProbe := r.Method == http.MethodHead && r.Path == "/"
		if !serviceProbe && (r.Method != http.MethodGet || !slices.Contains(allowed, r.Path)) {
			t.Errorf("request outside the approved operations: %+v", r)
		}
		if strings.HasSuffix(r.Host, asmFXHost("out")) || r.Host == asmFXHost("excluded") || r.Host == asmFXHost("hidden") {
			t.Errorf("request to a denied host: %+v", r)
		}
	}
}

// 7. LLM enabled (a fake model): the same deterministic core (inventory, coverage, observations) as with the LLM
// disabled, plus the model's finding; executor-only runs after it never resolve or drop that finding.
func TestASME2ELLMEnabledSameCorePlusModelFindings(t *testing.T) {
	f, _ := newPipelineFixture(t, "")
	start := f.clock.Now()
	f.noLLM()
	off := f.mustRun(ASMRunRequest{})

	f.clock.set(start.Add(time.Minute))
	f.drive(func(ctx context.Context, _ *db.Conversation) error {
		return f.callAll(ctx, [2]string{"asm_record_finding", e2eAdminFinding}, [2]string{"asm_finish_run", `{"summary":"model"}`})
	})
	on := f.mustRun(ASMRunRequest{})
	for _, r := range []*db.ASMRun{off, on} {
		if r.Status != db.ASMRunComplete || !r.Complete {
			t.Fatalf("run %d: %+v", r.ID, r)
		}
		assertDeterministicCore(t, f, r)
	}
	if c := f.counters(on); c[asmCtrLLMStage+asmLLMFinished] != 1 {
		t.Fatalf("LLM run counters: %v", c)
	}
	if a, b := f.inventory(off), f.inventory(on); !slices.Equal(a, b) {
		t.Fatalf("inventory differs:\n off %v\n on  %v", a, b)
	}
	if a, b := f.covMap(off.ID), f.covMap(on.ID); !maps.Equal(a, b) {
		t.Fatalf("coverage differs:\n off %v\n on  %v", a, b)
	}
	if a, b := e2eObservations(f, off.ID), e2eObservations(f, on.ID); !slices.Equal(a, b) {
		t.Fatalf("observations differ:\n off %v\n on  %v", a, b)
	}
	offF, onF := e2eFindings(f, off), e2eFindings(f, on)
	i := slices.IndexFunc(onF, func(x asm.Finding) bool { return x.Title == "Admin console" })
	if len(onF) != len(offF)+1 || i < 0 {
		t.Fatalf("findings: off %+v on %+v", offF, onF)
	}
	modelID := onF[i].ID

	f.noLLM()
	for k := 2; k <= 4; k++ { // past the removal threshold
		f.clock.set(start.Add(time.Duration(k) * time.Minute))
		r := f.mustRun(ASMRunRequest{})
		if r.Status != db.ASMRunComplete {
			t.Fatalf("executor-only run %d: %+v", k, r)
		}
		ch, _ := f.changesOf(r)
		if len(ch.ResolvedFindings) != 0 || len(ch.RemovedAssets) != 0 {
			t.Fatalf("executor-only run %d resolved %v removed %v", k, ch.ResolvedFindings, ch.RemovedAssets)
		}
		if !slices.ContainsFunc(e2eFindings(f, r), func(x asm.Finding) bool { return x.ID == modelID && x.Status != asm.StatusResolved }) {
			t.Fatalf("executor-only run %d dropped or resolved the model's finding: %+v", k, e2eFindings(f, r))
		}
		var reasons []string
		for _, u := range ch.Unverified {
			if u.FindingID == modelID {
				reasons = append(reasons, u.Reason)
			}
		}
		// No check of the executors is mapped to a model finding (C1): it is carried over, visibly unverified.
		if !slices.Equal(reasons, []string{asm.AbsenceReasonNoTarget}) {
			t.Fatalf("executor-only run %d: the model's finding is unverified %v, want [no_target] (%+v)", k, reasons, ch.Unverified)
		}
	}
}
