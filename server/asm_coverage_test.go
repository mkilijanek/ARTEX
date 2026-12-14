package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Coverage of every ASM tool call (#378). Synthetic targets only (asm-t.example, 192.0.2.0/24-style fixtures).

// ---- pure mapping -----------------------------------------------------------------------------------------------

func TestASMCoverageForMapping(t *testing.T) {
	cov := func(o asm.CoverageOutcome, detail string) *asmCallCov {
		return &asmCallCov{check: asm.CheckPortScan, target: "www.asm-t.example", outcome: o, detail: detail}
	}
	for _, tc := range []struct {
		name    string
		c       *asmCallCov
		outcome string
		want    string // "outcome/detail", "" for no entry
	}{
		{"ok with data", cov(asm.CoverageOK, ""), "ok", "ok/"},
		{"ok without data", cov(asm.CoverageEmpty, ""), "ok", "empty/"},
		{"ok partial", cov(asm.CoveragePartial, "FILTERED"), "ok", "partial/FILTERED"},
		{"ok but the tool set nothing", cov("", ""), "ok", "failed/UNCLASSIFIED"},
		{"out of scope", cov("", ""), "refused " + asm.ReasonOutOfScope, "out_of_scope/OUT_OF_SCOPE"},
		{"excluded", cov("", ""), "refused " + asm.ReasonExcluded, "out_of_scope/EXCLUDED"},
		{"control plane", cov("", ""), "refused " + asm.ReasonControlPlane, "out_of_scope/TARGET_CONTROL_PLANE"},
		{"out of scope never ok", cov(asm.CoverageOK, ""), "refused " + asm.ReasonOutOfScope, "out_of_scope/OUT_OF_SCOPE"},
		{"host stopped", cov("", ""), "refused " + asm.ReasonHostStopped, "budget_exhausted/HOST_STOPPED"},
		{"limiter wait exceeded", cov("", ""), "refused " + asm.ReasonRateWaitTimeout, "budget_exhausted/RATE_WAIT_TIMEOUT"},
		{"window closed at the gate", cov("", ""), "refused " + asm.ReasonWindowClosed, "budget_exhausted/WINDOW_CLOSED"},
		{"tool budget", cov("", ""), "refused " + asmReasonBudget, "budget_exhausted/TOOL_BUDGET"},
		{"run cap", cov("", ""), "refused " + asmReasonCap, "budget_exhausted/RUN_CAP"},
		{"interrupted window", cov(asm.CoverageOK, ""), "interrupted " + asm.ReasonWindowClosed, "interrupted/WINDOW_CLOSED"},
		{"interrupted token budget", cov("", ""), "interrupted " + asmReasonTokenBudget, "interrupted/TOKEN_BUDGET"},
		{"interrupted stopped", cov("", ""), "interrupted " + asmReasonStopped, "interrupted/STOPPED"},
		{"transport error", cov("", ""), "refused " + asmReasonConnect, "failed/CONNECT_FAILED"},
		{"transport timeout", cov(asm.CoverageTimeout, asmReasonConnect), "refused " + asmReasonConnect, "timeout/CONNECT_FAILED"},
		{"provider error", cov("", ""), "refused " + asmReasonProvider, "failed/PROVIDER_ERROR"},
		{"provider timeout", cov(asm.CoverageTimeout, asmReasonProvider), "refused " + asmReasonProvider, "timeout/PROVIDER_ERROR"},
		{"a refused call is never ok", cov(asm.CoverageOK, ""), "refused " + asmReasonConnect, "failed/CONNECT_FAILED"},
		{"internal error", cov("", ""), "error", "failed/ERROR"},
		{"asset not recorded", cov("", ""), "refused " + asmReasonUnknownAsst, "not_run/ASSET_NOT_RECORDED"},
		{"port not open", cov("", ""), "refused " + asmReasonPortNotOpen, "not_run/PORT_NOT_OPEN"},
		{"no run", cov("", ""), "refused " + asmReasonNoRun, ""},
		{"run not running", cov("", ""), "refused " + asmReasonNotRunning, ""},
		{"no target", &asmCallCov{}, "ok", ""},
		{"no call", nil, "ok", ""},
	} {
		e, ok := asmCoverageFor(tc.c, tc.outcome)
		got := ""
		if ok {
			got = string(e.Outcome) + "/" + e.Detail
			// Every entry is a valid attempt of the model.
			var m asm.CoverageManifest
			if err := m.Add(e); err != nil {
				t.Fatalf("%s: invalid attempt %+v: %v", tc.name, e, err)
			}
		}
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestASMCoveragePlan(t *testing.T) {
	for _, tc := range []struct{ tool, in, want string }{
		{"asm_get_context", `{}`, "/"},
		{"asm_get_baseline", `{"kind":"assets"}`, "/"},
		{"asm_record_finding", `{"host":"www.asm-t.example"}`, "/"},
		{"asm_finish_run", `{"summary":"x"}`, "/"},
		{"asm_ct_lookup", `{"domain":"ASM-T.example."}`, "ct_names/asm-t.example"},
		{"asm_dns_query", `{"name":"www.asm-t.example"}`, "dns_resolve/www.asm-t.example"},
		{"asm_dns_query", `{"name":"www.asm-t.example","type":"aaaa"}`, "dns_resolve/www.asm-t.example"},
		{"asm_dns_query", `{"name":"www.asm-t.example","type":"MX"}`, "dns_records/www.asm-t.example"},
		{"asm_dns_query", `{"name":"203.0.113.10"}`, "dns_resolve/"},
		{"asm_whois_asn", `{"kind":"domain","query":"asm-t.example"}`, "rdap_domain/asm-t.example"},
		{"asm_whois_asn", `{"kind":"ip","query":"::ffff:203.0.113.10"}`, "rdap_ip/203.0.113.10"},
		{"asm_whois_asn", `{"kind":"asn","query":"AS64500"}`, "/"},
		{"asm_record_asset", `{"host":"www.asm-t.example"}`, "dns_resolve/www.asm-t.example"},
		{"asm_record_asset", `{"host":"203.0.113.10"}`, "dns_resolve/"}, // nothing is resolved: no entry
		{"asm_port_scan", `{"host":"203.0.113.10"}`, "port_scan/203.0.113.10"},
		{"asm_service_probe", `{"host":"www.asm-t.example","port":22}`, "service/www.asm-t.example"},
		{"asm_tls_inspect", `{"host":"www.asm-t.example"}`, "tls/www.asm-t.example"},
		{"asm_http_fingerprint", `{"host":"www.asm-t.example"}`, "http/www.asm-t.example"},
		{"asm_path_check", `{"host":"www.asm-t.example","index":0}`, "path/www.asm-t.example"},
		{"asm_port_scan", `{"host":"not a host"}`, "port_scan/"},
		{"asm_port_scan", `not json`, "/"},
	} {
		c, tg := asmCoveragePlan(tc.tool, json.RawMessage(tc.in))
		if got := c + "/" + tg; got != tc.want {
			t.Errorf("%s %s: %q, want %q", tc.tool, tc.in, got, tc.want)
		}
	}
}

// ---- DB helpers -------------------------------------------------------------------------------------------------

func (f *asmFixture) coverage(runID int64) asm.CoverageManifest {
	f.t.Helper()
	m, err := f.s.m.pg.ASMRunCoverage(context.Background(), runID)
	if err != nil {
		f.t.Fatal(err)
	}
	return m
}

// covEntry returns the stored entry of (check, target).
func (f *asmFixture) covEntry(runID int64, check, target string) asm.CoverageEntry {
	f.t.Helper()
	for _, e := range f.coverage(runID).Entries {
		if e.Check == check && e.Target == target {
			return e
		}
	}
	f.t.Fatalf("no coverage entry (%s, %s) in %v", check, target, f.coverage(runID).Entries)
	return asm.CoverageEntry{}
}

func asmCovStr(e asm.CoverageEntry) string {
	return string(e.Outcome) + "/" + e.Detail
}

// covPairs is every (check, target) of the run, sorted.
func (f *asmFixture) covPairs(runID int64) []string {
	var out []string
	for _, e := range f.coverage(runID).Entries {
		out = append(out, e.Check+" "+e.Target)
	}
	slices.Sort(out)
	return out
}

func asmEP(a *asmActive, port int, scheme string) string {
	return asmEndpointTarget(a.sched.ID, "www.asm-t.example", netip.MustParseAddr("203.0.113.10"), port, scheme)
}

// withID is the context of a call with its tool use id (the evidence reference of its attempt).
func withID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, asmToolUseKey{}, id)
}

// ---- per tool family --------------------------------------------------------------------------------------------

// DNS family: asm_record_asset and asm_dns_query record dns_resolve (or dns_records), and nothing about ports or HTTP.
func TestASMCoverageDNSFamily(t *testing.T) {
	a := newASMActive(t, "")
	a.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
	a.look.dns["v6.asm-t.example/A"] = []string{}
	a.look.dns["www.asm-t.example/MX"] = []string{"10 mx.asm-t.example."}
	a.record("www.asm-t.example")
	a.record("cdn.asm-t.example")  // under a seed, resolves outside the owned CIDR: resolved, ok
	a.record("other.example")      // outside the seed domains: out of scope for dns_resolve
	a.record("meta.asm-t.example") // resolves into the control plane
	a.record("gone.asm-t.example") // the resolver fails: failed, never empty
	a.record("203.0.113.10")       // an IP literal is not resolved: no entry
	a.mustRefuse(a.ctx, "asm_record_asset", `{"host":"secret.asm-t.example"}`, asm.ReasonExcluded)
	a.mustOK(withID(a.ctx, "toolu_d1"), "asm_dns_query", `{"name":"www.asm-t.example"}`)
	a.mustOK(a.ctx, "asm_dns_query", `{"name":"nx.asm-t.example","type":"AAAA"}`)
	a.mustOK(a.ctx, "asm_dns_query", `{"name":"v6.asm-t.example"}`)
	a.mustOK(a.ctx, "asm_dns_query", `{"name":"www.asm-t.example","type":"MX"}`)
	a.mustRefuse(a.ctx, "asm_dns_query", `{"name":"other.example"}`, asm.ReasonOutOfScope)

	want := map[string]string{
		"dns_resolve www.asm-t.example":    "ok/",
		"dns_resolve cdn.asm-t.example":    "ok/",
		"dns_resolve other.example":        "out_of_scope/OUT_OF_SCOPE",
		"dns_resolve meta.asm-t.example":   "out_of_scope/TARGET_CONTROL_PLANE",
		"dns_resolve gone.asm-t.example":   "failed/RESOLVE_FAILED",
		"dns_resolve secret.asm-t.example": "out_of_scope/EXCLUDED",
		"dns_resolve nx.asm-t.example":     "empty/NXDOMAIN",
		"dns_resolve v6.asm-t.example":     "partial/NODATA", // the name exists; only A was asked
		"dns_records www.asm-t.example":    "ok/",
	}
	got := map[string]string{}
	for _, e := range a.coverage(a.run).Entries {
		got[e.Check+" "+e.Target] = asmCovStr(e)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("coverage\n got %v\nwant %v", got, want)
	}
	// Two calls against www (record_asset and the A query) are two attempts.
	if e := a.covEntry(a.run, asm.CheckDNS, "www.asm-t.example"); len(e.Attempts) != 2 || e.Attempts[1].Evidence != "toolu_d1" || !e.Observed {
		t.Fatalf("www attempts %+v", e)
	}
	if a.nf.count() != 0 {
		t.Fatalf("a DNS call dialled %v", a.nf.addrs())
	}
}

// A provider failure of a DNS query is failed (never empty).
func TestASMCoverageDNSProviderFailure(t *testing.T) {
	f := newASMFixture(t, "")
	ctx, run := f.run()
	f.s.asmRT().lookups = asmFailingDNS{f.look}
	f.mustRefuse(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`, asmReasonProvider)
	if e := f.covEntry(run.ID, asm.CheckDNS, "www.asm-t.example"); asmCovStr(e) != "failed/PROVIDER_ERROR" {
		t.Fatalf("entry %+v", e)
	}
}

type asmFailingDNS struct{ *asmFakeLookups }

func (asmFailingDNS) DNS(context.Context, string, string) ([]string, error) {
	return nil, errors.New("the DNS query failed")
}

// CT and RDAP family: recorded under names the capability table does not list.
func TestASMCoverageCTAndWhois(t *testing.T) {
	f := newASMFixture(t, "")
	ctx, run := f.run()
	f.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`) // no names: empty
	f.mustRefuse(ctx, "asm_ct_lookup", `{"domain":"other.example"}`, asm.ReasonOutOfScope)
	f.mustOK(ctx, "asm_whois_asn", `{"kind":"domain","query":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_whois_asn", `{"kind":"ip","query":"203.0.113.10"}`)
	f.mustRefuse(ctx, "asm_whois_asn", `{"kind":"ip","query":"203.0.113.99"}`, asm.ReasonExcluded)
	f.mustOK(ctx, "asm_whois_asn", `{"kind":"asn","query":"AS64501"}`) // an ASN is not a host: no entry
	f.mustOK(ctx, "asm_get_context", `{}`)                             // no target: no entry
	got := map[string]string{}
	for _, e := range f.coverage(run.ID).Entries {
		got[e.Check+" "+e.Target] = asmCovStr(e)
	}
	want := map[string]string{
		"ct_names asm-t.example":        "empty/",
		"ct_names other.example":        "out_of_scope/OUT_OF_SCOPE",
		"rdap_domain www.asm-t.example": "ok/",
		"rdap_ip 203.0.113.10":          "ok/",
		"rdap_ip 203.0.113.99":          "out_of_scope/EXCLUDED",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("coverage\n got %v\nwant %v", got, want)
	}
	for check := range got {
		if c, _, _ := strings.Cut(check, " "); asm.CoverageCapable(c, asm.FactAsset, "") || asm.CoverageCapable(c, asm.FactPort, "") {
			t.Fatalf("%s qualifies an absence", c)
		}
	}
}

// Active family: each step has its own entry, keyed by the host (port scan) or the endpoint it dialled; a TCP connect
// scan records no service, TLS or HTTP coverage, and DNS records no port coverage.
func TestASMCoverageActiveFamily(t *testing.T) {
	a := newASMActive(t, "")
	a.record("www.asm-t.example")
	if p := a.covPairs(a.run); fmt.Sprint(p) != "[dns_resolve www.asm-t.example]" {
		t.Fatalf("after record_asset (DNS ok): %v", p)
	}
	a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if p := a.covPairs(a.run); fmt.Sprint(p) != "[dns_resolve www.asm-t.example port_scan www.asm-t.example]" {
		t.Fatalf("after the scan (TCP open): %v", p)
	}
	if e := a.covEntry(a.run, asm.CheckPortScan, "www.asm-t.example"); asmCovStr(e) != "ok/" {
		t.Fatalf("port scan %+v", e)
	}
	a.mustOK(withID(a.ctx, "toolu_s1"), "asm_service_probe", `{"host":"www.asm-t.example","port":22}`)
	a.mustOK(a.ctx, "asm_tls_inspect", `{"host":"www.asm-t.example"}`)
	a.mustOK(withID(a.ctx, "toolu_h1"), "asm_http_fingerprint", `{"host":"www.asm-t.example","scheme":"http"}`)
	a.mustOK(withID(a.ctx, "toolu_p1"), "asm_path_check", `{"host":"www.asm-t.example","index":0,"scheme":"http"}`) // 200
	a.mustOK(withID(a.ctx, "toolu_p2"), "asm_path_check", `{"host":"www.asm-t.example","index":1,"scheme":"http"}`) // 500
	a.mustRefuse(a.ctx, "asm_service_probe", `{"host":"www.asm-t.example","port":8080}`, asmReasonPortNotOpen)      // never found open
	a.nf.mu.Lock()
	delete(a.nf.routes, "203.0.113.10:443")
	a.nf.mu.Unlock()
	a.mustRefuse(withID(a.ctx, "toolu_s2"), "asm_service_probe", `{"host":"www.asm-t.example","port":443}`, asmReasonConnect)
	a.web.setMode("redirect-out")
	a.mustOK(withID(a.ctx, "toolu_h2"), "asm_http_fingerprint", `{"host":"www.asm-t.example","scheme":"http"}`)

	ep22, ep443, ep8080, ep80 := asmEP(a, 22, ""), asmEP(a, 443, ""), asmEP(a, 8080, ""), asmEP(a, 80, "http")
	for _, k := range []string{ep22, ep443, ep8080, ep80} {
		if len(k) != 64 {
			t.Fatalf("endpoint key %q", k)
		}
	}
	want := map[string]string{
		"dns_resolve www.asm-t.example": "ok/",
		"port_scan www.asm-t.example":   "ok/",
		"service " + ep22:               "ok/",
		"service " + ep8080:             "not_run/PORT_NOT_OPEN",
		"service " + ep443:              "failed/CONNECT_FAILED",
		"tls " + ep443:                  "ok/",
		"http " + ep80:                  "partial/OUT_OF_SCOPE", // the redirect out wins over the earlier ok (precedence)
		"path " + ep80:                  "failed/HTTP_5XX",      // /boom answered 500
	}
	got := map[string]string{}
	for _, e := range a.coverage(a.run).Entries {
		got[e.Check+" "+e.Target] = asmCovStr(e)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("coverage\n got %v\nwant %v", got, want)
	}
	if e := a.covEntry(a.run, asm.CheckHTTP, ep80); len(e.Attempts) != 2 || e.Attempts[0].Outcome != asm.CoverageOK || !e.Observed {
		t.Fatalf("http attempts %+v", e)
	}
	if e := a.covEntry(a.run, asm.CheckPath, ep80); len(e.Attempts) != 2 || e.Attempts[0].Evidence != "toolu_p1" || e.Attempts[1].Evidence != "toolu_p2" {
		t.Fatalf("path attempts %+v", e)
	}
	// The endpoint keys are those of the stored observations (#384), so #381 can map facts to them.
	var obsKey string
	if err := a.s.m.pg.QueryRow(`SELECT endpoint_key FROM asm_observations WHERE schedule_id=$1 AND kind='service'`, a.sched.ID).Scan(&obsKey); err != nil || obsKey != ep22 {
		t.Fatalf("service observation endpoint %q (%v), coverage %q", obsKey, err, ep22)
	}
	if c := a.counters(); c[asmCoverageWriteFailures] != 0 {
		t.Fatalf("counters %v", c)
	}
}

// A port scan with no open port is empty; a filtered host is partial FILTERED: the ports beyond the first k were not
// probed, so it never qualifies a port absence (Detail is not empty).
func TestASMCoveragePortScanEmptyAndFiltered(t *testing.T) {
	a := newASMActive(t, asmFilterLimits)
	a.record("www.asm-t.example")
	a.record("rebind.asm-t.example") // 203.0.113.20: nothing routed, every dial refused
	a.mustOK(a.ctx, "asm_port_scan", `{"host":"rebind.asm-t.example"}`)
	if e := a.covEntry(a.run, asm.CheckPortScan, "rebind.asm-t.example"); asmCovStr(e) != "empty/" || e.Observed {
		t.Fatalf("closed host %+v", e)
	}
	fd := &asmFilterDial{nf: a.nf}
	a.s.asmRT().dial = fd.dial
	out := a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if out["stopped_early"] != asmStopFiltered {
		t.Fatalf("scan %v", out)
	}
	e := a.covEntry(a.run, asm.CheckPortScan, "www.asm-t.example")
	m := a.coverage(a.run)
	if asmCovStr(e) != "partial/FILTERED" || m.Covered(asm.CheckPortScan, "www.asm-t.example") {
		t.Fatalf("filtered host %+v", e)
	}
}

// An out-of-scope, excluded or control-plane target is out_of_scope for every active step, never ok, and nothing is
// dialled.
func TestASMCoverageOutOfScopeNeverOK(t *testing.T) {
	a := newASMActive(t, "")
	a.record("cdn.asm-t.example")
	a.record("meta.asm-t.example")
	for host, reason := range map[string]string{"cdn.asm-t.example": "OUT_OF_SCOPE", "meta.asm-t.example": "TARGET_CONTROL_PLANE",
		"secret.asm-t.example": "EXCLUDED", "203.0.113.99": "EXCLUDED"} {
		for tool, args := range asmActiveCalls(host) {
			a.mustRefuse(a.ctx, tool, args, reason)
			check, _ := asmCoveragePlan(tool, json.RawMessage(args))
			if e := a.covEntry(a.run, check, host); asmCovStr(e) != "out_of_scope/"+reason || e.Observed {
				t.Fatalf("%s %s: %+v", tool, host, e)
			}
		}
	}
	if a.nf.count() != 0 || a.cdn.hits.Load() != 0 {
		t.Fatalf("dials %v", a.nf.addrs())
	}
}

// A call that did not reach its check: a host not recorded (not_run), the run's tool budget (budget_exhausted, decided
// by asmCall's gate before the tool ran).
func TestASMCoverageRefusedBeforeTheCheck(t *testing.T) {
	a := newASMActive(t, `{"user_agent":"`+asmActiveUA+`","top_ports":5,"run_max_tool_calls":3}`)
	a.mustRefuse(a.ctx, "asm_port_scan", `{"host":"rebind.asm-t.example"}`, asmReasonUnknownAsst) // call 1
	a.record("www.asm-t.example")                                                                 // call 2
	a.mustOK(a.ctx, "asm_get_context", `{}`)                                                      // call 3
	a.mustRefuse(a.ctx, "asm_tls_inspect", `{"host":"www.asm-t.example"}`, asmReasonBudget)       // over the budget
	a.mustRefuse(a.ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`, asmReasonBudget)
	a.mustRefuse(a.ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`, asmReasonBudget)
	if e := a.covEntry(a.run, asmCheckCT, "asm-t.example"); asmCovStr(e) != "budget_exhausted/TOOL_BUDGET" {
		t.Fatalf("ct over the budget %+v", e)
	}
	// dns_resolve of www: the record_asset ok and the refused query; the refusal wins (precedence), the ok is observed.
	if e := a.covEntry(a.run, asm.CheckDNS, "www.asm-t.example"); asmCovStr(e) != "budget_exhausted/TOOL_BUDGET" || len(e.Attempts) != 2 || !e.Observed {
		t.Fatalf("dns over the budget %+v", e)
	}
	if e := a.covEntry(a.run, asm.CheckPortScan, "rebind.asm-t.example"); asmCovStr(e) != "not_run/ASSET_NOT_RECORDED" {
		t.Fatalf("not recorded %+v", e)
	}
	if e := a.covEntry(a.run, asm.CheckTLS, "www.asm-t.example"); asmCovStr(e) != "budget_exhausted/TOOL_BUDGET" {
		t.Fatalf("budget %+v", e)
	}
	if a.nf.count() != 0 {
		t.Fatalf("dials %v", a.nf.addrs())
	}
}

// The window closes while a scan dials: the call is interrupted (#334) and so is its coverage attempt.
func TestASMCoverageInterruptedCall(t *testing.T) {
	a := newASMActive(t, "")
	a.record("www.asm-t.example")
	ctx, cancel := context.WithCancelCause(a.ctx)
	defer cancel(nil)
	var once sync.Once
	a.s.asmRT().dial = func(c context.Context, network, addr string) (net.Conn, error) {
		once.Do(func() { cancel(context.DeadlineExceeded) }) // the run's window deadline
		return a.nf.dial(c, network, addr)
	}
	a.call(ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	if e := a.covEntry(a.run, asm.CheckPortScan, "www.asm-t.example"); asmCovStr(e) != "interrupted/WINDOW_CLOSED" {
		t.Fatalf("interrupted scan %+v", e)
	}
	if c := a.counters(); c["interrupted"] != 1 {
		t.Fatalf("counters %v", c)
	}
}

// A CT lookup that failed and then succeeded keeps both attempts. The effective outcome follows the model's precedence
// (failed > ok, ADR 0022 C3: the absence is not proven), and the observation of the ok attempt is kept.
func TestASMCoverageRetryKeepsBothAttempts(t *testing.T) {
	f := newASMFixture(t, "")
	ctx, run := f.run()
	f.s.asmRT().ctBackoff = []time.Duration{time.Millisecond, time.Millisecond}
	f.look.ctFail = errors.New("crt.sh: 502")
	f.mustRefuse(withID(ctx, "toolu_ct1"), "asm_ct_lookup", `{"domain":"asm-t.example"}`, asmReasonProvider)
	f.look.ctFail = nil
	f.look.ct = []string{"www.asm-t.example"}
	f.mustOK(withID(ctx, "toolu_ct2"), "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	e := f.covEntry(run.ID, asmCheckCT, "asm-t.example")
	if len(e.Attempts) != 2 || asmCovStr(asm.CoverageEntry{Outcome: e.Attempts[0].Outcome, Detail: e.Attempts[0].Detail}) != "failed/PROVIDER_ERROR" ||
		e.Attempts[0].Evidence != "toolu_ct1" || e.Attempts[1].Outcome != asm.CoverageOK || e.Attempts[1].Evidence != "toolu_ct2" {
		t.Fatalf("attempts %+v", e.Attempts)
	}
	if e.Outcome != asm.CoverageFailed || !e.Observed {
		t.Fatalf("effective %+v", e)
	}
	// The same tool use id delivered again is a replay, not a third attempt.
	f.mustOK(withID(ctx, "toolu_ct2"), "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	if e := f.covEntry(run.ID, asmCheckCT, "asm-t.example"); len(e.Attempts) != 2 {
		t.Fatalf("replay appended %+v", e.Attempts)
	}
}

// A coverage write that fails is logged and counted, never fails the call, and the run cannot end complete: it ends
// partial with coverage_missing. The in-memory mark alone has the same effect.
func TestASMCoverageWriteFailureFailsClosed(t *testing.T) {
	finish := func(f *asmFixture, ctx context.Context, run *db.ASMRun) *db.ASMRun {
		f.mustOK(ctx, "asm_finish_run", `{"summary":"done"}`)
		return f.reload(run)
	}
	// Control: every write succeeds, the run is complete.
	f := newASMFixture(t, "")
	ctx, run := f.run()
	f.look.ct = []string{"www.asm-t.example"}
	f.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	if r := finish(f, ctx, run); r.Status != db.ASMRunComplete || !r.Complete {
		t.Fatalf("control run %s %s", r.Status, r.StopReason)
	}

	f = newASMFixture(t, "")
	ctx, run = f.run()
	f.look.ct = []string{"www.asm-t.example"}
	var calls int
	f.s.asmRT().recordCov = func(context.Context, int64, asm.CoverageEntry) error {
		calls++
		return errors.New("injected: database unavailable")
	}
	out := f.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	if out["count"] != float64(1) || calls != 1 {
		t.Fatalf("result %v, %d writes", out, calls)
	}
	if c := parseASMCounters(f.reload(run).Counters); c[asmCoverageWriteFailures] != 1 || c["discovery_ok"] != 1 {
		t.Fatalf("counters %v", c)
	}
	f.s.asmRT().recordCov = nil
	if r := finish(f, ctx, run); r.Status != db.ASMRunPartial || r.Complete || r.StopReason != asm.CoverageMissing {
		t.Fatalf("run %s complete=%v stop=%s", r.Status, r.Complete, r.StopReason)
	}

	// The mark without the counter (the counter update itself failed).
	f = newASMFixture(t, "")
	ctx, run = f.run()
	f.look.ct = []string{"www.asm-t.example"}
	f.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	f.s.asmRT().markCoverageLost(run.ID)
	if r := finish(f, ctx, run); r.Status != db.ASMRunPartial || r.StopReason != asm.CoverageMissing {
		t.Fatalf("marked run %s %s", r.Status, r.StopReason)
	}
}

// Over the run's cap a new pair is refused by the database (ErrASMCoverageFull): counted as coverage_full and as a write
// failure, so the run fails closed. An attempt of an existing pair is merged and counted as truncated, not refused.
func TestASMCoverageCapRefusalIsSurfaced(t *testing.T) {
	f := newASMFixture(t, "")
	ctx, run := f.run()
	f.mustOK(withID(ctx, "toolu_c1"), "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	// The run is created with coverage support (its marker, the counter row StartASMRun writes, #381), with the
	// counter at the cap.
	if _, err := f.s.m.pg.Exec(`INSERT INTO asm_run_coverage_totals (run_id, attempts) VALUES ($2, $1)
ON CONFLICT (run_id) DO UPDATE SET attempts = EXCLUDED.attempts`, asm.MaxCoverageEntries, run.ID); err != nil {
		t.Fatal(err)
	}
	f.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
	f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`) // a new pair: refused
	c := parseASMCounters(f.reload(run).Counters)
	if c[asmCoverageFull] != 1 || c[asmCoverageWriteFailures] != 1 {
		t.Fatalf("counters %v", c)
	}
	if p := f.covPairs(run.ID); fmt.Sprint(p) != "[ct_names asm-t.example]" {
		t.Fatalf("pairs %v", p)
	}
	f.look.ct = []string{"www.asm-t.example"}
	f.mustOK(withID(ctx, "toolu_c2"), "asm_ct_lookup", `{"domain":"asm-t.example"}`) // existing pair: truncated
	if e := f.covEntry(run.ID, asmCheckCT, "asm-t.example"); len(e.Attempts) != 1 || e.AttemptsTruncated != 1 || !e.Observed {
		t.Fatalf("truncated entry %+v", e)
	}
	if c := parseASMCounters(f.reload(run).Counters); c[asmCoverageWriteFailures] != 1 {
		t.Fatalf("a truncated attempt counted as a failure: %v", c)
	}
	f.mustOK(ctx, "asm_finish_run", `{"summary":"done"}`)
	if r := f.reload(run); r.Status != db.ASMRunPartial || r.StopReason != asm.CoverageMissing {
		t.Fatalf("run %s %s", r.Status, r.StopReason)
	}
}

// A call that never started (#335 settle step) records not_run for its target; a call without a target records nothing.
func TestASMCoverageSettledNotStarted(t *testing.T) {
	f := newASMFixture(t, "")
	_, run := f.run()
	led := f.s.asmRT().openLedger(run.ID)
	led.note(asmToolUse("toolu_a", "asm_port_scan", `{"host":"www.asm-t.example"}`), false)
	led.note(asmToolUse("toolu_c", "asm_port_scan", `{"host":"WWW.asm-t.example"}`), false)
	led.note(asmToolUse("toolu_b", "asm_get_context", `{}`), false)
	led.note(asmToolResult("toolu_a", "asm_port_scan", true, "interrupted"), true)
	led.note(asmToolResult("toolu_c", "asm_port_scan", true, "interrupted"), true)
	led.note(asmToolResult("toolu_b", "asm_get_context", true, "interrupted"), true)
	dctx, cancel := context.WithCancelCause(context.Background())
	cancel(context.DeadlineExceeded)
	f.s.asmSettleCalls(context.Background(), run, dctx)
	if p := f.covPairs(run.ID); fmt.Sprint(p) != "[port_scan www.asm-t.example]" {
		t.Fatalf("pairs %v", p)
	}
	if e := f.covEntry(run.ID, asm.CheckPortScan, "www.asm-t.example"); asmCovStr(e) != "not_run/WINDOW_CLOSED" || len(e.Attempts) != 2 ||
		e.Attempts[0].Evidence != "toolu_a" || e.Attempts[1].Evidence != "toolu_c" {
		t.Fatalf("entry %+v", e)
	}
}

// S3: parallel scans of several hosts write their coverage concurrently: one port_scan entry per host with one attempt
// per call, nothing lost and no write failure.
func TestASMCoverageParallelScans(t *testing.T) {
	const n = 4
	a, _ := newASMParallel(t, asmParLimits, n, nil, 20*time.Millisecond)
	tools := a.s.asmTools()
	var scan func(ctx context.Context, h string) bool
	for _, tl := range tools {
		if tl.Name() == "asm_port_scan" {
			scan = func(ctx context.Context, h string) bool {
				res, err := tl.Call(ctx, json.RawMessage(fmt.Sprintf(`{"host":%q}`, h)), nil)
				return err == nil && !res.IsError
			}
		}
	}
	for round := range 2 {
		var wg sync.WaitGroup
		ok := make([]bool, n)
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ok[i] = scan(withID(a.ctx, fmt.Sprintf("toolu_par_%d_%d", round, i)), asmParHost(i+1))
			}()
		}
		wg.Wait()
		if slices.Contains(ok, false) {
			t.Fatalf("round %d: scans %v", round, ok)
		}
	}
	for i := 1; i <= n; i++ {
		e := a.covEntry(a.run, asm.CheckPortScan, asmParHost(i))
		if len(e.Attempts) != 2 || e.Outcome != asm.CoverageEmpty || e.Detail != "" {
			t.Fatalf("%s: %+v", asmParHost(i), e)
		}
	}
	if c := a.counters(); c[asmCoverageWriteFailures] != 0 {
		t.Fatalf("counters %v", c)
	}
}

// asmSilentServer accepts connections and never sends anything (a client-speaks-first service such as RDP).
func asmSilentServer(t *testing.T) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
	})
	return &httptest.Server{URL: "http://" + ln.Addr().String()}
}

// Service probe: a silent open port proves nothing absent (partial NO_BANNER), and a dial that times out is timeout.
func TestASMCoverageServiceSilentAndTimeout(t *testing.T) {
	a := newASMActive(t, "")
	a.record("www.asm-t.example")
	a.mustOK(a.ctx, "asm_port_scan", `{"host":"www.asm-t.example"}`)
	a.nf.route("203.0.113.10:22", asmSilentServer(t))
	a.mustOK(a.ctx, "asm_service_probe", `{"host":"www.asm-t.example","port":22}`)
	if e := a.covEntry(a.run, asm.CheckService, asmEP(a, 22, "")); asmCovStr(e) != "partial/NO_BANNER" {
		t.Fatalf("silent port %+v", e)
	}
	a.s.asmRT().dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "203.0.113.10:80" {
			return nil, &net.OpError{Op: "dial", Net: network, Err: os.ErrDeadlineExceeded}
		}
		return a.nf.dial(ctx, network, addr)
	}
	a.mustRefuse(a.ctx, "asm_service_probe", `{"host":"www.asm-t.example","port":80}`, asmReasonConnect)
	if e := a.covEntry(a.run, asm.CheckService, asmEP(a, 80, "")); asmCovStr(e) != "timeout/CONNECT_FAILED" {
		t.Fatalf("timed out dial %+v", e)
	}
}

// Path check: a redirect (not followed) proves nothing about the path: partial; a 404 is empty.
func TestASMCoveragePathCheckRedirectAndNotFound(t *testing.T) {
	a := newASMActiveScope(t, "", `{"seed_domains":["asm-t.example"],"owned_cidrs":["203.0.113.0/24"],"exclusions":{"domains":[],"ips":[]},"sensitive_paths":["/.well-known/security.txt","/"]}`)
	a.record("www.asm-t.example")
	a.web.setMode("redirect-in")
	a.mustOK(withID(a.ctx, "toolu_n"), "asm_path_check", `{"host":"www.asm-t.example","index":0,"scheme":"http"}`)
	if e := a.covEntry(a.run, asm.CheckPath, asmEP(a, 80, "http")); asmCovStr(e) != "empty/" {
		t.Fatalf("404 %+v", e)
	}
	a.mustOK(withID(a.ctx, "toolu_r"), "asm_path_check", `{"host":"www.asm-t.example","index":1,"scheme":"http"}`)
	if e := a.covEntry(a.run, asm.CheckPath, asmEP(a, 80, "http")); asmCovStr(e) != "partial/HTTP_3XX" || len(e.Attempts) != 2 {
		t.Fatalf("redirect %+v", e)
	}
}

// asmCancelLookups cancels the call's context while the provider answers (the run is stopped mid-call).
type asmCancelLookups struct {
	*asmFakeLookups
	cancel func()
}

func (l asmCancelLookups) DNS(ctx context.Context, n, typ string) ([]string, error) {
	l.cancel()
	return l.asmFakeLookups.DNS(ctx, n, typ)
}

func (l asmCancelLookups) CT(ctx context.Context, d string) ([]string, error) {
	l.cancel()
	return l.asmFakeLookups.CT(ctx, d)
}

// Passive family: a call cut while the provider answers is interrupted; a provider deadline is timeout.
func TestASMCoveragePassiveInterruptedAndTimeout(t *testing.T) {
	f := newASMFixture(t, "")
	ctx, run := f.run()
	f.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
	for _, c := range []struct{ tool, args, check, target string }{
		{"asm_dns_query", `{"name":"www.asm-t.example"}`, asm.CheckDNS, "www.asm-t.example"},
		{"asm_ct_lookup", `{"domain":"asm-t.example"}`, asmCheckCT, "asm-t.example"},
	} {
		cctx, cancel := context.WithCancel(ctx)
		f.s.asmRT().lookups = asmCancelLookups{f.look, cancel}
		f.call(cctx, c.tool, c.args)
		cancel()
		if e := f.covEntry(run.ID, c.check, c.target); asmCovStr(e) != "interrupted/STOPPED" {
			t.Fatalf("%s cut: %+v", c.tool, e)
		}
	}
	f.s.asmRT().lookups = f.look
	f.s.asmRT().ctBackoff = []time.Duration{time.Millisecond, time.Millisecond}
	f.look.ctFail = context.DeadlineExceeded
	f.mustRefuse(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`, asmReasonProvider)
	e := f.covEntry(run.ID, asmCheckCT, "asm-t.example")
	if len(e.Attempts) != 2 || e.Attempts[1].Outcome != asm.CoverageTimeout || e.Attempts[1].Detail != asmReasonProvider {
		t.Fatalf("ct timeout %+v", e)
	}
}
