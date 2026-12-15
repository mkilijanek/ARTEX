package server

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// asmFindingCheck ties a finding to one capable check target that observed it in the run, or to nothing (#468).
func TestASMFindingCheckMapping(t *testing.T) {
	const sched = int64(7)
	host := "app.asm-t.example"
	ip1, ip2 := netip.MustParseAddr("203.0.113.30"), netip.MustParseAddr("203.0.113.31")
	key := func(ip netip.Addr, port int, scheme string) string {
		k := asmEndpointTarget(sched, host, ip, port, scheme)
		if k == "" {
			t.Fatalf("no endpoint key for %s %d %s", ip, port, scheme)
		}
		return k
	}
	man := func(es ...asm.CoverageEntry) asm.CoverageManifest {
		var m asm.CoverageManifest
		for _, e := range es {
			if err := m.Add(e); err != nil {
				t.Fatal(err)
			}
		}
		return m
	}
	one := asm.Asset{Host: host, IPs: []string{ip1.String()}}
	two := asm.Asset{Host: host, IPs: []string{ip1.String(), ip2.String()}}
	tls443 := key(ip1, 443, "")
	cases := []struct {
		name  string
		a     asm.Asset
		class asm.FindingClass
		port  int
		proto string
		m     asm.CoverageManifest
		check string // "": no mapping
		tgt   string
	}{
		{name: "tls observed", a: one, class: asm.ClassCertInvalid, port: 443, m: man(asm.CoverageEntry{Check: asm.CheckTLS, Target: tls443, Outcome: asm.CoverageOK}), check: asm.CheckTLS, tgt: tls443},
		{name: "retry keeps the observation", a: one, class: asm.ClassCertInvalid, port: 443, proto: "tcp", m: man(
			asm.CoverageEntry{Check: asm.CheckTLS, Target: tls443, Outcome: asm.CoverageFailed},
			asm.CoverageEntry{Check: asm.CheckTLS, Target: tls443, Outcome: asm.CoverageOK}), check: asm.CheckTLS, tgt: tls443},
		{name: "no port", a: one, class: asm.ClassCertInvalid, port: 0, m: man(asm.CoverageEntry{Check: asm.CheckTLS, Target: tls443, Outcome: asm.CoverageOK})},
		{name: "udp", a: one, class: asm.ClassCertInvalid, port: 443, proto: "udp", m: man(asm.CoverageEntry{Check: asm.CheckTLS, Target: tls443, Outcome: asm.CoverageOK})},
		{name: "class no check re-tests", a: one, class: asm.ClassBrandedUnverify, port: 443, m: man(asm.CoverageEntry{Check: asm.CheckTLS, Target: tls443, Outcome: asm.CoverageOK})},
		{name: "check observed nothing", a: one, class: asm.ClassCertInvalid, port: 443, m: man(asm.CoverageEntry{Check: asm.CheckTLS, Target: tls443, Outcome: asm.CoverageEmpty})},
		{name: "check failed", a: one, class: asm.ClassCertInvalid, port: 443, m: man(asm.CoverageEntry{Check: asm.CheckTLS, Target: tls443, Outcome: asm.CoverageFailed})},
		{name: "only an unrelated check observed", a: one, class: asm.ClassCertInvalid, port: 443, m: man(
			asm.CoverageEntry{Check: asm.CheckService, Target: tls443, Outcome: asm.CoverageOK},
			asm.CoverageEntry{Check: asm.CheckPortScan, Target: host, Outcome: asm.CoverageOK})},
		{name: "another port", a: one, class: asm.ClassCertInvalid, port: 8443, m: man(asm.CoverageEntry{Check: asm.CheckTLS, Target: tls443, Outcome: asm.CoverageOK})},
		{name: "http scheme", a: one, class: asm.ClassMissingHeaders, port: 80, m: man(asm.CoverageEntry{Check: asm.CheckHTTP, Target: key(ip1, 80, "http"), Outcome: asm.CoverageOK}), check: asm.CheckHTTP, tgt: key(ip1, 80, "http")},
		{name: "most specific check", a: one, class: asm.ClassExposedAdminPanel, port: 443, m: man(
			asm.CoverageEntry{Check: asm.CheckHTTP, Target: key(ip1, 443, "https"), Outcome: asm.CoverageOK},
			asm.CoverageEntry{Check: asm.CheckPath, Target: key(ip1, 443, "https"), Outcome: asm.CoverageOK}), check: asm.CheckPath, tgt: key(ip1, 443, "https")},
		{name: "less specific check when the specific one observed nothing", a: one, class: asm.ClassExposedAdminPanel, port: 443, m: man(
			asm.CoverageEntry{Check: asm.CheckHTTP, Target: key(ip1, 443, "https"), Outcome: asm.CoverageOK},
			asm.CoverageEntry{Check: asm.CheckPath, Target: key(ip1, 443, "https"), Outcome: asm.CoverageEmpty}), check: asm.CheckHTTP, tgt: key(ip1, 443, "https")},
		{name: "one of two addresses", a: two, class: asm.ClassExposedRDP, port: 3389, m: man(asm.CoverageEntry{Check: asm.CheckService, Target: key(ip2, 3389, ""), Outcome: asm.CoverageOK}), check: asm.CheckService, tgt: key(ip2, 3389, "")},
		{name: "ambiguous: both addresses observed", a: two, class: asm.ClassExposedRDP, port: 3389, m: man(
			asm.CoverageEntry{Check: asm.CheckService, Target: key(ip1, 3389, ""), Outcome: asm.CoverageOK},
			asm.CoverageEntry{Check: asm.CheckService, Target: key(ip2, 3389, ""), Outcome: asm.CoverageOK})},
		{name: "ambiguous: both schemes observed", a: one, class: asm.ClassMissingHeaders, port: 8080, m: man(
			asm.CoverageEntry{Check: asm.CheckHTTP, Target: key(ip1, 8080, "http"), Outcome: asm.CoverageOK},
			asm.CoverageEntry{Check: asm.CheckHTTP, Target: key(ip1, 8080, "https"), Outcome: asm.CoverageOK})},
		{name: "another schedule's key", a: one, class: asm.ClassCertInvalid, port: 443, m: man(asm.CoverageEntry{Check: asm.CheckTLS, Target: asmEndpointTarget(sched+1, host, ip1, 443, ""), Outcome: asm.CoverageOK})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := asmFindingCheck(sched, c.a, c.class, c.port, c.proto, c.m)
			if c.check == "" {
				if got != nil {
					t.Fatalf("mapped %+v, want none", got)
				}
				return
			}
			want := asm.FindingCheck{Version: asm.FindingCheckVersion, Class: c.class, Check: c.check, Target: c.tgt, Producer: asm.FindingProducerModel}
			if got == nil || *got != want {
				t.Fatalf("mapped %+v, want %+v", got, want)
			}
		})
	}
}

// Evidence references of a model tool call (its tool use id) and of a fingerprint executor step (asmStepEvidence).
const (
	asmTestModelRef = "toolu_01findingcheck"
	asmTestExecRef  = "work-0123456789abcdef0123456789abcdef-1-s0"
)

// asmFindingRunPass is one complete coverage run after the baseline: it records www and old again (both observed) and
// records the given tls outcome on old's endpoint with evidence reference ref (tls "": none). The model does not
// report the findings again.
func asmFindingRunPass(f *asmFixture, cov *asmCovRuns, tlsKey string, tls asm.CoverageOutcome, ref string) *db.ASMRun {
	f.t.Helper()
	ctx, run := f.run()
	cov.mark(run)
	f.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_record_asset", `{"host":"`+asmCovOld+`"}`)
	f.asmCover(run, asm.CheckDNS, "www.asm-t.example", asm.CoverageOK, "")
	f.asmCover(run, asm.CheckDNS, asmCovOld, asm.CoverageOK, "")
	if tls != "" {
		if err := f.s.m.pg.RecordASMCoverage(context.Background(), run.ID, asm.CoverageEntry{Check: asm.CheckTLS, Target: tlsKey, Outcome: tls, Evidence: ref}); err != nil {
			f.t.Fatal(err)
		}
	}
	if out := f.mustOK(ctx, "asm_finish_run", `{"summary":"pass"}`); out["status"] != "complete" {
		f.t.Fatalf("finish: %v", out)
	}
	return run
}

func asmFindingsOf(f *asmFixture, run *db.ASMRun) map[string]asm.Finding {
	f.t.Helper()
	snap, err := asm.ParseSnapshot(nil, []byte(f.artifact(run, "findings.json")))
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[string]asm.Finding{}
	for _, x := range snap.Findings {
		out[x.ID] = x
	}
	return out
}

// #468 end to end: asm_record_finding stores the tls check and endpoint of a finding the run's TLS inspection observed
// in findings.json, and leaves a finding no check observed unmapped. Run after run, the mapped finding counts only the
// qualifying misses of its own check on its own endpoint that the model made (a clean executor-only or LLM-off check is
// producer_not_run), keeps its counter through a failed or interrupted check, and is resolved at the threshold (2); the
// unmapped one stays no_target and is never resolved.
func TestASMFindingCheckResolution(t *testing.T) {
	f := newASMFixture(t, "")
	var cov asmCovRuns
	cov.install(f)

	ctx, base := f.run()
	cov.mark(base)
	f.look.dns["www.asm-t.example/A"] = []string{"203.0.113.10"}
	f.res.names[asmCovOld] = []string{"203.0.113.20"}
	f.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	f.mustOK(ctx, "asm_dns_query", `{"name":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	f.mustOK(ctx, "asm_record_asset", `{"host":"`+asmCovOld+`"}`)
	f.asmCover(base, asm.CheckDNS, "www.asm-t.example", asm.CoverageOK, "")
	f.asmCover(base, asm.CheckDNS, asmCovOld, asm.CoverageOK, "")
	tlsKey := asmEndpointTarget(base.ScheduleID, asmCovOld, netip.MustParseAddr("203.0.113.20"), 443, "")
	if tlsKey == "" {
		t.Fatal("no endpoint key")
	}
	// The TLS inspection of old:443 observed the certificate (as asm_tls_inspect records it, #378).
	f.asmCover(base, asm.CheckTLS, tlsKey, asm.CoverageOK, "")
	mapped := f.mustOK(ctx, "asm_record_finding", `{"asset":"`+asmCovOld+`","class":"certificate_expired_or_untrusted","port":443,"title":"expired cert","evidence":"notAfter in the past"}`)["id"].(string)
	// The model's own claim about port 80: no check of this run observed it.
	unmapped := f.mustOK(ctx, "asm_record_finding", `{"asset":"`+asmCovOld+`","class":"missing_security_headers_login","port":80,"title":"no headers","evidence":"the model says so"}`)["id"].(string)
	if out := f.mustOK(ctx, "asm_finish_run", `{"summary":"base"}`); out["status"] != "complete" {
		t.Fatalf("baseline: %v", out)
	}
	fs := asmFindingsOf(f, base)
	want := asm.FindingCheck{Version: asm.FindingCheckVersion, Class: asm.ClassCertInvalid, Check: asm.CheckTLS, Target: tlsKey, Producer: asm.FindingProducerModel}
	if c := fs[mapped].Coverage; c == nil || *c != want {
		t.Fatalf("mapped finding coverage %+v, want %+v", c, want)
	}
	if c := fs[unmapped].Coverage; c != nil {
		t.Fatalf("unmapped finding coverage %+v, want none", c)
	}
	if raw := f.artifact(base, "findings.json"); !strings.Contains(raw, `"coverage": {`) {
		t.Fatalf("findings.json:\n%s", raw)
	}

	steps := []struct {
		name     string
		tls      asm.CoverageOutcome
		ref      string // the tls attempt's evidence reference ("": the model's)
		missed   int    // the mapped finding's missed_runs after the run
		reason   string
		pending  bool
		resolved bool
	}{
		// Executor-only or LLM-off runs: the check ran clean, but the model did not look again (ADR 0022 C1).
		{name: "executor only", tls: asm.CoverageEmpty, ref: asmTestExecRef, missed: 0, reason: asm.AbsenceReasonProducerNotRun},
		{name: "llm off, no reference", tls: asm.CoverageOK, ref: "-", missed: 0, reason: asm.AbsenceReasonProducerNotRun},
		{name: "tls failed", tls: asm.CoverageFailed, missed: 0, reason: asm.AbsenceReasonFailed},
		{name: "qualifying miss", tls: asm.CoverageEmpty, missed: 1, pending: true},
		{name: "executor only again", tls: asm.CoverageOK, ref: asmTestExecRef, missed: 1, reason: asm.AbsenceReasonProducerNotRun},
		{name: "tls interrupted", tls: asm.CoverageInterrupted, missed: 1, reason: asm.AbsenceReasonIncomplete},
		{name: "no tls entry", missed: 1, reason: asm.AbsenceReasonNoEntry},
		{name: "threshold", tls: asm.CoverageOK, missed: 2, resolved: true},
	}
	for _, s := range steps {
		ref := s.ref
		switch ref {
		case "":
			ref = asmTestModelRef
		case "-":
			ref = ""
		}
		run := asmFindingRunPass(f, &cov, tlsKey, s.tls, ref)
		ch, _ := f.changesOf(run)
		got := asmFindingsOf(f, run)
		m := got[mapped]
		if s.resolved {
			if m.Status != asm.StatusResolved || len(ch.ResolvedFindings) != 1 || ch.ResolvedFindings[0].ID != mapped {
				t.Fatalf("%s: status %s resolved %+v, want resolved", s.name, m.Status, ch.ResolvedFindings)
			}
		} else if m.Status != asm.StatusExisting || m.MissedRuns != s.missed || len(ch.ResolvedFindings) != 0 {
			t.Fatalf("%s: %+v resolved %+v, want existing with missed_runs %d", s.name, m, ch.ResolvedFindings, s.missed)
		}
		if m.Coverage == nil || *m.Coverage != want {
			t.Fatalf("%s: mapping not carried: %+v", s.name, m.Coverage)
		}
		if s.pending != (len(ch.PendingResolution) == 1 && ch.PendingResolution[0].ID == mapped) {
			t.Fatalf("%s: pending %+v", s.name, ch.PendingResolution)
		}
		var mappedReason, unmappedReason string
		for _, u := range unverifiedOf(ch, asm.FactFinding, asmCovOld) {
			switch u.FindingID {
			case mapped:
				mappedReason = u.Reason
				if u.MissedRuns != s.missed {
					t.Fatalf("%s: unverified missed_runs %d, want %d", s.name, u.MissedRuns, s.missed)
				}
			case unmapped:
				unmappedReason = u.Reason
			}
		}
		if mappedReason != s.reason {
			t.Fatalf("%s: mapped finding unverified reason %q, want %q (%+v)", s.name, mappedReason, s.reason, ch.Unverified)
		}
		if unmappedReason != asm.AbsenceReasonNoTarget || got[unmapped].Status != asm.StatusExisting || got[unmapped].MissedRuns != 0 {
			t.Fatalf("%s: unmapped finding %+v reason %q, want existing no_target", s.name, got[unmapped], unmappedReason)
		}
		sum := f.artifact(run, "summary.md")
		if s.pending != strings.Contains(sum, "- Findings pending resolution (qualifying misses below the threshold of 2 runs): 1") {
			t.Fatalf("%s: summary.md:\n%s", s.name, sum)
		}
	}
}

// asmModelAttempt tells a model tool call's attempt from the deterministic executors' (#468).
func TestASMModelAttempt(t *testing.T) {
	for ref, want := range map[string]bool{
		// Real tool use ids of the providers.
		asmTestModelRef: true, "toolu_01A09q90qw90lq917835lq9": true, "call_abc123": true, "call_DgKs9Ac3_zr-1": true,
		// The executors, no reference, and unknown or future forms: never the model's.
		asmTestExecRef: false, "work-0123456789abcdef0123456789abcdef-2": false, "scan-0123456789abcdef0123456789abcdef-1": false, "": false,
		"doc-0123456789abcdef": false, "foo": false, "toolu_": false, "xtoolu_01abc": false, "fc_0123abc": false, "srvtoolu_01abc": false,
		"toolu_01abc!": false, "toolu_" + strings.Repeat("a", 121): false,
	} {
		if got := asmModelAttempt(asm.CoverageAttempt{Outcome: asm.CoverageOK, Evidence: ref}); got != want {
			t.Errorf("asmModelAttempt(%q) = %v, want %v", ref, got, want)
		}
	}
}
