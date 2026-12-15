package asm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

var allCoverageOutcomes = []CoverageOutcome{
	CoverageOK, CoverageEmpty, CoveragePartial, CoverageFailed, CoverageTimeout,
	CoverageOutOfScope, CoverageBudgetExhausted, CoverageInterrupted, CoverageNotRun,
}

const testEndpointKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func mustAdd(t *testing.T, m *CoverageManifest, e CoverageEntry) {
	t.Helper()
	if err := m.Add(e); err != nil {
		t.Fatalf("Add(%+v): %v", e, err)
	}
}

func TestCoverageOutcomeValid(t *testing.T) {
	for _, o := range allCoverageOutcomes {
		if !o.Valid() {
			t.Errorf("%q should be valid", o)
		}
	}
	for _, s := range []string{"", "OK", "Ok", "success", "not run", "not-run", "ok ", "unknown"} {
		o := CoverageOutcome(s)
		if o.Valid() {
			t.Errorf("%q should be invalid", s)
		}
		var m CoverageManifest
		if err := m.Add(CoverageEntry{Check: "asm_port_scan", Target: "www.example.test", Outcome: o}); err == nil {
			t.Errorf("Add with outcome %q: want error", s)
		}
		if len(m.Entries) != 0 {
			t.Errorf("rejected entry was stored: %+v", m.Entries)
		}
	}
}

func TestCoveragePrecedenceTable(t *testing.T) {
	want := []CoverageOutcome{
		CoverageFailed, CoverageTimeout, CoverageInterrupted, CoverageBudgetExhausted,
		CoverageOutOfScope, CoveragePartial, CoverageOK, CoverageEmpty, CoverageNotRun,
	}
	if len(want) != len(allCoverageOutcomes) {
		t.Fatal("table must list every outcome")
	}
	for i := range want {
		for j := range want {
			var m CoverageManifest
			mustAdd(t, &m, CoverageEntry{Check: "c", Target: "a.example.test", Outcome: want[i]})
			mustAdd(t, &m, CoverageEntry{Check: "c", Target: "a.example.test", Outcome: want[j]})
			got, ok := m.Outcome("c", "a.example.test")
			exp := want[min(i, j)]
			if !ok || got != exp {
				t.Errorf("%s then %s: got %q,%v want %q", want[i], want[j], got, ok, exp)
			}
			if len(m.Entries) != 1 {
				t.Errorf("%s then %s: %d entries, want 1", want[i], want[j], len(m.Entries))
			}
		}
	}
}

func TestCoverageNoSilentUpgrade(t *testing.T) {
	for _, order := range [][2]CoverageOutcome{{CoverageOK, CoverageFailed}, {CoverageFailed, CoverageOK}} {
		var m CoverageManifest
		mustAdd(t, &m, CoverageEntry{Check: "asm_port_scan", Target: "www.example.test", Outcome: order[0]})
		mustAdd(t, &m, CoverageEntry{Check: "asm_port_scan", Target: "www.example.test", Outcome: order[1]})
		if got, _ := m.Outcome("asm_port_scan", "www.example.test"); got != CoverageFailed {
			t.Errorf("%v: got %q want failed", order, got)
		}
		if m.Covered("asm_port_scan", "www.example.test") {
			t.Errorf("%v: failed must not be covered", order)
		}
	}
	// not_run never overrides an attempted outcome.
	for _, o := range allCoverageOutcomes {
		var m CoverageManifest
		mustAdd(t, &m, CoverageEntry{Check: "c", Target: "192.0.2.1", Outcome: o})
		mustAdd(t, &m, CoverageEntry{Check: "c", Target: "192.0.2.1", Outcome: CoverageNotRun})
		if got, _ := m.Outcome("c", "192.0.2.1"); got != o {
			t.Errorf("%s then not_run: got %q", o, got)
		}
	}
}

func TestCoverageCovered(t *testing.T) {
	want := map[CoverageOutcome]bool{CoverageOK: true, CoverageEmpty: true}
	for _, o := range allCoverageOutcomes {
		var m CoverageManifest
		mustAdd(t, &m, CoverageEntry{Check: "asm_dns_query", Target: "example.test", Outcome: o})
		if got := m.Covered("asm_dns_query", "example.test"); got != want[o] {
			t.Errorf("Covered(%s) = %v want %v", o, got, want[o])
		}
	}
	var m CoverageManifest
	if m.Covered("asm_dns_query", "example.test") {
		t.Error("absent entry must not be covered")
	}
	if _, ok := m.Outcome("asm_dns_query", "example.test"); ok {
		t.Error("absent entry must not have an outcome")
	}
	if m.Covered("asm_dns_query", "not a host") {
		t.Error("invalid target must not be covered")
	}
}

func TestCoverageTargetNormalization(t *testing.T) {
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "WWW.Example.TEST.", Outcome: CoverageOK})
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "www.example.test", Outcome: CoveragePartial})
	if len(m.Entries) != 1 || m.Entries[0].Target != "www.example.test" {
		t.Fatalf("entries = %+v", m.Entries)
	}
	if got, _ := m.Outcome("c", "Www.EXAMPLE.test."); got != CoveragePartial {
		t.Errorf("got %q want partial", got)
	}

	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "[2001:DB8:0:0::1]", Outcome: CoverageOK})
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "2001:db8::1", Outcome: CoverageEmpty})
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "::ffff:192.0.2.1", Outcome: CoverageOK})
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "192.0.2.1", Outcome: CoverageOK})
	if len(m.Entries) != 3 {
		t.Fatalf("entries = %+v", m.Entries)
	}
	if got, ok := m.Outcome("c", "2001:db8::1"); !ok || got != CoverageOK {
		t.Errorf("IPv6: got %q,%v want ok", got, ok)
	}
	if _, ok := m.Outcome("c", "192.0.2.1"); !ok {
		t.Error("IPv4-mapped literal not normalized")
	}

	// An endpoint key (64 lower-case hex digits) is accepted as is.
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: testEndpointKey, Outcome: CoverageOK})
	if !m.Covered("c", testEndpointKey) {
		t.Error("endpoint key target not found")
	}

	for _, bad := range []string{"", " ", "not a host", "a..example.test", "*.example.test",
		strings.ToUpper(testEndpointKey), testEndpointKey + "0", "http://example.test/"} {
		if err := m.Add(CoverageEntry{Check: "c", Target: bad, Outcome: CoverageOK}); err == nil {
			t.Errorf("target %q: want error", bad)
		}
	}
}

func TestCoverageCheckAndDetailValidation(t *testing.T) {
	ok := CoverageEntry{Check: "asm_port_scan", Target: "example.test", Outcome: CoverageFailed, Detail: "consecutive_5xx"}
	var m CoverageManifest
	mustAdd(t, &m, ok)
	mustAdd(t, &m, CoverageEntry{Check: "asm_port_scan", Target: "example.test", Outcome: CoverageFailed, Detail: strings.Repeat("a", 64)})

	for _, d := range []string{"two words", "line\nbreak", "tab\t", strings.Repeat("a", 65), "quote\"", "é", "a/b"} {
		e := ok
		e.Detail = d
		if err := m.Add(e); err == nil {
			t.Errorf("detail %q: want error", d)
		}
	}
	for _, c := range []string{"", "asm port scan", "ASM_PORT_SCAN", strings.Repeat("a", 65), "a\nb"} {
		e := ok
		e.Check = c
		if err := m.Add(e); err == nil {
			t.Errorf("check %q: want error", c)
		}
	}
}

// effectiveProjection is the manifest without its attempt history: the part that must not depend on the recording order.
func effectiveProjection(t *testing.T, m CoverageManifest) []byte {
	t.Helper()
	p := CoverageManifest{}
	for _, e := range m.Entries {
		p.Entries = append(p.Entries, CoverageEntry{Check: e.Check, Target: e.Target, Outcome: e.Outcome, Detail: e.Detail, Evidence: e.Evidence, Observed: e.Observed})
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The effective outcome, detail and Observed do not depend on the recording order; the attempts keep that order.
func TestCoverageEqualOutcomeDetailIsOrderIndependent(t *testing.T) {
	a := CoverageEntry{Check: "c", Target: "example.test", Outcome: CoverageFailed, Detail: "waf_block"}
	b := CoverageEntry{Check: "c", Target: "example.test", Outcome: CoverageFailed, Detail: "consecutive_5xx"}
	var m1, m2 CoverageManifest
	mustAdd(t, &m1, a)
	mustAdd(t, &m1, b)
	mustAdd(t, &m2, b)
	mustAdd(t, &m2, a)
	if p1, p2 := effectiveProjection(t, m1), effectiveProjection(t, m2); !bytes.Equal(p1, p2) {
		t.Errorf("order dependent:\n%s\n%s", p1, p2)
	}
	if m1.Entries[0].Detail != "consecutive_5xx" {
		t.Errorf("effective detail %q, want consecutive_5xx", m1.Entries[0].Detail)
	}
	at1, at2 := m1.Entries[0].Attempts, m2.Entries[0].Attempts
	if len(at1) != 2 || at1[0].Detail != "waf_block" || at1[1].Detail != "consecutive_5xx" || at2[0].Detail != "consecutive_5xx" || at2[1].Detail != "waf_block" {
		t.Errorf("attempts not kept in recording order: %+v / %+v", at1, at2)
	}
}

// The same recording gives byte-identical JSON, entries sorted by check and target; a shuffled recording gives the same
// effective projection (only the attempt order follows the recording).
func TestCoverageJSONDeterministic(t *testing.T) {
	var entries []CoverageEntry
	for i, o := range allCoverageOutcomes {
		for j, check := range []string{"asm_tls_inspect", "asm_dns_query", "asm_port_scan"} {
			entries = append(entries, CoverageEntry{Check: check, Target: fmt.Sprintf("h%d.example.test", (i+j)%4), Outcome: o})
		}
	}
	entries = append(entries, CoverageEntry{Check: "asm_port_scan", Target: "192.0.2.7", Outcome: CoverageOK},
		CoverageEntry{Check: "asm_port_scan", Target: "2001:db8::7", Outcome: CoverageTimeout, Detail: "deadline", Evidence: "run-1-ev-7"})

	build := func(es []CoverageEntry) CoverageManifest {
		var m CoverageManifest
		for _, e := range es {
			mustAdd(t, &m, e)
		}
		return m
	}
	var want, wantProj []byte
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 20; round++ {
		rng.Shuffle(len(entries), func(i, j int) { entries[i], entries[j] = entries[j], entries[i] })
		m := build(entries)
		got, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		again, err := json.Marshal(build(entries))
		if err != nil || !bytes.Equal(got, again) {
			t.Fatalf("round %d: the same recording gave different JSON:\n%s\n%s", round, got, again)
		}
		proj := effectiveProjection(t, m)
		if round == 0 {
			want, wantProj = got, proj
			continue
		}
		if !bytes.Equal(proj, wantProj) {
			t.Fatalf("round %d: the effective coverage differs:\n%s\n%s", round, proj, wantProj)
		}
	}
	var decoded struct {
		Entries []CoverageEntry `json:"entries"`
	}
	if err := json.Unmarshal(want, &decoded); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(decoded.Entries); i++ {
		p, c := decoded.Entries[i-1], decoded.Entries[i]
		if p.Check > c.Check || p.Check == c.Check && p.Target >= c.Target {
			t.Fatalf("not sorted at %d: %+v then %+v", i, p, c)
		}
	}
	for _, e := range decoded.Entries {
		for i := 1; i < len(e.Attempts); i++ {
			if e.Attempts[i].Seq <= e.Attempts[i-1].Seq {
				t.Fatalf("attempts of (%s, %s) not in seq order: %+v", e.Check, e.Target, e.Attempts)
			}
		}
	}
	var empty CoverageManifest
	if got, _ := json.Marshal(empty); string(got) != `{"entries":[]}` {
		t.Errorf("empty manifest = %s", got)
	}
}

func TestCoverageValidate(t *testing.T) {
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "example.test", Outcome: CoverageOK})
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]CoverageEntry{
		"unknown outcome":  {{Check: "c", Target: "example.test", Outcome: "great"}},
		"unnormalized":     {{Check: "c", Target: "Example.TEST.", Outcome: CoverageOK}},
		"invalid target":   {{Check: "c", Target: "not a host", Outcome: CoverageOK}},
		"bad detail":       {{Check: "c", Target: "example.test", Outcome: CoverageOK, Detail: "free text"}},
		"duplicate target": {{Check: "c", Target: "example.test", Outcome: CoverageOK}, {Check: "c", Target: "example.test", Outcome: CoverageFailed}},
	} {
		m := CoverageManifest{Entries: bad}
		if err := m.Validate(); err == nil {
			t.Errorf("%s: want error", name)
		}
		if _, err := json.Marshal(m); err == nil {
			t.Errorf("%s: marshal want error", name)
		}
	}
}

func TestCoverageEntryCap(t *testing.T) {
	var m CoverageManifest
	for i := 0; i < MaxCoverageEntries; i++ {
		if err := m.Add(CoverageEntry{Check: "c", Target: fmt.Sprintf("h%d.example.test", i), Outcome: CoverageOK}); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
	}
	err := m.Add(CoverageEntry{Check: "c", Target: "overflow.example.test", Outcome: CoverageOK})
	if err == nil {
		t.Fatal("cap+1: want error")
	}
	if len(m.Entries) != MaxCoverageEntries {
		t.Fatalf("len = %d", len(m.Entries))
	}
	// Merging into an existing entry at the cap is still allowed.
	if err := m.Add(CoverageEntry{Check: "c", Target: "h0.example.test", Outcome: CoverageFailed}); err != nil {
		t.Fatalf("merge at cap: %v", err)
	}
	if got, _ := m.Outcome("c", "h0.example.test"); got != CoverageFailed {
		t.Errorf("merge at cap: got %q", got)
	}
	over := CoverageManifest{Entries: make([]CoverageEntry, MaxCoverageEntries+1)}
	if err := over.Validate(); err == nil {
		t.Error("Validate over cap: want error")
	}
}

func TestCoverageExternallyBuiltEntriesAreIndexed(t *testing.T) {
	m := CoverageManifest{Entries: []CoverageEntry{{Check: "c", Target: "example.test", Outcome: CoverageOK}}}
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "EXAMPLE.test", Outcome: CoverageTimeout})
	if len(m.Entries) != 1 {
		t.Fatalf("entries = %+v", m.Entries)
	}
	if got, _ := m.Outcome("c", "example.test"); got != CoverageTimeout {
		t.Errorf("got %q", got)
	}
}
