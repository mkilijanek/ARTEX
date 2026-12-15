package asm

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

// Attempt retention (ADR 0022 clarification 3): every attempt is kept and auditable, the effective outcome is the
// precedence over the attempts, and a positive observation is never discarded because another attempt failed.

// A failed attempt followed by a successful retry: effective failed, Observed true, both attempts kept in order.
func TestCoverageFailedThenOKRetryIsAuditable(t *testing.T) {
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: "asm_http", Target: "www.example.test", Outcome: CoverageFailed, Detail: "consecutive_5xx", Evidence: "run-1-a1"})
	mustAdd(t, &m, CoverageEntry{Check: "asm_http", Target: "www.example.test", Outcome: CoverageOK, Evidence: "run-1-a2"})
	if o, _ := m.Outcome("asm_http", "www.example.test"); o != CoverageFailed {
		t.Errorf("effective %s, want failed", o)
	}
	if m.Covered("asm_http", "www.example.test") {
		t.Error("a pair with a failed attempt is covered")
	}
	if !m.Observed("asm_http", "www.example.test") {
		t.Error("the successful retry is not observed")
	}
	want := []CoverageAttempt{
		{Seq: 1, Outcome: CoverageFailed, Detail: "consecutive_5xx", Evidence: "run-1-a1"},
		{Seq: 2, Outcome: CoverageOK, Evidence: "run-1-a2"},
	}
	e := m.Entries[0]
	if !reflect.DeepEqual(e.Attempts, want) || e.AttemptsTruncated != 0 || e.Evidence != "run-1-a1" {
		t.Errorf("entry %+v, want attempts %+v", e, want)
	}
}

// ok then timeout: effective timeout, Observed true.
func TestCoverageOKThenTimeoutKeepsTheObservation(t *testing.T) {
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: "asm_tls", Target: "192.0.2.5", Outcome: CoverageOK})
	mustAdd(t, &m, CoverageEntry{Check: "asm_tls", Target: "192.0.2.5", Outcome: CoverageTimeout})
	if o, _ := m.Outcome("asm_tls", "192.0.2.5"); o != CoverageTimeout {
		t.Errorf("effective %s, want timeout", o)
	}
	if !m.Observed("asm_tls", "192.0.2.5") {
		t.Error("the ok attempt was discarded")
	}
	if n := len(m.Entries[0].Attempts); n != 2 {
		t.Errorf("%d attempts, want 2", n)
	}
	// Observed needs an ok attempt: empty, partial or failed attempts are not observations.
	mustAdd(t, &m, CoverageEntry{Check: "asm_tls", Target: "192.0.2.6", Outcome: CoverageEmpty})
	mustAdd(t, &m, CoverageEntry{Check: "asm_tls", Target: "192.0.2.6", Outcome: CoveragePartial})
	if m.Observed("asm_tls", "192.0.2.6") || m.Observed("asm_tls", "192.0.2.99") {
		t.Error("observed without an ok attempt")
	}
}

// An attempt identical to a retained one (outcome, detail, evidence) is a replay and changes nothing; the same outcome
// with another evidence reference is a new attempt.
func TestCoverageReplayedAttemptIsANoOp(t *testing.T) {
	var m CoverageManifest
	a := CoverageEntry{Check: "c", Target: "example.test", Outcome: CoverageFailed, Evidence: "ev-1"}
	mustAdd(t, &m, a)
	before, _ := json.Marshal(m)
	mustAdd(t, &m, a)
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "EXAMPLE.test.", Outcome: CoverageFailed, Evidence: "ev-1"})
	if after, _ := json.Marshal(m); string(after) != string(before) {
		t.Errorf("a replay changed the manifest:\n%s\n%s", before, after)
	}
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "example.test", Outcome: CoverageFailed, Evidence: "ev-2"})
	if n := len(m.Entries[0].Attempts); n != 2 {
		t.Errorf("%d attempts, want 2 (a retry with its own evidence is a new attempt)", n)
	}
}

// The per-pair cap is explicit: attempts beyond MaxCoverageAttempts are counted, still decide the effective outcome
// and Observed, and keep their place in the sequence numbers.
func TestCoverageAttemptCapIsExplicit(t *testing.T) {
	var m CoverageManifest
	for i := 0; i < MaxCoverageAttempts; i++ {
		mustAdd(t, &m, CoverageEntry{Check: "c", Target: "example.test", Outcome: CoverageEmpty, Evidence: fmt.Sprintf("ev-%d", i)})
	}
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "example.test", Outcome: CoverageOK, Evidence: "late-ok"})
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "example.test", Outcome: CoverageFailed, Evidence: "late-failed"})
	e := m.Entries[0]
	if len(e.Attempts) != MaxCoverageAttempts || e.AttemptsTruncated != 2 {
		t.Fatalf("%d attempts and %d truncated, want %d and 2", len(e.Attempts), e.AttemptsTruncated, MaxCoverageAttempts)
	}
	if e.Outcome != CoverageFailed || e.Evidence != "late-failed" {
		t.Errorf("effective %s/%s, want the truncated failed attempt", e.Outcome, e.Evidence)
	}
	if !m.Observed("c", "example.test") {
		t.Error("the truncated ok attempt was discarded")
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		Entries []CoverageEntry `json:"entries"`
	}
	if err := json.Unmarshal(b, &back); err != nil || back.Entries[0].AttemptsTruncated != 2 {
		t.Errorf("attempts_truncated is not in the JSON: %s", b)
	}
	// The next retained attempt of another pair is numbered from 1; this pair's next would be 19.
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "other.example.test", Outcome: CoverageOK})
	if m.Entries[1].Attempts[0].Seq != 1 {
		t.Errorf("seq %d, want 1", m.Entries[1].Attempts[0].Seq)
	}
}

// The manifest bound counts attempts: when the retained attempts reach MaxCoverageEntries, a new pair is ErrCoverageFull
// and an attempt of an existing pair is merged and counted as truncated.
func TestCoverageManifestBoundCountsAttempts(t *testing.T) {
	var m CoverageManifest
	pairs := MaxCoverageEntries / MaxCoverageAttempts
	for i := 0; i < pairs; i++ {
		for j := 0; j < MaxCoverageAttempts; j++ {
			mustAdd(t, &m, CoverageEntry{Check: "c", Target: fmt.Sprintf("h%d.example.test", i), Outcome: CoverageEmpty, Evidence: fmt.Sprintf("e%d", j)})
		}
	}
	if len(m.Entries) != pairs || pairs*MaxCoverageAttempts != MaxCoverageEntries {
		t.Fatalf("setup: %d pairs", len(m.Entries))
	}
	if err := m.Add(CoverageEntry{Check: "c", Target: "new.example.test", Outcome: CoverageOK}); !errors.Is(err, ErrCoverageFull) {
		t.Errorf("a new pair at the attempt bound: %v, want ErrCoverageFull", err)
	}
	if len(m.Entries) != pairs {
		t.Errorf("the refused pair was stored")
	}
	// At the bound, an attempt of an existing pair (with room in its own cap) is merged and counted as truncated.
	m2 := CoverageManifest{}
	for i := 0; i < MaxCoverageEntries; i++ {
		mustAdd(t, &m2, CoverageEntry{Check: "c", Target: fmt.Sprintf("h%d.example.test", i), Outcome: CoverageOK})
	}
	mustAdd(t, &m2, CoverageEntry{Check: "c", Target: "h0.example.test", Outcome: CoverageFailed})
	e := m2.Entries[0]
	if e.Outcome != CoverageFailed || len(e.Attempts) != 1 || e.AttemptsTruncated != 1 || !e.Observed {
		t.Errorf("at the bound: %+v, want failed, 1 retained, 1 truncated, observed", e)
	}
}

// Validate refuses attempt histories that do not match the effective fields.
func TestCoverageValidateAttempts(t *testing.T) {
	ok := CoverageAttempt{Seq: 1, Outcome: CoverageOK}
	failed := CoverageAttempt{Seq: 2, Outcome: CoverageFailed}
	good := CoverageEntry{Check: "c", Target: "example.test", Outcome: CoverageFailed, Observed: true, Attempts: []CoverageAttempt{ok, failed}}
	if err := (CoverageManifest{Entries: []CoverageEntry{good}}).Validate(); err != nil {
		t.Fatalf("a consistent entry: %v", err)
	}
	for name, mut := range map[string]func(*CoverageEntry){
		"effective not the precedence": func(e *CoverageEntry) { e.Outcome = CoverageOK },
		"observed lost":                func(e *CoverageEntry) { e.Observed = false },
		"observed without ok":          func(e *CoverageEntry) { e.Attempts = []CoverageAttempt{failed} },
		"seq not increasing": func(e *CoverageEntry) {
			e.Attempts = []CoverageAttempt{{Seq: 2, Outcome: CoverageOK}, {Seq: 2, Outcome: CoverageFailed}}
		},
		"seq beyond the count":       func(e *CoverageEntry) { e.Attempts = []CoverageAttempt{ok, {Seq: 5, Outcome: CoverageFailed}} },
		"repeated attempt":           func(e *CoverageEntry) { e.Attempts = []CoverageAttempt{ok, {Seq: 2, Outcome: CoverageOK}} },
		"unknown attempt outcome":    func(e *CoverageEntry) { e.Attempts[1].Outcome = "great" },
		"bad evidence":               func(e *CoverageEntry) { e.Attempts[1].Evidence = "a b" },
		"negative truncation":        func(e *CoverageEntry) { e.AttemptsTruncated = -1 },
		"truncated without attempts": func(e *CoverageEntry) { e.Attempts, e.AttemptsTruncated = nil, 1 },
		"too many attempts": func(e *CoverageEntry) {
			e.Attempts = nil
			for i := 0; i <= MaxCoverageAttempts; i++ {
				e.Attempts = append(e.Attempts, CoverageAttempt{Seq: i + 1, Outcome: CoverageFailed, Evidence: fmt.Sprintf("e%d", i)})
			}
		},
		"retained beats effective with truncation": func(e *CoverageEntry) { e.Outcome, e.AttemptsTruncated = CoverageOK, 1 },
	} {
		e := good
		e.Attempts = append([]CoverageAttempt(nil), good.Attempts...)
		mut(&e)
		if err := (CoverageManifest{Entries: []CoverageEntry{e}}).Validate(); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	// An input attempt never carries a history.
	var m CoverageManifest
	if err := m.Add(CoverageEntry{Check: "c", Target: "example.test", Outcome: CoverageOK, Attempts: []CoverageAttempt{ok}}); err == nil {
		t.Error("an input with attempts was accepted")
	}
	if err := m.Add(CoverageEntry{Check: "c", Target: "example.test", Outcome: CoverageOK, Evidence: "x;y"}); err == nil {
		t.Error("a bad evidence reference was accepted")
	}
}

// A manifest rebuilt from its JSON (as a store reads it back) validates and keeps merging with the same rule.
func TestCoverageRoundTripKeepsMerging(t *testing.T) {
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "example.test", Outcome: CoverageFailed})
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "example.test", Outcome: CoverageOK})
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var back CoverageManifest
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Entries, m.Entries) {
		t.Fatalf("round trip:\n%+v\n%+v", back.Entries, m.Entries)
	}
	mustAdd(t, &back, CoverageEntry{Check: "c", Target: "example.test", Outcome: CoverageTimeout})
	mustAdd(t, &m, CoverageEntry{Check: "c", Target: "example.test", Outcome: CoverageTimeout})
	if !reflect.DeepEqual(back.Entries, m.Entries) {
		t.Errorf("after a merge:\n%+v\n%+v", back.Entries, m.Entries)
	}
}
