package asm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// coverage.json (issue #379): a bounded, deterministic document of the run's coverage manifest.

type coverageDoc struct {
	Schema            string                  `json:"schema"`
	RunID             int64                   `json:"run_id"`
	CoverageVersion   int                     `json:"coverage_version"`
	Available         bool                    `json:"available"`
	CoverageError     string                  `json:"coverage_error"`
	EntriesTotal      int                     `json:"entries_total"`
	AttemptsRetained  int                     `json:"attempts_retained"`
	AttemptsTruncated int                     `json:"attempts_truncated"`
	Totals            map[CoverageOutcome]int `json:"totals"`
	Checks            []CoverageCheckTotals   `json:"checks"`
	Truncated         bool                    `json:"truncated"`
	EntriesOmitted    int                     `json:"entries_omitted"`
	Entries           []CoverageEntry         `json:"entries"`
}

func decodeCoverageDoc(t *testing.T, b []byte) coverageDoc {
	t.Helper()
	if !json.Valid(b) {
		t.Fatalf("not valid JSON: %s", b)
	}
	var d coverageDoc
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		t.Fatalf("decode: %v\n%s", err, b)
	}
	return d
}

// coverageArtifactManifest: two checks, a retried pair (failed then ok), a pair over the attempt cap, endpoint keys.
func coverageArtifactManifest(t *testing.T) *CoverageManifest {
	t.Helper()
	var m CoverageManifest
	mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: "b.example.test", Outcome: CoverageEmpty})
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "www.example.test", Outcome: CoverageFailed, Detail: "consecutive_5xx", Evidence: "run-1-a1"})
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "www.example.test", Outcome: CoverageOK, Evidence: "run-1-a2"})
	mustAdd(t, &m, CoverageEntry{Check: CheckPortScan, Target: "192.0.2.5", Outcome: CoverageOK})
	for i := 0; i < MaxCoverageAttempts+3; i++ {
		mustAdd(t, &m, CoverageEntry{Check: CheckHTTP, Target: strings.Repeat("ab", 32), Outcome: CoverageTimeout, Evidence: fmt.Sprintf("ev-%d", i)})
	}
	mustAdd(t, &m, CoverageEntry{Check: CheckDNS, Target: "a.example.test", Outcome: CoverageOutOfScope, Detail: "excluded"})
	return &m
}

func TestCoverageArtifactContentAndAttempts(t *testing.T) {
	m := coverageArtifactManifest(t)
	b, err := MarshalCoverageArtifact(7, DiffCoverageVersion, m, "", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	d := decodeCoverageDoc(t, b)
	if d.Schema != CoverageArtifactSchema || d.RunID != 7 || d.CoverageVersion != DiffCoverageVersion || !d.Available ||
		d.CoverageError != "" || d.Truncated || d.EntriesOmitted != 0 {
		t.Fatalf("head: %+v", d)
	}
	if d.EntriesTotal != 5 || len(d.Entries) != 5 || d.AttemptsRetained != 1+2+1+MaxCoverageAttempts+1 || d.AttemptsTruncated != 3 {
		t.Errorf("counts: entries %d/%d, retained %d, truncated %d", d.EntriesTotal, len(d.Entries), d.AttemptsRetained, d.AttemptsTruncated)
	}
	want := map[CoverageOutcome]int{CoverageEmpty: 1, CoverageFailed: 1, CoverageOK: 1, CoverageTimeout: 1, CoverageOutOfScope: 1}
	if fmt.Sprint(d.Totals) != fmt.Sprint(want) {
		t.Errorf("totals %v, want %v", d.Totals, want)
	}
	var checks []string
	for _, c := range d.Checks {
		checks = append(checks, c.Check)
	}
	if strings.Join(checks, ",") != "dns_resolve,http,port_scan" || d.Checks[0].Totals[CoverageFailed] != 1 || d.Checks[0].Totals[CoverageOutOfScope] != 1 ||
		d.Checks[2].Totals[CoverageOK] != 1 || d.Checks[2].Totals[CoverageEmpty] != 1 {
		t.Errorf("checks: %+v", d.Checks)
	}
	// Sorted by check, then target, in byte order.
	for i := 1; i < len(d.Entries); i++ {
		p, c := d.Entries[i-1], d.Entries[i]
		if p.Check > c.Check || p.Check == c.Check && p.Target >= c.Target {
			t.Errorf("entries out of order at %d: %s/%s then %s/%s", i, p.Check, p.Target, c.Check, c.Target)
		}
	}
	// The retried pair keeps both attempts and its observation; the effective outcome is the failure.
	retried := d.Entries[1]
	if retried.Check != CheckDNS || retried.Target != "www.example.test" || retried.Outcome != CoverageFailed || !retried.Observed ||
		len(retried.Attempts) != 2 || retried.Attempts[0].Seq != 1 || retried.Attempts[0].Detail != "consecutive_5xx" ||
		retried.Attempts[0].Evidence != "run-1-a1" || retried.Attempts[1].Outcome != CoverageOK || retried.Attempts[1].Evidence != "run-1-a2" {
		t.Errorf("retried entry: %+v", retried)
	}
	capped := d.Entries[2]
	if capped.Check != CheckHTTP || len(capped.Attempts) != MaxCoverageAttempts || capped.AttemptsTruncated != 3 {
		t.Errorf("capped entry: %d attempts, %d truncated", len(capped.Attempts), capped.AttemptsTruncated)
	}
	// The document round-trips into a manifest the model accepts.
	if err := (CoverageManifest{Entries: d.Entries}).Validate(); err != nil {
		t.Errorf("entries do not validate: %v", err)
	}
}

// The bytes depend on the content only: any entry order gives the same document.
func TestCoverageArtifactDeterministic(t *testing.T) {
	m := coverageArtifactManifest(t)
	first, err := MarshalCoverageArtifact(7, 1, m, "", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for shift := 1; shift < len(m.Entries); shift++ {
		rot := append(append([]CoverageEntry{}, m.Entries[shift:]...), m.Entries[:shift]...)
		got, err := MarshalCoverageArtifact(7, 1, &CoverageManifest{Entries: rot}, "", 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, first) {
			t.Fatalf("rotation %d changed the document:\n%s\n%s", shift, got, first)
		}
	}
}

// At every cap from the head alone to the whole document the output is valid JSON within the cap, the totals are
// exact, and the omitted count plus the listed entries is the total. At the exact size nothing is cut; one byte less
// cuts.
func TestCoverageArtifactBoundedAtCap(t *testing.T) {
	m := coverageArtifactManifest(t)
	full, err := MarshalCoverageArtifact(7, 1, m, "", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	exact, err := MarshalCoverageArtifact(7, 1, m, "", len(full))
	if err != nil || !bytes.Equal(exact, full) {
		t.Fatalf("at the exact size: %v %s", err, exact)
	}
	if d := decodeCoverageDoc(t, exact); d.Truncated || d.EntriesOmitted != 0 {
		t.Errorf("cut at its own size: %+v", d)
	}
	sawEmpty := false
	for cap := len(full) - 1; cap > 0; cap-- {
		b, err := MarshalCoverageArtifact(7, 1, m, "", cap)
		if err != nil {
			if !strings.Contains(err.Error(), "larger than the cap") {
				t.Fatalf("cap %d: %v", cap, err)
			}
			if !sawEmpty {
				t.Fatalf("cap %d: refused before an empty-list document was produced", cap)
			}
			break
		}
		if len(b) > cap {
			t.Fatalf("cap %d: %d bytes", cap, len(b))
		}
		d := decodeCoverageDoc(t, b)
		if !d.Truncated || d.EntriesOmitted+len(d.Entries) != 5 || d.EntriesTotal != 5 || d.AttemptsTruncated != 3 || len(d.Totals) != 5 || len(d.Checks) != 3 {
			t.Fatalf("cap %d: %+v", cap, d)
		}
		for i, e := range d.Entries { // the kept entries are the prefix of the full list
			if e.Check != decodeCoverageDoc(t, full).Entries[i].Check || e.Target != decodeCoverageDoc(t, full).Entries[i].Target {
				t.Fatalf("cap %d: entry %d is not the prefix", cap, i)
			}
		}
		if len(d.Entries) == 0 {
			sawEmpty = true
		}
	}
	if !sawEmpty {
		t.Error("no cap produced the bounded envelope without entries")
	}
}

// An unreadable manifest is reported unavailable with a coverage error, never as zero or complete.
func TestCoverageArtifactUnavailable(t *testing.T) {
	b, err := MarshalCoverageArtifact(9, 1, nil, "", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	d := decodeCoverageDoc(t, b)
	if d.Available || d.CoverageError != CoverageMissing || d.Totals != nil || d.Checks != nil || len(d.Entries) != 0 {
		t.Errorf("unavailable: %+v", d)
	}
	for _, s := range []string{`"totals":null`, `"checks":null`, `"available":false`, `"entries":[]`} {
		if !bytes.Contains(b, []byte(s)) {
			t.Errorf("%s missing in %s", s, b)
		}
	}
	// A readable but incomplete manifest (an attempt was not stored) keeps its entries and states the error.
	b, err = MarshalCoverageArtifact(9, 1, coverageArtifactManifest(t), CoverageMissing, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if d = decodeCoverageDoc(t, b); !d.Available || d.CoverageError != CoverageMissing || len(d.Entries) != 5 {
		t.Errorf("incomplete: %+v", d)
	}
	// An empty readable manifest has zero totals, an empty checks list and no entries.
	b, err = MarshalCoverageArtifact(9, 1, &CoverageManifest{}, CoverageMissing, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(`"totals":{}`)) || !bytes.Contains(b, []byte(`"checks":[]`)) {
		t.Errorf("empty manifest: %s", b)
	}
}

// A legacy run (version 0) has no coverage.json; free text never gets in as the error or through the manifest.
func TestCoverageArtifactRefusals(t *testing.T) {
	if _, err := MarshalCoverageArtifact(1, 0, &CoverageManifest{}, "", 1<<20); err == nil {
		t.Error("a version 0 run got a coverage artifact")
	}
	if _, err := MarshalCoverageArtifact(1, 1, nil, "the server said: Bearer abc", 1<<20); err == nil {
		t.Error("a free-text coverage error was accepted")
	}
	for name, e := range map[string]CoverageEntry{
		"detail":   {Check: CheckHTTP, Target: "www.example.test", Outcome: CoverageFailed, Detail: "Set-Cookie: sid=1"},
		"evidence": {Check: CheckHTTP, Target: "www.example.test", Outcome: CoverageFailed, Evidence: "https://www.example.test/?q=secret"},
		"attempt": {Check: CheckHTTP, Target: "www.example.test", Outcome: CoverageFailed,
			Attempts: []CoverageAttempt{{Seq: 1, Outcome: CoverageFailed, Detail: "body <html>"}}},
	} {
		if _, err := MarshalCoverageArtifact(1, 1, &CoverageManifest{Entries: []CoverageEntry{e}}, "", 1<<20); err == nil {
			t.Errorf("%s: a manifest with a raw value was serialized", name)
		}
	}
}

// Every detail and evidence reference in a document is a fixed token: no observed value can be carried.
func TestCoverageArtifactCarriesTokensOnly(t *testing.T) {
	b, err := MarshalCoverageArtifact(7, 1, coverageArtifactManifest(t), "", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	detail := regexp.MustCompile(`^[A-Za-z0-9_.:-]{0,64}$`)
	evidence := regexp.MustCompile(`^[A-Za-z0-9_-]{0,128}$`)
	d := decodeCoverageDoc(t, b)
	for _, e := range d.Entries {
		if !detail.MatchString(e.Detail) || !evidence.MatchString(e.Evidence) {
			t.Errorf("entry token: %q %q", e.Detail, e.Evidence)
		}
		for _, a := range e.Attempts {
			if !detail.MatchString(a.Detail) || !evidence.MatchString(a.Evidence) {
				t.Errorf("attempt token: %q %q", a.Detail, a.Evidence)
			}
		}
	}
}
