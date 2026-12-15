package asm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// coverage.json, the published coverage manifest of a run (issue #379, ADR 0022 section 2.1).
//
// The document is one JSON object, schema CoverageArtifactSchema:
//
//   - run_id, coverage_version: the run and its coverage version (never 0: a historical run has no coverage.json).
//   - available: false when the run's manifest could not be read. totals and checks are then null, never zero: an
//     unreadable manifest is reported unavailable, not empty and not complete.
//   - coverage_error: "" or a fixed token (asm.CoverageMissing) when the manifest is unusable or known to be
//     incomplete (an attempt was not stored); an unavailable manifest always has one.
//   - entries_total, attempts_retained, attempts_truncated: exact sums over the whole manifest.
//   - totals: entries per effective outcome; checks: the same per check, sorted by check. Both are computed over every
//     entry before any cut, so they stay exact in a truncated document.
//   - truncated, entries_omitted: the entries list is cut at the byte cap of the artifact (whole entries only, the
//     tail of the sorted list) and the number of entries left out is stated. The document is never a cut JSON.
//   - entries: every entry (effective outcome, detail, evidence reference, observed, every retained attempt with its
//     seq, outcome, detail and evidence reference, attempts_truncated), sorted by check then target (byte order).
//
// Every string comes from the validated manifest: checks, targets (a normalized host or an endpoint key), outcomes
// and the fixed detail and evidence-reference tokens. No observed value can be in the document.

// CoverageArtifactSchema is the schema tag of coverage.json.
const CoverageArtifactSchema = "asm-coverage/1"

// CoverageCheckTotals is the number of entries of one check per effective outcome.
type CoverageCheckTotals struct {
	Check  string                  `json:"check"`
	Totals map[CoverageOutcome]int `json:"totals"`
}

// coverageArtifactHead is coverage.json without its entries list, which is written after it.
type coverageArtifactHead struct {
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
}

// CoverageOutcomes lists the nine outcomes in the precedence order, highest first: the fixed order of every
// per-outcome listing.
var CoverageOutcomes = []CoverageOutcome{CoverageFailed, CoverageTimeout, CoverageInterrupted, CoverageBudgetExhausted,
	CoverageOutOfScope, CoveragePartial, CoverageOK, CoverageEmpty, CoverageNotRun}

// CoverageSummary is the counted part of coverage.json, used by summary.md as well.
type CoverageSummary struct {
	Available         bool
	CoverageError     string
	EntriesTotal      int
	AttemptsRetained  int
	AttemptsTruncated int
	Totals            map[CoverageOutcome]int
	Checks            []CoverageCheckTotals
}

// SummarizeCoverage counts the manifest m (nil: unavailable). coverageErr must be "" or a fixed token; an unavailable
// manifest without one gets CoverageMissing. The manifest is validated.
func SummarizeCoverage(m *CoverageManifest, coverageErr string) (CoverageSummary, error) {
	if !validCoverageDetail(coverageErr) {
		return CoverageSummary{}, fmt.Errorf("coverage error %q is not a fixed token", coverageErr)
	}
	s := CoverageSummary{CoverageError: coverageErr}
	if m == nil {
		if s.CoverageError == "" {
			s.CoverageError = CoverageMissing
		}
		return s, nil
	}
	if err := m.Validate(); err != nil {
		return CoverageSummary{}, err
	}
	s.Available, s.Totals = true, map[CoverageOutcome]int{}
	per := map[string]map[CoverageOutcome]int{}
	for _, e := range m.Entries {
		s.EntriesTotal++
		s.AttemptsRetained += len(e.Attempts)
		s.AttemptsTruncated += e.AttemptsTruncated
		s.Totals[e.Outcome]++
		if per[e.Check] == nil {
			per[e.Check] = map[CoverageOutcome]int{}
		}
		per[e.Check][e.Outcome]++
	}
	s.Checks = make([]CoverageCheckTotals, 0, len(per))
	for c, t := range per {
		s.Checks = append(s.Checks, CoverageCheckTotals{Check: c, Totals: t})
	}
	sort.Slice(s.Checks, func(i, j int) bool { return s.Checks[i].Check < s.Checks[j].Check })
	return s, nil
}

// MarshalCoverageArtifact renders coverage.json of run runID with coverage version version (at least 1) from the
// manifest m (nil when it could not be read) and coverageErr (see SummarizeCoverage), in at most maxBytes bytes. When
// the whole document is larger, the entries list keeps the longest prefix of the sorted entries that fits and the
// document says how many were omitted; the totals stay exact. The output depends only on the content of m, not on the
// order of its entries. A document whose head alone does not fit is an error.
func MarshalCoverageArtifact(runID int64, version int, m *CoverageManifest, coverageErr string, maxBytes int) ([]byte, error) {
	if version < 1 {
		return nil, errors.New("coverage.json: a run without a coverage version has no coverage artifact")
	}
	s, err := SummarizeCoverage(m, coverageErr)
	if err != nil {
		return nil, err
	}
	var entries [][]byte
	if m != nil {
		sorted := make([]CoverageEntry, len(m.Entries))
		copy(sorted, m.Entries)
		sort.Slice(sorted, func(i, j int) bool {
			if sorted[i].Check != sorted[j].Check {
				return sorted[i].Check < sorted[j].Check
			}
			return sorted[i].Target < sorted[j].Target
		})
		entries = make([][]byte, len(sorted))
		for i, e := range sorted {
			if entries[i], err = json.Marshal(e); err != nil {
				return nil, err
			}
		}
	}
	head := coverageArtifactHead{Schema: CoverageArtifactSchema, RunID: runID, CoverageVersion: version,
		Available: s.Available, CoverageError: s.CoverageError, EntriesTotal: s.EntriesTotal,
		AttemptsRetained: s.AttemptsRetained, AttemptsTruncated: s.AttemptsTruncated, Totals: s.Totals, Checks: s.Checks}
	if s.Available && s.Checks == nil {
		head.Checks = []CoverageCheckTotals{}
	}
	build := func(h coverageArtifactHead, k int) ([]byte, error) {
		hb, err := json.Marshal(h)
		if err != nil {
			return nil, err
		}
		var b bytes.Buffer
		b.Write(hb[:len(hb)-1]) // the head without its closing brace
		b.WriteString(`,"entries":[`)
		for i := 0; i < k; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString("\n")
			b.Write(entries[i])
		}
		if k > 0 {
			b.WriteString("\n")
		}
		b.WriteString("]}\n")
		return b.Bytes(), nil
	}
	out, err := build(head, len(entries))
	if err != nil || len(out) <= maxBytes {
		return out, err
	}
	// Over the cap: the head with the largest omitted count is the longest head, so the entries that fit next to it
	// fit next to the final one as well.
	head.Truncated, head.EntriesOmitted = true, len(entries)
	empty, err := build(head, 0)
	if err != nil {
		return nil, err
	}
	if len(empty) > maxBytes {
		return nil, fmt.Errorf("coverage.json: the document without entries (%d bytes) is larger than the cap (%d bytes)", len(empty), maxBytes)
	}
	room, k := maxBytes-len(empty), 0
	for k < len(entries) {
		// The entry, the newline before it, and a comma before it (or, for the first entry, the newline before the
		// closing bracket).
		need := len(entries[k]) + 2
		if need > room {
			break
		}
		room -= need
		k++
	}
	head.EntriesOmitted = len(entries) - k
	if out, err = build(head, k); err != nil {
		return nil, err
	}
	if len(out) > maxBytes { // cannot happen: the budget above is an upper bound
		return nil, fmt.Errorf("coverage.json: %d bytes over the cap of %d", len(out), maxBytes)
	}
	return out, nil
}
