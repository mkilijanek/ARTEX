package server

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// Coverage-qualified run diff (#381, ADR 0022 sections 2.1 and 2.2: C1, C2 and C4).
//
// A run with a coverage version (its coverage marker, db.ASMRunCoverageVersion) is diffed with its stored coverage manifest
// (db.ASMRunCoverage): a baseline asset, port, service or finding the run did not see is removed, closed, cleared or
// resolved only on qualifying negative evidence for it (asm.Diff). A run with coverage version 0 is a historical run
// and keeps the legacy rule unchanged.
//
//   - Fail closed (C4). A run with a coverage version whose manifest cannot be read, is invalid, or has no entry at
//     all is diffed with no manifest: asm.Diff then removes, resolves and closes nothing and returns coverage_missing.
//     The run is finalised as partial (never complete, so never a baseline), with stop reason coverage_missing unless
//     it already stopped for another reason, and the marker is in changes.json and summary.md.
//   - Ports (#428). DiffOptions.ScannedPorts names, per host, the ports the run's port scans completed a dial to
//     (asmRunBuf.notePortScan). A host any of whose scans stopped early, FILTERED included, names none: a filtered host
//     never closes a port and never counts a miss for one.
//   - Mappings. EndpointTargets names, for each (asset, port) whose service the fingerprint executor probed
//     (asm_fingerprint.go, #391), the coverage target of that probe, so the absence of that service is qualified by
//     the probe's outcome. A finding carries its own mapping (asm.Finding.Coverage in findings.json, set when it was
//     recorded, asm_finding_check.go, #468): it is resolved only after RemovalAfterRuns qualifying misses of that
//     check on that target, and a finding with qualifying misses below the threshold is listed as pending resolution.
//     A service no executor item probed (for example one only the model probed) and a finding with no mapping (one no
//     deterministic check could be tied to, or one recorded before #468) have no mapping: such an absence is carried
//     over and listed as unverified with reason no_target, in changes.json and summary.md: a missing mapping is
//     visible, never silent.

// asmCoverageVersion is the coverage version of run (ADR 0022 C4): db.ASMRunCoverageVersion, 1 for a run started with
// its coverage marker (db.StartASMRun), 0 for a historical run without one (the legacy rule). A lookup that fails
// cannot prove the run historical, so it fails closed: the version is asm.DiffCoverageVersion and the diff then runs
// without a manifest (coverage_missing).
func (s *Server) asmCoverageVersion(ctx context.Context, run *db.ASMRun) int {
	v, err := s.m.pg.ASMRunCoverageVersion(ctx, run.ID)
	if err != nil {
		log.Printf("[asm] run=%d coverage version: %v; the diff fails closed (%s)", run.ID, err, asm.CoverageMissing)
		return asm.DiffCoverageVersion
	}
	return v
}

// asmNotePortScan records in the run's buffer the ports one port scan of host completed a dial to, and whether the
// scan stopped early. Without a buffer nothing is recorded, and the diff qualifies no port of the host.
func (s *Server) asmNotePortScan(ctx context.Context, ses *asmSession, host string, scanned map[int]asmDialClass, stopped bool) {
	buf, err := s.asmBuf(ctx, ses.run.ID)
	if err != nil {
		return
	}
	ports := make([]int, 0, len(scanned))
	for p := range scanned {
		ports = append(ports, p)
	}
	buf.notePortScan(host, ports, stopped)
}

// asmCoverageOptions sets the coverage fields of opts for run. buf is the run's buffer, locked by the caller. It returns
// the run's coverage version and the manifest it read (nil for a historical run or when the manifest cannot be read),
// so coverage.json and summary.md describe the very manifest the diff used.
func (s *Server) asmCoverageOptions(ctx context.Context, run *db.ASMRun, buf *asmRunBuf, opts *asm.DiffOptions) (int, *asm.CoverageManifest) {
	v := s.asmCoverageVersion(ctx, run)
	if v == 0 {
		return 0, nil
	}
	opts.CoverageVersion = v
	opts.ScannedPorts = buf.scannedPortsLocked()
	opts.ModelAttempt = asmModelAttempt // a model finding counts a miss only when the model looked again (#468)
	m, err := s.m.pg.ASMRunCoverage(ctx, run.ID)
	switch {
	case err != nil:
		log.Printf("[asm] run=%d coverage manifest: %v; the diff fails closed (%s)", run.ID, err, asm.CoverageMissing)
		return v, nil
	case len(m.Entries) == 0:
		log.Printf("[asm] run=%d coverage manifest has no entry; the diff fails closed (%s)", run.ID, asm.CoverageMissing)
	default:
		opts.Coverage = &m
	}
	// The endpoint mapping of the services the fingerprint executor probed (#391). A failed read leaves it empty: every
	// service absence is then carried over as no_target, never cleared.
	if t, err := s.asmEndpointTargets(ctx, run.ID); err != nil {
		log.Printf("[asm] run=%d endpoint mapping: %v; service absences stay unverified", run.ID, err)
	} else if len(t) > 0 {
		opts.EndpointTargets = t
	}
	return v, &m
}

// asmCoverageReport is the published coverage of a run (#379): coverage.json and the counts of summary.md's coverage
// section. Version 0 is a historical run: no file, and the summary says coverage was not recorded.
type asmCoverageReport struct {
	Version int
	Summary asm.CoverageSummary
	File    []byte // coverage.json; nil for version 0
}

// asmCoverageReportOf builds the coverage report of run runID with coverage version v from the manifest m (nil when it
// could not be read). coverageErr is the run's coverage error ("" or asm.CoverageMissing); an unreadable or empty
// manifest is coverage_missing whatever the caller says. The file is bounded by the cap of coverage.json.
func asmCoverageReportOf(runID int64, v int, m *asm.CoverageManifest, coverageErr string) (*asmCoverageReport, error) {
	if v == 0 {
		return &asmCoverageReport{}, nil
	}
	if m == nil || len(m.Entries) == 0 {
		coverageErr = asm.CoverageMissing
	}
	sum, err := asm.SummarizeCoverage(m, coverageErr)
	if err != nil {
		return nil, err
	}
	file, err := asm.MarshalCoverageArtifact(runID, v, m, coverageErr, db.ASMJSONArtifactMaxBytes)
	if err != nil {
		return nil, err
	}
	return &asmCoverageReport{Version: v, Summary: sum, File: file}, nil
}

// asmSummaryCoverageCounts writes summary.md's coverage section: the entries per effective outcome, overall and per
// check (at most 50 checks), from the same counts as coverage.json. A historical run says coverage was not recorded;
// an unreadable manifest is reported unavailable, never as zero counts. Nothing for a nil report.
func asmSummaryCoverageCounts(b *strings.Builder, rep *asmCoverageReport) {
	if rep == nil {
		return
	}
	b.WriteString("## Coverage\n\n")
	if rep.Version == 0 {
		b.WriteString("- Coverage not recorded (legacy run): the run was created before coverage support and has no coverage.json\n\n")
		return
	}
	sum := rep.Summary
	if sum.CoverageError != "" {
		fmt.Fprintf(b, "- Coverage error: %s\n", sum.CoverageError)
	}
	if !sum.Available {
		b.WriteString("- Coverage manifest unavailable: it could not be read, so no counts are reported\n\n")
		return
	}
	fmt.Fprintf(b, "- Checked pairs (check, target): %d; attempts retained %d, beyond the cap %d (coverage.json lists them)\n",
		sum.EntriesTotal, sum.AttemptsRetained, sum.AttemptsTruncated)
	fmt.Fprintf(b, "- All checks: %s\n", asmOutcomeCounts(sum.Totals))
	for i, c := range sum.Checks {
		if i == 50 {
			fmt.Fprintf(b, "- ... %d more checks (coverage.json lists them all)\n", len(sum.Checks)-50)
			break
		}
		fmt.Fprintf(b, "- %s: %s\n", c.Check, asmOutcomeCounts(c.Totals))
	}
	b.WriteString("\n")
}

// asmOutcomeCounts lists the non-zero counts in the fixed outcome order (asm.CoverageOutcomes), "none" when all are 0.
func asmOutcomeCounts(t map[asm.CoverageOutcome]int) string {
	var parts []string
	for _, o := range asm.CoverageOutcomes {
		if n := t[o]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", o, n))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

// asmSummaryCoverage writes the coverage lines of summary.md's header: nothing for a legacy run.
func asmSummaryCoverage(b *strings.Builder, r asm.Result) {
	if r.Changes.CoverageVersion == 0 {
		return
	}
	fmt.Fprintf(b, "- Coverage version: %d\n", r.Changes.CoverageVersion)
	if r.CoverageError != "" {
		fmt.Fprintf(b, "- Coverage error: %s (fail closed: nothing was removed, closed or resolved, and the run is not complete)\n", r.CoverageError)
	}
	byReason := map[string]int{}
	for _, u := range r.Unverified {
		byReason[u.Reason]++
	}
	reasons := make([]string, 0, len(byReason))
	for k := range byReason {
		reasons = append(reasons, k)
	}
	sort.Strings(reasons)
	parts := make([]string, 0, len(reasons))
	for _, k := range reasons {
		parts = append(parts, fmt.Sprintf("%s %d", k, byReason[k]))
	}
	fmt.Fprintf(b, "- Unverified absences (carried over, not changes): %d", len(r.Unverified))
	if len(parts) > 0 {
		fmt.Fprintf(b, " (%s)", strings.Join(parts, ", "))
	}
	b.WriteString("\n")
	if n := byReason[asm.AbsenceReasonNoTarget]; n > 0 {
		fmt.Fprintf(b, "- Missing check mapping (no_target): %d facts have no check target to qualify their absence\n", n)
	}
	if n := len(r.Changes.PendingResolution); n > 0 {
		fmt.Fprintf(b, "- Findings pending resolution (qualifying misses below the threshold of %d runs): %d\n", r.Changes.RemovalAfterRuns, n)
	}
}

// asmSummaryUnverified writes the section listing the unverified absences (at most 50): nothing for a legacy run.
func asmSummaryUnverified(b *strings.Builder, r asm.Result) {
	if r.Changes.CoverageVersion == 0 {
		return
	}
	fmt.Fprintf(b, "## Unverified absences (%d)\n\n", len(r.Unverified))
	for i, u := range r.Unverified {
		if i == 50 {
			fmt.Fprintf(b, "- ... %d more (changes.json lists them all)\n", len(r.Unverified)-50)
			break
		}
		what := u.Asset
		if u.Port != 0 {
			what = fmt.Sprintf("%s %d/%s", u.Asset, u.Port, u.Proto)
		}
		if u.FindingID != "" {
			what += " finding " + u.FindingID[:min(12, len(u.FindingID))]
		}
		line := fmt.Sprintf("- %s %s: %s %s", u.Kind, asmOneLine(what, 160), u.Status, u.Reason)
		if u.Check != "" {
			line += " (check " + u.Check
			if u.Outcome != "" {
				line += " " + string(u.Outcome)
			}
			line += ")"
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("\n")
}
