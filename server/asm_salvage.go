package server

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// asmSalvageArtifacts gives a run that ended as failed (including "interrupted", a run found dead after a restart) the
// artifacts it can have: actions.log, assets.json and findings.json from what the run's buffer or stored files hold, and a
// summary.md with the numbers and the stop reason. It writes nothing when the run has no data at all (a run that failed
// at its start) and nothing when the run already has its summary.md (asmFinalize wrote the files). Files that are
// already stored are kept. A run with a coverage version also gets coverage.json (#379) from its stored coverage
// manifest, which survives the process. It never writes changes.json: nothing was compared with a baseline, and a
// failed run is never a baseline, so no status, flag or baseline rule is touched here (ADR 0018 section 5).
//
// A process that died took its buffer with it, so an interrupted run after a restart has only its counters and whatever
// the database already holds; the summary says so.
func (s *Server) asmSalvageArtifacts(ctx context.Context, runID int64) error {
	pg := s.m.pg
	run, err := pg.GetASMRun(ctx, runID)
	if err != nil {
		return err
	}
	if run.Status != db.ASMRunFailed {
		return nil
	}
	if _, err := pg.GetASMRunArtifact(ctx, runID, "summary.md"); err == nil {
		return nil
	}
	buf, err := s.asmBuf(ctx, runID)
	if err != nil {
		return err
	}
	snap, logb := buf.snapshot(), buf.logBytes()
	c := parseASMCounters(run.Counters)
	if len(snap.Assets) == 0 && len(snap.Findings) == 0 && len(logb) == 0 && c["tool_calls"] == 0 {
		return nil
	}
	name := fmt.Sprintf("#%d", run.ScheduleID)
	if sc, err := pg.GetASMSchedule(ctx, run.ScheduleID); err == nil {
		name = sc.Name
	}
	files := map[string][]byte{"actions.log": logb}
	if files["assets.json"], err = asm.MarshalAssets(snap.Assets); err != nil {
		return err
	}
	if files["findings.json"], err = asm.MarshalFindings(snap.Findings); err != nil {
		return err
	}
	lost := len(snap.Assets) == 0 && len(snap.Findings) == 0 && len(logb) == 0 // the process that held the buffer is gone
	cov, err := s.asmSalvageCoverage(ctx, run, c)
	if err != nil {
		return err
	}
	names := []string{"actions.log", "assets.json", "findings.json", "summary.md"}
	if cov.File != nil {
		files["coverage.json"] = cov.File
		names = append(names, "coverage.json")
	}
	files["summary.md"] = []byte(asmFailedSummary(run, name, snap, c, lost, cov))
	return pg.WithASMRun(ctx, runID, func(t *db.ASMRunTx) error {
		for _, n := range names {
			if _, _, found, err := t.Artifact(n); err != nil {
				return err
			} else if found && n != "summary.md" {
				continue
			}
			if _, err := t.PutArtifact(n, files[n]); err != nil {
				return err
			}
		}
		return nil
	})
}

// asmSalvageCoverage is the coverage report of a failed run (#379): its stored manifest as it is, or unavailable when
// it cannot be read. A failed run is never diffed, so the manifest only documents what was checked; a coverage attempt
// that was not stored makes it coverage_missing.
func (s *Server) asmSalvageCoverage(ctx context.Context, run *db.ASMRun, c asmCounters) (*asmCoverageReport, error) {
	v := s.asmCoverageVersion(ctx, run)
	if v == 0 {
		return asmCoverageReportOf(run.ID, 0, nil, "")
	}
	covErr := ""
	if s.asmRT().coverageLost(run.ID) || c[asmCoverageWriteFailures] > 0 {
		covErr = asm.CoverageMissing
	}
	m, err := s.m.pg.ASMRunCoverage(ctx, run.ID)
	if err != nil {
		log.Printf("[asm] run=%d coverage manifest: %v; coverage.json reports it unavailable", run.ID, err)
		return asmCoverageReportOf(run.ID, v, nil, asm.CoverageMissing)
	}
	return asmCoverageReportOf(run.ID, v, &m, covErr)
}

// asmFailedSummary is summary.md of a run that failed before asm_finish_run: numbers from the run's own rows, no model
// text. The stop reason is the runner's fixed word. cov is the run's coverage report (nil: no coverage section).
func asmFailedSummary(run *db.ASMRun, schedule string, snap asm.Snapshot, c asmCounters, lost bool, cov *asmCoverageReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# ASM run %d: %s\n\n", run.ID, asmOneLine(schedule, 120))
	fmt.Fprintf(&b, "- Status: %s (%s)\n", run.Status, asmOneLine(run.StopReason, 60))
	if run.FinishedAt != nil {
		fmt.Fprintf(&b, "- Finished: %s\n", run.FinishedAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(&b, "- Tool calls: %d, refusals: %d\n", c["tool_calls"], c["refusals"])
	if c[asmCtrLLMCalls] > 0 {
		fmt.Fprintf(&b, "- LLM calls: %d, tokens: %d in (%d cached), %d out\n", c[asmCtrLLMCalls], c[asmCtrInput], c[asmCtrCacheRead], c[asmCtrOutput])
	}
	b.WriteString("\n")
	asmSummaryCoverageCounts(&b, cov)
	if lost {
		// The inventory went with the process; the counters were stored on every tool call and are the only numbers left.
		fmt.Fprintf(&b, "## Inventory\n\n- Assets: %d (counted by the run; the list was lost)\n- Findings: %d (counted by the run; the list was lost)\n\n", c["assets"], c["findings"])
		b.WriteString("## Note\n\nThe run did not finish: it ended as failed and is never a baseline. The server that ran it stopped\n" +
			"before the end, and the inventory it held in memory was lost: assets.json and findings.json are empty and only\n" +
			"the counters above survive.\n")
		return b.String()
	}
	owned := 0
	for _, a := range snap.Assets {
		if a.Ownership == asm.OwnershipOwned {
			owned++
		}
	}
	fmt.Fprintf(&b, "## Inventory\n\n- Assets: %d (owned %d, unverified candidates %d)\n- Findings: %d\n\n",
		len(snap.Assets), owned, len(snap.Assets)-owned, len(snap.Findings))
	b.WriteString("## Note\n\nThe run did not finish: it ended as failed and is never a baseline. The inventory above is what the\n" +
		"server still held for it; it was not compared with a baseline, so there is no changes.json.\n")
	return b.String()
}
