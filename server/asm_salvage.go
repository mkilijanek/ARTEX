package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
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
	snap, logb := buf.presentSnapshot(), buf.logBytes() // a listed-only literal is no asset (asm_listed.go)
	c := parseASMCounters(run.Counters)
	if len(snap.Assets) == 0 && len(snap.Findings) == 0 && len(logb) == 0 && c["tool_calls"] == 0 {
		return nil
	}
	name := fmt.Sprintf("#%d", run.ScheduleID)
	if sc, err := pg.GetASMSchedule(ctx, run.ScheduleID); err == nil {
		name = sc.Name
	}
	files := map[string][]byte{"actions.log": logb}
	// A run failed by its finalize (its projection could not be built, or the finalize did not commit) gets no
	// assets.json: the projection is the producer of assets.json (#386), and the buffer's copy is not stated in its place.
	noAssets := asmNoBufferAssets(run)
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
	if noAssets {
		delete(files, "assets.json")
		names = []string{"actions.log", "findings.json", "summary.md"}
	}
	if cov.File != nil {
		files["coverage.json"] = cov.File
		names = append(names, "coverage.json")
	}
	files["summary.md"] = []byte(asmFailedSummary(run, name, snap, c, lost, cov))
	switch {
	case run.StopReason == asmStopProjectionUnavailable:
		files["summary.md"] = append(files["summary.md"], "\nThere is no assets.json: it is written from the run's stored observations, and those could not be\n"+
			"read when the run ended. The asset count above is what the server held in memory.\n"...)
	case noAssets:
		files["summary.md"] = append(files["summary.md"], "\nThere is no assets.json: it is written from the run's stored observations when the run is finished,\n"+
			"and finishing the run failed. The asset count above is what the server held in memory.\n"...)
	}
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

// ---- recovery of an interrupted run from durable observations (#385 [ASM-CORE-O2], ADR 0022 section 2.3) -------------
//
// A run that a process was driving when it died stays running in the database. The next start of its schedule finds the
// row active but not driven by this process (StartASMRun, under startMu) and ends it with asmEndStaleRun. A run that
// was running is recovered here; a run that never left queued, or one whose recovery fails, ends as failed
// (interrupted) as before, with asmSalvageArtifacts, so a schedule is never blocked by its leftover.
//
// Rules of the recovery:
//   - One transaction on the locked run row: the artifacts and the end (partial, complete=false, stop reason
//     interrupted) commit together or not at all, and only while the row is still running. A second recovery of the same
//     run finds it ended and changes nothing (idempotent); a crash during recovery leaves it running and recoverable.
//   - The inventory is this run's durable observations only (db.ListASMRunObservations, #384), projected to assets.json
//     shape by asmProject (#386). The buffer of the dead process is gone and is not used. Findings were never durable:
//     this run contributes none, and its counted number is reported as lost.
//   - The current scope applies: the schedule's scope as it is now (exclusions included) with the run's frozen owned
//     prefixes. An asset whose stored addresses the current scope does not classify as owned (an exclusion added after
//     the crash, a seed domain removed) is left out with all its observations. The check is asm.Scope.Classify on stored
//     values: nothing is resolved, dialled or fetched, and no tool or provider is called.
//   - The diff is the legacy partial path (asm.Diff with Complete false): the baseline is carried over, nothing is
//     resolved, removed or counted as missed, and the run is never a baseline (status partial, complete false). Diff is
//     given no clock, so every time in assets.json is a stored one (the asset's first_seen, the run's newest observed_at
//     of the asset, the baseline's own); finished_at is the time the recovery ended the run.
//   - Coverage is the run's durable manifest as stored (#378): a call that was in flight or not started at the crash
//     has no entry and is not covered. Recovery writes no coverage entry and never turns any outcome into ok.

// asmEndStaleRun ends a run that is active in the database but not driven by this process (the caller checked that).
// It reports whether this call ended it.
func (s *Server) asmEndStaleRun(ctx context.Context, run *db.ASMRun) (bool, error) {
	if run.Status == db.ASMRunRunning {
		ended, err := s.asmRecoverInterrupted(ctx, run.ID)
		if err == nil {
			return ended, nil
		}
		log.Printf("[asm] run=%d recovery from durable observations: %v; the run ends as failed", run.ID, err)
	}
	ended, err := s.m.pg.FailASMRun(ctx, run.ID, "interrupted")
	if err != nil || !ended {
		return ended, err
	}
	if err := s.asmSalvageArtifacts(ctx, run.ID); err != nil {
		log.Printf("[asm] run=%d interrupted artifacts: %v", run.ID, err)
	}
	return true, nil
}

// asmRecovery is what a recovery read before it locks the run.
type asmRecovery struct {
	assets       []asm.Asset
	observations int // stored observations of the run
	outOfScope   int // of which left out because the current scope does not allow their asset
	inferred     int // values of assets.json taken from an inferred observation
	lastObserved time.Time
	coverage     asm.CoverageManifest
	truncatedIPs []string // the assets whose stored ips left addresses out (asmProjection.TruncatedIPs)
}

// asmRecoverInterrupted finalizes a running run, whose process died, as partial with stop reason interrupted from what
// was stored durably before the crash (see the rules above). It reports false, and writes nothing, when the run is not
// running.
func (s *Server) asmRecoverInterrupted(ctx context.Context, runID int64) (bool, error) {
	pg := s.m.pg
	run, err := pg.GetASMRun(ctx, runID)
	if err != nil {
		return false, err
	}
	if run.Status != db.ASMRunRunning {
		return false, nil
	}
	sched, err := pg.GetASMSchedule(ctx, run.ScheduleID)
	if err != nil {
		return false, err
	}
	base, _, err := sched.Parse()
	if err != nil {
		return false, err
	}
	scope, err := asmRunScope(base, run)
	if err != nil {
		return false, err
	}
	obs, err := pg.ListASMRunObservations(ctx, run.ScheduleID, run.ID)
	if err != nil {
		return false, err
	}
	kept := asmObservationsInScope(scope, obs)
	proj := asmProject(kept)
	rec := asmRecovery{assets: proj.Assets, observations: len(obs), outOfScope: len(obs) - len(kept), inferred: len(proj.Inferred),
		truncatedIPs: proj.TruncatedIPs}
	for _, o := range kept {
		if o.ObservedAt.After(rec.lastObserved) {
			rec.lastObserved = o.ObservedAt
		}
	}
	if rec.coverage, err = pg.ASMRunCoverage(ctx, run.ID); err != nil {
		return false, err
	}
	baseline, hasBase, berr := s.asmBaseline(ctx, &asmSession{run: run})
	unreadable := berr != nil
	if unreadable {
		baseline, hasBase = asm.Snapshot{}, true // as asmFinalize: nothing is compared, there is no changes.json
	}
	// The recovered run's coverage.json (#379), from the same stored manifest as a failed run's: it documents what the
	// dead process checked; nothing in it qualifies a removal (a recovered run is never complete).
	cov, err := s.asmSalvageCoverage(ctx, run, parseASMCounters(run.Counters))
	if err != nil {
		return false, err
	}
	ended := false
	err = pg.WithASMRun(ctx, run.ID, func(t *db.ASMRunTx) error {
		if t.Run.Status != db.ASMRunRunning {
			return nil // ended meanwhile (a recovery before this one): nothing to do
		}
		// The stored resolutions that left addresses out (owner decision D3-a on #386) reach the diff as at finalize.
		opts := asm.DiffOptions{Complete: false, TruncatedIPs: rec.truncatedIPs}
		s.asmDiffed(run.ID, opts)
		r := asm.Diff(baseline, asm.Snapshot{Assets: rec.assets}, opts)
		files := map[string][]byte{}
		var err error
		if files["assets.json"], err = asm.MarshalAssets(r.Assets); err != nil {
			return err
		}
		if files["findings.json"], err = asm.MarshalFindings(r.Findings); err != nil {
			return err
		}
		if !unreadable {
			if files["changes.json"], err = asm.MarshalChanges(r.Changes); err != nil {
				return err
			}
		}
		name := sched.Name
		c := parseASMCounters(t.Run.Counters)
		if r.CandidatesDropped > 0 { // candidates past the assets.json cap (owner decision Q-C on #386)
			asmCandidatesDroppedCounter(c, r)
			if err := t.SetCounters(c.marshal()); err != nil {
				return err
			}
		}
		files["summary.md"] = []byte(asmRecoveredSummary(t.Run, name, rec, r, c, hasBase, unreadable))
		if _, _, found, err := t.Artifact("actions.log"); err != nil {
			return err
		} else if !found {
			files["actions.log"] = []byte{} // the log was in the dead process's memory
		}
		if cov.File != nil {
			files["coverage.json"] = cov.File
		}
		for _, n := range []string{"assets.json", "findings.json", "changes.json", "summary.md", "actions.log", "coverage.json"} {
			content, ok := files[n]
			if !ok {
				continue
			}
			art, err := t.PutArtifact(n, content)
			if err != nil {
				return err
			}
			if art.Truncated && n != "summary.md" && n != "actions.log" {
				return errors.New(n + " is larger than its cap")
			}
		}
		if err := t.Finish(db.ASMRunPartial, false, "interrupted"); err != nil {
			return err
		}
		ended = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return ended, nil
}

// asmObservationsInScope keeps the observations of the assets that the current scope classifies as owned from their
// stored addresses (an IP literal, the addresses of its dns_a and dns_aaaa observations and of its endpoints). An asset
// with an excluded name or address, outside the seed domains, with an address outside the owned ranges or with no
// stored address at all is left out entirely. Nothing is resolved.
func asmObservationsInScope(scope *asm.Scope, obs []db.ASMRunObservation) []db.ASMRunObservation {
	addrs := map[string][]netip.Addr{}
	add := func(host string, a netip.Addr) {
		if a.IsValid() {
			addrs[host] = append(addrs[host], a.Unmap())
		}
	}
	for _, o := range obs {
		if _, ip, ok := asm.NormalizeHost(o.Host); ok && ip.IsValid() {
			add(o.Host, ip)
		}
		add(o.Host, o.IP)
		if o.Kind == "dns_a" || o.Kind == "dns_aaaa" {
			for _, s := range asmFieldStrings(o.Fields["addrs"]) {
				a, err := netip.ParseAddr(s)
				if err != nil {
					a = netip.Addr{} // an unreadable stored address: the asset cannot be shown to be in scope
				}
				addrs[o.Host] = append(addrs[o.Host], a)
			}
		}
	}
	owned := map[string]bool{}
	for host, as := range addrs {
		h, _, ok := asm.NormalizeHost(host)
		owned[host] = ok && !slices.ContainsFunc(as, func(a netip.Addr) bool { return !a.IsValid() }) &&
			scope.Classify(h, nil, as) == asm.ClassOwned
	}
	var kept []db.ASMRunObservation
	for _, o := range obs {
		if owned[o.Host] {
			kept = append(kept, o)
		}
	}
	return kept
}

// asmRecoveredSummary is summary.md of a run recovered after a restart: numbers from stored rows only, no model text.
func asmRecoveredSummary(run *db.ASMRun, schedule string, rec asmRecovery, r asm.Result, c asmCounters, hasBase, unreadable bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# ASM run %d: %s\n\n", run.ID, asmOneLine(schedule, 120))
	b.WriteString("- Status: partial (interrupted)\n")
	if !rec.lastObserved.IsZero() {
		fmt.Fprintf(&b, "- Last stored observation: %s\n", rec.lastObserved.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(&b, "- Tool calls: %d, refusals: %d\n", c["tool_calls"], c["refusals"])
	if c[asmCtrLLMCalls] > 0 {
		fmt.Fprintf(&b, "- LLM calls: %d, tokens: %d in (%d cached), %d out\n", c[asmCtrLLMCalls], c[asmCtrInput], c[asmCtrCacheRead], c[asmCtrOutput])
	}
	observed := len(rec.assets)
	fmt.Fprintf(&b, "\n## Recovered inventory\n\n- Observations stored before the interruption: %d", rec.observations)
	if rec.outOfScope > 0 {
		fmt.Fprintf(&b, " (%d left out: the current scope does not allow their asset)", rec.outOfScope)
	}
	fmt.Fprintf(&b, "\n- Assets observed by this run: %d", observed)
	if rec.inferred > 0 {
		fmt.Fprintf(&b, " (%d service names inferred from the port only)", rec.inferred)
	}
	fmt.Fprintf(&b, "\n- Assets in assets.json: %d (the others carried over from the baseline)\n", len(r.Assets))
	fmt.Fprintf(&b, "- Findings in findings.json: %d, carried over from the baseline; the %d findings this run counted were held in memory and lost\n",
		len(r.Findings), c["findings"])
	asmSummaryCandidatesDropped(&b, c)
	b.WriteString("\n## Coverage\n\n")
	counts := map[asm.CoverageOutcome]int{}
	for _, e := range rec.coverage.Entries {
		counts[e.Outcome]++
	}
	if len(counts) == 0 {
		b.WriteString("- No coverage entry was stored.\n")
	}
	outcomes := make([]string, 0, len(counts))
	for o := range counts {
		outcomes = append(outcomes, string(o))
	}
	slices.Sort(outcomes)
	for _, o := range outcomes {
		fmt.Fprintf(&b, "- %s: %d\n", o, counts[asm.CoverageOutcome(o)])
	}
	b.WriteString("- A check that was running or not yet started at the interruption has no entry: it is not covered.\n")
	b.WriteString("\n## Note\n\nThe server that ran this run stopped before the end. The run was finished after the restart from the\n" +
		"observations and coverage stored before the interruption; nothing was probed again. It is partial and never a\n" +
		"baseline: no finding was resolved and no asset was removed.")
	switch {
	case unreadable:
		b.WriteString(" The baseline could not be read, so nothing was compared and there is no changes.json.")
	case !hasBase:
		b.WriteString(" There was no baseline to compare with.")
	}
	b.WriteString("\n")
	return b.String()
}
