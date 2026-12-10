package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"strings"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/notify"
)

// The asm_run_completed notification (ADR 0018 section 8, question 9): one summary per run, never one alert per finding.
// The snapshot is written by code from the run's own rows and changes.json. The only text in it that began outside the
// code is the title and asset of up to three new findings, cleaned by asmTopFindings; the model's narrative never goes in.

// asmRunUIPath is the page of one run, relative to notify_public_base_url. The ASM pages come with phase 8 of the ADR;
// this is the path they serve (#230).
const asmRunUIPath = "/system/asm/run"

// asmNotifyRunID is asmNotifyRun for a run ended by FailASMRun, which has no *ASMRun in hand.
func (s *Server) asmNotifyRunID(ctx context.Context, runID int64) {
	if run, err := s.m.pg.GetASMRun(ctx, runID); err == nil {
		s.asmNotifyRun(ctx, run)
	}
}

// asmNotifyRun queues the summary of a run that has ended, once: AddASMRunNotification adds nothing for a run that
// already has its event, so a repeated end of the same run does not notify again. Per ADR section 8 a run that
// completed is announced only when it has new high or critical findings; a partial or failed run always is. The
// channel's own filter decides after that. A problem here is logged and never changes the run.
func (s *Server) asmNotifyRun(ctx context.Context, run *db.ASMRun) {
	if run.Status == db.ASMRunRunning || run.Status == db.ASMRunQueued {
		return
	}
	pg := s.m.pg
	sched, err := pg.GetASMSchedule(ctx, run.ScheduleID)
	if err != nil {
		log.Printf("[asm] run=%d notification: %v", run.ID, err)
		return
	}
	var ch asm.Changes
	if art, err := pg.GetASMRunArtifact(ctx, run.ID, "changes.json"); err == nil && !art.Truncated {
		_ = json.Unmarshal(art.Content, &ch) // a run without changes.json (failed) has no changes to report
	}
	snap := asmRunSnapshot(run, sched, ch)
	if s := snap.ASMRun; !s.Abnormal() && s.NewBySeverity["high"]+s.NewBySeverity["critical"] == 0 {
		return
	}
	if _, err := pg.AddASMRunNotification(ctx, snap); err != nil {
		log.Printf("[asm] run=%d notification: %v", run.ID, err)
	}
}

// asmRunSnapshot builds the event of a run: names and numbers, the severity of the worst new finding.
func asmRunSnapshot(run *db.ASMRun, sched *db.ASMSchedule, ch asm.Changes) notify.Snapshot {
	changed := map[string]struct{}{}
	for _, x := range ch.OwnershipChanges {
		changed[x.Asset] = struct{}{}
	}
	for _, x := range ch.OpenedPorts {
		changed[x.Asset] = struct{}{}
	}
	for _, x := range ch.ClosedPorts {
		changed[x.Asset] = struct{}{}
	}
	for _, x := range ch.VersionChanges {
		changed[x.Asset] = struct{}{}
	}
	for _, x := range ch.CertificateChanges {
		changed[x.Asset] = struct{}{}
	}
	// A new asset is new, not changed, and a removed one is resolved.
	for _, a := range ch.NewAssets {
		delete(changed, a)
	}
	for _, a := range ch.RemovedAssets {
		delete(changed, a)
	}
	sum := &notify.ASMRunSummary{
		RunID: run.ID, ScheduleID: sched.ID, ScheduleName: sched.Name, Status: run.Status, Stop: run.StopReason,
		Language:  sched.SummaryLanguage,
		NewAssets: len(ch.NewAssets), ChangedAssets: len(changed), ResolvedAssets: len(ch.RemovedAssets),
		NewFindings: len(ch.NewFindings), ResolvedFindings: len(ch.ResolvedFindings),
	}
	top := ""
	for _, f := range ch.NewFindings {
		sev := string(f.Severity)
		if sum.NewBySeverity == nil {
			sum.NewBySeverity = map[string]int{}
		}
		sum.NewBySeverity[sev]++
		if notify.SeverityRank(sev) > notify.SeverityRank(top) {
			top = sev
		}
	}
	sum.TopFindings = asmTopFindings(ch.NewFindings)
	snap := notify.Snapshot{Kind: notify.EventASMRunCompleted, Severity: top, ASMRun: sum}
	if run.TaskID != nil { // a run that failed to start has no task
		snap.TaskID = *run.TaskID
	}
	return snap
}

// asmNotifyTopFindings is how many new findings a notification names.
const asmNotifyTopFindings = 3

// asmTopFindings picks up to asmNotifyTopFindings of a run's new findings for the notification: the most severe first,
// then by asset and id, so the choice is the same on every call. The refs come from changes.json, which Diff computed
// from the stored findings; the model chooses nothing here. A title and an asset name come from the target, so each is
// cleaned like any other stored target text (asmStr: valid UTF-8, no control characters, one line, credentials
// redacted, cut). Markup is not removed: every channel escapes the text for its own format.
func asmTopFindings(refs []asm.FindingRef) []notify.ASMTopFinding {
	sorted := slices.Clone(refs)
	slices.SortStableFunc(sorted, func(a, b asm.FindingRef) int {
		if ra, rb := notify.SeverityRank(string(a.Severity)), notify.SeverityRank(string(b.Severity)); ra != rb {
			return rb - ra
		}
		return cmp.Or(strings.Compare(a.Asset, b.Asset), strings.Compare(a.ID, b.ID))
	})
	var out []notify.ASMTopFinding
	for _, f := range sorted {
		if len(out) == asmNotifyTopFindings {
			break
		}
		sev := string(f.Severity)
		if notify.SeverityRank(sev) == 0 {
			sev = "info"
		}
		title := asmStr(f.Title, 100)
		if title == "" {
			title = "(untitled)"
		}
		out = append(out, notify.ASMTopFinding{Title: title, Severity: sev, Asset: asmStr(f.Asset, 100)})
	}
	return out
}

// asmNotifyText is the wording of the summary in one language. A tag the table does not know falls back to English;
// the numbers and names are the same in every language.
type asmNotifyText struct {
	title    string // %s schedule, %s status
	titleWhy string // %s schedule, %s status, %s stop reason
	status   map[string]string
	findings string // new, resolved
	assets   string // new, changed, resolved
	top      string // label of the list of the top new findings
}

var asmNotifyTexts = map[string]asmNotifyText{
	"en": {
		title:    "ASM run: %s (%s)",
		titleWhy: "ASM run: %s (%s: %s)",
		status:   map[string]string{"complete": "complete", "partial": "partial", "failed": "failed"},
		findings: "Findings: %d new, %d resolved",
		assets:   "assets: %d new, %d changed, %d resolved",
		top:      "top new",
	},
	"pl": {
		title:    "Przebieg ASM: %s (%s)",
		titleWhy: "Przebieg ASM: %s (%s: %s)",
		status:   map[string]string{"complete": "zakończony", "partial": "częściowy", "failed": "nieudany"},
		findings: "Ustalenia: %d nowych, %d rozwiązanych",
		assets:   "zasoby: %d nowych, %d zmienionych, %d rozwiązanych",
		top:      "najważniejsze nowe",
	},
}

// asmNotifyLang picks the table of a BCP 47 tag by its primary subtag.
func asmNotifyLang(tag string) asmNotifyText {
	primary, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(tag)), "-")
	if t, ok := asmNotifyTexts[primary]; ok {
		return t
	}
	return asmNotifyTexts["en"]
}

// asmRunItem renders the summary of a run as an ordinary item, so every channel shows it without a channel change: the
// title carries the schedule and the status, the severity is the worst new finding ("info" when there is none, which
// the channels echo as is), the summary line the numbers, the link the run.
func asmRunItem(sum *notify.ASMRunSummary, severity, baseURL string) notify.Item {
	t := asmNotifyLang(sum.Language)
	status := t.status[sum.Status]
	if status == "" {
		status = sum.Status
	}
	if severity == "" {
		severity = "info"
	}
	// Findings first: the channels cut the summary line (120 characters, 60 in a digest), so what matters most comes
	// first. The status and the stop reason are in the title, which is not cut.
	line := fmt.Sprintf(t.findings, sum.NewFindings, sum.ResolvedFindings)
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if n := sum.NewBySeverity[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	if len(parts) > 0 {
		line += " (" + strings.Join(parts, ", ") + ")"
	}
	line += "; " + fmt.Sprintf(t.assets, sum.NewAssets, sum.ChangedAssets, sum.ResolvedAssets)
	// The top new findings come last, after the numbers the channels have always shown first: an IM channel cuts the line
	// (120 characters), a webhook keeps all of it.
	if len(sum.TopFindings) > 0 {
		var tops []string
		for _, f := range sum.TopFindings {
			e := "[" + f.Severity + "] " + f.Title
			if f.Asset != "" {
				e += " (" + f.Asset + ")"
			}
			tops = append(tops, e)
		}
		line += "; " + t.top + ": " + strings.Join(tops, ", ")
	}
	name := fmt.Sprintf(t.title, sum.ScheduleName, status)
	if sum.Stop != "" && sum.Status != "complete" {
		name = fmt.Sprintf(t.titleWhy, sum.ScheduleName, status, sum.Stop)
	}
	item := notify.Item{Name: name, Severity: severity, Summary: line}
	if baseURL != "" {
		item.DetailURL = fmt.Sprintf("%s%s?id=%d", baseURL, asmRunUIPath, sum.RunID)
	}
	return item
}
