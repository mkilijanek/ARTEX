//go:build upgradeprobe

// Command upgradeprobe is the driver of scripts/upgrade-gate-v089m.sh (release gate of v0.9.0m, #559 Gate 4). It is built
// twice by that script, from the same source: once inside an export of the release tag v0.8.9m and once from the tree under
// test, so each side runs its own release's db.Open (schema.sql, ledger checks, migrations, seeding) and its own legacy
// import. It therefore uses only API that both trees have; nothing here is part of the product (build tag upgradeprobe).
//
//	upgradeprobe seed   DSN   write synthetic history with this tree's writers (run by the v0.8.9m build)
//	upgradeprobe seed-pending DSN   add legacy schedules no start has imported yet (one complete, one truncated)
//	upgradeprobe seed-findings DSN  an ASM run's task with findings that have no graph node, as v0.8.9m's run end writes them (#772)
//	upgradeprobe start  DSN   what a start does to the database: db.Open, then the legacy import of every pending schedule
//
// The digest of the tables and the ledger are read by the script with psql, never through db.Open (which migrates).
//
// Synthetic data only: example.com, example.net, 192.0.2.0/24, 198.51.100.0/24, 2001:db8::/32. Output holds counts, ids,
// hashes and error classes, never row content or the DSN.
package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: upgradeprobe seed|seed-pending|seed-findings|start DSN")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "seed":
		err = seed(os.Args[2])
	case "seed-pending":
		err = seedPending(os.Args[2])
	case "seed-findings":
		err = seedFindings(os.Args[2])
	case "start":
		err = start(os.Args[2])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "upgradeprobe %s: %v\n", os.Args[1], redact(err.Error(), os.Args[2]))
		os.Exit(1)
	}
}

func redact(s, dsn string) string { return strings.ReplaceAll(s, dsn, "<dsn>") }

// refusedMarker is the text of db.ErrASMLegacyImportRefused (#386 option B, #675), which every refusal of the legacy
// import wraps. It is matched as text because the probe also builds in trees that do not have that error (the tag, and
// a target without #675); a "connection refused" or any other failure is not a refusal.
const refusedMarker = "asm legacy import refused"

// start is what a start of the release does to the database: db.Open (which refuses a ledger it does not understand
// before it writes), then the one-time legacy import of every schedule without a marker, one call each, as
// server/asm_legacy_import.go does. A refused import of one schedule is reported and the others go on; an import that
// fails for any other reason is reported, the others go on, and the start fails (exit status 1).
func start(dsn string) error {
	d, err := db.Open(dsn)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer d.Close()
	ctx := context.Background()
	ids, err := d.ASMLegacyImportPending(ctx)
	if err != nil {
		return fmt.Errorf("pending: %w", err)
	}
	failed := 0
	for _, id := range ids {
		rep, err := d.ImportASMLegacyHistory(ctx, id, db.DefaultASMLegacyImportLimits)
		switch {
		case err != nil && strings.Contains(err.Error(), refusedMarker):
			fmt.Printf("import schedule=%d refused\n", id)
		case err != nil:
			failed++
			fmt.Printf("import schedule=%d failed\n", id)
		default:
			c := rep.Counts
			fmt.Printf("import schedule=%d imported runs=%d observations=%d assets=%d already=%v over_cap=%v\n",
				id, c.RunsImported, c.Observations, c.AssetsImported, rep.AlreadyImported, rep.OverCap)
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d legacy imports failed (not refused)", failed, len(ids))
	}
	fmt.Printf("start ok pending_before=%d\n", len(ids))
	return nil
}

var (
	tLegacy1 = time.Date(2026, 1, 5, 2, 0, 0, 0, time.UTC)
	tLegacy2 = time.Date(2026, 1, 12, 2, 0, 0, 0, time.UTC)
	tDurable = time.Date(2026, 2, 2, 2, 0, 0, 0, time.UTC)
	tCrashed = time.Date(2026, 2, 9, 2, 0, 0, 0, time.UTC)
	tEpoch   = time.Date(2025, 11, 1, 2, 0, 0, 0, time.UTC)
)

// seed writes, with this tree's writers, what a v0.8.9m installation holds:
//   - tasks (the core table every release reads);
//   - schedule "upg-imported": two legacy runs (assets.json only), imported by the v0.8.9m start, then a complete durable
//     run (coverage, observations of two sources that disagree, artifacts) and a run the process died in;
//   - schedule "upg-truncated-imported": a legacy run whose assets.json was cut at its cap (flagged truncated), imported by the v0.8.9m start
//     (v0.8.9m counts it as skipped and writes its marker);
//
// seedPending adds the schedules no start has imported yet, left for the start of the release under test:
//   - "upg-pending": a complete legacy run (created after the last start);
//   - "upg-truncated-pending": a legacy assets.json cut at its cap (flagged truncated).
func seed(dsn string) error {
	d, err := db.Open(dsn)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer d.Close()
	ctx := context.Background()

	for i := 1; i <= 3; i++ {
		if _, err := d.CreateTask(fmt.Sprintf("upgrade gate synthetic task %d", i), "synthetic goal on example.com", nil, 600, 0); err != nil {
			return fmt.Errorf("task: %w", err)
		}
	}

	wwwSeen := tLegacy1.Add(50 * time.Minute)
	apiSeen := tLegacy2.Add(40 * time.Minute)
	www := asm.Asset{Host: "www.example.com", IPs: []string{"192.0.2.10", "2001:db8::10"}, Ownership: asm.OwnershipOwned,
		Ports: []asm.Port{{Port: 22, Proto: "tcp", Service: "ssh", Version: "OpenSSH_9.6"}, {Port: 443, Proto: "tcp", Service: "https"}},
		TLS:   &asm.TLSInfo{Fingerprint: strings.Repeat("a1", 32), Issuer: "CN=Example CA", NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
		HTTP:  &asm.HTTPInfo{Status: 200, Title: "Home"}, FirstSeen: tEpoch, LastSeen: wwwSeen}
	lit := asm.Asset{Host: "192.0.2.5", IPs: []string{"192.0.2.5"}, Ownership: asm.OwnershipOwned,
		Ports: []asm.Port{{Port: 80, Proto: "tcp", Service: "http"}}, FirstSeen: wwwSeen, LastSeen: wwwSeen}
	cand := asm.Asset{Host: "cdn.example.net", IPs: []string{"198.51.100.7"}, Ownership: asm.OwnershipUnverified, ThirdParty: true,
		FirstSeen: wwwSeen, LastSeen: wwwSeen}
	api := asm.Asset{Host: "api.example.com", IPs: []string{"192.0.2.20"}, Ownership: asm.OwnershipOwned, FirstSeen: apiSeen, LastSeen: apiSeen}
	old := asm.Asset{Host: "old.example.com", IPs: []string{"192.0.2.90"}, Ownership: asm.OwnershipOwned, FirstSeen: wwwSeen, LastSeen: wwwSeen, MissedRuns: 1}

	full, err := assetsDoc(www, lit, cand)
	if err != nil {
		return err
	}
	partial, err := assetsDoc(www, api, old)
	if err != nil {
		return err
	}
	truncated := full[:len(full)-3]

	// Schedule 1: imported by the v0.8.9m start, then durable runs.
	s1, err := schedule(d, "upg-imported")
	if err != nil {
		return err
	}
	if err := legacyRun(ctx, d, s1, "complete", tLegacy1, full); err != nil {
		return err
	}
	if err := legacyRun(ctx, d, s1, "partial", tLegacy2, partial); err != nil {
		return err
	}
	// Schedule 2: a truncated legacy assets.json, imported (as a counted skip) by the v0.8.9m start.
	s2, err := schedule(d, "upg-truncated-imported")
	if err != nil {
		return err
	}
	if err := legacyRun(ctx, d, s2, "complete", tLegacy1, truncated, true); err != nil {
		return err
	}
	for _, id := range []int64{s1, s2} {
		if _, err := d.ImportASMLegacyHistory(ctx, id, db.DefaultASMLegacyImportLimits); err != nil {
			return fmt.Errorf("the v0.8.9m start imports schedule %d: %w", id, err)
		}
	}

	fin := tDurable.Add(time.Hour)
	run, err := d.CreateASMRun(ctx, db.ASMRun{ScheduleID: s1, Status: "running", StartedAt: tDurable})
	if err != nil {
		return err
	}
	if _, err := d.Exec(`INSERT INTO asm_run_coverage_totals(run_id) VALUES ($1)`, run.ID); err != nil {
		return err
	}
	for _, e := range []asm.CoverageEntry{
		{Check: asm.CheckDNS, Target: "www.example.com", Outcome: asm.CoverageOK},
		{Check: asm.CheckPortScan, Target: "www.example.com", Outcome: asm.CoverageOK},
		{Check: asm.CheckDNS, Target: "api.example.com", Outcome: asm.CoverageFailed, Detail: "F"},
	} {
		if err := d.RecordASMCoverage(ctx, run.ID, e); err != nil {
			return fmt.Errorf("coverage: %w", err)
		}
	}
	at := tDurable.Add(10 * time.Minute)
	for _, o := range observations(s1, run.ID, at) {
		if _, err := d.RecordASMObservation(ctx, o); err != nil {
			return fmt.Errorf("observation %s/%s: %w", o.Source, o.Kind, err)
		}
	}
	for name, doc := range map[string][]byte{"assets.json": full, "findings.json": []byte("[]"), "changes.json": []byte("[]")} {
		if _, err := d.PutASMRunArtifact(ctx, run.ID, name, doc); err != nil {
			return fmt.Errorf("artifact %s: %w", name, err)
		}
	}
	if _, err := d.Exec(`UPDATE asm_runs SET status = 'complete', complete = true, finished_at = $2 WHERE id = $1`, run.ID, fin); err != nil {
		return err
	}
	dead, err := d.CreateASMRun(ctx, db.ASMRun{ScheduleID: s1, Status: "running", StartedAt: tCrashed})
	if err != nil {
		return err
	}
	if _, err := d.Exec(`INSERT INTO asm_run_coverage_totals(run_id) VALUES ($1)`, dead.ID); err != nil {
		return err
	}
	cut := dnsObservation(s1, dead.ID, "api.example.com", "192.0.2.20", tCrashed.Add(time.Minute))
	if _, err := d.RecordASMObservation(ctx, cut); err != nil {
		return fmt.Errorf("crashed-run observation: %w", err)
	}

	fmt.Printf("seed ok schedules=%d,%d durable_run=%d crashed_run=%d\n", s1, s2, run.ID, dead.ID)
	return nil
}

func seedPending(dsn string) error {
	d, err := db.Open(dsn)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer d.Close()
	ctx := context.Background()
	wwwSeen := tLegacy1.Add(50 * time.Minute)
	full, err := assetsDoc(asm.Asset{Host: "pending.example.com", IPs: []string{"192.0.2.40"}, Ownership: asm.OwnershipOwned, FirstSeen: tEpoch, LastSeen: wwwSeen},
		asm.Asset{Host: "192.0.2.41", IPs: []string{"192.0.2.41"}, Ownership: asm.OwnershipOwned, FirstSeen: wwwSeen, LastSeen: wwwSeen})
	if err != nil {
		return err
	}
	s3, err := schedule(d, "upg-pending")
	if err != nil {
		return err
	}
	if err := legacyRun(ctx, d, s3, "complete", tLegacy1, full); err != nil {
		return err
	}
	s4, err := schedule(d, "upg-truncated-pending")
	if err != nil {
		return err
	}
	if err := legacyRun(ctx, d, s4, "complete", tLegacy1, full[:len(full)-3], true); err != nil {
		return err
	}
	fmt.Printf("seed ok schedules=%d,%d\n", s3, s4)
	return nil
}

// Findings of the ASM run task seedFindings writes (#772): how many, and how many an operator triaged.
const (
	asmFindings        = 205 // more than one page of the task view (200)
	asmFindingsTriaged = 6
)

// seedFindings writes what a finished v0.8.9m ASM run leaves for its task (server/asm_run.go of the tag): a task made
// like asmCreateTask's (asset coverage off) and linked to a queued run of "upg-imported" (written by seed), the run
// completed, the task "done", and the run's findings written by the release's own db.AddFinding with no graph node
// (node 0) and no asset, as asmWriteRows does; then an operator triages some of them. These are the findings the task
// view of v0.8.9m did not show (#772). Run by the v0.8.9m build, after seed.
func seedFindings(dsn string) error {
	d, err := db.Open(dsn)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer d.Close()
	ctx := context.Background()
	var sid int64
	if err := d.QueryRow(`SELECT id FROM asm_schedules WHERE name = 'upg-imported'`).Scan(&sid); err != nil {
		return fmt.Errorf("schedule upg-imported (run seed first): %w", err)
	}
	started := tDurable.Add(7 * 24 * time.Hour)
	run, err := d.CreateASMRun(ctx, db.ASMRun{ScheduleID: sid, Status: db.ASMRunQueued, StartedAt: started})
	if err != nil {
		return fmt.Errorf("run: %w", err)
	}
	coverage := false
	t, err := d.CreateTaskWithOptions(
		fmt.Sprintf("ASM run %d of the schedule %q: passive discovery of the external attack surface", run.ID, "upg-imported"),
		"Record the assets and findings of this ASM run; they are written when the run ends. This task is a record: no planner or worker runs for it.",
		db.TaskCreateOptions{Name: "ASM upg-imported " + started.Format("2006-01-02"), CoverageEnabled: &coverage})
	if err != nil {
		return fmt.Errorf("task: %w", err)
	}
	if err := d.SetASMRunTask(ctx, run.ID, t.ID); err != nil {
		return fmt.Errorf("link run %d to task %d: %w", run.ID, t.ID, err)
	}
	if _, err := d.Exec(`INSERT INTO asm_run_coverage_totals(run_id) VALUES ($1)`, run.ID); err != nil {
		return err
	}
	if _, err := d.Exec(`UPDATE asm_runs SET status = 'complete', complete = true, finished_at = $2 WHERE id = $1`, run.ID, started.Add(time.Hour)); err != nil {
		return err
	}
	sevs := []string{"critical", "high", "medium", "low"}
	classes := []string{"tls_expired", "exposed_service", "missing_header", "dns_dangling"}
	ids := make([]int64, 0, asmFindings)
	for i := 0; i < asmFindings; i++ {
		host := fmt.Sprintf("h%03d.example.com", i)
		summary := fmt.Sprintf("Synthetic ASM finding %d on %s (192.0.2.%d).\n\nRecommendation: synthetic recommendation %d.", i, host, i%250+1, i)
		id, err := d.AddFinding(t.ID, 0, "asm_"+classes[i%len(classes)], fmt.Sprintf("Synthetic ASM finding %d", i),
			sevs[i%len(sevs)], summary, fmt.Sprintf("synthetic evidence %d: %s 2001:db8::%x", i, host, i), "asm", nil)
		if err != nil {
			return fmt.Errorf("finding %d: %w", i, err)
		}
		ids = append(ids, id)
	}
	for i, st := range []string{"confirmed", "false_positive", "confirmed", "in_progress", "risk_accepted", "confirmed"}[:asmFindingsTriaged] {
		if _, err := d.SetFindingStatus(ids[i*31], st); err != nil {
			return fmt.Errorf("triage finding %d: %w", ids[i*31], err)
		}
	}
	if err := d.SetStatus(t.ID, "done"); err != nil {
		return fmt.Errorf("task status: %w", err)
	}
	fmt.Printf("seed-findings ok task=%d run=%d findings=%d triaged=%d\n", t.ID, run.ID, len(ids), asmFindingsTriaged)
	return nil
}

func assetsDoc(assets ...asm.Asset) ([]byte, error) { return asm.MarshalAssets(assets) }

func schedule(d *db.DB, name string) (int64, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO asm_schedules(name, cron, window_start, window_end, scope, limits) VALUES ($1, '0 3 * * *', '01:00', '05:00', '{}', '{}') RETURNING id`, name).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("schedule %s: %w", name, err)
	}
	return id, nil
}

// legacyRun is a run of a release before the durable model: no coverage marker, no observation, an assets.json.
// cut marks the artifact as cut at its cap (asm_run_artifacts.truncated), as the writer of those releases left a document
// it cut; v0.8.9m's import skips and counts such a run, the import of v0.9.0m refuses the schedule (#386 option B).
func legacyRun(ctx context.Context, d *db.DB, sid int64, status string, started time.Time, doc []byte, cut ...bool) error {
	fin := started.Add(time.Hour)
	r, err := d.CreateASMRun(ctx, db.ASMRun{ScheduleID: sid, Status: status, StartedAt: started, FinishedAt: &fin, Complete: status == "complete"})
	if err != nil {
		return fmt.Errorf("legacy run: %w", err)
	}
	if _, err := d.PutASMRunArtifact(ctx, r.ID, "assets.json", doc); err != nil {
		return fmt.Errorf("legacy artifact: %w", err)
	}
	if len(cut) > 0 && cut[0] {
		if _, err := d.Exec(`UPDATE asm_run_artifacts SET truncated = true WHERE run_id = $1 AND name = 'assets.json'`, r.ID); err != nil {
			return fmt.Errorf("legacy artifact flag: %w", err)
		}
	}
	return nil
}

func dnsObservation(sid, run int64, host, addr string, at time.Time) db.ASMObservationInput {
	return db.ASMObservationInput{ScheduleID: sid, RunID: run, Kind: "dns_a", Source: "dns", ObservedAt: at,
		Asset:  db.ASMAssetInput{Host: host, Ownership: asm.OwnershipOwned},
		Fields: map[string]any{"addrs": []string{addr}}, EvidenceRef: "ev-dns-" + strings.ReplaceAll(host, ".", "-")}
}

func endpointObservation(sid, run int64, source, kind string, fields map[string]any, at time.Time) db.ASMObservationInput {
	return db.ASMObservationInput{ScheduleID: sid, RunID: run, Kind: kind, Source: source, ObservedAt: at,
		Asset:    db.ASMAssetInput{Host: "www.example.com", Ownership: asm.OwnershipOwned},
		Endpoint: &db.ASMEndpointInput{IP: netip.MustParseAddr("192.0.2.10"), Port: 443, Transport: "tcp", Scheme: "https", VHost: "www.example.com"},
		Fields:   fields}
}

// observations: two sources that disagree about the addresses and the certificate of www (stored side by side since
// 5023), and facts only one source saw.
func observations(sid, run int64, at time.Time) []db.ASMObservationInput {
	ct := dnsObservation(sid, run, "www.example.com", "192.0.2.11", at)
	ct.Source = "ct_passive"
	return []db.ASMObservationInput{
		dnsObservation(sid, run, "www.example.com", "192.0.2.10", at),
		ct,
		endpointObservation(sid, run, "active_scan", "tls", map[string]any{"fingerprint": strings.Repeat("a1", 32)}, at.Add(time.Minute)),
		endpointObservation(sid, run, "zz_rescan", "tls", map[string]any{"fingerprint": strings.Repeat("b2", 32)}, at.Add(2*time.Minute)),
		endpointObservation(sid, run, "active_scan", "port_open", map[string]any{}, at.Add(time.Minute)),
		dnsObservation(sid, run, "api.example.com", "192.0.2.20", at),
	}
}
