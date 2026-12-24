package server

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// The listed record of an owned IP literal through the real tools and asmFinalize (owner decisions on #386 of
// 2026-12-23, Q1 to Q5; ADR 0022 section 2.4, "C7 listed record for an owned IP literal"). Synthetic data only:
// example.test, 192.0.2.0/24 and 2001:db8::/32 (the scope of newASMSwitchFixture).

// asmListedRows is the run's stored listing as "address@listed_at".
func asmListedRows(t *testing.T, pg *db.DB, sid, runID int64) []string {
	t.Helper()
	ls, err := pg.ListASMRunListed(context.Background(), sid, runID)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range ls {
		out = append(out, l.Address+"@"+l.ListedAt.UTC().Format(time.RFC3339))
	}
	return out
}

func asmChangesOf(t *testing.T, a *asmActive, runID int64) asm.Changes {
	t.Helper()
	var c asm.Changes
	if err := json.Unmarshal([]byte(a.artifact(&db.ASMRun{ID: runID}, "changes.json")), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func asmAssetsOf(t *testing.T, a *asmActive, runID int64) []asm.Asset {
	t.Helper()
	snap, err := asm.ParseSnapshot([]byte(a.artifact(&db.ASMRun{ID: runID}, "assets.json")), nil)
	if err != nil {
		t.Fatal(err)
	}
	return snap.Assets
}

// A run that lists owned literals and observes one of them: the listed-only literals are in no artifact and no change,
// get no coverage entry, no verified row and no candidate row, and their listing is stored with its time; the observed
// literal is present with first_seen at its first stored observation (its first open port), not at its listing.
func TestASMListedLiteralIsScopeMembershipOnly(t *testing.T) {
	a := newASMSwitchFixture(t)
	ctx, pg := context.Background(), a.s.m.pg
	listedAt := a.clock.Now().UTC()
	for _, h := range []string{"www.example.test", "192.0.2.21", "2001:db8:1::21", "192.0.2.10"} {
		a.record(h)
	}
	for _, p := range a.covPairs(a.run) {
		if strings.Contains(p, "192.0.2.") && !strings.Contains(p, "example.test") || strings.Contains(p, "2001:db8:1::21") {
			t.Errorf("listing an owned literal wrote the coverage entry %q", p)
		}
	}
	a.clock.set(listedAt.Add(10 * time.Minute))
	a.mustOK(a.ctx, "asm_port_scan", `{"host":"192.0.2.10"}`)
	scanned := a.clock.Now().UTC()

	// While the run is running, its live assets.json shows no listed-only literal, and the observed one from its scan.
	live := asmAssetsOf(t, a, a.run)
	if _, ok := asmSwitchFind(live, "192.0.2.21"); ok {
		t.Errorf("the running run's assets.json has the listed-only literal")
	}
	if l, ok := asmSwitchFind(live, "192.0.2.10"); !ok || !l.FirstSeen.Equal(scanned) {
		t.Errorf("the running run's observed literal %+v (found %v), want first_seen %v", l, ok, scanned)
	}

	if fin := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"listed"}`); fin["status"] == "" {
		t.Fatalf("finish: %v", fin)
	}
	assets, changes := asmAssetsOf(t, a, a.run), asmChangesOf(t, a, a.run)
	for _, lit := range []string{"192.0.2.21", "2001:db8:1::21"} {
		if _, ok := asmSwitchFind(assets, lit); ok || slices.Contains(changes.NewAssets, lit) {
			t.Errorf("%s: in assets.json %v, new_assets %v; a listing is no present asset", lit, ok, changes.NewAssets)
		}
		if n := asmCandCount(t, pg, `SELECT (SELECT count(*) FROM asm_assets WHERE schedule_id=$1 AND host=$2) + (SELECT count(*) FROM asm_candidate_assets WHERE schedule_id=$1 AND host=$2)`, a.sched.ID, lit); n != 0 {
			t.Errorf("%s: %d verified or candidate rows", lit, n)
		}
	}
	obs, ok := asmSwitchFind(assets, "192.0.2.10")
	if !ok || !obs.FirstSeen.Equal(scanned) || len(obs.Ports) == 0 || !slices.Contains(changes.NewAssets, "192.0.2.10") {
		t.Errorf("the observed literal %+v (found %v) new_assets %v, want present and new with first_seen %v (its first port, not its listing %v)",
			obs, ok, changes.NewAssets, scanned, listedAt)
	}
	ts := listedAt.Format(time.RFC3339)
	want := []string{"192.0.2.10@" + ts, "192.0.2.21@" + ts, "2001:db8:1::21@" + ts}
	if got := asmListedRows(t, pg, a.sched.ID, a.run); !slices.Equal(got, want) {
		t.Errorf("stored listing %v, want %v (every owned literal, with its listing time)", got, want)
	}
	// The projection reads the listing back: the listed-only literals, not the observed one.
	p, err := a.s.asmProjectRun(ctx, a.sched.ID, a.run)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Listed, []string{"192.0.2.21", "2001:db8:1::21"}) {
		t.Errorf("projection listed %v", p.Listed)
	}
	if pl, ok := asmSwitchFind(p.Assets, "192.0.2.10"); !ok || !pl.FirstSeen.Equal(scanned) {
		t.Errorf("projected observed literal %+v (found %v), want first_seen %v", pl, ok, scanned)
	}
	// Re-finalizing is refused and stores nothing twice; the other schedule sees nothing.
	if _, ref := a.call(a.ctx, "asm_finish_run", `{"summary":"again"}`); ref == "" {
		t.Error("a second asm_finish_run was not refused")
	}
	if got := asmListedRows(t, pg, a.sched.ID, a.run); !slices.Equal(got, want) {
		t.Errorf("after a second finish: %v", got)
	}
	if got := asmListedRows(t, pg, a.sched.ID+1_000_000, a.run); len(got) != 0 {
		t.Errorf("the run through another schedule: %v", got)
	}
}

// Against a baseline that has the literals and a finding on one of them: a run that only lists them neither resets nor
// increments their missed_runs, reports no pending removal or removal, resolves no finding and stamps no last_seen; the
// assets.json entries are the baseline's, byte for byte, and the outcome equals that of a run that did not list them.
func TestASMListedLiteralKeepsTheBaselineUnchanged(t *testing.T) {
	run := func(t *testing.T, list bool) (asm.Asset, asm.Changes, []asm.Finding) {
		a := newASMSwitchFixture(t)
		at := a.clock.Now().Add(-24 * time.Hour).UTC()
		lit := asm.Asset{Host: "192.0.2.21", IPs: []string{"192.0.2.21"}, Ownership: asm.OwnershipOwned, Ports: []asm.Port{{Port: 443, Proto: "tcp", Service: "https"}},
			FirstSeen: at.Add(-30 * 24 * time.Hour), LastSeen: at, MissedRuns: 1}
		base := asmBaselineRun(t, a, []asm.Asset{lit})
		f := asm.Finding{ID: asm.Fingerprint("192.0.2.21", "weak_tls", asm.StableDetail(443, "tcp", "", "")), Asset: "192.0.2.21", Severity: asm.SeverityMedium,
			Title: "Weak TLS", Evidence: "TLS1.0", CVE: []string{}, Status: asm.StatusExisting, Recommendation: "Disable", TicketSummary: "Weak TLS"}
		doc, err := asm.MarshalFindings([]asm.Finding{f})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.s.m.pg.PutASMRunArtifact(context.Background(), base.ID, "findings.json", doc); err != nil {
			t.Fatal(err)
		}
		a.record("www.example.test")
		if list {
			a.record("192.0.2.21")
		}
		if fin := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"carry"}`); fin["status"] == "" {
			t.Fatalf("finish: %v", fin)
		}
		got, ok := asmSwitchFind(asmAssetsOf(t, a, a.run), "192.0.2.21")
		if !ok {
			t.Fatalf("list=%v: the baseline literal is gone from assets.json", list)
		}
		if !reflect.DeepEqual(got, lit) {
			t.Errorf("list=%v: the baseline literal %+v, want it unchanged %+v", list, got, lit)
		}
		snap, err := asm.ParseSnapshot(nil, []byte(a.artifact(&db.ASMRun{ID: a.run}, "findings.json")))
		if err != nil {
			t.Fatal(err)
		}
		return got, asmChangesOf(t, a, a.run), snap.Findings
	}
	listedAsset, listedChanges, listedFindings := run(t, true)
	plainAsset, plainChanges, plainFindings := run(t, false)
	for _, c := range []asm.Changes{listedChanges} {
		if slices.Contains(c.NewAssets, "192.0.2.21") || slices.Contains(c.RemovedAssets, "192.0.2.21") || len(c.ResolvedFindings) != 0 ||
			slices.ContainsFunc(c.PendingRemoval, func(p asm.PendingRemoval) bool { return p.Asset == "192.0.2.21" }) {
			t.Errorf("listing made a change: %+v", c)
		}
	}
	if !reflect.DeepEqual(listedAsset, plainAsset) || !reflect.DeepEqual(listedFindings, plainFindings) ||
		!reflect.DeepEqual(listedChanges.ResolvedFindings, plainChanges.ResolvedFindings) || !reflect.DeepEqual(listedChanges.PendingRemoval, plainChanges.PendingRemoval) ||
		!reflect.DeepEqual(listedChanges.Unverified, plainChanges.Unverified) || !reflect.DeepEqual(listedChanges.PendingResolution, plainChanges.PendingResolution) {
		t.Errorf("listing changed the outcome:\nlisted %+v %+v\nplain  %+v %+v", listedChanges, listedFindings, plainChanges, plainFindings)
	}
}

// A buffer rebuilt from the database (a run built by a test, a process restart) applies the same rule: the presence
// epoch of an owned literal is its first stored observation of the run.
func TestASMListedRuleAfterABufferRebuild(t *testing.T) {
	a := newASMSwitchFixture(t)
	start := a.clock.Now().UTC()
	a.record("192.0.2.21")
	a.record("192.0.2.10")
	a.clock.set(start.Add(5 * time.Minute))
	a.mustOK(a.ctx, "asm_port_scan", `{"host":"192.0.2.10"}`)
	scanned := a.clock.Now().UTC()
	if err := a.s.asmFlush(context.Background(), a.run); err != nil {
		t.Fatal(err)
	}
	// Forget the buffer; the next read rebuilds it from the flushed artifact and the run's stored observations.
	rt := a.s.asmRT()
	rt.mu.Lock()
	delete(rt.bufs, a.run)
	rt.mu.Unlock()
	buf, err := a.s.asmBuf(context.Background(), a.run)
	if err != nil {
		t.Fatal(err)
	}
	buf.mu.Lock()
	present, listed := buf.presentLocked()
	buf.mu.Unlock()
	if p, ok := asmSwitchFind(present, "192.0.2.10"); !ok || !p.FirstSeen.Equal(scanned) || len(listed) != 0 {
		t.Errorf("rebuilt buffer: present %+v listed %+v, want 192.0.2.10 from %v", present, listed, scanned)
	}
}

// Upgrade from a v0.8.9m database whose legacy history has owned IP literals (#393, refs #386): one with an open port in
// both legacy runs, one without a port in the newest. The first run of this binary only lists them. The imported
// observations, the durable first sighting and both assets.json entries are preserved exactly (Q3: existing documented
// historical observations are kept), the listing is no presence and no miss, and no listing is made up for the legacy
// runs.
func TestUpgradeV089mListedLiteralKeepsHistory(t *testing.T) {
	a := newASMSwitchFixture(t)
	ctx, pg := context.Background(), a.s.m.pg
	now := a.clock.Now().UTC()
	epoch, olderStart, baseStart := now.Add(-60*24*time.Hour), now.Add(-14*24*time.Hour), now.Add(-7*24*time.Hour)
	withPort := func(seen time.Time) asm.Asset {
		return asm.Asset{Host: "192.0.2.30", IPs: []string{"192.0.2.30"}, Ownership: asm.OwnershipOwned,
			Ports: []asm.Port{{Port: 8443, Proto: "tcp", Service: "https"}}, FirstSeen: epoch, LastSeen: seen}
	}
	bare := asm.Asset{Host: "192.0.2.31", IPs: []string{"192.0.2.31"}, Ownership: asm.OwnershipOwned, Ports: []asm.Port{},
		FirstSeen: epoch.Add(24 * time.Hour), LastSeen: baseStart.Add(40 * time.Minute), MissedRuns: 1}
	older := legacyServerRun(t, a.s, a.sched.ID, olderStart, []asm.Asset{withPort(olderStart.Add(40 * time.Minute))}, nil)
	base := legacyServerRun(t, a.s, a.sched.ID, baseStart, []asm.Asset{withPort(baseStart.Add(40 * time.Minute)), bare}, nil)
	for _, r := range []*db.ASMRun{older, base} {
		if _, err := pg.PutASMRunArtifact(ctx, r.ID, "findings.json", []byte("[]")); err != nil {
			t.Fatal(err)
		}
	}
	if res := a.s.asmImportLegacySchedules(ctx, db.DefaultASMLegacyImportLimits, []int64{a.sched.ID}); len(res.Failed) != 0 || len(res.Imported) != 1 || res.Imported[0].Counts.RunsImported != 2 {
		t.Fatalf("the import at the first start: %+v", res)
	}
	legacyRows := func() string {
		var s string
		if err := pg.QueryRow(`SELECT COALESCE(string_agg(concat_ws(',', run_id, subject_key, kind, basis, source, fields::text, evidence_ref, observed_at, recorded_at), ';' ORDER BY run_id, subject_key, kind), '')
FROM asm_observations WHERE schedule_id = $1 AND source = $2`, a.sched.ID, db.ASMLegacyImportSource).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	assetRow := func(host string) string {
		var s string
		if err := pg.QueryRow(`SELECT COALESCE((SELECT concat_ws(',', first_seen, last_seen) FROM asm_assets WHERE schedule_id = $1 AND host = $2), '')`, a.sched.ID, host).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	imported, portRow, bareRow := legacyRows(), assetRow("192.0.2.30"), assetRow("192.0.2.31")
	if !strings.Contains(imported, "port_open") || portRow == "" {
		t.Fatalf("the import wrote no port of the literal: the comparison below would prove nothing (%q, %q)", imported, portRow)
	}

	a.record("www.example.test")
	a.record("192.0.2.30")
	a.record("192.0.2.31")
	if fin := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"upgraded"}`); fin["status"] == "" {
		t.Fatalf("finish: %v", fin)
	}
	assets, ch := asmAssetsOf(t, a, a.run), asmChangesOf(t, a, a.run)
	for _, want := range []asm.Asset{withPort(baseStart.Add(40 * time.Minute)), bare} {
		got, ok := asmSwitchFind(assets, want.Host)
		if !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("%s after the first run: %+v (found %v), want the legacy entry unchanged %+v", want.Host, got, ok, want)
		}
		if slices.Contains(ch.NewAssets, want.Host) || slices.Contains(ch.RemovedAssets, want.Host) ||
			slices.ContainsFunc(ch.PendingRemoval, func(p asm.PendingRemoval) bool { return p.Asset == want.Host }) {
			t.Errorf("%s: the listing made a change: %+v", want.Host, ch)
		}
	}
	if got := legacyRows(); got != imported {
		t.Errorf("the run changed the imported observations:\n%s\n---\n%s", imported, got)
	}
	if got := assetRow("192.0.2.30"); got != portRow {
		t.Errorf("the durable first and last sighting of the literal changed: %s -> %s", portRow, got)
	}
	if got := assetRow("192.0.2.31"); got != bareRow {
		t.Errorf("the port-less literal got a verified row: %q -> %q", bareRow, got)
	}
	for _, r := range []*db.ASMRun{older, base} {
		if got := asmListedRows(t, pg, a.sched.ID, r.ID); len(got) != 0 {
			t.Errorf("a listing was made up for legacy run %d: %v", r.ID, got)
		}
	}
	ts := now.Format(time.RFC3339)
	if got := asmListedRows(t, pg, a.sched.ID, a.run); !slices.Equal(got, []string{"192.0.2.30@" + ts, "192.0.2.31@" + ts}) {
		t.Errorf("the run's listing: %v", got)
	}
}

// asmListedRunsKept are the runs of the schedule that keep listed rows.
func asmListedRunsKept(t *testing.T, pg *db.DB, sid int64) []int64 {
	t.Helper()
	rows, err := pg.Query(`SELECT DISTINCT run_id FROM asm_listed_addresses WHERE schedule_id = $1 ORDER BY run_id`, sid)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		out = append(out, id)
	}
	return out
}

// asmListedHistory gives the fixture's schedule retention_runs 1 and two earlier complete runs with a listing each: an
// older one, outside the window, and the baseline (the newest complete run). It returns both.
func asmListedHistory(t *testing.T, a *asmActive) (older, base *db.ASMRun) {
	t.Helper()
	ctx, pg := context.Background(), a.s.m.pg
	older = asmBaselineRun(t, a, nil)
	base = asmBaselineRun(t, a, nil)
	for _, r := range []*db.ASMRun{older, base} {
		// The listing of an earlier run was written by its finalize while it was running (an ended run refuses it, #612):
		// set the run running for the write and restore its status.
		if _, err := pg.Exec(`UPDATE asm_runs SET status = $2 WHERE id = $1`, r.ID, db.ASMRunRunning); err != nil {
			t.Fatal(err)
		}
		if err := pg.WithASMRun(ctx, r.ID, func(tx *db.ASMRunTx) error {
			_, err := tx.RecordListed(asmListedSource, []db.ASMListedInput{{Address: "192.0.2.21", ListedAt: r.StartedAt}})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := pg.Exec(`UPDATE asm_runs SET status = $2 WHERE id = $1`, r.ID, r.Status); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pg.Exec(`UPDATE asm_schedules SET retention_runs = 1, actions_log_runs = 0 WHERE id = $1`, a.sched.ID); err != nil {
		t.Fatal(err)
	}
	if got := asmListedRunsKept(t, pg, a.sched.ID); !slices.Equal(got, []int64{older.ID, base.ID}) {
		t.Fatalf("the history: %v", got)
	}
	return older, base
}

// R1 (owner decision on #386, 2026-12-23) through asm_finish_run: the finalize transaction prunes the listing to the
// retained runs (retention_runs 1: the run itself) and the baseline, which is never pruned.
func TestASMListedPruneAtFinalize(t *testing.T) {
	a := newASMSwitchFixture(t)
	pg := a.s.m.pg
	_, base := asmListedHistory(t, a)
	a.record("192.0.2.21")
	if fin := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"prune"}`); fin["status"] == "" {
		t.Fatalf("finish: %v", fin)
	}
	if got, want := asmListedRunsKept(t, pg, a.sched.ID), asmSortedIDs(base.ID, a.run); !slices.Equal(got, want) {
		t.Errorf("kept the listing of runs %v, want the baseline and the finalized run %v", got, want)
	}
}

// A finalize that fails after the listing was written (here the run's end itself is refused by the database) prunes
// nothing: the whole transaction rolls back, the run stays running, and a later finalize prunes as usual.
func TestASMListedPruneRollsBackWithAFailedFinalize(t *testing.T) {
	a := newASMSwitchFixture(t)
	pg := a.s.m.pg
	older, base := asmListedHistory(t, a)
	a.record("192.0.2.21")
	fn := fmt.Sprintf("artex_test_refuse_end_%d", a.run)
	if _, err := pg.Exec(fmt.Sprintf(`CREATE FUNCTION %[1]s() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION 'test: the end of run %[2]d is refused'; END $f$;
CREATE TRIGGER %[1]s BEFORE UPDATE ON asm_runs FOR EACH ROW WHEN (OLD.id = %[2]d AND NEW.status IS DISTINCT FROM OLD.status) EXECUTE FUNCTION %[1]s()`, fn, a.run)); err != nil {
		t.Fatal(err)
	}
	dropped := false
	drop := func() {
		if !dropped {
			dropped = true
			if _, err := pg.Exec(fmt.Sprintf(`DROP TRIGGER IF EXISTS %[1]s ON asm_runs; DROP FUNCTION IF EXISTS %[1]s()`, fn)); err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(drop)
	if _, ref := a.call(a.ctx, "asm_finish_run", `{"summary":"refused"}`); ref == "" {
		t.Fatal("the finish was not refused")
	}
	if got := asmListedRunsKept(t, pg, a.sched.ID); !slices.Equal(got, []int64{older.ID, base.ID}) {
		t.Errorf("a failed finalize changed the listing: runs %v, want %v", got, []int64{older.ID, base.ID})
	}
	if r, err := pg.GetASMRun(context.Background(), a.run); err != nil || r.Status != db.ASMRunRunning {
		t.Fatalf("the run after the failed finalize: %+v %v", r, err)
	}
	drop()
	if fin := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"again"}`); fin["status"] == "" {
		t.Fatalf("finish: %v", fin)
	}
	if got, want := asmListedRunsKept(t, pg, a.sched.ID), asmSortedIDs(base.ID, a.run); !slices.Equal(got, want) {
		t.Errorf("kept the listing of runs %v, want %v", got, want)
	}
}

// R3 (owner decision on #386, 2026-12-23): the global assets table (the IP inventory of the Assets page) gets a row for
// an owned IP literal only when the run observed it. A literal the run only listed creates no row; an existing row of
// such a literal (an earlier observation) is neither updated (task_ids, last_seen) nor deleted. An observed literal gets
// its row as before. The same holds with the buffer rebuilt for the ended run, whose assets.json carries a baseline
// literal the run only listed. Addresses 192.0.2.86 to .88 are used by no other test of the package.
func TestASMListedLiteralStaysOutOfTheGlobalInventory(t *testing.T) {
	for _, rebuilt := range []bool{false, true} {
		t.Run(fmt.Sprintf("rebuilt=%v", rebuilt), func(t *testing.T) {
			const observed, listedOnly, historical = "192.0.2.86", "192.0.2.87", "192.0.2.88"
			a := newASMSwitchFixture(t)
			ctx, pg := context.Background(), a.s.m.pg
			a.nf.route(observed+":22", asmBannerServer(t, "SSH-2.0-OpenSSH_9.6p1\r\n"))
			ips := []string{observed, listedOnly, historical}
			clean := func() {
				if _, err := pg.Exec(`DELETE FROM assets WHERE type = 'ip' AND ip = ANY($1::text[])`, "{"+strings.Join(ips, ",")+"}"); err != nil {
					t.Error(err)
				}
			}
			clean()
			t.Cleanup(clean)
			// The historical literal: in the baseline with a port, and in the global inventory from an earlier task.
			at := a.clock.Now().Add(-24 * time.Hour).UTC()
			asmBaselineRun(t, a, []asm.Asset{{Host: historical, IPs: []string{historical}, Ownership: asm.OwnershipOwned,
				Ports: []asm.Port{{Port: 443, Proto: "tcp", Service: "https"}}, FirstSeen: at.Add(-30 * 24 * time.Hour), LastSeen: at}})
			if _, err := pg.Exec(`INSERT INTO assets (type, ip, company_source, task_ids, created_at, last_seen, updated_at)
VALUES ('ip', $1, 'scope', '{4242}', '2026-01-02T03:04:05Z', '2026-02-03T04:05:06Z', '2026-02-03T04:05:06Z')`, historical); err != nil {
				t.Fatal(err)
			}
			row := func(ip string) string {
				var s string
				if err := pg.QueryRow(`SELECT COALESCE((SELECT row(a.*)::text FROM assets a WHERE type = 'ip' AND ip = $1), '')`, ip).Scan(&s); err != nil {
					t.Fatal(err)
				}
				return s
			}
			histRow := row(historical)
			if histRow == "" {
				t.Fatal("the historical row was not seeded")
			}

			for _, h := range ips {
				a.record(h)
			}
			a.mustOK(a.ctx, "asm_port_scan", fmt.Sprintf(`{"host":%q}`, observed))
			if fin := a.mustOK(a.ctx, "asm_finish_run", `{"summary":"inventory"}`); fin["status"] == "" {
				t.Fatalf("finish: %v", fin)
			}
			run, err := pg.GetASMRun(ctx, a.run)
			if err != nil {
				t.Fatal(err)
			}
			task, err := a.s.asmCreateTask(a.sched, run, a.clock.Now())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pg.Exec(`UPDATE asm_runs SET task_id = $2 WHERE id = $1`, run.ID, task.ID); err != nil {
				t.Fatal(err)
			}
			if run, err = pg.GetASMRun(ctx, a.run); err != nil {
				t.Fatal(err)
			}
			if rebuilt {
				rt := a.s.asmRT()
				rt.mu.Lock()
				delete(rt.bufs, a.run)
				rt.mu.Unlock()
			}
			buf, err := a.s.asmBuf(ctx, a.run)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.s.asmWriteRows(ctx, run, buf); err != nil {
				t.Fatal(err)
			}
			if got := row(listedOnly); got != "" {
				t.Errorf("the listed-only literal got a global asset row: %s", got)
			}
			if got := row(historical); got != histRow {
				t.Errorf("the historical row of a literal the run only listed changed:\n  %s\n  %s", histRow, got)
			}
			var n int
			if err := pg.QueryRow(`SELECT count(*) FROM assets WHERE type = 'ip' AND ip = $1 AND $2::bigint = ANY(task_ids)`, observed, task.ID).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Errorf("the observed literal has %d global asset rows of the run's task, want 1", n)
			}
		})
	}
}

func asmSortedIDs(ids ...int64) []int64 {
	slices.Sort(ids)
	return ids
}

// A finding on a listed-only owned literal (owner decision 7 on #386, 2026-12-24): it has no link to a global asset,
// because the literal has none (R3), but it keeps its target identity (the literal's key, and an id from the key, the
// class and the structured detail that a later run reproduces), its scope (the run of the schedule, the run's task),
// its provenance (worker asm, the run's task) and its evidence. No observation is created to give it an asset: the
// schedule has no verified, candidate or observation row of the literal, and the global inventory no row. Address
// 192.0.2.89 is used by no other test of the package.
func TestASMFindingOnAListedOnlyLiteralKeepsItsIdentity(t *testing.T) {
	const lit = "192.0.2.89"
	a := newASMSwitchFixture(t)
	pg := a.s.m.pg
	clean := func() {
		if _, err := pg.Exec(`DELETE FROM assets WHERE type = 'ip' AND ip = $1`, lit); err != nil {
			t.Error(err)
		}
	}
	clean()
	t.Cleanup(clean)
	wantID := asm.Fingerprint(lit, "exposed_rdp", asm.StableDetail(3389, "tcp", "", ""))
	const evidence = "3389/tcp answered an RDP negotiation"
	finding := fmt.Sprintf(`{"asset":%q,"class":"exposed_rdp","port":3389,"protocol":"tcp","title":"RDP exposed","evidence":%q}`, lit, evidence)

	// runFinding records the literal (a listing only) and the finding in the run of ctx, finishes it, writes the global
	// rows with the run's task and returns the run, its task and its findings.json.
	runFinding := func(ctx context.Context, runID int64) (*db.ASMRun, string, []asm.Finding) {
		t.Helper()
		// A complete run (discovery ran), so that run 1 is the baseline of run 2.
		a.look.dns["www.example.test/A"] = []string{"192.0.2.10"}
		a.mustOK(ctx, "asm_ct_lookup", `{"domain":"example.test"}`)
		a.mustOK(ctx, "asm_dns_query", `{"name":"www.example.test"}`)
		a.mustOK(ctx, "asm_record_asset", `{"host":"www.example.test"}`)
		a.mustOK(ctx, "asm_record_asset", fmt.Sprintf(`{"host":%q}`, lit))
		res := a.mustOK(ctx, "asm_record_finding", finding)
		if res["id"] != wantID {
			t.Fatalf("finding id %v, want %s (the literal's key, the class and the structured detail)", res["id"], wantID)
		}
		if fin := a.mustOK(ctx, "asm_finish_run", `{"summary":"listed finding"}`); fin["status"] != "complete" {
			t.Fatalf("finish: %v, want a complete run", fin)
		}
		run, err := pg.GetASMRun(ctx, runID)
		if err != nil {
			t.Fatal(err)
		}
		task, err := a.s.asmCreateTask(a.sched, run, a.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pg.Exec(`UPDATE asm_runs SET task_id = $2 WHERE id = $1`, run.ID, task.ID); err != nil {
			t.Fatal(err)
		}
		if run, err = pg.GetASMRun(ctx, runID); err != nil {
			t.Fatal(err)
		}
		buf, err := a.s.asmBuf(ctx, runID)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.s.asmWriteRows(ctx, run, buf); err != nil {
			t.Fatal(err)
		}
		snap, err := asm.ParseSnapshot(nil, []byte(a.artifact(run, "findings.json")))
		if err != nil {
			t.Fatal(err)
		}
		return run, task.ID, snap.Findings
	}
	// noModelRows: the literal has no row of the durable model but its listing, and no global asset row.
	noModelRows := func(runID int64) {
		t.Helper()
		key, err := asm.AssetKey(a.sched.ID, lit)
		if err != nil {
			t.Fatal(err)
		}
		if n := asmCandCount(t, pg, `SELECT (SELECT count(*) FROM asm_assets WHERE schedule_id=$1 AND host=$2)
 + (SELECT count(*) FROM asm_candidate_assets WHERE schedule_id=$1 AND host=$2)
 + (SELECT count(*) FROM asm_observations WHERE schedule_id=$1 AND (asset_key=$3 OR position($2 in COALESCE(endpoint_key, '')) > 0))`,
			a.sched.ID, lit, key); n != 0 {
			t.Errorf("the listed-only literal has %d verified, candidate or observation rows: a finding creates no observation", n)
		}
		var n int
		if err := pg.QueryRow(`SELECT count(*) FROM assets WHERE type = 'ip' AND ip = $1`, lit).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("the listed-only literal has %d global asset rows", n)
		}
		if got := asmListedRows(t, pg, a.sched.ID, runID); len(got) != 1 || !strings.HasPrefix(got[0], lit+"@") {
			t.Errorf("stored listing %v, want the literal", got)
		}
	}
	// globalRow checks the run's findings row: its task, worker and evidence, and no asset link.
	globalRow := func(taskID string) {
		t.Helper()
		var worker, ev, ids, vc string
		if err := pg.QueryRow(`SELECT worker, evidence, asset_ids::text, vulnclass FROM findings WHERE task_id = $1::bigint`, taskID).Scan(&worker, &ev, &ids, &vc); err != nil {
			t.Fatalf("the finding of the run's task %s: %v", taskID, err)
		}
		if worker != "asm" || ev != evidence || ids != "[]" || vc != "asm_exposed_rdp" {
			t.Errorf("findings row: worker %q evidence %q asset_ids %s vulnclass %q, want asm, the evidence, [] and asm_exposed_rdp", worker, ev, ids, vc)
		}
	}

	run1, task1, f1 := runFinding(a.ctx, a.run)
	if _, ok := asmSwitchFind(asmAssetsOf(t, a, run1.ID), lit); ok {
		t.Errorf("assets.json of run 1 has the listed-only literal")
	}
	if len(f1) != 1 || f1[0].ID != wantID || f1[0].Asset != lit || f1[0].Evidence != evidence || f1[0].Status != asm.StatusNew {
		t.Fatalf("findings.json of run 1: %+v, want the finding on %s with its id, evidence and status new", f1, lit)
	}
	if c := asmChangesOf(t, a, run1.ID); len(c.NewFindings) != 1 || c.NewFindings[0].ID != wantID || c.NewFindings[0].Asset != lit {
		t.Errorf("changes.json of run 1: new findings %+v", c.NewFindings)
	}
	noModelRows(run1.ID)
	globalRow(task1)

	// A later run of the same schedule that lists the literal and finds the same thing again: the same id, status
	// existing, nothing resolved, still no asset and no observation.
	a.clock.set(a.clock.Now().Add(7 * 24 * time.Hour))
	a.window = a.clock.Now().Add(3 * time.Hour)
	ctx2, r2 := a.asmFixture.run()
	run2, task2, f2 := runFinding(ctx2, r2.ID)
	if len(f2) != 1 || f2[0].ID != wantID || f2[0].Asset != lit || f2[0].Status != asm.StatusExisting {
		t.Fatalf("findings.json of run 2: %+v, want the same finding, existing", f2)
	}
	if c := asmChangesOf(t, a, run2.ID); len(c.NewFindings) != 0 || len(c.ResolvedFindings) != 0 {
		t.Errorf("changes.json of run 2: new %+v resolved %+v, want neither", c.NewFindings, c.ResolvedFindings)
	}
	noModelRows(run2.ID)
	globalRow(task2)
}
