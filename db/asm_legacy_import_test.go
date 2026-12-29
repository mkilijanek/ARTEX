package db

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db/dbtest"
)

// The one-time legacy history import (#386 [ASM-CORE-M3], ADR 0022 C7, migration 5020).

var (
	legacyT1 = time.Date(2026, 1, 5, 2, 0, 0, 0, time.UTC)
	legacyT2 = time.Date(2026, 1, 12, 2, 0, 0, 0, time.UTC)
	legacyT3 = time.Date(2026, 1, 19, 2, 0, 0, 0, time.UTC)
)

// legacyRun stores a finished run of a release before the durable model: no coverage marker, no observation, and the
// assets.json its diff wrote. It returns the run id and the sha256 of the artifact.
func legacyRun(t *testing.T, d *DB, sid int64, status string, started time.Time, assets []asm.Asset) (int64, string) {
	t.Helper()
	ctx := context.Background()
	fin := started.Add(time.Hour)
	r, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: status, StartedAt: started, FinishedAt: &fin, Complete: status == ASMRunComplete})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := asm.MarshalAssets(assets)
	if err != nil {
		t.Fatal(err)
	}
	return r.ID, legacyPut(t, d, r.ID, doc)
}

func legacyPut(t *testing.T, d *DB, runID int64, doc []byte) string {
	t.Helper()
	if _, err := d.PutASMRunArtifact(context.Background(), runID, "assets.json", doc); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(doc)
	return hex.EncodeToString(sum[:])
}

// legacyHistory is a schedule's history as the legacy writer left it: run 1 (complete) saw www and an IP literal, and
// a candidate; run 2 (partial) saw api and carried www over unchanged; run 3 was started by the durable path (coverage
// marker); run 4 is still running; run 5 was skipped and has no artifact.
type legacyHistory struct {
	sid                    int64
	run1, run2, run3, run4 int64
	sum1, sum2             string
}

func seedLegacyHistory(t *testing.T, d *DB, label string) legacyHistory {
	t.Helper()
	ctx := context.Background()
	h := legacyHistory{sid: apiTestSchedule(t, d, label)}
	seen1 := legacyT1.Add(50 * time.Minute)
	www := asm.Asset{Host: "www.example.test", IPs: []string{"192.0.2.1", "2001:db8::1"}, Ownership: asm.OwnershipOwned,
		Ports: []asm.Port{{Port: 22, Proto: "tcp", Service: "ssh", Version: "OpenSSH_9.6"}, {Port: 443, Proto: "tcp", Service: "https"}},
		TLS:   &asm.TLSInfo{Fingerprint: "ab", Issuer: "CN=Example CA", NotAfter: legacyT3}, HTTP: &asm.HTTPInfo{Status: 200, Title: "Home"},
		FirstSeen: time.Date(2025, 11, 1, 2, 0, 0, 0, time.UTC), LastSeen: seen1}
	lit := asm.Asset{Host: "192.0.2.5", IPs: []string{"192.0.2.5"}, Ownership: asm.OwnershipOwned,
		Ports:     []asm.Port{{Port: 80, Proto: "tcp", Service: "http"}, {Port: 53, Proto: "udp", Service: "domain"}},
		FirstSeen: seen1, LastSeen: seen1}
	cand := asm.Asset{Host: "cdn.example.net", IPs: []string{"198.51.100.7"}, Ownership: asm.OwnershipUnverified, ThirdParty: true,
		FirstSeen: seen1, LastSeen: seen1}
	h.run1, h.sum1 = legacyRun(t, d, h.sid, ASMRunComplete, legacyT1, []asm.Asset{www, lit, cand})

	seen2 := legacyT2.Add(40 * time.Minute)
	api := asm.Asset{Host: "api.example.test", IPs: []string{"192.0.2.2"}, Ownership: asm.OwnershipOwned, FirstSeen: seen2, LastSeen: seen2}
	gone := asm.Asset{Host: "old.example.test", IPs: []string{"192.0.2.9"}, Ownership: asm.OwnershipOwned, FirstSeen: seen1, LastSeen: seen1, MissedRuns: 1}
	h.run2, h.sum2 = legacyRun(t, d, h.sid, ASMRunPartial, legacyT2, []asm.Asset{www, api, gone}) // www: carried over

	r3, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: h.sid, Status: ASMRunComplete, StartedAt: legacyT3})
	if err != nil {
		t.Fatal(err)
	}
	h.run3 = r3.ID
	if _, err := d.Exec(`INSERT INTO asm_run_coverage_totals(run_id) VALUES ($1)`, h.run3); err != nil {
		t.Fatal(err)
	}
	legacyPut(t, d, h.run3, []byte(`[]`))
	r4, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: h.sid, Status: ASMRunRunning, StartedAt: legacyT3.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	h.run4 = r4.ID
	legacyPut(t, d, h.run4, []byte(`[]`))
	if _, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: h.sid, Status: ASMRunSkippedWindow, StartedAt: legacyT3.Add(2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return h
}

func legacyCount(t *testing.T, d *DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := d.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// legacyState is every row of the schedule in the inventory and import tables, as text, to compare before and after.
func legacyState(t *testing.T, d *DB, sid int64) string {
	t.Helper()
	var s string
	if err := d.QueryRow(`SELECT concat_ws('|',
  (SELECT string_agg(concat_ws(',', asset_key, host, ownership, first_seen, last_seen), ';' ORDER BY asset_key) FROM asm_assets WHERE schedule_id = $1),
  (SELECT string_agg(concat_ws(',', endpoint_key, ip, port, transport, first_seen, last_seen), ';' ORDER BY endpoint_key) FROM asm_endpoints WHERE schedule_id = $1),
  (SELECT string_agg(concat_ws(',', run_id, subject_key, kind, basis, source, fields::text, observed_at, recorded_at), ';' ORDER BY run_id, subject_key, kind) FROM asm_observations WHERE schedule_id = $1),
  (SELECT string_agg(concat_ws(',', counts::text, over_cap, completed_at), ';') FROM asm_legacy_imports WHERE schedule_id = $1),
  (SELECT string_agg(concat_ws(',', run_id, artifact_sha256, observations), ';' ORDER BY run_id) FROM asm_legacy_import_runs WHERE schedule_id = $1))`, sid).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// Several runs are imported with their own times and the legacy_import provenance; carried-over entries, candidates,
// durable, unfinished and skipped runs are not; nothing is invented (no coverage, no evidence, no endpoint the artifact
// does not name, no observed service basis).
func TestASMLegacyImportPreservesHistoryAndProvenance(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacyimp").DSN)
	ctx := context.Background()
	h := seedLegacyHistory(t, d, "imp")

	rep, err := d.ImportASMLegacyHistory(ctx, h.sid, DefaultASMLegacyImportLimits)
	if err != nil {
		t.Fatal(err)
	}
	want := ASMLegacyImportCounts{RunsImported: 2, RunsDurable: 1, RunsUnfinished: 1, RunsWithoutArtifact: 1,
		AssetsImported: 3, AssetsCarriedOver: 2, AssetsNotOwned: 1,
		FactsUnattributed: 4, // www in run 1: 2 ports of a host name, its tls and its http
		Observations:      7} // run 1: www dns_a and dns_aaaa, the literal's 2 port_open and 2 service_hint; run 2: api dns_a
	if rep.AlreadyImported || rep.OverCap || rep.Counts != want {
		t.Fatalf("report %+v, want counts %+v", rep, want)
	}

	type row struct {
		run              int64
		host, kind       string
		basis, source    string
		ip               string
		port             int
		transport        string
		fields, evidence string
		observedAt       time.Time
	}
	rows, err := d.Query(`SELECT o.run_id, a.host, o.kind, o.basis, o.source, COALESCE(host(e.ip), ''), COALESCE(e.port, 0),
  COALESCE(e.transport, ''), o.fields::text, o.evidence_ref, o.observed_at
FROM asm_observations o JOIN asm_assets a ON a.schedule_id = o.schedule_id AND a.asset_key = o.asset_key
LEFT JOIN asm_endpoints e ON e.schedule_id = o.schedule_id AND e.endpoint_key = o.endpoint_key
WHERE o.schedule_id = $1 ORDER BY o.run_id, a.host, o.kind, e.port`, h.sid)
	if err != nil {
		t.Fatal(err)
	}
	var got []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.run, &r.host, &r.kind, &r.basis, &r.source, &r.ip, &r.port, &r.transport, &r.fields, &r.evidence, &r.observedAt); err != nil {
			t.Fatal(err)
		}
		r.observedAt = r.observedAt.UTC()
		got = append(got, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	seen1, seen2 := legacyT1.Add(50*time.Minute), legacyT2.Add(40*time.Minute)
	wantRows := []row{
		{h.run1, "192.0.2.5", "port_open", "observed", "legacy_import", "192.0.2.5", 53, "udp", `{}`, "", seen1},
		{h.run1, "192.0.2.5", "port_open", "observed", "legacy_import", "192.0.2.5", 80, "tcp", `{}`, "", seen1},
		{h.run1, "192.0.2.5", "service_hint", "inferred", "legacy_import", "192.0.2.5", 53, "udp", `{"name": "domain"}`, "", seen1},
		{h.run1, "192.0.2.5", "service_hint", "inferred", "legacy_import", "192.0.2.5", 80, "tcp", `{"name": "http"}`, "", seen1},
		{h.run1, "www.example.test", "dns_a", "observed", "legacy_import", "", 0, "", `{"addrs": ["192.0.2.1"]}`, "", seen1},
		{h.run1, "www.example.test", "dns_aaaa", "observed", "legacy_import", "", 0, "", `{"addrs": ["2001:db8::1"]}`, "", seen1},
		{h.run2, "api.example.test", "dns_a", "observed", "legacy_import", "", 0, "", `{"addrs": ["192.0.2.2"]}`, "", seen2},
	}
	if len(got) != len(wantRows) {
		t.Fatalf("observations:\n%+v\nwant\n%+v", got, wantRows)
	}
	for i := range got {
		if got[i] != wantRows[i] {
			t.Errorf("observation %d: %+v, want %+v", i, got[i], wantRows[i])
		}
	}

	// The asset rows keep the artifact's times: www's first_seen is the legacy first_seen, its last_seen the run 1
	// observation (run 2 carried it over, so it is not an observation of run 2).
	var first, last time.Time
	if err := d.QueryRow(`SELECT first_seen, last_seen FROM asm_assets WHERE schedule_id = $1 AND host = 'www.example.test'`, h.sid).Scan(&first, &last); err != nil {
		t.Fatal(err)
	}
	if !first.Equal(time.Date(2025, 11, 1, 2, 0, 0, 0, time.UTC)) || !last.Equal(seen1) {
		t.Errorf("www first/last seen %v %v", first, last)
	}
	if n := legacyCount(t, d, `SELECT count(*) FROM asm_assets WHERE schedule_id = $1 AND host IN ('cdn.example.net', 'old.example.test')`, h.sid); n != 0 {
		t.Errorf("%d rows for the candidate or the carried-over asset, want 0", n)
	}

	// No coverage is manufactured: the imported runs keep coverage version 0 and an empty manifest.
	for _, run := range []int64{h.run1, h.run2} {
		if v, err := d.ASMRunCoverageVersion(ctx, run); err != nil || v != 0 {
			t.Errorf("run %d: coverage version %d (%v), want 0", run, v, err)
		}
		if m, err := d.ASMRunCoverage(ctx, run); err != nil || len(m.Entries) != 0 {
			t.Errorf("run %d: coverage manifest %+v (%v), want empty", run, m.Entries, err)
		}
	}
	if n := legacyCount(t, d, `SELECT count(*) FROM asm_run_coverage c JOIN asm_runs r ON r.id = c.run_id WHERE r.schedule_id = $1`, h.sid); n != 0 {
		t.Errorf("%d coverage rows, want 0", n)
	}

	prov, err := d.ASMLegacyImportRuns(ctx, h.sid)
	if err != nil {
		t.Fatal(err)
	}
	wantProv := []ASMLegacyImportRun{{h.run1, "legacy_import", "unverified", h.sum1, 6}, {h.run2, "legacy_import", "unverified", h.sum2, 1}}
	if len(prov) != 2 || prov[0] != wantProv[0] || prov[1] != wantProv[1] {
		t.Errorf("provenance %+v, want %+v", prov, wantProv)
	}
	var source, coverage string
	if err := d.QueryRow(`SELECT source, coverage FROM asm_legacy_imports WHERE schedule_id = $1`, h.sid).Scan(&source, &coverage); err != nil || source != "legacy_import" || coverage != "unverified" {
		t.Errorf("marker %q %q (%v)", source, coverage, err)
	}
	// The durable run keeps only what the durable path wrote, and the running run is not touched.
	if n := legacyCount(t, d, `SELECT count(*) FROM asm_observations WHERE run_id IN ($1, $2)`, h.run3, h.run4); n != 0 {
		t.Errorf("%d observations for the durable or running run", n)
	}
	// The projection input of an imported run is the imported observations, attributed to the run.
	obs, err := d.ListASMRunObservations(ctx, h.sid, h.run2)
	if err != nil || len(obs) != 1 || obs[0].Host != "api.example.test" || obs[0].Source != ASMLegacyImportSource || !obs[0].ObservedAt.Equal(seen2) {
		t.Errorf("run 2 observations %+v (%v)", obs, err)
	}
}

// A second import of a schedule is a no-op: same rows, same marker, AlreadyImported; the pending list no longer has it.
func TestASMLegacyImportIsIdempotent(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacyidem").DSN)
	ctx := context.Background()
	h := seedLegacyHistory(t, d, "idem")
	pending, err := d.ASMLegacyImportPending(ctx)
	if err != nil || len(pending) != 1 || pending[0] != h.sid {
		t.Fatalf("pending %v (%v)", pending, err)
	}
	first, err := d.ImportASMLegacyHistory(ctx, h.sid, DefaultASMLegacyImportLimits)
	if err != nil {
		t.Fatal(err)
	}
	before := legacyState(t, d, h.sid)
	again, err := d.ImportASMLegacyHistory(ctx, h.sid, DefaultASMLegacyImportLimits)
	if err != nil {
		t.Fatal(err)
	}
	if !again.AlreadyImported || again.Counts != first.Counts || again.OverCap != first.OverCap {
		t.Errorf("second import %+v, want AlreadyImported with the counts %+v", again, first.Counts)
	}
	if after := legacyState(t, d, h.sid); after != before {
		t.Errorf("the second import changed the rows:\n%s\n---\n%s", before, after)
	}
	if pending, err := d.ASMLegacyImportPending(ctx); err != nil || len(pending) != 0 {
		t.Errorf("pending after the import %v (%v)", pending, err)
	}
	if _, err := d.ImportASMLegacyHistory(ctx, h.sid+1000, DefaultASMLegacyImportLimits); !errors.Is(err, ErrASMNotFound) {
		t.Errorf("an unknown schedule: %v, want ErrASMNotFound", err)
	}
}

// Concurrent starts import a schedule exactly once: one call writes, the others find the marker.
func TestASMLegacyImportConcurrentStartsImportOnce(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacyconc").DSN)
	ctx := context.Background()
	h := seedLegacyHistory(t, d, "conc")
	var wg sync.WaitGroup
	reps := make([]ASMLegacyImportReport, 4)
	errs := make([]error, 4)
	for i := range reps {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			reps[i], errs[i] = d.ImportASMLegacyHistory(ctx, h.sid, DefaultASMLegacyImportLimits)
		}(i)
	}
	wg.Wait()
	wrote := 0
	for i := range reps {
		if errs[i] != nil {
			t.Fatalf("import %d: %v", i, errs[i])
		}
		if !reps[i].AlreadyImported {
			wrote++
		}
	}
	if wrote != 1 {
		t.Errorf("%d imports wrote, want exactly 1", wrote)
	}
	if n := legacyCount(t, d, `SELECT count(*) FROM asm_observations WHERE schedule_id = $1`, h.sid); n != 7 {
		t.Errorf("%d observations, want 7", n)
	}
}

// A malformed artifact fails the import of its schedule as a whole: the rows already written for newer runs are rolled
// back, no marker is left, the schedule stays pending, and the next attempt (after the artifact is readable) imports it.
// A truncated artifact is refused the same way (owner decision of 2026-12-25 on #386, option B; it was a counted skip
// before): the retry imports the schedule only once both artifacts are whole.
func TestASMLegacyImportFailureRollsBackTheSchedule(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacyfail").DSN)
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "fail")
	bad, _ := legacyRun(t, d, sid, ASMRunComplete, legacyT1, nil)
	legacyPut(t, d, bad, []byte(`[{"host": "broken.example.test", "ips": [`))
	seen := legacyT2.Add(time.Minute)
	legacyRun(t, d, sid, ASMRunComplete, legacyT2, []asm.Asset{{Host: "www.example.test", IPs: []string{"192.0.2.1"},
		Ownership: asm.OwnershipOwned, FirstSeen: seen, LastSeen: seen}})
	trunc, _ := legacyRun(t, d, sid, ASMRunPartial, legacyT3, []asm.Asset{{Host: "t.example.test", IPs: []string{"192.0.2.3"},
		Ownership: asm.OwnershipOwned, FirstSeen: legacyT3.Add(time.Minute), LastSeen: legacyT3.Add(time.Minute)}})
	if _, err := d.Exec(`UPDATE asm_run_artifacts SET truncated = true WHERE run_id = $1`, trunc); err != nil {
		t.Fatal(err)
	}

	// Newest first: the truncated newest run refuses the import before anything is written.
	if _, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits); !errors.Is(err, ErrASMLegacyArtifactTruncated) {
		t.Fatalf("the import of a truncated artifact: %v, want a refusal", err)
	}
	if state := legacyState(t, d, sid); state != "" {
		t.Errorf("the refused import left rows: %q", state)
	}
	// With the truncated artifact replaced, the www run is written, then the malformed oldest run fails.
	legacyPut(t, d, trunc, []byte(`[]`))
	if _, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits); !errors.Is(err, ErrASMLegacyArtifactInvalid) {
		t.Fatalf("the import of a malformed artifact: %v, want a refusal", err)
	}
	if state := legacyState(t, d, sid); state != "" {
		t.Errorf("the failed import left rows: %q", state)
	}
	if pending, err := d.ASMLegacyImportPending(ctx); err != nil || len(pending) != 1 || pending[0] != sid {
		t.Errorf("pending after the failure %v (%v), want the schedule", pending, err)
	}

	legacyPut(t, d, bad, []byte(`[]`))
	rep, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Counts.RunsImported != 3 || rep.Counts.RunsTruncated != 0 || rep.Counts.Observations != 1 {
		t.Errorf("the retried import: %+v", rep.Counts)
	}
}

// Schedules are isolated: importing one writes nothing for another (even for the same host), each has its own keys and
// marker, and deleting a schedule removes its marker and provenance only.
func TestASMLegacyImportCrossScheduleIsolation(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacyiso").DSN)
	ctx := context.Background()
	a, b := seedLegacyHistory(t, d, "isoa"), seedLegacyHistory(t, d, "isob")
	if _, err := d.ImportASMLegacyHistory(ctx, a.sid, DefaultASMLegacyImportLimits); err != nil {
		t.Fatal(err)
	}
	if state := legacyState(t, d, b.sid); state != "" {
		t.Errorf("schedule b has rows after the import of a: %q", state)
	}
	if pending, err := d.ASMLegacyImportPending(ctx); err != nil || len(pending) != 1 || pending[0] != b.sid {
		t.Errorf("pending %v (%v), want only b", pending, err)
	}
	if _, err := d.ImportASMLegacyHistory(ctx, b.sid, DefaultASMLegacyImportLimits); err != nil {
		t.Fatal(err)
	}
	if n := legacyCount(t, d, `SELECT count(*) FROM asm_assets x JOIN asm_assets y ON x.asset_key = y.asset_key WHERE x.schedule_id = $1 AND y.schedule_id = $2`, a.sid, b.sid); n != 0 {
		t.Errorf("%d asset keys shared between the schedules", n)
	}
	if _, err := d.Exec(`DELETE FROM asm_schedules WHERE id = $1`, a.sid); err != nil {
		t.Fatal(err)
	}
	if n := legacyCount(t, d, `SELECT (SELECT count(*) FROM asm_legacy_imports WHERE schedule_id = $1) + (SELECT count(*) FROM asm_legacy_import_runs WHERE schedule_id = $1)`, a.sid); n != 0 {
		t.Errorf("%d import rows of the deleted schedule", n)
	}
	if n := legacyCount(t, d, `SELECT count(*) FROM asm_legacy_import_runs WHERE schedule_id = $1`, b.sid); n != 2 {
		t.Errorf("schedule b has %d provenance rows, want 2", n)
	}
}

// The bounds are explicit: runs past MaxRuns (the oldest), assets past MaxAssetsPerRun (in host order) and a run that
// would pass MaxObservations are counted and set over_cap, and are never imported in part.
func TestASMLegacyImportCaps(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacycap").DSN)
	ctx := context.Background()
	owned := func(host, ip string, at time.Time) asm.Asset {
		return asm.Asset{Host: host, IPs: []string{ip}, Ownership: asm.OwnershipOwned, FirstSeen: at, LastSeen: at}
	}
	mk := func(label string) (int64, []int64) {
		sid := apiTestSchedule(t, d, label)
		var runs []int64
		for _, start := range []time.Time{legacyT1, legacyT2, legacyT3} {
			at := start.Add(time.Minute)
			id, _ := legacyRun(t, d, sid, ASMRunComplete, start, []asm.Asset{owned("a.example.test", "192.0.2.1", at), owned("b.example.test", "192.0.2.2", at)})
			runs = append(runs, id)
		}
		return sid, runs
	}

	sid, runs := mk("caprun")
	rep, err := d.ImportASMLegacyHistory(ctx, sid, ASMLegacyImportLimits{MaxRuns: 2, MaxAssetsPerRun: 1, MaxObservations: 100})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OverCap || rep.Counts.RunsImported != 2 || rep.Counts.RunsOverCap != 1 || rep.Counts.AssetsOverCap != 2 || rep.Counts.Observations != 2 {
		t.Errorf("run and asset caps: %+v", rep)
	}
	if n := legacyCount(t, d, `SELECT count(*) FROM asm_observations WHERE run_id = $1`, runs[0]); n != 0 {
		t.Errorf("the oldest run, over the run cap, has %d observations", n)
	}
	if n := legacyCount(t, d, `SELECT count(*) FROM asm_assets WHERE schedule_id = $1 AND host = 'b.example.test'`, sid); n != 0 {
		t.Error("the asset past the per-run cap was imported")
	}
	var overCap bool
	if err := d.QueryRow(`SELECT over_cap FROM asm_legacy_imports WHERE schedule_id = $1`, sid).Scan(&overCap); err != nil || !overCap {
		t.Errorf("marker over_cap %v (%v)", overCap, err)
	}

	sid, runs = mk("capobs")
	rep, err = d.ImportASMLegacyHistory(ctx, sid, ASMLegacyImportLimits{MaxRuns: 10, MaxAssetsPerRun: 10, MaxObservations: 3})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OverCap || rep.Counts.RunsImported != 1 || rep.Counts.RunsOverCap != 2 || rep.Counts.Observations != 2 {
		t.Errorf("observation cap: %+v", rep)
	}
	if n := legacyCount(t, d, `SELECT count(*) FROM asm_observations WHERE schedule_id = $1 AND run_id <> $2`, sid, runs[2]); n != 0 {
		t.Errorf("%d observations of the runs over the observation cap", n)
	}
	if _, err := d.ImportASMLegacyHistory(ctx, sid, ASMLegacyImportLimits{}); err == nil {
		t.Error("zero limits were accepted")
	}
}

// Current observations coexist with imported facts: a run the durable path wrote (observations of another source, no
// coverage marker) is not imported and its rows stay byte for byte; the asset keeps the newer live last_seen and
// classification and gets the older legacy first_seen; each run lists only its own rows. A live write after the import
// moves the asset as usual.
func TestASMLegacyImportCoexistsWithDurableObservations(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacycoex").DSN)
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "coex")
	legacyFirst, seen1 := time.Date(2025, 11, 1, 2, 0, 0, 0, time.UTC), legacyT1.Add(50*time.Minute)
	legacyID, _ := legacyRun(t, d, sid, ASMRunComplete, legacyT1, []asm.Asset{{Host: "www.example.test", IPs: []string{"192.0.2.1"},
		Ownership: asm.OwnershipOwned, FirstSeen: legacyFirst, LastSeen: seen1}})

	liveAt := legacyT2.Add(10 * time.Minute)
	durableID, _ := legacyRun(t, d, sid, ASMRunComplete, legacyT2, []asm.Asset{{Host: "www.example.test", IPs: []string{"192.0.2.7"},
		Ownership: asm.OwnershipOwned, FirstSeen: legacyFirst, LastSeen: legacyT2.Add(30 * time.Minute)}})
	live := asmTestObservation(sid, durableID, "www.example.test", liveAt)
	live.Asset.Ownership = asm.OwnershipUnverified
	asmWhileRunning(t, d, durableID, func() { // written while the run was running (#386)
		if _, err := d.RecordASMObservation(ctx, live); err != nil {
			t.Fatal(err)
		}
	})
	durableRows := func() string {
		t.Helper()
		var s string
		if err := d.QueryRow(`SELECT string_agg(concat_ws(',', subject_key, kind, basis, source, fields::text, evidence_ref, observed_at, recorded_at), ';' ORDER BY kind)
FROM asm_observations WHERE run_id = $1`, durableID).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := durableRows()

	rep, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Counts.RunsDurable != 1 || rep.Counts.RunsImported != 1 || rep.Counts.Observations != 1 {
		t.Fatalf("counts %+v, want the durable run skipped and the legacy run imported", rep.Counts)
	}
	if after := durableRows(); after != before {
		t.Errorf("the durable run's observations changed:\n%s\n---\n%s", before, after)
	}
	asset := func() (string, time.Time, time.Time) {
		t.Helper()
		var own string
		var first, last time.Time
		if err := d.QueryRow(`SELECT ownership, first_seen, last_seen FROM asm_assets WHERE schedule_id = $1 AND host = 'www.example.test'`, sid).Scan(&own, &first, &last); err != nil {
			t.Fatal(err)
		}
		return own, first.UTC(), last.UTC()
	}
	if own, first, last := asset(); own != asm.OwnershipUnverified || !first.Equal(legacyFirst) || !last.Equal(liveAt) {
		t.Errorf("asset after the import: %s %v %v, want the live classification and last_seen and the legacy first_seen", own, first, last)
	}
	for run, source := range map[int64]string{legacyID: ASMLegacyImportSource, durableID: "dns"} {
		obs, err := d.ListASMRunObservations(ctx, sid, run)
		if err != nil || len(obs) != 1 || obs[0].Source != source {
			t.Errorf("run %d lists %+v (%v), want its one %s observation", run, obs, err, source)
		}
	}

	later, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: ASMRunRunning, StartedAt: legacyT3})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, later.ID, "www.example.test", legacyT3.Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	if own, first, last := asset(); own != asm.OwnershipOwned || !first.Equal(legacyFirst) || !last.Equal(legacyT3.Add(time.Minute)) {
		t.Errorf("asset after a later live write: %s %v %v", own, first, last)
	}
}
