package db

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db/dbtest"
)

// Upgrade from a database that release v0.8.9m wrote, to this binary (#393, refs #386 and #325 M8). Test-only: nothing
// here changes a migration, a projection or assets.json; every test states what the code does today.
//
// A v0.8.9m database is the embedded migrations up to 5023 (the last migration of that release; no later migration is
// needed to read its data) holding what that release leaves behind in the ASM tables:
//   - runs of earlier releases, before the durable model, that exist only as assets.json (legacy runs), which the first
//     start of v0.8.9m imported once (source legacy_import, coverage unverified);
//   - a complete run of the durable path (coverage marker, coverage manifest, observations of several sources) and a
//     run that the process died in (running);
//   - the assets.json, findings.json and changes.json artifacts of those runs.
//
// The history is generated here (example.com, example.net, 192.0.2.0/24, 198.51.100.0/24, 2001:db8::/32), never derived
// from a real database. The legacy import and the observation writers are the code of this tree: db/asm_legacy_import.go
// and db/asm_inventory.go are unchanged since the v0.8.9m tag.
//
// One migration above 5023 exists at this commit: 5024 (response declarations, #569), which adds two tables and changes no
// existing table, column or constraint. The start of this binary on a v0.8.9m database therefore applies exactly that one:
// the ledger gains its row, the two new tables are empty, and every ASM row and sequence that v0.8.9m wrote is unchanged
// (requireV089mUnchanged tolerates an added empty table or column, never a changed value or a gained or lost row). That is
// a real, if small, check of an upgrade today, and it is the guard for the migrations that follow.
//
// Tests that carry a "PINS-OPEN-386(n)" tag pin what the code does today for a decision #386 has not taken (candidates,
// what the import stores and omits); they are updated together with that decision, like asmSwitchGaps in the server tests.
//
// The "v0.8.9m start" is the embedded set filtered to 5023, so these tests keep their meaning when a newer migration is
// added: the upgrade then is the start that applies it, and the invariants below are what it must preserve.

// v089mLastMigration is the newest migration the v0.8.9m release ships.
const v089mLastMigration = 5023

// v089mMigrations is the embedded migrations without the files newer than v089mLastMigration.
func v089mMigrations(t *testing.T) fstest.MapFS {
	t.Helper()
	set := migrationSet(t, nil)
	for name := range set {
		v, err := strconv.Atoi(name[:4])
		if err != nil {
			t.Fatalf("migration file %q has no version prefix", name)
		}
		if v > v089mLastMigration {
			delete(set, name)
		}
	}
	if _, ok := set[sourceKeyMigration]; !ok {
		t.Fatalf("the v0.8.9m set lacks %s", sourceKeyMigration)
	}
	return set
}

var (
	v089mLegacy1  = time.Date(2026, 1, 5, 2, 0, 0, 0, time.UTC)  // a run of an earlier release, complete
	v089mLegacy2  = time.Date(2026, 1, 12, 2, 0, 0, 0, time.UTC) // a run of an earlier release, partial
	v089mDurable  = time.Date(2026, 2, 2, 2, 0, 0, 0, time.UTC)  // a complete run of v0.8.9m's durable path
	v089mCrashed  = time.Date(2026, 2, 9, 2, 0, 0, 0, time.UTC)  // a run the process died in
	v089mAfter    = time.Date(2026, 3, 2, 2, 0, 0, 0, time.UTC)  // the first run after the upgrade
	v089mEpoch    = time.Date(2025, 11, 1, 2, 0, 0, 0, time.UTC) // when www was first seen, as the oldest artifact states it
	v089mTLSOne   = strings.Repeat("a1", 32)
	v089mTLSOther = strings.Repeat("b2", 32)
)

// v089mHistory is what seedV089mHistory stored.
type v089mHistory struct {
	sid                    int64
	legacy1, legacy2       int64
	durable, crashed       int64
	sum1, sum2             string                // sha256 of the stored assets.json of the two legacy runs
	durableObs             []ASMObservationInput // what the durable run recorded, to deliver again
	wwwLegacySeen, apiSeen time.Time             // the legacy observation times of www and api
}

// seedV089mLegacyRuns stores the runs of releases before the durable model, as their writers left them: no coverage
// marker, no observation, the assets.json their diff wrote. Run 1 saw www (first seen long before), an IP literal and a
// third-party candidate; run 2, partial, saw api, carried www over unchanged and carries old with one missed run.
func seedV089mLegacyRuns(t *testing.T, d *DB, sid int64) (run1, run2 int64, sum1, sum2 string, wwwSeen, apiSeen time.Time) {
	t.Helper()
	wwwSeen, apiSeen = v089mLegacy1.Add(50*time.Minute), v089mLegacy2.Add(40*time.Minute)
	www := asm.Asset{Host: "www.example.com", IPs: []string{"192.0.2.10", "2001:db8::10"}, Ownership: asm.OwnershipOwned,
		Ports: []asm.Port{{Port: 22, Proto: "tcp", Service: "ssh", Version: "OpenSSH_9.6"}, {Port: 443, Proto: "tcp", Service: "https"}},
		TLS:   &asm.TLSInfo{Fingerprint: v089mTLSOne, Issuer: "CN=Example CA", NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
		HTTP:  &asm.HTTPInfo{Status: 200, Title: "Home"}, FirstSeen: v089mEpoch, LastSeen: wwwSeen}
	lit := asm.Asset{Host: "192.0.2.5", IPs: []string{"192.0.2.5"}, Ownership: asm.OwnershipOwned,
		Ports: []asm.Port{{Port: 80, Proto: "tcp", Service: "http"}}, FirstSeen: wwwSeen, LastSeen: wwwSeen}
	cand := asm.Asset{Host: "cdn.example.net", IPs: []string{"198.51.100.7"}, Ownership: asm.OwnershipUnverified, ThirdParty: true,
		FirstSeen: wwwSeen, LastSeen: wwwSeen}
	api := asm.Asset{Host: "api.example.com", IPs: []string{"192.0.2.20"}, Ownership: asm.OwnershipOwned, FirstSeen: apiSeen, LastSeen: apiSeen}
	old := asm.Asset{Host: "old.example.com", IPs: []string{"192.0.2.90"}, Ownership: asm.OwnershipOwned, FirstSeen: wwwSeen, LastSeen: wwwSeen, MissedRuns: 1}
	run1, sum1 = legacyRun(t, d, sid, ASMRunComplete, v089mLegacy1, []asm.Asset{www, lit, cand})
	run2, sum2 = legacyRun(t, d, sid, ASMRunPartial, v089mLegacy2, []asm.Asset{www, api, old})
	return run1, run2, sum1, sum2, wwwSeen, apiSeen
}

// v089mObservations is what the durable run records: two sources that disagree about the addresses of www and about its
// certificate (v0.8.9m stores them side by side, 5023), and facts only one source saw.
func v089mObservations(sid, run int64) []ASMObservationInput {
	at := v089mDurable.Add(10 * time.Minute)
	dns := asmTestObservation(sid, run, "www.example.com", at)
	dns.EvidenceRef = "ev-dns-www"
	ct := asmTestObservation(sid, run, "www.example.com", at)
	ct.Source, ct.Fields, ct.EvidenceRef = "ct_passive", map[string]any{"addrs": []string{"192.0.2.11"}}, "ev-ct-www"
	tls := func(fp string) map[string]any { return map[string]any{"fingerprint": fp} }
	tlsA := asmTestEndpointObservation(sid, run, "www.example.com", "192.0.2.10", "tls", tls(v089mTLSOne), at.Add(time.Minute))
	tlsB := asmTestEndpointObservation(sid, run, "www.example.com", "192.0.2.10", "tls", tls(v089mTLSOther), at.Add(2*time.Minute))
	tlsB.Source = "zz_rescan"
	open := asmTestEndpointObservation(sid, run, "www.example.com", "192.0.2.10", "port_open", map[string]any{}, at.Add(time.Minute))
	apiDNS := asmTestObservation(sid, run, "api.example.com", at)
	apiDNS.Fields = map[string]any{"addrs": []string{"192.0.2.20"}}
	return []ASMObservationInput{dns, ct, tlsA, tlsB, open, apiDNS}
}

// seedV089mHistory writes the whole history of one schedule. Order is the release's: the legacy runs exist before the
// first start of v0.8.9m, which imports them once; the durable path writes after that. twoSources false leaves out the
// second source of each disagreement.
func seedV089mHistory(t *testing.T, d *DB, label string, twoSources bool) v089mHistory {
	t.Helper()
	ctx := context.Background()
	h := v089mHistory{sid: apiTestSchedule(t, d, label)}
	h.legacy1, h.legacy2, h.sum1, h.sum2, h.wwwLegacySeen, h.apiSeen = seedV089mLegacyRuns(t, d, h.sid)
	if _, err := d.ImportASMLegacyHistory(ctx, h.sid, DefaultASMLegacyImportLimits); err != nil {
		t.Fatalf("the v0.8.9m start imports the legacy history: %v", err)
	}

	fin := v089mDurable.Add(time.Hour)
	run, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: h.sid, Status: ASMRunComplete, StartedAt: v089mDurable, FinishedAt: &fin, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	h.durable = run.ID
	if _, err := d.Exec(`INSERT INTO asm_run_coverage_totals(run_id) VALUES ($1)`, h.durable); err != nil {
		t.Fatal(err)
	}
	h.durableObs = v089mObservations(h.sid, h.durable)
	if !twoSources {
		h.durableObs = slices.DeleteFunc(h.durableObs, func(o ASMObservationInput) bool { return o.Source == "ct_passive" || o.Source == "zz_rescan" })
	}
	asmWhileRunning(t, d, h.durable, func() { // what the run recorded while it was running (#386)
		for _, e := range []asm.CoverageEntry{
			{Check: asm.CheckDNS, Target: "www.example.com", Outcome: asm.CoverageOK},
			{Check: asm.CheckPortScan, Target: "www.example.com", Outcome: asm.CoverageOK},
			{Check: asm.CheckDNS, Target: "api.example.com", Outcome: asm.CoverageFailed, Detail: "F"},
			{Check: asm.CheckDNS, Target: "old.example.com", Outcome: asm.CoverageTimeout, Detail: "F"},
		} {
			if err := d.RecordASMCoverage(ctx, h.durable, e); err != nil {
				t.Fatal(err)
			}
		}
		for _, o := range h.durableObs {
			if res, err := d.RecordASMObservation(ctx, o); err != nil || res.Replay {
				t.Fatalf("record %s/%s: %+v %v", o.Source, o.Kind, res, err)
			}
		}
	})
	// The artifacts of the run are what its diff against the previous complete run wrote.
	prev, err := asm.ParseSnapshot(readV089mArtifact(t, d, h.legacy1, "assets.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var cur []asm.Asset
	for _, a := range prev.Assets {
		if a.Key() == "www.example.com" || a.Key() == "192.0.2.5" {
			a.LastSeen = fin
			cur = append(cur, a)
		}
	}
	res := asm.Diff(prev, asm.Snapshot{Assets: cur}, asm.DiffOptions{Complete: true, Now: fin})
	for name, mk := range map[string]func() ([]byte, error){
		"assets.json":   func() ([]byte, error) { return asm.MarshalAssets(res.Assets) },
		"findings.json": func() ([]byte, error) { return asm.MarshalFindings(res.Findings) },
		"changes.json":  func() ([]byte, error) { return asm.MarshalChanges(res.Changes) },
	} {
		doc, err := mk()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.PutASMRunArtifact(ctx, h.durable, name, doc); err != nil {
			t.Fatal(err)
		}
	}

	dead, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: h.sid, Status: ASMRunRunning, StartedAt: v089mCrashed})
	if err != nil {
		t.Fatal(err)
	}
	h.crashed = dead.ID
	if _, err := d.Exec(`INSERT INTO asm_run_coverage_totals(run_id) VALUES ($1)`, h.crashed); err != nil {
		t.Fatal(err)
	}
	cut := asmTestObservation(h.sid, h.crashed, "api.example.com", v089mCrashed.Add(time.Minute))
	cut.Fields = map[string]any{"addrs": []string{"192.0.2.20"}}
	if _, err := d.RecordASMObservation(ctx, cut); err != nil {
		t.Fatal(err)
	}
	return h
}

func readV089mArtifact(t *testing.T, d *DB, runID int64, name string) []byte {
	t.Helper()
	a, err := d.GetASMRunArtifact(context.Background(), runID, name)
	if err != nil {
		t.Fatalf("artifact %s of run %d: %v", name, runID, err)
	}
	return a.Content
}

// v089mStart makes the database a v0.8.9m one (its migrations, no row yet) and returns a handle that runs no migration.
func v089mStart(t *testing.T, label string) (*dbtest.Temp, *DB) {
	t.Helper()
	tmp := migrationTemp(t, label)
	startMigrated(t, tmp, v089mMigrations(t))
	conn := tmp.Conn(t)
	rows := readLedger(t, conn)
	if last := rows[len(rows)-1].version; last != v089mLastMigration {
		t.Fatalf("the v0.8.9m start left the ledger at %d, want %d", last, v089mLastMigration)
	}
	return tmp, &DB{DB: conn}
}

func v089mDigests(t *testing.T, q dbtest.Queryer) *dbtest.Digests {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	d, err := dbtest.TakeDigests(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// v089mASMDiff is what changed in the ASM tables and sequences between two states (counts and names, never a value). A
// newer migration may add an empty table or a column; no stored value of an existing column may change, and no table may
// gain or lose a row.
func v089mASMDiff(before, after *dbtest.Digests) []string {
	var out []string
	for _, l := range dbtest.DiffDigests(before, after) {
		switch {
		case !strings.HasPrefix(l, "table asm_") && !strings.HasPrefix(l, "sequence asm_"):
		case strings.HasSuffix(l, ": added with 0 rows"), strings.HasSuffix(l, " added"):
		default:
			out = append(out, l)
		}
	}
	return out
}

func requireV089mUnchanged(t *testing.T, what string, before, after *dbtest.Digests) {
	t.Helper()
	if diff := v089mASMDiff(before, after); len(diff) != 0 {
		t.Errorf("%s changed the ASM tables:\n  %s", what, strings.Join(diff, "\n  "))
	}
}

// Durable identities, provenance, first_seen and the baseline artifacts of a v0.8.9m database survive the start of this
// binary byte for byte, the legacy import stays done, and a second start changes nothing (restart idempotency).
func TestUpgradeV089mHistorySurvivesStartup(t *testing.T) {
	tmp, seed := v089mStart(t, "v089mkeep")
	h := seedV089mHistory(t, seed, "keep", true)
	shipped := readLedger(t, seed.DB)
	before := v089mDigests(t, seed.DB)
	for _, tbl := range []string{"asm_assets", "asm_endpoints", "asm_observations", "asm_run_artifacts", "asm_run_coverage", "asm_legacy_imports", "asm_legacy_import_runs"} {
		if before.Tables[tbl].Rows == 0 {
			t.Fatalf("the fixture left %s empty: the comparison below would prove nothing", tbl)
		}
	}
	assets, endpoints := v089mIdentities(t, seed, h.sid)

	d := startup(t, tmp.DSN) // this binary starts on the v0.8.9m database
	afterStart := v089mDigests(t, d.DB)
	requireV089mUnchanged(t, "the start of this binary", before, afterStart)

	// The ledger keeps every row v0.8.9m wrote (name, checksum and the time it was applied), and is the embedded set.
	ledger := readLedger(t, d.DB)
	requireEmbeddedLedger(t, ledger)
	for i, want := range shipped {
		if got := ledger[i]; got.version != want.version || got.name != want.name || got.checksum != want.checksum || !got.appliedAt.Equal(want.appliedAt) {
			t.Errorf("ledger row %d is %+v after the start, was %+v: a released migration was applied again or changed", i, got, want)
		}
	}

	// Durable identities: the keys are the ones asm.AssetKey and asm.EndpointKey compute, and none moved.
	gotAssets, gotEndpoints := v089mIdentities(t, d, h.sid)
	if !slices.Equal(gotAssets, assets) || !slices.Equal(gotEndpoints, endpoints) {
		t.Errorf("identities changed:\nassets %v\nwant   %v\nendpoints %v\nwant      %v", gotAssets, assets, gotEndpoints, endpoints)
	}
	for _, line := range gotAssets {
		var key, host string
		if _, err := fmt.Sscanf(line, "%s %s", &key, &host); err != nil {
			t.Fatal(err)
		}
		if want, err := asm.AssetKey(h.sid, host); err != nil || key != want {
			t.Errorf("asset %s has key %s, asm.AssetKey gives %s (%v)", host, key, want, err)
		}
	}
	wantHosts := []string{"192.0.2.5", "api.example.com", "www.example.com"}
	var hosts []string
	for _, line := range gotAssets {
		hosts = append(hosts, strings.Fields(line)[1])
	}
	slices.Sort(hosts)
	// A regression, not a decision: every owned host the legacy artifacts pin down is still a durable asset, and the facts
	// imported for www, api and the literal are still there. Losing one is never "updated".
	for _, w := range wantHosts {
		if !slices.Contains(hosts, w) {
			t.Errorf("the durable asset %s is gone: assets %v", w, hosts)
		}
	}
	var imported []string
	rows, err := d.Query(`SELECT DISTINCT a.host || ' ' || o.kind FROM asm_observations o JOIN asm_assets a ON a.schedule_id = o.schedule_id AND a.asset_key = o.asset_key
WHERE o.schedule_id = $1 AND o.source = $2`, h.sid, ASMLegacyImportSource)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var l string
		if err := rows.Scan(&l); err != nil {
			t.Fatal(err)
		}
		imported = append(imported, l)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	for _, w := range []string{"www.example.com dns_a", "www.example.com dns_aaaa", "api.example.com dns_a", "192.0.2.5 port_open", "192.0.2.5 service_hint"} {
		if !slices.Contains(imported, w) {
			t.Errorf("the imported fact %q is gone: %v", w, imported)
		}
	}
	// PINS-OPEN-386(1): update when decided. The unverified candidate (cdn.example.net) and the carried-over asset
	// (old.example.com) of the legacy artifacts have no durable row: the representation of candidates is the open decision.
	// Only the absence of those two is pinned.
	v089mPin(t, "PINS-OPEN-386(1)", "no durable row for a candidate or a carried-over entry", func() string {
		if !slices.Equal(hosts, wantHosts) {
			return fmt.Sprintf("assets %v, want exactly %v", hosts, wantHosts)
		}
		return ""
	})

	// Provenance: every imported row names its source run and artifact, and the artifact is the one that was read.
	prov, err := d.ASMLegacyImportRuns(context.Background(), h.sid)
	if err != nil {
		t.Fatal(err)
	}
	want := []ASMLegacyImportRun{{h.legacy1, ASMLegacyImportSource, "unverified", h.sum1, v089mImportedRun1}, {h.legacy2, ASMLegacyImportSource, "unverified", h.sum2, v089mImportedRun2}}
	// Unpinned: one provenance row per legacy run with its source run, source, coverage and artifact digest, and at least the
	// observations of the facts above. Pinned: the exact numbers.
	if len(prov) != len(want) {
		t.Fatalf("provenance %+v, want a row for each of %+v", prov, want)
	}
	for i := range want {
		g, w := prov[i], want[i]
		if g.RunID != w.RunID || g.Source != w.Source || g.Coverage != w.Coverage || g.ArtifactSHA256 != w.ArtifactSHA256 || g.Observations < w.Observations {
			t.Errorf("provenance row %d is %+v, want %+v or more observations", i, g, w)
		}
	}
	v089mPin(t, "PINS-OPEN-386(2)", "observations imported per run", func() string {
		if !slices.Equal(prov, want) {
			return fmt.Sprintf("provenance %+v, want exactly %+v", prov, want)
		}
		return ""
	})
	for _, p := range prov {
		sum := sha256.Sum256(readV089mArtifact(t, d, p.RunID, "assets.json"))
		if got := hex.EncodeToString(sum[:]); got != p.ArtifactSHA256 {
			t.Errorf("run %d: the stored assets.json has digest %s, the provenance row says %s", p.RunID, got, p.ArtifactSHA256)
		}
	}
	var legacyRows int
	if err := d.QueryRow(`SELECT count(*) FROM asm_observations WHERE schedule_id = $1 AND source = $2 AND run_id IN ($3, $4) AND evidence_ref = ''`,
		h.sid, ASMLegacyImportSource, h.legacy1, h.legacy2).Scan(&legacyRows); err != nil {
		t.Fatal(err)
	}
	if legacyRows < v089mImported {
		t.Errorf("%d legacy_import observations of the legacy runs without an evidence reference, want at least %d", legacyRows, v089mImported)
	}
	v089mPin(t, "PINS-OPEN-386(2)", "legacy_import observations without an evidence reference", func() string {
		if legacyRows != v089mImported {
			return fmt.Sprintf("%d legacy_import observations of the legacy runs without an evidence reference, want exactly %d", legacyRows, v089mImported)
		}
		return ""
	})
	if n := legacyCount(t, d, `SELECT count(*) FROM asm_run_coverage c JOIN asm_runs r ON r.id = c.run_id WHERE r.schedule_id = $1 AND r.id IN ($2, $3)`, h.sid, h.legacy1, h.legacy2); n != 0 {
		t.Errorf("%d coverage rows for the imported runs: an imported fact must never qualify an absence", n)
	}

	// The presence epoch: the schedule's first sighting of www is the oldest first_seen a legacy artifact states, and the
	// last sighting is the newest observation; nothing was reset to the time of the upgrade.
	var first, last time.Time
	if err := d.QueryRow(`SELECT first_seen, last_seen FROM asm_assets WHERE schedule_id = $1 AND host = 'www.example.com'`, h.sid).Scan(&first, &last); err != nil {
		t.Fatal(err)
	}
	if !first.Equal(v089mEpoch) || !last.Equal(v089mDurable.Add(12*time.Minute)) {
		t.Errorf("www first_seen %v last_seen %v, want %v and %v", first, last, v089mEpoch, v089mDurable.Add(12*time.Minute))
	}

	// Baseline references: the artifacts of the complete runs still parse as a baseline, the newest complete run is the
	// durable one, and neither the partial legacy run nor the run the process died in is one.
	for _, id := range []int64{h.legacy1, h.legacy2, h.durable} {
		if _, err := asm.ParseSnapshot(readV089mArtifact(t, d, id, "assets.json"), nil); err != nil {
			t.Errorf("run %d: assets.json is not readable as a baseline: %v", id, err)
		}
	}
	if b, err := d.LatestCompleteASMRun(context.Background(), h.sid, 0); err != nil || b == nil || b.ID != h.durable {
		t.Errorf("the baseline is %+v (%v), want run %d", b, err, h.durable)
	}
	if b, err := d.ASMBaselineOf(context.Background(), &ASMRun{ScheduleID: h.sid, ID: h.crashed}); err != nil || b == nil || b.ID != h.durable {
		t.Errorf("the baseline of the crashed run is %+v (%v), want run %d", b, err, h.durable)
	}
	if r, err := d.GetASMRun(context.Background(), h.crashed); err != nil || r.Status != ASMRunRunning || r.Complete {
		t.Errorf("the run the process died in is %+v (%v): the start must leave it to the recovery of its schedule", r, err)
	}

	// Conflict and unknown evidence: both sources of each disagreement are still there, side by side, and so are the
	// coverage outcomes that were not ok (an absence they cover is unverified).
	obs, err := d.ListASMRunObservations(context.Background(), h.sid, h.durable)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, o := range obs {
		kinds = append(kinds, o.Host+" "+o.Kind+" "+o.Source)
	}
	for _, w := range []string{"www.example.com dns_a dns", "www.example.com dns_a ct_passive", "www.example.com tls active_scan", "www.example.com tls zz_rescan"} {
		if !slices.Contains(kinds, w) {
			t.Errorf("the durable run lost %q: %v", w, kinds)
		}
	}
	man, err := d.ASMRunCoverage(context.Background(), h.durable)
	if err != nil {
		t.Fatal(err)
	}
	outcomes := map[string]asm.CoverageOutcome{}
	for _, e := range man.Entries {
		outcomes[e.Check+" "+e.Target] = e.Outcome
	}
	if outcomes[asm.CheckDNS+" api.example.com"] != asm.CoverageFailed || outcomes[asm.CheckDNS+" old.example.com"] != asm.CoverageTimeout ||
		outcomes[asm.CheckDNS+" www.example.com"] != asm.CoverageOK {
		t.Errorf("coverage outcomes after the start: %v", outcomes)
	}

	// The import is done: the marker holds, nothing is pending, a second call writes nothing.
	rep, err := d.ImportASMLegacyHistory(context.Background(), h.sid, DefaultASMLegacyImportLimits)
	if err != nil || !rep.AlreadyImported || rep.Counts.RunsImported != 2 {
		t.Errorf("the import after the upgrade: %+v (%v), want AlreadyImported with the counts of the first import", rep, err)
	}
	if rep.Counts.Observations < v089mImported {
		t.Errorf("%d observations in the marker, want at least %d", rep.Counts.Observations, v089mImported)
	}
	v089mPin(t, "PINS-OPEN-386(2)", "observations of the first import", func() string {
		if rep.Counts.Observations != v089mImported {
			return fmt.Sprintf("%d observations in the marker, want exactly %d", rep.Counts.Observations, v089mImported)
		}
		return ""
	})
	if pending, err := d.ASMLegacyImportPending(context.Background()); err != nil || len(pending) != 0 {
		t.Errorf("pending after the upgrade %v (%v)", pending, err)
	}

	// Restart: a second start changes nothing either.
	d2 := startup(t, tmp.DSN)
	requireV089mUnchanged(t, "the second start", before, v089mDigests(t, d2.DB))
	requireEmbeddedLedger(t, readLedger(t, d2.DB))
}

// v089mPin runs check as a named subtest that pins current behaviour for a decision that is not taken (tag, for example
// PINS-OPEN-386(1)). check returns "" while it holds; a failure says the decision was taken or the behaviour changed.
func v089mPin(t *testing.T, tag, name string, check func() string) {
	t.Helper()
	t.Run(tag+" "+name, func(t *testing.T) {
		if msg := check(); msg != "" {
			t.Errorf("%s: this pins the current behaviour pending the decision it names; update it with the decision: %s", tag, msg)
		}
	})
}

// What the import of the seeded legacy history stores: run 1 gives www dns_a and dns_aaaa and the literal's port_open and
// service_hint (4), run 2 gives api dns_a (1). The ports, TLS and HTTP of www (a host name), the candidate, the carried-over
// asset and the carried-over copy of www are not imported (db/asm_legacy_import.go: AssetsNotOwned, AssetsCarriedOver,
// FactsUnattributed). These numbers are the current import contract, pinned by v089mPin where they are asserted.
const (
	v089mImportedRun1 = 4
	v089mImportedRun2 = 1
	v089mImported     = v089mImportedRun1 + v089mImportedRun2
)

// v089mIdentities lists the schedule's durable identities as "asset_key host" and "endpoint_key ip:port/transport asset_key"
// and checks each endpoint key against asm.EndpointKey over the identity the row stores.
func v089mIdentities(t *testing.T, d *DB, sid int64) (assets, endpoints []string) {
	t.Helper()
	rows, err := d.Query(`SELECT asset_key, host FROM asm_assets WHERE schedule_id = $1`, sid)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var key, host string
		if err := rows.Scan(&key, &host); err != nil {
			t.Fatal(err)
		}
		assets = append(assets, key+" "+host)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	rows, err = d.Query(`SELECT endpoint_key, asset_key, host(ip), port, transport, scheme, vhost FROM asm_endpoints WHERE schedule_id = $1`, sid)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var key, asset, ip, transport, scheme, vhost string
		var port int
		if err := rows.Scan(&key, &asset, &ip, &port, &transport, &scheme, &vhost); err != nil {
			t.Fatal(err)
		}
		endpoints = append(endpoints, fmt.Sprintf("%s %s:%d/%s %s", key, ip, port, transport, asset))
		want, err := asm.EndpointKey(asm.EndpointIdentity{ScheduleID: sid, AssetKey: asset, IP: netip.MustParseAddr(ip), Port: port, Transport: transport, Scheme: scheme, VHost: vhost})
		if err != nil || key != want {
			t.Errorf("endpoint %s:%d/%s has key %s, asm.EndpointKey gives %s (%v)", ip, port, transport, key, want, err)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(assets)
	slices.Sort(endpoints)
	if len(assets) == 0 || len(endpoints) == 0 {
		t.Fatalf("the schedule has %d assets and %d endpoints", len(assets), len(endpoints))
	}
	return assets, endpoints
}

// After the upgrade a redelivery of what v0.8.9m recorded is a replay that writes nothing, a different value from the
// same source for the same fact is refused rather than written over, and a live write moves last_seen forward only: the
// presence epoch (first_seen) and every imported row stay as they were.
func TestUpgradeV089mLiveWritesAfterUpgradeKeepTheEpochAndReplay(t *testing.T) {
	tmp, seed := v089mStart(t, "v089mlive")
	h := seedV089mHistory(t, seed, "live", true)
	d := startup(t, tmp.DSN)
	ctx := context.Background()
	before := v089mDigests(t, d.DB)

	// The durable run ended (complete): a redelivery to it, the same or a different value, is refused (#386).
	for _, o := range h.durableObs {
		if _, err := d.RecordASMObservation(ctx, o); !errors.Is(err, ErrASMRunNotRunning) {
			t.Errorf("redelivery of %s/%s to the complete run: %v, want ErrASMRunNotRunning", o.Source, o.Kind, err)
		}
	}
	changed := h.durableObs[0] // the dns_a of www by dns: the same key, another address
	changed.Fields = map[string]any{"addrs": []string{"192.0.2.99"}}
	if _, err := d.RecordASMObservation(ctx, changed); !errors.Is(err, ErrASMRunNotRunning) {
		t.Errorf("a different value to the complete run: %v, want ErrASMRunNotRunning", err)
	}
	requireV089mUnchanged(t, "the refused writes to the complete run", before, v089mDigests(t, d.DB))

	// The replay contract over the full recorded set (both sources, asset- and endpoint-keyed kinds), as a redelivery
	// while the run was still running: each is a replay that writes nothing, and a different value from the same source
	// for the same fact is refused rather than written over.
	asmWhileRunning(t, d, h.durable, func() {
		for _, o := range h.durableObs {
			if res, err := d.RecordASMObservation(ctx, o); err != nil || !res.Replay {
				t.Errorf("redelivery of %s/%s: %+v %v, want a replay", o.Source, o.Kind, res, err)
			}
		}
		if _, err := d.RecordASMObservation(ctx, changed); !errors.Is(err, ErrASMObservationConflict) {
			t.Errorf("a different value of the same source and fact: %v, want ErrASMObservationConflict", err)
		}
	})
	requireV089mUnchanged(t, "the redelivery of the recorded observations", before, v089mDigests(t, d.DB))

	// The run v0.8.9m left running (crashed) is still running: a redelivery of what it recorded is a replay that writes
	// nothing, and a different value from the same source for the same fact is refused rather than written over.
	cut := asmTestObservation(h.sid, h.crashed, "api.example.com", v089mCrashed.Add(time.Minute))
	cut.Fields = map[string]any{"addrs": []string{"192.0.2.20"}}
	if res, err := d.RecordASMObservation(ctx, cut); err != nil || !res.Replay {
		t.Errorf("redelivery to the crashed run: %+v %v, want a replay", res, err)
	}
	requireV089mUnchanged(t, "the redelivery of the recorded observation", before, v089mDigests(t, d.DB))
	cut.Fields = map[string]any{"addrs": []string{"192.0.2.99"}}
	if _, err := d.RecordASMObservation(ctx, cut); !errors.Is(err, ErrASMObservationConflict) {
		t.Errorf("a different value of the same source and fact: %v, want ErrASMObservationConflict", err)
	}
	requireV089mUnchanged(t, "the refused write", before, v089mDigests(t, d.DB))

	legacyRows := func() string {
		var s string
		if err := d.QueryRow(`SELECT string_agg(concat_ws(',', run_id, subject_key, kind, basis, source, fields::text, evidence_ref, observed_at, recorded_at), ';' ORDER BY run_id, subject_key, kind)
FROM asm_observations WHERE schedule_id = $1 AND source = $2`, h.sid, ASMLegacyImportSource).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	imported := legacyRows()

	run, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: h.sid, Status: ASMRunRunning, StartedAt: v089mAfter})
	if err != nil {
		t.Fatal(err)
	}
	live := asmTestObservation(h.sid, run.ID, "www.example.com", v089mAfter.Add(time.Minute))
	fresh := asmTestObservation(h.sid, run.ID, "new.example.com", v089mAfter.Add(2*time.Minute))
	fresh.Fields = map[string]any{"addrs": []string{"192.0.2.30"}}
	for _, o := range []ASMObservationInput{live, fresh} {
		if res, err := d.RecordASMObservation(ctx, o); err != nil || res.Replay {
			t.Fatalf("live write %s: %+v %v", o.Asset.Host, res, err)
		}
	}
	seen := func(host string) (first, last time.Time) {
		t.Helper()
		if err := d.QueryRow(`SELECT first_seen, last_seen FROM asm_assets WHERE schedule_id = $1 AND host = $2`, h.sid, host).Scan(&first, &last); err != nil {
			t.Fatal(err)
		}
		return first.UTC(), last.UTC()
	}
	if first, last := seen("www.example.com"); !first.Equal(v089mEpoch) || !last.Equal(v089mAfter.Add(time.Minute)) {
		t.Errorf("www after a live write: first_seen %v last_seen %v, want %v and %v", first, last, v089mEpoch, v089mAfter.Add(time.Minute))
	}
	if first, last := seen("new.example.com"); !first.Equal(v089mAfter.Add(2*time.Minute)) || !last.Equal(first) {
		t.Errorf("a new asset: first_seen %v last_seen %v, want its own observation", first, last)
	}
	if got := legacyRows(); got != imported {
		t.Errorf("a live write changed the imported rows:\n%s\n---\n%s", imported, got)
	}
	if rep, err := d.ImportASMLegacyHistory(ctx, h.sid, DefaultASMLegacyImportLimits); err != nil || !rep.AlreadyImported {
		t.Errorf("the import after live writes: %+v (%v), want a no-op", rep, err)
	}
	if n := legacyCount(t, d, `SELECT count(*) FROM asm_legacy_import_runs WHERE schedule_id = $1`, h.sid); n != 2 {
		t.Errorf("%d provenance rows, want the 2 of the legacy runs: a live run is never a legacy import", n)
	}
}

// A failure or a cancellation while the import writes, at any of its late steps, publishes nothing: no observation, no
// asset, no first_seen change, no marker and no provenance row, and the schedule stays pending. The next start imports
// it and gets what an uninterrupted import gets.
func TestUpgradeV089mFailedOrCancelledImportPublishesNothing(t *testing.T) {
	tmp := migrationTemp(t, "v089mimport")
	startMigrated(t, tmp, embeddedMigrations())
	d := &DB{DB: tmp.Conn(t)}
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "interrupted")
	seedV089mLegacyRuns(t, d, sid)
	control := apiTestSchedule(t, d, "control")
	seedV089mLegacyRuns(t, d, control)
	before := v089mDigests(t, d.DB)

	const fault = `CREATE OR REPLACE FUNCTION v089m_fault() RETURNS trigger LANGUAGE plpgsql AS $f$
BEGIN
  IF TG_ARGV[0] = 'cancel' THEN
    PERFORM pg_cancel_backend(pg_backend_pid());
    PERFORM pg_sleep(30); -- the cancellation ends this at once; the sleep only gives it a statement to interrupt
  ELSE
    RAISE EXCEPTION 'synthetic fault' USING ERRCODE = '53100';
  END IF;
  RETURN NEW;
END $f$`
	if _, err := d.Exec(fault); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, table, mode, sqlstate string }{
		{"error after the observations", "asm_legacy_imports", "error", "53100"},
		{"cancel after the observations", "asm_legacy_imports", "cancel", "57014"},
		{"error after the marker", "asm_legacy_import_runs", "error", "53100"},
		{"cancel after the marker", "asm_legacy_import_runs", "cancel", "57014"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := d.Exec(fmt.Sprintf(`CREATE TRIGGER v089m_fault BEFORE INSERT ON %s FOR EACH ROW EXECUTE FUNCTION v089m_fault('%s')`, c.table, c.mode)); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := d.Exec(fmt.Sprintf(`DROP TRIGGER v089m_fault ON %s`, c.table)); err != nil {
					t.Fatal(err)
				}
			}()
			_, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
			var pe *pgconn.PgError
			if err == nil || !errors.As(err, &pe) || pe.Code != c.sqlstate {
				t.Fatalf("the interrupted import returned %v, want SQLSTATE %s", err, c.sqlstate)
			}
			requireV089mUnchanged(t, "the interrupted import", before, v089mDigests(t, d.DB))
			if pending, err := d.ASMLegacyImportPending(ctx); err != nil || !slices.Equal(pending, []int64{sid, control}) {
				t.Errorf("pending %v (%v), want both schedules", pending, err)
			}
		})
	}
	if t.Failed() {
		return
	}

	// With the fault gone the same schedule imports, and its result equals the import of an identical schedule.
	got, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
	if err != nil {
		t.Fatal(err)
	}
	want, err := d.ImportASMLegacyHistory(ctx, control, DefaultASMLegacyImportLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got.AlreadyImported || got.Counts != want.Counts || got.Counts.RunsImported != 2 {
		t.Errorf("the retried import %+v, the control %+v, want equal counts of 2 runs", got, want)
	}
	if got.Counts.Observations < v089mImported {
		t.Errorf("%d observations, want at least %d", got.Counts.Observations, v089mImported)
	}
	v089mPin(t, "PINS-OPEN-386(2)", "observations of the retried import", func() string {
		if got.Counts.Observations != v089mImported {
			return fmt.Sprintf("%d observations, want exactly %d", got.Counts.Observations, v089mImported)
		}
		return ""
	})
	shape := func(s int64) string {
		var out string
		if err := d.QueryRow(`SELECT string_agg(concat_ws(',', a.host, o.kind, o.source, o.fields::text, o.observed_at), ';' ORDER BY a.host, o.kind, o.observed_at, o.fields::text)
FROM asm_observations o JOIN asm_assets a ON a.schedule_id = o.schedule_id AND a.asset_key = o.asset_key WHERE o.schedule_id = $1`, s).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if shape(sid) != shape(control) || shape(sid) == "" {
		t.Errorf("the retried import wrote other rows than the uninterrupted one:\n%s\n---\n%s", shape(sid), shape(control))
	}
}

// A migration that fails or is cancelled after it has already rewritten the history (a silent reset of every first_seen
// and of the import marker, then an error or the cancellation of its own session) leaves the v0.8.9m database exactly as
// it was: the start fails, names the migration, and the ledger and every ASM row are unchanged. The migrations are
// synthetic and exist only in this test.
func TestUpgradeV089mFailedOrCancelledMigrationPublishesNothing(t *testing.T) {
	tmp, seed := v089mStart(t, "v089mfail")
	seedV089mHistory(t, seed, "fail", true)
	shipped := readLedger(t, seed.DB)
	before := v089mDigests(t, seed.DB)
	if n := legacyCount(t, seed, `SELECT count(*) FROM asm_assets WHERE first_seen < last_seen`); n == 0 {
		t.Fatal("no asset has a first_seen older than its last_seen: the fault migration would change nothing")
	}
	const rewrite = `-- downgrade-safe: no: synthetic migration of a test, never shipped
UPDATE asm_assets SET first_seen = last_seen;
DELETE FROM asm_observations WHERE source = 'legacy_import';
DELETE FROM asm_legacy_imports;
`
	for _, c := range []struct{ file, ending, sqlstate string }{
		{"5990_synthetic_upgrade_fault.sql", "SELECT 1 / 0;\n", "22012"},
		{"5991_synthetic_upgrade_cancel.sql", "SELECT pg_cancel_backend(pg_backend_pid()), pg_sleep(30);\n", "57014"},
	} {
		t.Run(c.file, func(t *testing.T) {
			set := v089mMigrations(t)
			set[c.file] = migrationFile(rewrite + c.ending)
			for attempt := 1; attempt <= 2; attempt++ {
				d, err := openWithMigrations(tmp.DSN, set)
				if err == nil {
					d.Close()
					t.Fatalf("attempt %d: the start succeeded although the migration fails", attempt)
				}
				if !strings.Contains(err.Error(), c.file[:4]) || !strings.Contains(err.Error(), c.file) || !strings.Contains(dbtest.AtomicErrorSummary(err), "SQLSTATE "+c.sqlstate) {
					t.Errorf("attempt %d: error %q (%s) does not name the migration and SQLSTATE %s", attempt, err, dbtest.AtomicErrorSummary(err), c.sqlstate)
				}
				if got := readLedger(t, seed.DB); !sameInts(ledgerVersions(got), ledgerVersions(shipped)) {
					t.Errorf("attempt %d: the ledger is %v, want the rows v0.8.9m wrote", attempt, ledgerVersions(got))
				}
				requireV089mUnchanged(t, fmt.Sprintf("failed start %d", attempt), before, v089mDigests(t, seed.DB))
			}
		})
	}

	// The release that ships no such migration starts on the same database and still finds everything.
	d := startup(t, tmp.DSN)
	requireV089mUnchanged(t, "the start of this binary after the failed ones", before, v089mDigests(t, d.DB))
}

// The 5023 drop recipe refuses a history in which one run holds two sources for one fact: it never deletes a source's
// observation (#561). It does so on the full history of a v0.8.9m database, not only on a fixture of two rows, and it
// changes nothing. On the same history without the second sources it runs and deletes no row.
func TestUpgradeV089mMultiSourceHistoryRefusesTheKeyDowngrade(t *testing.T) {
	tmp, seed := v089mStart(t, "v089mmulti")
	h := seedV089mHistory(t, seed, "multi", true)
	before := captureMigrationState(t, tmp)
	requireGuardRefusal(t, "a history with two sources for one fact", rollbackRunScript(t, seed.DB, rollbackDropSourceKeyFile),
		"more than one source for one subject and kind")
	requireMigrationStateUnchanged(t, "after the refused recipe", before, captureMigrationState(t, tmp))
	requireObservationKey(t, "after the refusal", seed.DB, sourceKeyColumns)
	if n := legacyCount(t, seed, `SELECT count(*) FROM asm_observations WHERE schedule_id = $1 AND run_id = $2`, h.sid, h.durable); n != 6 {
		t.Errorf("the durable run holds %d observations after the refusal, want its 6", n)
	}

	_, singleDB := v089mStart(t, "v089msingle")
	hs := seedV089mHistory(t, singleDB, "single", false)
	rows := func() string {
		var s string
		if err := singleDB.QueryRow(`SELECT string_agg(concat_ws(',', run_id, subject_key, kind, source, fields::text, observed_at, recorded_at), ';' ORDER BY run_id, subject_key, kind, source) FROM asm_observations WHERE schedule_id = $1`, hs.sid).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	kept := rows()
	if err := rollbackRunScript(t, singleDB.DB, rollbackDropSourceKeyFile); err != nil {
		t.Fatalf("the recipe on a history of single sources failed (%s)", dbtest.AtomicErrorSummary(err))
	}
	if got := rows(); got != kept {
		t.Errorf("the recipe changed the observations:\n%s\n---\n%s", kept, got)
	}
}
