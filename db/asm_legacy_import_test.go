package db

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
)

// Legacy import of assets.json history (#386 [ASM-CORE-M3], ADR 0022 C7).

// asmLegacyFixtureAssets is the inventory of the "complete" case of the legacy Diff golden file (asm/testdata), the
// shape the legacy writer stored as assets.json, plus candidates and an entry without times.
func asmLegacyFixtureAssets(t *testing.T) []asm.Asset {
	t.Helper()
	raw, err := os.ReadFile("../asm/testdata/diff_legacy_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name   string      `json:"name"`
		Assets []asm.Asset `json:"assets"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if c.Name == "complete" {
			ts := time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)
			return append(c.Assets,
				asm.Asset{Host: "cdn.example.test", Ownership: asm.OwnershipUnverified, ExternalHosting: true, FirstSeen: ts, LastSeen: ts},
				asm.Asset{Host: "ns1.provider.example", Ownership: asm.OwnershipUnverified, ThirdParty: true, FirstSeen: ts, LastSeen: ts},
				asm.Asset{Host: "notime.example.test", Ownership: asm.OwnershipOwned})
		}
	}
	t.Fatal("no complete case in the legacy golden file")
	return nil
}

// asmLegacyRun stores a finished run of sid with the given status and assets.json content.
func asmLegacyRun(t *testing.T, d *DB, sid int64, status string, content []byte) int64 {
	t.Helper()
	fin := time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC)
	run, err := d.CreateASMRun(context.Background(), ASMRun{ScheduleID: sid, Status: status, Complete: status == ASMRunComplete, FinishedAt: &fin})
	if err != nil {
		t.Fatal(err)
	}
	if content != nil {
		if _, err := d.PutASMRunArtifact(context.Background(), run.ID, "assets.json", content); err != nil {
			t.Fatal(err)
		}
	}
	return run.ID
}

// asmInventorySnapshot is every inventory and coverage row of the database, as text, for equality checks.
func asmInventorySnapshot(t *testing.T, d *DB) string {
	t.Helper()
	var b strings.Builder
	for _, q := range []string{
		`SELECT host, ownership, third_party, external_hosting, first_seen, last_seen FROM asm_assets ORDER BY host`,
		`SELECT endpoint_key, first_seen, last_seen FROM asm_endpoints ORDER BY endpoint_key`,
		`SELECT run_id, kind, subject_key, source, basis, observed_at FROM asm_observations ORDER BY run_id, kind, subject_key`,
		`SELECT run_id, check_name, target, outcome FROM asm_run_coverage ORDER BY run_id, check_name, target`,
	} {
		rows, err := d.Query(`SELECT row_to_json(t)::text FROM (` + q + `) t`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			b.WriteString(s + "\n")
		}
		rows.Close()
	}
	return b.String()
}

func asmCount(t *testing.T, d *DB, table string) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The import writes one asset row per owned entry with the artifact's own times, nothing else, and a second import
// writes nothing.
func TestASMLegacyImportGoldenFixtureIdempotent(t *testing.T) {
	d, sid, _ := asmInvTestDB(t, "asm_legacy_import")
	ctx := context.Background()
	legacy := asmLegacyFixtureAssets(t)
	content, err := asm.MarshalAssets(legacy)
	if err != nil {
		t.Fatal(err)
	}
	runID := asmLegacyRun(t, d, sid, ASMRunComplete, content)
	asmLegacyRun(t, d, sid, ASMRunPartial, []byte(`[{"host":"partial.example.test"}]`)) // a newer partial run is not read

	res, err := d.ImportLegacyASMAssets(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	owned := 0
	for _, a := range legacy {
		if a.Ownership == asm.OwnershipOwned && !a.FirstSeen.IsZero() {
			owned++
		}
	}
	want := ASMLegacyImportResult{RunID: runID, Inserted: owned, SkippedUnverified: 2, SkippedNoTimes: 1}
	if res != want {
		t.Fatalf("first import %+v, want %+v", res, want)
	}
	for _, a := range legacy {
		key, err := asm.AssetKey(sid, a.Host)
		if err != nil {
			t.Fatal(err)
		}
		var n int
		_ = d.QueryRow(`SELECT count(*) FROM asm_assets WHERE schedule_id = $1 AND asset_key = $2`, sid, key).Scan(&n)
		if a.Ownership != asm.OwnershipOwned || a.FirstSeen.IsZero() {
			if n != 0 {
				t.Fatalf("%s: a candidate or an entry without times has a row", a.Host)
			}
			continue
		}
		row := asmTestAsset(t, d, sid, key)
		if row.ownership != asm.OwnershipOwned || row.thirdParty || row.external || !row.firstSeen.Equal(a.FirstSeen) || !row.lastSeen.Equal(a.LastSeen) {
			t.Fatalf("%s: row %+v, legacy first=%v last=%v", a.Host, row, a.FirstSeen, a.LastSeen)
		}
	}
	// No observation, endpoint, coverage outcome or evidence reference is manufactured.
	for _, tbl := range []string{"asm_observations", "asm_endpoints", "asm_run_coverage", "asm_run_coverage_totals"} {
		if n := asmCount(t, d, tbl); n != 0 {
			t.Fatalf("%s has %d rows after the import", tbl, n)
		}
	}

	before := asmInventorySnapshot(t, d)
	again, err := d.ImportLegacyASMAssets(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if want := (ASMLegacyImportResult{RunID: runID, Unchanged: owned, SkippedUnverified: 2, SkippedNoTimes: 1}); again != want {
		t.Fatalf("second import %+v, want %+v", again, want)
	}
	if after := asmInventorySnapshot(t, d); after != before {
		t.Fatalf("a repeated import changed the inventory:\n%s\n---\n%s", before, after)
	}
}

// An artifact that is missing, truncated, not JSON, or holds an invalid entry is refused whole: nothing is written,
// not even the valid entries before the bad one.
func TestASMLegacyImportRefusesBadArtifact(t *testing.T) {
	ctx := context.Background()
	good := `{"host":"a.example.test","ips":[],"ownership":"owned","ports":[],"first_seen":"2026-11-01T00:00:00Z","last_seen":"2026-11-02T00:00:00Z"}`
	for name, tc := range map[string]struct {
		content  []byte
		truncate bool
	}{
		"missing":       {},
		"truncated":     {content: []byte("[" + good + "]"), truncate: true},
		"not json":      {content: []byte("[" + good + ",")},
		"unknown field": {content: []byte(`[{"host":"a.example.test","bogus":1}]`)},
		"bad host":      {content: []byte("[" + good + `,{"host":"bad host!","ips":[],"ownership":"owned","ports":[],"first_seen":"2026-11-01T00:00:00Z","last_seen":"2026-11-02T00:00:00Z"}]`)},
		"bad ownership": {content: []byte("[" + good + `,{"host":"b.example.test","ips":[],"ownership":"mine","ports":[],"first_seen":"2026-11-01T00:00:00Z","last_seen":"2026-11-02T00:00:00Z"}]`)},
	} {
		t.Run(name, func(t *testing.T) {
			d, sid, _ := asmInvTestDB(t, "asm_legacy_bad")
			runID := asmLegacyRun(t, d, sid, ASMRunComplete, tc.content)
			if tc.truncate {
				if _, err := d.Exec(`UPDATE asm_run_artifacts SET truncated = true WHERE run_id = $1`, runID); err != nil {
					t.Fatal(err)
				}
			}
			res, err := d.ImportLegacyASMAssets(ctx, sid)
			if !errors.Is(err, ErrASMLegacyArtifactInvalid) {
				t.Fatalf("err %v, res %+v", err, res)
			}
			if n := asmCount(t, d, "asm_assets"); n != 0 {
				t.Fatalf("%d asset rows after a refused import", n)
			}
		})
	}
}

// Imported history and live observations coexist: the import moves first_seen earlier and never rolls back the live
// classification, the live observation or last_seen; a later import is a no-op.
func TestASMLegacyImportWithLiveObservations(t *testing.T) {
	d, sid, liveRun := asmInvTestDB(t, "asm_legacy_live")
	ctx := context.Background()
	legacyFirst := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	legacyLast := time.Date(2026, 2, 5, 9, 0, 0, 0, time.UTC)
	content, err := asm.MarshalAssets([]asm.Asset{{Host: "www.example.test", Ownership: asm.OwnershipOwned, IPs: []string{"192.0.2.10"},
		Ports: []asm.Port{{Port: 443, Proto: "tcp", Service: "https"}}, FirstSeen: legacyFirst, LastSeen: legacyLast}})
	if err != nil {
		t.Fatal(err)
	}
	asmLegacyRun(t, d, sid, ASMRunComplete, content)

	in := asmTestObservation(sid, liveRun, "www.example.test", asmT0)
	in.Asset = ASMAssetInput{Host: "www.example.test", Ownership: asm.OwnershipUnverified, ExternalHosting: true}
	if _, err := d.RecordASMObservation(ctx, in); err != nil {
		t.Fatal(err)
	}

	res, err := d.ImportLegacyASMAssets(ctx, sid)
	if err != nil || res.Extended != 1 || res.Inserted != 0 {
		t.Fatalf("import %+v %v", res, err)
	}
	key, _ := asm.AssetKey(sid, "www.example.test")
	row := asmTestAsset(t, d, sid, key)
	if !row.firstSeen.Equal(legacyFirst) || !row.lastSeen.Equal(asmT0) || row.ownership != asm.OwnershipUnverified || !row.external {
		t.Fatalf("row after import %+v", row)
	}
	if n := asmCount(t, d, "asm_observations"); n != 1 {
		t.Fatalf("observations %d", n)
	}
	var src string
	if err := d.QueryRow(`SELECT source FROM asm_observations`).Scan(&src); err != nil || src != "dns" {
		t.Fatalf("observation source %q %v", src, err)
	}
	if n := asmCount(t, d, "asm_endpoints"); n != 0 {
		t.Fatalf("endpoints %d", n)
	}

	again, err := d.ImportLegacyASMAssets(ctx, sid)
	if err != nil || again.Unchanged != 1 || again.Extended != 0 {
		t.Fatalf("second import %+v %v", again, err)
	}
}

// A schedule without a complete run has nothing to import; an unknown schedule is not found.
func TestASMLegacyImportNothingToImport(t *testing.T) {
	d, sid, _ := asmInvTestDB(t, "asm_legacy_none")
	ctx := context.Background()
	asmLegacyRun(t, d, sid, ASMRunPartial, []byte(`[]`))
	res, err := d.ImportLegacyASMAssets(ctx, sid)
	if err != nil || res != (ASMLegacyImportResult{}) {
		t.Fatalf("no complete run: %+v %v", res, err)
	}
	if _, err := d.ImportLegacyASMAssets(ctx, sid+1000); !errors.Is(err, ErrASMNotFound) {
		t.Fatalf("unknown schedule: %v", err)
	}
}

// ListASMRunObservations returns one run's observations of one schedule only.
func TestASMListRunObservationsScoped(t *testing.T) {
	d, sid, runID := asmInvTestDB(t, "asm_list_run_obs")
	ctx := context.Background()
	other, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: sid, Status: "running"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, runID, "www.example.test", asmT0)); err != nil {
		t.Fatal(err)
	}
	ep := asmTestEndpointObservation(sid, runID, "www.example.test", "192.0.2.10", "http", map[string]any{"status": 200}, asmT0.Add(time.Minute))
	if _, err := d.RecordASMObservation(ctx, ep); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, other.ID, "api.example.test", asmT0)); err != nil {
		t.Fatal(err)
	}
	got, err := d.ListASMRunObservations(ctx, sid, runID)
	if err != nil || len(got) != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	if got[0].Kind != "dns_a" || got[0].EndpointKey != "" || got[1].Kind != "http" || got[1].Port != 443 || got[1].IP.String() != "192.0.2.10" ||
		got[1].Scheme != "https" || got[1].Fields["status"] != float64(200) || !got[1].ObservedAt.Equal(asmT0.Add(time.Minute)) || got[0].Host != "www.example.test" {
		t.Fatalf("rows %+v", got)
	}
	if got, err := d.ListASMRunObservations(ctx, sid+1000, runID); err != nil || len(got) != 0 {
		t.Fatalf("other schedule: %+v %v", got, err)
	}
}
