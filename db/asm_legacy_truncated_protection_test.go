package db

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db/dbtest"
)

// Owner decision Q-R of 2026-12-26 on #675 (option 1): the originals of a schedule that v0.8.9m imported with
// runs_truncated > 0 are protected from automatic retention deletion, across upgrades and retention cycles, until an
// explicit, authorized and audited admin release; more of them than the limit are all kept and reported as exhausted.

// qrV089mSchedule stores, on a database at the v0.8.9m schema, a schedule as v0.8.9m's start left it: legacy runs
// (one cut at its cap, skipped and counted by v0.8.9m's import), the import marker with runs_truncated, and the
// provenance row of each run it imported. truncated 0 is a schedule v0.8.9m imported without a cut artifact. It
// returns the schedule and its legacy runs, oldest first.
func qrV089mSchedule(t *testing.T, d *DB, label string, truncated int) (sid int64, legacy []int64) {
	t.Helper()
	sid = apiTestSchedule(t, d, label)
	seen := legacyT1.Add(time.Minute)
	good := []asm.Asset{{Host: "www.example.com", IPs: []string{"192.0.2.1"}, Ownership: asm.OwnershipOwned, FirstSeen: seen, LastSeen: seen}}
	r1, sum1 := legacyRun(t, d, sid, ASMRunComplete, legacyT1, good)
	legacyPutOthers(t, d, r1)
	r2, _ := legacyRun(t, d, sid, ASMRunComplete, legacyT2, nil)
	legacyPutOthers(t, d, r2)
	if truncated > 0 {
		doc := legacyRefusalDoc(t)
		legacyPut(t, d, r2, doc[:len(doc)-3])
		legacySetTruncated(t, d, r2)
	}
	seen3 := legacyT3.Add(time.Minute)
	r3, sum3 := legacyRun(t, d, sid, ASMRunComplete, legacyT3, []asm.Asset{{Host: "www.example.com", IPs: []string{"192.0.2.1"},
		Ownership: asm.OwnershipOwned, FirstSeen: seen, LastSeen: seen3}})
	legacyPutOthers(t, d, r3)
	imported := 3 - truncated
	if _, err := d.Exec(`INSERT INTO asm_legacy_imports (schedule_id, counts, over_cap) VALUES ($1, jsonb_build_object('runs_imported', $2::int, 'runs_truncated', $3::int, 'observations', 2), false)`,
		sid, imported, truncated); err != nil {
		t.Fatal(err)
	}
	for _, p := range []struct {
		run int64
		sum string
	}{{r1, sum1}, {r3, sum3}} {
		if _, err := d.Exec(`INSERT INTO asm_legacy_import_runs (schedule_id, run_id, artifact_sha256, observations) VALUES ($1, $2, $3, 1)`, sid, p.run, p.sum); err != nil {
			t.Fatal(err)
		}
	}
	return sid, []int64{r1, r2, r3}
}

// Existing imported data: a v0.8.9m database is upgraded to this binary. The schedule imported with runs_truncated > 0
// keeps the assets.json of every legacy run (the cut one included) through retention cycles and a further restart; its
// other artifacts and its durable runs follow retention_runs. A schedule imported with runs_truncated = 0 is pruned as
// before. The release is the only way out: it is refused without an operator, for a schedule without protection, for a
// missing schedule and a second time; once released, the next prune deletes the originals, and the release persists
// across a restart.
func TestASMLegacyTruncatedOriginalsSurviveUpgradeAndRetention(t *testing.T) {
	tmp, seed := v089mStart(t, "qrupgrade")
	ctx := context.Background()
	sid, legacy := qrV089mSchedule(t, seed, "qr-truncated", 1)
	ctl, ctlLegacy := qrV089mSchedule(t, seed, "qr-control", 0)

	d := startup(t, tmp.DSN) // this binary starts on the v0.8.9m database
	for _, s := range []int64{sid, ctl} {
		for i := range 3 {
			legacyDurableRun(t, d, s, legacyT3.Add(time.Duration(i+1)*24*time.Hour))
		}
	}
	prune := func(s int64) ASMArtifactPrune {
		t.Helper()
		pr, err := d.PruneASMArtifacts(ctx, s, 1, 0)
		if err != nil {
			t.Fatal(err)
		}
		return pr
	}
	for cycle := range 2 {
		pr := prune(sid)
		if got := legacyArtifactRuns(t, d, sid, "assets.json"); !slices.Equal(got[:3], legacy) || len(got) != 4 {
			t.Fatalf("cycle %d: assets.json kept for runs %v, want the 3 legacy originals %v and the newest durable run", cycle, got, legacy)
		}
		if got := legacyArtifactRuns(t, d, sid, "findings.json"); len(got) != 1 {
			t.Errorf("cycle %d: findings.json kept for runs %v, want only the newest run's", cycle, got)
		}
		if pr.TruncatedOriginalsProtected != 3 || pr.TruncatedOriginalsExhausted || pr.TruncatedOriginalsKept != 3 {
			t.Errorf("cycle %d: prune report %+v, want 3 protected originals, kept, not exhausted", cycle, pr)
		}
		if pr.LegacyKept != 0 {
			t.Errorf("cycle %d: the imported schedule is counted as a pending import: %+v", cycle, pr)
		}
		if cycle == 0 {
			d = startup(t, tmp.DSN) // a restart (and a second run of the migrations) between two retention cycles
		}
	}
	if pr := prune(ctl); pr.TruncatedOriginalsProtected != 0 || pr.TruncatedOriginalsKept != 0 {
		t.Errorf("the schedule imported with runs_truncated = 0 is protected: %+v", pr)
	}
	if got := legacyArtifactRuns(t, d, ctl, "assets.json"); len(got) != 1 || slices.Contains(got, ctlLegacy[2]) {
		t.Errorf("the schedule imported with runs_truncated = 0 kept assets.json of %v, want normal retention (newest run only)", got)
	}

	st, err := d.ASMLegacyTruncatedProtectionState(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Imported || !st.Protected || st.RunsTruncated != 1 || st.Artifacts != 3 || st.Bytes <= 0 || st.Exhausted || st.Release != nil {
		t.Errorf("state %+v, want protected, 3 originals", st)
	}
	if list, err := d.ASMLegacyTruncatedProtections(ctx); err != nil || len(list) != 1 || list[0].ScheduleID != sid {
		t.Errorf("protected schedules %+v %v, want only %d", list, err, sid)
	}

	// Refused releases change nothing.
	if _, err := d.ReleaseASMLegacyTruncatedProtection(ctx, sid, "  "); err == nil {
		t.Error("a release without an operator was accepted")
	}
	if _, err := d.ReleaseASMLegacyTruncatedProtection(ctx, ctl, "admin"); !errors.Is(err, ErrASMLegacyProtectionNotApplicable) {
		t.Errorf("release of a schedule without protection: %v", err)
	}
	if _, err := d.ReleaseASMLegacyTruncatedProtection(ctx, 1<<50, "admin"); !errors.Is(err, ErrASMNotFound) {
		t.Errorf("release of a missing schedule: %v", err)
	}
	prune(sid)
	if got := legacyArtifactRuns(t, d, sid, "assets.json"); len(got) != 4 {
		t.Fatalf("a refused release let the retention prune: %v", got)
	}

	rel, err := d.ReleaseASMLegacyTruncatedProtection(ctx, sid, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if rel.Release == nil || rel.Release.ReleasedBy != "admin" || rel.Release.Artifacts != 3 || rel.Release.RunsTruncated != 1 || rel.Release.ReleasedAt.IsZero() {
		t.Errorf("release record %+v", rel.Release)
	}
	if _, err := d.ReleaseASMLegacyTruncatedProtection(ctx, sid, "admin"); !errors.Is(err, ErrASMLegacyProtectionReleased) {
		t.Errorf("second release: %v", err)
	}
	d = startup(t, tmp.DSN)
	st, err = d.ASMLegacyTruncatedProtectionState(ctx, sid)
	if err != nil {
		t.Fatal(err)
	}
	if st.Protected || st.Release == nil || st.Release.ReleasedBy != "admin" || st.Artifacts != 0 {
		t.Errorf("state after the release and a restart: %+v", st)
	}
	pr := prune(sid)
	if got := legacyArtifactRuns(t, d, sid, "assets.json"); len(got) != 1 || pr.TruncatedOriginalsKept != 0 || pr.Deleted != 3 {
		t.Errorf("after the release the retention kept assets.json of %v (report %+v), want only the newest run's", got, pr)
	}
	if list, err := d.ASMLegacyTruncatedProtections(ctx); err != nil || len(list) != 0 {
		t.Errorf("protected schedules after the release: %+v %v", list, err)
	}
}

// Limit exhaustion: a schedule imported with runs_truncated > 0 keeps every one of its legacy originals whatever their
// number (nothing is cut to the limit). Exactly the limit (500) is not exhausted; one more (501) and beyond (503) is,
// and the prune report and the state say so.
func TestASMLegacyTruncatedOriginalsExhaustionDeletesNothing(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "qrexhaust").DSN)
	ctx := context.Background()
	for _, total := range []int{ASMLegacyTruncatedProtectionLimit, ASMLegacyTruncatedProtectionLimit + 1, ASMLegacyTruncatedProtectionLimit + 3} {
		wantExhausted := total > ASMLegacyTruncatedProtectionLimit
		sid := apiTestSchedule(t, d, fmt.Sprintf("qr-exhausted-%d", total))
		if _, err := d.Exec(`INSERT INTO asm_runs (schedule_id, status, complete, started_at, finished_at)
SELECT $1, $2, true, $3::timestamptz + g * interval '1 hour', $3::timestamptz + g * interval '1 hour' + interval '1 minute' FROM generate_series(1, $4) g`,
			sid, ASMRunComplete, legacyT1, total); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO asm_run_artifacts (run_id, name, content, sha256, size)
SELECT id, 'assets.json', '[]'::bytea, encode(sha256('[]'::bytea), 'hex'), 2 FROM asm_runs WHERE schedule_id = $1`, sid); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO asm_legacy_imports (schedule_id, counts, over_cap) VALUES ($1, '{"runs_imported":499,"runs_truncated":1}'::jsonb, false)`, sid); err != nil {
			t.Fatal(err)
		}
		all := legacyArtifactRuns(t, d, sid, "assets.json")
		pr, err := d.PruneASMArtifacts(ctx, sid, 1, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := legacyArtifactRuns(t, d, sid, "assets.json"); !slices.Equal(got, all) || len(all) != total {
			t.Errorf("%d originals: kept %d of %d: the protection deleted protected data", total, len(got), len(all))
		}
		if pr.Deleted != 0 || pr.TruncatedOriginalsExhausted != wantExhausted || pr.TruncatedOriginalsProtected != int64(total) || pr.TruncatedOriginalsKept != int64(total-1) {
			t.Errorf("%d originals: prune report %+v, want nothing deleted, %d protected, exhausted %v", total, pr, total, wantExhausted)
		}
		st, err := d.ASMLegacyTruncatedProtectionState(ctx, sid)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Protected || st.Exhausted != wantExhausted || st.Artifacts != int64(total) || st.Limit != ASMLegacyTruncatedProtectionLimit {
			t.Errorf("%d originals: state %+v, want protected, exhausted %v", total, st, wantExhausted)
		}
	}
}

// Decision Q-N: a valid JSON null as assets.json is the empty list; malformed JSON, a non-list, trailing data after
// null and a null entry of the list are still refused as artifact_invalid.
func TestASMLegacyImportNullArtifact(t *testing.T) {
	for _, doc := range []string{"null", " null\n", "\tnull "} {
		snap, err := asmLegacyCheckArtifact([]byte(doc))
		if err != nil || snap.Assets == nil || len(snap.Assets) != 0 {
			t.Errorf("%q: %+v %v, want the empty list", doc, snap.Assets, err)
		}
	}
	for _, doc := range []string{`{}`, `"x"`, `"null"`, `0`, `true`, `null null`, `null []`, `nul`, `Null`, `[null]`,
		`[{"host":"www.example.com","ownership":"owned"}, null]`, `{"assets":null}`,
		// a stray closing bracket after a complete value (delta review B1)
		`null]`, `null}`, `[]]`, `[]}`, `[null]]`, `[{"host":"www.example.com","ownership":"owned"}]]`, "[]\n}"} {
		if _, err := asmLegacyCheckArtifact([]byte(doc)); !errors.Is(err, ErrASMLegacyArtifactInvalid) {
			t.Errorf("%q: %v, want artifact_invalid", doc, err)
		}
	}

	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacynull").DSN)
	ctx := context.Background()
	sid, nullRun := legacyRefusalSchedule(t, d, "null", []byte(" null\n"), false)
	rep, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
	if err != nil {
		t.Fatalf("the import refused a null assets.json: %v", err)
	}
	if rep.Counts.RunsImported != 2 || legacyPending(t, d, sid) {
		t.Errorf("import report %+v, want both runs imported (run %d with no asset)", rep.Counts, nullRun)
	}
	for i, doc := range []string{`{}`, `[null]`, `null null`, `null]`, `null}`, `[]]`, `[]}`, `[null]]`,
		`[{"host":"www.example.com","ownership":"owned"}]]`} {
		sid, bad := legacyRefusalSchedule(t, d, fmt.Sprintf("null-%d", i), []byte(doc), false)
		_, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
		requireRefused(t, err, ErrASMLegacyArtifactInvalid, bad)
	}
}
