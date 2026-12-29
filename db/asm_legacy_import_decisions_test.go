package db

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db/dbtest"
)

// The owner decisions of the #675 round (2026-12-25 on #386): A, retention protects the selection of a pending legacy
// import; B, a preflight refuses before any lock or write; C, schema drift has its own reason; Q3, an empty artifact
// is refused and [] is not; Q4, only the bounded selection is validated.

// legacyDurableRun stores a run as v0.9.0m starts it (coverage marker), with every artifact.
func legacyDurableRun(t *testing.T, d *DB, sid int64, started time.Time) int64 {
	t.Helper()
	id, _ := legacyRun(t, d, sid, ASMRunComplete, started, nil)
	if _, err := d.Exec(`INSERT INTO asm_run_coverage_totals(run_id) VALUES ($1)`, id); err != nil {
		t.Fatal(err)
	}
	legacyPutOthers(t, d, id)
	return id
}

// legacyPutOthers adds the artifacts other than assets.json, which the import never reads.
func legacyPutOthers(t *testing.T, d *DB, runID int64) {
	t.Helper()
	for _, n := range []string{"findings.json", "actions.log"} {
		if _, err := d.PutASMRunArtifact(context.Background(), runID, n, []byte("[]")); err != nil {
			t.Fatal(err)
		}
	}
}

// legacyArtifactRuns returns the ids of the schedule's runs that still have the named artifact.
func legacyArtifactRuns(t *testing.T, d *DB, sid int64, name string) []int64 {
	t.Helper()
	rows, err := d.Query(`SELECT a.run_id FROM asm_run_artifacts a JOIN asm_runs r ON r.id = a.run_id WHERE r.schedule_id = $1 AND a.name = $2 ORDER BY a.run_id`, sid, name)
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

// legacySelection is what the import reads: asmLegacyRuns cut to MaxRuns, in run order.
func legacySelection(t *testing.T, d *DB, sid int64) []int64 {
	t.Helper()
	var c ASMLegacyImportCounts
	runs, err := asmLegacyRuns(context.Background(), d, sid, &c)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) > DefaultASMLegacyImportLimits.MaxRuns {
		runs = runs[:DefaultASMLegacyImportLimits.MaxRuns]
	}
	var out []int64
	for _, r := range runs {
		out = append(out, r.id)
	}
	slices.Sort(out)
	return out
}

// Decision A. While the import of a schedule is pending, the retention keeps exactly the assets.json of the runs the
// import reads (the same set as asmLegacyRuns: not durable, not unfinished, with an assets.json) and prunes everything
// else as before: their other artifacts, the durable runs, and the schedule's assets.json once the import has its
// marker. Another schedule (already imported) is pruned normally. The kept artifacts and their bytes are reported.
func TestASMLegacyRetentionProtectsExactlyTheSelection(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacyprot").DSN)
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "prot")
	at := func(i int) time.Time { return legacyT1.Add(time.Duration(i) * time.Hour) }
	var legacy []int64
	for i := range 4 {
		id, _ := legacyRun(t, d, sid, []string{ASMRunComplete, ASMRunPartial, ASMRunFailed, ASMRunComplete}[i], at(i),
			[]asm.Asset{{Host: "www.example.test", IPs: []string{"192.0.2.1"}, Ownership: asm.OwnershipOwned, FirstSeen: at(i), LastSeen: at(i).Add(time.Minute)}})
		legacyPutOthers(t, d, id)
		legacy = append(legacy, id)
	}
	// Not in the selection: a run of the durable path among the legacy ones, and one with a durable observation.
	durableOld := legacyDurableRun(t, d, sid, at(4))
	observed, _ := legacyRun(t, d, sid, ASMRunComplete, at(5), nil)
	legacyPutOthers(t, d, observed)
	if _, err := d.RecordASMObservation(ctx, ASMObservationInput{ScheduleID: sid, RunID: observed, Asset: ASMAssetInput{Host: "www.example.test", Ownership: asm.OwnershipOwned},
		Source: "active", Kind: "dns_a", Fields: map[string]any{"addrs": []string{"192.0.2.1"}}, ObservedAt: at(5)}); err != nil && !errors.Is(err, ErrASMRunNotRunning) {
		t.Fatal(err)
	}
	if legacyCount(t, d, `SELECT count(*) FROM asm_observations WHERE run_id = $1`, observed) == 0 {
		// RecordASMObservation refuses an ended run; store the durable observation the way a live run did.
		if _, err := d.Exec(`UPDATE asm_runs SET status = $2 WHERE id = $1`, observed, ASMRunRunning); err != nil {
			t.Fatal(err)
		}
		if _, err := d.RecordASMObservation(ctx, ASMObservationInput{ScheduleID: sid, RunID: observed, Asset: ASMAssetInput{Host: "www.example.test", Ownership: asm.OwnershipOwned},
			Source: "active", Kind: "dns_a", Fields: map[string]any{"addrs": []string{"192.0.2.1"}}, ObservedAt: at(5)}); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE asm_runs SET status = $2 WHERE id = $1`, observed, ASMRunComplete); err != nil {
			t.Fatal(err)
		}
	}
	// New runs (v0.9.0m): never legacy, so the protected set does not grow with them.
	var newer []int64
	for i := range 6 {
		newer = append(newer, legacyDurableRun(t, d, sid, at(10+i)))
	}
	// Another schedule, already imported: its legacy-looking runs follow the normal retention.
	other := apiTestSchedule(t, d, "prot-other")
	var otherRuns []int64
	for i := range 4 {
		id, _ := legacyRun(t, d, other, ASMRunComplete, at(i), nil)
		otherRuns = append(otherRuns, id)
	}
	if _, err := d.ImportASMLegacyHistory(ctx, other, DefaultASMLegacyImportLimits); err != nil {
		t.Fatal(err)
	}

	sel := legacySelection(t, d, sid)
	if !slices.Equal(sel, legacy) {
		t.Fatalf("the import's selection %v, want the legacy runs %v", sel, legacy)
	}
	n, size, err := d.ASMLegacyImportProtection(ctx, sid)
	if err != nil || n != len(legacy) || size <= 0 {
		t.Fatalf("protection = %d, %d, %v; want %d artifacts", n, size, err, len(legacy))
	}
	pr, err := d.PruneASMArtifacts(ctx, sid, 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	// The window is the newest 2 runs (newer[4:]); the baseline is the newest complete run (newer[5]).
	if want := append(slices.Clone(legacy), newer[4:]...); !slices.Equal(legacyArtifactRuns(t, d, sid, "assets.json"), want) {
		t.Errorf("assets.json kept for %v, want the selection and the window %v", legacyArtifactRuns(t, d, sid, "assets.json"), want)
	}
	if got := legacyArtifactRuns(t, d, sid, "findings.json"); !slices.Equal(got, newer[4:]) {
		t.Errorf("findings.json kept for %v, want only the window %v: the import does not read it", got, newer[4:])
	}
	if pr.LegacyKept != int64(len(legacy)) || pr.LegacyKeptBytes != size {
		t.Errorf("prune report %+v, want %d kept, %d bytes", pr, len(legacy), size)
	}
	if got := legacyArtifactRuns(t, d, sid, "assets.json"); slices.Contains(got, durableOld) || slices.Contains(got, observed) {
		t.Errorf("a non-legacy run kept its assets.json: %v", got)
	}
	if _, err := d.PruneASMArtifacts(ctx, other, 2, 1); err != nil {
		t.Fatal(err)
	}
	if got := legacyArtifactRuns(t, d, other, "assets.json"); !slices.Equal(got, otherRuns[2:]) {
		t.Errorf("the imported schedule kept assets.json for %v, want the window %v", got, otherRuns[2:])
	}

	// Once the import has its marker, the protection is released.
	rep, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
	if err != nil || rep.Counts.RunsImported != len(legacy) || rep.Counts.RunsWithoutArtifact != 0 {
		t.Fatalf("the import: %+v, %v", rep, err)
	}
	if n, size, err := d.ASMLegacyImportProtection(ctx, sid); err != nil || n != 0 || size != 0 {
		t.Errorf("protection after the import = %d, %d, %v", n, size, err)
	}
	pr, err = d.PruneASMArtifacts(ctx, sid, 2, 1)
	if err != nil || pr.LegacyKept != 0 || pr.Deleted != int64(len(legacy)) {
		t.Errorf("prune after the import: %+v, %v; want the %d legacy assets.json deleted", pr, err, len(legacy))
	}
	if got := legacyArtifactRuns(t, d, sid, "assets.json"); !slices.Equal(got, newer[4:]) {
		t.Errorf("after the import assets.json kept for %v, want the window %v", got, newer[4:])
	}
}

// Decision A, the bound: of more legacy runs than the import reads (MaxRuns), only the newest MaxRuns keep their
// assets.json; the older ones, which the import counts over the cap and never reads, are pruned.
func TestASMLegacyRetentionProtectionIsBounded(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacybound").DSN)
	ctx := context.Background()
	sid := apiTestSchedule(t, d, "bound")
	total := DefaultASMLegacyImportLimits.MaxRuns + 3
	if _, err := d.Exec(`INSERT INTO asm_runs (schedule_id, status, complete, started_at, finished_at)
SELECT $1, $2, true, $3::timestamptz + g * interval '1 hour', $3::timestamptz + g * interval '1 hour' + interval '1 minute' FROM generate_series(1, $4) g`,
		sid, ASMRunComplete, legacyT1, total); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO asm_run_artifacts (run_id, name, content, sha256, size)
SELECT id, 'assets.json', '[]'::bytea, encode(sha256('[]'::bytea), 'hex'), 2 FROM asm_runs WHERE schedule_id = $1`, sid); err != nil {
		t.Fatal(err)
	}
	all := legacyArtifactRuns(t, d, sid, "assets.json")
	if len(all) != total {
		t.Fatalf("%d runs stored, want %d", len(all), total)
	}
	pr, err := d.PruneASMArtifacts(ctx, sid, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := legacyArtifactRuns(t, d, sid, "assets.json")
	if want := all[3:]; !slices.Equal(got, want) {
		t.Errorf("kept %d assets.json (oldest %d), want the newest %d", len(got), got[0], len(want))
	}
	if pr.Deleted != 3 || pr.LegacyKept != int64(DefaultASMLegacyImportLimits.MaxRuns-1) {
		t.Errorf("prune report %+v, want 3 deleted and %d kept past the window", pr, DefaultASMLegacyImportLimits.MaxRuns-1)
	}
	if !slices.Equal(legacySelection(t, d, sid), got) {
		t.Error("the protected set is not the import's selection")
	}
}

// Decision A replaces the behaviour v0.8.9m's counted skip and the first round of #675 had: the retention no longer
// ends a refusal by pruning the cut artifact (with the older legacy artifacts). The refused schedule keeps its legacy
// artifacts, stays pending and is refused again; it is never imported without them.
func TestASMLegacyImportRefusalSurvivesRetention(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacyprune").DSN)
	ctx := context.Background()
	doc := legacyRefusalDoc(t)
	sid, bad := legacyRefusalSchedule(t, d, "pruned", doc[:len(doc)-3], true)
	_, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
	requireRefused(t, err, ErrASMLegacyArtifactTruncated, bad)
	legacyIDs := legacyArtifactRuns(t, d, sid, "assets.json")
	for i := range 3 {
		legacyDurableRun(t, d, sid, legacyT3.Add(time.Duration(i)*24*time.Hour))
	}
	pr, err := d.PruneASMArtifacts(ctx, sid, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	if pr.LegacyKept != int64(len(legacyIDs)) {
		t.Errorf("prune report %+v, want the %d legacy artifacts kept", pr, len(legacyIDs))
	}
	for _, id := range legacyIDs {
		if !slices.Contains(legacyArtifactRuns(t, d, sid, "assets.json"), id) {
			t.Errorf("the retention pruned the legacy assets.json of run %d", id)
		}
	}
	_, err = d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
	requireRefused(t, err, ErrASMLegacyArtifactTruncated, bad)
	if !legacyPending(t, d, sid) || legacyState(t, d, sid) != "" {
		t.Error("the refused schedule is not pending, or has rows, after the retention")
	}
}

// legacyBlockWrites makes every write of an observation of the schedule fail: a refusal must come before any.
func legacyBlockWrites(t *testing.T, d *DB, sid int64) {
	t.Helper()
	if _, err := d.Exec(fmt.Sprintf(`CREATE OR REPLACE FUNCTION legacy_test_nowrite() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'legacy_test_nowrite: a refused import wrote'; END $$;
CREATE TRIGGER legacy_test_nowrite_%[1]d BEFORE INSERT ON asm_observations FOR EACH ROW WHEN (NEW.schedule_id = %[1]d) EXECUTE FUNCTION legacy_test_nowrite();
CREATE TRIGGER legacy_test_nowrite_assets_%[1]d BEFORE INSERT ON asm_assets FOR EACH ROW WHEN (NEW.schedule_id = %[1]d) EXECUTE FUNCTION legacy_test_nowrite()`, sid)); err != nil {
		t.Fatal(err)
	}
}

// legacyHoldLock holds the schedule's inventory lock (as a long live write would) on its own connection until the
// returned release is called.
func legacyHoldLock(t *testing.T, d *DB, sid int64) (release func()) {
	t.Helper()
	conn, err := d.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_lock($1, $2)`, int32(asmInventoryLockClass), int32(sid)); err != nil {
		t.Fatal(err)
	}
	done := false
	release = func() {
		if done {
			return
		}
		done = true
		_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1, $2)`, int32(asmInventoryLockClass), int32(sid))
		_ = conn.Close()
	}
	t.Cleanup(release)
	return release
}

// Decision B. Every reason is found by the preflight: the newest run is valid and read first, yet no observation or
// asset is written (a trigger fails any write), and the refusal comes while another session holds the schedule's
// inventory lock (the preflight does not take it). A valid schedule whose lock is held waits for it, so the test sees
// the lock.
func TestASMLegacyImportPreflightRefusesBeforeAnyWriteOrLock(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacypre").DSN)
	doc := legacyRefusalDoc(t)
	cases := []struct {
		name    string
		doc     []byte
		flagged bool
		want    error
	}{
		{"truncated", doc[:len(doc)/2], true, ErrASMLegacyArtifactTruncated},
		{"invalid", doc[:len(doc)/2], false, ErrASMLegacyArtifactInvalid},
		{"empty", []byte(" \n"), false, ErrASMLegacyArtifactInvalid},
		{"schema", []byte(`[{"host":"a.example.test","dropped_field":1}]`), false, ErrASMLegacyArtifactSchemaIncompatible},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sid, bad := legacyRefusalSchedule(t, d, "pre-"+c.name, c.doc, c.flagged)
			legacyBlockWrites(t, d, sid)
			release := legacyHoldLock(t, d, sid)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			start := time.Now()
			_, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
			requireRefused(t, err, c.want, bad)
			if strings.Contains(err.Error(), "legacy_test_nowrite") || time.Since(start) > 5*time.Second {
				t.Errorf("the refusal wrote or waited for the lock (%s): %v", time.Since(start), err)
			}
			release()
			if legacyState(t, d, sid) != "" || !legacyPending(t, d, sid) {
				t.Error("rows left or not pending")
			}
		})
	}
	// Control: a valid schedule waits for the held lock.
	h := seedLegacyHistory(t, d, "pre-valid")
	legacyHoldLock(t, d, h.sid)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := d.ImportASMLegacyHistory(ctx, h.sid, DefaultASMLegacyImportLimits); err == nil {
		t.Fatal("a valid import went ahead while its inventory lock was held")
	}
}

// legacyWaitForLockWaiter waits until a session waits for an advisory lock.
func legacyWaitForLockWaiter(t *testing.T, d *DB) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND wait_event = 'advisory'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the import never waited for the inventory lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Decision B, the race with the retention and with a change between the preflight and the lock. The import passes
// its preflight and waits for the inventory lock (held here); meanwhile:
//   - the retention runs: it keeps the legacy artifacts the import reads, so the import, once it has the lock, imports
//     every legacy run (none pruned, only the seed's skipped run counted without an artifact), and the next prune releases them;
//   - an artifact is cut: the import repeats the checks under the lock and refuses, with nothing written.
func TestASMLegacyImportRaceWithRetentionAndChanges(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacyrace").DSN)
	ctx := context.Background()

	t.Run("retention", func(t *testing.T) {
		h := seedLegacyHistory(t, d, "race-prune")
		for i := range 3 {
			legacyDurableRun(t, d, h.sid, legacyT3.Add(time.Duration(i+1)*24*time.Hour))
		}
		release := legacyHoldLock(t, d, h.sid)
		done := make(chan struct {
			rep ASMLegacyImportReport
			err error
		}, 1)
		go func() {
			rep, err := d.ImportASMLegacyHistory(ctx, h.sid, DefaultASMLegacyImportLimits)
			done <- struct {
				rep ASMLegacyImportReport
				err error
			}{rep, err}
		}()
		legacyWaitForLockWaiter(t, d)
		pr, err := d.PruneASMArtifacts(ctx, h.sid, 1, 0)
		if err != nil || pr.LegacyKept != 2 {
			t.Fatalf("prune during the import: %+v, %v; want the 2 legacy artifacts kept", pr, err)
		}
		release()
		got := <-done
		if got.err != nil || got.rep.Counts.RunsImported != 2 || got.rep.Counts.RunsWithoutArtifact != 1 { // run 5 of the seed: skipped, never had one
			t.Fatalf("the import after a concurrent prune: %+v, %v", got.rep, got.err)
		}
		pr, err = d.PruneASMArtifacts(ctx, h.sid, 1, 0)
		if err != nil || pr.LegacyKept != 0 {
			t.Errorf("prune after the import: %+v, %v", pr, err)
		}
		for _, id := range []int64{h.run1, h.run2} {
			if slices.Contains(legacyArtifactRuns(t, d, h.sid, "assets.json"), id) {
				t.Errorf("run %d kept its assets.json after the import", id)
			}
		}
	})

	t.Run("cut after the preflight", func(t *testing.T) {
		sid, older := legacyRefusalSchedule(t, d, "race-cut", legacyRefusalDoc(t), false)
		release := legacyHoldLock(t, d, sid)
		done := make(chan error, 1)
		go func() {
			_, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
			done <- err
		}()
		legacyWaitForLockWaiter(t, d)
		legacySetTruncated(t, d, older)
		release()
		requireRefused(t, <-done, ErrASMLegacyArtifactTruncated, older)
		if legacyState(t, d, sid) != "" || !legacyPending(t, d, sid) {
			t.Error("rows left or not pending")
		}
	})
}

// Decision C. A well-formed assets.json with a field this release does not know (at any depth) is
// artifact_schema_incompatible; anything else that does not parse is artifact_invalid. No error quotes the artifact.
func TestASMLegacyImportSchemaIncompatibleVersusInvalid(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacyschema").DSN)
	ctx := context.Background()
	const secret = "s3cr3t-c0ntent"
	cases := []struct {
		doc  string
		want error
	}{
		{`[{"host":"a.example.test","` + secret + `":1}]`, ErrASMLegacyArtifactSchemaIncompatible},
		{`[{"host":"a.example.test","ports":[{"port":443,"proto":"tcp","` + secret + `":"x"}]}]`, ErrASMLegacyArtifactSchemaIncompatible},
		{`[{"host":"a.example.test","http":{"status":200,"` + secret + `":true}}]` + "\n", ErrASMLegacyArtifactSchemaIncompatible},
		{`[{"host":"a.example.test","http":{"headers":{"` + secret + `":5}}}]`, ErrASMLegacyArtifactInvalid}, // a map key on the error path
		{`[{"host":"` + secret + `","ports":"` + secret + `"}]`, ErrASMLegacyArtifactInvalid},                // a type mismatch is not drift
		{`[{"host":"a.example.test","` + secret + `":1,"ips":7}]`, ErrASMLegacyArtifactInvalid},              // unknown field and a type mismatch
		{`{"` + secret + `":"an object"}`, ErrASMLegacyArtifactInvalid},                                      // not a list
		{`[{"host":"a.example.test","` + secret + `":1}] [` + secret, ErrASMLegacyArtifactInvalid},           // trailing data
		{`[{"host":"a.example.test","` + secret + `":1},`, ErrASMLegacyArtifactInvalid},                      // cut
		{`[{"host":"` + secret + `"x}]`, ErrASMLegacyArtifactInvalid},                                        // syntax
		{`[{"host":7.5e` + "3" + `}]`, ErrASMLegacyArtifactInvalid},                                          // number value
	}
	for i, c := range cases {
		sid, bad := legacyRefusalSchedule(t, d, fmt.Sprintf("schema%d", i), []byte(c.doc), false)
		_, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
		requireRefused(t, err, c.want, bad)
		other := ErrASMLegacyArtifactInvalid
		if c.want == ErrASMLegacyArtifactInvalid {
			other = ErrASMLegacyArtifactSchemaIncompatible
		}
		if errors.Is(err, other) {
			t.Errorf("doc %d: %v also matches %v", i, err, other)
		}
		if msg := err.Error(); strings.Contains(msg, secret) || strings.Contains(msg, "7500") || strings.Contains(msg, "7.5e3") || strings.Contains(msg, `'x'`) {
			t.Errorf("doc %d: the refusal quotes the artifact: %s", i, msg)
		}
		if legacyState(t, d, sid) != "" || !legacyPending(t, d, sid) {
			t.Errorf("doc %d: rows left or not pending", i)
		}
	}
}

// Decision Q3. An empty or whitespace-only legacy assets.json is refused as artifact_invalid; an explicit [] (with any
// whitespace) is a valid, empty artifact. The check is the importer's: asm.ParseSnapshot still reads empty input as
// an empty list (a first run's baseline).
func TestASMLegacyImportEmptyArtifacts(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacyempty").DSN)
	ctx := context.Background()
	for i, doc := range []string{"", " ", "\n\t \r\n"} {
		sid, bad := legacyRefusalSchedule(t, d, fmt.Sprintf("empty%d", i), []byte(doc), false)
		_, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
		requireRefused(t, err, ErrASMLegacyArtifactInvalid, bad)
		if legacyState(t, d, sid) != "" || !legacyPending(t, d, sid) {
			t.Errorf("doc %q: rows left or not pending", doc)
		}
	}
	for i, doc := range []string{"[]", " [ ]\n", "[\n]"} {
		sid, _ := legacyRefusalSchedule(t, d, fmt.Sprintf("array%d", i), []byte(doc), false)
		rep, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
		if err != nil || rep.Counts.RunsImported != 2 || legacyPending(t, d, sid) {
			t.Errorf("doc %q: %+v, %v; want both runs imported", doc, rep, err)
		}
	}
	for _, doc := range [][]byte{nil, []byte("  ")} {
		if _, err := asm.ParseSnapshot(doc, nil); err != nil {
			t.Errorf("asm.ParseSnapshot(%q) = %v: the empty-artifact check must stay in the importer", doc, err)
		}
	}
}
