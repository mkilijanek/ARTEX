package db

import (
	"bytes"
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

// A truncated or invalid legacy assets.json refuses the import of its schedule (owner decision of 2026-12-25 on #386,
// option B). A refusal is not a documented limit: the bounds of the import, candidates and facts the inventory does
// not accept stay counted and imported.

// legacyRunsAndArtifacts is every run and artifact of the schedule, as text: the history and the baseline references a
// refused import must leave untouched.
func legacyRunsAndArtifacts(t *testing.T, d *DB, sid int64) string {
	t.Helper()
	var s string
	if err := d.QueryRow(`SELECT concat_ws('|',
  (SELECT string_agg(concat_ws(',', id, status, complete, started_at, finished_at), ';' ORDER BY id) FROM asm_runs WHERE schedule_id = $1),
  (SELECT string_agg(concat_ws(',', a.run_id, a.name, a.sha256, a.size, a.truncated, md5(a.content), a.created_at), ';' ORDER BY a.run_id, a.name)
     FROM asm_run_artifacts a JOIN asm_runs r ON r.id = a.run_id WHERE r.schedule_id = $1))`, sid).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func legacySetTruncated(t *testing.T, d *DB, runID int64) {
	t.Helper()
	if _, err := d.Exec(`UPDATE asm_run_artifacts SET truncated = true WHERE run_id = $1 AND name = 'assets.json'`, runID); err != nil {
		t.Fatal(err)
	}
}

func legacyPending(t *testing.T, d *DB, sid int64) bool {
	t.Helper()
	pending, err := d.ASMLegacyImportPending(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return slices.Contains(pending, sid)
}

// legacyRefusalSchedule stores a schedule whose newest run is a valid legacy run and whose older run has the given
// assets.json; flagged marks that artifact as cut at its cap. The import reads the newest run first, so its rows are
// already written in the transaction when the older artifact refuses it.
func legacyRefusalSchedule(t *testing.T, d *DB, label string, doc []byte, flagged bool) (sid, bad int64) {
	t.Helper()
	sid = apiTestSchedule(t, d, label)
	bad, _ = legacyRun(t, d, sid, ASMRunComplete, legacyT1, nil)
	legacyPut(t, d, bad, doc)
	if flagged {
		legacySetTruncated(t, d, bad)
	}
	seen := legacyT2.Add(time.Minute)
	legacyRun(t, d, sid, ASMRunComplete, legacyT2, []asm.Asset{{Host: "www.example.test", IPs: []string{"192.0.2.1"},
		Ownership: asm.OwnershipOwned, FirstSeen: seen, LastSeen: seen}})
	return sid, bad
}

// legacyRefusalDoc is a valid assets.json of several owned assets, to be cut.
func legacyRefusalDoc(t *testing.T) []byte {
	t.Helper()
	at := legacyT1.Add(time.Minute)
	doc, err := asm.MarshalAssets([]asm.Asset{
		{Host: "a.example.test", IPs: []string{"192.0.2.10"}, Ownership: asm.OwnershipOwned, FirstSeen: at, LastSeen: at},
		{Host: "192.0.2.11", IPs: []string{"192.0.2.11"}, Ownership: asm.OwnershipOwned, FirstSeen: at, LastSeen: at,
			Ports: []asm.Port{{Port: 8443, Proto: "tcp", Service: "https"}}},
		{Host: "b.example.test", IPs: []string{"192.0.2.12", "2001:db8::12"}, Ownership: asm.OwnershipOwned, FirstSeen: at, LastSeen: at},
	})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// legacyCutPoints are cuts of doc at several places: the first byte, inside a string, right after a comma, inside a
// number and just before the closing bracket.
func legacyCutPoints(t *testing.T, doc []byte) map[string][]byte {
	t.Helper()
	at := func(sub string, off int) int {
		i := bytes.Index(doc, []byte(sub))
		if i < 0 {
			t.Fatalf("%q not in the document", sub)
		}
		return i + off
	}
	cuts := map[string]int{
		"first byte":            1,
		"inside a string":       at(`"a.example.test"`, 5),
		"after a comma":         at(`},`, 2),
		"inside a number":       at(`8443`, 2),
		"before the last ']'":   len(doc) - 1,
		"after the first entry": at(`}`, 1),
	}
	out := map[string][]byte{}
	for name, n := range cuts {
		if n <= 0 || n >= len(doc) {
			t.Fatalf("cut %q at %d of %d", name, n, len(doc))
		}
		out[name] = slices.Clone(doc[:n])
	}
	return out
}

func requireRefused(t *testing.T, err error, reason error, runID int64) {
	t.Helper()
	if !errors.Is(err, ErrASMLegacyImportRefused) || !errors.Is(err, reason) {
		t.Fatalf("import error %v, want %v", err, reason)
	}
	for _, want := range []string{fmt.Sprintf("run %d:", runID), "reason=artifact_"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal %q does not name %q", err, want)
		}
	}
}

// Every cut refuses the import: with the cap's truncated flag (artifact_truncated) and without it, as a cut the store
// did not flag (artifact_invalid). Nothing is imported, the rows of the newer run already written in the transaction
// are rolled back, no marker is written, the schedule stays pending, the runs and artifacts (the baseline references)
// are unchanged, and a second attempt is refused the same way.
func TestASMLegacyImportRefusesTruncatedArtifacts(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacytrunc").DSN)
	ctx := context.Background()
	doc := legacyRefusalDoc(t)
	if _, err := asm.ParseSnapshot(doc, nil); err != nil {
		t.Fatalf("the uncut document: %v", err)
	}
	i := 0
	for name, cut := range legacyCutPoints(t, doc) {
		for _, flagged := range []bool{true, false} {
			i++
			t.Run(fmt.Sprintf("%s/flagged=%v", name, flagged), func(t *testing.T) {
				if _, err := asm.ParseSnapshot(cut, nil); err == nil {
					t.Fatalf("the cut %q parses", cut)
				}
				sid, bad := legacyRefusalSchedule(t, d, fmt.Sprintf("trunc%d", i), cut, flagged)
				history := legacyRunsAndArtifacts(t, d, sid)
				want := ErrASMLegacyArtifactInvalid
				if flagged {
					want = ErrASMLegacyArtifactTruncated
				}
				for attempt := 1; attempt <= 2; attempt++ {
					rep, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
					requireRefused(t, err, want, bad)
					if rep.AlreadyImported {
						t.Errorf("attempt %d: reported as already imported", attempt)
					}
					if state := legacyState(t, d, sid); state != "" {
						t.Errorf("attempt %d: the refused import left rows: %q", attempt, state)
					}
					if !legacyPending(t, d, sid) {
						t.Errorf("attempt %d: the refused schedule is not pending", attempt)
					}
					if got := legacyRunsAndArtifacts(t, d, sid); got != history {
						t.Errorf("attempt %d: the runs or artifacts changed:\n%s\n---\n%s", attempt, history, got)
					}
				}
			})
		}
	}
}

// The truncated flag alone refuses: a flagged artifact that still parses (a cut that happens to leave valid JSON, or a
// flag set on a whole document) is not the whole run and is not imported in part.
func TestASMLegacyImportRefusesAFlaggedArtifactThatParses(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacyflag").DSN)
	ctx := context.Background()
	doc := legacyRefusalDoc(t)
	sid, bad := legacyRefusalSchedule(t, d, "flag", doc, true)
	history := legacyRunsAndArtifacts(t, d, sid)
	_, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
	requireRefused(t, err, ErrASMLegacyArtifactTruncated, bad)
	if errors.Is(err, ErrASMLegacyArtifactInvalid) {
		t.Errorf("a flagged artifact that parses reported as invalid: %v", err)
	}
	if state := legacyState(t, d, sid); state != "" {
		t.Errorf("the refused import left rows: %q", state)
	}
	if got := legacyRunsAndArtifacts(t, d, sid); got != history || !legacyPending(t, d, sid) {
		t.Errorf("history changed or schedule not pending:\n%s\n---\n%s", history, got)
	}
}

// A JSON document that is not an assets.json is refused as invalid, like a cut one.
func TestASMLegacyImportRefusesAnInvalidArtifact(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacyinval").DSN)
	ctx := context.Background()
	for i, doc := range [][]byte{[]byte(`{"not":"an array"}`), []byte(`[{"host": 7}]`), []byte(`[] trailing`), []byte(`null x`)} {
		sid, bad := legacyRefusalSchedule(t, d, fmt.Sprintf("inval%d", i), doc, false)
		_, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
		requireRefused(t, err, ErrASMLegacyArtifactInvalid, bad)
		if state := legacyState(t, d, sid); state != "" || !legacyPending(t, d, sid) {
			t.Errorf("doc %q: rows %q or not pending", doc, state)
		}
	}
}

// Once the artifact is replaced by a valid one (the store's upsert clears the flag), the next attempt imports the
// schedule exactly once, with no truncated run counted, and a later attempt is a no-op.
func TestASMLegacyImportRetryAfterARefusal(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacyretry").DSN)
	ctx := context.Background()
	doc := legacyRefusalDoc(t)
	sid, bad := legacyRefusalSchedule(t, d, "retry", doc[:len(doc)/2], true)
	_, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
	requireRefused(t, err, ErrASMLegacyArtifactTruncated, bad)

	sum := legacyPut(t, d, bad, doc)
	if n := legacyCount(t, d, `SELECT count(*) FROM asm_run_artifacts WHERE run_id = $1 AND truncated`, bad); n != 0 {
		t.Fatalf("the replaced artifact is still flagged")
	}
	rep, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
	if err != nil {
		t.Fatal(err)
	}
	if rep.AlreadyImported || rep.Counts.RunsImported != 2 || rep.Counts.RunsTruncated != 0 || rep.Counts.AssetsImported != 4 {
		t.Errorf("the retried import: %+v", rep)
	}
	if n := legacyCount(t, d, `SELECT count(*) FROM asm_legacy_import_runs WHERE schedule_id = $1 AND run_id = $2 AND artifact_sha256 = $3`, sid, bad, sum); n != 1 {
		t.Errorf("provenance of the replaced artifact: %d rows, want 1", n)
	}
	imported := legacyState(t, d, sid)
	again, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
	if err != nil || !again.AlreadyImported || again.Counts != rep.Counts {
		t.Errorf("a third attempt: %+v (%v), want the marker's report", again, err)
	}
	if got := legacyState(t, d, sid); got != imported || legacyPending(t, d, sid) {
		t.Errorf("a third attempt changed the rows or left the schedule pending")
	}
}

// A restart in the middle of an import: the process dies while the transaction holds the rows of every run and is
// writing the marker. Nothing of the schedule is left, it stays pending, and after the restart the import runs once.
// A refused schedule is refused again after the restart.
func TestASMLegacyImportRestartMidImport(t *testing.T) {
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacyrestart")
	d := startup(t, tmp.DSN)
	ctx := context.Background()
	h := seedLegacyHistory(t, d, "restart")
	refused, bad := legacyRefusalSchedule(t, d, "restartbad", []byte(`[{"host": "x`), true)
	if _, err := d.Exec(`CREATE FUNCTION legacy_test_stall() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(60); RETURN NEW; END $$;
CREATE TRIGGER legacy_test_stall BEFORE INSERT ON asm_legacy_imports FOR EACH ROW EXECUTE FUNCTION legacy_test_stall()`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := d.ImportASMLegacyHistory(ctx, h.sid, DefaultASMLegacyImportLimits)
		done <- err
	}()
	var pid int
	deadline := time.Now().Add(30 * time.Second)
	for {
		err := d.QueryRow(`SELECT pid FROM pg_stat_activity WHERE datname = current_database() AND wait_event = 'PgSleep' AND pid <> pg_backend_pid()`).Scan(&pid)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the import did not reach the marker: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The import's own transaction holds the observations of the run it read; no other session sees them.
	if state := legacyState(t, d, h.sid); state != "" {
		t.Errorf("rows visible before the commit: %q", state)
	}
	if _, err := d.Exec(`SELECT pg_terminate_backend($1)`, pid); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("the interrupted import reported success")
	}
	d.Close()

	d2 := startup(t, tmp.DSN) // the restart
	if _, err := d2.Exec(`DROP TRIGGER legacy_test_stall ON asm_legacy_imports; DROP FUNCTION legacy_test_stall()`); err != nil {
		t.Fatal(err)
	}
	if state := legacyState(t, d2, h.sid); state != "" {
		t.Errorf("the interrupted import left rows: %q", state)
	}
	if !legacyPending(t, d2, h.sid) || !legacyPending(t, d2, refused) {
		t.Error("a schedule is not pending after the restart")
	}
	rep, err := d2.ImportASMLegacyHistory(ctx, h.sid, DefaultASMLegacyImportLimits)
	if err != nil || rep.AlreadyImported || rep.Counts.RunsImported != 2 || rep.Counts.Observations != 7 {
		t.Fatalf("the import after the restart: %+v (%v)", rep, err)
	}
	if again, err := d2.ImportASMLegacyHistory(ctx, h.sid, DefaultASMLegacyImportLimits); err != nil || !again.AlreadyImported {
		t.Errorf("a second import after the restart: %+v (%v)", again, err)
	}
	_, err = d2.ImportASMLegacyHistory(ctx, refused, DefaultASMLegacyImportLimits)
	requireRefused(t, err, ErrASMLegacyArtifactTruncated, bad)
	if state := legacyState(t, d2, refused); state != "" {
		t.Errorf("the refused schedule has rows after the restart: %q", state)
	}
}

// The documented limits are not refusals: a truncated artifact of a run the import does not read (written by the
// durable path, still running, past MaxRuns, past the MaxObservations stop), assets over MaxAssetsPerRun, candidates
// and a family of more than 32 addresses (one fact rejected) are counted, and the schedule is imported and marked.
func TestASMLegacyImportDocumentedLimitsAreNotRefused(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacylimits").DSN)
	ctx := context.Background()
	owned := func(host string, at time.Time, ips ...string) asm.Asset {
		return asm.Asset{Host: host, IPs: ips, Ownership: asm.OwnershipOwned, FirstSeen: at, LastSeen: at}
	}
	var wide []string
	for i := 1; i <= 33; i++ {
		wide = append(wide, fmt.Sprintf("192.0.2.%d", i))
	}

	// Past MaxRuns: the oldest run's truncated artifact is never read.
	sid := apiTestSchedule(t, d, "limruns")
	var runs []int64
	for _, start := range []time.Time{legacyT1, legacyT2, legacyT3} {
		at := start.Add(time.Minute)
		id, _ := legacyRun(t, d, sid, ASMRunComplete, start, []asm.Asset{owned("a.example.test", at, "192.0.2.1"), owned("b.example.test", at, "192.0.2.2"),
			{Host: "cdn.example.net", IPs: []string{"198.51.100.7"}, Ownership: asm.OwnershipUnverified, ThirdParty: true, FirstSeen: at, LastSeen: at},
			owned("wide.example.test", at, wide...)})
		runs = append(runs, id)
	}
	legacySetTruncated(t, d, runs[0])
	rep, err := d.ImportASMLegacyHistory(ctx, sid, ASMLegacyImportLimits{MaxRuns: 2, MaxAssetsPerRun: 2, MaxObservations: 100})
	if err != nil {
		t.Fatalf("documented limits refused the import: %v", err)
	}
	c := rep.Counts
	if !rep.OverCap || c.RunsImported != 2 || c.RunsOverCap != 1 || c.RunsTruncated != 0 || c.AssetsOverCap != 2 || c.AssetsNotOwned != 2 {
		t.Errorf("runs and assets over the caps: %+v", rep)
	}
	if legacyPending(t, d, sid) {
		t.Error("the schedule is pending after an import within its limits")
	}

	// A family of more than 32 addresses: that one fact is rejected, the import goes on.
	sid = apiTestSchedule(t, d, "limwide")
	at := legacyT1.Add(time.Minute)
	legacyRun(t, d, sid, ASMRunComplete, legacyT1, []asm.Asset{owned("wide.example.test", at, wide...), owned("a.example.test", at, "192.0.2.1")})
	if rep, err = d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits); err != nil {
		t.Fatalf("a wide family refused the import: %v", err)
	}
	if rep.Counts.FactsRejected != 1 || rep.Counts.AssetsWithoutFacts != 1 || rep.Counts.RunsImported != 1 || rep.Counts.Observations != 1 {
		t.Errorf("a wide family: %+v", rep.Counts)
	}

	// Past the MaxObservations stop: the older runs, one of them truncated, are never read.
	sid = apiTestSchedule(t, d, "limobs")
	runs = runs[:0]
	for _, start := range []time.Time{legacyT1, legacyT2, legacyT3} {
		at := start.Add(time.Minute)
		id, _ := legacyRun(t, d, sid, ASMRunComplete, start, []asm.Asset{owned("a.example.test", at, "192.0.2.1"), owned("b.example.test", at, "192.0.2.2")})
		runs = append(runs, id)
	}
	legacySetTruncated(t, d, runs[0])
	if rep, err = d.ImportASMLegacyHistory(ctx, sid, ASMLegacyImportLimits{MaxRuns: 10, MaxAssetsPerRun: 10, MaxObservations: 3}); err != nil {
		t.Fatalf("the observation stop refused the import: %v", err)
	}
	if !rep.OverCap || rep.Counts.RunsImported != 1 || rep.Counts.RunsOverCap != 2 {
		t.Errorf("observation stop: %+v", rep)
	}

	// Not legacy history: a durable run and an unfinished run with a truncated artifact are skipped, not refused.
	sid = apiTestSchedule(t, d, "limskip")
	legacyRun(t, d, sid, ASMRunComplete, legacyT1, []asm.Asset{owned("a.example.test", legacyT1.Add(time.Minute), "192.0.2.1")})
	durable, _ := legacyRun(t, d, sid, ASMRunComplete, legacyT2, nil)
	if _, err := d.Exec(`INSERT INTO asm_run_coverage_totals(run_id) VALUES ($1)`, durable); err != nil {
		t.Fatal(err)
	}
	running, _ := legacyRun(t, d, sid, ASMRunRunning, legacyT3, nil)
	legacySetTruncated(t, d, durable)
	legacySetTruncated(t, d, running)
	if rep, err = d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits); err != nil {
		t.Fatalf("a non-legacy truncated artifact refused the import: %v", err)
	}
	if rep.Counts.RunsImported != 1 || rep.Counts.RunsDurable != 1 || rep.Counts.RunsUnfinished != 1 || rep.Counts.RunsTruncated != 0 {
		t.Errorf("non-legacy runs: %+v", rep.Counts)
	}
}

// Upgrade from v0.8.9m: a schedule that release already imported, with a truncated run it skipped and counted, keeps
// its marker. The import is a no-op that reports the stored counts (runs_truncated included) and does not refuse it,
// and nothing of the schedule changes.
func TestASMLegacyImportKeepsAV089mMarkerWithATruncatedRun(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacy089m").DSN)
	ctx := context.Background()
	doc := legacyRefusalDoc(t)
	sid, _ := legacyRefusalSchedule(t, d, "v089m-marker", doc[:len(doc)-3], true)
	if _, err := d.Exec(`INSERT INTO asm_legacy_imports (schedule_id, counts, over_cap)
VALUES ($1, '{"runs_imported":1,"runs_truncated":1,"assets_imported":1,"observations":3}'::jsonb, false)`, sid); err != nil {
		t.Fatal(err)
	}
	history, state := legacyRunsAndArtifacts(t, d, sid), legacyState(t, d, sid)
	rep, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
	if err != nil {
		t.Fatalf("the import of a schedule v0.8.9m imported: %v", err)
	}
	if !rep.AlreadyImported || rep.Counts.RunsTruncated != 1 || rep.Counts.RunsImported != 1 {
		t.Errorf("the v0.8.9m marker: %+v, want it reported as stored", rep)
	}
	if legacyPending(t, d, sid) {
		t.Error("the schedule with a v0.8.9m marker is pending")
	}
	if got := legacyRunsAndArtifacts(t, d, sid); got != history {
		t.Errorf("the runs or artifacts changed:\n%s\n---\n%s", history, got)
	}
	if got := legacyState(t, d, sid); got != state {
		t.Errorf("the rows changed:\n%s\n---\n%s", state, got)
	}
}

// The retention of the schedule's artifacts keeps running while its import is refused. Once newer runs push the cut
// artifact out (with the older legacy artifacts), the refusal ends: the next import goes ahead and counts the pruned
// runs as runs without an artifact, so their history is not imported. docs/schema-upgrade.md states this.
func TestASMLegacyImportRefusalEndsWhenRetentionPrunesTheArtifact(t *testing.T) {
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), "legacyprune").DSN)
	ctx := context.Background()
	doc := legacyRefusalDoc(t)
	sid, bad := legacyRefusalSchedule(t, d, "pruned", doc[:len(doc)-3], true)
	_, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
	requireRefused(t, err, ErrASMLegacyArtifactTruncated, bad)
	for i := range 2 {
		durable, _ := legacyRun(t, d, sid, ASMRunComplete, legacyT3.Add(time.Duration(i)*24*time.Hour), nil)
		if _, err := d.Exec(`INSERT INTO asm_run_coverage_totals(run_id) VALUES ($1)`, durable); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.PruneASMArtifacts(ctx, sid, 2, 0); err != nil {
		t.Fatal(err)
	}
	rep, err := d.ImportASMLegacyHistory(ctx, sid, DefaultASMLegacyImportLimits)
	if err != nil {
		t.Fatalf("the import after the cut artifact was pruned: %v", err)
	}
	if c := rep.Counts; c.RunsImported != 0 || c.RunsWithoutArtifact != 2 || c.RunsDurable != 2 || c.RunsTruncated != 0 {
		t.Errorf("the import after the retention: %+v", c)
	}
	if legacyPending(t, d, sid) {
		t.Error("the schedule is still pending")
	}
}
