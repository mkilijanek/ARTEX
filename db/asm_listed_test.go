package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// The listed record (migration 5026, issue #386): scope membership of owned addresses only, written once per run in the
// run's transaction, never a verified, coverage or candidate row.

func asmListedTestInputs(n int) []ASMListedInput {
	out := make([]ASMListedInput, 0, n)
	for i := range n {
		out = append(out, ASMListedInput{Address: fmt.Sprintf("192.0.2.%d", 20+i), ListedAt: asmT0})
	}
	return out
}

// asmListedRecord writes the listing of runID in the run's transaction, as asmFinalize does. A run created ended stands
// for one whose finalize listed the addresses before it ended it (asmWhileRunning; an ended run refuses the write, #386).
func asmListedRecord(t *testing.T, d *DB, runID int64, in []ASMListedInput) (int, error) {
	t.Helper()
	var n int
	var err error
	asmWhileRunning(t, d, runID, func() {
		err = d.WithASMRun(context.Background(), runID, func(tx *ASMRunTx) error {
			var err error
			n, err = tx.RecordListed("asm_record_asset", in)
			return err
		})
	})
	return n, err
}

func TestASMListedIsScopeMembershipOnly(t *testing.T) {
	d, sid := asmCandTestDB(t, "listonly")
	ctx := context.Background()
	run := asmCandTestRun(t, d, sid, ASMRunRunning)
	verified := asmCandVerified(t, d)
	in := []ASMListedInput{
		{Address: "192.0.2.21", ListedAt: asmT0},
		{Address: "::ffff:192.0.2.22", ListedAt: asmT0.Add(time.Minute)},  // stored unmapped
		{Address: "2001:DB8:1::21", ListedAt: asmT0.Add(2 * time.Minute)}, // stored in canonical form
	}
	if n, err := asmListedRecord(t, d, run, in); err != nil || n != 3 {
		t.Fatalf("record: %d %v", n, err)
	}
	if got := asmCandVerified(t, d); got != verified {
		t.Errorf("listing changed verified or coverage rows: %s -> %s", verified, got)
	}
	if n := len(candidatesRows(t, d)); n != 0 {
		t.Errorf("listing wrote %d candidate rows", n)
	}
	got, err := d.ListASMRunListed(ctx, sid, run)
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, l := range got {
		s = append(s, l.Address+"@"+l.ListedAt.Format(time.RFC3339)+"/"+l.Source)
	}
	want := "192.0.2.21@2026-03-01T10:00:00Z/asm_record_asset 192.0.2.22@2026-03-01T10:01:00Z/asm_record_asset 2001:db8:1::21@2026-03-01T10:02:00Z/asm_record_asset"
	if strings.Join(s, " ") != want {
		t.Errorf("listed\n  got  %s\n  want %s", strings.Join(s, " "), want)
	}
	// Schedule isolation: the run read through another schedule has nothing.
	other := apiTestSchedule(t, d, "listonly-other")
	if got, err := d.ListASMRunListed(ctx, other, run); err != nil || len(got) != 0 {
		t.Errorf("the run through another schedule: %+v %v", got, err)
	}
}

func TestASMListedWriteIsValidatedAndAtomic(t *testing.T) {
	d, sid := asmCandTestDB(t, "listatomic")
	run := asmCandTestRun(t, d, sid, ASMRunRunning)
	over := make([]ASMListedInput, 0, ASMListedMaxPerRun+1)
	for i := range ASMListedMaxPerRun + 1 {
		over = append(over, ASMListedInput{Address: fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), ListedAt: asmT0})
	}
	for name, in := range map[string][]ASMListedInput{
		"a host name":      {{Address: "www.example.test", ListedAt: asmT0}},
		"a banner":         {{Address: "SSH-2.0-OpenSSH_9.6", ListedAt: asmT0}},
		"a zone":           {{Address: "fe80::1%eth0", ListedAt: asmT0}},
		"a duplicate":      {{Address: "192.0.2.21", ListedAt: asmT0}, {Address: "::ffff:192.0.2.21", ListedAt: asmT0}},
		"no listing time":  {{Address: "192.0.2.21"}},
		"over the per-run": over,
	} {
		_, err := asmListedRecord(t, d, run, append([]ASMListedInput{{Address: "192.0.2.99", ListedAt: asmT0}}, in...))
		if !errors.Is(err, ErrASMObservationInvalid) {
			t.Errorf("%s: %v, want ErrASMObservationInvalid", name, err)
		}
	}
	if err := d.WithASMRun(context.Background(), run, func(tx *ASMRunTx) error {
		_, err := tx.RecordListed("Record Asset", asmListedTestInputs(1))
		return err
	}); !errors.Is(err, ErrASMObservationInvalid) {
		t.Errorf("a bad source: %v", err)
	}
	if n := len(listedRows(t, d)); n != 0 {
		t.Errorf("a refused record left %d rows", n)
	}
	// The cap itself is accepted.
	if n, err := asmListedRecord(t, d, run, over[:ASMListedMaxPerRun]); err != nil || n != ASMListedMaxPerRun {
		t.Errorf("the per-run cap: %d %v", n, err)
	}
	// A run's listing is written once: a second write of the same address in the same run fails and changes nothing.
	rows := len(listedRows(t, d))
	if _, err := asmListedRecord(t, d, run, over[:1]); err == nil {
		t.Error("a second listing of the same address in the same run was accepted")
	}
	if n := len(listedRows(t, d)); n != rows {
		t.Errorf("the refused second write changed the rows: %d -> %d", rows, n)
	}
}

func TestASMListedRunDeleteCascades(t *testing.T) {
	d, sid := asmCandTestDB(t, "listcascade")
	keep := asmCandTestRun(t, d, sid, ASMRunComplete)
	drop := asmCandTestRun(t, d, sid, ASMRunComplete)
	for _, r := range []int64{keep, drop} {
		if _, err := asmListedRecord(t, d, r, asmListedTestInputs(2)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`DELETE FROM asm_runs WHERE id = $1`, drop); err != nil {
		t.Fatal(err)
	}
	if got, err := d.ListASMRunListed(context.Background(), sid, keep); err != nil || len(got) != 2 {
		t.Errorf("the kept run: %+v %v", got, err)
	}
	if n := asmCandCount(t, d, `SELECT count(*) FROM asm_listed_addresses WHERE run_id = $1`, drop); n != 0 {
		t.Errorf("%d rows of the deleted run", n)
	}
	if _, err := d.Exec(`DELETE FROM asm_schedules WHERE id = $1`, sid); err != nil {
		t.Fatal(err)
	}
	if n := len(listedRows(t, d)); n != 0 {
		t.Errorf("%d rows after the schedule was deleted", n)
	}
}

// asmListedRunsOf are the runs of schedule sid that keep listed rows, with their row counts, as "run:count".
func asmListedRunsOf(t *testing.T, d *DB, sid int64) []string {
	t.Helper()
	rows, err := d.Query(`SELECT run_id, count(*) FROM asm_listed_addresses WHERE schedule_id = $1 GROUP BY run_id ORDER BY run_id`, sid)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var run, n int64
		if err := rows.Scan(&run, &n); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%d:%d", run, n))
	}
	return out
}

func asmListedSetRetention(t *testing.T, d *DB, sid int64, n int) {
	t.Helper()
	if _, err := d.Exec(`UPDATE asm_schedules SET retention_runs = $2, actions_log_runs = LEAST(actions_log_runs, $2) WHERE id = $1`, sid, n); err != nil {
		t.Fatal(err)
	}
}

// The bound of R1 (owner decision on #386, 2026-12-23): (retention_runs + 1) × 5000 per schedule, with retention_runs in
// the range the schedule validation accepts ([1, 1000]).
func TestASMListedMaxPerScheduleFollowsRetention(t *testing.T) {
	if asmMaxRetentionRuns != 1000 || ASMDefaultRetentionRuns != 10 || ASMListedMaxPerRun != 5000 {
		t.Fatalf("retention range or per-run cap changed (%d, %d, %d): update ADR 0022 and docs/schema-upgrade.md", asmMaxRetentionRuns, ASMDefaultRetentionRuns, ASMListedMaxPerRun)
	}
	for in, want := range map[int]int{0: 10_000, 1: 10_000, 10: 55_000, 1000: 5_005_000, 1001: 5_005_000} {
		if got := ASMListedMaxPerSchedule(in); got != want {
			t.Errorf("ASMListedMaxPerSchedule(%d) = %d, want %d", in, got, want)
		}
	}
}

// The prune at finalize keeps the rows of the retained runs (the run being finalized and the newest other finished
// runs, retention_runs in all, as PruneASMArtifacts ranks them) and of the baseline (the newest complete run other than
// the current one) even outside that window; it drops the older ones, touches no other schedule, and is idempotent.
func TestASMListedPruneKeepsRetainedRunsAndBaseline(t *testing.T) {
	d, sid := asmCandTestDB(t, "listprune")
	other := apiTestSchedule(t, d, "listprune-other")
	asmListedSetRetention(t, d, sid, 1000) // no prune while the history is built
	base := asmCandTestRun(t, d, sid, ASMRunComplete)
	p1 := asmCandTestRun(t, d, sid, ASMRunPartial)
	f1 := asmCandTestRun(t, d, sid, ASMRunFailed)
	p2 := asmCandTestRun(t, d, sid, ASMRunPartial)
	for _, r := range []int64{base, p1, f1, p2} {
		if _, err := asmListedRecord(t, d, r, asmListedTestInputs(3)); err != nil {
			t.Fatal(err)
		}
	}
	// Runs the ranking skips: they take no place in the window.
	asmCandTestRun(t, d, sid, ASMRunSkippedOverlap)
	asmCandTestRun(t, d, sid, ASMRunSkippedWindow)
	// Another schedule with retention 1 and history the prune of sid must not see.
	asmListedSetRetention(t, d, other, 1000)
	o1 := asmCandTestRun(t, d, other, ASMRunPartial)
	o2 := asmCandTestRun(t, d, other, ASMRunPartial)
	for _, r := range []int64{o1, o2} {
		if _, err := asmListedRecord(t, d, r, asmListedTestInputs(2)); err != nil {
			t.Fatal(err)
		}
	}
	asmListedSetRetention(t, d, other, 1)
	otherRows := asmListedRunsOf(t, d, other)

	asmListedSetRetention(t, d, sid, 2)
	cur := asmCandTestRun(t, d, sid, ASMRunRunning)
	asmCandTestRun(t, d, sid, ASMRunQueued) // a newer queued run takes no place either
	if n, err := asmListedRecord(t, d, cur, asmListedTestInputs(4)); err != nil || n != 4 {
		t.Fatalf("record: %d %v", n, err)
	}
	// Window of 2: the current run and p2; the baseline outside it; p1 and f1 dropped.
	want := []string{fmt.Sprintf("%d:3", base), fmt.Sprintf("%d:3", p2), fmt.Sprintf("%d:4", cur)}
	if got := asmListedRunsOf(t, d, sid); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("kept %v, want %v (current, the newest finished run, the baseline)", got, want)
	}
	if got := asmListedRunsOf(t, d, other); strings.Join(got, " ") != strings.Join(otherRows, " ") {
		t.Errorf("the prune of one schedule changed another: %v -> %v", otherRows, got)
	}
	// Idempotent: a second prune in a transaction of the same run (an empty listing) deletes nothing; a replayed listing
	// of the run is refused and changes nothing.
	before := listedRows(t, d)
	if n, err := asmListedRecord(t, d, cur, nil); err != nil || n != 0 {
		t.Fatalf("an empty listing: %d %v", n, err)
	}
	if _, err := asmListedRecord(t, d, cur, asmListedTestInputs(4)); err == nil {
		t.Error("a replayed listing of the run was accepted")
	}
	if got := listedRows(t, d); strings.Join(got, "\n") != strings.Join(before, "\n") {
		t.Errorf("a repeated prune or a replay changed the rows:\n%v\n---\n%v", before, got)
	}
}

// With retention_runs 1 the window is the current run alone: the baseline is still kept, and the schedule holds exactly
// the bound (1 + 1) × 5000 rows when every run listed the per-run cap.
func TestASMListedPruneRespectsThePerScheduleBound(t *testing.T) {
	d, sid := asmCandTestDB(t, "listbound")
	full := make([]ASMListedInput, 0, ASMListedMaxPerRun)
	for i := range ASMListedMaxPerRun {
		full = append(full, ASMListedInput{Address: fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), ListedAt: asmT0})
	}
	asmListedSetRetention(t, d, sid, 1000)
	var runs []int64
	for _, st := range []string{ASMRunComplete, ASMRunPartial, ASMRunComplete, ASMRunPartial} {
		r := asmCandTestRun(t, d, sid, st)
		if _, err := asmListedRecord(t, d, r, full); err != nil {
			t.Fatal(err)
		}
		runs = append(runs, r)
	}
	asmListedSetRetention(t, d, sid, 1)
	cur := asmCandTestRun(t, d, sid, ASMRunRunning)
	if _, err := asmListedRecord(t, d, cur, full); err != nil {
		t.Fatal(err)
	}
	want := []string{fmt.Sprintf("%d:%d", runs[2], ASMListedMaxPerRun), fmt.Sprintf("%d:%d", cur, ASMListedMaxPerRun)}
	if got := asmListedRunsOf(t, d, sid); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("kept %v, want the baseline and the current run %v", got, want)
	}
	if n := asmCandCount(t, d, `SELECT count(*) FROM asm_listed_addresses WHERE schedule_id = $1`, sid); n != ASMListedMaxPerSchedule(1) {
		t.Errorf("%d rows, want the bound %d", n, ASMListedMaxPerSchedule(1))
	}
}

// A finalize that fails after the listing (a refused artifact, an error of the run's end) rolls the prune back with it:
// no row of an older run is lost and the current run stores nothing.
func TestASMListedPruneRollsBackWithAFailedFinalize(t *testing.T) {
	d, sid := asmCandTestDB(t, "listrollback")
	asmListedSetRetention(t, d, sid, 1000)
	for _, st := range []string{ASMRunPartial, ASMRunComplete, ASMRunPartial} {
		if _, err := asmListedRecord(t, d, asmCandTestRun(t, d, sid, st), asmListedTestInputs(2)); err != nil {
			t.Fatal(err)
		}
	}
	asmListedSetRetention(t, d, sid, 1)
	cur := asmCandTestRun(t, d, sid, ASMRunRunning)
	before := listedRows(t, d)
	refused := errors.New("the run cannot be finished as stored")
	err := d.WithASMRun(context.Background(), cur, func(tx *ASMRunTx) error {
		if _, err := tx.RecordListed("asm_record_asset", asmListedTestInputs(2)); err != nil {
			return err
		}
		if n := asmCandCountTx(t, tx, sid); n != 4 {
			t.Errorf("inside the transaction the prune left %d rows, want 4 (current and baseline)", n)
		}
		return refused
	})
	if !errors.Is(err, refused) {
		t.Fatalf("the finalize: %v", err)
	}
	if got := listedRows(t, d); strings.Join(got, "\n") != strings.Join(before, "\n") {
		t.Errorf("a failed finalize changed the listing:\n%v\n---\n%v", before, got)
	}
}

func asmCandCountTx(t *testing.T, tx *ASMRunTx, sid int64) int {
	t.Helper()
	var n int
	if err := tx.tx.QueryRowContext(tx.ctx, `SELECT count(*) FROM asm_listed_addresses WHERE schedule_id = $1`, sid).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The run being finalized is always the first of the retention window, also when finished runs with a higher id exist
// (runs built out of order, a run finalized late): with retention_runs 1 only it and the baseline keep rows, so the
// bound of retention_runs + 1 runs holds.
func TestASMListedPruneCountsTheCurrentRunInTheWindow(t *testing.T) {
	d, sid := asmCandTestDB(t, "listcurfirst")
	asmListedSetRetention(t, d, sid, 1000)
	cur := asmCandTestRun(t, d, sid, ASMRunRunning)
	base := asmCandTestRun(t, d, sid, ASMRunComplete)
	newer := asmCandTestRun(t, d, sid, ASMRunPartial)
	for _, r := range []int64{base, newer} {
		if _, err := asmListedRecord(t, d, r, asmListedTestInputs(2)); err != nil {
			t.Fatal(err)
		}
	}
	asmListedSetRetention(t, d, sid, 1)
	if _, err := asmListedRecord(t, d, cur, asmListedTestInputs(2)); err != nil {
		t.Fatal(err)
	}
	want := []string{fmt.Sprintf("%d:2", cur), fmt.Sprintf("%d:2", base)}
	if got := asmListedRunsOf(t, d, sid); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("kept %v, want the current run and the baseline %v", got, want)
	}
}
