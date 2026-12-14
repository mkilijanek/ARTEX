package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mkilijanek/artex/asm"
)

// Tests of the durable coverage manifest of a run (issue #377, ADR 0022 clarification 3). Synthetic targets only
// (example.test, 192.0.2.0/24).

var coverageOutcomes = []asm.CoverageOutcome{
	asm.CoverageOK, asm.CoverageEmpty, asm.CoveragePartial, asm.CoverageFailed, asm.CoverageTimeout,
	asm.CoverageOutOfScope, asm.CoverageBudgetExhausted, asm.CoverageInterrupted, asm.CoverageNotRun,
}

// coverageTestRun returns a fresh database and a running run of a new schedule, created with coverage support: it has
// its coverage marker, the counter row StartASMRun writes (#381), which RecordASMCoverage advances but never creates.
func coverageTestRun(t *testing.T, label string) (*DB, int64) {
	t.Helper()
	d := apiTestDB(t, label)
	sid := apiTestSchedule(t, d, label)
	run, err := d.CreateASMRun(context.Background(), ASMRun{ScheduleID: sid, Status: ASMRunRunning})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO asm_run_coverage_totals (run_id, attempts) VALUES ($1, 0)`, run.ID); err != nil {
		t.Fatal(err)
	}
	return d, run.ID
}

// coverageStored returns the stored entry of a pair, attempts included.
func coverageStored(t *testing.T, d *DB, runID int64, check, target string) asm.CoverageEntry {
	t.Helper()
	e, err := scanASMCoverage(d.QueryRow(`SELECT `+asmCoverageCols+` FROM asm_run_coverage WHERE run_id=$1 AND check_name=$2 AND target=$3`, runID, check, target))
	if err != nil {
		t.Fatalf("(%s, %s): %v", check, target, err)
	}
	return e
}

func coverageRows(t *testing.T, d *DB, runID int64) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM asm_run_coverage WHERE run_id=$1`, runID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func mustRecord(t *testing.T, d *DB, runID int64, e asm.CoverageEntry) {
	t.Helper()
	if err := d.RecordASMCoverage(context.Background(), runID, e); err != nil {
		t.Fatalf("record %+v: %v", e, err)
	}
}

// requireSameManifest compares the stored manifest of the run with an in-memory one built by the same attempts.
func requireSameManifest(t *testing.T, d *DB, runID int64, want asm.CoverageManifest) {
	t.Helper()
	got, err := d.ASMRunCoverage(context.Background(), runID)
	if err != nil {
		t.Fatal(err)
	}
	gj, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	wj, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if string(gj) != string(wj) {
		t.Errorf("stored manifest differs from the in-memory one:\n%s\n%s", gj, wj)
	}
}

// An exact replay writes nothing: the row version (xmin) and recorded_at are unchanged. The target is stored normalized
// and the manifest read back equals the in-memory one.
func TestASMCoverageReplayIsANoOp(t *testing.T) {
	d, run := coverageTestRun(t, "covreplay")
	e := asm.CoverageEntry{Check: "asm_dns", Target: "WWW.Example.Test.", Outcome: asm.CoverageOK, Detail: "a1", Evidence: "run-1-dns-1"}
	mustRecord(t, d, run, e)
	var xmin1, at1, xmin2, at2 string
	q := `SELECT xmin::text, recorded_at::text FROM asm_run_coverage WHERE run_id=$1 AND check_name='asm_dns' AND target='www.example.test'`
	if err := d.QueryRow(q, run).Scan(&xmin1, &at1); err != nil {
		t.Fatalf("the normalized target is not stored: %v", err)
	}
	for i := 0; i < 3; i++ {
		mustRecord(t, d, run, e)
	}
	if err := d.QueryRow(q, run).Scan(&xmin2, &at2); err != nil {
		t.Fatal(err)
	}
	if xmin1 != xmin2 || at1 != at2 {
		t.Errorf("a replay rewrote the row: xmin %s -> %s, recorded_at %s -> %s", xmin1, xmin2, at1, at2)
	}
	if n := coverageRows(t, d, run); n != 1 {
		t.Errorf("%d rows after the replays, want 1", n)
	}
	var want asm.CoverageManifest
	if err := want.Add(e); err != nil {
		t.Fatal(err)
	}
	requireSameManifest(t, d, run, want)
	m, _ := d.ASMRunCoverage(context.Background(), run)
	if !m.Covered("asm_dns", "www.example.test") || len(m.Entries[0].Attempts) != 1 {
		t.Errorf("read back %+v", m.Entries)
	}
}

// A failed attempt followed by a successful retry: effective failed, observed, both attempts stored and read back in
// order. ok then timeout: effective timeout, observed. failed then ok never upgrades.
func TestASMCoverageRetryIsAuditable(t *testing.T) {
	d, run := coverageTestRun(t, "covretry")
	var want asm.CoverageManifest
	rec := func(e asm.CoverageEntry) {
		t.Helper()
		mustRecord(t, d, run, e)
		if err := want.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	rec(asm.CoverageEntry{Check: "asm_http", Target: "a.example.test", Outcome: asm.CoverageFailed, Detail: "consecutive_5xx", Evidence: "ev-1"})
	rec(asm.CoverageEntry{Check: "asm_http", Target: "a.example.test", Outcome: asm.CoverageOK, Evidence: "ev-2"})
	a := coverageStored(t, d, run, "asm_http", "a.example.test")
	wantAttempts := []asm.CoverageAttempt{
		{Seq: 1, Outcome: asm.CoverageFailed, Detail: "consecutive_5xx", Evidence: "ev-1"},
		{Seq: 2, Outcome: asm.CoverageOK, Evidence: "ev-2"},
	}
	if a.Outcome != asm.CoverageFailed || !a.Observed || !reflect.DeepEqual(a.Attempts, wantAttempts) {
		t.Errorf("failed then ok: stored %+v, want failed, observed, attempts %+v", a, wantAttempts)
	}
	rec(asm.CoverageEntry{Check: "asm_tls", Target: "192.0.2.1", Outcome: asm.CoverageOK})
	rec(asm.CoverageEntry{Check: "asm_tls", Target: "192.0.2.1", Outcome: asm.CoverageTimeout})
	b := coverageStored(t, d, run, "asm_tls", "192.0.2.1")
	if b.Outcome != asm.CoverageTimeout || !b.Observed || len(b.Attempts) != 2 || b.Attempts[0].Outcome != asm.CoverageOK {
		t.Errorf("ok then timeout: stored %+v", b)
	}
	rec(asm.CoverageEntry{Check: "asm_http", Target: "b.example.test", Outcome: asm.CoverageOK})
	rec(asm.CoverageEntry{Check: "asm_http", Target: "b.example.test", Outcome: asm.CoverageFailed})
	if c := coverageStored(t, d, run, "asm_http", "b.example.test"); c.Outcome != asm.CoverageFailed {
		t.Errorf("ok then failed: %s, want failed", c.Outcome)
	}
	requireSameManifest(t, d, run, want)
	m, err := d.ASMRunCoverage(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	if m.Covered("asm_http", "a.example.test") || !m.Observed("asm_http", "a.example.test") {
		t.Error("the read-back manifest lost the effective outcome or the observation")
	}
}

// The stored result equals asm.CoverageManifest.Add for every ordered pair of attempts (outcomes and details): the
// read-back manifest is byte-identical to the in-memory one.
func TestASMCoverageMergeMatchesTheManifest(t *testing.T) {
	d, run := coverageTestRun(t, "covmerge")
	details := []string{"", "x", "y"}
	var want asm.CoverageManifest
	i := 0
	for _, oa := range coverageOutcomes {
		for _, detA := range details {
			for _, ob := range coverageOutcomes {
				for _, detB := range details {
					i++
					target := fmt.Sprintf("h%d.example.test", i)
					for _, e := range []asm.CoverageEntry{
						{Check: "merge", Target: target, Outcome: oa, Detail: detA},
						{Check: "merge", Target: target, Outcome: ob, Detail: detB},
					} {
						mustRecord(t, d, run, e)
						if err := want.Add(e); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
		}
	}
	requireSameManifest(t, d, run, want)
}

// Attempts beyond asm.MaxCoverageAttempts are counted, still decide the effective outcome and observed, and the
// read-back reproduces the manifest exactly.
func TestASMCoverageAttemptCapIsExplicit(t *testing.T) {
	d, run := coverageTestRun(t, "covattcap")
	var want asm.CoverageManifest
	rec := func(e asm.CoverageEntry) {
		t.Helper()
		mustRecord(t, d, run, e)
		if err := want.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < asm.MaxCoverageAttempts; i++ {
		rec(asm.CoverageEntry{Check: "c", Target: "example.test", Outcome: asm.CoverageEmpty, Evidence: fmt.Sprintf("ev-%d", i)})
	}
	rec(asm.CoverageEntry{Check: "c", Target: "example.test", Outcome: asm.CoverageOK, Evidence: "late-ok"})
	rec(asm.CoverageEntry{Check: "c", Target: "example.test", Outcome: asm.CoverageFailed, Evidence: "late-failed"})
	e := coverageStored(t, d, run, "c", "example.test")
	if len(e.Attempts) != asm.MaxCoverageAttempts || e.AttemptsTruncated != 2 || e.Outcome != asm.CoverageFailed || !e.Observed {
		t.Errorf("stored %d attempts, %d truncated, %s, observed %v; want %d, 2, failed, true",
			len(e.Attempts), e.AttemptsTruncated, e.Outcome, e.Observed, asm.MaxCoverageAttempts)
	}
	requireSameManifest(t, d, run, want)
}

// An unknown outcome, a bad check, detail or evidence token and a bad target are refused by RecordASMCoverage, and the
// CHECK constraints refuse the same values, and malformed attempt arrays, on a raw INSERT.
func TestASMCoverageRejectsInvalidEntries(t *testing.T) {
	d, run := coverageTestRun(t, "covinvalid")
	ctx := context.Background()
	for name, e := range map[string]asm.CoverageEntry{
		"unknown outcome":  {Check: "asm_dns", Target: "a.example.test", Outcome: "skipped"},
		"empty outcome":    {Check: "asm_dns", Target: "a.example.test"},
		"upper-case check": {Check: "ASM_DNS", Target: "a.example.test", Outcome: asm.CoverageOK},
		"long detail":      {Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageOK, Detail: strings.Repeat("a", 65)},
		"free-text detail": {Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageOK, Detail: "connection refused"},
		"bad evidence":     {Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageOK, Evidence: "a;b"},
		"bad target":       {Check: "asm_dns", Target: "not a host", Outcome: asm.CoverageOK},
		"with attempts":    {Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageOK, Attempts: []asm.CoverageAttempt{{Seq: 1, Outcome: asm.CoverageOK}}},
	} {
		if err := d.RecordASMCoverage(ctx, run, e); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if n := coverageRows(t, d, run); n != 0 {
		t.Errorf("%d rows after refused entries, want 0", n)
	}
	one := `[{"seq":1,"outcome":"ok"}]`
	raw := `INSERT INTO asm_run_coverage(run_id, check_name, target, outcome, detail, evidence, attempts) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)`
	var seventeen []string
	for i := 1; i <= 17; i++ {
		seventeen = append(seventeen, fmt.Sprintf(`{"seq":%d,"outcome":"failed","evidence":"e%d"}`, i, i))
	}
	for name, args := range map[string][]any{
		"unknown outcome":         {run, "asm_dns", "a.example.test", "skipped", "", "", one},
		"upper-case check":        {run, "ASM_DNS", "a.example.test", "ok", "", "", one},
		"long check":              {run, strings.Repeat("a", 65), "a.example.test", "ok", "", "", one},
		"long detail":             {run, "asm_dns", "a.example.test", "ok", strings.Repeat("a", 65), "", one},
		"free-text detail":        {run, "asm_dns", "a.example.test", "ok", "a b", "", one},
		"bad evidence":            {run, "asm_dns", "a.example.test", "ok", "", "a b", one},
		"long evidence":           {run, "asm_dns", "a.example.test", "ok", "", strings.Repeat("e", 129), one},
		"empty target":            {run, "asm_dns", "", "ok", "", "", one},
		"long target":             {run, "asm_dns", strings.Repeat("a", 256), "ok", "", "", one},
		"no attempt":              {run, "asm_dns", "a.example.test", "ok", "", "", `[]`},
		"attempts not an array":   {run, "asm_dns", "a.example.test", "ok", "", "", `{"seq":1,"outcome":"ok"}`},
		"17 attempts":             {run, "asm_dns", "a.example.test", "failed", "", "", "[" + strings.Join(seventeen, ",") + "]"},
		"unknown attempt outcome": {run, "asm_dns", "a.example.test", "ok", "", "", `[{"seq":1,"outcome":"great"}]`},
		"attempt without outcome": {run, "asm_dns", "a.example.test", "ok", "", "", `[{"seq":1}]`},
		"attempt without seq":     {run, "asm_dns", "a.example.test", "ok", "", "", `[{"outcome":"ok"}]`},
	} {
		_, err := d.Exec(raw, args...)
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "23514" {
			t.Errorf("%s: raw insert gave %v, want a CHECK violation (23514)", name, err)
		}
	}
	if _, err := d.Exec(raw, run, "asm_dns", "a.example.test", "ok", strings.Repeat("A", 64), strings.Repeat("e", 128), one); err != nil {
		t.Errorf("a 64-byte detail token and a 128-byte evidence reference were refused: %v", err)
	}
	var sixteen []string
	for i := 1; i <= 16; i++ {
		sixteen = append(sixteen, fmt.Sprintf(`{"seq":%d,"outcome":"failed","evidence":"e%d"}`, i, i))
	}
	if _, err := d.Exec(raw, run, "asm_dns", "b.example.test", "failed", "", "", "["+strings.Join(sixteen, ",")+"]"); err != nil {
		t.Errorf("16 attempts were refused: %v", err)
	}
}

// Deleting the run deletes its coverage and nothing of another run; a missing run is ErrASMNotFound for both calls.
func TestASMCoverageRunDeleteCascades(t *testing.T) {
	d, run := coverageTestRun(t, "covcascade")
	ctx := context.Background()
	other, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: apiTestSchedule(t, d, "other"), Status: ASMRunRunning})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []int64{run, other.ID} {
		mustRecord(t, d, r, asm.CoverageEntry{Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageEmpty})
		mustRecord(t, d, r, asm.CoverageEntry{Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageFailed})
	}
	if _, err := d.Exec(`DELETE FROM asm_runs WHERE id=$1`, run); err != nil {
		t.Fatal(err)
	}
	if n := coverageRows(t, d, run); n != 0 {
		t.Errorf("%d coverage rows of the deleted run, want 0", n)
	}
	if n := coverageRows(t, d, other.ID); n != 1 {
		t.Errorf("the other run has %d rows, want 1", n)
	}
	if _, err := d.ASMRunCoverage(ctx, run); !errors.Is(err, ErrASMNotFound) {
		t.Errorf("ASMRunCoverage of a deleted run: %v, want ErrASMNotFound", err)
	}
	if err := d.RecordASMCoverage(ctx, run, asm.CoverageEntry{Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageOK}); !errors.Is(err, ErrASMNotFound) {
		t.Errorf("RecordASMCoverage on a deleted run: %v, want ErrASMNotFound", err)
	}
	m, err := d.ASMRunCoverage(ctx, other.ID)
	if err != nil || len(m.Entries) != 1 || len(m.Entries[0].Attempts) != 2 {
		t.Errorf("the other run's manifest: %+v, %v", m.Entries, err)
	}
	empty, err := d.CreateASMRun(ctx, ASMRun{ScheduleID: other.ScheduleID, Status: ASMRunQueued})
	if err != nil {
		t.Fatal(err)
	}
	if m, err := d.ASMRunCoverage(ctx, empty.ID); err != nil || len(m.Entries) != 0 {
		t.Errorf("a run without coverage: %+v, %v; want an empty manifest", m.Entries, err)
	}
}

// coverageBulk inserts n pairs of one ok attempt each.
func coverageBulk(t *testing.T, d *DB, runID int64, n int) {
	t.Helper()
	if _, err := d.Exec(`INSERT INTO asm_run_coverage(run_id, check_name, target, outcome, observed, attempts)
SELECT $1, 'bulk', 'h' || g || '.example.test', 'ok', true, '[{"seq":1,"outcome":"ok"}]'::jsonb FROM generate_series(1, $2) g`, runID, n); err != nil {
		t.Fatal(err)
	}
	// The rows bypass RecordASMCoverage: keep the run's counter equal to its retained attempts, as the store does.
	if _, err := d.Exec(`INSERT INTO asm_run_coverage_totals (run_id, attempts) VALUES ($1, $2)
ON CONFLICT (run_id) DO UPDATE SET attempts = asm_run_coverage_totals.attempts + EXCLUDED.attempts`, runID, n); err != nil {
		t.Fatal(err)
	}
}

// coverageCounter returns the run's stored retained-attempt counter and the sum of its rows' attempt arrays.
func coverageCounter(t *testing.T, d *DB, runID int64) (counter, sum int) {
	t.Helper()
	if err := d.QueryRow(`SELECT COALESCE((SELECT attempts FROM asm_run_coverage_totals WHERE run_id=$1), 0),
  COALESCE((SELECT sum(jsonb_array_length(attempts)) FROM asm_run_coverage WHERE run_id=$1), 0)`, runID).Scan(&counter, &sum); err != nil {
		t.Fatal(err)
	}
	return counter, sum
}

// The bound is decided by the per-run counter alone, not by a scan of the run's rows: with one stored row and the
// counter set to the cap, a new pair is refused and a new attempt of the existing pair is counted as truncated. A
// scan of the rows would have found room for both.
func TestASMCoverageBoundReadsTheCounterNotTheRows(t *testing.T) {
	d, run := coverageTestRun(t, "covcounter")
	ctx := context.Background()
	mustRecord(t, d, run, asm.CoverageEntry{Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageOK})
	if c, s := coverageCounter(t, d, run); c != 1 || s != 1 {
		t.Fatalf("counter %d and sum %d after one attempt, want 1 and 1", c, s)
	}
	if _, err := d.Exec(`UPDATE asm_run_coverage_totals SET attempts=$2 WHERE run_id=$1`, run, asm.MaxCoverageEntries); err != nil {
		t.Fatal(err)
	}
	err := d.RecordASMCoverage(ctx, run, asm.CoverageEntry{Check: "asm_dns", Target: "b.example.test", Outcome: asm.CoverageOK})
	if !errors.Is(err, ErrASMCoverageFull) {
		t.Errorf("a new pair with the counter at the cap: %v, want ErrASMCoverageFull", err)
	}
	mustRecord(t, d, run, asm.CoverageEntry{Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageFailed})
	if e := coverageStored(t, d, run, "asm_dns", "a.example.test"); len(e.Attempts) != 1 || e.AttemptsTruncated != 1 || e.Outcome != asm.CoverageFailed {
		t.Errorf("an attempt of an existing pair with the counter at the cap: %+v, want 1 retained, 1 truncated, failed", e)
	}
	if n := coverageRows(t, d, run); n != 1 {
		t.Errorf("%d rows, want 1", n)
	}
	if c, _ := coverageCounter(t, d, run); c != asm.MaxCoverageEntries {
		t.Errorf("the counter moved to %d on refused and truncated writes, want %d", c, asm.MaxCoverageEntries)
	}
}

// The counter equals the retained attempts of the run after new pairs, retries, replays, truncation at the attempt cap
// and concurrent writers; a write rolled back with WithASMRun leaves it unchanged, and deleting the run deletes it.
func TestASMCoverageCounterMatchesTheRows(t *testing.T) {
	d, run := coverageTestRun(t, "covcountsum")
	ctx := context.Background()
	check := func(when string) {
		t.Helper()
		if c, s := coverageCounter(t, d, run); c != s {
			t.Errorf("%s: counter %d, retained attempts %d", when, c, s)
		}
	}
	e := asm.CoverageEntry{Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageOK}
	mustRecord(t, d, run, e)
	mustRecord(t, d, run, e) // replay
	check("after a replay")
	for i := 0; i < asm.MaxCoverageAttempts+3; i++ {
		mustRecord(t, d, run, asm.CoverageEntry{Check: "asm_http", Target: "b.example.test", Outcome: coverageOutcomes[i%len(coverageOutcomes)], Detail: fmt.Sprintf("d%d", i)})
	}
	if st := coverageStored(t, d, run, "asm_http", "b.example.test"); st.AttemptsTruncated == 0 {
		t.Fatalf("the attempt cap was not reached: %+v", st)
	}
	check("after the attempt cap")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := d.RecordASMCoverage(ctx, run, asm.CoverageEntry{Check: "asm_tls", Target: fmt.Sprintf("c%d.example.test", i%3), Outcome: coverageOutcomes[i%len(coverageOutcomes)]}); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	check("after concurrent writers")
	before, _ := coverageCounter(t, d, run)
	boom := errors.New("boom")
	if err := d.WithASMRun(ctx, run, func(tx *ASMRunTx) error {
		if err := tx.RecordCoverage(asm.CoverageEntry{Check: "asm_dns", Target: "z.example.test", Outcome: asm.CoverageOK}); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("got %v, want boom", err)
	}
	if after, _ := coverageCounter(t, d, run); after != before {
		t.Errorf("a rolled-back write moved the counter from %d to %d", before, after)
	}
	check("after a rollback")
	if _, err := d.Exec(`DELETE FROM asm_runs WHERE id=$1`, run); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM asm_run_coverage_totals WHERE run_id=$1`, run).Scan(&n); err != nil || n != 0 {
		t.Errorf("the counter of a deleted run is still there (%d, %v)", n, err)
	}
}

// A run retains at most asm.MaxCoverageEntries attempts: the next new pair is refused (nothing written), an attempt of
// an existing pair of the full run is merged and counted as truncated, and the full manifest reads back.
func TestASMCoverageCapIsEnforced(t *testing.T) {
	d, run := coverageTestRun(t, "covcap")
	ctx := context.Background()
	coverageBulk(t, d, run, asm.MaxCoverageEntries-1)
	// cap-1 -> one more new pair fits.
	mustRecord(t, d, run, asm.CoverageEntry{Check: "bulk", Target: "last.example.test", Outcome: asm.CoverageOK})
	// cap+1 -> refused.
	err := d.RecordASMCoverage(ctx, run, asm.CoverageEntry{Check: "bulk", Target: "over.example.test", Outcome: asm.CoverageOK})
	if !errors.Is(err, ErrASMCoverageFull) || !errors.Is(err, asm.ErrCoverageFull) {
		t.Errorf("the pair number %d: %v, want ErrASMCoverageFull", asm.MaxCoverageEntries+1, err)
	}
	if n := coverageRows(t, d, run); n != asm.MaxCoverageEntries {
		t.Errorf("%d rows, want %d", n, asm.MaxCoverageEntries)
	}
	mustRecord(t, d, run, asm.CoverageEntry{Check: "bulk", Target: "h1.example.test", Outcome: asm.CoverageFailed})
	e := coverageStored(t, d, run, "bulk", "h1.example.test")
	if e.Outcome != asm.CoverageFailed || len(e.Attempts) != 1 || e.AttemptsTruncated != 1 || !e.Observed {
		t.Errorf("an attempt of an existing pair of a full run: %+v, want failed, 1 retained, 1 truncated, observed", e)
	}
	m, err := d.ASMRunCoverage(ctx, run)
	if err != nil || len(m.Entries) != asm.MaxCoverageEntries {
		t.Errorf("the full manifest: %d entries, %v", len(m.Entries), err)
	}
}

// Two writers of new pairs at cap-1: exactly one succeeds (the per-run lock makes the bound exact).
func TestASMCoverageCapIsExactUnderConcurrency(t *testing.T) {
	d, run := coverageTestRun(t, "covcaprace")
	ctx := context.Background()
	coverageBulk(t, d, run, asm.MaxCoverageEntries-1)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = d.RecordASMCoverage(ctx, run, asm.CoverageEntry{Check: "bulk", Target: fmt.Sprintf("race%d.example.test", i), Outcome: asm.CoverageOK})
		}(i)
	}
	wg.Wait()
	ok, full := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrASMCoverageFull):
			full++
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	if ok != 1 || full != 1 {
		t.Errorf("%d writers succeeded and %d were refused, want 1 and 1", ok, full)
	}
	if n := coverageRows(t, d, run); n != asm.MaxCoverageEntries {
		t.Errorf("%d rows, want %d", n, asm.MaxCoverageEntries)
	}
}

// Concurrent writers of the same pair (ok and failed) end in the worse outcome, every time, with both attempts kept
// and the observation retained.
func TestASMCoverageConcurrentUpsertsEndInTheWorseOutcome(t *testing.T) {
	d, run := coverageTestRun(t, "covconc")
	ctx := context.Background()
	for i := 0; i < 40; i++ {
		target := fmt.Sprintf("c%d.example.test", i)
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for j, o := range []asm.CoverageOutcome{asm.CoverageOK, asm.CoverageFailed} {
			wg.Add(1)
			go func(j int, o asm.CoverageOutcome) {
				defer wg.Done()
				errs[j] = d.RecordASMCoverage(ctx, run, asm.CoverageEntry{Check: "asm_http", Target: target, Outcome: o})
			}(j, o)
		}
		wg.Wait()
		for _, err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		e := coverageStored(t, d, run, "asm_http", target)
		if e.Outcome != asm.CoverageFailed || !e.Observed || len(e.Attempts) != 2 {
			t.Fatalf("round %d: %+v, want failed, observed, 2 attempts", i, e)
		}
	}
	if _, err := d.ASMRunCoverage(ctx, run); err != nil {
		t.Errorf("the manifest after concurrent writes does not validate: %v", err)
	}
}

// Inside WithASMRun the attempt is written by the run's transaction: it commits and rolls back with it.
func TestASMCoverageInsideWithASMRun(t *testing.T) {
	d, run := coverageTestRun(t, "covtx")
	ctx := context.Background()
	if err := d.WithASMRun(ctx, run, func(tx *ASMRunTx) error {
		return tx.RecordCoverage(asm.CoverageEntry{Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageOK})
	}); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	if err := d.WithASMRun(ctx, run, func(tx *ASMRunTx) error {
		if err := tx.RecordCoverage(asm.CoverageEntry{Check: "asm_dns", Target: "b.example.test", Outcome: asm.CoverageOK}); err != nil {
			return err
		}
		if err := tx.RecordCoverage(asm.CoverageEntry{Check: "asm_dns", Target: "a.example.test", Outcome: asm.CoverageFailed}); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("got %v, want boom", err)
	}
	m, err := d.ASMRunCoverage(ctx, run)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Entries) != 1 || m.Entries[0].Target != "a.example.test" || len(m.Entries[0].Attempts) != 1 || m.Entries[0].Outcome != asm.CoverageOK {
		t.Errorf("manifest %+v, want only the committed attempt", m.Entries)
	}
}
