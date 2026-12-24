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

// Conformance tests of the durable unverified candidates (migration 5025, ADR 0022 section 2.4 "C7 bounds and
// non-retained values", #386, owner decision of 2026-12-22). Synthetic data only: example.test, 192.0.2.0/24 and
// 2001:db8::/32.

func asmCandTestDB(t *testing.T, label string) (*DB, int64) {
	t.Helper()
	d := startup(t, dbtest.TempDatabase(t, dbtest.RequireServer(t), label).DSN)
	return d, apiTestSchedule(t, d, label)
}

// asmCandTestRun creates a run of the schedule with the status (complete runs have the complete flag).
func asmCandTestRun(t *testing.T, d *DB, sid int64, status string) int64 {
	t.Helper()
	r, err := d.CreateASMRun(context.Background(), ASMRun{ScheduleID: sid, Status: status, Complete: status == ASMRunComplete})
	if err != nil {
		t.Fatal(err)
	}
	return r.ID
}

func asmCandTestInputs(prefix string, n int, at time.Time) []ASMCandidateInput {
	out := make([]ASMCandidateInput, 0, n)
	for i := range n {
		out = append(out, ASMCandidateInput{Host: fmt.Sprintf("%s%d.example.test", prefix, i),
			IPs: []string{fmt.Sprintf("192.0.2.%d", 128+i), "2001:db8:2::1"}, ObservedAt: at})
	}
	return out
}

// asmCandRecord writes rec for runID with the limits, in the run's transaction, as asmFinalize does. A run created
// ended stands for one whose finalize recorded the candidates before it ended it (asmWhileRunning, #386).
func asmCandRecord(t *testing.T, d *DB, runID int64, rec ASMCandidateRecord, lim ASMCandidateLimits) (ASMCandidateReport, error) {
	t.Helper()
	var rep ASMCandidateReport
	var err error
	asmWhileRunning(t, d, runID, func() {
		err = d.WithASMRun(context.Background(), runID, func(tx *ASMRunTx) error {
			var err error
			rep, err = tx.RecordCandidates(rec, lim)
			return err
		})
	})
	return rep, err
}

func asmCandCount(t *testing.T, d *DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := d.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// asmCandVerified is the row count of every verified table and of the coverage manifest: what a candidate write must
// never change.
func asmCandVerified(t *testing.T, d *DB) string {
	t.Helper()
	var parts []string
	for _, tbl := range append(slices.Clone(assetInventoryTables), "asm_run_coverage", "asm_run_coverage_totals", "asm_discovery_work") {
		parts = append(parts, fmt.Sprintf("%s=%d", tbl, asmCandCount(t, d, `SELECT count(*) FROM `+tbl)))
	}
	return strings.Join(parts, " ")
}

// The owner's numbers are the defaults, and they are fixed counts.
func TestASMCandidateDefaultLimitsAreTheOwnerValues(t *testing.T) {
	if DefaultASMCandidateLimits != (ASMCandidateLimits{PerRun: 2000, Observations: 20000, Assets: 20000}) {
		t.Errorf("default limits %+v", DefaultASMCandidateLimits)
	}
}

// A candidate is unverified metadata in its own tables: ownership unverified and basis inferred by CHECK, a closed set
// of columns with no banner, issuer, certificate text, secret or digest of one; no verified row, coverage row or work
// item is written; the read side returns it with the run's notice.
func TestASMCandidatesAreUnverifiedMetadataOnly(t *testing.T) {
	d, sid := asmCandTestDB(t, "candmeta")
	ctx := context.Background()
	run := asmCandTestRun(t, d, sid, ASMRunRunning)
	before := asmCandVerified(t, d)
	in := asmCandTestInputs("c", 3, asmT0)
	in[0].ThirdParty = true
	in[1].ExternalHosting = true
	rep, err := asmCandRecord(t, d, run, ASMCandidateRecord{Source: "asm_record_asset", Candidates: in, Offered: 3}, DefaultASMCandidateLimits)
	if err != nil || rep.Recorded != 3 {
		t.Fatalf("record: %+v %v", rep, err)
	}
	if got := asmCandVerified(t, d); got != before {
		t.Errorf("a candidate write changed verified or coverage rows: %s -> %s", before, got)
	}
	for _, tbl := range []string{"asm_candidate_assets", "asm_candidate_observations"} {
		if n := asmCandCount(t, d, `SELECT count(*) FROM `+tbl+` WHERE ownership <> 'unverified' OR basis <> 'inferred'`); n != 0 {
			t.Errorf("%s: %d rows that are not unverified and inferred", tbl, n)
		}
	}
	// The columns are a closed set: no column can hold a banner, an issuer, a certificate, a secret or a digest.
	cols := map[string][]string{}
	rows, err := d.Query(`SELECT table_name, column_name FROM information_schema.columns
WHERE table_name IN ('asm_candidate_assets', 'asm_candidate_observations', 'asm_candidate_runs') ORDER BY table_name, column_name`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var tbl, col string
		if err := rows.Scan(&tbl, &col); err != nil {
			t.Fatal(err)
		}
		cols[tbl] = append(cols[tbl], col)
	}
	rows.Close()
	want := map[string][]string{
		"asm_candidate_assets":       {"asset_key", "basis", "first_seen", "host", "last_seen", "ownership", "schedule_id"},
		"asm_candidate_observations": {"addrs", "asset_key", "basis", "external_hosting", "observed_at", "ownership", "run_id", "schedule_id", "source", "third_party"},
		"asm_candidate_runs":         {"offered", "recorded", "recorded_at", "refused", "run_id", "schedule_id", "truncated", "unstorable"},
	}
	for tbl, w := range want {
		if !slices.Equal(cols[tbl], w) {
			t.Errorf("%s columns %v, want exactly %v", tbl, cols[tbl], w)
		}
	}
	for name, q := range map[string]string{
		"an owned candidate":      `UPDATE asm_candidate_assets SET ownership = 'owned' WHERE schedule_id = $1`,
		"an observed candidate":   `UPDATE asm_candidate_observations SET basis = 'observed' WHERE schedule_id = $1`,
		"a non-array addrs":       `UPDATE asm_candidate_observations SET addrs = '{"banner":"SSH-2.0-x"}'::jsonb WHERE schedule_id = $1`,
		"a notice over its offer": `UPDATE asm_candidate_runs SET recorded = offered + 1 WHERE schedule_id = $1`,
	} {
		if _, err := d.ExecContext(ctx, q, sid); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}

	got, notice, err := d.ListASMRunCandidates(ctx, sid, run)
	if err != nil || len(got) != 3 || notice == nil || !notice.Complete() || notice.Recorded != 3 {
		t.Fatalf("read: %+v %+v %v", got, notice, err)
	}
	for i, c := range got {
		if c.Host != fmt.Sprintf("c%d.example.test", i) || !slices.Equal(c.IPs, in[i].IPs) || c.ThirdParty != in[i].ThirdParty ||
			c.ExternalHosting != in[i].ExternalHosting || c.Source != "asm_record_asset" || !c.ObservedAt.Equal(asmT0) || !c.AssetFirstSeen.Equal(asmT0) {
			t.Errorf("candidate %d: %+v", i, c)
		}
	}
	// Another schedule's run reads nothing.
	other := apiTestSchedule(t, d, "candmeta-other")
	if got, notice, err := d.ListASMRunCandidates(ctx, other, run); err != nil || len(got) != 0 || notice != nil {
		t.Errorf("another schedule reads %+v %+v %v", got, notice, err)
	}
}

// The write is atomic: an input over the per-run cap, an invalid candidate among valid ones, or a cancellation writes
// nothing, notice included. Invalid limits are refused.
func TestASMCandidatesWriteIsAtomic(t *testing.T) {
	d, sid := asmCandTestDB(t, "candatomic")
	run := asmCandTestRun(t, d, sid, ASMRunRunning)
	lim := ASMCandidateLimits{PerRun: 3, Observations: 6, Assets: 6}
	nothing := func(label string) {
		t.Helper()
		for _, tbl := range []string{"asm_candidate_assets", "asm_candidate_observations", "asm_candidate_runs"} {
			if n := asmCandCount(t, d, `SELECT count(*) FROM `+tbl); n != 0 {
				t.Errorf("%s: %d rows in %s, want none", label, n, tbl)
			}
		}
	}
	if _, err := asmCandRecord(t, d, run, ASMCandidateRecord{Source: "asm_record_asset", Candidates: asmCandTestInputs("c", 4, asmT0), Offered: 4}, lim); err == nil {
		t.Error("four candidates under a per-run cap of three were accepted")
	}
	nothing("over the cap")
	for name, bad := range map[string]ASMCandidateInput{
		"a host without a key":      {Host: "", ObservedAt: asmT0},
		"an IP literal with a zone": {Host: "z.example.test", IPs: []string{"fe80::1%eth0"}, ObservedAt: asmT0},
		"not an address":            {Host: "n.example.test", IPs: []string{"SSH-2.0-OpenSSH"}, ObservedAt: asmT0},
		"no time":                   {Host: "t.example.test"},
		"too many addresses":        {Host: "m.example.test", IPs: slices.Repeat([]string{"192.0.2.1"}, 65), ObservedAt: asmT0},
	} {
		in := append(asmCandTestInputs("c", 2, asmT0), bad)
		if _, err := asmCandRecord(t, d, run, ASMCandidateRecord{Source: "asm_record_asset", Candidates: in, Offered: 3}, lim); !errors.Is(err, ErrASMObservationInvalid) {
			t.Errorf("%s: %v, want ErrASMObservationInvalid", name, err)
		}
		nothing(name)
	}
	if _, err := asmCandRecord(t, d, run, ASMCandidateRecord{Source: "Not A Source", Candidates: asmCandTestInputs("c", 1, asmT0), Offered: 1}, lim); !errors.Is(err, ErrASMObservationInvalid) {
		t.Errorf("a bad source: %v", err)
	}
	for name, l := range map[string]ASMCandidateLimits{
		"zero":                               {},
		"observations below two runs":        {PerRun: 3, Observations: 5, Assets: 6},
		"assets below two runs":              {PerRun: 3, Observations: 6, Assets: 5},
		"a per-run cap over the owner value": {PerRun: 2001, Observations: 20000, Assets: 20000},
	} {
		if _, err := asmCandRecord(t, d, run, ASMCandidateRecord{Source: "asm_record_asset", Candidates: asmCandTestInputs("c", 1, asmT0), Offered: 1}, l); err == nil {
			t.Errorf("limits %s were accepted", name)
		}
	}
	nothing("invalid limits")

	// Cancellation inside the run's transaction rolls the candidates back with it.
	ctx, cancel := context.WithCancel(context.Background())
	err := d.WithASMRun(ctx, run, func(tx *ASMRunTx) error {
		cancel()
		_, err := tx.RecordCandidates(ASMCandidateRecord{Source: "asm_record_asset", Candidates: asmCandTestInputs("c", 3, asmT0), Offered: 3}, lim)
		return err
	})
	if err == nil {
		t.Error("a cancelled write succeeded")
	}
	nothing("cancelled")
}

// The notice is explicit for every outcome: complete, truncated, unstorable and refused, and a run without a record has
// none (unknown candidates).
func TestASMCandidatesNoticeIsExplicit(t *testing.T) {
	d, sid := asmCandTestDB(t, "candnotice")
	ctx := context.Background()
	for _, c := range []struct {
		name     string
		rec      ASMCandidateRecord
		complete bool
	}{
		{"complete", ASMCandidateRecord{Candidates: asmCandTestInputs("a", 2, asmT0), Offered: 2}, true},
		{"truncated", ASMCandidateRecord{Candidates: asmCandTestInputs("b", 2, asmT0), Offered: 5, Truncated: 3}, false},
		{"unstorable", ASMCandidateRecord{Candidates: asmCandTestInputs("c", 2, asmT0), Offered: 3, Unstorable: 1}, false},
		{"refused", ASMCandidateRecord{Offered: 4, Truncated: 4, Refused: true}, false},
		{"nothing offered", ASMCandidateRecord{}, true},
	} {
		run := asmCandTestRun(t, d, sid, ASMRunRunning)
		c.rec.Source = "asm_record_asset"
		if _, err := asmCandRecord(t, d, run, c.rec, DefaultASMCandidateLimits); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got, n, err := d.ListASMRunCandidates(ctx, sid, run)
		if err != nil || n == nil {
			t.Fatalf("%s: notice %+v %v", c.name, n, err)
		}
		if n.Offered != c.rec.Offered || n.Recorded != len(c.rec.Candidates) || n.Truncated != c.rec.Truncated ||
			n.Unstorable != c.rec.Unstorable || n.Refused != c.rec.Refused || n.Complete() != c.complete || len(got) != len(c.rec.Candidates) {
			t.Errorf("%s: notice %+v, %d candidates", c.name, n, len(got))
		}
	}
	// Inconsistent counts are refused (the notice states what happened, it cannot be made up).
	run := asmCandTestRun(t, d, sid, ASMRunRunning)
	for name, rec := range map[string]ASMCandidateRecord{
		"recorded over offered": {Candidates: asmCandTestInputs("x", 2, asmT0), Offered: 1},
		"refused with records":  {Candidates: asmCandTestInputs("x", 1, asmT0), Offered: 1, Refused: true},
		"negative":              {Offered: 1, Truncated: -1},
	} {
		rec.Source = "asm_record_asset"
		if _, err := asmCandRecord(t, d, run, rec, DefaultASMCandidateLimits); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if got, n, err := d.ListASMRunCandidates(ctx, sid, asmCandTestRun(t, d, sid, ASMRunRunning)); err != nil || n != nil || len(got) != 0 {
		t.Errorf("a run without a record: %+v %+v %v, want no notice", got, n, err)
	}
}

// Pruning keeps the per-schedule bounds: the oldest candidate observations go first, never those of the run being
// written or of the newest complete run (the baseline); then the candidate assets no observation links, least recently
// seen first. Verified rows, of the same runs included, are never touched.
func TestASMCandidatesPruneOldestUnlinkedHistoryNeverVerified(t *testing.T) {
	d, sid := asmCandTestDB(t, "candprune")
	ctx := context.Background()
	lim := ASMCandidateLimits{PerRun: 3, Observations: 6, Assets: 7}
	key := func(h string) string {
		k, err := asm.AssetKey(sid, h)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	write := func(run int64, prefix string, at time.Time) ASMCandidateReport {
		t.Helper()
		rep, err := asmCandRecord(t, d, run, ASMCandidateRecord{Source: "asm_record_asset", Candidates: asmCandTestInputs(prefix, 3, at), Offered: 3}, lim)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	hosts := func(q string) []string {
		t.Helper()
		rows, err := d.Query(q, sid)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var h string
			if err := rows.Scan(&h); err != nil {
				t.Fatal(err)
			}
			out = append(out, h)
		}
		return out
	}
	obsHosts := func() []string {
		return hosts(`SELECT a.host FROM asm_candidate_observations o JOIN asm_candidate_assets a USING (schedule_id, asset_key) WHERE o.schedule_id = $1 ORDER BY a.host`)
	}
	assetHosts := func() []string {
		return hosts(`SELECT host FROM asm_candidate_assets WHERE schedule_id = $1 ORDER BY host`)
	}

	r1 := asmCandTestRun(t, d, sid, ASMRunComplete)
	// A verified observation of the oldest run: pruning its candidates must leave it.
	asmWhileRunning(t, d, r1, func() {
		if _, err := d.RecordASMObservation(ctx, asmTestObservation(sid, r1, "www.example.test", asmT0)); err != nil {
			t.Fatal(err)
		}
	})
	verified := asmCandVerified(t, d)
	write(r1, "a", asmT0)
	r2 := asmCandTestRun(t, d, sid, ASMRunComplete)
	write(r2, "b", asmT0.Add(time.Hour))
	r3 := asmCandTestRun(t, d, sid, ASMRunPartial)
	rep := write(r3, "c", asmT0.Add(2*time.Hour))
	// 9 observations over a bound of 6: r1's go (r3 is being written, r2 is the newest complete run). Of the 9 assets,
	// a0..a2 are unlinked now: the two with the smallest keys among the least recently seen go (bound 7).
	if rep.PrunedObservations != 3 || rep.PrunedAssets != 2 {
		t.Errorf("after r3: pruned %+v, want 3 observations and 2 assets", rep)
	}
	if got := obsHosts(); !slices.Equal(got, []string{"b0.example.test", "b1.example.test", "b2.example.test", "c0.example.test", "c1.example.test", "c2.example.test"}) {
		t.Errorf("observations after r3: %v", got)
	}
	as := []string{"a0.example.test", "a1.example.test", "a2.example.test"}
	slices.SortFunc(as, func(x, y string) int { return strings.Compare(key(x), key(y)) })
	keptA := as[2]
	if got := assetHosts(); len(got) != 7 || !slices.Contains(got, keptA) {
		t.Errorf("assets after r3: %v, want 7 with %s kept", got, keptA)
	}

	r4 := asmCandTestRun(t, d, sid, ASMRunRunning)
	rep = write(r4, "d", asmT0.Add(3*time.Hour))
	// r3 is the oldest unprotected run now (r2 stays: the newest complete run); then the unlinked assets: keptA (oldest)
	// and two of c0..c2 by key.
	if rep.PrunedObservations != 3 || rep.PrunedAssets != 3 {
		t.Errorf("after r4: pruned %+v, want 3 observations and 3 assets", rep)
	}
	if got := obsHosts(); !slices.Equal(got, []string{"b0.example.test", "b1.example.test", "b2.example.test", "d0.example.test", "d1.example.test", "d2.example.test"}) {
		t.Errorf("observations after r4: %v", got)
	}
	cs := []string{"c0.example.test", "c1.example.test", "c2.example.test"}
	slices.SortFunc(cs, func(x, y string) int { return strings.Compare(key(x), key(y)) })
	want := []string{"b0.example.test", "b1.example.test", "b2.example.test", cs[2], "d0.example.test", "d1.example.test", "d2.example.test"}
	slices.Sort(want)
	if got := assetHosts(); !slices.Equal(got, want) {
		t.Errorf("assets after r4: %v, want %v", got, want)
	}
	if got := asmCandVerified(t, d); got != verified {
		t.Errorf("pruning changed verified rows: %s -> %s", verified, got)
	}
	if n := asmCandCount(t, d, `SELECT count(*) FROM asm_candidate_runs WHERE schedule_id = $1`, sid); n != 4 {
		t.Errorf("%d notices, want 4: pruning deletes candidate history, never the record of what a run did", n)
	}

	// Within the bounds nothing is pruned, and the default bounds are not derived from retention_runs.
	other := apiTestSchedule(t, d, "candprune-other")
	if _, err := d.ExecContext(ctx, `UPDATE asm_schedules SET retention_runs = 1000 WHERE id = $1`, other); err != nil {
		t.Fatal(err)
	}
	o1 := asmCandTestRun(t, d, other, ASMRunRunning)
	if rep, err := asmCandRecord(t, d, o1, ASMCandidateRecord{Source: "asm_record_asset", Candidates: asmCandTestInputs("e", 3, asmT0), Offered: 3}, DefaultASMCandidateLimits); err != nil || rep.PrunedObservations != 0 || rep.PrunedAssets != 0 {
		t.Errorf("within the bounds: %+v %v", rep, err)
	}
}

// Pruning order and protection: with two unprotected runs of different ages, the older one's observations go first;
// and the observations of the run being written are kept even when they are older than an unprotected run's.
func TestASMCandidatesPruneOrderAndCurrentRunProtection(t *testing.T) {
	d, sid := asmCandTestDB(t, "candprune2")
	lim := ASMCandidateLimits{PerRun: 3, Observations: 6, Assets: 12}
	write := func(sid, run int64, prefix string, at time.Time) {
		t.Helper()
		if _, err := asmCandRecord(t, d, run, ASMCandidateRecord{Source: "asm_record_asset", Candidates: asmCandTestInputs(prefix, 3, at), Offered: 3}, lim); err != nil {
			t.Fatal(err)
		}
	}
	runsOf := func(sid int64) []int64 {
		t.Helper()
		rows, err := d.Query(`SELECT DISTINCT run_id FROM asm_candidate_observations WHERE schedule_id = $1 ORDER BY run_id`, sid)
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

	// No complete run: only the run being written is protected. r1 (older) and r2 (newer) are unprotected; writing r3
	// prunes r1's observations, not r2's.
	r1 := asmCandTestRun(t, d, sid, ASMRunPartial)
	write(sid, r1, "a", asmT0)
	r2 := asmCandTestRun(t, d, sid, ASMRunPartial)
	write(sid, r2, "b", asmT0.Add(time.Hour))
	r3 := asmCandTestRun(t, d, sid, ASMRunRunning)
	write(sid, r3, "c", asmT0.Add(2*time.Hour))
	if got := runsOf(sid); !slices.Equal(got, []int64{r2, r3}) {
		t.Errorf("runs with observations %v, want %v: the oldest unprotected run goes first", got, []int64{r2, r3})
	}

	// The run being written holds the oldest observations: they stay, the unprotected newer ones go.
	other := apiTestSchedule(t, d, "candprune2-other")
	o1 := asmCandTestRun(t, d, other, ASMRunPartial)
	write(other, o1, "d", asmT0.Add(5*time.Hour))
	o2 := asmCandTestRun(t, d, other, ASMRunPartial)
	write(other, o2, "e", asmT0.Add(6*time.Hour))
	cur := asmCandTestRun(t, d, other, ASMRunRunning)
	write(other, cur, "f", asmT0)
	if got := runsOf(other); !slices.Equal(got, []int64{o2, cur}) {
		t.Errorf("runs with observations %v, want %v: the run being written is never pruned", got, []int64{o2, cur})
	}
}

// Deleting a run removes its candidate observations and notice; the candidate assets (history) stay until pruned.
func TestASMCandidatesRunDeleteCascades(t *testing.T) {
	d, sid := asmCandTestDB(t, "candcascade")
	run := asmCandTestRun(t, d, sid, ASMRunComplete)
	if _, err := asmCandRecord(t, d, run, ASMCandidateRecord{Source: "asm_record_asset", Candidates: asmCandTestInputs("c", 2, asmT0), Offered: 2}, DefaultASMCandidateLimits); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM asm_runs WHERE id = $1`, run); err != nil {
		t.Fatal(err)
	}
	if n := asmCandCount(t, d, `SELECT count(*) FROM asm_candidate_observations`) + asmCandCount(t, d, `SELECT count(*) FROM asm_candidate_runs`); n != 0 {
		t.Errorf("%d observation and notice rows of a deleted run", n)
	}
	if n := asmCandCount(t, d, `SELECT count(*) FROM asm_candidate_assets WHERE schedule_id = $1`, sid); n != 2 {
		t.Errorf("%d candidate assets after the run delete, want 2", n)
	}
}
