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

func asmListedRecord(t *testing.T, d *DB, runID int64, in []ASMListedInput) (int, error) {
	t.Helper()
	var n int
	err := d.WithASMRun(context.Background(), runID, func(tx *ASMRunTx) error {
		var err error
		n, err = tx.RecordListed("asm_record_asset", in)
		return err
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
