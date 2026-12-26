package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
)

// The startup pass refuses a schedule with a truncated legacy assets.json (owner decision of 2026-12-25 on #386,
// option B): the refusal is logged with the schedule, the run and the reason, the schedule gets no marker and no row and
// stays pending, its runs and artifacts are unchanged, and the other schedules of the pass are imported. The next start
// refuses it again; once the artifact is replaced it is imported.
func TestASMLegacyImportStartupPassRefusesATruncatedArtifact(t *testing.T) {
	f := newASMFixture(t, "")
	ctx := context.Background()
	pg := f.s.m.pg
	started := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	seen := started.Add(time.Minute)
	www := []asm.Asset{{Host: "www.example.test", IPs: []string{"192.0.2.1"}, Ownership: asm.OwnershipOwned, FirstSeen: seen, LastSeen: seen}}
	legacyServerRun(t, f.s, f.sched.ID, started, www, nil)

	bad, err := pg.CreateASMSchedule(ctx, db.ASMScheduleInput{Name: f.sched.Name + "-trunc", Cron: "0 2 * * 1", Timezone: "UTC", WindowStart: "01:00",
		WindowEnd: "05:00", Scope: json.RawMessage(asmTestScope), Limits: json.RawMessage(`{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)"}`)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE id=$1`, bad.ID) })
	legacyServerRun(t, f.s, bad.ID, started, www, nil)
	doc, err := asm.MarshalAssets(www)
	if err != nil {
		t.Fatal(err)
	}
	cut := legacyServerRun(t, f.s, bad.ID, started.Add(7*24*time.Hour), nil, doc[:len(doc)-3])
	if _, err := pg.Exec(`UPDATE asm_run_artifacts SET truncated = true WHERE run_id = $1`, cut.ID); err != nil {
		t.Fatal(err)
	}
	history := func() string {
		t.Helper()
		var s string
		if err := pg.QueryRow(`SELECT string_agg(concat_ws(',', r.id, r.status, r.complete, a.sha256, a.size, a.truncated, a.created_at), ';' ORDER BY r.id)
FROM asm_runs r LEFT JOIN asm_run_artifacts a ON a.run_id = r.id WHERE r.schedule_id = $1`, bad.ID).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	rows := func(sid int64) int {
		t.Helper()
		var n int
		if err := pg.QueryRow(`SELECT (SELECT count(*) FROM asm_observations WHERE schedule_id = $1) + (SELECT count(*) FROM asm_assets WHERE schedule_id = $1)
  + (SELECT count(*) FROM asm_legacy_imports WHERE schedule_id = $1) + (SELECT count(*) FROM asm_legacy_import_runs WHERE schedule_id = $1)`, sid).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := history()

	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	res := f.s.asmImportLegacySchedules(ctx, db.DefaultASMLegacyImportLimits, []int64{bad.ID, f.sched.ID})
	again := f.s.asmImportLegacySchedules(ctx, db.DefaultASMLegacyImportLimits, []int64{bad.ID})
	log.SetOutput(prev)

	if len(res.Imported) != 1 || res.Imported[0].ScheduleID != f.sched.ID || res.Imported[0].Counts.RunsImported != 1 || len(res.Failed) != 1 {
		t.Fatalf("pass result %+v, want the unrelated schedule imported and the truncated one failed", res)
	}
	for i, err := range []error{res.Failed[bad.ID], again.Failed[bad.ID]} {
		if !errors.Is(err, db.ErrASMLegacyImportRefused) || !errors.Is(err, db.ErrASMLegacyArtifactTruncated) {
			t.Errorf("pass %d: %v, want the truncation refusal", i+1, err)
		}
	}
	line := "schedule=" + strconv.FormatInt(bad.ID, 10) + " refused"
	reason := "run " + strconv.FormatInt(cut.ID, 10) + ": asm legacy import refused: reason=artifact_truncated"
	if got := logs.String(); strings.Count(got, line) != 2 || strings.Count(got, reason) != 2 {
		t.Errorf("the refusal is not logged with its run and reason on each pass:\n%s", got)
	}
	if n := rows(bad.ID); n != 0 {
		t.Errorf("the refused schedule has %d rows", n)
	}
	if got := history(); got != before {
		t.Errorf("the refused schedule's runs or artifacts changed:\n%s\n---\n%s", before, got)
	}
	pending, err := pg.ASMLegacyImportPending(ctx)
	if err != nil || !slices.Contains(pending, bad.ID) || slices.Contains(pending, f.sched.ID) {
		t.Errorf("pending %v (%v), want the refused schedule only", pending, err)
	}

	if _, err := pg.PutASMRunArtifact(ctx, cut.ID, "assets.json", doc); err != nil {
		t.Fatal(err)
	}
	retry := f.s.asmImportLegacySchedules(ctx, db.DefaultASMLegacyImportLimits, []int64{bad.ID})
	if len(retry.Failed) != 0 || len(retry.Imported) != 1 || retry.Imported[0].Counts.RunsImported != 2 {
		t.Fatalf("the pass after the artifact was replaced: %+v", retry)
	}
}

// asmTestInventoryLockClass is db's asmInventoryLockClass ("ASMI"), the class of the schedule's inventory lock.
const asmTestInventoryLockClass = 0x41534d49

// Owner decision B of the #675 round: refused schedules do not starve the others. A pass over many refused schedules
// (before the valid one, in id order), each with its inventory lock held by a live write, refuses every one of them
// from the preflight without waiting for the lock and without writing, logs what the retention keeps for each, and
// imports the valid schedule well within its budget.
func TestASMLegacyImportRefusedSchedulesDoNotStarveOthers(t *testing.T) {
	f := newASMFixture(t, "")
	pg := f.s.m.pg
	started := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	seen := started.Add(time.Minute)
	www := []asm.Asset{{Host: "www.example.test", IPs: []string{"192.0.2.1"}, Ownership: asm.OwnershipOwned, FirstSeen: seen, LastSeen: seen}}
	doc, err := asm.MarshalAssets(www)
	if err != nil {
		t.Fatal(err)
	}
	var refused []int64
	for i := range 12 {
		sc, err := pg.CreateASMSchedule(context.Background(), db.ASMScheduleInput{Name: f.sched.Name + "-starve" + strconv.Itoa(i), Cron: "0 2 * * 1", Timezone: "UTC",
			WindowStart: "01:00", WindowEnd: "05:00", Scope: json.RawMessage(asmTestScope), Limits: json.RawMessage(`{"user_agent":"ASM-agent/1.0 (+mailto:soc@asm-t.example)"}`)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asm_schedules WHERE id=$1`, sc.ID) })
		legacyServerRun(t, f.s, sc.ID, started, www, nil)
		cut := legacyServerRun(t, f.s, sc.ID, started.Add(7*24*time.Hour), nil, doc[:len(doc)-3])
		if _, err := pg.Exec(`UPDATE asm_run_artifacts SET truncated = true WHERE run_id = $1`, cut.ID); err != nil {
			t.Fatal(err)
		}
		conn, err := pg.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_lock($1, $2)`, int32(asmTestInventoryLockClass), int32(sc.ID)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		refused = append(refused, sc.ID)
	}
	legacyServerRun(t, f.s, f.sched.ID, started, www, nil)
	pending := append(slices.Clone(refused), f.sched.ID)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	begin := time.Now()
	res := f.s.asmImportLegacySchedules(ctx, db.DefaultASMLegacyImportLimits, pending)
	took := time.Since(begin)
	log.SetOutput(prev)

	if len(res.Imported) != 1 || res.Imported[0].ScheduleID != f.sched.ID {
		t.Fatalf("the valid schedule after %d refused ones was not imported (%s): %+v", len(refused), took, res)
	}
	for _, id := range refused {
		if err := res.Failed[id]; !errors.Is(err, db.ErrASMLegacyArtifactTruncated) {
			t.Errorf("schedule %d: %v, want the truncation refusal", id, err)
		}
	}
	if took > 20*time.Second {
		t.Errorf("the pass took %s", took)
	}
	if got := strings.Count(logs.String(), "retention keeps the legacy artifacts it reads (2 assets.json"); got != len(refused) {
		t.Errorf("%d refusal lines report the retention's protection, want %d:\n%s", got, len(refused), logs.String())
	}
	if got := strings.Count(logs.String(), "refused, nothing imported, still pending (not imported)"); got != len(refused) {
		t.Errorf("%d refusal lines say the schedule is pending, want %d", got, len(refused))
	}
	now, err := pg.ASMLegacyImportPending(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range refused {
		if !slices.Contains(now, id) {
			t.Errorf("refused schedule %d is not pending", id)
		}
	}
	if slices.Contains(now, f.sched.ID) {
		t.Error("the imported schedule is still pending")
	}
}
