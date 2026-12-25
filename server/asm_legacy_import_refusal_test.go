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
