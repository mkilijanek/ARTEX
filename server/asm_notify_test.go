package server

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/notify"
)

// asmNotifyFixture is a run fixture with an isolated notification queue and two webhook channels: one that opted in to
// the run summary (optional min severity) and one that did not.
type asmNotifyFixture struct {
	*asmFixture
	in, out      *fakeWebhook
	inID, outID  int64
	cleanupAbove int64
}

func newASMNotifyFixture(t *testing.T, minSeverity string) *asmNotifyFixture {
	t.Helper()
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	f := newRunFixture(t, nil)
	pg := f.s.m.pg
	n := &asmNotifyFixture{asmFixture: f, in: newFakeWebhook(t), out: newFakeWebhook(t)}
	if err := pg.QueryRow(`SELECT COALESCE(max(id),0) FROM notification_events`).Scan(&n.cleanupAbove); err != nil {
		t.Fatal(err)
	}
	// The fan-out is global: events that exist already must not reach these channels.
	if _, err := pg.Exec(`UPDATE notification_events SET fanned_out = true WHERE NOT fanned_out`); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetBool(settingNotifyEnabled, true); err != nil {
		t.Fatal(err)
	}
	save := func(name string, hook *fakeWebhook, filter map[string]any) int64 {
		cfg, _ := json.Marshal(map[string]any{"webhook": hook.URL})
		fl, _ := json.Marshal(filter)
		id, err := pg.SaveNotificationChannel(context.Background(), &db.NotificationChannel{Name: name, Kind: notify.KindDingTalk, Config: cfg, Filter: fl})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteNotificationChannel(context.Background(), id) })
		return id
	}
	n.inID = save("asm opted in", n.in, map[string]any{"on_asm_run": true, "min_severity": minSeverity})
	n.outID = save("asm not opted in", n.out, map[string]any{})
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM notification_events WHERE id > $1`, n.cleanupAbove)
	})
	return n
}

func (n *asmNotifyFixture) events(run *db.ASMRun) []notify.Snapshot {
	n.t.Helper()
	rows, err := n.s.m.pg.Query(`SELECT snapshot FROM notification_events WHERE kind=$1 AND finding_id=0
		AND (snapshot->'asm_run'->>'run_id')::bigint=$2 ORDER BY id`, notify.EventASMRunCompleted, run.ID)
	if err != nil {
		n.t.Fatal(err)
	}
	defer rows.Close()
	var out []notify.Snapshot
	for rows.Next() {
		var raw []byte
		var s notify.Snapshot
		if err := rows.Scan(&raw); err != nil || json.Unmarshal(raw, &s) != nil {
			n.t.Fatalf("snapshot: %v", err)
		}
		out = append(out, s)
	}
	return out
}

// deliver fans out and delivers to both channels, and returns once nothing is left in flight.
//
// The fixture's server is live, so its own background Notifier (server.New, one tick every notifyTick) runs on the same
// database and may fan out and claim these deliveries first (#719). A claimed row is leased, so this round's
// stepRealtime skips it and the message arrives once that dispatcher's send returns. A single round therefore does not
// mean every message was sent: wait for the real condition, every event fanned out and no delivery of either channel
// pending or claimed, before the test counts what the receivers got. The wait is on the database, not on the receiver's
// count, so a duplicate send still shows up as an extra message.
func (n *asmNotifyFixture) deliver() {
	n.t.Helper()
	ctx := context.Background()
	pg := n.s.m.pg
	nt := newNotifier(n.s)
	for deadline := time.Now().Add(10 * time.Second); ; {
		if _, _, err := pg.FanOutPendingEvents(ctx, 500); err != nil {
			n.t.Fatal(err)
		}
		for _, id := range []int64{n.inID, n.outID} {
			ch, err := pg.NotificationChannelByID(ctx, id)
			if err != nil {
				n.t.Fatal(err)
			}
			nt.stepRealtime(ctx, ch, 50, "https://artex.example")
		}
		var unfanned int
		var open string
		if err := pg.QueryRow(`SELECT (SELECT count(*) FROM notification_events WHERE id > $1 AND NOT fanned_out),
			(SELECT COALESCE(string_agg(id || ':' || state, ','), '') FROM notification_deliveries
			  WHERE channel_id IN ($2, $3) AND state IN ($4, $5))`,
			n.cleanupAbove, n.inID, n.outID, db.NotifyStatePending, db.NotifyStateSending).Scan(&unfanned, &open); err != nil {
			n.t.Fatal(err)
		}
		if unfanned == 0 && open == "" {
			return
		}
		if time.Now().After(deadline) {
			n.t.Fatalf("delivery did not settle: %d events not fanned out, deliveries in flight [%s]", unfanned, open)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestASMRunNotifiesOnceWithTheSummary(t *testing.T) {
	n := newASMNotifyFixture(t, "")
	pg := n.s.m.pg
	n.drive(n.finishing())
	run := n.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunComplete {
		t.Fatalf("run: %+v", run)
	}
	evs := n.events(run)
	if len(evs) != 1 {
		t.Fatalf("%d summary events for the run, want 1 (not one per finding)", len(evs))
	}
	e := evs[0]
	sum := e.ASMRun
	// NewAssets: only the owned www; the run's unverified candidates are no longer new assets (owner decision Q-C,
	// variant B, on #386 of 2026-12-24; this was 3 before).
	if sum == nil || sum.Status != "complete" || sum.ScheduleName != n.sched.Name || sum.Language != "en" ||
		sum.NewAssets != 1 || sum.NewFindings != 1 || sum.ResolvedFindings != 0 || sum.NewBySeverity["critical"] != 1 ||
		e.Severity != "critical" || e.TaskID != *run.TaskID {
		t.Fatalf("summary: %+v event: %+v", sum, e)
	}
	var perFinding int
	_ = pg.QueryRow(`SELECT count(*) FROM notification_events WHERE kind=$1 AND id > $2`, notify.EventFindingCreated, n.cleanupAbove).Scan(&perFinding)
	if perFinding != 0 {
		t.Errorf("%d finding_created events from an ASM run", perFinding)
	}

	// The same run ended again (a repeated finalisation, a reconcile after a restart): no second event.
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		n.s.asmAfterRun(ctx, n.reload(run), strconv.FormatInt(*run.TaskID, 10))
		n.s.asmNotifyRun(ctx, n.reload(run))
	}
	if added, err := pg.AddASMRunNotification(ctx, e); err != nil || added {
		t.Errorf("a second event was added: added=%v err=%v", added, err)
	}
	if got := len(n.events(run)); got != 1 {
		t.Fatalf("%d summary events after re-finalising, want 1", got)
	}

	// Delivery: the opted-in channel gets one message with the schedule, the numbers and the run link; the other none.
	n.deliver()
	n.deliver()
	if n.in.count() != 1 || n.out.count() != 0 {
		t.Fatalf("messages: opted in %d (want 1), not opted in %d (want 0)", n.in.count(), n.out.count())
	}
	text := markdownText(t, n.in.last(t))
	for _, want := range []string{n.sched.Name, "complete", "assets: 1 new, 0 changed, 0 resolved", "1 new, 0 resolved", "1 critical",
		"https://artex.example/system/asm/run?id="} {
		if !strings.Contains(text, want) {
			t.Errorf("message lacks %q:\n%s", want, text)
		}
	}
}

func TestASMRunNotifiesPartialAndFailed(t *testing.T) {
	n := newASMNotifyFixture(t, "critical")
	n.drive(n.finishing())
	r1 := n.mustRun(ASMRunRequest{}) // the baseline: a new critical finding, passes the threshold
	n.drive(n.finishing())
	r2 := n.mustRun(ASMRunRequest{}) // nothing new: complete, not announced (ADR 8)
	// Partial: the window closes during discovery (the model's own end no longer decides the run: ADR 0022 C8).
	// Delivered whatever the threshold.
	n.drive(func(ctx context.Context, _ *db.Conversation) error { return n.callAll(ctx, asmHappy...) })
	restore := n.windowClosesInDiscovery()
	r3 := n.mustRun(ASMRunRequest{})
	restore()
	// Failed: the baseline (run 2) cannot be read. Likewise delivered; the baseline is readable again afterwards.
	good := n.artifact(r2, "findings.json")
	if _, err := n.s.m.pg.PutASMRunArtifact(context.Background(), r2.ID, "findings.json", []byte("{not json")); err != nil {
		t.Fatal(err)
	}
	n.drive(func(ctx context.Context, _ *db.Conversation) error { return errors.New("provider exploded") })
	r4 := n.mustRun(ASMRunRequest{})
	if _, err := n.s.m.pg.PutASMRunArtifact(context.Background(), r2.ID, "findings.json", []byte(good)); err != nil {
		t.Fatal(err)
	}
	if r2.Status != db.ASMRunComplete || r3.Status != db.ASMRunPartial || r4.Status != db.ASMRunFailed {
		t.Fatalf("statuses: %s %s %s", r2.Status, r3.Status, r4.Status)
	}
	if evs := n.events(r2); len(evs) != 0 {
		t.Fatalf("a complete run with nothing new was announced: %+v", evs)
	}
	want := map[int64]string{r1.ID: "complete", r3.ID: "partial", r4.ID: "failed"}
	for _, r := range []*db.ASMRun{r1, r3, r4} {
		evs := n.events(r)
		if len(evs) != 1 || evs[0].ASMRun.Status != want[r.ID] {
			t.Fatalf("run %d (%s): events %+v", r.ID, want[r.ID], evs)
		}
	}
	if s := n.events(r3)[0].ASMRun; s.Stop != "window_closed" {
		t.Errorf("partial summary: %+v", s)
	}
	if s := n.events(r4)[0].ASMRun; s.Stop != "baseline_unreadable" || s.NewFindings != 0 {
		t.Errorf("failed summary: %+v", s)
	}
	n.deliver()
	// critical-only channel: run 1 (new critical), run 3 (partial) and run 4 (failed); run 2 has no event.
	if n.in.count() != 3 || n.out.count() != 0 {
		t.Fatalf("messages: opted in %d (want 3), not opted in %d", n.in.count(), n.out.count())
	}
	var all string
	for i := 0; i < n.in.count(); i++ {
		all += markdownText(t, n.in.body(t, i)) + "\n"
	}
	for _, want := range []string{`partial: window\_closed\)`, `failed: baseline\_unreadable\)`} {
		if !strings.Contains(all, want) {
			t.Errorf("messages lack %q:\n%s", want, all)
		}
	}
}

func TestASMRunItemLanguageAndLinks(t *testing.T) {
	sum := &notify.ASMRunSummary{RunID: 7, ScheduleName: "Perimeter", Status: "partial", Stop: "window_closed", Language: "pl-PL",
		NewAssets: 3, ChangedAssets: 2, ResolvedAssets: 1, NewFindings: 2, ResolvedFindings: 1, NewBySeverity: map[string]int{"high": 2}}
	it := asmRunItem(sum, "high", "https://x.example")
	if it.Name != "Przebieg ASM: Perimeter (częściowy: window_closed)" || it.Severity != "high" ||
		it.Summary != "Ustalenia: 2 nowych, 1 rozwiązanych (2 high); zasoby: 3 nowych, 2 zmienionych, 1 rozwiązanych" ||
		it.DetailURL != "https://x.example/system/asm/run?id=7" {
		t.Errorf("pl item: %+v", it)
	}
	sum.Language = "xx"
	sum.Status, sum.Stop = "complete", ""
	it = asmRunItem(sum, "", "")
	if it.Name != "ASM run: Perimeter (complete)" || it.Severity != "info" || it.DetailURL != "" || strings.Contains(it.Name, "window") {
		t.Errorf("fallback item: %+v", it)
	}
}

// A run that failed before its task existed (start_failed, or an interrupted leftover) is announced too, once.
func TestASMRunNotifiesAFailedStart(t *testing.T) {
	n := newASMNotifyFixture(t, "critical")
	ctx := context.Background()
	pg := n.s.m.pg
	run, err := pg.StartASMRun(ctx, db.ASMRunStart{ScheduleID: n.sched.ID, WindowEnd: n.window, StartedAt: n.clock.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if ended, err := pg.FailASMRun(ctx, run.ID, "start_failed"); err != nil || !ended {
		t.Fatalf("fail: %v %v", ended, err)
	}
	n.s.asmNotifyRunID(ctx, run.ID)
	n.s.asmNotifyRunID(ctx, run.ID)
	evs := n.events(run)
	if len(evs) != 1 || evs[0].ASMRun.Status != "failed" || evs[0].ASMRun.Stop != "start_failed" || evs[0].TaskID != 0 {
		t.Fatalf("events: %+v", evs)
	}
	n.deliver()
	if n.in.count() != 1 || !strings.Contains(markdownText(t, n.in.last(t)), `failed: start\_failed`) {
		t.Fatalf("delivery: %d", n.in.count())
	}
}
