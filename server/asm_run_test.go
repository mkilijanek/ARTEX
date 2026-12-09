package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/asm"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// ---- fixture ----------------------------------------------------------------------------------------------------

// newRunFixture is the ASM fixture with an authorisation on the schedule, a live service context and one owned ASN
// whose announced prefix is not in the scope's CIDRs.
func newRunFixture(t *testing.T, mod func(*db.ASMScheduleInput)) *asmFixture {
	t.Helper()
	until := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	f := newASMFixtureWith(t, "", func(in *db.ASMScheduleInput) {
		in.RoeID, in.RoeApprover, in.RoeValidUntil = "RoE-2026-7", "J. Doe", &until
		if mod != nil {
			mod(in)
		}
	})
	f.s.ctx = context.Background() // the fixture's service context is cancelled at birth
	f.look.prefixes = []string{"192.0.2.0/24"}
	f.look.ct = []string{"www.asm-t.example", "cdn.asm-t.example"}
	pg := f.s.m.pg
	t.Cleanup(func() {
		f.s.asmRT().wg.Wait()
		runs, _ := pg.ListASMRuns(context.Background(), f.sched.ID, 500)
		for _, r := range runs {
			if r.TaskID != nil {
				_, _ = pg.Exec(`DELETE FROM findings WHERE task_id=$1`, *r.TaskID)
				_ = pg.DeleteTask(*r.TaskID)
			}
			if r.ConversationID != nil {
				_ = pg.DeleteConversation(*r.ConversationID)
			}
		}
		_, _ = pg.Exec(`DELETE FROM assets WHERE domain LIKE '%asm-t.example'`)
	})
	return f
}

// tool calls one tool of the profile without failing the test, so a driver can run in the runner's goroutine.
func (f *asmFixture) tool(ctx context.Context, name, args string) (text string, refused bool) {
	for _, tl := range f.s.asmTools() {
		if tl.Name() == name {
			res, err := tl.Call(ctx, json.RawMessage(args), nil)
			if err != nil {
				return err.Error(), true
			}
			return asmResultText(res), res.IsError
		}
	}
	return "no tool " + name, true
}

// drive installs the driver of the runs this fixture starts.
func (f *asmFixture) drive(fn func(ctx context.Context, c *db.Conversation) error) {
	rt := f.s.asmRT()
	rt.drive = func(ctx context.Context, c *db.Conversation, _ string, _ int, _ time.Duration, _ func(db.Activity)) (string, error) {
		return "", fn(intercept.WithConvID(ctx, c.ID), c)
	}
}

func (f *asmFixture) callAll(ctx context.Context, calls ...[2]string) error {
	for _, c := range calls {
		if text, refused := f.tool(ctx, c[0], c[1]); refused {
			return errors.New(c[0] + " refused: " + text)
		}
	}
	return nil
}

var asmHappy = [][2]string{
	{"asm_get_context", `{}`},
	{"asm_ct_lookup", `{"domain":"asm-t.example"}`},
	{"asm_record_asset", `{"host":"www.asm-t.example"}`},
	{"asm_record_asset", `{"host":"cdn.asm-t.example"}`},
	{"asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_rdp","port":3389,"detail":"rdp","title":"RDP exposed","evidence":"3389 open"}`},
}

// finishing drives a complete run: the happy calls, then asm_finish_run.
func (f *asmFixture) finishing(extra ...[2]string) func(context.Context, *db.Conversation) error {
	return func(ctx context.Context, _ *db.Conversation) error {
		calls := append(append([][2]string{}, asmHappy...), extra...)
		calls = append(calls, [2]string{"asm_finish_run", `{"summary":"looked at CT and DNS"}`})
		return f.callAll(ctx, calls...)
	}
}

// start starts a run and waits for the goroutine that drives it.
func (f *asmFixture) start(req ASMRunRequest) (*db.ASMRun, error) {
	f.t.Helper()
	req.ScheduleID = f.sched.ID
	run, err := f.s.StartASMRun(context.Background(), req)
	return run, err
}

func (f *asmFixture) runDone(run *db.ASMRun) *db.ASMRun {
	f.t.Helper()
	f.s.asmRT().wg.Wait()
	return f.reload(run)
}

func (f *asmFixture) mustRun(req ASMRunRequest) *db.ASMRun {
	f.t.Helper()
	run, err := f.start(req)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.runDone(run)
}

func (f *asmFixture) countRuns() int {
	runs, err := f.s.m.pg.ListASMRuns(context.Background(), f.sched.ID, 500)
	if err != nil {
		f.t.Fatal(err)
	}
	return len(runs)
}

func (f *asmFixture) countASMTasks() int {
	var n int
	if err := f.s.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE name LIKE $1`, "ASM "+f.sched.Name+"%").Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// ---- a complete run ---------------------------------------------------------------------------------------------

func TestASMRunComplete(t *testing.T) {
	f := newRunFixture(t, func(in *db.ASMScheduleInput) {
		in.Prompt = "You work for [organisation] under [RoE-ID]; user agent [user agent]. {{.NotATemplate}}"
	})
	pg := f.s.m.pg
	sawFrozen, noEarlyArtifacts := false, false
	mid := make(chan struct{})
	release := make(chan struct{})
	f.drive(func(ctx context.Context, c *db.Conversation) error {
		run, err := pg.ASMRunForConversation(ctx, c.ID)
		if err != nil {
			return err
		}
		sawFrozen = strings.Contains(string(run.OwnedPrefixes), "192.0.2.0/24") && run.Status == db.ASMRunRunning
		if err := f.callAll(ctx, asmHappy...); err != nil {
			return err
		}
		// While the agent works nothing is written per call.
		_, aerr := pg.GetASMRunArtifact(ctx, run.ID, "assets.json")
		_, ferr := pg.GetASMRunArtifact(ctx, run.ID, "actions.log")
		noEarlyArtifacts = errors.Is(aerr, db.ErrASMNotFound) && errors.Is(ferr, db.ErrASMNotFound)
		close(mid)
		<-release
		return f.callAll(ctx, [2]string{"asm_finish_run", `{"summary":"looked at CT and DNS"}`})
	})
	run, err := f.start(ASMRunRequest{})
	if err != nil {
		t.Fatal(err)
	}
	<-mid
	if run.Status != db.ASMRunRunning || run.TaskID == nil || run.ConversationID == nil || run.OutOfWindow {
		t.Fatalf("started run: %+v", run)
	}
	close(release)
	run = f.runDone(run)

	if !noEarlyArtifacts {
		t.Error("assets.json or actions.log was written during the run: the buffer is not used")
	}
	if !sawFrozen {
		t.Error("the owned prefixes were not frozen before the agent started")
	}
	if run.Status != db.ASMRunComplete || !run.Complete || run.StopReason != "" || run.FinishedAt == nil {
		t.Fatalf("run: %+v", run)
	}
	for _, n := range db.ASMArtifactNames {
		if f.artifact(run, n) == "" {
			t.Errorf("artifact %s is empty", n)
		}
	}
	if !strings.Contains(f.artifact(run, "actions.log"), "tool=asm_finish_run") {
		t.Errorf("actions.log lacks the finish line: %s", f.artifact(run, "actions.log"))
	}
	var counters map[string]int64
	_ = json.Unmarshal(run.Counters, &counters)
	if counters["tool_calls"] != int64(len(asmHappy)+1) || counters["assets"] != 2 || counters["findings"] != 1 || counters["asn_frozen_64500"] != 1 {
		t.Errorf("counters: %s", run.Counters)
	}

	// The task: one per run, named, coverage off, a record (done), and the engine refuses it.
	task, err := pg.GetTask(*run.TaskID)
	if err != nil || task == nil {
		t.Fatalf("task: %v", err)
	}
	if !strings.HasPrefix(task.Name, "ASM "+f.sched.Name+" ") || task.CoverageEnabled || task.Status != "done" {
		t.Errorf("task: name=%q coverage=%v status=%s", task.Name, task.CoverageEnabled, task.Status)
	}
	if isASM, _ := pg.TaskIsASMRun(context.Background(), *run.TaskID); !isASM {
		t.Error("TaskIsASMRun is false for the run's task")
	}
	if live, ok := f.s.m.Task(strconv.FormatInt(*run.TaskID, 10)); !ok {
		t.Error("the manager does not know the task")
	} else if _, err := f.s.admitTask(live, "resume"); err == nil || !strings.Contains(err.Error(), "ASM run") {
		t.Errorf("admitTask accepted an ASM task: %v", err)
	}
	if evs, err := pg.NewTasksSince(0); err != nil {
		t.Fatal(err)
	} else {
		for _, e := range evs {
			if e.TaskID == *run.TaskID {
				t.Error("the task-create trigger sees the ASM task")
			}
		}
	}

	// Rows (ADR 6): the finding with the run's task and worker asm; only the owned asset (www) became an asset row.
	fs, _, err := pg.ListFindingsPage(db.FindingFilter{TaskID: strconv.FormatInt(*run.TaskID, 10)}, 1, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Worker != "asm" || fs[0].Severity != "critical" || fs[0].VulnClass != "asm_exposed_rdp" || fs[0].NodeID != nil || len(fs[0].AssetIDs) != 1 {
		t.Fatalf("finding rows: %+v", fs)
	}
	var www, cdn int
	_ = pg.QueryRow(`SELECT count(*) FROM assets WHERE domain='www.asm-t.example' AND $1=ANY(task_ids)`, *run.TaskID).Scan(&www)
	_ = pg.QueryRow(`SELECT count(*) FROM assets WHERE domain='cdn.asm-t.example'`).Scan(&cdn)
	if www != 1 || cdn != 0 {
		t.Errorf("asset rows: owned www=%d, candidate cdn=%d (want 1 and 0)", www, cdn)
	}
	// No per-finding notification and no exploration node: autoDetect and the notifier never see it.
	var events int
	_ = pg.QueryRow(`SELECT count(*) FROM notification_events WHERE finding_id=$1`, fs[0].ID).Scan(&events)
	if events != 0 {
		t.Errorf("%d notification events for an ASM finding", events)
	}
	// The conversation shows the run.
	if acts, _, _ := pg.ConvActivityList(*run.ConversationID, 0, 50); len(acts) == 0 {
		t.Error("the conversation has no activity")
	}
	// The schedule's prompt: placeholders filled, braces literal, empty means the agent's default.
	body := f.s.asmPromptBody(f.sched, asm.DefaultLimits("UA/1 (+x)"), f.window)
	if !strings.Contains(body, "RoE-2026-7") || !strings.Contains(body, "UA/1 (+x)") || !strings.Contains(body, "{{.NotATemplate}}") || strings.Contains(body, "[RoE-ID]") {
		t.Errorf("prompt body: %s", body)
	}
	if empty := (&db.ASMSchedule{}); f.s.asmPromptBody(empty, asm.Limits{}, f.window) != "" {
		t.Error("an empty schedule prompt did not mean the default")
	}
}

// ---- partial, failed, baseline ------------------------------------------------------------------------------------

func TestASMRunPartialFailedAndBaseline(t *testing.T) {
	f := newRunFixture(t, nil)
	pg := f.s.m.pg

	// Run 1: complete, the first baseline.
	f.drive(f.finishing())
	r1 := f.mustRun(ASMRunRequest{})
	if r1.Status != db.ASMRunComplete {
		t.Fatalf("run 1: %+v", r1)
	}

	// Run 2: the agent ends without asm_finish_run (out of turns or time): partial, stop no_finish, inventory kept.
	f.drive(func(ctx context.Context, _ *db.Conversation) error { return f.callAll(ctx, asmHappy...) })
	r2 := f.mustRun(ASMRunRequest{})
	if r2.Status != db.ASMRunPartial || r2.Complete || r2.StopReason != "no_finish" {
		t.Fatalf("run 2: %+v", r2)
	}
	for _, n := range []string{"assets.json", "findings.json", "changes.json", "summary.md", "actions.log"} {
		if f.artifact(r2, n) == "" {
			t.Errorf("run 2 artifact %s is empty", n)
		}
	}
	if b, _ := pg.LatestCompleteASMRun(context.Background(), f.sched.ID, 0); b == nil || b.ID != r1.ID {
		t.Fatalf("a partial run became the baseline: %+v", b)
	}
	if task, _ := pg.GetTask(*r2.TaskID); task.Status != "done" {
		t.Errorf("partial run task status %s", task.Status)
	}

	// Run 3: an error that is not a stop: failed, never a baseline, no finding rows, task failed.
	f.drive(func(ctx context.Context, _ *db.Conversation) error {
		_ = f.callAll(ctx, asmHappy...)
		return errors.New("provider exploded")
	})
	r3 := f.mustRun(ASMRunRequest{})
	if r3.Status != db.ASMRunFailed || r3.Complete || r3.StopReason != "agent_error" {
		t.Fatalf("run 3: %+v", r3)
	}
	if task, _ := pg.GetTask(*r3.TaskID); task.Status != "failed" {
		t.Errorf("failed run task status %s", task.Status)
	}
	if fs, _, _ := pg.ListFindingsPage(db.FindingFilter{TaskID: strconv.FormatInt(*r3.TaskID, 10)}, 1, 10); len(fs) != 0 {
		t.Errorf("a failed run wrote %d finding rows", len(fs))
	}

	// Run 4: the window closes before asm_finish_run: partial window_closed, and the baseline is still run 1, so
	// the diff of run 4 is against run 1 and the finding is not resolved by a partial run (the agent records nothing).
	f.drive(func(ctx context.Context, _ *db.Conversation) error {
		if err := f.callAll(ctx, asmHappy[:2]...); err != nil {
			return err
		}
		f.clock.set(f.window.Add(time.Minute))
		_, refused := f.tool(ctx, "asm_finish_run", `{"summary":"late"}`)
		if refused {
			return errors.New("finish refused")
		}
		return nil
	})
	r4 := f.mustRun(ASMRunRequest{})
	f.clock.set(time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC))
	if r4.Status != db.ASMRunPartial || r4.StopReason != "window_closed" {
		t.Fatalf("run 4: %+v", r4)
	}
	var ch asm.Changes
	if err := json.Unmarshal([]byte(f.artifact(r4, "changes.json")), &ch); err != nil || ch.Complete || len(ch.ResolvedFindings) != 0 || ch.Initial {
		t.Fatalf("run 4 changes (against run 1): %+v %v", ch, err)
	}

	// Run 5: complete again, with the same finding and one new: its baseline is run 1, not 2, 3 or 4.
	f.drive(f.finishing([2]string{"asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_admin_console","port":8443,"detail":"admin","title":"Admin console","evidence":"/admin 200"}`}))
	r5 := f.mustRun(ASMRunRequest{})
	if r5.Status != db.ASMRunComplete {
		t.Fatalf("run 5: %+v", r5)
	}
	ch = asm.Changes{}
	if err := json.Unmarshal([]byte(f.artifact(r5, "changes.json")), &ch); err != nil || ch.Initial || len(ch.NewFindings) != 1 || len(ch.ExistingFindings) != 1 {
		t.Fatalf("run 5 changes: %+v %v", ch, err)
	}
	if b, _ := pg.LatestCompleteASMRun(context.Background(), f.sched.ID, 0); b == nil || b.ID != r5.ID {
		t.Fatalf("baseline after run 5: %+v", b)
	}

	// baseline.json is a view: the assets.json and findings.json of the previous complete run (ADR 10, phase 5), the
	// first run's is empty, and the partial and failed runs in between are never it.
	type baselineView struct {
		Assets   json.RawMessage `json:"assets"`
		Findings json.RawMessage `json:"findings"`
	}
	view := func(run *db.ASMRun) baselineView {
		t.Helper()
		w := f.request(http.MethodGet, "/api/asm/runs/"+strconv.FormatInt(run.ID, 10)+"/artifacts/baseline.json", "")
		if w.Code != 200 {
			t.Fatalf("baseline.json of run %d = %d %s", run.ID, w.Code, w.Body)
		}
		var v baselineView
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	same := func(what string, got json.RawMessage, want string) {
		t.Helper()
		var g, w any
		if err := json.Unmarshal(got, &g); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(want), &w); err != nil {
			t.Fatal(err)
		}
		gb, _ := json.Marshal(g)
		wb, _ := json.Marshal(w)
		if string(gb) != string(wb) {
			t.Errorf("%s: baseline.json has %s, the previous run's file is %s", what, gb, wb)
		}
	}
	v5 := view(r5)
	same("run 5 assets", v5.Assets, f.artifact(r1, "assets.json"))
	same("run 5 findings", v5.Findings, f.artifact(r1, "findings.json"))
	v1 := view(r1)
	same("run 1 assets", v1.Assets, "[]")
	same("run 1 findings", v1.Findings, "[]")
	v4 := view(r4) // the baseline of run 4 is run 1: runs 2 and 3 were partial and failed
	same("run 4 findings", v4.Findings, f.artifact(r1, "findings.json"))
}

// With no LLM configured the run fails with llm_unavailable and the status is recorded, on the real driver.
func TestASMRunWithoutLLMFails(t *testing.T) {
	f := newRunFixture(t, nil)
	// The server resolves its chat agent from the default LLM profile of the shared database at birth; a profile another
	// test left there must not leak in, so this test states "no LLM" itself.
	f.s.cfgMu.Lock()
	f.s.chatAgent = nil
	f.s.cfgMu.Unlock()
	run := f.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunFailed || run.StopReason != "llm_unavailable" || run.Complete {
		t.Fatalf("run: %+v", run)
	}
	if f.artifact(run, "summary.md") == "" {
		t.Error("a failed run has no summary.md")
	}
	if f.s.asmRT().isActive(run.ID) {
		t.Error("a failed run is still active in the process")
	}
}

// A baseline that exists and cannot be read is not an empty baseline: the run fails and says why.
func TestASMRunUnreadableBaselineFails(t *testing.T) {
	f := newRunFixture(t, nil)
	f.drive(f.finishing())
	r1 := f.mustRun(ASMRunRequest{})
	if _, err := f.s.m.pg.PutASMRunArtifact(context.Background(), r1.ID, "findings.json", []byte("{not json")); err != nil {
		t.Fatal(err)
	}
	f.drive(func(ctx context.Context, _ *db.Conversation) error {
		if text, refused := f.tool(ctx, "asm_get_context", `{}`); !refused || !strings.HasPrefix(text, asmReasonBaseline) {
			return errors.New("get_context did not refuse: " + text)
		}
		if text, refused := f.tool(ctx, "asm_finish_run", `{"summary":"x"}`); !refused || !strings.HasPrefix(text, asmReasonBaseline) {
			return errors.New("finish did not refuse: " + text)
		}
		return nil
	})
	r2 := f.mustRun(ASMRunRequest{})
	if r2.Status != db.ASMRunFailed || r2.StopReason != "baseline_unreadable" {
		t.Fatalf("run 2: %+v", r2)
	}
	if _, err := f.s.m.pg.GetASMRunArtifact(context.Background(), r2.ID, "changes.json"); !errors.Is(err, db.ErrASMNotFound) {
		t.Errorf("changes.json was written against a baseline that could not be read: %v", err)
	}
}

// ---- retention ---------------------------------------------------------------------------------------------------

func TestASMRunRetention(t *testing.T) {
	zero := 1
	f := newRunFixture(t, func(in *db.ASMScheduleInput) { in.RetentionRuns, in.ActionsLogRuns = 3, &zero })
	f.drive(f.finishing())
	var runs []*db.ASMRun
	for range 5 {
		runs = append(runs, f.mustRun(ASMRunRequest{}))
	}
	for i, r := range runs {
		arts, _ := f.s.m.pg.ListASMRunArtifacts(context.Background(), r.ID)
		names := map[string]bool{}
		for _, a := range arts {
			names[a.Name] = true
		}
		switch age := len(runs) - 1 - i; {
		case age >= 3 && len(names) != 0:
			t.Errorf("run %d (age %d) kept %v", i, age, names)
		case age == 0 && len(names) != 5:
			t.Errorf("newest run lost files: %v", names)
		case age > 0 && age < 3 && (len(names) != 4 || names["actions.log"]):
			t.Errorf("run %d (age %d): %v", i, age, names)
		}
	}
	// The next run still finds its baseline, and the older rows are still listed.
	if f.countRuns() != 5 {
		t.Errorf("run rows: %d", f.countRuns())
	}
}

// ---- gates -------------------------------------------------------------------------------------------------------

func TestASMRunAuthorizationGate(t *testing.T) {
	cases := map[string]func(*db.ASMScheduleInput){
		"no RoE id":   func(in *db.ASMScheduleInput) { in.RoeID = "" },
		"no approver": func(in *db.ASMScheduleInput) { in.RoeApprover = "" },
		"no date":     func(in *db.ASMScheduleInput) { in.RoeValidUntil = nil },
		"expired": func(in *db.ASMScheduleInput) {
			past := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)
			in.RoeValidUntil = &past
		},
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRunFixture(t, mod)
			f.drive(func(context.Context, *db.Conversation) error {
				t.Error("the agent ran without authorisation")
				return nil
			})
			_, err := f.start(ASMRunRequest{ConfirmOutOfWindow: true, Actor: "ARTEX"})
			var se *asmStartError
			if !errors.As(err, &se) || se.Status != http.StatusConflict || !strings.Contains(se.Message, "authorisation") {
				t.Fatalf("err = %v", err)
			}
			if f.countRuns() != 0 || f.countASMTasks() != 0 {
				t.Errorf("a refused start left %d runs and %d tasks", f.countRuns(), f.countASMTasks())
			}
		})
	}
}

// The run ends at the authorisation's valid-until when that is before the window's end.
func TestASMRunDeadlineIsCappedByAuthorization(t *testing.T) {
	f := newRunFixture(t, func(in *db.ASMScheduleInput) {
		until := time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC)
		in.RoeValidUntil = &until
	})
	f.drive(f.finishing())
	run := f.mustRun(ASMRunRequest{})
	if run.WindowEnd == nil || !run.WindowEnd.Equal(time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC)) {
		t.Fatalf("window_end = %v", run.WindowEnd)
	}
}

func TestASMRunOutOfWindow(t *testing.T) {
	f := newRunFixture(t, nil)
	f.clock.set(time.Date(2026, 12, 8, 7, 0, 0, 0, time.UTC)) // the window is 01:00 to 05:00 UTC
	f.drive(f.finishing())

	// Without the confirmation: refused, nothing created, a skipped_window row only for a scheduler.
	_, err := f.start(ASMRunRequest{Actor: "ARTEX"})
	var se *asmStartError
	if !errors.As(err, &se) || !se.NeedsConfirmation || se.Status != http.StatusConflict {
		t.Fatalf("err = %v", err)
	}
	if f.countRuns() != 0 || f.countASMTasks() != 0 {
		t.Fatalf("an unconfirmed start left %d runs, %d tasks", f.countRuns(), f.countASMTasks())
	}
	if _, err := f.start(ASMRunRequest{Actor: "ARTEX", RecordSkips: true}); err == nil {
		t.Fatal("a scheduled start outside the window was accepted")
	}
	if runs, _ := f.s.m.pg.ListASMRuns(context.Background(), f.sched.ID, 10); len(runs) != 1 || runs[0].Status != db.ASMRunSkippedWindow {
		t.Fatalf("runs after a skipped start: %+v", runs)
	}
	// A confirmation without an identified operator is refused.
	if _, err := f.start(ASMRunRequest{ConfirmOutOfWindow: true}); err == nil {
		t.Fatal("an anonymous out-of-window start was accepted")
	}

	// Through the API, with the confirmation: 409 first, then 202 and the run records who and that it was outside.
	base := "/api/asm/schedules/" + strconv.FormatInt(f.sched.ID, 10) + "/runs"
	w := f.request(http.MethodPost, base, `{}`)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "confirm_out_of_window") {
		t.Fatalf("unconfirmed = %d %s", w.Code, w.Body)
	}
	w = f.request(http.MethodPost, base, `{"confirm_out_of_window":true}`)
	if w.Code != 202 {
		t.Fatalf("confirmed = %d %s", w.Code, w.Body)
	}
	var run db.ASMRun
	if err := json.Unmarshal(w.Body.Bytes(), &run); err != nil {
		t.Fatal(err)
	}
	got := f.runDone(&run)
	if !got.OutOfWindow || got.OutOfWindowBy != "ARTEX" || got.Status != db.ASMRunComplete {
		t.Fatalf("run: %+v", got)
	}
	// One window length from the start: 4 hours.
	if got.WindowEnd == nil || !got.WindowEnd.Equal(time.Date(2026, 12, 8, 11, 0, 0, 0, time.UTC)) {
		t.Errorf("window_end = %v", got.WindowEnd)
	}
}

func TestASMRunAPI(t *testing.T) {
	f := newRunFixture(t, nil)
	f.drive(f.finishing())
	base := "/api/asm/schedules/" + strconv.FormatInt(f.sched.ID, 10) + "/runs"
	if w := f.request(http.MethodPost, "/api/asm/schedules/999999999/runs", `{}`); w.Code != 404 {
		t.Errorf("unknown schedule = %d", w.Code)
	}
	if w := f.request(http.MethodPost, base, `{"surprise":1}`); w.Code != 400 {
		t.Errorf("unknown field = %d %s", w.Code, w.Body)
	}
	// No token, no run. (The schedule is disabled: run now does not need it enabled.)
	r, _ := http.NewRequest(http.MethodPost, base, strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, r)
	if rec.Code != 401 {
		t.Errorf("no token = %d", rec.Code)
	}
	w := f.request(http.MethodPost, base, ``)
	if w.Code != 202 {
		t.Fatalf("run now = %d %s", w.Code, w.Body)
	}
	var run db.ASMRun
	_ = json.Unmarshal(w.Body.Bytes(), &run)
	got := f.runDone(&run)
	if got.Status != db.ASMRunComplete || got.OutOfWindow {
		t.Fatalf("run: %+v", got)
	}
	if s, _ := f.s.m.pg.GetASMSchedule(context.Background(), f.sched.ID); s.Enabled {
		t.Error("run now enabled the schedule")
	}
	// The artifacts download through the existing route.
	w = f.request(http.MethodGet, "/api/asm/runs/"+strconv.FormatInt(got.ID, 10)+"/artifacts/summary.md", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "RDP exposed") {
		t.Errorf("summary.md = %d %.200s", w.Code, w.Body)
	}
}

// ---- overlap -----------------------------------------------------------------------------------------------------

func TestASMRunOverlap(t *testing.T) {
	f := newRunFixture(t, nil)
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	f.drive(func(ctx context.Context, c *db.Conversation) error {
		started <- struct{}{}
		<-release
		return f.finishing()(ctx, c)
	})
	// Eight starts at once: one run.
	var wg sync.WaitGroup
	var mu sync.Mutex
	var ok []*db.ASMRun
	refused := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			run, err := f.start(ASMRunRequest{})
			mu.Lock()
			defer mu.Unlock()
			var se *asmStartError
			switch {
			case err == nil:
				ok = append(ok, run)
			case errors.As(err, &se) && se.Status == http.StatusConflict && se.Run != nil:
				refused++
			default:
				t.Errorf("start: %v", err)
			}
		}()
	}
	wg.Wait()
	if len(ok) != 1 || refused != 7 {
		close(release)
		t.Fatalf("started %d, refused %d; want 1 and 7", len(ok), refused)
	}
	<-started
	// A scheduler's refused start leaves a skipped_overlap row.
	if _, err := f.start(ASMRunRequest{RecordSkips: true}); err == nil {
		t.Error("a second run started while the first is active")
	}
	rows, _ := f.s.m.pg.ListASMRuns(context.Background(), f.sched.ID, 10)
	skips := 0
	for _, r := range rows {
		if r.Status == db.ASMRunSkippedOverlap {
			skips++
		}
	}
	if skips != 1 || len(rows) != 2 {
		t.Errorf("rows: %d, skipped_overlap: %d", len(rows), skips)
	}
	close(release)
	if done := f.runDone(ok[0]); done.Status != db.ASMRunComplete {
		t.Fatalf("run: %+v", done)
	}
	// Finished: the schedule is free again.
	f.drive(f.finishing())
	if run := f.mustRun(ASMRunRequest{}); run.Status != db.ASMRunComplete {
		t.Fatalf("next run: %+v", run)
	}
}

// A run row that is active in the database but not in this process was left by a process that died: it ends as
// interrupted and the start goes ahead, instead of the schedule being blocked for ever.
func TestASMRunReconcilesAStaleRun(t *testing.T) {
	f := newRunFixture(t, nil)
	pg := f.s.m.pg
	stale, err := pg.StartASMRun(context.Background(), db.ASMRunStart{ScheduleID: f.sched.ID, WindowEnd: f.window})
	if err != nil {
		t.Fatal(err)
	}
	f.drive(f.finishing())
	run := f.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunComplete {
		t.Fatalf("run: %+v", run)
	}
	if got := f.reload(stale); got.Status != db.ASMRunFailed || got.StopReason != "interrupted" {
		t.Errorf("stale run: %+v", got)
	}
}

// ---- the buffer and the tools ------------------------------------------------------------------------------------

// A run in progress shows its counters but writes no artifact per call; after the run's end a later tool call is refused
// and nothing is recorded into the finished inventory.
func TestASMBufferedRunAndLateCalls(t *testing.T) {
	f := newASMFixture(t, "")
	ctx, run := f.run()
	pg := f.s.m.pg
	for i := range 20 {
		f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
		_ = i
	}
	if _, err := pg.GetASMRunArtifact(context.Background(), run.ID, "assets.json"); !errors.Is(err, db.ErrASMNotFound) {
		t.Fatalf("assets.json was written during the run: %v", err)
	}
	if c := parseASMCounters(f.reload(run).Counters); c["tool_calls"] != 20 || c["assets"] != 1 {
		t.Errorf("counters: %v", c)
	}
	f.mustOK(ctx, "asm_ct_lookup", `{"domain":"asm-t.example"}`)
	f.mustOK(ctx, "asm_finish_run", `{"summary":"done"}`)
	before := f.artifact(run, "assets.json")
	f.mustRefuse(ctx, "asm_record_asset", `{"host":"cdn.asm-t.example"}`, asmReasonNotRunning)
	if err := f.s.asmFlush(context.Background(), run.ID); err != nil {
		t.Fatal(err)
	}
	if after := f.artifact(run, "assets.json"); after != before {
		t.Error("a late call changed the finished inventory")
	}
}

func TestASMLogCap(t *testing.T) {
	b := &asmRunBuf{}
	line := strings.Repeat("x", 1<<20) + "\n"
	for range 20 {
		b.appendLog(line)
	}
	got := b.logBytes()
	if len(got) > asmLogCap || !b.logCut || !strings.HasSuffix(string(got), asmLogCutMarker) {
		t.Errorf("log %d bytes, cut %v", len(got), b.logCut)
	}
}
