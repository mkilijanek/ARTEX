package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	actool "github.com/mkilijanek/Norma/tool"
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
	// The service context is live from New on and never reassigned: startup goroutines read s.ctx (#504).
	f := buildASMFixture(t, "", true, func(in *db.ASMScheduleInput) {
		in.RoeID, in.RoeApprover, in.RoeValidUntil = "RoE-2026-7", "J. Doe", &until
		if mod != nil {
			mod(in)
		}
	})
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
	// The deterministic stages (ADR 0022 C8) make their calls before the model's, through the same asmCall: every call
	// is counted once and has its actions.log line, the model's calls among them. Their number depends on the discovery
	// executor's retry policy (#389), so it is not pinned here. The assets are www (owned), cdn (candidate) and the
	// seed domain, which discovery resolves and records as an unverified candidate.
	if lines := int64(strings.Count(f.artifact(run, "actions.log"), " tool=")); counters["tool_calls"] != lines || lines < int64(len(asmHappy)+1) ||
		counters["assets"] != 3 || counters["findings"] != 1 || counters["asn_frozen_64500"] != 1 || counters[asmCtrLLMStage+asmLLMFinished] != 1 {
		t.Errorf("counters: %s (actions.log lines %d)", run.Counters, lines)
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

	// Run 2: the window closes during discovery (a deterministic stage is cut): partial, stop window_closed, inventory
	// kept. (The model ending without asm_finish_run, failing, or being cut by the window no longer makes a run
	// partial: the run is decided by its deterministic stages, ADR 0022 C8, asm_pipeline_test.go.)
	f.drive(func(ctx context.Context, _ *db.Conversation) error { return f.callAll(ctx, asmHappy...) })
	restore := f.windowClosesInDiscovery()
	r2 := f.mustRun(ASMRunRequest{})
	restore()
	if r2.Status != db.ASMRunPartial || r2.Complete || r2.StopReason != "window_closed" {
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

	// Run 3: failed (the baseline cannot be read; a model error no longer fails a run, ADR 0022 C8): never a baseline,
	// no finding rows, task failed. The baseline is readable again afterwards.
	good := f.artifact(r1, "findings.json")
	if _, err := pg.PutASMRunArtifact(context.Background(), r1.ID, "findings.json", []byte("{not json")); err != nil {
		t.Fatal(err)
	}
	f.drive(func(ctx context.Context, _ *db.Conversation) error {
		_ = f.callAll(ctx, asmHappy...)
		return errors.New("provider exploded")
	})
	r3 := f.mustRun(ASMRunRequest{})
	if _, err := pg.PutASMRunArtifact(context.Background(), r1.ID, "findings.json", []byte(good)); err != nil {
		t.Fatal(err)
	}
	if r3.Status != db.ASMRunFailed || r3.Complete || r3.StopReason != "baseline_unreadable" {
		t.Fatalf("run 3: %+v", r3)
	}
	if task, _ := pg.GetTask(*r3.TaskID); task.Status != "failed" {
		t.Errorf("failed run task status %s", task.Status)
	}
	if fs, _, _ := pg.ListFindingsPage(db.FindingFilter{TaskID: strconv.FormatInt(*r3.TaskID, 10)}, 1, 10); len(fs) != 0 {
		t.Errorf("a failed run wrote %d finding rows", len(fs))
	}

	// Run 4: a run without deterministic stages (the legacy model-only path) whose window closes before
	// asm_finish_run: partial window_closed, and the baseline is still run 1, so the diff of run 4 is against run 1
	// and the finding is not resolved by a partial run (the agent records nothing).
	f.modelOnly()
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
	f.s.asmRT().pipeline = nil // the deterministic stages again from run 5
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

// With no LLM configured the run still runs its deterministic stages and completes on them (ADR 0022 C8): the LLM
// stage's status is recorded as unavailable, and the run is not active afterwards. On the real driver.
func TestASMRunWithoutLLMCompletes(t *testing.T) {
	f := newRunFixture(t, nil)
	// The server resolves its chat agent from the default LLM profile of the shared database at birth; a profile another
	// test left there must not leak in, so this test states "no LLM" itself.
	f.s.cfgMu.Lock()
	f.s.chatAgent = nil
	f.s.cfgMu.Unlock()
	run := f.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunComplete || run.StopReason != "" || !run.Complete {
		t.Fatalf("run: %+v", run)
	}
	if c := parseASMCounters(run.Counters); c[asmCtrLLMStage+asmLLMUnavailable] != 1 || c["discovery_ok"] == 0 {
		t.Fatalf("counters: %s", run.Counters)
	}
	if sum := f.artifact(run, "summary.md"); !strings.Contains(sum, "LLM analysis (optional): unavailable") {
		t.Errorf("summary.md: %s", sum)
	}
	if f.s.asmRT().isActive(run.ID) {
		t.Error("a finished run is still active in the process")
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
		case age == 0 && len(names) != len(db.ASMArtifactNames): // runner runs carry the coverage marker: coverage.json too
			t.Errorf("newest run lost files: %v", names)
		case age > 0 && age < 3 && (len(names) != len(db.ASMArtifactNames)-1 || names["actions.log"]):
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

// ---- the call ledger, settling and the finalize order (#331 S2) ---------------------------------------------------

// asmLogSink captures the server log of one test.
type asmLogSink struct {
	mu sync.Mutex
	b  strings.Builder
}

func (w *asmLogSink) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *asmLogSink) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

func asmCaptureLog(t *testing.T) *asmLogSink {
	t.Helper()
	prev := log.Writer()
	sink := &asmLogSink{}
	log.SetOutput(sink)
	t.Cleanup(func() { log.SetOutput(prev) })
	return sink
}

// asmToolUse and asmToolResult are the activity records agent/capture.go writes for a tool call and its result.
func asmToolUse(id, tool, in string) db.Activity {
	return db.Activity{Kind: "tool_use", Tool: tool, ToolUseID: id, Summary: tool + " " + in, Detail: in}
}

func asmToolResult(id, tool string, isErr bool, out string) db.Activity {
	return db.Activity{Kind: "tool_result", Tool: tool, ToolUseID: id, IsError: isErr, Summary: out, Detail: out}
}

// toolID calls one tool of the profile as the harness does, with the tool use id in the tool context.
func (f *asmFixture) toolID(ctx context.Context, id, name, args string) (text string, isErr bool) {
	for _, tl := range f.s.asmTools() {
		if tl.Name() == name {
			res, err := tl.Call(ctx, json.RawMessage(args), &actool.ToolContext{ToolUseID: id})
			if err != nil {
				return err.Error(), true
			}
			return asmResultText(res), res.IsError
		}
	}
	return "no tool " + name, true
}

// driveEmit installs a driver that also gets the run's emit, like the chat agent.
func (f *asmFixture) driveEmit(fn func(ctx context.Context, c *db.Conversation, emit func(db.Activity)) error) {
	f.s.asmRT().drive = func(ctx context.Context, c *db.Conversation, _ string, _ int, _ time.Duration, emit func(db.Activity)) (string, error) {
		return "", fn(intercept.WithConvID(ctx, c.ID), c, emit)
	}
}

// shortWindow puts the fixture's clock d before the end of the schedule's window, so a run started now has d left.
func (f *asmFixture) shortWindow(d time.Duration) {
	f.clock.set(asmTestWindowEnd.Add(-d))
}

// asmTestWindowEnd is the end of the window of the fixture's schedule on the day the fixture's clock is set to.
var asmTestWindowEnd = time.Date(2026, 12, 8, 5, 0, 0, 0, time.UTC)

func (f *asmFixture) ledgerFor(ctx context.Context, c *db.Conversation) *asmLedger {
	run, err := f.s.m.pg.ASMRunForConversation(context.WithoutCancel(ctx), c.ID)
	if err != nil {
		return nil
	}
	return f.s.asmRT().ledgerOf(run.ID)
}

func (l *asmLedger) state() (inflight int, settling bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inflight, l.settling
}

// asmWaitFor polls cond until it holds or the time is up.
func asmWaitFor(d time.Duration, cond func() bool) bool {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

func asmLines(text, substr string) int {
	n := 0
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, substr) {
			n++
		}
	}
	return n
}

// asmErrorResults is the set of tool use ids whose tool_result activity in the conversation is an error.
func (f *asmFixture) asmErrorResults(convID int64) map[string]bool {
	f.t.Helper()
	acts, _, err := f.s.m.pg.ConvActivityList(convID, 0, 1000)
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[string]bool{}
	for _, a := range acts {
		if a.Kind == "tool_result" && a.IsError && a.ToolUseID != "" {
			out[a.ToolUseID] = true
		}
	}
	return out
}

// AC7: calls the harness answered with an error after the deadline, that never entered asmCall, each get one line
// "interrupted WINDOW_CLOSED not_started"; a record seen twice counts once; a tool_use without an id has no entry.
func TestASMInterruptedQueuedCallsAreLogged(t *testing.T) {
	logs := asmCaptureLog(t)
	f := newRunFixture(t, nil)
	f.shortWindow(2 * time.Second)
	f.modelOnly() // the subject is the model's own calls at the window's end
	var convID int64
	f.driveEmit(func(ctx context.Context, c *db.Conversation, emit func(db.Activity)) error {
		convID = c.ID
		emit(asmToolUse("toolu_rec", "asm_record_asset", `{"host":"www.asm-t.example"}`))
		text, isErr := f.toolID(ctx, "toolu_rec", "asm_record_asset", `{"host":"www.asm-t.example"}`)
		emit(asmToolResult("toolu_rec", "asm_record_asset", isErr, text))
		emit(asmToolUse("toolu_q1", "asm_port_scan", `{"host":"www.asm-t.example"}`))
		emit(asmToolUse("toolu_q1", "asm_port_scan", `{"host":"www.asm-t.example"}`)) // the same record twice
		emit(asmToolUse("toolu_q2", "asm_dns_query", `{"name":"cdn.asm-t.example"}`))
		emit(asmToolUse("toolu_q3", "asm_tls_inspect", `{"host":"www.asm-t.example"}`))
		emit(asmToolUse("", "asm_port_scan", `{"host":"www.asm-t.example"}`)) // no id: no ledger entry
		emit(asmToolUse("toolu_other", "Bash", `{"command":"true"}`))         // not an ASM tool
		<-ctx.Done()
		const interrupted = "tool execution interrupted"
		emit(asmToolResult("toolu_q1", "asm_port_scan", true, interrupted))
		emit(asmToolResult("toolu_q1", "asm_port_scan", true, interrupted)) // twice
		emit(asmToolResult("toolu_q2", "asm_dns_query", true, interrupted))
		emit(asmToolResult("", "asm_port_scan", true, interrupted))
		emit(asmToolResult("toolu_other", "Bash", true, interrupted))
		// The harness can still run a call after its synthetic result: with the run's context done it does not start.
		text, isErr = f.toolID(ctx, "toolu_q3", "asm_tls_inspect", `{"host":"www.asm-t.example"}`)
		emit(asmToolResult("toolu_q3", "asm_tls_inspect", isErr, text))
		if !isErr {
			return errors.New("asm_tls_inspect ran after the deadline")
		}
		return ctx.Err()
	})
	run := f.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunPartial || run.StopReason != "window_closed" {
		t.Fatalf("run: %s %s", run.Status, run.StopReason)
	}
	got := f.artifact(run, "actions.log")
	for _, want := range []string{
		"tool=asm_port_scan interrupted WINDOW_CLOSED not_started host=www.asm-t.example",
		"tool=asm_dns_query interrupted WINDOW_CLOSED not_started host=cdn.asm-t.example",
		"tool=asm_tls_inspect interrupted WINDOW_CLOSED not_started host=www.asm-t.example",
	} {
		if asmLines(got, want) != 1 {
			t.Errorf("want one line %q in actions.log:\n%s", want, got)
		}
	}
	if n := asmLines(got, "not_started"); n != 3 {
		t.Errorf("%d not_started lines, want 3:\n%s", n, got)
	}
	c := parseASMCounters(run.Counters)
	if c["interrupted"] != 3 || c["interrupted_not_started"] != 3 || int(c["interrupted"]) != asmLines(got, " interrupted ") {
		t.Errorf("counters %v, actions.log:\n%s", c, got)
	}
	// One interrupted line per interrupted ASM tool_result of the conversation that has an id.
	asmErr := 0
	for id := range f.asmErrorResults(convID) {
		if strings.HasPrefix(id, "toolu_q") {
			asmErr++
		}
	}
	if asmErr != asmLines(got, " interrupted ") {
		t.Errorf("%d interrupted tool results, %d interrupted lines", asmErr, asmLines(got, " interrupted "))
	}
	if sum := f.artifact(run, "summary.md"); !strings.Contains(sum, "- Interrupted at window close: 3 tool calls (3 never started)\n") {
		t.Errorf("summary.md:\n%s", sum)
	}
	if strings.Contains(logs.String(), "counters: context deadline exceeded") {
		t.Errorf("server log: %s", logs.String())
	}
}

// AC7: twelve scans running in parallel are cut at the deadline, one queued call never starts and one queued call
// tries to start after settling began; every call is counted exactly once.
func TestASMInterruptedParallelScansCountedOnce(t *testing.T) {
	logs := asmCaptureLog(t)
	f := newRunFixture(t, nil)
	f.shortWindow(3 * time.Second)
	f.modelOnly() // the subject is the model's own calls at the window's end
	const scans = 12
	var dials atomic.Int32
	f.s.asmRT().dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		dials.Add(1)
		<-ctx.Done() // in flight until the run's deadline
		return nil, ctx.Err()
	}
	var late sync.WaitGroup
	t.Cleanup(late.Wait)
	scan := `{"host":"www.asm-t.example"}`
	f.driveEmit(func(ctx context.Context, c *db.Conversation, emit func(db.Activity)) error {
		if text, isErr := f.toolID(ctx, "toolu_rec", "asm_record_asset", scan); isErr {
			return errors.New(text)
		}
		for i := range scans {
			emit(asmToolUse(fmt.Sprintf("toolu_s%d", i), "asm_port_scan", scan))
		}
		emit(asmToolUse("toolu_q0", "asm_port_scan", scan))
		emit(asmToolUse("toolu_q1", "asm_port_scan", scan))
		var wg sync.WaitGroup
		for i := range scans {
			wg.Add(1)
			go func() {
				defer wg.Done()
				id := fmt.Sprintf("toolu_s%d", i)
				text, isErr := f.toolID(ctx, id, "asm_port_scan", scan)
				emit(asmToolResult(id, "asm_port_scan", isErr, text))
			}()
		}
		led := f.ledgerFor(ctx, c)
		if led == nil || !asmWaitFor(2*time.Second, func() bool { n, _ := led.state(); return n == scans }) {
			return errors.New("the scans did not all start before the deadline")
		}
		<-ctx.Done()
		wg.Wait()
		emit(asmToolResult("toolu_q0", "asm_port_scan", true, "tool execution interrupted"))
		emit(asmToolResult("toolu_q1", "asm_port_scan", true, "tool execution interrupted"))
		// q1 enters asmCall once settling began: it is not logged again.
		late.Add(1)
		go func() {
			defer late.Done()
			if !asmWaitFor(5*time.Second, func() bool { _, s := led.state(); return s }) {
				return
			}
			_, _ = f.toolID(context.WithoutCancel(ctx), "toolu_q1", "asm_port_scan", scan)
		}()
		return ctx.Err()
	})
	run := f.mustRun(ASMRunRequest{})
	late.Wait()
	if dials.Load() == 0 {
		t.Fatal("no scan dialled")
	}
	got := f.artifact(f.reload(run), "actions.log")
	run = f.reload(run)
	if n := asmLines(got, "tool=asm_port_scan interrupted WINDOW_CLOSED host="); n != scans {
		t.Errorf("%d cut scans, want %d:\n%s", n, scans, got)
	}
	if n := asmLines(got, "tool=asm_port_scan interrupted WINDOW_CLOSED not_started"); n != 2 {
		t.Errorf("%d not-started scans, want 2:\n%s", n, got)
	}
	if n := asmLines(got, "tool=asm_port_scan"); n != scans+2 {
		t.Errorf("%d asm_port_scan lines, want exactly one per call (%d):\n%s", n, scans+2, got)
	}
	c := parseASMCounters(run.Counters)
	if c["interrupted"] != scans+2 || c["interrupted_not_started"] != 2 || int(c["interrupted"]) != asmLines(got, " interrupted ") {
		t.Errorf("counters %v", c)
	}
	if c["tool_calls"] != scans+1 { // the record and the twelve scans; the late call took nothing
		t.Errorf("tool_calls %d", c["tool_calls"])
	}
	if n := strings.Count(logs.String(), "late tool result after finalize: tool=asm_port_scan not started"); n != 1 {
		t.Errorf("late call logged %d times:\n%s", n, logs.String())
	}
	if strings.Contains(logs.String(), "counters: context deadline exceeded") {
		t.Errorf("server log: %s", logs.String())
	}
}

// AC9: the interrupted line is in summary.md when interrupted > 0, and the summary is unchanged otherwise.
func TestASMInterruptedSummaryLine(t *testing.T) {
	ses := &asmSession{run: &db.ASMRun{ID: 7}, sched: &db.ASMSchedule{Name: "s", SummaryLanguage: "en"}}
	now := time.Date(2026, 12, 8, 5, 0, 0, 0, time.UTC)
	base := asmSummary(ses, db.ASMRunPartial, "window_closed", now, true, asm.Result{}, asmCounters{"tool_calls": 4}, "n", nil)
	zero := asmSummary(ses, db.ASMRunPartial, "window_closed", now, true, asm.Result{}, asmCounters{"tool_calls": 4, "interrupted": 0, "interrupted_not_started": 0}, "n", nil)
	if base != zero || strings.Contains(base, "Interrupted") {
		t.Fatalf("summary changed with no interruption:\n%s\n---\n%s", base, zero)
	}
	got := asmSummary(ses, db.ASMRunPartial, "window_closed", now, true, asm.Result{}, asmCounters{"tool_calls": 4, "interrupted": 5, "interrupted_not_started": 2}, "n", nil)
	want := "- Tool calls: 4, refusals: 0\n- Interrupted at window close: 5 tool calls (2 never started)\n"
	if !strings.Contains(got, want) || strings.Replace(got, "- Interrupted at window close: 5 tool calls (2 never started)\n", "", 1) != base {
		t.Fatalf("summary:\n%s", got)
	}
}

// asmHoldDial is a dialer that ignores cancellation: it returns only when released.
type asmHoldDial struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	freed   sync.Once
	// missed is closed, with why set, when the held scan returned without reaching the dial (#740): nothing would
	// ever close entered then.
	missed  chan struct{}
	why     string
	started time.Time
}

// asmHeldWait bounds every wait of the held-scan harness for the dial (#740). It is far above the time the scan needs
// to reach the dial; a wait that runs out fails the test with what the scan did instead of hanging the package.
const asmHeldWait = 30 * time.Second

func newASMHoldDial() *asmHoldDial {
	return &asmHoldDial{entered: make(chan struct{}), release: make(chan struct{}), missed: make(chan struct{}), started: time.Now()}
}

// free releases the held dial; it may be called more than once (the test, then its cleanup).
func (h *asmHoldDial) free() { h.freed.Do(func() { close(h.release) }) }

// miss records that the held scan returned without reaching the dial, with its result.
func (h *asmHoldDial) miss(why string) {
	h.why = why
	close(h.missed)
}

// waitEntered waits, at most asmHeldWait, until the held scan is in the dial. It reports why not: the scan returned
// first (with its result), or the wait ran out. It never blocks for longer than asmHeldWait.
func (h *asmHoldDial) waitEntered(ctx context.Context) error {
	t := time.NewTimer(asmHeldWait)
	defer t.Stop()
	select {
	case <-h.entered:
		return nil
	case <-h.missed:
		return fmt.Errorf("the held scan returned %v after its start without reaching the dial: %s", time.Since(h.started).Round(time.Millisecond), h.why)
	case <-t.C:
		return fmt.Errorf("the held scan did not reach the dial within %v (ctx err %v)", asmHeldWait, ctx.Err())
	}
}

// mustEnter is waitEntered for the test goroutine: it fails the test instead of returning the reason.
func (h *asmHoldDial) mustEnter(t *testing.T) {
	t.Helper()
	if err := h.waitEntered(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (h *asmHoldDial) dial(context.Context, string, string) (net.Conn, error) {
	h.once.Do(func() { close(h.entered) })
	<-h.release
	return nil, errors.New("connection refused")
}

// asmHeldScan drives a run whose one scan is in a dial that ignores cancellation when the window ends; the driver
// returns at the window's end, as the harness does, and the scan goes on in its own goroutine.
//
// The run's window is generous (asmSettleTestWindow of real time) and the driver ends it itself once the scan is in the
// dial (#740): the run's clock is moved to the window's end and the run's context is cancelled with the cause the
// deadline would give (DeadlineExceeded), as in TestASMSettleAfterModelFinished (#445). With a window of a few seconds
// of real time, a loaded host could spend it before the scan reached the dial: the scan was then cut before it
// started, nothing closed h.entered and the driver waited for it forever. Every wait for the dial is bounded
// (asmHeldWait) and fails with what the scan did instead.
func asmHeldScan(t *testing.T, f *asmFixture, h *asmHoldDial, done *sync.WaitGroup) {
	t.Cleanup(h.free) // a test that fails before it releases the dial leaves no scan blocked in it
	f.s.asmRT().dial = h.dial
	f.s.asmRT().connectTimeout = time.Minute
	scan := `{"host":"www.asm-t.example"}`
	f.driveEmit(func(ctx context.Context, c *db.Conversation, emit func(db.Activity)) error {
		if text, isErr := f.toolID(ctx, "toolu_rec", "asm_record_asset", scan); isErr {
			return errors.New(text)
		}
		emit(asmToolUse("toolu_scan", "asm_port_scan", scan))
		done.Add(1)
		go func() {
			defer done.Done()
			text, isErr := f.toolID(ctx, "toolu_scan", "asm_port_scan", scan)
			select {
			case <-h.entered:
			default: // the scan never reached the dial: say why, so no wait of the harness is left without an end
				h.miss(fmt.Sprintf("isErr=%v ctx=%v cause=%v result=%s", isErr, ctx.Err(), context.Cause(ctx), text))
			}
			emit(asmToolResult("toolu_scan", "asm_port_scan", isErr, text))
		}()
		if err := h.waitEntered(ctx); err != nil {
			return err // the run ends; the test fails on the same reason (mustEnter)
		}
		// The window ends now, with the scan in the dial: on the run's clock, and as the deadline of the run's context.
		f.clock.set(asmTestWindowEnd)
		acct := asmTokensFrom(ctx)
		if acct == nil || acct.cancel == nil {
			return errors.New("the run's context has no cancel")
		}
		acct.cancel(context.DeadlineExceeded)
		<-ctx.Done()
		return ctx.Err()
	})
}

// AC10: the run's end waits for a call still running, so its line and counters are in what asmFinalize stores; a write
// in progress when settling starts is fully counted, and a write after settling is fully late.
func TestASMFinalizeWaitsForInflightCalls(t *testing.T) {
	t.Run("waits for the call", func(t *testing.T) {
		f := newRunFixture(t, nil)
		f.shortWindow(asmSettleTestWindow) // asmHeldScan ends the window once the scan is in the dial (#740)
		// The subject is the model's call in flight (the pipeline's: TestASMPipelineFinalizeBoundsAHeldScan).
		f.modelOnly()
		f.s.asmRT().settleGrace = 20 * time.Second
		h := newASMHoldDial()
		var scans sync.WaitGroup
		asmHeldScan(t, f, h, &scans)
		run, err := f.start(ASMRunRequest{})
		if err != nil {
			t.Fatal(err)
		}
		h.mustEnter(t)
		// Release the dial once the run's end is settling, that is, waiting for the scan.
		if !asmWaitFor(10*time.Second, func() bool {
			led := f.s.asmRT().ledgerOf(run.ID)
			if led == nil {
				return false
			}
			_, s := led.state()
			return s
		}) {
			t.Fatal("the run's end did not start settling")
		}
		h.free()
		run = f.runDone(run)
		scans.Wait()
		stored, err := f.s.m.pg.GetASMRunArtifact(context.Background(), run.ID, "actions.log")
		if err != nil {
			t.Fatal(err)
		}
		if asmLines(string(stored.Content), "tool=asm_port_scan interrupted WINDOW_CLOSED host=") != 1 {
			t.Fatalf("actions.log:\n%s", stored.Content)
		}
		if c := parseASMCounters(run.Counters); c["interrupted"] != 1 || c["interrupted_not_started"] != 0 {
			t.Fatalf("counters %v", c)
		}
		if sum := f.artifact(run, "summary.md"); !strings.Contains(sum, "- Interrupted at window close: 1 tool calls (0 never started)\n") {
			t.Fatalf("summary.md:\n%s", sum)
		}
	})

	t.Run("write in progress when settling starts", func(t *testing.T) {
		logs := asmCaptureLog(t)
		f := newASMFixture(t, "")
		ctx, run := f.run()
		ses, err := f.s.asmSessionFor(ctx)
		if err != nil {
			t.Fatal(err)
		}
		led := f.s.asmRT().openLedger(run.ID)
		buf, err := f.s.asmBuf(ctx, run.ID)
		if err != nil {
			t.Fatal(err)
		}
		buf.mu.Lock() // the write below stops inside, holding the ledger
		wrote := make(chan struct{})
		go func() {
			defer close(wrote)
			f.s.asmLog(ctx, ses, "asm_dns_query", "ok in progress", asmCounters{"active_probes": 1})
		}()
		if !asmWaitFor(5*time.Second, func() bool {
			if led.mu.TryLock() {
				led.mu.Unlock()
				return false
			}
			return true
		}) {
			t.Fatal("the write did not start")
		}
		dctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		settled := make(chan struct{})
		go func() {
			defer close(settled)
			f.s.asmSettleCalls(context.Background(), run, dctx)
		}()
		time.Sleep(50 * time.Millisecond)
		buf.mu.Unlock()
		<-wrote
		<-settled
		got := f.artifact(run, "actions.log")
		if asmLines(got, "tool=asm_dns_query ok in progress") != 1 {
			t.Fatalf("the write in progress was not fully done: %q", got)
		}
		if c := parseASMCounters(f.reload(run).Counters); c["active_probes"] != 1 {
			t.Fatalf("counters %v", c)
		}
		// After settling, a write is late: no line, no counter, one server log line.
		f.s.asmLog(ctx, ses, "asm_dns_query", "ok too late", asmCounters{"active_probes": 1})
		if got := f.artifact(run, "actions.log"); strings.Contains(got, "too late") {
			t.Fatalf("a late write reached actions.log: %q", got)
		}
		if c := parseASMCounters(f.reload(run).Counters); c["active_probes"] != 1 {
			t.Fatalf("a late write changed the counters: %v", c)
		}
		if n := strings.Count(logs.String(), fmt.Sprintf("[asm] run=%d late tool result after finalize: tool=asm_dns_query ok too late", run.ID)); n != 1 {
			t.Fatalf("server log:\n%s", logs.String())
		}
	})
}

// AC10: a call that returns after the grace and after asmDropBuf changes neither the stored counters nor the stored
// actions.log, and leaves one server log line.
func TestASMLateCallAfterDropBuf(t *testing.T) {
	logs := asmCaptureLog(t)
	f := newRunFixture(t, nil)
	// asmHeldScan ends the window once the scan is in the dial (#740).
	f.shortWindow(asmSettleTestWindow)
	f.modelOnly() // the subject is the model's own call at the window's end
	f.s.asmRT().settleGrace = 200 * time.Millisecond
	h := newASMHoldDial()
	var scans sync.WaitGroup
	asmHeldScan(t, f, h, &scans)
	run := f.mustRun(ASMRunRequest{})
	h.mustEnter(t) // else the run below did not hold a scan at its end, and the test would prove nothing
	if run.Status != db.ASMRunPartial {
		t.Fatalf("run %s %s", run.Status, run.StopReason)
	}
	read := func() (string, string, json.RawMessage) {
		lg, err := f.s.m.pg.GetASMRunArtifact(context.Background(), run.ID, "actions.log")
		if err != nil {
			t.Fatal(err)
		}
		sum, err := f.s.m.pg.GetASMRunArtifact(context.Background(), run.ID, "summary.md")
		if err != nil {
			t.Fatal(err)
		}
		return string(lg.Content), string(sum.Content), f.reload(run).Counters
	}
	log0, sum0, c0 := read()
	if f.s.asmRT().ledgerOf(run.ID) == nil || !f.s.asmRT().ledgerOf(run.ID).dropped.Load() {
		t.Fatal("the run's ledger was not closed when its buffer was dropped")
	}
	h.free() // the scan returns after the run's end
	scans.Wait()
	log1, sum1, c1 := read()
	if log1 != log0 || sum1 != sum0 || string(c1) != string(c0) {
		t.Fatalf("a late call changed the stored run:\n%s\n%s\n%s -> %s", log0, log1, c0, c1)
	}
	if strings.Contains(log1, "tool=asm_port_scan") {
		t.Fatalf("the late scan is in actions.log:\n%s", log1)
	}
	if n := strings.Count(logs.String(), fmt.Sprintf("[asm] run=%d late tool result after finalize: tool=asm_port_scan", run.ID)); n != 1 {
		t.Fatalf("server log:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), "counters: context deadline exceeded") {
		t.Errorf("server log: %s", logs.String())
	}
}

// AC10b: when asm_finish_run already ended the run, settling writes no line and no counter, only server log lines.
//
// The window is generous (asmSettleTestWindow of real time), so the calls before asm_finish_run never race it under load
// (#445). Once the run is finished, the driver ends the window itself instead of waiting for it: the run's clock is moved
// to the window's end and the run's context is cancelled with the cause the deadline would give (DeadlineExceeded), so
// the settle sees exactly the window end. The test still waits for the settle (the run's goroutine) and fails if it does
// not happen, or happens with another reason or twice.
func TestASMSettleAfterModelFinished(t *testing.T) {
	logs := asmCaptureLog(t)
	f := newRunFixture(t, nil)
	f.shortWindow(asmSettleTestWindow)
	f.modelOnly() // the subject is the model's own call at the window's end
	f.driveEmit(func(ctx context.Context, c *db.Conversation, emit func(db.Activity)) error {
		if err := f.callAll(ctx, asmHappy...); err != nil {
			return err
		}
		emit(asmToolUse("toolu_q", "asm_port_scan", `{"host":"www.asm-t.example"}`))
		if text, isErr := f.toolID(ctx, "toolu_fin", "asm_finish_run", `{"summary":"done"}`); isErr {
			return errors.New(text)
		}
		// The window ends now: on the run's clock, and as the deadline of the run's context.
		f.clock.set(time.Date(2026, 12, 8, 5, 0, 0, 0, time.UTC))
		acct := asmTokensFrom(ctx)
		if acct == nil || acct.cancel == nil {
			return errors.New("the run's context has no cancel")
		}
		acct.cancel(context.DeadlineExceeded)
		<-ctx.Done()
		emit(asmToolResult("toolu_q", "asm_port_scan", true, "tool execution interrupted"))
		return ctx.Err()
	})
	run := f.mustRun(ASMRunRequest{})
	if run.Status != db.ASMRunComplete {
		t.Fatalf("run %s %s", run.Status, run.StopReason)
	}
	got := f.artifact(run, "actions.log")
	if strings.Contains(got, "not_started") || strings.Contains(got, "interrupted") {
		t.Fatalf("actions.log of a finished run:\n%s", got)
	}
	c := parseASMCounters(run.Counters)
	if c["interrupted"] != 0 || c["interrupted_not_started"] != 0 {
		t.Fatalf("counters %v", c)
	}
	if sum := f.artifact(run, "summary.md"); strings.Contains(sum, "Interrupted") {
		t.Fatalf("summary.md:\n%s", sum)
	}
	if n := strings.Count(logs.String(), fmt.Sprintf("[asm] run=%d late tool result after finalize: tool=asm_port_scan interrupted WINDOW_CLOSED not_started host=www.asm-t.example", run.ID)); n != 1 {
		t.Fatalf("server log:\n%s", logs.String())
	}
}

// asmSettleTestWindow is the real time a settle test's run has before its window ends: generous, so that the calls
// made before the test ends the window itself never race it on a loaded host.
const asmSettleTestWindow = 2 * time.Minute

// Settling runs once: a second call (a retry of the run's end) adds no line and no counter.
func TestASMSettleIsIdempotent(t *testing.T) {
	f := newASMFixture(t, "")
	_, run := f.run()
	led := f.s.asmRT().openLedger(run.ID)
	led.note(asmToolUse("toolu_a", "asm_ct_lookup", `{"domain":"asm-t.example"}`), false)
	led.note(asmToolUse("", "asm_ct_lookup", `{"domain":"asm-t.example"}`), false) // no id: no entry
	led.note(asmToolResult("toolu_a", "asm_ct_lookup", true, "interrupted"), true)
	led.note(asmToolResult("", "asm_ct_lookup", true, "interrupted"), true)
	if len(led.requested) != 1 || len(led.errAfterDone) != 1 {
		t.Fatalf("ledger %v %v", led.requested, led.errAfterDone)
	}
	dctx, cancel := context.WithCancelCause(context.Background())
	cancel(errASMTokenBudget)
	for range 2 {
		f.s.asmSettleCalls(context.Background(), run, dctx)
	}
	got := f.artifact(run, "actions.log")
	if asmLines(got, "tool=asm_ct_lookup interrupted TOKEN_BUDGET not_started host=asm-t.example") != 1 || asmLines(got, "not_started") != 1 {
		t.Fatalf("actions.log:\n%s", got)
	}
	if c := parseASMCounters(f.reload(run).Counters); c["interrupted"] != 1 || c["interrupted_not_started"] != 1 {
		t.Fatalf("counters %v", c)
	}
}
