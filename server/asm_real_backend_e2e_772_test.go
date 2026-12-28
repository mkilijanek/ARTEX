package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

// rbeTaskFindingsFixture is the #772 part of the real-backend manifest: ASM tasks with no graph whose runs' findings
// are rows of the findings table (web/e2e-real/asm-772-task-findings.spec.ts).
type rbeTaskFindingsFixture struct {
	Schedule int64 `json:"schedule"`
	// Task holds two findings, Other one (another run of the schedule), Empty none, Large LargeCount (more than a
	// page of the task view).
	Task       int64 `json:"task"`
	Other      int64 `json:"other"`
	Empty      int64 `json:"empty"`
	Large      int64 `json:"large"`
	LargeCount int   `json:"large_count"`
	// Linked is a task (not an ASM run's) whose direct source is Task: it inherits Task's findings, read-only.
	Linked int64 `json:"linked"`
	// Findings maps each task but Large (as a string) to its findings: finding id -> title.
	Findings map[string]map[string]string `json:"findings"`
}

// rbeSeedTaskFindings seeds schedule g (created through the API, disabled) with three finished runs, each with its task
// created by asmCreateTask and linked through asm_runs.task_id, and writes the runs' findings rows with the call and
// arguments asmWriteRows uses (AddFinding, no node, worker "asm", class "asm_<class>"). The backend tests
// (asm_task_findings_772_test.go) drive asmWriteRows itself; this fixture only needs its rows, without a network stage.
func rbeSeedTaskFindings(t *testing.T, ctx context.Context, s *Server,
	request func(string, string, string) *httptest.ResponseRecorder) *rbeTaskFindingsFixture {
	t.Helper()
	pg := s.m.pg
	body, _ := json.Marshal(map[string]any{"name": "rbe-g task findings", "cron": "0 3 * * *", "timezone": "UTC",
		"window_start": "01:00", "window_end": "05:00", "scope": map[string]any{"seed_domains": []string{"rbe-g.example"}},
		"limits": map[string]any{"user_agent": "ASM-agent/1.0 (+mailto:soc@rbe-g.example)"}})
	w := request(http.MethodPost, "/api/asm/schedules", string(body))
	if w.Code != http.StatusCreated {
		t.Fatalf("create the task-findings schedule = %d %s", w.Code, w.Body)
	}
	var sched db.ASMSchedule
	if err := json.Unmarshal(w.Body.Bytes(), &sched); err != nil {
		t.Fatal(err)
	}
	fx := &rbeTaskFindingsFixture{Schedule: sched.ID, Findings: map[string]map[string]string{}}
	at := time.Date(2026, 12, 20, 3, 10, 0, 0, time.UTC)
	type row struct{ class, title, severity string }
	seed := func(rows []row) int64 {
		at = at.Add(24 * time.Hour)
		fin := at.Add(30 * time.Minute)
		run, err := pg.CreateASMRun(ctx, db.ASMRun{ScheduleID: sched.ID, Status: db.ASMRunComplete, Complete: true,
			StartedAt: at, FinishedAt: &fin})
		if err != nil {
			t.Fatal(err)
		}
		task, err := s.asmCreateTask(&sched, run, at)
		if err != nil {
			t.Fatal(err)
		}
		tid, _ := strconv.ParseInt(task.ID, 10, 64)
		if _, err := pg.Exec(`UPDATE asm_runs SET task_id = $2 WHERE id = $1`, run.ID, tid); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, r := range rows {
			id, err := pg.AddFinding(tid, 0, "asm_"+r.class, r.title, r.severity, r.title+" (ticket summary)",
				"synthetic evidence: "+r.title, "asm", nil)
			if err != nil {
				t.Fatal(err)
			}
			got[strconv.FormatInt(id, 10)] = r.title
		}
		if len(rows) <= 10 {
			fx.Findings[strconv.FormatInt(tid, 10)] = got
		}
		return tid
	}
	fx.Task = seed([]row{{"exposed_admin_console", "rbe-g admin console exposed", "high"},
		{"exposed_sensitive_file", "rbe-g git config exposed", "critical"}})
	fx.Other = seed([]row{{"exposed_rdp", "rbe-g other run RDP open", "critical"}})
	fx.Empty = seed(nil)
	fx.LargeCount = 205
	large := make([]row, fx.LargeCount)
	for i := range large {
		large[i] = row{"exposed_rdp", fmt.Sprintf("rbe-g large %03d", i), "high"}
	}
	fx.Large = seed(large)
	// Created as asmCreateTask does, keeping the manager's active task as it was.
	s.m.mu.RLock()
	prev := s.m.active
	s.m.mu.RUnlock()
	linked, err := s.m.CreateTaskWithOptions("rbe-g linked task", "reads the findings of an ASM task",
		db.TaskCreateOptions{SourceTaskIDs: []int64{fx.Task}})
	if err != nil {
		t.Fatal(err)
	}
	s.m.mu.Lock()
	s.m.active = prev
	s.m.mu.Unlock()
	fx.Linked, _ = strconv.ParseInt(linked.ID, 10, 64)
	return fx
}
