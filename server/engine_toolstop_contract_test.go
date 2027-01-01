package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/sandbox"
)

// #940, the owner's contract: a stop that cannot be confirmed is never reported as a successful one. With
// ARTEX_SANDBOX=off the only evidence is a non-atomic /proc walk, so no path reports "confirmed", and every path that
// stops a task says what it found.

const toolStopAuditKey = "task_tool_stop_audit"

func leftIso() *fakeOffIso {
	return &fakeOffIso{on: true, err: fmt.Errorf("task: %w (2 processes left)", sandbox.ErrTaskProcessesLeft)}
}

// offModeTask is a server in ARTEX_SANDBOX=off with one task whose kill is answered by iso.
func offModeTask(t *testing.T, iso *fakeOffIso) (*Server, *Task) {
	t.Helper()
	s, task, _ := bridgeCommandServer(t)
	s.engine.SetSandbox(nil, sandbox.ModeOff, "")
	s.engine.offIso = iso
	return s, task
}

// A scan that found nothing (here: it missed a fork-then-parent-exit chain) is not a confirmation, in any state of
// isolation.
func TestOffModeStopIsNeverConfirmed(t *testing.T) {
	for name, iso := range map[string]*fakeOffIso{
		"isolation on, the scan found nothing":  {on: true},
		"isolation off, the scan found nothing": {proc: t.TempDir()},
	} {
		if got := offModeKillWith(iso, "5"); string(got.State) != "none_found" || got.Detail == "" {
			t.Errorf("%s: %+v, want none_found with its limits, never confirmed", name, got)
		}
	}
}

func auditedStop(t *testing.T, s *Server, action, taskID, state string) {
	t.Helper()
	raw, _, err := s.m.pg.GetSetting(toolStopAuditKey)
	if err != nil {
		t.Fatal(err)
	}
	var list []map[string]any
	_ = json.Unmarshal([]byte(raw), &list)
	for _, ev := range list {
		if ev["action"] == action && ev["task"] == taskID && ev["state"] == state {
			return
		}
	}
	t.Errorf("no audit entry action=%s task=%s state=%s in %q", action, taskID, state, raw)
}

func TestOffModeDeleteReportsAndAuditsNotConfirmed(t *testing.T) {
	s, task := offModeTask(t, leftIso())
	r := httptest.NewRequest(http.MethodDelete, "/api/tasks/"+task.ID, strings.NewReader("{}"))
	r.SetPathValue("id", task.ID)
	w := httptest.NewRecorder()
	s.pgDeleteTask(w, r)
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if ts, _ := got["tool_stop"].(map[string]any); ts["state"] != "not_confirmed" {
		t.Errorf("delete response %s, want tool_stop.state not_confirmed", w.Body)
	}
	auditedStop(t, s, "delete", task.ID, "not_confirmed")
}

// Archive runs in a background worker: its outcome goes on the archive job, which GET /api/task-archives returns, and
// into the audit log.
func TestOffModeArchiveReportsAndAuditsNotConfirmed(t *testing.T) {
	s, task := offModeTask(t, leftIso())
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	if err := s.m.SetTaskPaused(task.ID, true); err != nil { // only a paused or finished task can be archived
		t.Fatal(err)
	}
	s.ctx = context.Background() // the fixture's context is cancelled; the archive worker needs a live one
	job, err := s.m.pg.QueueTaskArchive(id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM task_archives WHERE id=$1`, job.ID) })
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatal(err)
	}
	done, err := s.m.pg.GetTaskArchive(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(done.Warnings), "not_confirmed") {
		t.Errorf("archive job warnings %s, want the not_confirmed stop", done.Warnings)
	}
	auditedStop(t, s, "archive", task.ID, "not_confirmed")
}

func batchPause(t *testing.T, s *Server, id string) map[string]any {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/api/tasks/control/batch", strings.NewReader(`{"task_ids":["`+id+`"],"action":"pause"}`))
	w := httptest.NewRecorder()
	s.controlTasksBatch(w, r)
	var got struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 || len(got.Items) != 1 {
		t.Fatalf("bulk pause: %d %s", w.Code, w.Body)
	}
	return got.Items[0]
}

func TestOffModeBulkPauseCarriesTheToolStop(t *testing.T) {
	s, task := offModeTask(t, leftIso())
	item := batchPause(t, s, task.ID)
	if ts, _ := item["tool_stop"].(map[string]any); item["ok"] != true || ts["state"] != "not_confirmed" {
		t.Errorf("bulk pause item %v, want ok with tool_stop.state not_confirmed", item)
	}
}

// A second pause of a paused task runs the kill again, so the operator can retry a stop that was not confirmed
// without resuming the task.
func TestOffModeSecondPauseKillsAgain(t *testing.T) {
	iso := leftIso()
	s, task := offModeTask(t, iso)
	batchPause(t, s, task.ID)
	item := batchPause(t, s, task.ID)
	if ts, _ := item["tool_stop"].(map[string]any); iso.called != 2 || item["ok"] != true || ts["state"] != "not_confirmed" {
		t.Errorf("second pause: %d kill calls, item %v, want 2 and the outcome", iso.called, item)
	}
}

// Required mode is unchanged: a second pause is refused, and nothing is killed or claimed.
func TestRequiredModeSecondPauseIsRefused(t *testing.T) {
	iso := leftIso()
	s, task := offModeTask(t, iso)
	s.engine.SetSandbox(nil, sandbox.ModeRequired, "")
	first := batchPause(t, s, task.ID)
	second := batchPause(t, s, task.ID)
	if _, has := first["tool_stop"]; has || second["ok"] == true || second["error"] != "task is already paused" || iso.called != 0 {
		t.Errorf("first %v, second %v, kill calls %d", first, second, iso.called)
	}
}

func TestOffModeChatBridgePauseSaysTheOutcome(t *testing.T) {
	s, task := offModeTask(t, leftIso())
	for _, want := range []string{"paused", "already paused"} {
		got := runBridgeCommand(t, s, "pause", task.ID)
		if !strings.Contains(got, want) || !strings.Contains(got, "NOT confirmed") {
			t.Errorf("reply %q, want %q and that the stop is NOT confirmed", got, want)
		}
	}
}

// Concurrent pauses of one task, first and repeated, are serialized and each one reports (-race).
func TestOffModeConcurrentRePause(t *testing.T) {
	iso := leftIso()
	s, task := offModeTask(t, iso)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := s.applyTaskControl(task, "pause")
			if err != nil || res.ToolStop == nil || res.ToolStop.State != StopNotConfirmed {
				t.Errorf("concurrent pause: %+v %v", res, err)
			}
		}()
	}
	wg.Wait()
	// Pauses that arrive while a kill runs share the next one (TestOffModeQueuedRePausesShareOneKill).
	if iso.called < 1 || iso.called > 8 {
		t.Errorf("%d kill calls, want 1 to 8", iso.called)
	}
}
