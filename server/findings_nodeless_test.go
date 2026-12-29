package server

import (
	"encoding/json"
	"strconv"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// ASM runs store findings without a graph node. The per-task list must show them next to the node-based ones, once each,
// and a task that inherits from the ASM task must show them as inherited and read-only, with a detail link that opens.
func TestTaskFindingsIncludeNodelessFindings(t *testing.T) {
	a := newAssigneeAPI(t)
	pg := a.s.m.pg
	taskID := strconv.FormatInt(a.taskID, 10)
	add := func(task int64, name string) string {
		id, err := pg.AddFinding(task, 0, "asm_certificate_expired_or_untrusted", name, "high", "s", "e", "asm", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = pg.DeleteFinding(id) })
		return strconv.FormatInt(id, 10)
	}
	newTask := func(name string, opts db.TaskCreateOptions) (string, int64) {
		task, err := a.s.m.CreateTaskWithOptions(name, "fixture", opts)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := strconv.ParseInt(task.ID, 10, 64)
		t.Cleanup(func() { _ = pg.DeleteTask(id) })
		return task.ID, id
	}
	_, otherID := newTask("unrelated asm task", db.TaskCreateOptions{})
	child, _ := newTask("inherits the asm task", db.TaskCreateOptions{SourceTaskIDs: []int64{a.taskID}})
	asm := add(a.taskID, "TLS certificate does not cover the host name")
	add(otherID, "finding of another task")
	noded := strconv.FormatInt(a.finding, 10)

	list := func(task string) map[string]FindingDTO {
		t.Helper()
		w := a.get("/api/exploration/findings?task=" + task)
		var items []FindingDTO
		if err := json.Unmarshal(w.Body.Bytes(), &items); w.Code != 200 || err != nil {
			t.Fatalf("list %s: %d %v %s", task, w.Code, err, w.Body)
		}
		byFinding, ids := map[string]FindingDTO{}, map[string]bool{}
		for _, d := range items {
			if ids[d.ID] {
				t.Fatalf("task %s: duplicate id %q", task, d.ID)
			}
			ids[d.ID], byFinding[d.FindingID] = true, d
		}
		if len(items) != 2 || len(byFinding) != 2 {
			t.Fatalf("task %s: want the node finding and the asm finding, got %+v", task, items)
		}
		return byFinding
	}

	own := list(taskID)
	if d := own[asm]; d.ID != "f"+asm || d.TaskID != taskID || d.Inherited || d.Severity != "high" || d.Status != db.FindingPending {
		t.Fatalf("own asm finding: %+v", d)
	}
	if d, ok := own[noded]; !ok || d.ID == "f"+noded {
		t.Fatalf("node finding: %+v", d)
	}
	inherited := list(child)
	if d := inherited[asm]; !d.Inherited || d.SourceTaskID != taskID || d.TaskID != taskID {
		t.Fatalf("inherited asm finding: %+v", d)
	}
	if w := a.get("/api/exploration/findings/" + asm + "?context_task=" + child); w.Code != 200 {
		t.Fatalf("detail through the inheriting task: %d %s", w.Code, w.Body)
	}
}
