package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

// add_task_scope from the planner / main agent records scope for coverage and reads
// only: the row must not carry a source the sandbox egress builder grants (agent,
// manual). Only the round-0 goal decomposer, which reads the operator's task text,
// writes egress-granting rows (#842, GHSA-mvhp-mp8r-5j48).
func TestAddTaskScopeSourceByAgent(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	task, err := d.CreateTaskWithOptions("scope-src-"+suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()

	call := func(worker string, entries []map[string]string) map[string]any {
		t.Helper()
		ts := NewToolSet(nil, "")
		ts.SetAssetStore(d.Assets(), d.Companies())
		ts.taskID = task.ID
		ts.worker = worker
		raw, _ := json.Marshal(map[string]any{"entries": entries, "reason": "test"})
		res, err := ts.addTaskScope().Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatalf("add_task_scope (%s): %v", worker, err)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return out
	}
	source := func(netStr, domain string) string {
		t.Helper()
		var src string
		if err := d.QueryRow(`SELECT source FROM task_scope WHERE task_id=$1 AND COALESCE(net::text,'')=$2 AND COALESCE(domain,'')=$3`,
			task.ID, netStr, domain).Scan(&src); err != nil {
			t.Fatalf("read %s%s: %v", netStr, domain, err)
		}
		return src
	}

	// Planner and main agent ("" worker on the planner/main tool sets): coverage only.
	for _, worker := range []string{"", "planner", "main", "work#3"} {
		call(worker, []map[string]string{
			{"kind": "cidr", "value": "203.0.113.0/24"},
			{"kind": "root_domain", "value": "planner-" + suffix + ".example"},
		})
		if got := source("203.0.113.0/24", ""); got != "auto" {
			t.Fatalf("worker %q: cidr row source=%q, want auto (no egress)", worker, got)
		}
		if got := source("", "planner-"+suffix+".example"); got != "auto" {
			t.Fatalf("worker %q: domain row source=%q, want auto (no egress)", worker, got)
		}
	}

	// An over-broad value is refused for every agent, the goal decomposer included.
	for _, worker := range []string{"goals", "planner"} {
		out := call(worker, []map[string]string{{"kind": "cidr", "value": "0.0.0.0/0"}, {"kind": "root_domain", "value": "com"}})
		if errs, _ := out["errors"].(map[string]any); len(errs) != 2 {
			t.Fatalf("worker %q: over-broad values not refused: %v", worker, out)
		}
	}
	var wide int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND (net='0.0.0.0/0'::cidr OR domain='com')`, task.ID).Scan(&wide); err != nil {
		t.Fatal(err)
	}
	if wide != 0 {
		t.Fatalf("%d over-broad rows stored", wide)
	}

	// The goal decomposer registers the operator's task-text targets: egress-granting.
	call("goals", []map[string]string{{"kind": "cidr", "value": "198.51.100.0/24"}})
	if got := source("198.51.100.0/24", ""); got != "agent" {
		t.Fatalf("goal decomposer row source=%q, want agent", got)
	}
	// ...and it promotes a planner-recorded row of the same value.
	call("goals", []map[string]string{{"kind": "cidr", "value": "203.0.113.0/24"}})
	if got := source("203.0.113.0/24", ""); got != "agent" {
		t.Fatalf("goal decomposer did not promote the planner row: source=%q", got)
	}
}
