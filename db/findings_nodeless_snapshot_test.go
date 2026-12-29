package db

import (
	"context"
	"testing"
)

// TestFindingsWithoutNodePageAndVersionShareOneSnapshot: a change committed between the page query and the count
// query of TaskFindingsWithoutNode (here a status edit and a new row, on another connection, through the test hook)
// is seen by neither: the page, the counts and the version all describe the snapshot before it, so a client cannot
// keep a page of old rows under the new version (#783 review). The next read sees the change and a new version.
func TestFindingsWithoutNodePageAndVersionShareOneSnapshot(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := context.Background()

	tk, err := d.CreateTask("nodeless snapshot test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	// Removed before the task (whose deletion would leave them with a NULL task_id).
	defer d.Exec(`DELETE FROM findings WHERE task_id=$1`, tk.ID)
	var first int64
	for i, title := range []string{"row 0", "row 1", "row 2"} {
		id, err := d.AddFinding(tk.ID, 0, "asm_exposed_rdp", title, "high", "summary", "evidence", "asm", nil)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = id
		}
	}
	tasks := []int64{tk.ID}
	before, err := d.TaskFindingsWithoutNode(ctx, tasks, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(before.Findings) != 3 || before.Counts[tk.ID] != 3 || before.Version == "" {
		t.Fatalf("before: %d rows, count %d, version %q", len(before.Findings), before.Counts[tk.ID], before.Version)
	}

	fired := false
	nodelessBetweenReads = func() {
		if fired {
			return
		}
		fired = true
		if _, err := d.ExecContext(ctx, `UPDATE findings SET status='confirmed' WHERE id=$1`, first); err != nil {
			t.Error(err)
		}
		if _, err := d.AddFinding(tk.ID, 0, "asm_exposed_rdp", "row 3", "high", "summary", "evidence", "asm", nil); err != nil {
			t.Error(err)
		}
	}
	defer func() { nodelessBetweenReads = nil }()
	during, err := d.TaskFindingsWithoutNode(ctx, tasks, nil, 10)
	nodelessBetweenReads = nil
	if err != nil {
		t.Fatal(err)
	}
	if !fired {
		t.Fatal("the hook did not run")
	}
	if len(during.Findings) != 3 || during.Counts[tk.ID] != 3 || during.Version != before.Version {
		t.Fatalf("read across a concurrent commit: %d rows, count %d, version %s (snapshot before: 3, 3, %s)",
			len(during.Findings), during.Counts[tk.ID], during.Version, before.Version)
	}
	for _, f := range during.Findings {
		if f.ID == first && f.Status == "confirmed" {
			t.Fatal("the page saw the status committed after its snapshot")
		}
	}

	after, err := d.TaskFindingsWithoutNode(ctx, tasks, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Findings) != 4 || after.Counts[tk.ID] != 4 || after.Version == before.Version {
		t.Fatalf("after: %d rows, count %d, version %s (before %s)", len(after.Findings), after.Counts[tk.ID], after.Version, before.Version)
	}
}
