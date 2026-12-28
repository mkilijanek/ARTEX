package db

import (
	"context"
	"fmt"
	"testing"
)

// v089mWriteFinding stores a finding exactly as v0.8.9m's ASM writer did (asmWriteRows at the v0.8.9m tag 5f515ca4,
// server/asm_run.go:821, through that release's AddFinding, db/findings.go:111): no exploration node, the run's task,
// class "asm_<class>", worker "asm", the asset ids as JSON. Raw SQL on purpose, so the row does not depend on this
// tree's writer.
func v089mWriteFinding(t *testing.T, d *DB, taskID int64, class, title, severity, summary, evidence string, assetIDs string) int64 {
	t.Helper()
	var id int64
	if err := d.QueryRow(`INSERT INTO findings (task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids)
		VALUES ($1, NULL, $2, $3, $4, $5, $6, 'asm', $7) RETURNING id`,
		taskID, "asm_"+class, title, severity, summary, evidence, assetIDs).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// v089mTask stores a task as v0.8.9m left one (its exploration first), through the v0.8.9m schema.
func v089mTask(t *testing.T, d *DB, description, status string) (taskID, explorationID int64) {
	t.Helper()
	if err := d.QueryRow(`INSERT INTO explorations (goal) VALUES ($1) RETURNING id`, description).Scan(&explorationID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO tasks (description, goal, exploration_id, status) VALUES ($1, $1, $2, $3) RETURNING id`,
		description, explorationID, status).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	return taskID, explorationID
}

// v089mText is one text value of a query, to compare a state before and after the upgrade.
func v089mText(t *testing.T, d *DB, query string, args ...any) string {
	t.Helper()
	var s string
	if err := d.QueryRow(query, args...).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// The findings that ASM runs of v0.8.9m wrote (no graph node) are listed by the task view of this binary after the
// upgrade, with no rescan and no loss (#772, owner acceptance of variant A): a v0.8.9m database (migrations up to
// 5023) holds two ASM tasks, one with 205 findings (more than a page of the task view) of which some were triaged in
// v0.8.9m, one with 2, and a task that has the first as its direct source. This binary starts on it (the current
// migrations; none is added for this). Then:
//   - every finding row, run and task is byte for byte what v0.8.9m left (no rewrite, no state change, no rescan);
//   - paging db.TaskFindingsWithoutNode (the read behind the task view) lists each of the 205 findings exactly once,
//     with its id, task, class, title, severity, summary, evidence, worker and status, and none of the other task's;
//   - the version is the same on every page of the unchanged snapshot;
//   - the linked task still has the ASM task as its direct source, and its view lists those rows with the source's
//     task id, which the server marks inherited and read-only (server/asm_task_findings_772_test.go).
func TestUpgradeV089mASMFindingsVisibleInTaskView(t *testing.T) {
	tmp, seed := v089mStart(t, "v089mtaskview")
	h := seedV089mHistory(t, seed, "taskview", false)

	asmTask, _ := v089mTask(t, seed, "ASM run of the schedule taskview: passive discovery of the external attack surface", "done")
	otherTask, _ := v089mTask(t, seed, "ASM run of the schedule taskview: an earlier run", "done")
	linked, linkedExp := v089mTask(t, seed, "a task that reads the ASM task", "created")
	if _, err := seed.Exec(`UPDATE asm_runs SET task_id = $1 WHERE id = $2`, asmTask, h.durable); err != nil {
		t.Fatal(err)
	}
	if _, err := seed.Exec(`UPDATE asm_runs SET task_id = $1 WHERE id = $2`, otherTask, h.legacy1); err != nil {
		t.Fatal(err)
	}
	if _, err := seed.Exec(`INSERT INTO task_relations (task_id, source_task_id) VALUES ($1, $2)`, linked, asmTask); err != nil {
		t.Fatal(err)
	}

	type row struct{ class, name, severity, summary, evidence, status string }
	want := map[int64]row{}
	classes := []string{"exposed_admin_console", "exposed_sensitive_file", "exposed_rdp", "tls_expired"}
	severities := []string{"low", "medium", "high", "critical"}
	const n = 205
	for i := 0; i < n; i++ {
		r := row{class: "asm_" + classes[i%len(classes)], name: fmt.Sprintf("v0.8.9m finding %03d", i), severity: severities[i%len(severities)],
			summary: fmt.Sprintf("ticket summary %03d\n\nRecommendation: restrict it", i), evidence: fmt.Sprintf("synthetic evidence %03d", i), status: "pending"}
		id := v089mWriteFinding(t, seed, asmTask, classes[i%len(classes)], r.name, r.severity, r.summary, r.evidence, "[]")
		want[id] = r
	}
	// Triage done in v0.8.9m (its SetFindingStatus is a plain UPDATE of the status column).
	triaged := 0
	for id := range want {
		status := []string{"confirmed", "false_positive", "risk_accepted"}[triaged%3]
		if _, err := seed.Exec(`UPDATE findings SET status = $2 WHERE id = $1`, id, status); err != nil {
			t.Fatal(err)
		}
		r := want[id]
		r.status = status
		want[id] = r
		if triaged++; triaged == 6 {
			break
		}
	}
	other := map[int64]bool{}
	for i := 0; i < 2; i++ {
		other[v089mWriteFinding(t, seed, otherTask, "exposed_rdp", fmt.Sprintf("earlier run finding %d", i), "high", "s", "e", "[]")] = true
	}

	tasks := []int64{asmTask, otherTask, linked}
	findingsQ := `SELECT COALESCE(string_agg(concat_ws(',', id, task_id, coalesce(node_id::text, 'NULL'), vulnclass, name, severity,
		md5(summary), md5(evidence), worker, asset_ids::text, status, created_at), ';' ORDER BY id), '') FROM findings WHERE task_id = ANY($1::bigint[])`
	tasksQ := `SELECT string_agg(concat_ws(',', id, description, status, exploration_id), ';' ORDER BY id) FROM tasks WHERE id = ANY($1::bigint[])`
	runsQ := `SELECT string_agg(concat_ws(',', id, status, coalesce(task_id::text, 'NULL'), complete, started_at, coalesce(finished_at::text, 'NULL')), ';' ORDER BY id)
		FROM asm_runs WHERE schedule_id = $1`
	relQ := `SELECT COALESCE(string_agg(concat_ws(',', task_id, source_task_id), ';' ORDER BY task_id, source_task_id), '') FROM task_relations WHERE task_id = ANY($1::bigint[])`
	findingsBefore := v089mText(t, seed, findingsQ, tasks)
	tasksBefore, runsBefore, relBefore := v089mText(t, seed, tasksQ, tasks), v089mText(t, seed, runsQ, h.sid), v089mText(t, seed, relQ, tasks)
	digestsBefore := v089mDigests(t, seed.DB)

	d := startup(t, tmp.DSN) // this binary starts on the v0.8.9m database: the current migrations, none added for #772
	requireEmbeddedLedger(t, readLedger(t, d.DB))
	requireV089mUnchanged(t, "the start of this binary", digestsBefore, v089mDigests(t, d.DB))
	if got := v089mText(t, d, findingsQ, tasks); got != findingsBefore {
		t.Fatal("the upgrade changed the finding rows v0.8.9m wrote")
	}
	if got := v089mText(t, d, tasksQ, tasks); got != tasksBefore {
		t.Fatalf("the upgrade changed the tasks:\n before %s\n after  %s", tasksBefore, got)
	}
	if got := v089mText(t, d, relQ, tasks); got != relBefore {
		t.Fatalf("the upgrade changed the task relations: %s -> %s", relBefore, got)
	}

	ctx := context.Background()
	// The ASM task's view, page by page (the page size the server uses at most is 200; 90 gives three pages).
	page := func(ids []int64) (map[int64]*DBFinding, string) {
		t.Helper()
		got := map[int64]*DBFinding{}
		version := ""
		var after *NodelessFindingsCursor
		for pages := 0; ; pages++ {
			if pages > 10 {
				t.Fatal("the cursor does not end")
			}
			p, err := d.TaskFindingsWithoutNode(ctx, ids, after, 90)
			if err != nil {
				t.Fatal(err)
			}
			if version == "" {
				version = p.Version
			} else if p.Version != version {
				t.Fatalf("page %d has version %s, page 0 had %s, with nothing changed", pages, p.Version, version)
			}
			for _, f := range p.Findings {
				if got[f.ID] != nil {
					t.Fatalf("finding %d listed twice", f.ID)
				}
				got[f.ID] = f
			}
			if p.Next == nil {
				return got, version
			}
			after = p.Next
		}
	}
	got, version := page([]int64{asmTask})
	if version == "" || len(got) != n {
		t.Fatalf("the ASM task's view lists %d findings (version %q), want %d", len(got), version, n)
	}
	for id, w := range want {
		f := got[id]
		if f == nil {
			t.Errorf("finding %d (%s), written by v0.8.9m, is not listed", id, w.name)
			continue
		}
		if f.TaskID == nil || *f.TaskID != asmTask || f.NodeID != nil || f.VulnClass != w.class || f.Name != w.name ||
			f.Severity != w.severity || f.Summary != w.summary || f.Evidence != w.evidence || f.Worker != "asm" || f.Status != w.status {
			t.Errorf("finding %d is listed as %+v, v0.8.9m wrote %+v on task %d", id, *f, w, asmTask)
		}
	}
	for id := range other {
		if got[id] != nil {
			t.Errorf("finding %d of the other ASM task is listed in the ASM task's view", id)
		}
	}

	// The linked task: its direct source is still the ASM task, and its view (own task and source, as the server asks)
	// lists the source's rows with the source's task id, the mark of an inherited, read-only row.
	sources, err := d.Exploration(linkedExp).DirectSourceStores()
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) != 1 || sources[0].Task.TaskID != asmTask {
		t.Fatalf("the linked task's direct sources after the upgrade: %+v, want task %d", sources, asmTask)
	}
	inherited, _ := page([]int64{linked, asmTask})
	if len(inherited) != n {
		t.Fatalf("the linked task's view lists %d findings, want the source's %d", len(inherited), n)
	}
	for id, f := range inherited {
		if f.TaskID == nil || *f.TaskID != asmTask {
			t.Fatalf("finding %d in the linked task's view has task %v, want the source %d", id, f.TaskID, asmTask)
		}
	}

	// Reading is all it took: no run, task or finding row changed (no rescan, no rewrite).
	if got := v089mText(t, d, runsQ, h.sid); got != runsBefore {
		t.Fatalf("the runs changed:\n before %s\n after  %s", runsBefore, got)
	}
	if got := v089mText(t, d, findingsQ, tasks); got != findingsBefore {
		t.Fatal("reading the task view changed the finding rows")
	}
	if got := v089mText(t, d, tasksQ, tasks); got != tasksBefore {
		t.Fatal("reading the task view changed the tasks")
	}
}
