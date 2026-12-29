package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// #772: the task view (GET /api/exploration/findings?task=) listed a task's findings from its exploration nodes only.
// An ASM run writes its findings to the findings table with no node (asmWriteRows) for the run's task, and an ASM task
// has no graph, so its task view was empty while the global Findings page listed the same rows. The tests below drive
// the real persistence path (the ASM tools, asm_finish_run, asmCreateTask, asmWriteRows) on a local fixture: no network
// target is contacted (the fixture's dialer refuses every connection and the record tools take the asset as given).

// asm772Finding is one asm_record_finding call of a fixture run.
type asm772Finding struct{ class, resource, title string }

// asm772Run records the given findings in a new run of the fixture's schedule, ends it, creates its task the way the
// runner does, links the run to it and writes the rows (asmAfterRun's asmWriteRows). It returns the run and the task id.
func asm772Run(t *testing.T, f *asmFixture, findings []asm772Finding) (*db.ASMRun, int64) {
	t.Helper()
	ctx, run := f.run()
	f.mustOK(ctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	for _, x := range findings {
		f.mustOK(ctx, "asm_record_finding", fmt.Sprintf(`{"asset":"www.asm-t.example","class":%q,"resource":%q,"title":%q,"evidence":"synthetic evidence of %s"}`,
			x.class, x.resource, x.title, x.title))
	}
	if fin := f.mustOK(ctx, "asm_finish_run", `{"summary":"#772 fixture"}`); fin["status"] == "" {
		t.Fatalf("finish: %v", fin)
	}
	return asm772Link(t, f, run.ID)
}

// asm772Link creates the run's task, links the run to it and writes the run's rows.
func asm772Link(t *testing.T, f *asmFixture, runID int64) (*db.ASMRun, int64) {
	t.Helper()
	ctx, pg := context.Background(), f.s.m.pg
	run, err := pg.GetASMRun(ctx, runID)
	if err != nil {
		t.Fatal(err)
	}
	task, err := f.s.asmCreateTask(f.sched, run, f.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM findings WHERE task_id=$1`, tid); _ = pg.DeleteTask(tid) })
	if _, err := pg.Exec(`UPDATE asm_runs SET task_id = $2 WHERE id = $1`, run.ID, tid); err != nil {
		t.Fatal(err)
	}
	if run, err = pg.GetASMRun(ctx, run.ID); err != nil {
		t.Fatal(err)
	}
	buf, err := f.s.asmBuf(ctx, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.asmWriteRows(ctx, run, buf); err != nil {
		t.Fatal(err)
	}
	return run, tid
}

// asm772TaskView is the task view's response for task id with the given bearer token ("" = the fixture's operator).
func asm772TaskView(t *testing.T, f *asmFixture, tid int64, token string) []FindingDTO {
	t.Helper()
	path := "/api/exploration/findings?task=" + strconv.FormatInt(tid, 10)
	var w *httptest.ResponseRecorder
	if token == "" {
		w = f.request(http.MethodGet, path, "")
	} else {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w = httptest.NewRecorder()
		f.s.Handler().ServeHTTP(w, r)
	}
	if w.Code != 200 {
		t.Fatalf("task view of %d = %d %s", tid, w.Code, w.Body)
	}
	if strings.TrimSpace(w.Body.String()) == "null" {
		t.Fatalf("task view of %d is null, want an array", tid)
	}
	var out []FindingDTO
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// asm772Global is the global Findings page's rows of task tid (the page filtered by task), as finding_id -> row, read
// with the operator's token or the one given.
func asm772Global(t *testing.T, f *asmFixture, tid int64, token ...string) map[string]FindingDTO {
	t.Helper()
	path := "/api/exploration/findings?page=1&limit=200&task_id=" + strconv.FormatInt(tid, 10)
	var w *httptest.ResponseRecorder
	if len(token) == 0 {
		w = f.request(http.MethodGet, path, "")
	} else {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Header.Set("Authorization", "Bearer "+token[0])
		w = httptest.NewRecorder()
		f.s.Handler().ServeHTTP(w, r)
	}
	if w.Code != 200 {
		t.Fatalf("global page = %d %s", w.Code, w.Body)
	}
	var page struct {
		Items []FindingDTO `json:"items"`
		Total int          `json:"total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	out := map[string]FindingDTO{}
	for _, d := range page.Items {
		if d.TaskID != strconv.FormatInt(tid, 10) {
			t.Fatalf("the global page filtered by task %d returned a row of task %q", tid, d.TaskID)
		}
		out[d.FindingID] = d
	}
	return out
}

// asm772IDs is the sorted finding ids of the DTOs, failing on a missing finding_id or a repeated id.
func asm772IDs(t *testing.T, ds []FindingDTO) []string {
	t.Helper()
	seen := map[string]bool{}
	var ids []string
	for _, d := range ds {
		if d.FindingID == "" {
			t.Fatalf("finding without finding_id: %+v", d)
		}
		if seen[d.ID] {
			t.Fatalf("id %s listed twice", d.ID)
		}
		seen[d.ID] = true
		ids = append(ids, d.FindingID)
	}
	sort.Strings(ids)
	return ids
}

// The regression: a task with persisted ASM findings and no graph lists exactly its findings, with the ids, status,
// class and task of the global page's rows. On the unfixed handler the list is empty.
func TestASMTaskViewListsPersistedFindingsWithoutGraph(t *testing.T) {
	f := newASMFixture(t, "")
	run, tid := asm772Run(t, f, []asm772Finding{
		{"exposed_rdp", "", "RDP open"},
		{"exposed_sensitive_file", "/.git/config", "git config exposed"},
	})
	if n, err := f.s.m.ResolveTask(strconv.FormatInt(tid, 10)).Store.ListByKind(db.KindFinding, 10); err != nil || len(n) != 0 {
		t.Fatalf("the ASM task has %d finding nodes (%v): the fixture must have no graph", len(n), err)
	}
	global := asm772Global(t, f, tid)
	if len(global) != 2 {
		t.Fatalf("the global page lists %d rows of the ASM task, want 2 (persistence, not the view)", len(global))
	}
	view := asm772TaskView(t, f, tid, "")
	if len(view) != 2 {
		t.Fatalf("task view lists %d findings of the ASM task (run %d), want 2: %+v", len(view), run.ID, view)
	}
	for _, d := range view {
		g, ok := global[d.FindingID]
		if !ok {
			t.Fatalf("task view lists finding %s, which the global page does not list for the task", d.FindingID)
		}
		if d.ID != "f"+d.FindingID {
			t.Errorf("id = %q, want f%s", d.ID, d.FindingID)
		}
		// The whole row is the global page's (same projection, redaction and detection summary), but for the task
		// view's own id; the global row's id is the finding id. Compared as JSON, field by field.
		dc, gc := d, g
		dc.ID, gc.ID = "", ""
		dj, _ := json.Marshal(dc)
		gj, _ := json.Marshal(gc)
		if d.TaskID != strconv.FormatInt(tid, 10) || string(dj) != string(gj) {
			t.Errorf("task view row differs from the global row:\n task   %s\n global %s", dj, gj)
		}
		if !strings.HasPrefix(d.VulnClass, "asm_") || d.Inherited {
			t.Errorf("source attribution: class %q inherited %v", d.VulnClass, d.Inherited)
		}
	}
	// Stable: a second read returns the same ids.
	if a, b := asm772IDs(t, view), asm772IDs(t, asm772TaskView(t, f, tid, "")); strings.Join(a, ",") != strings.Join(b, ",") {
		t.Fatalf("ids changed between reads: %v %v", a, b)
	}
}

// An ASM task whose run recorded nothing lists an empty array; a finding recorded twice with the same identity in one
// run is one row (the run's buffer replaces it) and is listed once.
func TestASMTaskViewNoFindingsAndDuplicates(t *testing.T) {
	f := newASMFixture(t, "")
	_, empty := asm772Run(t, f, nil)
	if v := asm772TaskView(t, f, empty, ""); len(v) != 0 {
		t.Fatalf("task view of a run without findings: %+v", v)
	}
	_, dup := asm772Run(t, f, []asm772Finding{
		{"exposed_rdp", "", "RDP open"},
		{"exposed_rdp", "", "RDP open, observed again"},
	})
	v := asm772TaskView(t, f, dup, "")
	if len(v) != 1 || v[0].Name != "RDP open, observed again" {
		t.Fatalf("a finding recorded twice in a run: %+v", v)
	}
	if g := asm772Global(t, f, dup); len(g) != 1 {
		t.Fatalf("the global page lists %d rows of the duplicate run, want 1", len(g))
	}
}

// Two runs of a schedule (two tasks) that observe the same finding: each task lists its own run's row only, the rows
// are distinct (the same fingerprint, two observations), and no task lists the other's rows. An analyst sees the same
// list as the operator (the findings routes are open to every account, as the global page is); no token is refused.
func TestASMTaskViewRunsDoNotLeak(t *testing.T) {
	f := newASMFixture(t, "")
	_, t1 := asm772Run(t, f, []asm772Finding{{"exposed_rdp", "", "RDP open"}})
	_, t2 := asm772Run(t, f, []asm772Finding{{"exposed_rdp", "", "RDP open"}, {"exposed_smb", "", "SMB open"}})
	// A row without a node of a third, unrelated ASM task is listed by neither.
	_, t3 := asm772Run(t, f, nil)
	if _, err := f.s.m.pg.AddFinding(t3, 0, "asm_exposed_rdp", "a third task's row", "high", "s", "e", "asm", nil); err != nil {
		t.Fatal(err)
	}
	v1, v2 := asm772TaskView(t, f, t1, ""), asm772TaskView(t, f, t2, "")
	if len(v1) != 1 || len(v2) != 2 {
		t.Fatalf("task 1 lists %d, task 2 lists %d; want 1 and 2", len(v1), len(v2))
	}
	ids1, ids2 := asm772IDs(t, v1), asm772IDs(t, v2)
	for _, a := range ids1 {
		for _, b := range ids2 {
			if a == b {
				t.Fatalf("finding %s is listed by both tasks", a)
			}
		}
	}
	for tid, v := range map[int64][]FindingDTO{t1: v1, t2: v2} {
		g := asm772Global(t, f, tid)
		for _, d := range v {
			if _, ok := g[d.FindingID]; !ok || d.TaskID != strconv.FormatInt(tid, 10) {
				t.Fatalf("task %d lists finding %s of task %s", tid, d.FindingID, d.TaskID)
			}
		}
	}
	_, tok := makeTestAnalyst(t, f.s, "asm772-analyst")
	got := asm772IDs(t, asm772TaskView(t, f, t2, tok))
	var own []string
	for id := range asm772Global(t, f, t2, tok) {
		own = append(own, id)
	}
	sort.Strings(own)
	if strings.Join(got, ",") != strings.Join(own, ",") || strings.Join(got, ",") != strings.Join(ids2, ",") {
		t.Fatalf("analyst task view %v, analyst global page %v, operator %v", got, own, ids2)
	}
	r := httptest.NewRequest(http.MethodGet, "/api/exploration/findings?task="+strconv.FormatInt(t2, 10), nil)
	w := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous task view = %d, want 401", w.Code)
	}
}

// A graph-backed task: its node finding is listed once, with its node id (its row is not listed again as a row
// without a node), and a row of the task without a node (here another writer's; the global page lists it for the task)
// is listed once with "f<finding id>" (#775's documented side effect: a finding whose node was deleted stays visible).
func TestASMTaskViewGraphTask(t *testing.T) {
	s, rec, request := trafficEvidenceServer(t)
	pg := s.m.pg
	var tid int64
	if err := pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, rec.FindingID).Scan(&tid); err != nil {
		t.Fatal(err)
	}
	// Removed before the fixture deletes the task (which would leave them with a NULL task_id).
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM findings WHERE task_id=$1 AND id<>$2`, tid, rec.FindingID) })
	row, err := pg.AddFinding(tid, 0, "manual", "a row without a node", "low", "s", "e", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	w := request(http.MethodGet, "/api/exploration/findings?task="+strconv.FormatInt(tid, 10), "")
	if w.Code != 200 {
		t.Fatalf("task view = %d %s", w.Code, w.Body)
	}
	if h := w.Header().Get("X-Artex-Findings-Limited"); h != "" {
		t.Fatalf("a two-finding task view says it is limited: %q", h)
	}
	var v []FindingDTO
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range v {
		if _, dup := got[d.FindingID]; dup {
			t.Fatalf("finding %s listed twice: %+v", d.FindingID, v)
		}
		got[d.FindingID] = d.ID
	}
	want := map[string]string{
		strconv.FormatInt(rec.FindingID, 10): strconv.FormatInt(rec.NodeID, 10),
		strconv.FormatInt(row, 10):           "f" + strconv.FormatInt(row, 10),
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("graph task view ids %v, want %v", got, want)
	}
}

// Rows committed while the task view is being read: every read is a subset of the final rows with no id twice, the
// final read lists all of them, and reading changes neither the run nor the task's status. Findings still in a running
// run's buffer are not rows yet (asmWriteRows writes them when the run ends), so the view lists none of them until then.
func TestASMTaskViewConcurrentCommitAndRunningRun(t *testing.T) {
	f := newASMFixture(t, "")
	ctx, pg := context.Background(), f.s.m.pg
	rctx, running := f.run()
	f.mustOK(rctx, "asm_record_asset", `{"host":"www.asm-t.example"}`)
	f.mustOK(rctx, "asm_record_finding", `{"asset":"www.asm-t.example","class":"exposed_rdp","title":"RDP open","evidence":"synthetic"}`)
	task, err := f.s.asmCreateTask(f.sched, running, f.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM findings WHERE task_id=$1`, tid); _ = pg.DeleteTask(tid) })
	if _, err := pg.Exec(`UPDATE asm_runs SET task_id = $2 WHERE id = $1`, running.ID, tid); err != nil {
		t.Fatal(err)
	}
	if v := asm772TaskView(t, f, tid, ""); len(v) != 0 {
		t.Fatalf("a running run's buffered finding is listed before it is written: %+v", v)
	}
	before, err := pg.GetASMRun(ctx, running.ID)
	if err != nil {
		t.Fatal(err)
	}
	statusBefore := task.lifecycleSnapshot().Status

	// The same write asmWriteRows makes, committed one row at a time while the view is read.
	const n = 30
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < n; i++ {
			if _, err := pg.AddFinding(tid, 0, "asm_exposed_rdp", fmt.Sprintf("row %02d", i), "high", "s", "e", "asm", nil); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	var reads [][]string
	for i := 0; i < 20; i++ {
		reads = append(reads, asm772IDs(t, asm772TaskView(t, f, tid, "")))
	}
	wg.Wait()
	final := asm772IDs(t, asm772TaskView(t, f, tid, ""))
	if len(final) != n {
		t.Fatalf("final read lists %d rows, want %d", len(final), n)
	}
	all := map[string]bool{}
	for _, id := range final {
		all[id] = true
	}
	for i, r := range reads {
		for _, id := range r {
			if !all[id] {
				t.Fatalf("read %d listed %s, which is not a row of the task", i, id)
			}
		}
	}
	after, err := pg.GetASMRun(ctx, running.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != before.Status || string(after.Counters) != string(before.Counters) || after.Complete != before.Complete {
		t.Fatalf("reading the task view changed the run: %+v -> %+v", before, after)
	}
	if got := task.lifecycleSnapshot().Status; got != statusBefore {
		t.Fatalf("reading the task view changed the task status: %s -> %s", statusBefore, got)
	}
	if g := asm772Global(t, f, tid); len(g) != n {
		t.Fatalf("the global page lists %d rows, want %d", len(g), n)
	}
}

// Deleting the schedule deletes its runs (asm_runs ON DELETE CASCADE) and keeps their tasks and findings rows: the task
// view keeps listing them, as the global page does.
func TestASMTaskViewAfterScheduleDeleted(t *testing.T) {
	f := newASMFixture(t, "")
	_, tid := asm772Run(t, f, []asm772Finding{{"exposed_rdp", "", "RDP open"}})
	before := asm772IDs(t, asm772TaskView(t, f, tid, ""))
	if len(before) != 1 {
		t.Fatalf("before the delete: %v", before)
	}
	if w := f.request(http.MethodDelete, "/api/asm/schedules/"+strconv.FormatInt(f.sched.ID, 10), ""); w.Code/100 != 2 {
		t.Fatalf("delete schedule = %d %s", w.Code, w.Body)
	}
	var runs int
	if err := f.s.m.pg.QueryRow(`SELECT count(*) FROM asm_runs WHERE task_id=$1`, tid).Scan(&runs); err != nil || runs != 0 {
		t.Fatalf("runs of the task after the delete: %d %v", runs, err)
	}
	after := asm772IDs(t, asm772TaskView(t, f, tid, ""))
	if strings.Join(after, ",") != strings.Join(before, ",") || len(asm772Global(t, f, tid)) != 1 {
		t.Fatalf("after the delete the task view lists %v, want %v (the global page keeps the row)", after, before)
	}
}

// A task linked to an ASM task (a direct source) lists the ASM task's findings read-only, with the source task, as it
// lists a graph source's node findings.
func TestASMTaskViewLinkedASMTask(t *testing.T) {
	f := newASMFixture(t, "")
	_, src := asm772Run(t, f, []asm772Finding{{"exposed_rdp", "", "RDP open"}, {"exposed_smb", "", "SMB open"}})
	linked, err := f.s.m.CreateTaskWithOptions("#772 linked task", "reads its ASM source", db.TaskCreateOptions{SourceTaskIDs: []int64{src}})
	if err != nil {
		t.Fatal(err)
	}
	lid, _ := strconv.ParseInt(linked.ID, 10, 64)
	t.Cleanup(func() { _ = f.s.m.pg.DeleteTask(lid) })
	v := asm772TaskView(t, f, lid, "")
	want := asm772IDs(t, asm772TaskView(t, f, src, ""))
	if got := asm772IDs(t, v); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("linked task lists %v, the source lists %v", got, want)
	}
	for _, d := range v {
		if !d.Inherited || d.SourceTaskID != strconv.FormatInt(src, 10) || d.TaskID != strconv.FormatInt(src, 10) {
			t.Fatalf("linked row is not a read-only row of the source: %+v", d)
		}
	}
	// The detail route accepts the row in the linked task's context (findingProvenanceInTask), as the UI links it.
	w := f.request(http.MethodGet, "/api/exploration/findings/"+v[0].FindingID+"?context_task="+linked.ID, "")
	if w.Code != 200 {
		t.Fatalf("finding %s in the context of the linked task = %d %s", v[0].FindingID, w.Code, w.Body)
	}
}

// More than one page of rows (201+): the bare array lists the newest 200 and says so in X-Artex-Findings-Limited; the
// paged view lists them all through its cursor, once each and newest first, with their total; a bad cursor is a 400.
func TestASMTaskViewPagesPastTheFirst200(t *testing.T) {
	f := newASMFixture(t, "")
	_, tid := asm772Run(t, f, nil)
	const n = 250
	for i := 0; i < n; i++ {
		if _, err := f.s.m.pg.AddFinding(tid, 0, "asm_exposed_rdp", fmt.Sprintf("row %03d", i), "high", "s", "e", "asm", nil); err != nil {
			t.Fatal(err)
		}
	}
	base := "/api/exploration/findings?task=" + strconv.FormatInt(tid, 10)
	w := f.request(http.MethodGet, base, "")
	var bare []FindingDTO
	if err := json.Unmarshal(w.Body.Bytes(), &bare); w.Code != 200 || err != nil {
		t.Fatalf("bare view = %d %v", w.Code, err)
	}
	if len(bare) != taskNodelessPageMax || w.Header().Get("X-Artex-Findings-Limited") != "nodeless" {
		t.Fatalf("bare view: %d rows, limited %q; want %d and nodeless", len(bare), w.Header().Get("X-Artex-Findings-Limited"), taskNodelessPageMax)
	}
	seen := map[string]bool{}
	var order []string
	cursor, pages := "", 0
	for {
		path := base + "&paged=1&limit=90"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		w := f.request(http.MethodGet, path, "")
		var page taskFindingsPage
		if err := json.Unmarshal(w.Body.Bytes(), &page); w.Code != 200 || err != nil {
			t.Fatalf("page %d = %d %v %s", pages, w.Code, err, w.Body)
		}
		if page.NodelessTotal != n || page.OwnNodelessTotal != n {
			t.Fatalf("page %d totals %d/%d, want %d", pages, page.NodelessTotal, page.OwnNodelessTotal, n)
		}
		for _, d := range page.Items {
			if seen[d.ID] {
				t.Fatalf("page %d repeats %s", pages, d.ID)
			}
			seen[d.ID] = true
			order = append(order, d.Name)
		}
		pages++
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
		if pages > 10 {
			t.Fatal("the cursor does not end")
		}
	}
	if len(seen) != n || pages != 3 {
		t.Fatalf("paged view lists %d rows in %d pages, want %d in 3", len(seen), pages, n)
	}
	if order[0] != fmt.Sprintf("row %03d", n-1) || order[n-1] != "row 000" {
		t.Fatalf("not newest first: %s ... %s", order[0], order[n-1])
	}
	if w := f.request(http.MethodGet, base+"&paged=1&cursor=nonsense", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad cursor = %d, want 400", w.Code)
	}
}

// asm772Page reads one page of the paged task view (cursor "" for the first page, limit 90).
func asm772Page(t *testing.T, f *asmFixture, tid int64, cursor string) taskFindingsPage {
	t.Helper()
	path := "/api/exploration/findings?task=" + strconv.FormatInt(tid, 10) + "&paged=1&limit=90"
	if cursor != "" {
		path += "&cursor=" + url.QueryEscape(cursor)
	}
	w := f.request(http.MethodGet, path, "")
	var page taskFindingsPage
	if err := json.Unmarshal(w.Body.Bytes(), &page); w.Code != 200 || err != nil {
		t.Fatalf("paged view %s = %d %v %s", path, w.Code, err, w.Body)
	}
	return page
}

// nodeless_version tells a client when pages it loaded earlier are no longer current (#783 review): it is stable while
// nothing changes and changes on a status edit of an older row, on more than a page of new rows, on a deletion and when
// a source is unlinked; a continuation read after a change carries the new version, so the client discards it instead
// of appending it to pages of the old snapshot. Reads change no run or task state.
func TestASMTaskViewVersionTracksChanges(t *testing.T) {
	f := newASMFixture(t, "")
	pg := f.s.m.pg
	run, src := asm772Run(t, f, nil)
	for i := 0; i < 250; i++ {
		if _, err := pg.AddFinding(src, 0, "asm_exposed_rdp", fmt.Sprintf("old %03d", i), "high", "s", "e", "asm", nil); err != nil {
			t.Fatal(err)
		}
	}
	linked, err := f.s.m.CreateTaskWithOptions("#783 linked task", "reads its ASM source", db.TaskCreateOptions{SourceTaskIDs: []int64{src}})
	if err != nil {
		t.Fatal(err)
	}
	lid, _ := strconv.ParseInt(linked.ID, 10, 64)
	t.Cleanup(func() { _ = pg.DeleteTask(lid) })

	first := asm772Page(t, f, lid, "")
	v0 := first.NodelessVersion
	if v0 == "" || first.NextCursor == "" || first.NodelessTotal != 250 {
		t.Fatalf("first page: version %q cursor %q total %d", v0, first.NextCursor, first.NodelessTotal)
	}
	if again := asm772Page(t, f, lid, ""); again.NodelessVersion != v0 {
		t.Fatalf("version changed with nothing changed: %s -> %s", v0, again.NodelessVersion)
	}
	older := asm772Page(t, f, lid, first.NextCursor)
	if older.NodelessVersion != v0 || len(older.Items) == 0 {
		t.Fatalf("continuation of an unchanged snapshot: version %s (want %s), %d rows", older.NodelessVersion, v0, len(older.Items))
	}
	target := older.Items[0] // a row of an older page, inherited from the source

	// A status edit of that row (on the source task, where it is not read-only) changes the version; undoing it
	// restores it, since the version follows the content.
	status := func(id, s string) {
		t.Helper()
		if w := f.request(http.MethodPatch, "/api/exploration/findings/"+id, `{"status":"`+s+`"}`); w.Code != 200 {
			t.Fatalf("status %s of finding %s = %d %s", s, id, w.Code, w.Body)
		}
	}
	status(target.FindingID, "confirmed")
	if v := asm772Page(t, f, lid, "").NodelessVersion; v == v0 {
		t.Fatal("a status edit of an older row did not change the version")
	}
	status(target.FindingID, target.Status)
	if v := asm772Page(t, f, lid, "").NodelessVersion; v != v0 {
		t.Fatalf("undoing the edit gives version %s, want %s", v, v0)
	}

	// More than a page of new rows between two reads: the version changes, and a continuation read with the old
	// cursor carries the new version (the client discards it and pages again from the new first page, without a gap).
	for i := 0; i < 210; i++ {
		if _, err := pg.AddFinding(src, 0, "asm_exposed_rdp", fmt.Sprintf("new %03d", i), "high", "s", "e", "asm", nil); err != nil {
			t.Fatal(err)
		}
	}
	grown := asm772Page(t, f, lid, "")
	if grown.NodelessVersion == v0 || grown.NodelessTotal != 460 {
		t.Fatalf("after 210 new rows: version %s (was %s), total %d", grown.NodelessVersion, v0, grown.NodelessTotal)
	}
	if late := asm772Page(t, f, lid, first.NextCursor); late.NodelessVersion != grown.NodelessVersion {
		t.Fatalf("continuation with an old cursor carries version %s, want the current %s", late.NodelessVersion, grown.NodelessVersion)
	}
	// Paging the new snapshot from its first page reaches every row once.
	seen := map[string]bool{}
	for cursor, page := "", grown; ; {
		for _, d := range page.Items {
			if seen[d.ID] {
				t.Fatalf("row %s twice", d.ID)
			}
			seen[d.ID] = true
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
		page = asm772Page(t, f, lid, cursor)
		if page.NodelessVersion != grown.NodelessVersion {
			t.Fatal("version changed while nothing changed")
		}
	}
	if len(seen) != 460 {
		t.Fatalf("paging the new snapshot reached %d rows, want 460", len(seen))
	}

	// A deletion changes the version and the total.
	if w := f.request(http.MethodDelete, "/api/exploration/findings/"+target.FindingID, ""); w.Code/100 != 2 {
		t.Fatalf("delete finding %s = %d %s", target.FindingID, w.Code, w.Body)
	}
	deleted := asm772Page(t, f, lid, "")
	if deleted.NodelessVersion == grown.NodelessVersion || deleted.NodelessTotal != 459 {
		t.Fatalf("after a deletion: version %s (was %s), total %d", deleted.NodelessVersion, grown.NodelessVersion, deleted.NodelessTotal)
	}

	// Unlinking the source: no inherited row is left, the totals drop to zero and the version changes.
	if _, err := pg.Exec(`DELETE FROM task_relations WHERE task_id=$1`, lid); err != nil {
		t.Fatal(err)
	}
	unlinked := asm772Page(t, f, lid, "")
	if len(unlinked.Items) != 0 || unlinked.NodelessTotal != 0 || unlinked.NextCursor != "" || unlinked.NodelessVersion == deleted.NodelessVersion {
		t.Fatalf("after unlinking the source: %d rows, total %d, cursor %q, version %s (was %s)",
			len(unlinked.Items), unlinked.NodelessTotal, unlinked.NextCursor, unlinked.NodelessVersion, deleted.NodelessVersion)
	}

	// Reading changed neither the run nor the task.
	cur, err := pg.GetASMRun(context.Background(), run.ID)
	if err != nil || cur.Status != run.Status {
		t.Fatalf("run %d status %v (%v), want %s", run.ID, cur, err, run.Status)
	}
}
