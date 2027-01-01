package server

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Authorization of the task archive routes (#673, owner decision on #656). Tasks are shared between accounts (design
// decision 6, docs/design-analyst-accounts.md): there is no per-user task owner to scope archives by. Archive metadata,
// restore and delete are therefore administrator-only; an analyst gets 403 forbidden_role on every one of them, for an
// archive of any account, and each refusal is written to the server log. No route streams an archive package.

type archiveAuthzRig struct {
	*acctRig
}

// archivedTask creates a paused task, archives it as tok and moves the archive to the ready (cold) state the worker
// would leave it in. The worker does not run in this rig, so nothing touches the files.
func (g *archiveAuthzRig) archivedTask(name, tok string) (taskID string, archiveID int64) {
	g.t.Helper()
	task, err := g.s.m.CreateTask(name, "archive authorization fixture", nil, 0, 0)
	if err != nil {
		g.t.Fatal(err)
	}
	numeric, _ := strconv.ParseInt(task.ID, 10, 64)
	g.t.Cleanup(func() {
		_, _ = g.s.m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, numeric)
		_ = g.s.m.pg.DeleteTask(numeric)
	})
	if err := g.s.m.pg.SetPaused(numeric, true); err != nil {
		g.t.Fatal(err)
	}
	w := g.call("POST", "/api/tasks/"+task.ID+"/archive", tok, "{}")
	if w.Code != 202 {
		g.t.Fatalf("archive %s: %d %s", name, w.Code, w.Body.String())
	}
	raw, _ := decodeBody(g.t, w)["id"].(float64)
	id := int64(raw)
	if _, err := g.s.m.pg.Exec(`UPDATE task_archives SET state='ready', phase='done' WHERE id=$1`, id); err != nil {
		g.t.Fatal(err)
	}
	return task.ID, id
}

func (g *archiveAuthzRig) state(id int64) string {
	g.t.Helper()
	var state string
	if err := g.s.m.pg.QueryRow(`SELECT state FROM task_archives WHERE id=$1`, id).Scan(&state); err != nil {
		g.t.Fatal(err)
	}
	return state
}

type archiveOp struct {
	name    string
	pattern string // the registered route pattern
	method  string
	path    string
	body    string
}

func archiveOps(taskID string, id int64) []archiveOp {
	ids := fmt.Sprintf(`{"archive_ids":[%d]}`, id)
	return []archiveOp{
		{"create", "POST /api/tasks/{id}/archive", "POST", "/api/tasks/" + taskID + "/archive", "{}"},
		{"create-batch", "POST /api/tasks/archive/batch", "POST", "/api/tasks/archive/batch", `{"task_ids":["` + taskID + `"]}`},
		{"list", "GET /api/task-archives", "GET", "/api/task-archives?page=1&size=50", ""},
		{"list-search", "GET /api/task-archives", "GET", "/api/task-archives?q=" + taskID, ""},
		{"get", "GET /api/task-archives/{id}", "GET", fmt.Sprintf("/api/task-archives/%d", id), ""},
		{"restore", "POST /api/task-archives/{id}/restore", "POST", fmt.Sprintf("/api/task-archives/%d/restore", id), "{}"},
		{"restore-batch", "POST /api/task-archives/restore/batch", "POST", "/api/task-archives/restore/batch", ids},
		{"delete", "DELETE /api/task-archives/{id}", "DELETE", fmt.Sprintf("/api/task-archives/%d", id), ""},
		{"delete-batch", "POST /api/task-archives/delete/batch", "POST", "/api/task-archives/delete/batch", ids},
	}
}

// Role × operation matrix: every analyst cell is refused with forbidden_role, for the analyst's own archive, another
// analyst's and the administrator's, and leaves the archive untouched; each refusal is audited with the account and the
// route. The administrator cells succeed.
func TestTaskArchiveRoleObjectMatrix(t *testing.T) {
	g := &archiveAuthzRig{newAcctRig(t)}
	_, aliceTok, _ := g.analystSession("arch-alice")
	_, bobTok, _ := g.analystSession("arch-bob")

	// Archive creation is administrator-only too (owner decision Q1): tasks are shared and taking one out of every
	// account's live list is a privileged state transition. Tasks have no owner; the three archives stand for the
	// archives of tasks each account worked on, and are made by the administrator.
	aliceTask, aliceArchive := g.archivedTask("alice's task", g.adminTok)
	bobTask, bobArchive := g.archivedTask("bob's task", g.adminTok)
	adminTask, adminArchive := g.archivedTask("admin's task", g.adminTok)
	live := g.liveTask("a live task")

	analysts := []struct{ name, tok string }{{"arch-alice", aliceTok}, {"arch-bob", bobTok}}
	objects := []struct {
		owner  string
		taskID string
		id     int64
	}{{"alice", aliceTask, aliceArchive}, {"bob", bobTask, bobArchive}, {"admin", adminTask, adminArchive}}

	for _, who := range analysts {
		for _, obj := range objects {
			for _, op := range archiveOps(obj.taskID, obj.id) {
				before := g.logs.String()
				w := g.call(op.method, op.path, who.tok, op.body)
				if w.Code != 403 || decodeBody(t, w)["code"] != codeForbiddenRole {
					t.Errorf("%s %s on %s's archive: %d %s, want 403 forbidden_role", who.name, op.name, obj.owner, w.Code, w.Body.String())
				}
				if strings.Contains(w.Body.String(), `"task_id"`) || strings.Contains(w.Body.String(), "archive_path") {
					t.Errorf("%s %s on %s's archive leaked metadata: %s", who.name, op.name, obj.owner, w.Body.String())
				}
				line := strings.TrimPrefix(g.logs.String(), before)
				if !strings.Contains(line, "[authz] denied") || !strings.Contains(line, "user="+who.name) || !strings.Contains(line, "role=analyst") ||
					!strings.Contains(line, "route="+strings.ReplaceAll(op.pattern, " ", "_")) {
					t.Errorf("%s %s on %s's archive: no audit line for the refusal; log: %q", who.name, op.name, obj.owner, line)
				}
			}
			if s := g.state(obj.id); s != "ready" {
				t.Fatalf("%s's archive changed state after %s's refused calls: %s", obj.owner, who.name, s)
			}
		}
		// Creation for a live task is refused alike and queues nothing.
		for _, op := range archiveOps(live, 0)[:2] {
			before := g.logs.String()
			w := g.call(op.method, op.path, who.tok, op.body)
			if w.Code != 403 || decodeBody(t, w)["code"] != codeForbiddenRole {
				t.Errorf("%s %s on a live task: %d %s, want 403 forbidden_role", who.name, op.name, w.Code, w.Body.String())
			}
			if line := strings.TrimPrefix(g.logs.String(), before); !strings.Contains(line, "[authz] denied route="+strings.ReplaceAll(op.pattern, " ", "_")) ||
				!strings.Contains(line, "user="+who.name) {
				t.Errorf("%s %s on a live task: no audit line; log: %q", who.name, op.name, line)
			}
		}
		if n := g.archiveRows(live); n != 0 {
			t.Fatalf("%s's refused creation queued %d archive rows", who.name, n)
		}
	}

	// The administrator sees every account's archive; the list and each read are audited with the objects returned.
	before := g.logs.String()
	g.call("GET", "/api/task-archives?q=secret-search", g.adminTok, nil)
	w := g.call("GET", "/api/task-archives?page=1&size=100", g.adminTok, nil)
	if w.Code != 200 {
		t.Fatalf("admin list: %d %s", w.Code, w.Body.String())
	}
	for _, obj := range objects {
		if !strings.Contains(w.Body.String(), fmt.Sprintf(`"task_id":%s`, obj.taskID)) {
			t.Errorf("admin list misses %s's archive: %s", obj.owner, w.Body.String())
		}
		if w := g.call("GET", fmt.Sprintf("/api/task-archives/%d", obj.id), g.adminTok, nil); w.Code != 200 {
			t.Errorf("admin get %s's archive: %d %s", obj.owner, w.Code, w.Body.String())
		}
	}
	g.call("GET", "/api/task-archives/999999999", g.adminTok, nil)
	logged := strings.TrimPrefix(g.logs.String(), before)
	listLine := ""
	for _, l := range strings.Split(logged, "\n") {
		if strings.Contains(l, "[task-archive] action=list ") {
			listLine = l
		}
	}
	for _, obj := range objects {
		if !strings.Contains(listLine, "archive=") || !containsID(listLine, "archive=", obj.id) || !containsID(listLine, "task=", mustInt(t, obj.taskID)) {
			t.Errorf("list audit line misses %s's archive %d/task %s: %q", obj.owner, obj.id, obj.taskID, listLine)
		}
		if want := fmt.Sprintf("[task-archive] action=get archive=%d task=%s operator=ARTEX uid=", obj.id, obj.taskID); !strings.Contains(logged, want) {
			t.Errorf("no get audit line %q in %q", want, logged)
		}
	}
	if !strings.Contains(logged, "action=get archive=999999999 task=- operator=ARTEX") || !strings.Contains(logged, "result=not_found") {
		t.Errorf("no audit line for the get of a missing archive: %q", logged)
	}
	if strings.Contains(logged, "secret-search") {
		t.Errorf("the search string was logged: %q", logged)
	}

	// Administrator restore (single and batch) and delete are allowed and audited.
	before = g.logs.String()
	if w := g.call("POST", fmt.Sprintf("/api/task-archives/%d/restore", aliceArchive), g.adminTok, "{}"); w.Code != 202 {
		t.Fatalf("admin restore: %d %s", w.Code, w.Body.String())
	}
	if s := g.state(aliceArchive); s != "restore_queued" {
		t.Fatalf("admin restore left state %s", s)
	}
	if w := g.call("POST", "/api/task-archives/restore/batch", g.adminTok, fmt.Sprintf(`{"archive_ids":[%d]}`, bobArchive)); w.Code != 202 {
		t.Fatalf("admin batch restore: %d %s", w.Code, w.Body.String())
	}
	if w := g.call("DELETE", fmt.Sprintf("/api/task-archives/%d", adminArchive), g.adminTok, nil); w.Code != 202 {
		t.Fatalf("admin delete: %d %s", w.Code, w.Body.String())
	}
	logged = strings.TrimPrefix(g.logs.String(), before)
	for _, want := range []string{
		fmt.Sprintf("[task-archive] action=restore archive=%d task=%s operator=ARTEX uid=", aliceArchive, aliceTask),
		fmt.Sprintf("[task-archive] action=restore archive=%d task=%s operator=ARTEX uid=", bobArchive, bobTask),
		fmt.Sprintf("[task-archive] action=delete archive=%d task=%s operator=ARTEX uid=", adminArchive, adminTask),
	} {
		if !strings.Contains(logged, want) {
			t.Errorf("no audit line %q in %q", want, logged)
		}
	}
	if strings.Contains(logged, "[authz] denied") {
		t.Errorf("administrator calls were logged as refused: %q", logged)
	}
}

// No token: every archive route answers 401 and changes nothing.
func TestTaskArchiveRoutesNeedAToken(t *testing.T) {
	g := &archiveAuthzRig{newAcctRig(t)}
	taskID, id := g.archivedTask("anonymous probe", g.adminTok)
	for _, op := range archiveOps(taskID, id) {
		if w := g.call(op.method, op.path, "", op.body); w.Code != 401 {
			t.Errorf("%s without a token: %d, want 401", op.name, w.Code)
		}
	}
	if s := g.state(id); s != "ready" {
		t.Fatalf("state %s after anonymous calls", s)
	}
}

// Agents have no route or tool to archives (#673): the store functions that read, restore or delete an archive are
// called only by the archive routes and the archive worker. A tool, an orchestration function or another route that
// starts calling one fails here and needs its own authorization review.
//
// Start-up crash recovery of the worker (#941) also reads the archive. Outside the two whole files, a use is allowed
// only for one (file, outermost top-level function, name), and the recovery's own entry points are guarded like the
// store. Any mention inside a function counts, so a method value (f := pg.GetTaskArchive) is a use too.
func TestOnlyTheArchiveRoutesReachTheArchiveStore(t *testing.T) {
	guarded := map[string]bool{
		"ListTaskArchives": true, "GetTaskArchive": true, "GetTaskArchiveByTask": true, "ArchivedAggregateStats": true,
		"QueueTaskArchive": true, "QueueTaskArchiveRestore": true, "QueueTaskArchiveDelete": true,
		"SnapshotTaskArchive": true, "SnapshotTaskArchiveWithLLMRecords": true, "RestoreTaskArchive": true,
		"RestoreTaskArchiveWithLLMRecords": true, "IsTaskArchiveRestored": true, "ClaimTaskArchiveJob": true,
		"CompleteTaskArchive": true, "CompleteTaskArchiveRestore": true, "DeleteTaskArchiveStub": true,
		// archive package files
		"taskArchiveRoot": true, "taskArchivePath": true, "extractTaskArchivePackage": true,
		// crash-recovery entry points that read, move or remove an archive's files
		"readVerifiedArchiveManifest": true, "managedArchivePackage": true, "trafficArchiveOutcome": true,
		"recoverTaskArchiveStages": true, "recoverTaskArchiveRestoreStages": true, "recoverTaskArchiveDeletePackages": true,
	}
	allowed := map[string]bool{"server/task_archives.go": true, "server/task_archive_package.go": true}
	type use struct{ file, function, name string }
	allowedUses := map[use]bool{
		{"server/task_archive_manifest.go", "trafficArchiveOutcome", "GetTaskArchive"}:              true,
		{"server/task_archive_manifest.go", "trafficArchiveOutcome", "readVerifiedArchiveManifest"}: true,
		{"server/task_archive_manifest.go", "readVerifiedArchiveManifest", "taskArchivePath"}:       true,
		{"server/task_archive_manifest.go", "managedArchivePackage", "taskArchivePath"}:             true,
		{"server/manager.go", "NewManager", "trafficArchiveOutcome"}:                                true,
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			switch rel {
			case "db", "web", "node_modules", ".git", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		checked++
		slashed := filepath.ToSlash(rel)
		scan := func(function string, n ast.Node) {
			ast.Inspect(n, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if ok && guarded[id.Name] && !allowed[slashed] && !allowedUses[use{slashed, function, id.Name}] {
					t.Errorf("%s: %q uses %s: archive access outside the archive routes and worker needs an authorization review (#673)", rel, function, id.Name)
				}
				return true
			})
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				function := d.Name.Name
				if d.Recv != nil {
					function = "method " + function // no allowance is for a method
				}
				if d.Body != nil {
					scan(function, d.Body)
				}
			case *ast.GenDecl: // package-level initializers
				for _, spec := range d.Specs {
					if v, ok := spec.(*ast.ValueSpec); ok {
						for _, value := range v.Values {
							scan("", value)
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 100 {
		t.Fatalf("only %d source files checked", checked)
	}
}

// A refused call's audit line keeps its fields: the request path is the analyst's own input, and a Unicode space or a
// bidi override in it must not render as a forged "user=" or "role=" field of the line.
func TestTaskArchiveRefusalAuditCannotBeForged(t *testing.T) {
	g := &archiveAuthzRig{newAcctRig(t)}
	_, tok, _ := g.analystSession("arch-mallory")
	// "1<EM SPACE>user=ARTEX<NBSP>role=admin<LINE SEPARATOR><RLO>x"
	before := g.logs.String()
	w := g.call("GET", "/api/task-archives/1%E2%80%83user=ARTEX%C2%A0role=admin%E2%80%A8%E2%80%AEx", tok, nil)
	if w.Code != 403 {
		t.Fatalf("refused call: %d %s", w.Code, w.Body.String())
	}
	line := strings.TrimPrefix(g.logs.String(), before)
	if !strings.Contains(line, "[authz] denied") {
		t.Fatalf("no audit line: %q", line)
	}
	if strings.ContainsAny(line, "\u2003\u00a0\u2028\u202e") {
		t.Errorf("the audit line kept a Unicode space or format character: %q", line)
	}
	if !strings.Contains(line, "path=/api/task-archives/1_user=ARTEX_role=admin__x") || !strings.Contains(line, "user=arch-mallory") {
		t.Errorf("unexpected audit line: %q", line)
	}
}

// liveTask creates a paused, live task (no archive).
func (g *archiveAuthzRig) liveTask(name string) string {
	g.t.Helper()
	task, err := g.s.m.CreateTask(name, "archive authorization fixture", nil, 0, 0)
	if err != nil {
		g.t.Fatal(err)
	}
	numeric, _ := strconv.ParseInt(task.ID, 10, 64)
	g.t.Cleanup(func() {
		_, _ = g.s.m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, numeric)
		_ = g.s.m.pg.DeleteTask(numeric)
	})
	if err := g.s.m.pg.SetPaused(numeric, true); err != nil {
		g.t.Fatal(err)
	}
	return task.ID
}

func (g *archiveAuthzRig) archiveRows(taskID string) int {
	g.t.Helper()
	var n int
	if err := g.s.m.pg.QueryRow(`SELECT count(*) FROM task_archives WHERE task_id=$1`, mustInt(g.t, taskID)).Scan(&n); err != nil {
		g.t.Fatal(err)
	}
	return n
}

func mustInt(t *testing.T, s string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// containsID reports whether the comma-separated list after key in line holds id.
func containsID(line, key string, id int64) bool {
	i := strings.Index(line, " "+key)
	if i < 0 {
		return false
	}
	list := line[i+1+len(key):]
	if j := strings.IndexByte(list, ' '); j >= 0 {
		list = list[:j]
	}
	for _, f := range strings.Split(list, ",") {
		if f == strconv.FormatInt(id, 10) {
			return true
		}
	}
	return false
}

// Archive creation by the administrator, single and batch, is audited per task with the archive it queued; a batch
// item that is refused is audited with its outcome.
func TestTaskArchiveCreationIsAudited(t *testing.T) {
	g := &archiveAuthzRig{newAcctRig(t)}
	one, two, three := g.liveTask("audit one"), g.liveTask("audit two"), g.liveTask("audit three")
	before := g.logs.String()
	w := g.call("POST", "/api/tasks/"+one+"/archive", g.adminTok, "{}")
	if w.Code != 202 {
		t.Fatalf("admin archive: %d %s", w.Code, w.Body.String())
	}
	raw, _ := decodeBody(t, w)["id"].(float64)
	w = g.call("POST", "/api/tasks/archive/batch", g.adminTok, `{"task_ids":["`+two+`","`+three+`","`+one+`","x"]}`)
	if w.Code != 202 {
		t.Fatalf("admin batch archive: %d %s", w.Code, w.Body.String())
	}
	logged := strings.TrimPrefix(g.logs.String(), before)
	for _, want := range []string{
		fmt.Sprintf("[task-archive] action=create archive=%d task=%s operator=ARTEX uid=", int64(raw), one),
		"action=create archive=- task=- operator=ARTEX", // the invalid id
	} {
		if !strings.Contains(logged, want) {
			t.Errorf("no audit line %q in %q", want, logged)
		}
	}
	for _, id := range []string{two, three} {
		if !strings.Contains(logged, "task="+id+" operator=ARTEX uid=") || g.archiveRows(id) != 1 {
			t.Errorf("batch item %s: no audit line or no archive; log %q", id, logged)
		}
	}
	if n := strings.Count(logged, "[task-archive] action=create"); n != 5 {
		t.Errorf("%d create audit lines, want 5 (one single, four batch items): %q", n, logged)
	}
	if !strings.Contains(logged, "task="+one+" operator=ARTEX uid=") || strings.Count(logged, "task="+one+" ") != 2 {
		t.Errorf("the second archive request for task %s is not audited: %q", one, logged)
	}
	if strings.Contains(logged, "archive_path") || strings.Contains(logged, "/archives/") {
		t.Errorf("an audit line names a package path: %q", logged)
	}
}

// Requests the handlers reject before any object is reached are audited too: an invalid id on a single restore or
// delete, and a malformed batch.
func TestTaskArchiveRejectedRequestsAreAudited(t *testing.T) {
	g := &archiveAuthzRig{newAcctRig(t)}
	for _, c := range []struct{ method, path, body, want string }{
		{"POST", "/api/task-archives/x/restore", "{}", "action=restore archive=- task=- operator=ARTEX uid="},
		{"DELETE", "/api/task-archives/x", "", "action=delete archive=- task=- operator=ARTEX uid="},
		{"POST", "/api/task-archives/restore/batch", `{"archive_ids":[]}`, "action=restore archive=- task=- operator=ARTEX"},
		{"POST", "/api/task-archives/delete/batch", `not json`, "action=delete archive=- task=- operator=ARTEX"},
		{"POST", "/api/tasks/archive/batch", `{"task_ids":[]}`, "action=create archive=- task=- operator=ARTEX"},
	} {
		before := g.logs.String()
		w := g.call(c.method, c.path, g.adminTok, c.body)
		if w.Code != 400 {
			t.Errorf("%s %s: %d, want 400", c.method, c.path, w.Code)
		}
		if line := strings.TrimPrefix(g.logs.String(), before); !strings.Contains(line, c.want) {
			t.Errorf("%s %s: no audit line %q in %q", c.method, c.path, c.want, line)
		}
	}
}
