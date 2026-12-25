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

	// Archive creation stays open to analysts (it exposes nothing); the archives it makes are not theirs to read.
	aliceTask, aliceArchive := g.archivedTask("alice's task", aliceTok)
	bobTask, bobArchive := g.archivedTask("bob's task", bobTok)
	adminTask, adminArchive := g.archivedTask("admin's task", g.adminTok)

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
	}

	// The administrator sees every account's archive.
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

	// Administrator restore (single and batch) and delete are allowed and audited.
	before := g.logs.String()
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
	logged := strings.TrimPrefix(g.logs.String(), before)
	for _, want := range []string{
		fmt.Sprintf("[task-archive] action=restore archive=%d task=%s operator=ARTEX", aliceArchive, aliceTask),
		fmt.Sprintf("[task-archive] action=restore archive=%d task=%s operator=ARTEX", bobArchive, bobTask),
		fmt.Sprintf("[task-archive] action=delete archive=%d task=%s operator=ARTEX", adminArchive, adminTask),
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
func TestOnlyTheArchiveRoutesReachTheArchiveStore(t *testing.T) {
	guarded := map[string]bool{
		"ListTaskArchives": true, "GetTaskArchive": true, "GetTaskArchiveByTask": true, "ArchivedAggregateStats": true,
		"QueueTaskArchive": true, "QueueTaskArchiveRestore": true, "QueueTaskArchiveDelete": true,
		"SnapshotTaskArchive": true, "SnapshotTaskArchiveWithLLMRecords": true, "RestoreTaskArchive": true,
		"RestoreTaskArchiveWithLLMRecords": true, "IsTaskArchiveRestored": true, "ClaimTaskArchiveJob": true,
		"CompleteTaskArchive": true, "CompleteTaskArchiveRestore": true, "DeleteTaskArchiveStub": true,
		// archive package files
		"taskArchiveRoot": true, "taskArchivePath": true, "extractTaskArchivePackage": true,
	}
	allowed := map[string]bool{"server/task_archives.go": true, "server/task_archive_package.go": true}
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
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			name := ""
			switch fn := call.Fun.(type) {
			case *ast.SelectorExpr:
				name = fn.Sel.Name
			case *ast.Ident:
				name = fn.Name
			}
			if guarded[name] && !allowed[filepath.ToSlash(rel)] {
				t.Errorf("%s calls %s: archive access outside the archive routes and worker needs an authorization review (#673)", rel, name)
			}
			return true
		})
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
