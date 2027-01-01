package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// TestSandboxScopeIgnoresOverBroadRows: rows already stored before the write guard
// existed (an upgraded database, a restored archive) must not reach egress when they
// are broader than the guard for their source allows. An agent row gets the agent
// limit (IPv4 /16, IPv6 /32, no public suffix, no single label); an operator row gets
// only the universe limit (IPv4 /8, IPv6 /16, no public suffix). The rest of the scope
// still resolves: dropping one row narrows egress, it never widens it (#842).
func TestSandboxScopeIgnoresOverBroadRows(t *testing.T) {
	pg := openScopePG(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	task, err := pg.CreateTaskWithOptions("scope-breadth-"+suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	okDom := "ok-" + suffix + ".test"
	rows := []struct{ kind, col, val, src string }{
		// dropped
		{"cidr", "net", "0.0.0.0/1", "agent"},
		{"cidr", "net", "10.0.0.0/8", "agent"},
		{"cidr", "net", "::/1", "agent"},
		{"root_domain", "domain", "com", "agent"},
		{"subdomain", "domain", "internal", "agent"},
		{"cidr", "net", "0.0.0.0/0", "manual"},
		{"cidr", "net", "128.0.0.0/1", "manual"},
		{"cidr", "net", "::/0", "manual"},
		{"subdomain", "domain", "co.uk", "manual"},
		// kept
		{"cidr", "net", "203.0.113.0/24", "agent"},
		{"root_domain", "domain", okDom, "agent"},
		{"cidr", "net", "172.16.0.0/12", "manual"},
		{"subdomain", "domain", "corp", "manual"},
	}
	for _, r := range rows {
		q := `INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,$2,$3,$4)`
		if r.col == "net" {
			q = `INSERT INTO task_scope(task_id,kind,net,source) VALUES($1,$2,$3::cidr,$4)`
		}
		if _, err := pg.Exec(q, task.ID, r.kind, r.val, r.src); err != nil {
			t.Fatalf("insert %v: %v", r, err)
		}
	}
	info := taskSandboxRunInfo(pg, t.TempDir(), strconv.FormatInt(task.ID, 10))
	if info.ScopeErr != nil {
		t.Fatalf("ScopeErr=%v", info.ScopeErr)
	}
	for _, bad := range []string{"0.0.0.0/0", "0.0.0.0/1", "10.0.0.0/8", "::/0", "::/1", "128.0.0.0/1"} {
		if scopeHas(info.ScopeCIDRs, bad) {
			t.Errorf("over-broad %s reached egress: %v", bad, info.ScopeCIDRs)
		}
	}
	for _, bad := range []string{"com", "internal", "co.uk"} {
		if scopeHas(info.ScopeDomains, bad) {
			t.Errorf("over-broad domain %q reached egress: %v", bad, info.ScopeDomains)
		}
	}
	for _, want := range []string{"203.0.113.0/24", "172.16.0.0/12"} {
		if !scopeHas(info.ScopeCIDRs, want) {
			t.Errorf("%s missing from egress: %v", want, info.ScopeCIDRs)
		}
	}
	// a non-wildcard subdomain row is one exact host (#890, GHSA-rh6h)
	for _, want := range []string{okDom, sandbox.ExactDomainEntry("corp")} {
		if !scopeHas(info.ScopeDomains, want) {
			t.Errorf("%s missing from egress: %v", want, info.ScopeDomains)
		}
	}

	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	for _, u := range []string{"http://169.254.169.254/", "http://10.1.2.3/", "http://8.8.8.8/", "http://[2001:4860::8888]/"} {
		if err := pol.CheckURL(t.Context(), u); err == nil {
			t.Errorf("%s admitted by the scope of the legacy rows", u)
		}
	}
	if err := pol.CheckURL(t.Context(), "http://203.0.113.9/"); err != nil {
		t.Errorf("in-scope address refused: %v", err)
	}
}

// TestSandboxScopeExcludesPlannerScope: a row the planner records through
// add_task_scope (stored source='auto') stays out of egress, and an operator approval
// of the same value (POST /api/tasks/{id}/scope) promotes it into egress.
func TestSandboxScopeExcludesPlannerScope(t *testing.T) {
	pg := openScopePG(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	task, err := pg.CreateTaskWithOptions("scope-planner-"+suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	as := pg.Assets()
	if _, err := as.AddAgentScope(task.ID, "cidr", "198.51.100.0/24", "planner", "auto"); err != nil {
		t.Fatal(err)
	}
	tid := strconv.FormatInt(task.ID, 10)
	if info := taskSandboxRunInfo(pg, "", tid); scopeHas(info.ScopeCIDRs, "198.51.100.0/24") {
		t.Fatalf("planner-recorded scope reached egress: %v", info.ScopeCIDRs)
	}
	if _, err := as.AddAgentScope(task.ID, "cidr", "198.51.100.0/24", "operator approves", "manual"); err != nil {
		t.Fatal(err)
	}
	if info := taskSandboxRunInfo(pg, "", tid); !scopeHas(info.ScopeCIDRs, "198.51.100.0/24") {
		t.Fatalf("operator approval did not reach egress: %v", info.ScopeCIDRs)
	}
}

// TestTaskScopeAPIBreadthAndApproval drives POST /api/tasks/{id}/scope: never-legitimate
// values are 400, a legitimate broad operator range is accepted, and adding a value the
// planner already recorded (source auto) promotes it to manual so it reaches egress.
func TestTaskScopeAPIBreadthAndApproval(t *testing.T) {
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}
	task, err := m.CreateTaskWithOptions("scope-api-"+strconv.FormatInt(time.Now().UnixNano(), 36), "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = m.pg.DeleteTask(tid) })

	post := func(kind, value string) int {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"kind": kind, "value": value, "reason": "test"})
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/scope", bytes.NewReader(body))
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		s.taskScopeAdd(rec, req)
		return rec.Code
	}
	for _, c := range [][2]string{{"cidr", "0.0.0.0/0"}, {"cidr", "::/0"}, {"cidr", "0.0.0.0/7"}, {"root_domain", "com"}, {"subdomain", "co.uk"}} {
		if code := post(c[0], c[1]); code != http.StatusBadRequest {
			t.Errorf("%s %s: status=%d want 400", c[0], c[1], code)
		}
	}
	if code := post("cidr", "10.0.0.0/8"); code != http.StatusOK {
		t.Fatalf("legitimate operator /8: status=%d", code)
	}
	if _, err := m.pg.Assets().AddAgentScope(tid, "cidr", "198.51.100.0/24", "planner", "auto"); err != nil {
		t.Fatal(err)
	}
	if info := taskSandboxRunInfo(m.pg, "", task.ID); scopeHas(info.ScopeCIDRs, "198.51.100.0/24") {
		t.Fatalf("planner row reached egress before approval: %v", info.ScopeCIDRs)
	}
	if code := post("cidr", "198.51.100.0/24"); code != http.StatusOK {
		t.Fatalf("approve planner row: status=%d", code)
	}
	info := taskSandboxRunInfo(m.pg, "", task.ID)
	if !scopeHas(info.ScopeCIDRs, "198.51.100.0/24") || !scopeHas(info.ScopeCIDRs, "10.0.0.0/8") {
		t.Fatalf("approved rows missing from egress: %v", info.ScopeCIDRs)
	}
}
