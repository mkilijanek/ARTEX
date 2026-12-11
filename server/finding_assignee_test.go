package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// Tests of the finding assignee (issue #78): the tri-state PATCH field, who may do what, the audit trail, the account
// lifecycle hook, the filter and the picker, the exports, and the rule that an agent never sees the assignee.

type assigneeAPI struct {
	*ticketAPI
	admin *db.User
}

func newAssigneeAPI(t *testing.T) *assigneeAPI {
	t.Helper()
	a := newTicketAPI(t)
	restoreTestAdmin(t, a.s.m.pg)
	// Accounts that other tests (or an earlier failed run) left behind would show up in the picker. Assignments and the
	// audit trail reference accounts, so they go first, now and when the test ends (this cleanup runs before the
	// account removal that restoreTestAdmin and makeTestAnalyst registered).
	clean := func() {
		_, _ = a.s.m.pg.Exec(`UPDATE findings SET assignee_id = NULL WHERE assignee_id IS NOT NULL`)
		_, _ = a.s.m.pg.Exec(`DELETE FROM finding_assignment_events`)
		_, _ = a.s.m.pg.Exec(`DELETE FROM users WHERE role <> 'admin'`)
	}
	clean()
	t.Cleanup(clean)
	admin, err := a.s.m.pg.AdminUser(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return &assigneeAPI{ticketAPI: a, admin: admin}
}

// analyst creates an active analyst with a display name and returns it with its session token.
func (a *assigneeAPI) analyst(name, display string) (*db.User, string) {
	a.t.Helper()
	u, tok := makeTestAnalyst(a.t, a.s, name)
	if display != "" {
		if _, err := a.s.m.pg.SetDisplayName(context.Background(), u.ID, display); err != nil {
			a.t.Fatal(err)
		}
	}
	return u, tok
}

func (a *assigneeAPI) patchAs(token, body string) *httptest.ResponseRecorder {
	a.t.Helper()
	return a.do("PATCH", a.path(), "application/json", body, token)
}

func (a *assigneeAPI) assignAs(token string, id int64) *httptest.ResponseRecorder {
	a.t.Helper()
	return a.patchAs(token, fmt.Sprintf(`{"assignee_id":%d}`, id))
}

func (a *assigneeAPI) stored() *int64 {
	a.t.Helper()
	var v *int64
	if err := a.s.m.pg.QueryRow(`SELECT assignee_id FROM findings WHERE id=$1`, a.finding).Scan(&v); err != nil {
		a.t.Fatal(err)
	}
	return v
}

func (a *assigneeAPI) assertStored(want int64, label string) {
	a.t.Helper()
	got := a.stored()
	switch {
	case want == 0 && got != nil:
		a.t.Fatalf("%s: assignee is %d, want none", label, *got)
	case want != 0 && (got == nil || *got != want):
		a.t.Fatalf("%s: assignee is %v, want %d", label, got, want)
	}
}

type assigneeView struct {
	Assignee *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"assignee"`
}

func decodeAssignee(t *testing.T, raw []byte) assigneeView {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["assignee"]; !ok {
		t.Fatalf("the assignee key is missing: %s", raw)
	}
	var v assigneeView
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// Absent leaves the assignment alone, null clears it, a number or a numeric string sets it; the response, the detail, the
// list and the per-task list all carry {id, name} or null.
func TestPatchFindingAssigneeTriState(t *testing.T) {
	a := newAssigneeAPI(t)
	u, _ := a.analyst("tri-alice", "Alice Analyst")
	if v := decodeAssignee(t, a.get(a.path()).Body.Bytes()); v.Assignee != nil {
		t.Fatalf("a new finding has an assignee: %+v", v.Assignee)
	}
	w := a.patchAs("", fmt.Sprintf(`{"assignee_id":%d}`, u.ID))
	if w.Code != 200 {
		t.Fatalf("assign: %d %s", w.Code, w.Body)
	}
	if v := decodeAssignee(t, w.Body.Bytes()); v.Assignee == nil || v.Assignee.ID != strconv.FormatInt(u.ID, 10) || v.Assignee.Name != "Alice Analyst" {
		t.Fatalf("response assignee: %+v", v.Assignee)
	}
	a.assertStored(u.ID, "after the assign")
	if v := decodeAssignee(t, a.get(a.path()).Body.Bytes()); v.Assignee == nil || v.Assignee.Name != "Alice Analyst" {
		t.Fatalf("detail: %+v", v.Assignee)
	}
	if got := a.get("/api/exploration/findings?task=" + strconv.FormatInt(a.taskID, 10)).Body.String(); !strings.Contains(got, `"Alice Analyst"`) {
		t.Fatalf("per-task list lacks the assignee: %s", got)
	}
	if got := a.get("/api/exploration/findings?page=1&limit=20").Body.String(); !strings.Contains(got, `"Alice Analyst"`) {
		t.Fatalf("paged list lacks the assignee: %s", got)
	}
	// Absent: another field only.
	if w := a.patchAs("", `{"severity":"high"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	a.assertStored(u.ID, "after a patch without assignee_id")
	// A numeric string is accepted and is a no-op for the same account.
	if w := a.patchAs("", fmt.Sprintf(`{"assignee_id":"%d"}`, u.ID)); w.Code != 200 {
		t.Fatalf("string id: %d %s", w.Code, w.Body)
	}
	// null clears, and is not "nothing to update".
	w = a.patchAs("", `{"assignee_id":null}`)
	if w.Code != 200 || decodeAssignee(t, w.Body.Bytes()).Assignee != nil {
		t.Fatalf("clear: %d %s", w.Code, w.Body)
	}
	a.assertStored(0, "after null")
	if w := a.patchAs("", `{}`); w.Code != 400 || !strings.Contains(errField(t, w), "assignee_id") {
		t.Fatalf("empty patch: %d %s", w.Code, w.Body)
	}
}

// Anything that is not an account id or null is a fixed 400 that echoes nothing and changes nothing, next to any other
// field too: a refused assignee leaves status untouched and notifies nobody.
func TestPatchFindingAssigneeRejectsBadValues(t *testing.T) {
	a := newAssigneeAPI(t)
	u, _ := a.analyst("bad-alice", "")
	if w := a.assignAs("", u.ID); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	const canary = "ASGCANARY"
	for name, raw := range map[string]string{
		"float":        `1.5`,
		"exponent":     `1e2`,
		"zero":         `0`,
		"negative":     `-3`,
		"bool":         `true`,
		"object":       `{"` + canary + `":1}`,
		"array":        `[1]`,
		"text":         `"` + canary + `"`,
		"empty string": `""`,
		"too long":     `1234567890123456789012`,
		"overflow":     `9223372036854775808`,
		"hex":          `"0x10"`,
		"padded":       `" 7"`,
	} {
		w := a.patchAs("", `{"assignee_id":`+raw+`}`)
		if w.Code != 400 || strings.Contains(w.Body.String(), canary) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		a.assertStored(u.ID, name)
	}
	// A refused assignee does not apply the status that came with it.
	eventsBefore := a.events()
	for _, body := range []string{
		`{"status":"confirmed","assignee_id":987654321}`,
		`{"status":"confirmed","assignee_id":-1}`,
		`{"assignee_id":987654321,"severity":"critical"}`,
	} {
		if w := a.patchAs("", body); w.Code != 400 {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	var status, severity string
	if err := a.s.m.pg.QueryRow(`SELECT status, severity FROM findings WHERE id=$1`, a.finding).Scan(&status, &severity); err != nil {
		t.Fatal(err)
	}
	if status == "confirmed" || severity == "critical" || a.events() != eventsBefore {
		t.Fatalf("a refused assignee changed other fields: status=%q severity=%q events %d -> %d", status, severity, eventsBefore, a.events())
	}
	// Bad value of another field: the assignee is not written either.
	if w := a.patchAs("", `{"status":"no-such-status","assignee_id":null}`); w.Code != 400 {
		t.Fatalf("bad status: %d", w.Code)
	}
	a.assertStored(u.ID, "bad status next to a clear")
	// Unknown finding.
	r := httptest.NewRequest("PATCH", "/api/exploration/findings/999999999", strings.NewReader(fmt.Sprintf(`{"assignee_id":%d}`, u.ID)))
	r.Header.Set("Authorization", "Bearer "+a.token)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.s.Handler().ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatalf("unknown finding: %d %s", w.Code, w.Body)
	}
}

// A disabled, a deleted and an unknown account are one and the same refusal, and the stored assignee stays.
func TestPatchFindingAssigneeRefusesInactiveAccounts(t *testing.T) {
	a := newAssigneeAPI(t)
	ctx := context.Background()
	keep, _ := a.analyst("inact-keep", "")
	off, _ := a.analyst("inact-off", "")
	gone, _ := a.analyst("inact-gone", "")
	if w := a.assignAs("", keep.ID); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if _, _, err := a.s.m.pg.SetDisabled(ctx, a.admin.ID, off.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.s.m.pg.DeleteUser(ctx, a.admin.ID, gone.ID); err != nil {
		t.Fatal(err)
	}
	var first string
	for name, id := range map[string]int64{"disabled": off.ID, "deleted (tombstone)": gone.ID, "unknown": 987654321} {
		w := a.assignAs("", id)
		if w.Code != 400 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		if first == "" {
			first = w.Body.String()
		} else if w.Body.String() != first {
			t.Errorf("%s: the reply %q differs from the others %q: it must not tell the cases apart", name, w.Body.String(), first)
		}
		a.assertStored(keep.ID, name)
	}
}

// Analysts share findings (design decision 6): an analyst assigns any finding to any active account, itself included, and
// clears it. The actor in the audit trail is the authenticated account, whatever the body says; the body cannot change a
// role, a name or anything but the assignee; an analyst has no way to reach the account routes.
func TestAnalystAssigneeAuthorizationAndAudit(t *testing.T) {
	a := newAssigneeAPI(t)
	ctx := context.Background()
	alice, aliceTok := a.analyst("auth-alice", "Alice")
	bob, bobTok := a.analyst("auth-bob", "Bob")
	if w := a.assignAs(aliceTok, bob.ID); w.Code != 200 { // to someone else
		t.Fatalf("analyst assigns to another: %d %s", w.Code, w.Body)
	}
	a.assertStored(bob.ID, "alice assigned to bob")
	if w := a.assignAs(bobTok, alice.ID); w.Code != 200 { // takes it over and hands it on
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	// Smuggled fields have no effect; the actor and the target come from the principal and the id.
	body := fmt.Sprintf(`{"assignee_id":%d,"assignee_username":"ARTEX","actor_id":%d,"actor":"ARTEX","role":"admin","display_name":"Root","is_me":true,"assignee":{"id":"%d"}}`, bob.ID, a.admin.ID, a.admin.ID)
	if w := a.patchAs(aliceTok, body); w.Code != 200 {
		t.Fatalf("smuggled fields: %d %s", w.Code, w.Body)
	}
	a.assertStored(bob.ID, "smuggled assignee_username/actor")
	for _, u := range []*db.User{alice, bob} {
		got, err := a.s.m.pg.UserByID(ctx, u.ID)
		if err != nil || got.Role != db.RoleAnalyst || got.TokenVersion != u.TokenVersion {
			t.Errorf("account %d changed through the finding patch: %+v %v", u.ID, got, err)
		}
	}
	if w := a.patchAs(aliceTok, `{"assignee_id":null}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	evs, err := a.s.m.pg.ListFindingAssignmentEvents(ctx, a.finding)
	if err != nil {
		t.Fatal(err)
	}
	wantActors := []int64{alice.ID, bob.ID, alice.ID, alice.ID} // bob, alice, bob(smuggled), clear
	if len(evs) != len(wantActors) {
		t.Fatalf("%d audit rows, want %d: %+v", len(evs), len(wantActors), evs)
	}
	for i, ev := range evs {
		if ev.ActorID == nil || *ev.ActorID != wantActors[i] {
			t.Errorf("audit row %d actor %v, want %d", i, ev.ActorID, wantActors[i])
		}
	}
	// No privilege comes with the assignee: the account routes stay administrator-only.
	for _, rq := range [][2]string{{"GET", "/api/users"}, {"PATCH", fmt.Sprintf("/api/users/%d", bob.ID)}, {"DELETE", fmt.Sprintf("/api/users/%d", bob.ID)}} {
		if w := a.do(rq[0], rq[1], "application/json", `{"disabled":true}`, aliceTok); w.Code != 403 {
			t.Errorf("analyst %s %s: %d, want 403", rq[0], rq[1], w.Code)
		}
	}
	// No token, no change.
	r := httptest.NewRequest("PATCH", a.path(), strings.NewReader(fmt.Sprintf(`{"assignee_id":%d}`, bob.ID)))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	a.s.Handler().ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("no token: %d", w.Code)
	}
}

// A disabled or deleted analyst's session no longer works, so it cannot assign anything, and a token of the tombstone
// cannot be used to assign to itself.
func TestTombstonedAnalystCannotAssign(t *testing.T) {
	a := newAssigneeAPI(t)
	ctx := context.Background()
	u, tok := a.analyst("tomb-user", "")
	if w := a.assignAs(tok, u.ID); w.Code != 200 {
		t.Fatalf("control: %d %s", w.Code, w.Body)
	}
	if _, _, err := a.s.m.pg.DeleteUser(ctx, a.admin.ID, u.ID); err != nil {
		t.Fatal(err)
	}
	a.assertStored(0, "after the delete")
	if w := a.assignAs(tok, u.ID); w.Code != 401 {
		t.Fatalf("a deleted account's token: %d %s", w.Code, w.Body)
	}
	if w := a.assignAs("", u.ID); w.Code != 400 {
		t.Fatalf("the administrator assigning to the tombstone: %d %s", w.Code, w.Body)
	}
	a.assertStored(0, "after the refused assignments")
}

// Disabling and deleting through the API clear the account's assignments and report how many; enabling restores none.
func TestUsersAPIUnassignsFindingsOfDisabledAndDeletedAccounts(t *testing.T) {
	a := newAssigneeAPI(t)
	u, _ := a.analyst("life-user", "")
	if w := a.assignAs("", u.ID); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	w := a.do("PATCH", fmt.Sprintf("/api/users/%d", u.ID), "application/json", `{"disabled":true}`, "")
	var out struct {
		Unassigned int `json:"findings_unassigned"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Unassigned != 1 {
		t.Fatalf("disable: %d %s", w.Code, w.Body)
	}
	a.assertStored(0, "after the disable")
	if w := a.do("PATCH", fmt.Sprintf("/api/users/%d", u.ID), "application/json", `{"disabled":false}`, ""); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	a.assertStored(0, "after the enable")
	if w := a.assignAs("", u.ID); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	w = a.do("DELETE", fmt.Sprintf("/api/users/%d", u.ID), "", "", "")
	out.Unassigned = 0
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Unassigned != 1 {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	a.assertStored(0, "after the delete")
}

// A finding that the task view shows as inherited is read-only there: the assignee cannot be changed through that context,
// and an unrelated context does not see the finding at all.
func TestPatchFindingAssigneeInheritedIsReadOnly(t *testing.T) {
	a := newAssigneeAPI(t)
	u, _ := a.analyst("inh-user", "")
	child, err := a.s.m.CreateTaskWithOptions("inherited assignee ctx", "fixture", db.TaskCreateOptions{SourceTaskIDs: []int64{a.taskID}})
	if err != nil {
		t.Fatal(err)
	}
	cid, _ := strconv.ParseInt(child.ID, 10, 64)
	t.Cleanup(func() { _ = a.s.m.pg.DeleteTask(cid) })
	unrelated, err := a.s.m.CreateTask("unrelated assignee ctx", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.ParseInt(unrelated.ID, 10, 64)
	t.Cleanup(func() { _ = a.s.m.pg.DeleteTask(uid) })

	body := fmt.Sprintf(`{"assignee_id":%d}`, u.ID)
	if w := a.do("PATCH", a.path()+"?context_task="+child.ID, "application/json", body, ""); w.Code != 403 {
		t.Fatalf("inherited: %d %s", w.Code, w.Body)
	}
	if w := a.do("PATCH", a.path()+"?context_task="+unrelated.ID, "application/json", body, ""); w.Code != 404 {
		t.Fatalf("unrelated context: %d %s", w.Code, w.Body)
	}
	if w := a.do("PATCH", a.path()+"?context_task=999999999", "application/json", body, ""); w.Code != 404 {
		t.Fatalf("unknown context: %d %s", w.Code, w.Body)
	}
	a.assertStored(0, "after the refused writes")
	// In the finding's own task it is writable.
	if w := a.do("PATCH", a.path()+"?context_task="+strconv.FormatInt(a.taskID, 10), "application/json", body, ""); w.Code != 200 {
		t.Fatalf("own task: %d %s", w.Code, w.Body)
	}
	a.assertStored(u.ID, "own task context")
}

// The assignee changes nothing else: other fields, the node payload and the notification events stay as they were.
func TestPatchFindingAssigneeLeavesEverythingElseAndNotifiesNobody(t *testing.T) {
	a := newAssigneeAPI(t)
	pg := a.s.m.pg
	u, _ := a.analyst("else-user", "")
	if w := a.patchAs("", `{"status":"confirmed","severity":"high","name":"Named","vulnclass":"IDOR","ticket_id":"SEC-1"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	type row struct{ status, severity, name, vulnclass, evidence, report, summary, ticket string }
	read := func() (r row) {
		t.Helper()
		if err := pg.QueryRow(`SELECT status,severity,name,vulnclass,evidence,COALESCE(report,''),summary,ticket_id FROM findings WHERE id=$1`, a.finding).
			Scan(&r.status, &r.severity, &r.name, &r.vulnclass, &r.evidence, &r.report, &r.summary, &r.ticket); err != nil {
			t.Fatal(err)
		}
		return
	}
	var payloadBefore string
	if err := pg.QueryRow(`SELECT payload::text FROM exploration_nodes WHERE id=$1`, a.nodeID).Scan(&payloadBefore); err != nil {
		t.Fatal(err)
	}
	var deliveriesBefore int
	if err := pg.QueryRow(`SELECT count(*) FROM notification_deliveries`).Scan(&deliveriesBefore); err != nil {
		t.Fatal(err)
	}
	before, eventsBefore := read(), a.events()
	if eventsBefore == 0 {
		t.Fatal("control: the status change should have registered a notification event")
	}
	for _, body := range []string{fmt.Sprintf(`{"assignee_id":%d}`, u.ID), `{"assignee_id":null}`} {
		if w := a.patchAs("", body); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	if after := read(); after != before {
		t.Fatalf("other fields changed: %+v -> %+v", before, after)
	}
	if a.events() != eventsBefore {
		t.Fatalf("notification events %d -> %d", eventsBefore, a.events())
	}
	var deliveriesAfter int
	if err := pg.QueryRow(`SELECT count(*) FROM notification_deliveries`).Scan(&deliveriesAfter); err != nil || deliveriesAfter != deliveriesBefore {
		t.Fatalf("notification_deliveries %d -> %d (%v)", deliveriesBefore, deliveriesAfter, err)
	}
	var payloadAfter string
	if err := pg.QueryRow(`SELECT payload::text FROM exploration_nodes WHERE id=$1`, a.nodeID).Scan(&payloadAfter); err != nil || payloadAfter != payloadBefore {
		t.Fatalf("node payload changed: %s -> %s (%v)", payloadBefore, payloadAfter, err)
	}
}

// GET /api/options/users: active accounts only, id and display name and is_me for the caller, nothing else.
func TestOptionsUsersListsActiveAccountsOnly(t *testing.T) {
	a := newAssigneeAPI(t)
	ctx := context.Background()
	alice, aliceTok := a.analyst("opt-alice", "Alice Visible")
	off, _ := a.analyst("opt-off", "Disabled Person")
	gone, _ := a.analyst("opt-gone", "Deleted Person")
	if _, _, err := a.s.m.pg.SetDisabled(ctx, a.admin.ID, off.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.s.m.pg.DeleteUser(ctx, a.admin.ID, gone.ID); err != nil {
		t.Fatal(err)
	}
	w := a.do("GET", "/api/options/users", "", "", aliceTok)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, leak := range []string{"Disabled Person", "Deleted Person", "opt-off", "opt-gone", "opt-alice", "role", "admin", "username", "token", "password"} {
		if strings.Contains(w.Body.String(), leak) {
			t.Errorf("the picker exposes %q: %s", leak, w.Body)
		}
	}
	var out struct {
		Users []map[string]any `json:"users"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	mine := 0
	for _, u := range out.Users {
		if len(u) != 3 || u["id"] == nil || u["name"] == nil || u["is_me"] == nil {
			t.Errorf("an entry has other keys than id, name, is_me: %v", u)
		}
		if u["is_me"] == true {
			mine++
			if u["id"] != strconv.FormatInt(alice.ID, 10) || u["name"] != "Alice Visible" {
				t.Errorf("is_me is on the wrong entry: %v", u)
			}
		}
	}
	if mine != 1 || len(out.Users) != 2 { // the administrator and alice
		t.Errorf("%d entries, %d marked mine: %s", len(out.Users), mine, w.Body)
	}
	// Seen by the administrator, the administrator is the one marked.
	var adm struct {
		Users []struct {
			ID   string `json:"id"`
			IsMe bool   `json:"is_me"`
		} `json:"users"`
	}
	if err := json.Unmarshal(a.get("/api/options/users").Body.Bytes(), &adm); err != nil {
		t.Fatal(err)
	}
	for _, u := range adm.Users {
		if u.IsMe != (u.ID == strconv.FormatInt(a.admin.ID, 10)) {
			t.Errorf("admin view: %+v", u)
		}
	}
	if w := a.do("GET", "/api/options/users", "", "", "not-a-token"); w.Code != 401 {
		t.Errorf("without a valid token: %d", w.Code)
	}
}

// assignee=me is the caller's account taken from the token: the list, the groups and the export narrow to it, another
// caller sees its own, and a value that is not understood matches nothing instead of everything.
func TestFindingsListAssigneeFilterMe(t *testing.T) {
	a := newAssigneeAPI(t)
	alice, aliceTok := a.analyst("flt-alice", "Alice")
	_, bobTok := a.analyst("flt-bob", "Bob")
	if w := a.assignAs("", alice.ID); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	ids := func(path, token string) []string {
		t.Helper()
		w := a.do("GET", path, "", "", token)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		var page struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatalf("%s: %v %s", path, err, w.Body)
		}
		var out []string
		for _, it := range page.Items {
			out = append(out, it.ID)
		}
		return out
	}
	fid := strconv.FormatInt(a.finding, 10)
	if got := ids("/api/exploration/findings?page=1&limit=50&assignee=me", aliceTok); len(got) != 1 || got[0] != fid {
		t.Errorf("alice sees %v, want only %s", got, fid)
	}
	if got := ids("/api/exploration/findings?page=1&limit=50&assignee=me", bobTok); len(got) != 0 {
		t.Errorf("bob sees %v, want none", got)
	}
	if got := ids("/api/exploration/findings?page=1&limit=50&assignee="+strconv.FormatInt(alice.ID, 10), bobTok); len(got) != 1 {
		t.Errorf("by id: %v", got)
	}
	for _, bad := range []string{"everyone", "0", "-1", "1%3BDROP", "ME"} {
		if got := ids("/api/exploration/findings?page=1&limit=50&assignee="+bad, aliceTok); len(got) != 0 {
			t.Errorf("assignee=%s matched %v, want none (a typo must not widen the view)", bad, got)
		}
	}
	if got := ids("/api/exploration/findings?page=1&limit=50", bobTok); len(got) == 0 {
		t.Error("control: without the filter the finding is listed")
	}
	// The groups view and the export honour it too.
	if w := a.do("GET", "/api/exploration/findings/groups?assignee=me", "", "", bobTok); w.Code != 200 || strings.Contains(w.Body.String(), fid+`"`) && strings.Contains(w.Body.String(), `"finding_id"`) {
		t.Errorf("groups for bob: %d %s", w.Code, w.Body)
	}
	exp := a.do("GET", "/api/exploration/findings/export?format=json&scope=filtered&assignee=me", "", "", aliceTok)
	var arr []json.RawMessage
	if exp.Code != 200 || json.Unmarshal(exp.Body.Bytes(), &arr) != nil || len(arr) != 1 {
		t.Errorf("alice's filtered export: %d %s", exp.Code, exp.Body)
	}
	exp = a.do("GET", "/api/exploration/findings/export?format=json&scope=filtered&assignee=me", "", "", bobTok)
	arr = nil
	if exp.Code != 200 || json.Unmarshal(exp.Body.Bytes(), &arr) != nil || len(arr) != 0 {
		t.Errorf("bob's filtered export: %d %s", exp.Code, exp.Body)
	}
}

// Parallel requests assigning one finding to different accounts end in a single consistent assignee with a consistent
// audit chain, and every request is answered 200.
func TestPatchFindingAssigneeParallelRequests(t *testing.T) {
	a := newAssigneeAPI(t)
	ctx := context.Background()
	var users []*db.User
	var toks []string
	for i := 0; i < 6; i++ {
		u, tok := a.analyst(fmt.Sprintf("par-%d", i), "")
		users = append(users, u)
		toks = append(toks, tok)
	}
	var wg sync.WaitGroup
	for i := range users {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if w := a.assignAs(toks[i], users[i].ID); w.Code != 200 {
				t.Errorf("request %d: %d %s", i, w.Code, w.Body)
			}
		}(i)
	}
	wg.Wait()
	evs, err := a.s.m.pg.ListFindingAssignmentEvents(ctx, a.finding)
	if err != nil || len(evs) != len(users) {
		t.Fatalf("%d audit rows (%v), want %d", len(evs), err, len(users))
	}
	var prev *int64
	for i, ev := range evs {
		if (prev == nil) != (ev.FromID == nil) || (prev != nil && *prev != *ev.FromID) {
			t.Fatalf("row %d: from %v does not follow the previous to %v", i, ev.FromID, prev)
		}
		if ev.ActorID == nil || ev.ToID == nil || *ev.ActorID != *ev.ToID {
			t.Errorf("row %d: actor %v is not the requester that set %v", i, ev.ActorID, ev.ToID)
		}
		prev = ev.ToID
	}
	a.assertStored(*prev, "after the parallel requests")
}

// Every export format carries the assignee display name, empty when unassigned.
func TestFindingsExportIncludesAssignee(t *testing.T) {
	a := newAssigneeAPI(t)
	u, _ := a.analyst("exp-user", "Export Assignee")
	const name = "Export Assignee"
	read := func(format string) string {
		t.Helper()
		w := a.get(fmt.Sprintf("/api/exploration/findings/export?format=%s&scope=selected&ids=%d", format, a.finding))
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", format, w.Code, w.Body)
		}
		if format != "md-zip" {
			return w.Body.String()
		}
		zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
		if err != nil {
			t.Fatal(err)
		}
		var sb strings.Builder
		for _, e := range zr.File {
			rc, err := e.Open()
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(rc)
			rc.Close()
			sb.Write(raw)
		}
		return sb.String()
	}
	formats := []string{"json", "csv", "md-single", "md-zip"}
	for _, f := range formats {
		if strings.Contains(read(f), name) {
			t.Fatalf("%s: the name is exported before any assignment", f)
		}
	}
	if w := a.assignAs("", u.ID); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	for _, f := range formats {
		if got := read(f); !strings.Contains(got, name) {
			t.Errorf("%s export lacks the assignee:\n%s", f, got)
		}
	}
}

// The assignee is operator metadata: nothing an agent or an LLM prompt can read may carry it. Each surface below reads
// findings through a different path, as for the ticket id.
func TestFindingAssigneeStaysOutOfAgentFacingOutput(t *testing.T) {
	a := newAssigneeAPI(t)
	pg := a.s.m.pg
	ctx := context.Background()
	const canary = "ASGLEAK-5d93a1c7"
	u, _ := a.analyst("leak-user", canary)
	if w := a.assignAs("", u.ID); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	check := func(name, content string) {
		t.Helper()
		if content == "" {
			t.Fatalf("%s: empty output, the check would be vacuous", name)
		}
		low := strings.ToLower(content)
		if strings.Contains(content, canary) || strings.Contains(low, "assignee") || strings.Contains(low, "leak-user") {
			t.Fatalf("%s exposes the assignee: %s", name, content)
		}
	}
	taskID := strconv.FormatInt(a.taskID, 10)
	list := workflowCall(t, ctx, a.s.toolListTaskFindings(), map[string]any{"task_id": taskID}, false)
	if !strings.Contains(list, strconv.FormatInt(a.finding, 10)) {
		t.Fatalf("list_task_findings does not list the fixture finding: %s", list)
	}
	check("list_task_findings", list)
	check("get_task_node_detail", workflowCall(t, ctx, a.s.toolGetTaskNodeDetail(), map[string]any{"task_id": taskID, "id": a.nodeID}, false))
	check("get_task_graph", workflowCall(t, ctx, a.s.toolGetTaskGraph(), map[string]any{"task_id": taskID}, false))
	check("get_finding_traffic", workflowCall(t, ctx, a.s.toolGetFindingTraffic(), map[string]any{"finding_id": a.finding}, false))

	mention, err := loadChatMention(pg, chatMentionRef{Kind: "finding", ID: a.finding})
	if err != nil || mention == nil {
		t.Fatal(mention, err)
	}
	blob, err := json.Marshal(mention)
	if err != nil {
		t.Fatal(err)
	}
	check("chat mention payload", string(blob))
	page, err := pg.SearchChatMentionsPage(ctx, "finding", strconv.FormatInt(a.finding, 10), "")
	if err != nil {
		t.Fatal(err)
	}
	blob, err = json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	check("chat mention search", string(blob))

	r, _, _, err := pg.CreateFindingRetest(ctx, a.finding, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM finding_retests WHERE id=$1`, r.ID)
		pg.Exec(`DELETE FROM conversations WHERE id=$1`, *r.ConversationID)
	})
	var detail string
	if err := pg.QueryRow(`SELECT COALESCE(string_agg(detail||summary,' '),'') FROM conversation_activities WHERE conversation_id=$1`, *r.ConversationID).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	check("retest initial message", detail+r.InitialMessage())
	var snapshot string
	if err := pg.QueryRow(`SELECT snapshot::text FROM finding_retests WHERE id=$1`, r.ID).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	check("retest snapshot row", snapshot)
	var contextTool actool.CoreTool
	for _, tool := range a.s.findingRetestTools() {
		if tool.Name() == "get_finding_retest_context" {
			contextTool = tool
		}
	}
	if contextTool == nil {
		t.Fatal("get_finding_retest_context is not defined")
	}
	out := workflowCall(t, intercept.WithConvID(ctx, *r.ConversationID), contextTool, map[string]any{}, false)
	if !strings.Contains(out, `"vulnclass"`) {
		t.Fatalf("retest context lost the finding: %s", out)
	}
	check("get_finding_retest_context", out)

	// The node payload that agents read is untouched, and the structure that goes into prompts has no such field.
	var payload string
	if err := pg.QueryRow(`SELECT payload::text FROM exploration_nodes WHERE id=$1`, a.nodeID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	check("exploration node payload", payload)
	f, err := pg.GetFinding(a.finding)
	if err != nil || f == nil || f.AssigneeID == nil {
		t.Fatal(f, err)
	}
	raw, _ := json.Marshal(f)
	check("DBFinding serialised whole", string(raw))
}
