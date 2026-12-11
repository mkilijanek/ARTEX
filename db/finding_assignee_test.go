package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/db/dbtest"
)

// Tests of the finding assignee (issue #78): the transactional assignment with its audit trail, the clearing that comes
// with disabling or deleting an account, the filter and the archive restore rule.

type assigneeEnv struct {
	d     *DB
	admin *User
}

// newAssigneeEnv opens a temporary database (the guard of package dbtest runs before its create and drop) with an
// administrator.
func newAssigneeEnv(t *testing.T, name string) *assigneeEnv {
	t.Helper()
	tmp := dbtest.TempDatabase(t, dbtest.RequireServer(t), name)
	d := startup(t, tmp.DSN)
	admin, _, err := d.CreateAdminIfAbsent(context.Background(), "hash")
	if err != nil || admin == nil {
		t.Fatalf("administrator: %v", err)
	}
	return &assigneeEnv{d: d, admin: admin}
}

func (e *assigneeEnv) analyst(t *testing.T, name string) *User {
	t.Helper()
	u, err := e.d.CreateAnalyst(context.Background(), name, "Name of "+name, "hash", e.admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (e *assigneeEnv) finding(t *testing.T) int64 {
	t.Helper()
	id, err := e.d.AddFinding(0, 0, "xss", "a finding", "low", "s", "e", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (e *assigneeEnv) assignee(t *testing.T, fid int64) *int64 {
	t.Helper()
	f, err := e.d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("GetFinding(%d): %v", fid, err)
	}
	return f.AssigneeID
}

func i64p(v int64) *int64 { return &v }

// Assigning sets the column, a repeat is a no-op without an event, clearing writes one, and every change names its actor.
func TestAssignFindingSetsClearsAndRecords(t *testing.T) {
	e := newAssigneeEnv(t, "asg_basic")
	ctx := context.Background()
	a, b := e.analyst(t, "alice"), e.analyst(t, "bob")
	fid := e.finding(t)

	if got := e.assignee(t, fid); got != nil {
		t.Fatalf("a new finding is assigned to %d", *got)
	}
	steps := []struct {
		to      *int64
		changed bool
	}{{&a.ID, true}, {&a.ID, false}, {&b.ID, true}, {nil, true}, {nil, false}}
	for i, st := range steps {
		changed, err := e.d.AssignFinding(ctx, fid, e.admin.ID, st.to)
		if err != nil || changed != st.changed {
			t.Fatalf("step %d: changed=%v err=%v, want changed=%v", i, changed, err, st.changed)
		}
	}
	f, _ := e.d.GetFinding(fid)
	if f.AssigneeID != nil || f.AssigneeName != "" {
		t.Errorf("after the clear the finding is still assigned: %v %q", f.AssigneeID, f.AssigneeName)
	}
	evs, err := e.d.ListFindingAssignmentEvents(ctx, fid)
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		from, to int64
		reason   string
	}
	want := []row{{0, a.ID, "assign"}, {a.ID, b.ID, "assign"}, {b.ID, 0, "clear"}}
	if len(evs) != len(want) {
		t.Fatalf("%d audit rows, want %d: %+v", len(evs), len(want), evs)
	}
	val := func(p *int64) int64 {
		if p == nil {
			return 0
		}
		return *p
	}
	for i, w := range want {
		g := evs[i]
		if val(g.FromID) != w.from || val(g.ToID) != w.to || g.Reason != w.reason || g.ActorID == nil || *g.ActorID != e.admin.ID {
			t.Errorf("audit row %d = from %d to %d %q actor %v, want from %d to %d %q actor %d", i, val(g.FromID), val(g.ToID), g.Reason, g.ActorID, w.from, w.to, w.reason, e.admin.ID)
		}
	}
}

// An unknown, disabled or deleted account is refused with the one error, and the finding keeps its assignee; a missing
// finding is ErrFindingNotFound, also when the account is bad.
func TestAssignFindingRefusesInactiveAccounts(t *testing.T) {
	e := newAssigneeEnv(t, "asg_inactive")
	ctx := context.Background()
	keep := e.analyst(t, "keeper")
	off, gone := e.analyst(t, "off"), e.analyst(t, "gone")
	if _, _, err := e.d.SetDisabled(ctx, e.admin.ID, off.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.d.DeleteUser(ctx, e.admin.ID, gone.ID); err != nil {
		t.Fatal(err)
	}
	fid := e.finding(t)
	if _, err := e.d.AssignFinding(ctx, fid, e.admin.ID, &keep.ID); err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]int64{"disabled": off.ID, "deleted": gone.ID, "unknown": 987654321} {
		changed, err := e.d.AssignFinding(ctx, fid, e.admin.ID, i64p(id))
		if !errors.Is(err, ErrAssigneeInactive) || changed {
			t.Errorf("%s: changed=%v err=%v, want ErrAssigneeInactive", name, changed, err)
		}
		if got := e.assignee(t, fid); got == nil || *got != keep.ID {
			t.Errorf("%s: the assignee changed to %v", name, got)
		}
	}
	if _, err := e.d.AssignFinding(ctx, 424242, e.admin.ID, &keep.ID); !errors.Is(err, ErrFindingNotFound) {
		t.Errorf("a missing finding: err=%v, want ErrFindingNotFound", err)
	}
	if _, err := e.d.AssignFinding(ctx, 424242, e.admin.ID, i64p(987654321)); !errors.Is(err, ErrAssigneeInactive) && !errors.Is(err, ErrFindingNotFound) {
		t.Errorf("a missing finding and a bad account: err=%v", err)
	}
	evs, _ := e.d.ListFindingAssignmentEvents(ctx, fid)
	if len(evs) != 1 {
		t.Errorf("the refused assignments left %d audit rows, want the 1 of the first", len(evs))
	}
}

// Parallel assignments of one finding to different accounts end in one assignee, and the audit chain is consistent:
// each row's from is the previous row's to (nothing lost, nothing duplicated).
func TestAssignFindingParallelChainIsConsistent(t *testing.T) {
	e := newAssigneeEnv(t, "asg_parallel")
	ctx := context.Background()
	const n = 8
	users := make([]*User, n)
	for i := range users {
		users[i] = e.analyst(t, fmt.Sprintf("u%d", i))
	}
	fid := e.finding(t)
	var wg sync.WaitGroup
	for i := range users {
		wg.Add(1)
		go func(u *User) {
			defer wg.Done()
			if _, err := e.d.AssignFinding(ctx, fid, u.ID, &u.ID); err != nil {
				t.Errorf("assign to %d: %v", u.ID, err)
			}
		}(users[i])
	}
	wg.Wait()
	evs, err := e.d.ListFindingAssignmentEvents(ctx, fid)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != n {
		t.Fatalf("%d audit rows, want %d", len(evs), n)
	}
	var prev *int64
	for i, ev := range evs {
		if (prev == nil) != (ev.FromID == nil) || (prev != nil && *prev != *ev.FromID) {
			t.Fatalf("row %d: from %v does not follow the previous to %v", i, ev.FromID, prev)
		}
		prev = ev.ToID
	}
	if got := e.assignee(t, fid); got == nil || prev == nil || *got != *prev {
		t.Errorf("the stored assignee %v is not the last to %v", got, prev)
	}
}

// Disabling or deleting an account racing with assignments to it never leaves a finding assigned to the account that is
// out of service. The invariant is checked after every round, from the database.
func TestAssignFindingRacingDisableLeavesNoDanglingAssignment(t *testing.T) {
	e := newAssigneeEnv(t, "asg_race")
	ctx := context.Background()
	const rounds = 12
	for r := 0; r < rounds; r++ {
		u := e.analyst(t, fmt.Sprintf("racer%d", r))
		fids := make([]int64, 6)
		for i := range fids {
			fids[i] = e.finding(t)
		}
		var wg sync.WaitGroup
		for _, fid := range fids {
			wg.Add(1)
			go func(fid int64) {
				defer wg.Done()
				if _, err := e.d.AssignFinding(ctx, fid, e.admin.ID, &u.ID); err != nil && !errors.Is(err, ErrAssigneeInactive) {
					t.Errorf("assign: %v", err)
				}
			}(fid)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			var err error
			if r%2 == 0 {
				_, _, err = e.d.SetDisabled(ctx, e.admin.ID, u.ID, true)
			} else {
				_, _, err = e.d.DeleteUser(ctx, e.admin.ID, u.ID)
			}
			if err != nil {
				t.Errorf("take out of service: %v", err)
			}
		}()
		wg.Wait()
		var dangling int
		if err := e.d.QueryRow(`SELECT count(*) FROM findings f JOIN users u ON u.id = f.assignee_id WHERE u.disabled_at IS NOT NULL OR u.deleted_at IS NOT NULL`).Scan(&dangling); err != nil {
			t.Fatal(err)
		}
		if dangling != 0 {
			t.Fatalf("round %d: %d findings are assigned to an account that is out of service", r, dangling)
		}
	}
}

// Disabling and deleting clear the account's findings in the same transaction, return the number, write one audit row per
// finding with the reason and the administrator as actor, leave other accounts' findings alone, and enabling restores
// nothing.
func TestDisableAndDeleteUnassignTheAccountsFindings(t *testing.T) {
	e := newAssigneeEnv(t, "asg_disable")
	ctx := context.Background()
	a, b, c := e.analyst(t, "a1"), e.analyst(t, "b1"), e.analyst(t, "c1")
	var fa, fb []int64
	for i := 0; i < 3; i++ {
		fa = append(fa, e.finding(t))
	}
	fb = append(fb, e.finding(t), e.finding(t))
	for _, f := range fa {
		if _, err := e.d.AssignFinding(ctx, f, e.admin.ID, &a.ID); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range fb {
		if _, err := e.d.AssignFinding(ctx, f, e.admin.ID, &b.ID); err != nil {
			t.Fatal(err)
		}
	}
	keep := e.finding(t)
	if _, err := e.d.AssignFinding(ctx, keep, e.admin.ID, &c.ID); err != nil {
		t.Fatal(err)
	}

	_, n, err := e.d.SetDisabled(ctx, e.admin.ID, a.ID, true)
	if err != nil || n != 3 {
		t.Fatalf("disable: unassigned %d (%v), want 3", n, err)
	}
	for _, f := range fa {
		if got := e.assignee(t, f); got != nil {
			t.Errorf("finding %d is still assigned to %d after the disable", f, *got)
		}
		evs, _ := e.d.ListFindingAssignmentEvents(ctx, f)
		last := evs[len(evs)-1]
		if last.Reason != AssignReasonDisable || last.FromID == nil || *last.FromID != a.ID || last.ToID != nil || last.ActorID == nil || *last.ActorID != e.admin.ID {
			t.Errorf("finding %d: last audit row %+v is not the disable of %d by the administrator", f, last, a.ID)
		}
	}
	if _, n, err = e.d.SetDisabled(ctx, e.admin.ID, a.ID, false); err != nil || n != 0 {
		t.Fatalf("enable: unassigned %d (%v), want 0", n, err)
	}
	for _, f := range fa {
		if got := e.assignee(t, f); got != nil {
			t.Errorf("enabling restored the assignment of finding %d", f)
		}
	}
	if _, n, err = e.d.DeleteUser(ctx, e.admin.ID, b.ID); err != nil || n != 2 {
		t.Fatalf("delete: unassigned %d (%v), want 2", n, err)
	}
	evs, _ := e.d.ListFindingAssignmentEvents(ctx, fb[0])
	if last := evs[len(evs)-1]; last.Reason != AssignReasonDelete {
		t.Errorf("the delete wrote reason %q", last.Reason)
	}
	if got := e.assignee(t, keep); got == nil || *got != c.ID {
		t.Errorf("another account's finding changed: %v", got)
	}
	// The administrator cannot be taken out of service, and nothing is cleared by the refusal.
	if _, _, err := e.d.SetDisabled(ctx, e.admin.ID, e.admin.ID, true); !errors.Is(err, ErrUserProtected) {
		t.Errorf("disabling the administrator: err=%v, want ErrUserProtected", err)
	}
}

// The filter, the display name join (a rename shows at once because the id is what is stored) and the picker.
func TestFindingAssigneeFilterNameAndPicker(t *testing.T) {
	e := newAssigneeEnv(t, "asg_filter")
	ctx := context.Background()
	a, b := e.analyst(t, "fa"), e.analyst(t, "fb")
	f1, f2, f3 := e.finding(t), e.finding(t), e.finding(t)
	for f, u := range map[int64]*User{f1: a, f2: a, f3: b} {
		if _, err := e.d.AssignFinding(ctx, f, e.admin.ID, &u.ID); err != nil {
			t.Fatal(err)
		}
	}
	list, total, err := e.d.ListFindingsPage(FindingFilter{Assignee: a.ID}, 1, 50)
	if err != nil || total != 2 || len(list) != 2 {
		t.Fatalf("filter by a: %d/%d (%v), want 2", len(list), total, err)
	}
	for _, f := range list {
		if f.AssigneeID == nil || *f.AssigneeID != a.ID || f.AssigneeName != "Name of fa" {
			t.Errorf("list row %d: assignee %v %q", f.ID, f.AssigneeID, f.AssigneeName)
		}
	}
	if _, total, _ = e.d.ListFindingsPage(FindingFilter{Assignee: -1}, 1, 50); total != 0 {
		t.Errorf("a negative filter matched %d findings", total)
	}
	if _, total, _ = e.d.ListFindingsPage(FindingFilter{}, 1, 50); total != 3 {
		t.Errorf("no filter matched %d findings, want 3", total)
	}
	if _, err := e.d.SetDisplayName(ctx, a.ID, "Renamed"); err != nil {
		t.Fatal(err)
	}
	if f, _ := e.d.GetFinding(f1); f.AssigneeName != "Renamed" || *f.AssigneeID != a.ID {
		t.Errorf("after the rename the finding shows %q / %v", f.AssigneeName, f.AssigneeID)
	}
	exp, err := e.d.ListFindingsForExport(FindingFilter{Assignee: b.ID}, nil)
	if err != nil || len(exp) != 1 || exp[0].AssigneeName != "Name of fb" {
		t.Errorf("export: %v %v", exp, err)
	}
	// Picker: active accounts only, by display name.
	if _, _, err := e.d.SetDisabled(ctx, e.admin.ID, b.ID, true); err != nil {
		t.Fatal(err)
	}
	opts, err := e.d.ListAssigneeOptions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, o := range opts {
		ids = append(ids, o.ID)
		if o.ID == b.ID {
			t.Errorf("the picker offers a disabled account")
		}
	}
	if len(ids) != 2 { // the administrator and a
		t.Errorf("the picker lists %v, want the administrator and %d", ids, a.ID)
	}
}

// The restore keeps an assignment only when the account is active here and its name matches the snapshot's; any other
// row is restored unassigned (and counted), never failing the restore on the foreign key.
func TestNormalizeArchivedFindingAssignees(t *testing.T) {
	e := newAssigneeEnv(t, "asg_archive")
	ctx := context.Background()
	ok, off := e.analyst(t, "okuser"), e.analyst(t, "offuser")
	if _, _, err := e.d.SetDisabled(ctx, e.admin.ID, off.ID, true); err != nil {
		t.Fatal(err)
	}
	rows := []map[string]any{
		{"id": 1, "assignee_id": ok.ID, "assignee_username": "okuser"},      // kept
		{"id": 2, "assignee_id": ok.ID, "assignee_username": "someoneelse"}, // another instance: name differs
		{"id": 3, "assignee_id": ok.ID},                                     // no name in the snapshot
		{"id": 4, "assignee_id": off.ID, "assignee_username": "offuser"},    // disabled here
		{"id": 5, "assignee_id": 987654, "assignee_username": "ghost"},      // no such account
		{"id": 6, "assignee_id": nil},                                       // unassigned
		{"id": 7},                                                           // archive written before the column
	}
	raw, _ := json.Marshal(rows)
	tx, err := e.d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	out, dropped, err := normalizeArchivedFindingAssignees(tx, raw)
	if err != nil {
		t.Fatal(err)
	}
	if dropped != 4 {
		t.Errorf("dropped %d assignments, want 4 (rows 2 to 5)", dropped)
	}
	var got []map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	for i, r := range got {
		_, hasName := r["assignee_username"]
		if hasName {
			t.Errorf("row %d keeps assignee_username", i+1)
		}
		keep := i == 0
		if v := r["assignee_id"]; keep != (v != nil) {
			t.Errorf("row %d: assignee_id = %v, kept=%v want %v", i+1, v, v != nil, keep)
		}
	}
}
