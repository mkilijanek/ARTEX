package db

import (
	"fmt"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// Scoped reads (list_assets via QueryDSLInScope / GetByIDsInScope, traffic host
// candidates via HostsByTaskWithSources, Task.CompanyIDs) must not follow scope an
// agent recorded: an 'auto' row admits only the exact asset it names, never a whole
// root domain, network or company (#842, GHSA-53wc-rf5h-fgpx). Operator and
// goal-decomposer rows keep full membership.
func TestScopedReadsIgnoreAgentWidening(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	as := d.Assets()
	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	mk := func(name string) int64 {
		task, err := d.CreateTaskWithOptions(name+"-"+sfx, "goal", TaskCreateOptions{})
		if err != nil {
			t.Fatalf("create task: %v", err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		return task.ID
	}
	owner := mk("read-owner") // another engagement that owns the foreign assets
	task := mk("read-task")

	approved := "approved-" + sfx + ".example"
	foreign := "foreign-" + sfx + ".example"
	goalDom := "goal-" + sfx + ".example"
	sub := func(host string, tid int64) int64 {
		id, err := as.UpsertSubdomain(UpsertSubdomainReq{Domain: host, TaskID: tid})
		if err != nil {
			t.Fatalf("UpsertSubdomain %s: %v", host, err)
		}
		return id
	}
	approvedSub := sub("www."+approved, owner)
	foreignA := sub("a."+foreign, owner)
	foreignB := sub("b."+foreign, owner)
	goalSub := sub("api."+goalDom, owner)
	compName := "Foreign Co " + sfx
	compID, _, err := d.Companies().UpsertCompany(compName, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Companies().DeleteCompany(compID) })
	if _, err := d.Exec(`UPDATE assets SET company_id=$1, company_source='explicit' WHERE id=$2`, compID, foreignB); err != nil {
		t.Fatal(err)
	}

	if _, err := as.AddAgentScope(task, "root_domain", approved, "operator", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddAgentScope(task, "root_domain", goalDom, "task text", "agent"); err != nil {
		t.Fatal(err)
	}
	// What the planner records through add_task_scope (stored 'auto' since #909).
	for _, e := range [][2]string{{"root_domain", foreign}, {"company", strconv.FormatInt(compID, 10)}} {
		if _, err := as.AddAgentScope(task, e[0], e[1], "planner widening", "auto"); err != nil {
			t.Fatalf("auto %v: %v", e, err)
		}
	}

	ids := func(assets []*Asset) []int64 {
		var out []int64
		for _, a := range assets {
			out = append(out, a.ID)
		}
		return out
	}
	got, err := as.GetByIDsInScope(task, []int64{approvedSub, foreignA, foreignB, goalSub})
	if err != nil {
		t.Fatal(err)
	}
	gotIDs := ids(got)
	for _, want := range []int64{approvedSub, goalSub} {
		if !slices.Contains(gotIDs, want) {
			t.Errorf("approved asset %d missing from scoped read %v", want, gotIDs)
		}
	}
	for _, bad := range []int64{foreignA, foreignB} {
		if slices.Contains(gotIDs, bad) {
			t.Errorf("asset %d admitted by agent-recorded scope: %v", bad, gotIDs)
		}
	}
	dsl, err := as.QueryDSLInScope("domain="+foreign, "", task, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The auto root_domain row names the apex asset itself; nothing below it.
	for _, a := range dsl {
		if a.Type != "root_domain" || a.Domain != foreign {
			t.Errorf("list_assets DSL returned %s %q via agent scope", a.Type, a.Domain)
		}
	}
	hosts, err := as.HostsByTaskWithSources(task)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if h == "a."+foreign || h == "b."+foreign {
			t.Errorf("traffic host candidate %q from agent scope", h)
		}
	}
	companies, err := d.TaskCompanyIDs(task)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(companies, compID) {
		t.Errorf("agent-recorded company %d became the task's company: %v", compID, companies)
	}

	// An auto row still admits exactly the asset it names (insertAssets' own scope).
	if err := as.AddAutoScope(task, "subdomain", "a."+foreign, "", ""); err != nil {
		t.Fatal(err)
	}
	got, err = as.GetByIDsInScope(task, []int64{foreignA, foreignB})
	if err != nil {
		t.Fatal(err)
	}
	if g := ids(got); !slices.Contains(g, foreignA) || slices.Contains(g, foreignB) {
		t.Errorf("exact auto subdomain row: got %v want only %d", g, foreignA)
	}

	// Operator approval of the same values restores full membership (promotion).
	if _, err := as.AddAgentScope(task, "root_domain", foreign, "operator approves", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddAgentScope(task, "company", strconv.FormatInt(compID, 10), "operator approves", "manual"); err != nil {
		t.Fatal(err)
	}
	got, err = as.GetByIDsInScope(task, []int64{foreignA, foreignB})
	if err != nil {
		t.Fatal(err)
	}
	if g := ids(got); !slices.Contains(g, foreignA) || !slices.Contains(g, foreignB) {
		t.Errorf("after operator approval: got %v want both", g)
	}
	if companies, _ := d.TaskCompanyIDs(task); !slices.Contains(companies, compID) {
		t.Errorf("approved company missing: %v", companies)
	}
}

// TestScopedReadsConcurrentWithScopeWrites: reads racing with agent and operator
// scope writes never return a foreign asset that only an auto row covers.
func TestScopedReadsConcurrentWithScopeWrites(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	as := d.Assets()
	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	task, err := d.CreateTaskWithOptions("read-race-"+sfx, "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	foreign := "race-" + sfx + ".example"
	var foreignIDs []int64
	for i := 0; i < 4; i++ {
		id, err := as.UpsertSubdomain(UpsertSubdomainReq{Domain: fmt.Sprintf("h%d.%s", i, foreign)})
		if err != nil {
			t.Fatal(err)
		}
		foreignIDs = append(foreignIDs, id)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			_, err := as.AddAgentScope(task.ID, "root_domain", foreign, "planner", "auto")
			if err != nil {
				errs <- err
			}
		}(i)
		go func() {
			defer wg.Done()
			got, err := as.GetByIDsInScope(task.ID, foreignIDs)
			if err != nil {
				errs <- err
				return
			}
			if len(got) != 0 {
				errs <- fmt.Errorf("foreign assets visible through auto scope: %d", len(got))
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	got, err := as.GetByIDsInScope(task.ID, foreignIDs)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("after the writers settled, %d foreign assets are visible through auto scope", len(got))
	}
}
