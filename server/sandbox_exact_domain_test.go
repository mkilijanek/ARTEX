package server

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// TestSandboxEgressExactDomainRuleIsExact (GHSA-rh6h-27q3-r5hw, #869): an
// exact_domain allow rule and a task_scope subdomain row ("a single precise
// subdomain") grant sandbox egress to that host only. Both used to be added to
// the scope as domain suffixes, so they admitted every subdomain too. A
// task_scope root_domain row stays a suffix. (domain_suffix is not a kind the
// rule table accepts; its suffix reading is covered in package sandbox.)
func TestSandboxEgressExactDomainRuleIsExact(t *testing.T) {
	pg := openScopePG(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	exactDom := "exact-" + suffix + ".test"
	scopeDom := "scope-" + suffix + ".test"
	subDom := "host.sub-" + suffix + ".test"
	wildDom := "wild-" + suffix + ".test"
	task, err := pg.CreateTaskWithOptions("exact-egress-"+suffix, "goal", db.TaskCreateOptions{
		InterceptRules: []db.TaskInterceptRuleInput{{Action: "allow", Kind: "exact_domain", Pattern: exactDom, Enabled: true}},
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	if _, err := pg.Exec(`INSERT INTO task_scope (task_id, kind, value, domain, source) VALUES ($1, 'root_domain', $2, $2, 'manual')`, task.ID, scopeDom); err != nil {
		t.Fatalf("insert task_scope: %v", err)
	}
	if _, err := pg.Exec(`INSERT INTO task_scope (task_id, kind, domain, source) VALUES ($1, 'subdomain', $2, 'manual')`, task.ID, subDom); err != nil {
		t.Fatalf("insert task_scope subdomain: %v", err)
	}
	// A subdomain row written as a wildcard names the subdomains and stays a suffix.
	if _, err := pg.Exec(`INSERT INTO task_scope (task_id, kind, domain, source) VALUES ($1, 'subdomain', $2, 'manual')`, task.ID, "*."+wildDom); err != nil {
		t.Fatalf("insert task_scope wildcard subdomain: %v", err)
	}

	info := taskSandboxRunInfo(pg, t.TempDir(), strconv.FormatInt(task.ID, 10))
	if info.ScopeErr != nil {
		t.Fatalf("scope: %v", info.ScopeErr)
	}
	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	for host, want := range map[string]bool{
		exactDom:                        true,
		strings.ToUpper(exactDom) + ".": true,
		"sub." + exactDom:               false,
		"a.b." + exactDom:               false,
		"evil" + exactDom:               false,
		scopeDom:                        true,
		"sub." + scopeDom:               true, // a root_domain row still covers its subdomains
		"evil" + scopeDom:               false,
		subDom:                          true,
		"x." + subDom:                   false,
		"evil" + subDom:                 false,
		"x." + wildDom:                  true,
		"evil" + wildDom:                false,
	} {
		_, err := pol.AllowedAddrs(host, nil)
		if got := err == nil; got != want {
			t.Errorf("AllowedAddrs(%q) allowed=%v, want %v (scope domains %v; err %v)", host, got, want, info.ScopeDomains, err)
		}
	}
}
