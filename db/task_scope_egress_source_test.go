package db

import (
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"
)

// Task-scope rows written by an agent must not widen sandbox egress beyond what the
// operator authorised (#842, GHSA-mvhp-mp8r-5j48 / GHSA-53wc-rf5h-fgpx). These tests
// cover the store side: the breadth guard on every write path, and that an operator
// write of a value an agent already recorded promotes the row instead of being
// dropped by ON CONFLICT DO NOTHING.

func openScopeEgressDB(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	task, err := d.CreateTaskWithOptions("scope-egress-"+suffix, "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return d, task.ID
}

func scopeRowSource(t *testing.T, d *DB, taskID int64, kind, domain, netStr string) string {
	t.Helper()
	var src string
	err := d.QueryRow(`SELECT source FROM task_scope WHERE task_id=$1 AND kind=$2
AND COALESCE(domain,'')=$3 AND COALESCE(net::text,'')=$4`, taskID, kind, domain, netStr).Scan(&src)
	if err != nil {
		t.Fatalf("read source of %s %s%s: %v", kind, domain, netStr, err)
	}
	return src
}

// TestAgentTaskScopeBreadthGuard: an agent-written row (source agent or auto) gets the
// company-scope guardrail: IPv4 /16 or narrower, IPv6 /32 or narrower, no public suffix,
// no single-label domain. The bypass class is every value that would make the egress
// allowlist cover a whole address family, a large private block or a whole TLD.
func TestAgentTaskScopeBreadthGuard(t *testing.T) {
	d, taskID := openScopeEgressDB(t)
	as := d.Assets()
	refused := []struct{ kind, value string }{
		{"cidr", "0.0.0.0/0"},
		{"cidr", "0.0.0.0/1"},
		{"cidr", "128.0.0.0/1"},
		{"cidr", "10.0.0.0/8"},
		{"cidr", "169.254.0.0/15"},
		{"cidr", "172.16.0.0/12"},
		{"ip", "100.64.0.0/10"},
		{"cidr", "::/0"},
		{"cidr", "2000::/3"},
		{"cidr", "fc00::/7"},
		{"cidr", "2001:db8::/31"},
		{"cidr", "::ffff:0.0.0.0/96"},
		{"root_domain", "com"},
		{"root_domain", "co.uk"},
		{"root_domain", "*.com"},
		{"subdomain", "com"},
		{"subdomain", "co.uk"},
		{"subdomain", "internal"},
		{"root_domain", "localhost"},
	}
	for _, src := range []string{"agent", "auto"} {
		for _, c := range refused {
			if ts, err := as.AddAgentScope(taskID, c.kind, c.value, "breadth", src); err == nil {
				t.Errorf("source=%s %s %q accepted as %+v; want refusal", src, c.kind, c.value, ts)
			}
		}
	}
	allowed := []struct{ kind, value string }{
		{"cidr", "203.0.113.0/24"},
		{"cidr", "198.18.0.0/16"},
		{"ip", "192.0.2.10"},
		{"cidr", "2001:db8::/32"},
		{"root_domain", "example.com"},
		{"root_domain", "shop.example.co.uk"},
		{"subdomain", "api.example.com"},
	}
	for _, c := range allowed {
		if _, err := as.AddAgentScope(taskID, c.kind, c.value, "legit", "agent"); err != nil {
			t.Errorf("agent %s %q refused: %v", c.kind, c.value, err)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND kind IN ('ip','cidr') AND
(masklen(net) < 16 AND family(net)=4 OR masklen(net) < 32 AND family(net)=6)`, taskID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d over-broad network rows were stored", n)
	}
}

// TestOperatorTaskScopeBreadthGuard: the operator API keeps legitimate broad
// engagements (a whole /8 or /12 private range is a real internal test) and refuses
// only values that can never be an engagement: an address-family universe or a bare
// public suffix.
func TestOperatorTaskScopeBreadthGuard(t *testing.T) {
	d, taskID := openScopeEgressDB(t)
	as := d.Assets()
	for _, c := range []struct{ kind, value string }{
		{"cidr", "0.0.0.0/0"},
		{"cidr", "0.0.0.0/7"},
		{"cidr", "128.0.0.0/1"},
		{"cidr", "::/0"},
		{"cidr", "2000::/3"},
		{"cidr", "::/15"},
		{"root_domain", "com"},
		{"root_domain", "co.uk"},
		{"subdomain", "com"},
		{"subdomain", "org"},
	} {
		if ts, err := as.AddAgentScope(taskID, c.kind, c.value, "op", "manual"); err == nil {
			t.Errorf("manual %s %q accepted as %+v; want refusal", c.kind, c.value, ts)
		}
	}
	for _, c := range []struct{ kind, value string }{
		{"cidr", "10.0.0.0/8"},
		{"cidr", "172.16.0.0/12"},
		{"cidr", "2001::/16"},
		{"ip", "198.51.100.7"},
		{"root_domain", "example.org"},
		{"subdomain", "corp"}, // single-label internal name: operator's call
	} {
		if _, err := as.AddAgentScope(taskID, c.kind, c.value, "op", "manual"); err != nil {
			t.Errorf("manual %s %q refused: %v", c.kind, c.value, err)
		}
	}
}

// TestTaskScopeOperatorWritePromotesAgentRow: the unique key ignores source, so before
// the fix an operator approving a value the planner had already recorded was silently
// dropped (ON CONFLICT DO NOTHING) and never reached egress. A write only ever raises
// the source (auto < agent < manual); a lower-trust write never demotes a row.
func TestTaskScopeOperatorWritePromotesAgentRow(t *testing.T) {
	d, taskID := openScopeEgressDB(t)
	as := d.Assets()
	steps := []struct {
		kind, value, src string
		wantNet, want    string
	}{
		{"cidr", "203.0.113.0/24", "auto", "203.0.113.0/24", "auto"},
		{"cidr", "203.0.113.0/24", "agent", "203.0.113.0/24", "agent"},
		{"cidr", "203.0.113.0/24", "manual", "203.0.113.0/24", "manual"},
		{"cidr", "203.0.113.0/24", "auto", "203.0.113.0/24", "manual"},
		{"cidr", "203.0.113.0/24", "agent", "203.0.113.0/24", "manual"},
		{"cidr", "198.51.100.0/24", "agent", "198.51.100.0/24", "agent"},
		{"cidr", "198.51.100.0/24", "auto", "198.51.100.0/24", "agent"},
	}
	for i, s := range steps {
		if _, err := as.AddAgentScope(taskID, s.kind, s.value, fmt.Sprintf("step %d", i), s.src); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if got := scopeRowSource(t, d, taskID, s.kind, "", s.wantNet); got != s.want {
			t.Fatalf("step %d (%s %s): source=%q want %q", i, s.src, s.value, got, s.want)
		}
	}
	// AddAutoScope (insertAssets) followed by an operator write of the same host.
	if err := as.AddAutoScope(taskID, "subdomain", "api.example.com", "", ""); err != nil {
		t.Fatal(err)
	}
	if got := scopeRowSource(t, d, taskID, "subdomain", "api.example.com", ""); got != "auto" {
		t.Fatalf("auto row source=%q", got)
	}
	if _, err := as.AddAgentScope(taskID, "subdomain", "api.example.com", "approve", "manual"); err != nil {
		t.Fatal(err)
	}
	if got := scopeRowSource(t, d, taskID, "subdomain", "api.example.com", ""); got != "manual" {
		t.Fatalf("operator approval of an auto row: source=%q want manual", got)
	}
}

// TestTaskScopeConcurrentWritersKeepHighestSource: concurrent agent and operator
// writes of one value converge on one row with the operator's source.
func TestTaskScopeConcurrentWritersKeepHighestSource(t *testing.T) {
	d, taskID := openScopeEgressDB(t)
	as := d.Assets()
	for round := 0; round < 5; round++ {
		value := fmt.Sprintf("192.0.2.%d", 10+round)
		var wg sync.WaitGroup
		errs := make(chan error, 24)
		for i := 0; i < 24; i++ {
			src := []string{"auto", "agent", "manual"}[i%3]
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := as.AddAgentScope(taskID, "ip", value, "race", src); err != nil {
					errs <- err
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent write: %v", err)
		}
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND net=$2::cidr`, taskID, value+"/32").Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("round %d: %d rows for one value", round, n)
		}
		if got := scopeRowSource(t, d, taskID, "ip", "", value+"/32"); got != "manual" {
			t.Fatalf("round %d: source=%q want manual", round, got)
		}
	}
}

// TestDemoteAgentTaskScope: the upgrade remedy for rows an agent wrote as 'agent'
// before the fix. It is a store method only; nothing calls it on startup (owner
// decision pending, #842). Operator rows are untouched.
func TestDemoteAgentTaskScope(t *testing.T) {
	d, taskID := openScopeEgressDB(t)
	for _, r := range []struct{ net, src string }{
		{"203.0.113.0/24", "agent"},
		{"0.0.0.0/0", "agent"}, // legacy over-broad row the guard would now refuse
		{"198.51.100.0/24", "manual"},
		{"192.0.2.1/32", "auto"},
	} {
		if _, err := d.Exec(`INSERT INTO task_scope(task_id,kind,net,source) VALUES($1,'cidr',$2::cidr,$3)`, taskID, r.net, r.src); err != nil {
			t.Fatal(err)
		}
	}
	n, err := d.Assets().DemoteAgentTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("demoted %d rows, want 2", n)
	}
	for net, want := range map[string]string{"203.0.113.0/24": "auto", "0.0.0.0/0": "auto", "198.51.100.0/24": "manual", "192.0.2.1/32": "auto"} {
		if got := scopeRowSource(t, d, taskID, "cidr", "", net); got != want {
			t.Fatalf("%s: source=%q want %q", net, got, want)
		}
	}
	if n, err := d.Assets().DemoteAgentTaskScope(taskID); err != nil || n != 0 {
		t.Fatalf("second demotion: n=%d err=%v (want idempotent 0)", n, err)
	}
}

// TestTaskScopeBreadthErrorTable pins the thresholds without a database, so a change
// that relaxes the guard (the bypass class: address-family universes, large private
// blocks for agents, public suffixes, wildcard-prefixed suffixes) fails here.
func TestTaskScopeBreadthErrorTable(t *testing.T) {
	cases := []struct {
		kind, dom, net, src string
		ok                  bool
	}{
		{"cidr", "", "0.0.0.0/0", "agent", false},
		{"cidr", "", "10.0.0.0/8", "agent", false},
		{"cidr", "", "10.0.0.0/15", "auto", false},
		{"cidr", "", "10.0.0.0/16", "agent", true},
		{"cidr", "", "2001:db8::/31", "agent", false},
		{"cidr", "", "2001:db8::/32", "agent", true},
		{"cidr", "", "::ffff:10.0.0.0/104", "manual", false},
		{"ip", "", "203.0.113.5", "agent", true},
		{"ip", "", "203.0.113.5/32", "agent", true},
		{"ip", "", "not-an-ip", "manual", false},
		{"cidr", "", "0.0.0.0/0", "manual", false},
		{"cidr", "", "0.0.0.0/7", "manual", false},
		{"cidr", "", "10.0.0.0/8", "manual", true},
		{"cidr", "", "::/15", "manual", false},
		{"cidr", "", "2001::/16", "manual", true},
		{"root_domain", "com", "", "manual", false},
		{"root_domain", "*.com", "", "agent", false},
		{"subdomain", ".co.uk", "", "manual", false},
		{"subdomain", "github.io", "", "agent", false},
		{"subdomain", "github.io", "", "manual", true},
		{"subdomain", "corp", "", "agent", false},
		// IDNA-equivalent spellings are judged in canonical form (GHSA-3vq4 class).
		{"root_domain", "\uff43\uff4f\uff4d", "", "manual", false},
		{"subdomain", "co\u3002uk", "", "manual", false},
		{"subdomain", "example\u3002com", "", "agent", true},
		{"root_domain", "COM.", "", "manual", false},
		{"subdomain", "corp", "", "manual", true},
		{"root_domain", "example.com", "", "agent", true},
		{"subdomain", "*.api.example.com", "", "agent", true},
		{"company", "", "", "agent", true},
		{"keyword", "", "", "agent", true},
	}
	for _, c := range cases {
		err := TaskScopeBreadthError(c.kind, c.dom, c.net, c.src)
		if (err == nil) != c.ok {
			t.Errorf("TaskScopeBreadthError(%q,%q,%q,%q) = %v, want ok=%v", c.kind, c.dom, c.net, c.src, err, c.ok)
		}
	}
}

// TestTaskScopeIDNStoredLikeAssets: the breadth guard judges an IDN in canonical form,
// but the row keeps DomainKey's spelling, which is the spelling assets.domain uses, so
// an IDN scope row still matches its own asset.
func TestTaskScopeIDNStoredLikeAssets(t *testing.T) {
	d, taskID := openScopeEgressDB(t)
	as := d.Assets()
	for _, src := range []string{"auto", "manual"} {
		host := "Bücher-" + src + ".Example.DE."
		if _, err := as.AddAgentScope(taskID, "subdomain", host, "idn", src); err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		want := DomainKey(host)
		if got := scopeRowSource(t, d, taskID, "subdomain", want, ""); got != src {
			t.Fatalf("%s: row %q source=%q", src, want, got)
		}
	}
	// IDNA-equivalent public suffix is still refused for the operator.
	if _, err := as.AddAgentScope(taskID, "root_domain", "ｃｏ。ｕｋ", "x", "manual"); err == nil {
		t.Fatal("fullwidth co.uk accepted as operator scope")
	}
}

// TestAgentRootDomainIsNotBroadened: an agent that names a host as a root domain
// records exactly that host (a subdomain row, which egress reads as that host only),
// never its registrable domain. Only the operator's root_domain is broadened to the
// registrable domain. An apex named by an agent stays a root_domain row.
func TestAgentRootDomainIsNotBroadened(t *testing.T) {
	d, taskID := openScopeEgressDB(t)
	as := d.Assets()
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	for _, src := range []string{"agent", "auto"} {
		host := "corp-" + src + "." + suffix + "-example.test"
		ts, err := as.AddAgentScope(taskID, "root_domain", "Corp-"+src+"."+suffix+"-Example.test.", "agent root", src)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		if ts.Kind != "subdomain" || ts.Domain != host {
			t.Fatalf("%s root_domain stored as %s %q; want subdomain %q", src, ts.Kind, ts.Domain, host)
		}
		var broad int
		if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND domain=$2`, taskID, suffix+"-example.test").Scan(&broad); err != nil {
			t.Fatal(err)
		}
		if broad != 0 {
			t.Fatalf("%s: the registrable domain was stored", src)
		}
	}
	apex := "apex-" + suffix + ".test"
	if ts, err := as.AddAgentScope(taskID, "root_domain", apex, "apex", "agent"); err != nil || ts.Kind != "root_domain" || ts.Domain != apex {
		t.Fatalf("agent apex: %+v %v", ts, err)
	}
	op := "www.op-" + suffix + ".test"
	if ts, err := as.AddAgentScope(taskID, "root_domain", op, "op", "manual"); err != nil || ts.Kind != "root_domain" || ts.Domain != "op-"+suffix+".test" {
		t.Fatalf("operator root_domain: %+v %v", ts, err)
	}
}
