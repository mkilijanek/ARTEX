package server

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

// TestSandboxEgressAppliesBlockRules (GHSA-2356-2275-mcx4): the operator's block
// rules (task rules with action=block and enabled global rules) reach the sandbox
// egress policy and win over the allow scope, in every spelling of the host. They
// used to be loaded by WebFetch only, so the worker proxy admitted a blocked host
// inside an allowed scope domain or CIDR.
func TestSandboxEgressAppliesBlockRules(t *testing.T) {
	pg := openScopePG(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	dom := "blk-" + suffix + ".test"
	globalBad := "gbad." + dom
	task, err := pg.CreateTaskWithOptions("block-egress-"+suffix, "goal", db.TaskCreateOptions{
		InterceptRules: []db.TaskInterceptRuleInput{
			{Action: "allow", Kind: "cidr", Pattern: "198.51.100.0/24", Enabled: true},
			{Action: "block", Kind: "exact_domain", Pattern: "bad." + dom, Enabled: true},
			{Action: "block", Kind: "fuzzy_domain", Pattern: ".deep." + dom, Enabled: true},
			{Action: "block", Kind: "exact_ip", Pattern: "198.51.100.7", Enabled: true},
			{Action: "block", Kind: "cidr", Pattern: "198.51.100.128/25", Enabled: true},
			{Action: "block", Kind: "exact_url", Pattern: "https://url." + dom + "/admin", Enabled: true},
			{Action: "block", Kind: "exact_domain", Pattern: "off." + dom, Enabled: false}, // disabled: no effect
		},
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	if _, err := pg.Exec(`INSERT INTO task_scope (task_id, kind, domain, source) VALUES ($1, 'root_domain', $2, 'manual')`, task.ID, dom); err != nil {
		t.Fatalf("insert task_scope: %v", err)
	}
	g, err := pg.CreateAssetInterceptRule("exact_domain", globalBad, "test global block", true)
	if err != nil {
		t.Fatalf("CreateAssetInterceptRule: %v", err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM asset_intercept_rules WHERE id=$1`, g.ID) })

	info := taskSandboxRunInfo(pg, t.TempDir(), strconv.FormatInt(task.ID, 10))
	if info.ScopeErr != nil {
		t.Fatalf("scope: %v", info.ScopeErr)
	}
	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	for host, want := range map[string]bool{
		"ok." + dom:                       true,
		"off." + dom:                      true,
		"bad." + dom:                      false,
		strings.ToUpper("bad."+dom) + ".": false,
		"ｂａｄ." + dom:                      false, // full-width spelling maps to bad.<dom> under IDNA
		"bad\u3002" + dom:                 false, // ideographic full stop
		"x.deep." + dom:                   false,
		"deep." + dom:                     false,
		globalBad:                         false,
		"url." + dom:                      false, // a URL rule blocks its host: the proxy cannot see HTTPS paths
		"198.51.100.6":                    true,
		"198.51.100.7":                    false,
		"198.51.100.200":                  false,
		"::ffff:198.51.100.7":             false,
	} {
		_, err := pol.AllowedAddrs(host, nil)
		if got := err == nil; got != want {
			t.Errorf("AllowedAddrs(%q) allowed=%v, want %v (domains %v cidrs %v; err %v)", host, got, want, info.ScopeDomains, info.ScopeCIDRs, err)
		}
	}
	// A name in scope that resolves to a blocked address is refused as a whole.
	if _, err := pol.AllowedAddrs("ok."+dom, []netip.Addr{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("198.51.100.7")}); err == nil {
		t.Error("in-scope name resolving to a blocked address admitted")
	}
}

// An operator allow rule wider than the scope guardrail (db.ParseScopeLine: IPv4 >= /16,
// IPv6 >= /32) grants no sandbox egress; narrower rules and the rest of the scope stand.
func TestSandboxEgressRefusesUniverseAllowRules(t *testing.T) {
	pg := openScopePG(t)
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	task, err := pg.CreateTaskWithOptions("universe-egress-"+suffix, "goal", db.TaskCreateOptions{
		InterceptRules: []db.TaskInterceptRuleInput{
			{Action: "allow", Kind: "cidr", Pattern: "0.0.0.0/0", Enabled: true},
			{Action: "allow", Kind: "cidr", Pattern: "::/0", Enabled: true},
			{Action: "allow", Kind: "cidr", Pattern: "10.0.0.0/8", Enabled: true},
			{Action: "allow", Kind: "cidr", Pattern: "198.51.100.0/24", Enabled: true},
			{Action: "allow", Kind: "exact_ip", Pattern: "203.0.113.7", Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	info := taskSandboxRunInfo(pg, t.TempDir(), strconv.FormatInt(task.ID, 10))
	if info.ScopeErr != nil {
		t.Fatalf("scope: %v", info.ScopeErr)
	}
	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	for host, want := range map[string]bool{
		"198.51.100.9":       true,
		"203.0.113.7":        true,
		"203.0.113.8":        false, // only reachable through 0.0.0.0/0
		"8.8.8.8":            false,
		"10.1.2.3":           false, // /8 is wider than the guardrail
		"2001:4860:4860::88": false, // only reachable through ::/0
	} {
		_, err := pol.AllowedAddrs(host, nil)
		if got := err == nil; got != want {
			t.Errorf("AllowedAddrs(%q) allowed=%v, want %v (cidrs %v; err %v)", host, got, want, info.ScopeCIDRs, err)
		}
	}
}
