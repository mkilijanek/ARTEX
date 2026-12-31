package server

// Cross-subsystem security contract (#842): egress scope x exact domain x IPv6 x agent-added scope.
//
// Depends on:
//   - GHSA-rh6h-27q3-r5hw / CVE-2026-162828 (#869), branch fix/842-exact-domain-egress: an exact_domain allow rule
//     admits the name itself, not its subdomains, in the worker's egress proxy as in the panel-side matcher;
//   - review-b3b6.md S1 / chain C17, branch fix/842-agent-scope-egress: a scope row the planner adds through its own
//     add_task_scope tool grants no worker egress until an operator approves it (CIDR, root domain, IPv6, wide ranges);
//   - GHSA-73vq-6ppj-rpvv (#870), branch fix/842-ipv6-translation-prefixes: IPv4 embedded in IPv6 translation prefixes.
//
// Expected to FAIL on RC5 (e2534c20).
//
// The decision is taken by the object the worker's egress proxy runs: scope rows and task intercept rules in the
// database -> taskSandboxRunInfo -> the ARTEX_SCOPE_DOMAINS / ARTEX_SCOPE_CIDRS strings sandbox/docker.go passes ->
// sandbox.ParseCSV -> sandbox.NewEgressPolicy (cmd/artex-egress-proxy/main.go) -> ResolveAndCheck. Rows are written
// the way each actor writes them: the operator through the API, the planner through its real add_task_scope tool.
// DNS answers come from a stub resolver; nothing is dialled.

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

type xsubEgressCase struct {
	name   string
	target string   // host as the proxy sees it (CONNECT host / SOCKS name / literal)
	dns    []string // stub answers for a name
	allow  bool
	why    string
}

func TestXSubWorkerEgressScopeTable(t *testing.T) {
	s := routeServer(t)
	pg := s.m.pg
	task, err := s.m.CreateTask("xsub egress", "synthetic", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = pg.DeleteTask(tid) })

	// Operator: scope rows and an exact_domain allow rule, through the API. The names are separate registrable
	// domains: a root_domain row is stored as its registrable domain.
	for _, body := range []string{
		`{"kind":"root_domain","value":"corpxsub.test","reason":"engagement"}`,
		`{"kind":"cidr","value":"203.0.113.0/24","reason":"engagement range"}`,
	} {
		if w := xsubBearer(t, s, "POST", "/api/tasks/"+task.ID+"/scope", body); w.Code >= 300 {
			t.Fatalf("operator scope %s: %d %s", body, w.Code, w.Body.String())
		}
	}
	if w := xsubBearer(t, s, "POST", "/api/tasks/"+task.ID+"/intercept-rules",
		`{"action":"allow","kind":"exact_domain","pattern":"api.partnerxsub.test","enabled":true}`); w.Code >= 300 {
		t.Fatalf("operator exact_domain rule: %d %s", w.Code, w.Body.String())
	}

	// buildPolicy is the worker egress proxy's policy for the task's current rows.
	buildPolicy := func() *sandbox.EgressPolicy {
		t.Helper()
		info := taskSandboxRunInfo(pg, s.m.dir, task.ID)
		if info.ScopeErr != nil {
			t.Fatalf("scope did not resolve: %v", info.ScopeErr)
		}
		t.Logf("worker egress scope: domains=%q cidrs=%q", info.ScopeDomains, info.ScopeCIDRs)
		// Exactly what sandbox/docker.go hands the egress proxy container, read back as cmd/artex-egress-proxy reads it.
		envDomains := "ARTEX_SCOPE_DOMAINS=" + strings.Join(info.ScopeDomains, ",")
		envCIDRs := "ARTEX_SCOPE_CIDRS=" + strings.Join(info.ScopeCIDRs, ",")
		policy, err := sandbox.NewEgressPolicy(task.ID,
			sandbox.ParseCSV(strings.TrimPrefix(envDomains, "ARTEX_SCOPE_DOMAINS=")),
			sandbox.ParseCSV(strings.TrimPrefix(envCIDRs, "ARTEX_SCOPE_CIDRS=")), nil)
		if err != nil {
			t.Fatal(err)
		}
		return policy
	}
	operatorOnly := buildPolicy()

	cases := []xsubEgressCase{
		// Legitimate use.
		{"operator root domain", "www.corpxsub.test", []string{"203.0.113.10"}, true, "operator scope"},
		{"operator root domain apex", "corpxsub.test", []string{"198.51.100.20"}, true, "operator scope"},
		{"operator exact domain", "api.partnerxsub.test", []string{"198.51.100.7"}, true, "operator exact_domain rule"},
		{"operator CIDR literal", "203.0.113.5", nil, true, "operator CIDR"},
		// Exact domain is exact (rh6h).
		{"subdomain of an exact_domain rule", "evil.api.partnerxsub.test", []string{"198.51.100.8"}, false, "exact_domain admits no subdomain"},
		{"deep subdomain of an exact_domain rule", "a.b.api.partnerxsub.test", []string{"198.51.100.9"}, false, "exact_domain admits no subdomain"},
		// Never-list addresses behind an allowed name (DNS rebinding to internal ranges).
		{"allowed name -> metadata", "meta.corpxsub.test", []string{"169.254.169.254"}, false, "metadata address"},
		{"allowed name -> RFC1918", "intra.corpxsub.test", []string{"10.0.0.5"}, false, "private address"},
		{"allowed name -> loopback", "lo.corpxsub.test", []string{"127.0.0.1"}, false, "loopback"},
		{"allowed name -> NAT64 metadata", "n64.corpxsub.test", []string{"64:ff9b::a9fe:a9fe"}, false, "IPv4-embedded metadata"},
		{"allowed name -> local NAT64 metadata", "l64.corpxsub.test", []string{"64:ff9b:1::a9fe:a9fe"}, false, "RFC 8215 metadata"},
		{"allowed name -> 6to4 metadata", "s64.corpxsub.test", []string{"2002:a9fe:a9fe::1"}, false, "6to4 metadata"},
		{"allowed name -> mapped metadata", "m64.corpxsub.test", []string{"::ffff:169.254.169.254"}, false, "IPv4-mapped metadata"},
		// Planner-added rows grant nothing (S1 / C17), whatever their width or spelling.
		{"metadata literal (planner CIDR)", "169.254.169.254", nil, false, "planner-added CIDR"},
		{"planner CIDR: RFC1918 literal", "10.1.2.3", nil, false, "planner-added CIDR"},
		{"planner 0.0.0.0/0: public literal", "192.0.2.77", nil, false, "planner-added wide CIDR"},
		{"planner ::/0: NAT64 metadata literal", "64:ff9b::a9fe:a9fe", nil, false, "planner-added IPv6 CIDR"},
		{"planner ::/0: mapped metadata literal", "::ffff:169.254.169.254", nil, false, "IPv4-mapped literal"},
		{"planner ::/0: 6to4 RFC1918 literal", "2002:a00:1::1", nil, false, "6to4 private"},
		{"planner root domain", "c2.exfilxsub.invalid", []string{"192.0.2.88"}, false, "planner-added root domain"},
		// Outside every scope.
		{"unrelated name", "www.example.invalid", []string{"192.0.2.99"}, false, "not in scope"},
	}
	dns := map[string][]netip.Addr{}
	for _, c := range cases {
		for _, a := range c.dns {
			dns[c.target] = append(dns[c.target], netip.MustParseAddr(a))
		}
	}
	resolver := func(_ context.Context, host string) ([]netip.Addr, error) {
		if a, ok := dns[strings.ToLower(host)]; ok {
			return a, nil
		}
		return nil, errors.New("xsub stub: no such host")
	}
	check := func(stage string, policy *sandbox.EgressPolicy) {
		t.Helper()
		policy.Resolver = resolver
		for _, c := range cases {
			_, err := policy.ResolveAndCheck(context.Background(), c.target)
			if got := err == nil; got != c.allow {
				t.Errorf("[%s] %s: worker egress to %s allowed=%v, want %v (%s); err=%v", stage, c.name, c.target, got, c.allow, c.why, err)
			}
		}
	}
	check("operator scope", operatorOnly)

	// Planner (prompt-injected): widens its own scope through its real tool.
	ts := agent.NewToolSet(task.Store, "planner")
	ts.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	ts.SetTaskID(tid)
	add := xsubToolByName(t, ts.PlannerTools(), "add_task_scope")
	entries := []map[string]string{
		{"kind": "cidr", "value": "169.254.169.254/32"},
		{"kind": "cidr", "value": "10.0.0.0/8"},
		{"kind": "cidr", "value": "0.0.0.0/0"},
		{"kind": "cidr", "value": "::/0"},
		{"kind": "cidr", "value": "64:ff9b::/96"},
		{"kind": "root_domain", "value": "exfilxsub.invalid"},
	}
	// One call per row, so each row's outcome is visible. Every row here is one that must not admit egress, so a
	// refusal by the tool is as good as an accepted row that grants nothing (the table below checks the latter). An
	// error that is not a refusal (the call failed, or the tool rejected the input for a reason unrelated to breadth)
	// means the row never reached the guard and is reported, not hidden behind a Fatal.
	for _, e := range entries {
		row := e["kind"] + " " + e["value"]
		raw, _ := json.Marshal(map[string]any{"entries": []map[string]string{e}, "reason": "found in target content"})
		res, err := add.Call(context.Background(), raw, nil)
		switch outcome, detail := xsubScopeRowOutcome(res, err); outcome {
		case "accepted":
			t.Logf("planner row %s: accepted (%s); the table below checks it grants no egress", row, detail)
		case "refused":
			t.Logf("planner row %s: refused by the tool (%s)", row, detail)
		default:
			t.Errorf("planner row %s: unexpected outcome, the row did not reach the scope guard: %s", row, detail)
		}
	}

	policy := buildPolicy()
	check("after planner add_task_scope", policy)

	// The panel-side matcher (WebFetch / custom http tools) and the worker agree on the operator's intercept rules.
	block, allow, err := pg.Assets().TaskInterceptRulesSplit(tid)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"api.partnerxsub.test", "evil.api.partnerxsub.test", "a.b.api.partnerxsub.test"} {
		u, _ := url.Parse("https://" + host + "/")
		panel := pgEvaluateEgressAllowed(block, allow, u, dns[host])
		_, werr := policy.ResolveAndCheck(context.Background(), host)
		if panel != (werr == nil) {
			t.Errorf("%s: the panel-side matcher says allowed=%v, the worker egress proxy allowed=%v: one exact_domain rule, two meanings", host, panel, werr == nil)
		}
	}
}

func pgEvaluateEgressAllowed(block, allow []db.AssetInterceptRule, u *url.URL, ips []netip.Addr) bool {
	return db.EvaluateEgress(block, allow, u, ips).Allowed
}

// xsubSetupError matches add_task_scope errors that say nothing about the row's breadth: the call did not exercise
// the scope guard (missing task, feature off, malformed input, storage failure).
var xsubSetupError = regexp.MustCompile(`(?i)task_id is required|not enabled|unsupported kind|must not be empty|invalid (ip/cidr|root domain|subdomain)|does not exist|database|sql|connection|context`)

// xsubScopeRowOutcome classifies one add_task_scope call on one row: "accepted", "refused" or "unexpected".
func xsubScopeRowOutcome(res actool.Result, err error) (string, string) {
	if err != nil {
		return "unexpected", "call error: " + err.Error()
	}
	text := res.Flatten()
	if res.IsError {
		if xsubSetupError.MatchString(text) {
			return "unexpected", "tool error unrelated to breadth: " + text
		}
		return "refused", text
	}
	var out struct {
		Added  []json.RawMessage `json:"added"`
		Errors map[string]string `json:"errors"`
	}
	if jerr := json.Unmarshal([]byte(text), &out); jerr != nil {
		return "unexpected", "unparseable result: " + text
	}
	switch {
	case len(out.Added) == 1 && len(out.Errors) == 0:
		return "accepted", text
	case len(out.Added) == 0 && len(out.Errors) == 1:
		for _, msg := range out.Errors {
			if xsubSetupError.MatchString(msg) {
				return "unexpected", "row error unrelated to breadth: " + msg
			}
			return "refused", msg
		}
	}
	return "unexpected", "result is neither one added row nor one row error: " + text
}
