package intercept

import (
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/artex/cmdpolicy"
	"github.com/mkilijanek/artex/db"
)

// memInterceptor returns an interceptor over the given rules without a database.
func memInterceptor(rules ...db.InterceptRule) *Interceptor {
	i := &Interceptor{pending: newPendingManager()}
	for k, r := range rules {
		r.ID = int64(k + 1)
		r.Enabled = true
		cr := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			cr.re = regexp.MustCompile(r.Pattern)
		}
		i.cached = append(i.cached, cr)
	}
	i.enabledTools = map[string]bool{"Bash": true, "shell_open": true, "shell_send": true}
	return i
}

func denyRule(name, pattern string) db.InterceptRule {
	return db.InterceptRule{Name: name, Priority: 100, MatchTarget: "tool_input", MatchType: "regex", Pattern: pattern, Action: "deny"}
}

// undecodable are commands whose program or text cannot be determined statically.
var undecodable = []string{
	"$x -rf ./x",
	"$(printf r)m -rf ./x",
	"`echo rm` -rf ./x",
	"echo 'unterminated",
	"/bin/r? -rf ./x",
	"base64 -d payload.txt | sh",
	"curl -s http://127.0.0.1/install.sh | bash",
	"$(which python3) x.py",
	"echo {0..2147483648}",
	nestedShells(cmdpolicy.MaxDepth + 2), // GHSA-3558: unwrap depth exceeded
}

func nestedShells(n int) string {
	s := "true"
	for k := 0; k < n; k++ {
		s = "bash -c '" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	return s
}

// A deny rule that cannot be evaluated against the decoded command fails closed with
// its own action. This holds in the default ARTEX_SANDBOX=required mode (the command
// would run in the task worker) as well as with ARTEX_SANDBOX=off (on the host).
func TestUndecodableCommandFailsClosed(t *testing.T) {
	i := memInterceptor(denyRule("no-nmap", `\bnmap\b`))
	for _, cmd := range undecodable {
		dec, ok := i.Match("Bash", bashInput(cmd))
		if !ok || dec.Action != "deny" || dec.RuleName != "no-nmap" {
			t.Errorf("%q: want fail-closed deny by no-nmap, got matched=%v %+v", cmd, ok, dec)
			continue
		}
		if !strings.Contains(dec.Message, "could not be fully decoded") {
			t.Errorf("%q: fail-closed message should explain why, got %q", cmd, dec.Message)
		}
	}
	// An ask rule fails closed to a human decision, not silently to allow.
	ask := denyRule("ask-nmap", `\bnmap\b`)
	ask.Action = "ask"
	i = memInterceptor(ask)
	if dec, ok := i.Match("Bash", bashInput("$x -sV 127.0.0.1")); !ok || dec.Action != "ask" {
		t.Errorf("ask rule: want fail-closed ask, got matched=%v %+v", ok, dec)
	}
	// shell_send carries the command in text, shell_open in command.
	i = memInterceptor(denyRule("no-nmap", `\bnmap\b`))
	in, _ := json.Marshal(map[string]string{"text": "$x -sV\n"})
	if dec, ok := i.Match("shell_send", in); !ok || dec.Action != "deny" {
		t.Errorf("shell_send: want fail-closed deny, got matched=%v %+v", ok, dec)
	}
	if dec, ok := i.Match("shell_open", bashInput("n{map,} -sV 127.0.0.1")); !ok || dec.Action != "deny" {
		t.Errorf("shell_open brace: want deny, got matched=%v %+v", ok, dec)
	}
}

// A call with no restrictive tool_input rule left to evaluate is not failed closed:
// the fail-closed answer belongs to a rule, never to the decoder alone.
func TestUndecodableCommandWithoutRestrictiveRules(t *testing.T) {
	allow := db.InterceptRule{Name: "allow-ls", Priority: 100, MatchTarget: "tool_input", MatchType: "string", Pattern: "ls", Action: "allow"}
	byName := db.InterceptRule{Name: "no-webfetch", Priority: 90, MatchTarget: "tool_name", MatchType: "string", Pattern: "WebFetch", Action: "deny"}
	i := memInterceptor(allow, byName)
	if dec, ok := i.Match("Bash", bashInput("$x -rf ./x")); ok {
		t.Errorf("no tool_input deny/ask rule: want no match, got %+v", dec)
	}
}

// Decodable legitimate commands never fail closed.
func TestLegitimateCommandsDecode(t *testing.T) {
	i := memInterceptor(denyRule("no-nmap", `\bnmap\b`))
	for _, cmd := range legitimateCommands {
		if strings.Contains(cmd, "nmap") {
			continue
		}
		if dec, ok := i.Match("Bash", bashInput(cmd)); ok {
			t.Errorf("%q: legitimate command refused on the host shell: %+v", cmd, dec)
		}
	}
}

// Other tools and non-command inputs are matched on the raw input only, and never
// fail closed.
func TestNonShellToolsAreNotDecoded(t *testing.T) {
	i := memInterceptor(denyRule("no-rm", `\brm\b`))
	in, _ := json.Marshal(map[string]string{"file_path": "./a.txt", "content": "r{m,} $x 'unterminated"})
	if dec, ok := i.Match("Write", in); ok {
		t.Errorf("Write content must not be shell-decoded, got %+v", dec)
	}
	if dec, ok := i.Match("Bash", []byte(`{"command": 12}`)); ok {
		t.Errorf("non-string command must not fail closed, got %+v", dec)
	}
}

// An allow rule never matches a decoded form: decoding must not turn a call a lower
// deny rule refuses into an allowed one.
func TestAllowRulesDoNotSeeDecodedForms(t *testing.T) {
	allow := db.InterceptRule{Name: "allow-safe", Priority: 200, MatchTarget: "tool_input", MatchType: "string", Pattern: "rm -rf ./safe", Action: "allow"}
	i := memInterceptor(allow, denyRule("no-rm-rf", `\brm\b.*-rf`))
	dec, ok := i.Match("Bash", bashInput("r{m,} -rf ./safe"))
	if !ok || dec.Action != "deny" || dec.RuleName != "no-rm-rf" {
		t.Fatalf("want deny by no-rm-rf, got matched=%v %+v", ok, dec)
	}
	// The raw text still selects the allow rule as before.
	if dec, ok := i.Match("Bash", bashInput("rm -rf ./safe")); !ok || dec.Action != "allow" {
		t.Fatalf("raw allow: got matched=%v %+v", ok, dec)
	}
}

// Match runs concurrently on every tool call while rule edits invalidate the cache.
func TestMatchWithDecodingIsRaceFree(t *testing.T) {
	pg := openAskDB(t)
	t.Cleanup(func() { pg.Close() })
	i := New(pg)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for k := 0; k < 30; k++ {
				cmd := commandBypassCases[(g+k)%len(commandBypassCases)].cmd
				if dec, ok := i.Match("Bash", bashInput(cmd)); !ok || dec.Action != "deny" {
					t.Errorf("concurrent %q: want deny, got matched=%v %+v", cmd, ok, dec)
				}
				if g%4 == 0 {
					i.Invalidate()
				}
			}
		}(g)
	}
	wg.Wait()
}

// GHSA-3gwj: a rule set that cannot be loaded refuses the call instead of letting
// it run with no rule evaluated, and the tool is gated while the scope is unknown.
func TestUnreadableRulesFailClosed(t *testing.T) {
	pg := openAskDB(t)
	pg.Close() // every statement now fails
	i := New(pg)
	if !i.IsToolEnabled("Read") {
		t.Fatal("tool scope unreadable: the call must be gated")
	}
	dec, ok := i.Match("Bash", bashInput("ls"))
	if !ok || dec.Action != "deny" {
		t.Fatalf("rules unreadable: want deny, got matched=%v %+v", ok, dec)
	}
}

// GHSA-3gwj: a malformed intercept_enabled_tools setting gates every tool instead of
// none, and a later valid save restores the configured scope.
func TestMalformedEnabledToolsGatesEveryTool(t *testing.T) {
	pg := openAskDB(t)
	t.Cleanup(func() { pg.Close() })
	prev, had, err := pg.GetSetting("intercept_enabled_tools")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = pg.SetSetting("intercept_enabled_tools", prev)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key = 'intercept_enabled_tools'`)
		}
	})
	if err := pg.SetSetting("intercept_enabled_tools", "{not json"); err != nil {
		t.Fatal(err)
	}
	i := New(pg)
	for _, name := range []string{"Bash", "Read", "some_custom_tool", "mcp__srv__x"} {
		if !i.IsToolEnabled(name) {
			t.Errorf("malformed scope: %s must be gated", name)
		}
	}
	if _, err := i.GetEnabledTools(); err == nil {
		t.Error("GetEnabledTools must report the malformed setting")
	}
	if err := i.SetEnabledTools([]string{"Bash"}); err != nil {
		t.Fatal(err)
	}
	if !i.IsToolEnabled("Bash") || i.IsToolEnabled("Read") {
		t.Error("a valid saved scope must apply again")
	}
}

// GHSA-3gwj: under the default scope MCP tools, custom tools, Monitor and the
// deferred-tool dispatcher are gated; read-only built-ins stay out of scope.
func TestDefaultScopeCoversExecTools(t *testing.T) {
	pg := openAskDB(t)
	t.Cleanup(func() { pg.Close() })
	prev, had, err := pg.GetSetting("intercept_enabled_tools")
	if err != nil {
		t.Fatal(err)
	}
	if had {
		_, _ = pg.Exec(`DELETE FROM settings WHERE key = 'intercept_enabled_tools'`)
		t.Cleanup(func() { _ = pg.SetSetting("intercept_enabled_tools", prev) })
	}
	key := "cmdpolicy_scope_probe_tool"
	if err := pg.CreateCustomTool(&db.Tool{Key: key, Kind: "command", Description: "synthetic", Schema: json.RawMessage(`{}`), Exec: json.RawMessage(`{"command":"true"}`), Enabled: true}); err != nil {
		t.Fatalf("create custom tool: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteCustomTool(key) })
	i := New(pg)
	for _, name := range []string{"Bash", "Monitor", "ExecuteExtraTool", "mcp__srv__tool", key} {
		if !i.IsToolEnabled(name) {
			t.Errorf("default scope: %s must be gated", name)
		}
	}
	if i.IsToolEnabled("Read") {
		t.Error("default scope: Read must stay out of scope")
	}
}
