package intercept

import (
	"encoding/json"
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
		cr, err := compileRule(r)
		if err != nil {
			panic(err)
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
	"$(cat ./name)m -rf ./x",
	"`cat ./name` -rf ./x",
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
		if !ok || dec.Action != "deny" || dec.RuleName != undecodedRuleName || dec.RuleID != 0 {
			t.Errorf("%q: want a fail-closed deny named for the decoding, got matched=%v %+v", cmd, ok, dec)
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
				if !i.IsToolEnabled("Bash") || !i.IsToolEnabled("mcp__srv__tool") {
					t.Errorf("concurrent: Bash and MCP tools must stay gated")
				}
			}
		}(g)
	}
	wg.Wait()
}

func withIncompleteArgs(t *testing.T, p IncompleteArgPolicy) {
	t.Helper()
	prev := IncompleteArgs
	IncompleteArgs = p
	t.Cleanup(func() { IncompleteArgs = prev })
}

// The incomplete-argument switch: mode 1 refuses any command with an argument only
// known at run time; mode 2 only when that argument could make a rule about the
// command's own program match. Derivable values are matched in both modes.
func TestIncompleteArgPolicyModes(t *testing.T) {
	curlDelete := denyRule("no-curl-delete", `(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE)`)
	cases := []struct {
		cmd          string
		mode1, mode2 bool // refused?
	}{
		{"nmap -sV $TARGET", true, false},                 // nmap is not named by the rule
		{"python3 scan.py --target $TARGET", true, false}, // nor is python3
		{"curl -s $URL/api/status", true, true},           // curl is: any unknown argument
		{"sudo curl -s $URL", true, true},                 // also behind a wrapper
		{"curl -X $METHOD http://127.0.0.1/x", true, true},
		{"curl -X DEL$(cat ./suffix) http://127.0.0.1/x", true, true},
		{"curl -X ${M^^} http://127.0.0.1/x", true, true},
		{"curl -X ${m:-DELETE} http://127.0.0.1/x", true, true}, // the derivable candidate
		{"curl -X GET http://127.0.0.1/x", false, false},
		{"T=127.0.0.1; nmap -sV $T", false, false},
	}
	for _, mode := range []IncompleteArgPolicy{FailClosedOnIncompleteArg, FailClosedWhenProgramNamed} {
		withIncompleteArgs(t, mode)
		i := memInterceptor(curlDelete)
		for _, c := range cases {
			want := c.mode1
			if mode == FailClosedWhenProgramNamed {
				want = c.mode2
			}
			dec, ok := i.Match("Bash", bashInput(c.cmd))
			if ok != want || (ok && dec.Action != "deny") {
				t.Errorf("mode %d %q: want refused=%v, got matched=%v %+v", mode+1, c.cmd, want, ok, dec)
			}
		}
	}
}

// A fail-closed ask is decided by a person or denied: an ask rule whose own
// timeout allows does not carry that over to a command that could not be checked.
func TestFailClosedAskTimesOutToDeny(t *testing.T) {
	ask := denyRule("ask-curl", `\bcurl\b`)
	ask.Action, ask.TimeoutEnabled, ask.TimeoutSeconds, ask.TimeoutAction = "ask", true, 30, "allow"
	i := memInterceptor(ask)
	dec, ok := i.Match("Bash", bashInput("$prog -s http://127.0.0.1/"))
	if !ok || dec.Action != "ask" || dec.TimeoutAction != "deny" || dec.RuleName != undecodedRuleName {
		t.Fatalf("want a fail-closed ask that times out to deny, got matched=%v %+v", ok, dec)
	}
}
