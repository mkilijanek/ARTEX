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
		if dec, ok := i.Match("Bash", bashInput(cmd)); ok != taintRefused[cmd] {
			t.Errorf("%q: want refused=%v on the host shell, got %v %+v", cmd, taintRefused[cmd], ok, dec)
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
		{`nmap -sV "$TARGET"`, true, false},                 // nmap is not named by the rule
		{`python3 scan.py --target "$TARGET"`, true, false}, // nor is python3
		{"nmap -sV $TARGET", true, true},                    // unquoted: the taint rule, in any mode
		{"python3 scan.py --target $TARGET", true, true},
		{"curl -s $URL/api/status", true, true}, // curl is: any unknown argument
		{"sudo curl -s $URL", true, true},       // also behind a wrapper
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

// The policy reads a shell tool's input as its executor does (encoding/json into a
// struct: keys match without regard to letter case and the last one wins), and an
// input the two could read differently fails closed.
func TestShellInputReadsLikeTheExecutor(t *testing.T) {
	cases := []struct {
		tool, input string
		text        string // what runs; "" with wantErr false: nothing decoded
		wantErr     bool
	}{
		{"Bash", `{"command":"ls -la"}`, "ls -la", false},
		{"Bash", `{"command":"echo hi","Command":"rm -r -f ./d"}`, "", true},
		{"Bash", `{"Command":"rm -r -f ./d","command":"echo hi"}`, "", true},
		{"Bash", `{"COMMAND":"rm -r -f ./d"}`, "", true},
		{"Bash", `{"command":"echo hi","command":"rm -r -f ./d"}`, "", true},
		{"Bash", `{"comm\u0061nd":"rm -r -f ./d"}`, "rm -r -f ./d", false},
		{"Bash", `{"command":"ls","description":"list"}`, "ls", false},
		{"Monitor", `{"command":"x","Command":"rm -r -f ./d"}`, "", true},
		{"shell_open", `{"Command":"rm -r -f ./d"}`, "", true},
		{"shell_send", `{"session_id":"s","Text":"rm -r -f ./d\n"}`, "", true},
		{"shell_send", `{"session_id":"s","text":"echo hi\n","paste":"rm -r -f ./d\n"}`, "echo hi\nrm -r -f ./d\n", false},
		{"shell_send", `{"session_id":"s","text":"rm -r -f ./d","submit":true}`, "rm -r -f ./d\n", false},
		{"shell_send", `{"session_id":"s","hex":["72","6d","0a"]}`, "rm\n", false},
		{"shell_send", `{"session_id":"s","keys":["ctrl+c"]}`, "\x03", false},
		{"shell_send", `{"session_id":"s","text":"r","keys":["tab","enter"]}`, "", true},
		// Backspace over text of the same call is followed (the shared terminal decoder):
		// the line the shell reads is "rm -r -f ./d", which the rules then match.
		{"shell_send", `{"session_id":"s","text":"ls\u007f\u007frm -r -f ./d\r"}`, "rm -r -f ./d\n", false},
		{"shell_send", `{"session_id":"s","text":"echo a\u0015rm -r -f ./d\r"}`, "rm -r -f ./d\n", false},
		// Not followed: Backspace or Ctrl-U with nothing of this call to edit, Esc, history keys.
		{"shell_send", `{"session_id":"s","text":"rm -r -f ./d\u0015\u007f","keys":["up"]}`, "", true},
		{"shell_send", `{"session_id":"s","text":"x","keys":["esc"]}`, "", true},
		{"shell_send", `{"session_id":"s","keys":["up","enter"]}`, "", true},
		{"shell_send", `{"session_id":"s","paste":"a\u001b[201~b"}`, "", true},
		{"WebFetch", `{"url":"http://127.0.0.1/"}`, "", false},
		{"Bash", `["rm -r -f ./d"]`, "", false},
	}
	for _, c := range cases {
		text, ok, err := shellInput(c.tool, []byte(c.input))
		if (err != nil) != c.wantErr {
			t.Errorf("%s %s: err=%v, want error=%v", c.tool, c.input, err, c.wantErr)
			continue
		}
		if !c.wantErr && c.text != "" && (!ok || text != c.text) {
			t.Errorf("%s %s: got %q (ok=%v), want %q", c.tool, c.input, text, ok, c.text)
		}
	}
	// An ambiguous input fails closed even when only a content rule is in force.
	i := memInterceptor(denyRule("no-drop", `(?i)\bDROP\s+TABLE\b`))
	if dec, ok := i.Match("Bash", []byte(`{"command":"ls","Command":"psql -c 'select 1'"}`)); !ok || dec.RuleName != undecodedRuleName {
		t.Errorf("ambiguous input: want a fail-closed refusal, got matched=%v %+v", ok, dec)
	}
}

// InputAmbiguity is what the guard asks before any rule is read: a repeated key or a
// shell field in another letter case.
func TestInputAmbiguity(t *testing.T) {
	for _, c := range []struct {
		tool, input string
		want        bool
	}{
		{"Bash", `{"command":"ls","COMMAND":"echo other"}`, true},
		{"Bash", `{"command":"ls","command":"echo other"}`, true},
		{"Bash", `{"description":"a","description":"b","command":"ls"}`, true},
		{"shell_send", `{"session_id":"s","\u212aeys":["enter"]}`, true}, // Kelvin sign folds to k
		{"shell_send", `{"session_id":"s","text":"ls","submit":true,"keys":["enter"]}`, false},
		{"Bash", `{"command":"echo COMMAND command"}`, false},
		{"WebFetch", `{"url":"http://a","URL":"http://b"}`, false},
		{"Bash", `["command"]`, false},
	} {
		if got := InputAmbiguity(c.tool, []byte(c.input)); (got != "") != c.want {
			t.Errorf("%s %s: InputAmbiguity = %q, want refusal=%v", c.tool, c.input, got, c.want)
		}
	}
}

// A panic while decoding refuses the call with the rule's action: it neither allows it nor
// takes the tool loop down.
func TestDecodePanicFailsClosed(t *testing.T) {
	defer func(f func(string) cmdpolicy.Decoded) { decode = f }(decode)
	decode = func(string) cmdpolicy.Decoded { panic("boom") }
	i := memInterceptor(denyRule("no-rm", `\brm\b`))
	dec, ok := i.Match("Bash", bashInput("ls -la"))
	if !ok || dec.Action != "deny" || dec.RuleName != undecodedRuleName {
		t.Fatalf("want a fail-closed deny, got matched=%v %+v", ok, dec)
	}
}

// A custom command tool is judged under its own key and as Bash (MatchCall): the deny
// rule sees the decoded shell command of that rendering too, and refuses what it cannot
// decode. The shell name is not the first name of the call.
func TestMatchCallDecodesTheShellRendering(t *testing.T) {
	i := interceptorWith(rule("deny", "tool_input", "regex", `rm\s+-rf`))
	names := []string{"my_tool", "Bash"}
	for command, want := range map[string]string{
		`r""m -r""f ./d`: "deny:deny:rm\\s+-rf",
		`$TOOL -rf ./d`:  "deny:" + undecodedRuleName,
		`ls -la`:         "",
	} {
		dec, ok, err := i.MatchCall(names, [][]byte{jsonOf(t, map[string]any{"command": command})})
		got := ""
		if ok {
			got = dec.Action + ":" + dec.RuleName
		}
		if err != nil || got != want {
			t.Errorf("%q: got %q (%v), want %q", command, got, err, want)
		}
	}
}

// The ask of a rule that could not evaluate a command is not an operator's rule: a deny rule
// further down that does match refuses the call. Real matches keep the operator's order.
func TestFailClosedAskDoesNotShadowADeny(t *testing.T) {
	unread := rule("ask", "tool_input", "regex", `ZZ_NEVER_ZZ`)
	deny := rule("deny", "tool_input", "regex", `\bcurl\b`)
	// A real ask whose timeout would let the call run: it must not replace the fail-closed ask above it.
	lowerAsk := rule("ask", "tool_input", "contains", "wget")
	lowerAsk.TimeoutEnabled, lowerAsk.TimeoutSeconds, lowerAsk.TimeoutAction = true, 30, "allow"
	// For a deny that ranks below an allow or ask, itself below the rule that could not evaluate.
	const mixed = `git status; rm -rf ./d; $TOOL`
	rmDeny := rule("deny", "tool_input", "regex", `rm\s+-rf`)
	midAllow := rule("allow", "tool_input", "contains", "git status")
	midAsk := rule("ask", "tool_input", "contains", "git status")
	for _, c := range []struct {
		name, command, want string
		rules               []db.InterceptRule
	}{
		{"raw match below", `curl http://t.invalid/a; $TOOL`, "deny:" + deny.Name, []db.InterceptRule{unread, deny}},
		{"decoded match below", `c""url http://t.invalid/a; $TOOL`, "deny:" + deny.Name, []db.InterceptRule{unread, deny}},
		{"no deny matches", `wget http://t.invalid/a; $TOOL`, "ask:" + undecodedRuleName, []db.InterceptRule{unread, rule("deny", "tool_name", "exact", "Write")}},
		{"a lower deny that cannot be evaluated is no match", `$TOOL x`, "ask:" + undecodedRuleName, []db.InterceptRule{unread, deny}},
		{"a real ask above a real deny still asks", `curl http://t.invalid/a`, "ask:ask:http", []db.InterceptRule{rule("ask", "tool_input", "contains", "http"), deny}},
		{"a real ask above a deny, command not read", `curl http://t.invalid/a; $TOOL`, "ask:ask:http", []db.InterceptRule{rule("ask", "tool_input", "contains", "http"), deny}},
		{"a fail-closed deny stays a deny", `$TOOL x`, "deny:" + undecodedRuleName, []db.InterceptRule{deny, unread}},
		{"a lower raw allow does not replace the fail-closed ask", `wget http://t.invalid/a; $TOOL`, "ask:" + undecodedRuleName, []db.InterceptRule{unread, rule("allow", "tool_input", "contains", "wget")}},
		{"a lower real ask does not replace the fail-closed ask", `wget http://t.invalid/a; $TOOL`, "ask:" + undecodedRuleName, []db.InterceptRule{unread, lowerAsk}},
		{"deny past a matching allow between", mixed, "deny:" + rmDeny.Name, []db.InterceptRule{unread, midAllow, rmDeny}},
		{"deny past a matching ask between", mixed, "deny:" + rmDeny.Name, []db.InterceptRule{unread, midAsk, rmDeny}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dec, ok := interceptorWith(c.rules...).Match("Bash", jsonOf(t, map[string]any{"command": c.command}))
			if got := dec.Action + ":" + dec.RuleName; !ok || got != c.want {
				t.Errorf("%q: got %q (matched %v), want %q", c.command, got, ok, c.want)
			}
			if dec.RuleName == undecodedRuleName && dec.TimeoutAction != "deny" {
				t.Errorf("%q: a fail-closed decision times out to %q, want deny", c.command, dec.TimeoutAction)
			}
		})
	}
}

// An allow rule matches the raw text only. A deny or ask rule ranked above it that matches the
// decoded command wins. Ranked below it, the allow rule decides, for the decoded spelling as for
// the literal one: the operator's order.
func TestRawAllowAndDecodedRestrictions(t *testing.T) {
	allow := rule("allow", "tool_input", "contains", "git status")
	deny := rule("deny", "tool_input", "regex", `rm\s+-rf`)
	ask := rule("ask", "tool_input", "regex", `rm\s+-rf`)
	const literal, decoded = `git status; rm -rf ./d`, `git status; r""m -r""f ./d`
	for _, c := range []struct {
		name, command, want string
		rules               []db.InterceptRule
	}{
		{"deny above allow, decoded only", decoded, "deny", []db.InterceptRule{deny, allow}},
		{"ask above allow, decoded only", decoded, "ask", []db.InterceptRule{ask, allow}},
		{"allow above deny, literal", literal, "allow", []db.InterceptRule{allow, deny}},
		{"allow above deny, decoded", decoded, "allow", []db.InterceptRule{allow, deny}},
	} {
		t.Run(c.name, func(t *testing.T) {
			i := interceptorWith(c.rules...)
			in := jsonOf(t, map[string]any{"command": c.command})
			if dec, ok := i.Match("Bash", in); !ok || dec.Action != c.want {
				t.Errorf("Match: %+v %v, want %s", dec, ok, c.want)
			}
			if dec, ok, err := i.MatchCall([]string{"my_tool", "Bash"}, [][]byte{in}); err != nil || !ok || dec.Action != c.want {
				t.Errorf("MatchCall: %+v %v %v, want %s", dec, ok, err, c.want)
			}
		})
	}
}

// A fail-closed deny is never turned into an ask or an allow by what ranks below it.
func TestFailClosedDenyStaysADeny(t *testing.T) {
	i := interceptorWith(
		rule("deny", "tool_input", "regex", `ZZ_NEVER_ZZ`),
		rule("allow", "tool_input", "contains", "TOOL"),
		rule("ask", "tool_input", "contains", "TOOL"),
	)
	in := jsonOf(t, map[string]any{"command": `$TOOL x`})
	dec, ok := i.Match("Bash", in)
	call, callOK, err := i.MatchCall([]string{"my_tool", "Bash"}, [][]byte{in})
	// The allow and ask rules below match the raw text; the deny above them is still the decision.
	for name, d := range map[string]Decision{"Match": dec, "MatchCall": call} {
		if d.Action != "deny" || d.RuleName != undecodedRuleName || d.TimeoutAction != "deny" {
			t.Errorf("%s: %+v", name, d)
		}
	}
	if !ok || !callOK || err != nil {
		t.Fatalf("matched %v %v %v", ok, callOK, err)
	}
}
