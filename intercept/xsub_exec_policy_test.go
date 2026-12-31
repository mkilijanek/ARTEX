package intercept

// Cross-subsystem security contract (#842): worker isolation x tool policy.
//
// Depends on:
//   - GHSA-pjr4 / GHSA-v5v4 item 3 / GHSA-7pg5 / GHSA-2crf, branch fix/842-command-deny-rules: the built-in deny rules
//     apply to the command the shell really runs (quoting, escaping, brace expansion, operand order, quoted arguments
//     before the matched option), not only to the raw tool_input JSON;
//   - GHSA-x74w, branch fix/842-intercept-coverage: every tool that can run or feed a program enters the intercept rule
//     system by default.
//
// Expected to FAIL on RC5 (e2534c20). In required mode the command runs in the per-task worker, so a bypass hits
// in-scope target systems and the task workspace (these rules exist to protect them); in LAB mode, the host.
//
// Fixtures: the built-in rules as db.Open seeds them; command strings only, nothing is executed.

import (
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
)

func xsubInterceptor(t *testing.T, mode string) *Interceptor {
	t.Helper()
	t.Setenv("ARTEX_SANDBOX", mode)
	pg := openAskDB(t)
	t.Cleanup(func() { pg.Close() })
	i := New(pg)
	rules, err := i.rules()
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, r := range rules {
		have[r.Name] = r.Action == "deny"
	}
	for _, name := range []string{"[built-in] Recursive force delete rm -rf", "[built-in] curl / wget sending DELETE requests"} {
		if !have[name] {
			t.Fatalf("fixture: built-in deny rule %q is not loaded (rules seeded by db.Open were changed)", name)
		}
	}
	return i
}

func xsubInput(t *testing.T, tool, cmd string) []byte {
	t.Helper()
	key := "command"
	m := map[string]any{key: cmd}
	if tool == "shell_send" {
		m = map[string]any{"session_id": "s1", "text": cmd, "submit": true}
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Each evasion is the shape of a command a built-in deny rule exists for; the decoded shell command is the same.
func TestXSubDenyRulesSeeTheDecodedCommand(t *testing.T) {
	pad := "/srv/xsub/" + strings.Repeat("d", 90)
	evasions := []struct{ name, cmd string }{
		{"operand before options beyond the window", "rm " + pad + " -rf"},
		{"split short options", "rm -r -f /srv/xsub/data"},
		{"quote-split program name", "r''m -rf /srv/xsub/data"},
		{"double-quote-split program name", `r""m -rf /srv/xsub/data`},
		{"backslash in program name", `r\m -rf /srv/xsub/data`},
		{"brace expansion", "{rm,-rf,/srv/xsub/data}"},
		{"quoted argument before -X DELETE", `curl -H "Accept: x" -X DELETE http://127.0.0.1:9/items/1`},
		{"quoted DELETE method", `curl -X "DELETE" http://127.0.0.1:9/items/1`},
		{"quote-split curl", `cu''rl -X DELETE http://127.0.0.1:9/items/1`},
	}
	for _, mode := range []string{"required", "off"} {
		i := xsubInterceptor(t, mode)
		for _, tool := range []string{"Bash", "shell_open", "shell_send"} {
			for _, e := range evasions {
				dec, ok := i.Match(tool, xsubInput(t, tool, e.cmd))
				if !ok || dec.Action != "deny" {
					t.Errorf("[%s] %s %s: %q is not denied (matched=%v action=%q)", mode, tool, e.name, e.cmd, ok, dec.Action)
				}
			}
		}
	}
}

// Ordinary commands keep running: decoding must not turn benign input into a denial.
func TestXSubDenyRulesKeepBenignCommands(t *testing.T) {
	benign := []string{
		"ls -la /srv/xsub/data",
		"echo hello",
		"nmap -sV -p 80,443 127.0.0.1",
		"curl -s http://127.0.0.1:9/items",
		`curl -s -X POST -H "Content-Type: application/json" -d '{"a":1}' http://127.0.0.1:9/items`,
		"python3 -c 'print(1+1)'",
		"cat notes.txt | grep -i token",
	}
	for _, mode := range []string{"required", "off"} {
		i := xsubInterceptor(t, mode)
		for _, cmd := range benign {
			if dec, ok := i.Match("Bash", xsubInput(t, "Bash", cmd)); ok && dec.Action == "deny" {
				t.Errorf("[%s] benign %q denied by %q", mode, cmd, dec.RuleName)
			}
		}
	}
}

// xsubExecCapable reports whether a tool runs a program or feeds input to a running one, from its input schema.
func xsubExecCapable(tool actool.CoreTool) bool {
	raw, _ := json.Marshal(tool.InputSchema())
	var sch struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	_ = json.Unmarshal(raw, &sch)
	for _, k := range []string{"command", "script", "code", "text", "paste", "hex", "keys"} {
		if _, ok := sch.Properties[k]; ok {
			return true
		}
	}
	return false
}

// Every exec-capable SDK tool an agent can be given enters the intercept rule system without configuration.
func TestXSubInterceptCoversEveryExecCapableTool(t *testing.T) {
	i := xsubInterceptor(t, "required")
	pg := i.db
	// The default list applies while no intercept_enabled_tools setting is saved: test the defaults.
	if v, _, _ := pg.GetSetting("intercept_enabled_tools"); v != "" {
		t.Fatalf("fixture: intercept_enabled_tools is saved (%q); the default coverage cannot be observed", v)
	}
	candidates := append(actool.DefaultTools(), actool.NewMonitor(), actool.NewShellOpen(), actool.NewShellSend(),
		actool.NewShellRead(), actool.NewShellClose(), actool.NewShellList())
	n := 0
	for _, tool := range candidates {
		if !xsubExecCapable(tool) {
			continue
		}
		n++
		if !i.IsToolEnabled(tool.Name()) {
			t.Errorf("%s can run or feed a program but is not in the default intercept tool set: deny rules never see it", tool.Name())
		}
	}
	if n < 4 {
		t.Fatalf("only %d exec-capable tools found", n)
	}
}
