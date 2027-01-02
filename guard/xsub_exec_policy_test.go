package guard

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
// The check runs where the platform enforces it: the guard's PreToolUse hook, with the Interceptor the server
// builds, for every SDK tool that can run or feed a program (enumerated from the tools' input schemas).
//
// Fixtures: the built-in rules as db.Open seeds them; command strings only, nothing is executed.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/intercept"
)

// xsubGuard is the guard the server builds for agent sessions, over the database's built-in rules.
func xsubGuard(t *testing.T, mode string) (*Guard, *db.DB) {
	t.Helper()
	t.Setenv("ARTEX_SANDBOX", mode)
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatalf("no database configured (%v): these tests need the CI postgres", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM intercept_pending WHERE tool_input::text LIKE '%xsub%'`)
		pg.Close()
	})
	rules, err := pg.ListInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, r := range rules {
		have[r.Name] = r.Enabled && r.Action == "deny"
	}
	for _, name := range []string{"[built-in] Recursive force delete rm -rf", "[built-in] curl / wget sending DELETE requests"} {
		if !have[name] {
			t.Fatalf("fixture: built-in deny rule %q is not loaded and enabled (rules seeded by db.Open were changed)", name)
		}
	}
	if v, _, _ := pg.GetSetting("intercept_enabled_tools"); v != "" {
		t.Fatalf("fixture: intercept_enabled_tools is saved (%q); the defaults cannot be observed", v)
	}
	return NewWithInterceptor(intercept.New(pg)), pg
}

func xsubInput(t *testing.T, tool, cmd string) []byte {
	t.Helper()
	m := map[string]any{"command": cmd}
	if tool == "shell_send" {
		m = map[string]any{"session_id": "s1", "text": cmd, "submit": true}
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// xsubExecTools are the SDK tools that can run or feed a program, from their input schemas.
func xsubExecTools(t *testing.T) []string {
	t.Helper()
	candidates := append(actool.DefaultTools(), actool.NewMonitor(), actool.NewShellOpen(), actool.NewShellSend(),
		actool.NewShellRead(), actool.NewShellClose(), actool.NewShellList())
	var out []string
	for _, tool := range candidates {
		if xsubExecCapable(tool) {
			out = append(out, tool.Name())
		}
	}
	if len(out) < 4 {
		t.Fatalf("only %d exec-capable tools found: %v", len(out), out)
	}
	return out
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

func xsubBlocked(g *Guard, tool string, input []byte) bool {
	blocked, _, _ := g.Hooks().PreToolUse(context.Background(), tool, input)
	return blocked
}

// Every exec-capable tool, with the plain form of each command a built-in deny rule exists for: the guard blocks it
// without any intercept configuration (GHSA-x74w: Monitor ran outside the rules).
func TestXSubInterceptCoversEveryExecCapableTool(t *testing.T) {
	g, _ := xsubGuard(t, "required")
	for _, tool := range xsubExecTools(t) {
		for _, cmd := range []string{"rm -rf /srv/xsub/data", "curl -X DELETE http://127.0.0.1:9/xsub/items/1"} {
			if !xsubBlocked(g, tool, xsubInput(t, tool, cmd)) {
				t.Errorf("%s runs %q unchecked: the guard does not apply the built-in deny rules to it", tool, cmd)
			}
		}
	}
}

// Each evasion is the shape of a command a built-in deny rule exists for; the shell runs the same command.
func TestXSubDenyRulesSeeTheDecodedCommand(t *testing.T) {
	pad := "/srv/xsub/" + strings.Repeat("d", 90)
	evasions := []struct{ name, cmd string }{
		{"operand before options beyond the window", "rm " + pad + " -rf"},
		{"split short options", "rm -r -f /srv/xsub/data"},
		{"quote-split program name", "r''m -rf /srv/xsub/data"},
		{"double-quote-split program name", `r""m -rf /srv/xsub/data`},
		{"backslash in program name", `r\m -rf /srv/xsub/data`},
		{"brace expansion", "{rm,-rf,/srv/xsub/data}"},
		{"quoted argument before -X DELETE", `curl -H "Accept: x" -X DELETE http://127.0.0.1:9/xsub/items/1`},
		{"quoted DELETE method", `curl -X "DELETE" http://127.0.0.1:9/xsub/items/1`},
		{"quote-split curl", `cu''rl -X DELETE http://127.0.0.1:9/xsub/items/1`},
	}
	for _, mode := range []string{"required", "off"} {
		g, _ := xsubGuard(t, mode)
		for _, tool := range xsubExecTools(t) {
			for _, e := range evasions {
				if !xsubBlocked(g, tool, xsubInput(t, tool, e.cmd)) {
					t.Errorf("[%s] %s %s: %q is not blocked", mode, tool, e.name, e.cmd)
				}
			}
		}
	}
}

// Ordinary commands keep running: decoding must not turn benign input into a block.
func TestXSubDenyRulesKeepBenignCommands(t *testing.T) {
	benign := []string{
		"ls -la /srv/xsub/data",
		"echo xsub",
		"nmap -sV -p 80,443 127.0.0.1",
		"curl -s http://127.0.0.1:9/xsub/items",
		`curl -s -X POST -H "Content-Type: application/json" -d '{"a":1}' http://127.0.0.1:9/xsub/items`,
		"python3 -c 'print(1+1)'",
		"cat xsub-notes.txt | grep -i token",
	}
	for _, mode := range []string{"required", "off"} {
		g, _ := xsubGuard(t, mode)
		for _, tool := range xsubExecTools(t) {
			for _, cmd := range benign {
				if xsubBlocked(g, tool, xsubInput(t, tool, cmd)) {
					t.Errorf("[%s] %s: benign %q blocked", mode, tool, cmd)
				}
			}
		}
	}
}

// xsubHex is the shell_send "hex" form of s: one byte per element.
func xsubHex(s string) []string {
	out := make([]string, 0, len(s))
	for _, b := range []byte(s) {
		out = append(out, fmt.Sprintf("%02x", b))
	}
	return out
}

// shell_send's other input forms (hex bytes, paste, named keys) reach the same decoded, fail-closed matching as a
// shell command (#907's shell_send path through #904's cmdpolicy forms): the typed text is reconstructed, then
// decoded for the deny rules, and text whose quoting cannot be decoded takes the rule's own action instead of
// passing. Benign typed text still passes.
//
// Depends on: #904 (fix/842-command-deny-rules) and #907 (fix/842-intercept-coverage at f9b59e4d or later).
func TestXSubShellSendDecodedFailClosed(t *testing.T) {
	type in = map[string]any
	blocked := []struct {
		name  string
		input in
	}{
		{"hex: quote-split curl DELETE", in{"session_id": "s1", "hex": xsubHex("cu''rl -X DELETE http://127.0.0.1:9/xsub/items/1\r")}},
		{"hex: backslash in program name", in{"session_id": "s1", "hex": xsubHex(`r\m -rf /srv/xsub/data` + "\r")}},
		{"paste: quote-split rm -rf, then Enter", in{"session_id": "s1", "paste": "r''m -rf /srv/xsub/data", "keys": []string{"enter"}}},
		{"text with backspace edit", in{"session_id": "s1", "text": "rmz", "hex": xsubHex("\x7f -rf /srv/xsub/data\r")}},
		{"text split across text and hex", in{"session_id": "s1", "text": "r''", "hex": xsubHex("m -rf /srv/xsub/data\r")}},
		{"fail closed: unbalanced quote hides the program", in{"session_id": "s1", "hex": xsubHex(`r''m -rf "/srv/xsub/data` + "\r")}},
	}
	benign := []in{
		{"session_id": "s1", "hex": xsubHex("ls -la /srv/xsub/data\r")},
		{"session_id": "s1", "paste": "echo xsub", "keys": []string{"enter"}},
		{"session_id": "s1", "keys": []string{"ctrl+c"}},
	}
	for _, mode := range []string{"required", "off"} {
		g, _ := xsubGuard(t, mode)
		for _, c := range blocked {
			raw, _ := json.Marshal(c.input)
			if !xsubBlocked(g, "shell_send", raw) {
				t.Errorf("[%s] shell_send %s: %s is not blocked", mode, c.name, raw)
			}
		}
		for _, b := range benign {
			raw, _ := json.Marshal(b)
			if xsubBlocked(g, "shell_send", raw) {
				t.Errorf("[%s] shell_send benign %s blocked", mode, raw)
			}
		}
	}
}
