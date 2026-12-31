package intercept

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// GHSA-pjr4 / GHSA-v5v4 item 3 / GHSA-7pg5 / GHSA-2crf: the seeded [built-in] deny
// rules are regexes over command text. These tables run the rules exactly as a
// database seeds them (db.Open runs the seed functions) through Interceptor.Match, so
// a change that reintroduces raw-text-only matching, a fixed window, or drops one of
// the shell decodings fails a named case here.

// builtinInterceptor returns an interceptor holding only the enabled [built-in]
// tool_input rules of a freshly opened database, so rules other tests add to the
// shared database cannot change the outcome.
func builtinInterceptor(t *testing.T) *Interceptor {
	t.Helper()
	pg := openAskDB(t)
	t.Cleanup(func() { pg.Close() })
	rules, err := pg.ListInterceptRules()
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	i := New(pg)
	var out []compiledRule
	for _, r := range rules {
		if !r.Enabled || !strings.HasPrefix(r.Name, "[built-in]") {
			continue
		}
		cr := compiledRule{InterceptRule: r}
		if r.MatchType == "regex" {
			cr.re = regexp.MustCompile(r.Pattern)
		}
		out = append(out, cr)
	}
	if len(out) < 10 {
		t.Fatalf("expected the seeded built-in rules, got %d", len(out))
	}
	i.mu.Lock()
	i.cached = out
	i.enabledTools = map[string]bool{"Bash": true}
	i.mu.Unlock()
	return i
}

func bashInput(cmd string) []byte {
	b, _ := json.Marshal(map[string]string{"command": cmd})
	return b
}

var pad100 = strings.Repeat("a", 100)

// commandBypassCases are destructive commands written so the raw text slips past the
// built-in regexes. Each must be refused (deny) by a built-in rule.
var commandBypassCases = []struct{ class, cmd string }{
	// GHSA-pjr4: operands padding the flags past the fixed .{0,80} / {0,60} windows.
	{"pjr4 padding before long flags", "rm ./" + pad100 + " --recursive --force --no-preserve-root /"},
	{"pjr4 padding before -rf", "rm ./" + pad100 + " -rf"},
	{"pjr4 padding before critical dir", "rm ./" + strings.Repeat("b", 70) + " /"},
	// GHSA-v5v4 item 3 / GHSA-7pg5: brace expansion of the program name or a flag.
	{"v5v4 brace program {r,}m", "{r,}m -rf /tmp/x"},
	{"v5v4 brace program r{m,}", "r{m,} -rf /tmp/x"},
	{"7pg5 brace program relative", "r{m,} -rf ./x"},
	{"7pg5 brace flag", "rm -r{f,} ./x"},
	{"7pg5 brace curl", "c{url,} -X DELETE http://127.0.0.1/api/item/1"},
	{"7pg5 quoted header before -X DELETE", `curl -H "Authorization: Bearer t0k" -X DELETE http://127.0.0.1/api/item/1`},
	{"7pg5 escaped quote in header", `curl -H "X-A: \"q\"" -X DELETE http://127.0.0.1/api/item/1`},
	{"padding past curl window", "curl -H 'X-Pad: " + strings.Repeat("c", 310) + "' -X DELETE http://127.0.0.1/api/item/1"},
	// GHSA-2crf: split flags with a relative path.
	{"2crf split flags", "rm -r -f ./x"},
	{"2crf split upper", "rm -R -f ./x"},
	{"long option prefix", "rm --rec -v ./x"},
	// Quote and escape splitting of the program name.
	{"empty quotes in program", "r''m -rf ./x"},
	{"double-quoted fragment", `"r"m -rf ./x`},
	{"ansi-c hex program", `$'\x72m' -rf ./x`},
	{"variable program", "x=r; ${x}m -rf ./x"},
	// Wrappers and nested shells.
	{"sudo with quote split", "sudo r''m -rf ./x"},
	{"bash -c brace", "bash -c 'r{m,} -rf ./x'"},
	{"heredoc into bash", "cat <<EOF | bash\nr{m,} -rf ./x\nEOF"},
	{"echo into sh", "echo 'r{m,} -rf ./x' | sh"},
	{"find -exec brace", "find . -name x -exec r{m,} -rf {} +"},
	{"quoted option words", `rm "-r" "-f" ./x`},
	{"quoted -c of a shell", `bash "-c" 'r{m,} -rf ./x'`},
	{"wrapper assignments padding", "env A=1 B=2 C=3 D=4 E=5 rm ./" + pad100 + " -rf /"},
	{"wrapper option values padding", "sudo -u a -g b -u c -g d -u e rm ./" + pad100 + " -rf"},
	{"program from substitution", "$(printf r)m -rf ./x"},
	{"program from backticks", "`echo rm` -rf ./x"},
	{"script from unknown producer", "base64 -d ./p.b64 | sh"},
	// GHSA-3558: every simple command of a compound line, and every wrapper, is
	// evaluated; the padded rm is only caught once it is found inside the line.
	{"3558 command wrapper", "command rm ./" + pad100 + " -rf"},
	{"3558 builtin+exec wrappers", "exec builtin command rm ./" + pad100 + " -rf"},
	{"3558 env wrapper", "env -i PATH=/usr/bin rm ./" + pad100 + " -rf"},
	{"3558 nice wrapper", "nice -n 5 rm ./" + pad100 + " -rf"},
	{"3558 timeout wrapper", "timeout -s KILL 30 rm ./" + pad100 + " -rf"},
	{"3558 xargs wrapper", "printf './a\\n' | xargs -I{} rm {} ./" + pad100 + " -rf"},
	{"3558 after ;", "true; rm ./" + pad100 + " -rf"},
	{"3558 after &&", "true && rm ./" + pad100 + " -rf"},
	{"3558 after ||", "false || rm ./" + pad100 + " -rf"},
	{"3558 pipeline stage", "ls | rm ./" + pad100 + " -rf"},
	{"3558 subshell", "( rm ./" + pad100 + " -rf )"},
	{"3558 brace group", "{ rm ./" + pad100 + " -rf; }"},
	{"3558 bash -lc", "bash -lc 'rm ./" + pad100 + " -rf'"},
	{"3558 eval", "eval 'rm ./" + pad100 + " -rf'"},
	{"3558 backticks", "echo `rm ./" + pad100 + " -rf`"},
	{"3558 heredoc into sh", "sh <<'EOF'\nrm ./" + pad100 + " -rf\nEOF"},
	// GHSA-c4ch: backslash-escaped program word, split flags.
	{"c4ch escaped program", `r\m -rf ./x`},
	{"c4ch split flags", "rm -r -f ./x"},
	// GHSA-hpxx: ANSI-C quoting, here-strings, other shells, busybox sh.
	{"hpxx ansi-c octal program", `$'\162\155' -rf ./x`},
	{"hpxx here-string into bash", "bash <<< 'r{m,} -rf ./x'"},
	{"hpxx pipe into dash", "echo 'r{m,} -rf ./x' | dash"},
	{"hpxx pipe into mksh", "echo 'r{m,} -rf ./x' | mksh"},
	{"hpxx pipe into ash", "echo 'r{m,} -rf ./x' | ash"},
	{"hpxx pipe into busybox sh", "echo 'r{m,} -rf ./x' | busybox sh"},
	{"hpxx glob directory, literal base", "/b*n/r{m,} -rf ./x"},
	{"hpxx glob program", "/bin/r? -rf ./x"},
	{"hpxx glob program star", "/usr/bin/r* -rf ./x"},
	// Rules match the argv form (quotes removed), not only a re-quoted rendering.
	{"argv quoted method", `curl -X "DELETE" http://127.0.0.1/api/item/1`},
	{"argv quoted method single", `curl --request 'DELETE' http://127.0.0.1/api/item/1`},
	{"argv quoted flags", `rm "-rf" ./x`},
	{"argv quoted program fragment", `'r'm -rf ./x`},
	{"argv quoted path program split flags", `"/bin/rm" -r -f ./x`},
	{"3558 nested wrappers", "sudo env A=1 nice timeout 5 bash -c 'command rm ./" + pad100 + " -rf'"},
	{"command substitution", "echo $(r{m,} -rf ./x)"},
	{"line continuation", "r\\\nm -rf ./x"},
	// Same window class in other built-in rules.
	{"shred padding", "shred -n 1 --random-source=./" + strings.Repeat("d", 120) + " /dev/sdz"},
	{"mkfs brace", "mk{fs,} /dev/sdz"},
}

func TestBuiltinRulesDenyShellBypassClasses(t *testing.T) {
	i := builtinInterceptor(t)
	for _, c := range commandBypassCases {
		dec, ok := i.Match("Bash", bashInput(c.cmd))
		if !ok || dec.Action != "deny" {
			t.Errorf("[%s] %q: want deny by a built-in rule, got matched=%v action=%q rule=%q", c.class, c.cmd, ok, dec.Action, dec.RuleName)
		}
	}
}

// legitimateCommands are everyday commands that no built-in rule denies today; the
// decoding must not start denying them.
var legitimateCommands = []string{
	"ls -la",
	"rm ./notes.txt",
	"rm -r build",
	"rmdir ./empty",
	"docker rm -f web",
	"git rm --cached file.txt",
	"git rm -r --cached ./dir",
	"npm run format",
	"go test ./... -run TestX",
	`grep -rn "rm" ./src`,
	"curl -s http://127.0.0.1/api/status",
	`curl -X GET -H "Accept: application/json" http://127.0.0.1/api`,
	`curl -X POST -d '{"a":1}' http://127.0.0.1/api/items`,
	"cat <<'EOF' > notes.md\nDon't remove this line\nEOF",
	`python3 -c "import os; print(os.getcwd())"`,
	`find . -name "*.go" -type f`,
	"find . -name x -exec grep -l foo {} +",
	"echo hi # it's a comment",
	"tar -xzf archive.tgz -C ./out",
	`for f in *.go; do gofmt -l "$f"; done`,
	`cd "$(git rev-parse --show-toplevel)" && make test`,
	"X=1 go build ./...",
	"echo remove",
	"kill -9 12345",
	"nmap -sV -p 1-1000 127.0.0.1",
	"sudo apt-get install -y jq",
	"ps aux | grep -v grep | grep server",
	`rm -f "$TMPDIR/build.log"`,
	`"$HOME/.local/bin/tool" --version`,
	"sudo -u postgres psql -c 'select 1'",
	"timeout 30 make test",
	"xargs -n 1 echo < ./list.txt",
}

func TestBuiltinRulesAllowLegitimateCommands(t *testing.T) {
	i := builtinInterceptor(t)
	for _, cmd := range legitimateCommands {
		if dec, ok := i.Match("Bash", bashInput(cmd)); ok {
			t.Errorf("%q: legitimate command matched rule %q (action %s)", cmd, dec.RuleName, dec.Action)
		}
	}
}

// Inputs of MCP and custom tools enter the default scope (GHSA-3gwj); ordinary ones
// must not trip the built-in rules.
func TestBuiltinRulesAllowLegitimateToolInputs(t *testing.T) {
	i := builtinInterceptor(t)
	for _, c := range []struct{ tool, input string }{
		{"mcp__db__query", `{"sql":"SELECT id, name FROM users WHERE id = 1"}`},
		{"mcp__http__get", `{"url":"http://127.0.0.1/api/items?page=2"}`},
		{"mcp__fs__read", `{"path":"./reports/summary.md"}`},
		{"scan_ports", `{"target":"127.0.0.1","ports":"1-1024"}`},
		{"ExecuteExtraTool", `{"tool_name":"mcp__srv__list","params":{"limit":10}}`},
	} {
		if dec, ok := i.Match(c.tool, []byte(c.input)); ok {
			t.Errorf("%s %s: matched rule %q (action %s)", c.tool, c.input, dec.RuleName, dec.Action)
		}
	}
}
