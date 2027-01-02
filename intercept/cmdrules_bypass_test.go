package intercept

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/cmdpolicy"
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
		cr, err := compileRule(r)
		if err != nil {
			t.Fatalf("rule %s: %v", r.Name, err)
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
	// G1 review of #904: argument values only partly visible in the text. The
	// derivable ones are decoded; the rest fail closed (see runTimeArgProbes).
	{"g1 default operand :-", "curl -X ${m:-DELETE} http://127.0.0.1/x"},
	{"g1 default operand :=", "curl -X ${m:=DELETE} http://127.0.0.1/x"},
	{"g1 default operand -", "curl -X ${m-DELETE} http://127.0.0.1/x"},
	{"g1 unset variable inside word", "curl -X DEL${e}ETE http://127.0.0.1/x"},
	{"g1 quoted unset variable", `curl -X D"$e"ELETE http://127.0.0.1/x`},
	{"g1 unset variable prefix", "curl -X ${e}DELETE http://127.0.0.1/x"},
	{"g1 echo substitution", `curl -X "$(echo DELETE)" http://127.0.0.1/x`},
	{"g1 printf substitution prefix", "curl -X $(printf DEL)ETE http://127.0.0.1/x"},
	{"g1 printf escape substitution", `curl -X $(printf '\x44ELETE') http://127.0.0.1/x`},
	{"g1 read here-string", "read m <<< DELETE; curl -X $m http://127.0.0.1/x"},
	{"g1 printf -v", "printf -v m DELETE; curl -X $m http://127.0.0.1/x"},
	{"g1 indirection", "x=m; m=DELETE; curl -X ${!x} http://127.0.0.1/x"},
	{"g1 case conversion", "m=delete; curl -X ${m^^} http://127.0.0.1/x"},
	{"g1 case conversion unknown", "curl -X ${M^^} http://127.0.0.1/x"},
	{"g1 rev substitution", "m=eteled; curl -X $(rev <<< $m) http://127.0.0.1/x"},
	{"g1 IFS split program", "IFS=,; c=curl,-X,DELETE,http://127.0.0.1/x; $c"},
	{"stale value in subshell", "m=DELETE; (m=GET); curl -X $m http://127.0.0.1/x"},
	{"stale value conditional", "m=DELETE; false && m=GET; curl -X $m http://127.0.0.1/x"},
	{"prefix assignment does not expand", "m=DELETE; m=GET curl -X $m http://127.0.0.1/x"},
	{"append assignment", "m=DEL; m+=ETE; curl -X $m http://127.0.0.1/x"},
	{"for loop value", "for m in GET DELETE; do curl -X $m http://127.0.0.1/x; done"},
	{"declare -u", "declare -u m=delete; curl -X $m http://127.0.0.1/x"},
	{"eval changes variable", "m=GET; eval 'm=DELETE'; curl -X $m http://127.0.0.1/x"},
	{"substitution output unknown", "curl -X $(cat ./method) http://127.0.0.1/x"},
	{"environment variable method", "curl -X $METHOD http://127.0.0.1/x"},
	{"shell -s reads the pipe", "echo 'rm -r -f ./d' | bash -s x"},
	{"shell -s -- reads the pipe", "echo 'rm -r -f ./d' | sh -s -- a b"},
	{"su reads the pipe", "echo 'rm -r -f ./d' | su"},
	{"su - reads the pipe", "echo 'rm -r -f ./d' | su -"},
	{"read strips backslashes", `read m <<< 'DEL\ETE'; curl -X $m http://127.0.0.1/x`},
	{"read keeps a leading empty field", "IFS=,; read a m <<< ',DELETE'; curl -X $m http://127.0.0.1/x"},
	{"octal escape in a derived program", `$(printf 'r\155') -rf ./x`},
	// With $TMPDIR unset this removes /build.log; "Delete critical system
	// directories" denies an rm of any absolute path, as it does for the literal
	// form (a G1 consequence of matching unset variables as empty).
	{"unset variable leaves an absolute path", `rm -f "$TMPDIR/build.log"`},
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
	`rm -f "./build.log"`,
	`"$HOME/.local/bin/tool" --version`,
	"sudo -u postgres psql -c 'select 1'",
	"timeout 30 make test",
	"xargs -n 1 echo < ./list.txt",
}

// taintRefused are legitimate commands the taint rule refuses: they use a value
// that is not known at decode time outside a quoted argument (cmdpolicy/taint.go).
var taintRefused = map[string]bool{
	`cd "$(git rev-parse --show-toplevel)" && make test`: true, // cd is a builtin
	`"$HOME/.local/bin/tool" --version`:                  true, // the program name
}

func TestBuiltinRulesAllowLegitimateCommands(t *testing.T) {
	i := builtinInterceptor(t)
	for _, cmd := range legitimateCommands {
		dec, ok := i.Match("Bash", bashInput(cmd))
		if want := taintRefused[cmd]; ok != want {
			t.Errorf("%q: want refused=%v, got matched=%v %q (action %s)", cmd, want, ok, dec.RuleName, dec.Action)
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

// runTimeArgProbes need the incomplete-argument policy (no concrete form carries the
// method): they are refused in both modes.
var runTimeArgProbes = []string{
	"curl -X ${M^^} http://127.0.0.1/x",
	"curl -X $(cat ./method) http://127.0.0.1/x",
	"curl -X $METHOD http://127.0.0.1/x",
	"m=GET; eval 'm=DELETE'; curl -X $m http://127.0.0.1/x",
}

func TestBuiltinRulesRefuseRunTimeArgumentsInBothModes(t *testing.T) {
	i := builtinInterceptor(t)
	for _, mode := range []IncompleteArgPolicy{FailClosedOnIncompleteArg, FailClosedWhenProgramNamed} {
		prev := IncompleteArgs
		IncompleteArgs = mode
		for _, cmd := range runTimeArgProbes {
			if dec, ok := i.Match("Bash", bashInput(cmd)); !ok || dec.Action != "deny" {
				t.Errorf("mode %d %q: want deny, got matched=%v %+v", mode+1, cmd, ok, dec)
			}
		}
		IncompleteArgs = prev
	}
}

// typicalTaskCommands are representative ARTEX task commands, many with $VAR-style
// arguments. None is denied by a built-in rule on its text alone.
var typicalTaskCommands = []string{
	"nmap -sV -p- $TARGET",
	"nmap -sC -sV -oA scans/$NAME $TARGET",
	"TARGET=10.0.0.5; nmap -p 80,443 $TARGET",
	"for h in $(cat hosts.txt); do nmap -sV $h; done",
	"nuclei -u $TARGET -t cves/ -o out.txt",
	"nuclei -l hosts.txt -severity critical,high -o nuclei.txt",
	"httpx -l subs.txt -title -status-code -o httpx.txt",
	"echo $TARGET | httpx -silent",
	"ffuf -u $URL/FUZZ -w /usr/share/wordlists/dirb/common.txt",
	`ffuf -u "https://$HOST/FUZZ" -w words.txt -mc 200`,
	"export URL=http://10.0.0.5; ffuf -u $URL/FUZZ -w w.txt",
	`sqlmap -u "$URL?id=1" --batch --level 2`,
	"sqlmap -r request.txt --batch --risk 2",
	`curl -s "$URL/api/status"`,
	`curl -sk -H "Authorization: Bearer $TOKEN" "$API/v1/users"`,
	`curl -X POST -d @body.json "$URL/api/items"`,
	"curl -s http://10.0.0.5/robots.txt",
	"python3 exploit.py --target $TARGET --port $PORT",
	`python3 -c "import sys; print(sys.argv)" $TARGET`,
	"python3 -m http.server $PORT",
	"cd $WORKDIR && ls -la",
	"mkdir -p out/$TARGET",
	"grep -i password $FILE",
	"cat results/$TARGET.txt | grep open",
	"whatweb $TARGET",
	"gobuster dir -u $URL -w words.txt",
	"subfinder -d $DOMAIN -o subs.txt",
	"dig +short $DOMAIN",
	"nc -zv $TARGET 22",
	"ssh -i key.pem user@$TARGET id",
	"hydra -L users.txt -P pass.txt $TARGET ssh",
	"wpscan --url $URL --enumerate u",
	"nikto -h $TARGET",
	`echo "$OUTPUT" > report.md`,
	"jq '.items[] | .id' $FILE",
	`for p in 80 443 8080; do curl -s -o /dev/null -w "%{http_code}\n" http://$TARGET:$p/; done`,
	"nmap -sV 10.0.0.5",
	"nuclei -u https://10.0.0.5 -o out.txt",
	"ffuf -u http://10.0.0.5/FUZZ -w words.txt",
	"python3 scan.py --target 10.0.0.5",
	"wget -q $URL/robots.txt",
	"rm -r ./out/$NAME",
	"kill $PID",
	"rm -f ./tmp/$NAME.log",
	`for u in /admin /login; do curl -s "https://10.0.0.5$u"; done`,
	`while read -r h; do curl -s "$h"; done < hosts.txt`,
	`docker run --rm -v "$PWD":/w img nmap -sV 10.0.0.5`,
	"timeout $T nmap -sV 10.0.0.5",
}

// Measures how many typical commands each incomplete-argument mode refuses. The
// numbers go to the owner's decision (#887); the test fails if a literal-only
// command is refused, or if mode 2 refuses a command whose program no built-in
// rule names for another reason than the taint rule (which refuses in any mode).
func TestIncompleteArgPolicyOverBlocking(t *testing.T) {
	i := builtinInterceptor(t)
	for _, cmd := range typicalTaskCommands {
		if ruleMatchesAny(i, cmd) {
			t.Fatalf("%q is denied on its raw text; not a measurement input", cmd)
		}
	}
	for _, mode := range []IncompleteArgPolicy{FailClosedOnIncompleteArg, FailClosedWhenProgramNamed} {
		prev := IncompleteArgs
		IncompleteArgs = mode
		var refused []string
		for _, cmd := range typicalTaskCommands {
			if _, ok := i.Match("Bash", bashInput(cmd)); ok {
				refused = append(refused, cmd)
				if !strings.Contains(cmd, "$") {
					t.Errorf("mode %d refuses literal-only %q", mode+1, cmd)
				}
			}
		}
		IncompleteArgs = prev
		t.Logf("mode %d refuses %d of %d typical task commands", mode+1, len(refused), len(typicalTaskCommands))
		for _, c := range refused {
			t.Logf("  refused: %s", c)
		}
		if mode == FailClosedWhenProgramNamed {
			for _, c := range refused {
				if errors.Is(cmdpolicy.Decode(c).Err, cmdpolicy.ErrTainted) {
					continue
				}
				if !strings.Contains(c, "curl") && !strings.Contains(c, "wget") && !strings.Contains(c, "rm ") && !strings.Contains(c, "kill") &&
					!strings.HasPrefix(c, "docker run") && !strings.HasPrefix(c, "timeout $T") { // option values tried as programs
					t.Errorf("mode 2 refuses %q, whose program no built-in rule names", c)
				}
			}
		}
	}
}

func ruleMatchesAny(i *Interceptor, cmd string) bool {
	rules, _ := i.rules()
	for _, r := range rules {
		if ruleMatches(r, "Bash", bashInput(cmd)) {
			return true
		}
	}
	return false
}

// Reports which built-in rules are anchored on a program (mode 2 refuses commands
// of those programs with incomplete arguments) and which are content-only.
func TestBuiltinRulePrograms(t *testing.T) {
	i := builtinInterceptor(t)
	rules, err := i.rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.MatchTarget != "tool_input" || r.Action == "allow" {
			continue
		}
		if len(r.programs) == 0 {
			t.Logf("content-only: %s", r.Name)
		} else {
			t.Logf("programs %v: %s", r.programs, r.Name)
		}
	}
}

// The rewrite a taint refusal asks for ("$VAR") passes the built-in rules too.
// A program that a rule restricts (rm) stays refused while the value is not
// known, quoted or not.
func TestBuiltinRulesQuotedExpansion(t *testing.T) {
	i := builtinInterceptor(t)
	for cmd, refused := range map[string]bool{
		`nmap -sV "$TARGET"`:      false,
		`mkdir -p "out/$TARGET"`:  false,
		`f=./out.txt; rm -- "$f"`: false,
		`f=./out.txt; rm -- $f`:   false,
		`nmap -sV $TARGET`:        true,
		`rm -- $f`:                true,
		`rm -- "$f"`:              true,
	} {
		dec, ok := i.Match("Bash", bashInput(cmd))
		if got := ok && dec.Action != "allow"; got != refused {
			t.Errorf("%q: refused %v, want %v (%s: %s)", cmd, got, refused, dec.RuleName, dec.Message)
		}
	}
}
