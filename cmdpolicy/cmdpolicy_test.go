package cmdpolicy

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func mustForms(t *testing.T, cmd string) []string {
	t.Helper()
	f, err := Forms(cmd)
	// The taint rule may refuse a command whose forms are still derived in full.
	if err != nil && !errors.Is(err, ErrTainted) {
		t.Fatalf("Forms(%q): unexpected error %v", cmd, err)
	}
	return f
}

func TestFormsDecodeShellConstructs(t *testing.T) {
	cases := []struct {
		cmd  string
		want string // a form that must be present
	}{
		{"{r,}m -rf ./x", "rm m -rf ./x"},
		{"r{m,} -rf ./x", "rm -rf ./x"},
		{"rm -r{f,} ./x", "rm -rfr ./x"},
		{"echo {a..c}", "echo a b c"},
		{"echo {1..5..2}", "echo 1 3 5"},
		{"echo {e..a..2}", "echo e c a"},
		{"echo {-2..2}", "echo -2 -1 0 1 2"},
		{"echo {a..1}", "echo {a..1}"},
		{"r''m -rf ./x", "rm -rf ./x"},
		{`"r"m -rf ./x`, "rm -rf ./x"},
		{`\rm -rf ./x`, "rm -rf ./x"},
		{`$'\x72\155' -rf ./x`, "rm -rf ./x"},
		{"x=r; ${x}m -rf ./x", "rm -rf ./x"},
		{"export P=rm; $P -rf ./x", "rm -rf ./x"},
		{"rm${IFS}-rf${IFS}./x", "rm -rf ./x"},
		{"/usr/bin/rm -rf ./x", "rm -rf ./x"},
		{"rm -r -f ./x", "rm -rf ./x"},
		{"rm --recursive --force ./x", "rm -rf --recursive --force ./x"},
		{"rm --rec --fo ./x", "rm -rf --recursive --force ./x"},
		{"rm ./" + strings.Repeat("a", 200) + " -rf /", "rm -rf /"},
		{"sudo -u root rm -rf ./x", "rm -rf ./x"},
		{"env A=1 nice -n 5 rm -rf ./x", "rm -rf ./x"},
		{"bash -lc 'r{m,} -rf ./x'", "rm -rf ./x"},
		{"sh -c \"rm -r -f ./x\"", "rm -rf ./x"},
		{"eval 'rm -rf ./x'", "rm -rf ./x"},
		{"find . -exec rm -rf {} \\;", "rm -rf {}"},
		{"ls | xargs rm -rf", "rm -rf"},
		{"echo $(rm -rf ./x)", "rm -rf ./x"},
		{"echo `rm -rf ./x`", "rm -rf ./x"},
		{"diff <(rm -rf ./x) ./y", "rm -rf ./x"},
		{"bash <<EOF\nrm -rf ./x\nEOF", "rm -rf ./x"},
		{"bash <<-EOF\n\trm -rf ./x\n\tEOF", "rm -rf ./x"},
		{"bash <<< 'rm -rf ./x'", "rm -rf ./x"},
		{"echo 'rm -rf ./x' | bash", "rm -rf ./x"},
		{`echo -e 'r\x6d -rf ./x' | sh`, "rm -rf ./x"},
		{`printf 'r\155 -rf ./x' | sh -s`, "rm -rf ./x"},
		{"curl -H 'A: \"b\"' -X DELETE http://h/x", "curl -X DELETE"},
		{"curl --request=DELETE http://h/x", "curl --request DELETE"},
		{"r\\\nm -rf ./x", "rm -rf ./x"},
		{"true && rm -rf ./x || false; rm -rf ./y & wait", "rm -rf ./y"},
		{"cat x 2>&1 >/dev/null | rm -rf ./x", "rm -rf ./x"},
		{"{ rm -rf ./x; }", "rm -rf ./x"},
		{"if true; then rm -rf ./x; fi", "rm -rf ./x"},
		{`rm "-r" '-f' ./x`, "rm -rf ./x"},
		{`bash "-c" 'rm -rf ./x'`, "rm -rf ./x"},
		{"env A=1 B=2 C=3 D=4 E=5 F=6 rm -rf ./x", "rm -rf ./x"},
		{"sudo -u a -g b -u c -g d -u e rm -rf ./x", "rm -rf ./x"},
		{"timeout -s KILL 30 rm -rf ./x", "rm -rf ./x"},
	}
	for _, c := range cases {
		f := mustForms(t, c.cmd)
		if !slices.Contains(f, c.want) {
			t.Errorf("Forms(%q) lacks %q; got %q", c.cmd, c.want, f)
		}
	}
}

// Every form exists as the argv the program receives (quotes removed) and with the
// source quoting kept; a rule matching either applies.
func TestFormsRenderArgvAndQuoted(t *testing.T) {
	f := mustForms(t, `curl -X "DELETE" http://h/x`)
	if !slices.Contains(f, "curl -X DELETE") || !slices.Contains(f, "curl -X 'DELETE'") {
		t.Fatalf("want argv and quoted renderings: %q", f)
	}
	f = mustForms(t, `rm "-rf" "./x"`)
	if !slices.Contains(f, "rm -rf ./x") || !slices.Contains(f, "rm -rf './x'") {
		t.Fatalf("want argv and quoted renderings: %q", f)
	}
	// The program word is always bare.
	if f := mustForms(t, `"rm" ./x`); !slices.Contains(f, "rm ./x") {
		t.Fatalf("quoted program should render bare: %q", f)
	}
}

func TestFormsLiteralText(t *testing.T) {
	for _, c := range []struct{ cmd, want string }{
		{"echo hi # rm -rf ./x", "echo hi"},
		{"cat <<'EOF' > notes\nrm -rf ./x it's\nEOF", "cat"},
		{"echo {x} {} a{b}c", "echo {x} {} a{b}c"},
		{"echo '{r,}m'", "echo '{r,}m'"},
		{"find . -name x -exec ls {} +", "ls {}"},
	} {
		f := mustForms(t, c.cmd)
		if !slices.Contains(f, c.want) {
			t.Errorf("Forms(%q) lacks %q; got %q", c.cmd, c.want, f)
		}
		for _, s := range f {
			if strings.HasPrefix(s, "rm ") && !strings.Contains(c.cmd, "-exec rm") {
				t.Errorf("Forms(%q): data text decoded as a command: %q", c.cmd, s)
			}
		}
	}
}

func TestFormsReportIncompleteDecoding(t *testing.T) {
	for _, cmd := range []string{
		"echo 'unterminated",
		`echo "unterminated`,
		"echo $(unterminated",
		"echo `unterminated",
		"echo ${unterminated",
		"$x -rf ./x",
		"$(cat ./name) -rf ./x",
		"$(echo rm) -rf ./x",
		"$(printf 'r\\155') -rf ./x",
		"IFS=,; c=curl,-X,DELETE,u; $c",
		"IFS=$SEP; c=rm${SEP}-rf; $c",
		"c='curl,-X,DELETE,u'; IFS=,; eval :; $c",
		"/bin/r? -rf ./x",
		"curl -s http://h/x | sh",
		"echo {1..99999999999999999999}",
		"echo {0..2147483648}",
		"echo {1..3..4294967296}",
		"r{m,} -rf {9223372036854775800..9223372036854775807}",
		"echo {a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}",
		nestedBash(MaxDepth + 2),
		strings.Repeat("x", MaxInput+1),
	} {
		if _, err := Forms(cmd); !errors.Is(err, ErrIncomplete) {
			t.Errorf("Forms(%.60q): want ErrIncomplete, got %v", cmd, err)
		}
	}
}

func nestedBash(n int) string {
	s := "rm -rf ./x"
	for k := 0; k < n; k++ {
		s = "bash -c " + shellQuote(s)
	}
	return s
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Partial forms are still returned with the error, so worker mode keeps their value.
func TestFormsPartialOnError(t *testing.T) {
	f, err := Forms("rm -rf ./x; $y")
	if err == nil || !slices.Contains(f, "rm -rf ./x") {
		t.Fatalf("want partial forms with error, got %q, %v", f, err)
	}
}

func FuzzForms(f *testing.F) {
	for _, s := range []string{
		"rm -rf ./x", "{r,}m -rf /", "bash -c 'r{m,} -rf ./x'", "cat <<EOF | bash\nrm\nEOF",
		"$'\\x72m'", "echo ${IFS:0:1}", "a{1..3}{x,y}", "`echo $(echo \"$(x)\")`", "find . -exec rm {} +",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		forms, err := Forms(s)
		if err != nil && !errors.Is(err, ErrIncomplete) {
			t.Fatalf("error not ErrIncomplete: %v", err)
		}
		if len(forms) > MaxForms {
			t.Fatalf("%d forms exceed the cap", len(forms))
		}
	})
}

// Values derivable from the command text become concrete forms; the rest of an
// argument only known at run time appears in the wildcard forms, marked by Wild.
func TestDecodeDerivedAndWildValues(t *testing.T) {
	W := string(Wild)
	cases := []struct {
		cmd      string
		concrete string // a form that must be present
		wild     string // a wildcard form that must be present; "" = none at all
		// Derived values (anything but a literal assignment) are concrete forms and
		// also leave a run-time alternative: the derivation may differ from bash.
	}{
		{"curl -X ${m:-DELETE} u", "curl -X DELETE u", "curl -X " + W + " u"},
		{"curl -X DEL${e}ETE u", "curl -X DELETE u", "curl -X DEL" + W + "ETE u"},
		{"curl -X $(echo DELETE) u", "curl -X DELETE u", "curl -X " + W + " u"},
		{"curl -X $(printf '\\x44EL')ETE u", "curl -X DELETE u", "curl -X " + W + "ETE u"},
		{"read m <<< DELETE; curl -X $m u", "curl -X DELETE u", "curl -X " + W + " u"},
		{"printf -v m DELETE; curl -X $m u", "curl -X DELETE u", "curl -X " + W + " u"},
		{"x=m; m=DELETE; curl -X ${!x} u", "curl -X DELETE u", "curl -X " + W + " u"},
		{"m=delete; curl -X ${m^^} u", "curl -X DELETE u", "curl -X " + W + " u"},
		{"m=eteled; curl -X $(rev <<< $m) u", "curl -X delete u", "curl -X " + W + " u"},
		{"m=DELETE; (m=GET); curl -X $m u", "curl -X DELETE u", ""},
		{"m=DELETE; false && m=GET; curl -X $m u", "curl -X DELETE u", ""},
		{"m=DELETE; m=GET curl -X $m u", "curl -X DELETE u", ""},
		{"m=DEL; m+=ETE; curl -X $m u", "curl -X DELETE u", "curl -X " + W + " u"},
		{"for m in GET DELETE; do curl -X $m u; done", "curl -X DELETE u", ""},
		{"true && for m in GET DELETE; do curl -X $m u; done", "curl -X DELETE u", "curl -X " + W + " u"},
		{"declare -u m=delete; curl -X $m u", "curl -X DELETE u", "curl -X " + W + " u"},
		{"m=GET; eval 'm=DELETE'; curl -X $m u", "curl -X GET u", "curl -X " + W + " u"},
		{"nmap -sV $TARGET", "nmap -sV ", "nmap -sV " + W},
		{"T=10.0.0.1; nmap -sV $T", "nmap -sV 10.0.0.1", ""},
		{"c='curl -X DELETE u'; IFS=,; unset IFS; $c", "curl -X DELETE u", ""},
	}
	for _, c := range cases {
		d := Decode(c.cmd)
		if d.Err != nil && !errors.Is(d.Err, ErrTainted) {
			t.Errorf("%q: unexpected error %v", c.cmd, d.Err)
			continue
		}
		if !slices.Contains(d.Forms, c.concrete) {
			t.Errorf("%q: missing concrete form %q in %q", c.cmd, c.concrete, d.Forms)
		}
		if c.wild == "" && len(d.Wild) > 0 {
			t.Errorf("%q: want no wildcard forms, got %q", c.cmd, d.Wild)
		}
		if c.wild != "" && !slices.Contains(d.Wild, c.wild) {
			t.Errorf("%q: missing wildcard form %q in %q", c.cmd, c.wild, d.Wild)
		}
	}
}

// Constructs the independent review of #904 found decoded wrongly.
func TestDecodeReviewConstructs(t *testing.T) {
	clean := []string{ // decode without error and without run-time parts
		"echo $((1+2))",
		"echo $(( (1+2)*3 ))",
		"[ -f out.txt ] && cat out.txt",
		"[[ -d /tmp/scan ]] || mkdir -p /tmp/scan",
		"x=$(id); echo \"$x\"",
		"A=\"1\" ls",
		"time -p nmap -sV 10.0.0.5",
		"cat <<'EOF'\n$(not run)\nEOF",
	}
	for _, cmd := range clean {
		if d := Decode(cmd); d.Err != nil && !errors.Is(d.Err, ErrTainted) {
			t.Errorf("%q: unexpected error %v", cmd, d.Err)
		}
	}
	reaches := map[string]string{ // the command the decoded forms must contain
		`A="1" rm -r -f ./d`:                          "rm -rf ./d",
		`LANG='C' bash -c 'rm -r -f ./d'`:             "rm -rf ./d",
		`x="-r -f"; rm $x ./d`:                        "rm -rf ./d",
		`function f { rm -r -f ./d; }`:                "rm -rf ./d",
		"shopt -s expand_aliases\nalias x='rm -r -f'": "rm -rf",
		`bash -o pipefail -c 'rm -r -f ./d'`:          "rm -rf ./d",
		`bash -O extglob -c 'rm -r -f ./d'`:           "rm -rf ./d",
		`bash --rcfile /dev/null -c 'rm -r -f ./d'`:   "rm -rf ./d",
		`bash -c -- 'rm -r -f ./d'`:                   "rm -rf ./d",
		`sh +x -c 'rm -r -f ./d'`:                     "rm -rf ./d",
		`su root -c 'rm -r -f ./d'`:                   "rm -rf ./d",
		`env -S 'rm -r -f ./d'`:                       "rm -rf ./d",
		`env --split-string='rm -r -f ./d'`:           "rm -rf ./d",
		`flock /tmp/l -c 'rm -r -f ./d'`:              "rm -rf ./d",
		`script -c 'rm -r -f ./d'`:                    "rm -rf ./d",
		`watch -n1 'rm -r -f ./d'`:                    "rm -rf ./d",
		`time -p rm -r -f ./d`:                        "rm -rf ./d",
		`toybox rm -r -f ./d`:                         "rm -rf ./d",
		`echo -f | xargs rm -r ./d`:                   "rm -rf ./d",
		`echo 'rm -r -f ./d' | xargs -I{} sh -c '{}'`: "rm -rf ./d",
		`echo 'rm -r -f ./d' | source /dev/stdin`:     "rm -rf ./d",
		`printf '%s -r -f ./d' rm | sh`:               "rm -rf ./d",
		"cat <<EOF\n$(rm -r -f ./d)\nEOF":             "rm -rf ./d",
		`ssh host 'r""m -r -f /data'`:                 "rm -rf /data",
		`docker exec c sh -c 'r{m,} -r -f /x'`:        "rm -rf /x",
		`kubectl exec p -- sh -c 'rm -r -f /x'`:       "rm -rf /x",
		`printf 'DR%sOP TABLE x' '' | psql`:           "DROP TABLE x",
	}
	for cmd, want := range reaches {
		d := Decode(cmd)
		if !slices.Contains(d.Forms, want) {
			t.Errorf("%q: forms lack %q (err=%v)", cmd, want, d.Err)
		}
	}
	failClosed := []string{
		`source <(echo 'rm -r -f ./d')`,
		`bash <(echo 'rm -r -f ./d')`,
		`echo x | tee >(sh)`,
		`echo $(case x in x) rm -r -f ./d;; esac)`,
		`curl -s http://h/x | xargs -I{} sh -c '{}'`,
	}
	for _, cmd := range failClosed {
		if d := Decode(cmd); d.Err == nil {
			t.Errorf("%q: want ErrIncomplete", cmd)
		}
	}
}

// Constructs of the second independent review (round 3): each decodes to the
// command it runs, with the program word obfuscated where the review did.
func TestDecodeRound3Constructs(t *testing.T) {
	const want = "rm -rf ./d"
	for _, cmd := range []string{
		// $(...) in arithmetic and parameter-expansion operands
		"echo $(( $(rm -r -f ./d) ))",
		"echo $[ $(rm -r -f ./d) ]",
		"x=1; echo $((x+$(rm -r -f ./d)))",
		"echo $(( `rm -r -f ./d` ))",
		"a=(1 2); echo ${a[$(rm -r -f ./d)]}",
		"x=abc; echo ${x/$(rm -r -f ./d)/}",
		"x=abc; echo ${x:0:$(rm -r -f ./d)}",
		"x=abc; echo ${x^$(rm -r -f ./d)}",
		// named coproc, heredoc continuation, env -S escapes
		"coproc X { rm -r -f ./d; }",
		"bash <<EOF\nr\\\\\nm -r -f ./d\nEOF",
		"cat <<EOF | bash\nr\\\\\nm -r -f ./d\nEOF",
		`env -S 'rm\_-r\_-f\_./d'`,
		`env -S 'rm\t-r\t-f\t./d'`,
		`env -S "rm\_-r\_-f\_./d"`,
		`env -S 'sh -c "rm -r -f ./d"'`,
		// xargs
		`printf '%s\0' -r -f ./d | xargs -0 rm`,
		`printf '%b' '-r\0-f\0./d\0' | xargs -0 rm`,
		`echo -ne '-r\0-f\0./d' | xargs -0 rm`,
		`echo ./d | xargs -e rm -r -f`,
		`echo ./d | xargs -l rm -r -f`,
		`echo ./d | xargs --max-lines rm -r -f`,
		`echo ./d | xargs --replace rm -r -f {}`,
		`printf './d\0' | xargs -0r rm -r -f`,
		// remote and container wrappers, runners
		`ssh host -t 'r""m -r -f ./d'`,
		`ssh host -- 'r""m -r -f ./d'`,
		`ssh host -l root "r""m -r -f ./d"`,
		`ssh -p 22 host -o BatchMode=yes 'r""m -r -f ./d'`,
		`mosh host -- "r""m -r -f ./d"`,
		`rsh host "r""m -r -f ./d"`,
		`docker container exec c sh -c 'r""m -r -f ./d'`,
		`docker compose exec svc sh -c 'r""m -r -f ./d'`,
		`docker compose -f c.yml exec svc sh -c 'r""m -r -f ./d'`,
		`docker-compose exec svc sh -c 'r""m -r -f ./d'`,
		`docker -H tcp://h:2375 exec c sh -c 'r""m -r -f ./d'`,
		`docker --context x exec c sh -c 'r""m -r -f ./d'`,
		`kubectl -n ns exec p -- sh -c 'r""m -r -f ./d'`,
		`kubectl --kubeconfig k.yml -n ns exec p -- sh -c 'r""m -r -f ./d'`,
		`kubectl debug p -it --image=busybox -- sh -c 'r""m -r -f ./d'`,
		`oc rsh p sh -c 'r""m -r -f ./d'`,
		`lxc exec c -- sh -c 'r""m -r -f ./d'`,
		`sudo -i 'r""m -r -f ./d'`,
		`sudo -s 'r""m -r -f ./d'`,
		`sudo -u root -i 'r""m -r -f ./d'`,
		`runuser -l root -c 'r""m -r -f ./d'`,
		`runuser root -c 'r""m -r -f ./d'`,
		`sg root -c 'r""m -r -f ./d'`,
	} {
		f, err := Forms(cmd)
		if err != nil && !errors.Is(err, ErrTainted) {
			t.Errorf("Forms(%q): %v", cmd, err)
			continue
		}
		if !slices.Contains(f, want) {
			t.Errorf("Forms(%q): no %q in %q", cmd, want, f)
		}
	}
	// Spellings that are not the class above decode to what they are.
	for cmd, notWant := range map[string]string{
		"ssh host 'ls -la'":                     "rm -rf",
		"docker compose -f c.yml exec svc ls":   "rm -rf",
		"echo rm -r -f ./d | xargs -e echo":     "rm -rf ./d",
		"sudo -i 'ls -la'":                      "rm -rf",
		"echo 'r\\\\' | cat":                    "rm -rf",
		"bash <<'EOF'\nr\\\\\nm -r -f ./d\nEOF": "rm -rf ./d", // a quoted heredoc keeps both backslashes: no continuation
	} {
		if f, _ := Forms(cmd); slices.Contains(f, notWant) {
			t.Errorf("Forms(%q) holds %q: %q", cmd, notWant, f)
		}
	}
}

// A refusal of the taint rule tells the caller how to rewrite the command, and the
// rewrite it suggests is accepted.
func TestTaintRefusalSaysHowToFix(t *testing.T) {
	for _, c := range []struct{ refused, hint, fixed string }{
		{`nmap -sV $TARGET`, `quote it as "$VAR"`, `nmap -sV "$TARGET"`},
		{`ls $(pwd)`, `quote it as "$VAR"`, `ls "$(pwd)"`},
		{`rm -- $f`, `quote it as "$VAR"`, `rm -- "$f"`},
		{`rm -- ${f}`, `quote it as "$VAR"`, `rm -- "${f}"`},
		{`echo $TARGET`, `quote it as "$VAR"`, `echo "$TARGET"`},
		{`printf '%s\n' $TARGET`, `quote it as "$VAR"`, `printf '%s\n' "$TARGET"`},
		{`for h in $HOSTS; do ping "$h"; done`, `done < file`, `while read -r h; do ping "$h"; done < hosts.txt`},
		{`for h in $(cat hosts.txt); do ping "$h"; done`, `done < file`, `for h in a b; do ping "$h"; done`},
		{`read -r a <<< $TARGET`, `quote it as <<< "$VAR"`, `read -r a <<< "$TARGET"`},
		{`cd "$WORKDIR"`, `quoted argument ("$VAR") of an external command`, `ls "$WORKDIR"`},
		{`"$HOME/bin/tool" -h`, `write the program name literally`, `tool -h "$HOME"`},
		{`PATH="$PATH:/opt" tool`, `use a variable name of your own`, `DIRS="$PATH:/opt" tool`},
		{`export PATH="$PATH:/opt"`, `use a variable name of your own`, `export DIRS="$PATH:/opt"`},
		{`ls "${DIR:-/tmp}"`, `without an operator`, `ls "$DIR"`},
		{`echo hi > "$OUT"`, `file name literally`, `echo hi > out.txt`},
	} {
		d := Decode(c.refused)
		if !errors.Is(d.Err, ErrTainted) || !strings.Contains(d.Err.Error(), c.hint) {
			t.Errorf("Decode(%q): err %v, want a taint refusal that says %q", c.refused, d.Err, c.hint)
		}
		if d := Decode(c.fixed); d.Err != nil {
			t.Errorf("Decode(%q), the suggested rewrite: %v", c.fixed, d.Err)
		}
	}
}

// An expansion of a value the decoder knows is accepted with or without quotes.
func TestTaintKnownValueAccepted(t *testing.T) {
	for _, cmd := range []string{
		`f=./out.txt; rm -- $f`,
		`f=./out.txt; rm -- "$f"`,
		`f=./out.txt; rm -- "${f}"`,
	} {
		if d := Decode(cmd); d.Err != nil {
			t.Errorf("Decode(%q): %v", cmd, d.Err)
		}
	}
}

// The renderer and the taint rules walk the same prefixes: the command behind each
// one the fuzzer uses is found.
func TestCommandBehindPrefixes(t *testing.T) {
	for _, prefix := range diffPrefixes {
		cmd := prefix + "rm -rf ./d"
		forms, _ := Forms(cmd)
		if !slices.ContainsFunc(forms, func(f string) bool { return strings.HasPrefix(f, "rm -rf ./d") }) {
			t.Errorf("%q: no form starts with the command: %q", cmd, forms)
		}
	}
}
