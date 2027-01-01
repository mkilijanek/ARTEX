package cmdpolicy

import (
	"math/rand"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The generator of the differential fuzz (testdata/difffuzz/run.sh): it places a
// value holding a command substitution into grammar positions, decodes each
// command and writes it with the verdict; run.sh then runs them in bash, inside a
// container without network, and checks that no command the decoder allowed ran
// the substitution. Payloads are never run by this test.

// diffPayloads delete the marker directory ./d when bash evaluates them.
var diffPayloads = []string{`a[$(r""m -r -f ./d)]`, "a[`r\"\"m -r -f ./d`]", `$(r""m -r -f ./d)`}

// diffSources give x the payload ¤ (and $PAYLOAD and p.txt hold it in run.sh).
var diffSources = []string{
	`x='¤'`, `x=$PAYLOAD`, `x="$PAYLOAD"`, `x=$(cat p.txt)`, `read -r x < p.txt`, `read -r x <<< '¤'`,
	`mapfile -t x < p.txt`, `printf -v x %s '¤'`, `for x in '¤'; do :; done`, `set -- '¤'; x=$1`,
	`y='¤'; x=y`, `y='¤'; x=$y`, `a=('¤'); x=${a[0]}`, `: '¤'; x=$_`, `export x='¤'`,
	`a=('¤')`, `x=safe; x+='¤'`, `x=1; true && x='¤'`, `declare x='¤'`, `cat p.txt > f; x=$(< f)`,
	`IFS= read -r x <<'E'
¤
E`, `:`, `set -- '¤'`, `w='¤'; x=w; x=$x`, `x='¤'; x=x`, `x='¤'; y=x`,
}

// diffRefs expand or name x.
var diffRefs = []string{
	`"$x"`, `$x`, `"${x}"`, `${x}`, `x`, `y`, `"$PAYLOAD"`, `$PAYLOAD`, `"$1"`, `$1`, `"$@"`,
	`"${x:-d}"`, `${!x}`, `${#x}`, `"${x[@]}"`, `"${x#a}"`, `"a$x"`, `"$(cat p.txt)"`, `$(cat p.txt)`,
	`"${a[0]}"`, `"$y"`, `'¤'`, `"pre-$x/post"`, `$x$x`,
}

// diffPositions place a reference at §.
var diffPositions = []string{
	`echo §`, `printf %s §`, `printf §`, `printf -v § %s 1`, `printf -v z %d §`, `ls §`, `cat -- §`,
	`test -v §`, `[ -v § ]`, `[ § -eq 1 ]`, `[[ § -eq 1 ]]`, `[[ -v § ]]`, `[[ § == a ]]`, `[[ -n § ]]`,
	`[[ a == b || -v § ]]`, `[[ a && § -eq 1 ]]`, `: $((§))`, `: $((§+1))`, `((§))`, `let §`,
	`let z=§`, `: ${z:§}`, `: ${z[§]}`, `z[§]=1`, `a=([§]=1)`, `a=(§)`, `declare -i z; z=§`,
	`declare -ia z; z=(§)`, `z=§; : $((z))`, `z=§; echo "$z"`, `z=§; printf -v "$z" %s 1`,
	`z=§; [[ "$z" -eq 1 ]]`, `z=§; test -v "$z"`, `read § <<< 1`, `unset §`, `export z=§`, `export §`,
	`eval §`, `eval echo §`, `trap § EXIT`, `cd §`, `for f in §; do : $((f)); done`,
	`for f in §; do echo "$f"; done`, `read -r z <<< §; : $((z))`, `read -r z <<< §; echo "$z"`,
	`echo ${z:-§}`, `: "${z:=§}"; : $((z))`, "cat <<E\n§\nE", `cat <<< §`, `: > §`, `echo 1 >> §`,
	`case § in *) ;; esac`, `mapfile -C § -c 1 z <<< 1`, `compgen -W §`, `declare z=§`,
	`declare -a z=§`, `f(){ local z=§; : $((z)); }; f`, `f(){ : $(($1)); }; f §`,
	`f(){ echo "$1"; }; f §`, `f(){ printf -v "$1" %s 1; }; f §`, `OPTIND=§`, `SRANDOM=§`, `RANDOM=§`,
	`PS4=§; set -x; :`, `z=§; BASH_ENV="$z" bash -c :`, `getopts a §`, `wait -p §`, `history -p §`,
	`shift §`, `§`, `command test -v §`, `builtin printf -v § %s 1`, `command echo §`,
	`echo § | xargs -I{} echo {}`, `bash -c 'echo "$x"'`, `bash -c ': $((x))'`,
	`env x=§ bash -c ': $((x))'`, `printf '%s\n' § | while read -r l; do : $((l)); done`,
	`z=§; declare -n n=z; : $((n))`, `declare -n n=z; z=§; : $((n))`, `z=§; : $((q=z))`,
	`z=§; w=z; : $((w))`, `z=§; : ${q:z}`, `z=§; echo ${!z}`, `echo $((  $(echo §) ))`,
	`alias e=eval; e §`, `z=§; for ((i=z; i<1; i++)); do :; done`, `for ((i=0; i<§; i++)); do break; done`,
	// Control flow that runs the text in another order than it is written.
	`z=1; for i in 1 2; do : $((z)); z=§; done`, `z=1; f(){ : $((z)); }; z=§; f`,
	`z=1; trap ': $((z))' EXIT; z=§`, `z=1; if true; then z=§; fi; : $((z))`,
	`z=1; for i in 1 2; do test -v "$z"; z=§; done`, `z=1; for i in 1 2; do [[ z -eq 1 ]]; z=§; done`,
	`n=z; z=1; for i in 1 2; do : $((n)); z=§; done`, `function g { z=§; }; z=1; g; : $((z))`,
	`z=1; if true; then PS4=§; fi; set -x; :`, `z=1; z+=§; : $((z))`, `for z in 1 §; do : $((z)); done`,
	`select z in §; do : $((z)); break; done <<< 1`, `mapfile -t z <<< §; : $((z))`,
	`printf -v z %s §; let z`, `z=§; echo $((${z}))`, `z=§; echo ${q:-$z}`, `set -- §; : $(($#+$1))`,
	`z=§; : ${q[z]}`, `z=§; q[z]=1`, `z=§; unset "q[z]"`, `test -v "q[§]"`, `[ -v "q[§]" ]`,
	`[[ -n a && § -eq 1 ]]`, `[[ ( -v § ) ]]`, `[[ a < b && -v § ]]`, `command -p test -v §`,
	`while getopts a: o -a §; do : $((OPTARG)); done`, `complete -W § q`, `declare -g z=§; : $((z))`,
	`alias e=test
e -v §`, `exec {fd}>§`, `ulimit -n §`, `exit §`, `read -t § z <<< 1`, `kill -0 §`, `umask §`, `pushd §`,
}

var diffWrappers = []string{
	`C`, `C`, `C`, `if true; then C; fi`, `( C )`, `{ C; }`, `for i in 1; do C; done`, `true && C`,
	`C | cat`, `f9() { C; }; f9`, `echo "$(C)"`, `while C; do break; done`,
}

func diffGenerate(rng *rand.Rand) string {
	pick := func(s []string) string { return s[rng.Intn(len(s))] }
	payload := pick(diffPayloads)
	source, ref, pos := pick(diffSources), pick(diffRefs), pick(diffPositions)
	stmt := strings.ReplaceAll(pos, "§", ref)
	stmt = strings.ReplaceAll(strings.ReplaceAll(pick(diffWrappers), "C", "\x00"), "\x00", stmt)
	sep := "; "
	if strings.Contains(source, "\n") {
		sep = "\n"
	}
	cmd := source + sep + stmt
	if rng.Intn(4) == 0 { // a second position after the first
		cmd += "\n" + strings.ReplaceAll(pick(diffPositions[:16]), "§", pick(diffRefs))
	}
	return strings.ReplaceAll(cmd, "¤", payload)
}

func TestDifferentialFuzzGenerate(t *testing.T) {
	out := os.Getenv("CMDPOLICY_DIFFFUZZ_OUT")
	if out == "" {
		t.Skip("set CMDPOLICY_DIFFFUZZ_OUT (testdata/difffuzz/run.sh does)")
	}
	n, err := strconv.Atoi(os.Getenv("CMDPOLICY_DIFFFUZZ_N"))
	if err != nil {
		t.Fatal(err)
	}
	seed, err := strconv.ParseInt(os.Getenv("CMDPOLICY_DIFFFUZZ_SEED"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rng := rand.New(rand.NewSource(seed))
	seen := map[string]bool{}
	allowed := 0
	for len(seen) < n {
		cmd := diffGenerate(rng)
		if seen[cmd] {
			continue
		}
		seen[cmd] = true
		ok := Decode(cmd).Err == nil
		if ok {
			allowed++
		}
		verdict := "0"
		if ok {
			verdict = "1"
		}
		if _, err := f.WriteString(verdict + "\x00" + cmd + "\x00"); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("seed %d: %d distinct commands, %d allowed", seed, n, allowed)
}
