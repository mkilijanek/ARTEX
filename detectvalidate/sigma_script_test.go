package detectvalidate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The shipped compiler script (scripts/detect/sigma_to_kql.py) is tested through ExecCompiler, the way the server
// runs it. It needs Python with the pinned pySigma and the Kusto backend (scripts/detect/requirements.txt), so the
// test runs when ARTEX_TEST_SIGMA_PYTHON names such an interpreter (for example a virtualenv's python) and is
// skipped otherwise, so that a plain local `go test` needs no Python. CI sets ARTEX_REQUIRE_SIGMA_COMPILER=1
// (scripts/sigma-compiler-gate.sh): with it a missing interpreter fails the test instead of skipping it. Nothing
// here touches the network or a workspace.
func sigmaScriptCompiler(t *testing.T) ExecCompiler {
	t.Helper()
	py := os.Getenv("ARTEX_TEST_SIGMA_PYTHON")
	if msg, fatal := sigmaCompilerUnavailable(py, os.Getenv("ARTEX_REQUIRE_SIGMA_COMPILER")); msg != "" {
		if fatal {
			t.Fatal(msg)
		}
		t.Skip(msg)
	}
	root, err := filepath.Abs(filepath.Join("..", "scripts", "detect"))
	if err != nil {
		t.Fatal(err)
	}
	return ExecCompiler{Path: py, Args: []string{filepath.Join(root, "sigma_to_kql.py"), "--mapping", filepath.Join(root, "mapping.default.json")}}
}

// sigmaCompilerUnavailable reports why the real compiler tests cannot run ("" when they can) and whether that is a
// failure: it is when the require flag is "1".
func sigmaCompilerUnavailable(py, require string) (msg string, fatal bool) {
	if py != "" {
		return "", false
	}
	msg = "ARTEX_TEST_SIGMA_PYTHON is not set (a Python with the pinned pySigma and Kusto backend)"
	if require == "1" {
		return msg + ", and ARTEX_REQUIRE_SIGMA_COMPILER=1 forbids skipping these tests", true
	}
	return msg, false
}

func TestSigmaCompilerUnavailableFailsOnlyWhenRequired(t *testing.T) {
	if msg, fatal := sigmaCompilerUnavailable("/venv/bin/python", "1"); msg != "" || fatal {
		t.Fatalf("an interpreter is set: got %q, %v", msg, fatal)
	}
	if msg, fatal := sigmaCompilerUnavailable("", ""); msg == "" || fatal {
		t.Fatalf("unset and not required must skip: got %q, %v", msg, fatal)
	}
	if msg, fatal := sigmaCompilerUnavailable("", "1"); msg == "" || !fatal {
		t.Fatalf("unset and required must fail: got %q, %v", msg, fatal)
	}
}

func webRule(det string) string {
	return "title: t\nlogsource:\n  category: webserver\ndetection:\n" + det
}

func TestSigmaScriptCompilesAMappedRuleToAShapeTheRejectListAccepts(t *testing.T) {
	c := sigmaScriptCompiler(t)
	kql, err := c.Compile(context.Background(), webRule("  sel:\n    cs_uri_stem|contains: /login\n    cs_uri_query|contains:\n      - \"' OR 1=1\"\n      - UNION SELECT\n  condition: sel\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(kql, "W3CIISLog\n| where ") || !strings.Contains(kql, "csUriStem") || strings.Contains(kql, "cs-uri") {
		t.Fatalf("compiled query: %q", kql)
	}
	if rerr := ValidateKQL(kql); rerr != nil {
		t.Fatalf("the reject list refuses the script's own output: %v\n%s", rerr, kql)
	}
}

func TestSigmaScriptAddsTheFixedPredicateOfTheMapping(t *testing.T) {
	c := sigmaScriptCompiler(t)
	kql, err := c.Compile(context.Background(), "title: t\nlogsource:\n  category: waf\ndetection:\n  sel:\n    cs_uri_stem|contains: /admin\n  condition: sel\n")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(kql, "AzureDiagnostics\n| where Category == \"ApplicationGatewayFirewallLog\" and (") {
		t.Fatalf("compiled query: %q", kql)
	}
	if rerr := ValidateKQL(kql); rerr != nil {
		t.Fatalf("reject list: %v", rerr)
	}
}

func TestSigmaScriptRefusesWhatTheMappingDoesNotName(t *testing.T) {
	c := sigmaScriptCompiler(t)
	cases := map[string]string{
		"unknown field":      webRule("  sel:\n    workspace('x'): y\n  condition: sel\n"),
		"unmapped field":     webRule("  sel:\n    Image|endswith: cmd.exe\n  condition: sel\n"),
		"unmapped logsource": "title: t\nlogsource:\n  category: database\ndetection:\n  sel:\n    cs_method: GET\n  condition: sel\n",
		"keywords":           webRule("  keywords:\n    - evil\n  condition: keywords\n"),
		"not yaml":           "title: [unclosed",
		"python tag":         "title: !!python/object/apply:os.system ['id']\nlogsource:\n  category: webserver\ndetection:\n  sel:\n    cs_method: GET\n  condition: sel\n",
		"two rules":          webRule("  sel:\n    cs_method: GET\n  condition: sel\n") + "---\n" + webRule("  sel:\n    cs_method: GET\n  condition: sel\n"),
	}
	for name, rule := range cases {
		_, err := c.Compile(context.Background(), rule)
		var ce *CompileError
		if !errors.As(err, &ce) {
			t.Errorf("%s: want a CompileError (exit 2), got %v", name, err)
			continue
		}
		if strings.Contains(ce.Message, "/") && strings.Contains(ce.Message, "site-packages") || strings.Contains(ce.Message, "Traceback") {
			t.Errorf("%s: the message leaks a path or a traceback: %q", name, ce.Message)
		}
	}
}

func TestSigmaScriptKeepsRuleTextOutOfTheQueryStructure(t *testing.T) {
	c := sigmaScriptCompiler(t)
	// Values are data: quotes, pipes, comment markers and a second statement stay inside the string literal.
	kql, err := c.Compile(context.Background(), webRule("  sel:\n    cs_uri_query|contains: \"\\\" | union * // ; .drop table X\"\n  condition: sel\n"))
	if err != nil {
		var ce *CompileError
		if errors.As(err, &ce) {
			return // refusing is also safe
		}
		t.Fatal(err)
	}
	if rerr := ValidateKQL(kql); rerr != nil {
		t.Fatalf("the reject list sees a construct in a value: %v\n%s", rerr, kql)
	}
	if lines := strings.Split(strings.TrimSpace(kql), "\n"); len(lines) != 2 {
		t.Fatalf("a value changed the shape of the query (%d lines): %q", len(lines), kql)
	}
}

func TestSigmaScriptRefusesAnOversizedRule(t *testing.T) {
	c := sigmaScriptCompiler(t)
	_, err := c.Compile(context.Background(), webRule("  sel:\n    cs_method: GET\n  condition: sel\n")+strings.Repeat("#", MaxSigmaBytes))
	var ce *CompileError
	if !errors.As(err, &ce) {
		t.Fatalf("want a CompileError for an oversized rule, got %v", err)
	}
}

// importGuard runs a Python script the way TestSigmaScriptNeverLoadsDiskcache needs it: a finder at the front of
// sys.meta_path records every attempt to import diskcache or pySigma's MITRE data modules and refuses it (so nothing
// of the vulnerable package is ever loaded, let alone fed cache data), and after the script ends the wrapper also
// looks at sys.modules. Any attempt or loaded module makes the wrapper exit 3 with both lists on stderr; otherwise it
// exits with the script's own code.
const importGuard = `import runpy, sys
def forbidden(name):
    return name == "diskcache" or name.startswith("diskcache.") or name.startswith("sigma.data.mitre")
attempts = []
class Guard:
    def find_spec(self, name, path=None, target=None):
        if forbidden(name):
            attempts.append(name)
            raise ImportError("import refused by the test: " + name)
        return None
sys.meta_path.insert(0, Guard())
sys.argv = sys.argv[1:]
code = 0
try:
    runpy.run_path(sys.argv[0], run_name="__main__")
except SystemExit as e:
    code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
loaded = sorted(m for m in sys.modules if forbidden(m))
if attempts or loaded:
    sys.stderr.write("attempted: " + ",".join(attempts) + "; loaded: " + ",".join(loaded) + "\n")
    sys.exit(3)
sys.exit(code)
`

func runUnderImportGuard(t *testing.T, py string, args []string, stdin string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(py, append([]string{"-I", "-c", importGuard}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		code = ee.ExitCode()
	default:
		t.Fatalf("run %s: %v", py, err)
	}
	return out.String(), errb.String(), code
}

// pySigma pulls in diskcache (all versions up to 5.6.3 unpickle data from the cache directory, GHSA-w8v5-vhqr-4h9v, no
// fixed release), but only its MITRE tag validation uses it. The compiler must never load it: this compiles one
// benign rule with valid MITRE ATT&CK tags for every log source of the default mapping under importGuard, and fails
// if the script even tried to import diskcache or pySigma's MITRE modules, or had them loaded at exit. If a pySigma
// upgrade starts importing them, the dismissed Dependabot alert (137) no longer holds and must be looked at again.
func TestSigmaScriptNeverLoadsDiskcache(t *testing.T) {
	c := sigmaScriptCompiler(t)
	rules := []struct{ name, table, logsource, tags, sel string }{
		{"webserver", "W3CIISLog", "category: webserver",
			"tags:\n  - attack.initial_access\n  - attack.t1190\n", "    cs_uri_stem|contains: /login\n"},
		{"waf", "AzureDiagnostics", "category: waf",
			"tags:\n  - attack.initial_access\n  - attack.t1190\n", "    rule_id: '942100'\n"},
		{"windows security", "SecurityEvent", "product: windows\n  service: security",
			"tags:\n  - attack.credential_access\n  - attack.t1110\n", "    EventID: 4625\n"},
		{"linux auditd", "Syslog", "product: linux\n  service: auditd",
			"tags:\n  - attack.execution\n  - attack.t1059.004\n", "    process: bash\n"},
		{"firewall", "CommonSecurityLog", "category: firewall",
			"tags:\n  - attack.command_and_control\n  - attack.t1071\n", "    dst_port: 4444\n"},
	}
	for _, r := range rules {
		t.Run(r.name, func(t *testing.T) {
			rule := "title: t\nlogsource:\n  " + r.logsource + "\n" + r.tags + "detection:\n  sel:\n" + r.sel + "  condition: sel\n"
			stdout, stderr, code := runUnderImportGuard(t, c.Path, c.Args, rule)
			if code != 0 {
				t.Fatalf("compiler run: exit %d (%s)", code, stderr)
			}
			if !strings.HasPrefix(stdout, r.table+"\n| where ") {
				t.Fatalf("compiled query: %q", stdout)
			}
		})
	}
}

// The positive control of TestSigmaScriptNeverLoadsDiskcache: a script that tries (and is refused) both forbidden
// imports must make importGuard fail, and the refusal must keep the modules out of sys.modules.
func TestSigmaScriptImportGuardCatchesAForbiddenImport(t *testing.T) {
	c := sigmaScriptCompiler(t)
	probe := filepath.Join(t.TempDir(), "probe.py")
	const src = "for name in (\"diskcache\", \"sigma.data.mitre_attack\"):\n    try:\n        __import__(name)\n    except ImportError:\n        pass\n"
	if err := os.WriteFile(probe, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runUnderImportGuard(t, c.Path, []string{probe}, "")
	if code != 3 {
		t.Fatalf("a forbidden import attempt went unnoticed: exit %d (%s)", code, stderr)
	}
	if want := "attempted: diskcache,sigma.data.mitre_attack; loaded: \n"; stderr != want {
		t.Fatalf("guard report: got %q, want %q", stderr, want)
	}
}

// The runtime import block of sigma_to_kql.py (#556) is defense in depth, not a fix of GHSA-w8v5-vhqr-4h9v: the
// vulnerable diskcache stays installed. The tests below check that the block refuses every prohibited module with a
// clear error, that a refusal fails the run even when library code swallows the ImportError, and that it leaves the
// normal compilation and the script's isolation (empty environment, no socket, resource limits) as they were.

// sigmaScriptPath is the shipped script and its default mapping, for wrappers that load it with runpy.
func sigmaScriptPath(t *testing.T, c ExecCompiler) (script, mapping string) {
	t.Helper()
	if len(c.Args) != 3 || c.Args[1] != "--mapping" {
		t.Fatalf("unexpected compiler arguments %q", c.Args)
	}
	return c.Args[0], c.Args[2]
}

func TestSigmaScriptImportBlockRefusesEveryProhibitedModule(t *testing.T) {
	c := sigmaScriptCompiler(t)
	script, _ := sigmaScriptPath(t, c)
	// Loads the script as a module (its main() does not run), installs the block, then imports each prohibited
	// module directly: each must fail with ProhibitedImport and its name, and stay out of sys.modules. The modules
	// the compiler needs must still import.
	const probe = `import importlib, runpy, sys
g = runpy.run_path(sys.argv[1], run_name="artex_sigma_probe")
g["_block_prohibited_imports"]()
assert sys.meta_path[0] is g["_IMPORT_BLOCK"], "the block is not first in sys.meta_path"
for name in ("diskcache", "diskcache.core", "diskcache.persistent", "sigma.data.mitre_attack", "sigma.data.mitre_d3fend",
             "sigma.validators", "sigma.validators.core", "sigma.validators.core.tags"):
    try:
        importlib.import_module(name)
    except g["ProhibitedImport"] as e:
        assert isinstance(e, ImportError), name
        # A submodule is refused at its first prohibited package (importing diskcache.core imports diskcache).
        prefix, _, refused = str(e).partition(": ")
        assert prefix == "prohibited import refused" and (refused == name or name.startswith(refused + ".")), (name, str(e))
    else:
        sys.exit("imported " + name)
    assert name not in sys.modules, name + " is in sys.modules"
for name in ("sigma.backends.kusto", "sigma.collection", "sigma.exceptions", "sigma.processing.pipeline",
             "sigma.processing.transformations"):
    importlib.import_module(name)
print("refused all")
`
	out, err := exec.Command(c.Path, "-I", "-c", probe, script).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "refused all" {
		t.Fatalf("import block probe: %v\n%s", err, out)
	}
}

func TestSigmaScriptFailsClosedOnAProhibitedImportDuringCompilation(t *testing.T) {
	c := sigmaScriptCompiler(t)
	script, mapping := sigmaScriptPath(t, c)
	// Each wrapper simulates a pySigma change that reaches a prohibited module while compiling (or a module that is
	// already loaded), then runs the real script as __main__. It runs through ExecCompiler, so with the server's
	// empty environment, and the outcome must be a tool failure (exit 3), never a query and never a rule error.
	const run = "\nsys.argv = sys.argv[1:]\nrunpy.run_path(sys.argv[0], run_name=\"__main__\")\n"
	cases := []struct{ name, setup, refused string }{
		{"validators import while converting", `import runpy, sys
import sigma.backends.kusto as k
orig = k.KustoBackend.convert
def convert(self, *a, **kw):
    import sigma.validators.core.tags
    return orig(self, *a, **kw)
k.KustoBackend.convert = convert`, "sigma.validators"},
		{"swallowed mitre import while parsing", `import runpy, sys
import sigma.collection as sc
orig = sc.SigmaCollection.from_yaml
def from_yaml(*a, **kw):
    try:
        import sigma.data.mitre_attack
    except ImportError:
        pass
    return orig(*a, **kw)
sc.SigmaCollection.from_yaml = staticmethod(from_yaml)`, "sigma.data.mitre_attack"},
		{"swallowed diskcache import while converting", `import runpy, sys
import sigma.backends.kusto as k
orig = k.KustoBackend.convert
def convert(self, *a, **kw):
    try:
        import diskcache
    except Exception:
        pass
    return orig(self, *a, **kw)
k.KustoBackend.convert = convert`, "diskcache"},
		{"diskcache already loaded", "import runpy, sys, diskcache", "diskcache"},
	}
	rule := webRule("  sel:\n    cs_uri_stem|contains: /login\n  condition: sel\n")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wrapped := ExecCompiler{Path: c.Path, Args: []string{"-I", "-c", tc.setup + run, script, "--mapping", mapping}}
			kql, err := wrapped.Compile(context.Background(), rule)
			var ce *CompileError
			if err == nil || errors.As(err, &ce) || err.Error() != "the Sigma compiler failed" {
				t.Fatalf("want a tool failure, got query %q, error %v", kql, err)
			}
			// The same run, to read the exit status and the message ExecCompiler does not show.
			cmd := exec.Command(c.Path, wrapped.Args...)
			cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LC_ALL=C.UTF-8"}
			cmd.Stdin = strings.NewReader(rule)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err = cmd.Run()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 3 {
				t.Fatalf("want exit 3, got %v (%s)", err, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Fatalf("a refused run wrote a query: %q", stdout.String())
			}
			if msg := stderr.String(); !strings.HasPrefix(msg, "prohibited import refused: ") || !strings.Contains(msg, tc.refused) ||
				strings.Contains(msg, "Traceback") {
				t.Fatalf("refusal message: %q", msg)
			}
		})
	}
}

func TestSigmaScriptKeepsItsIsolationWithTheImportBlock(t *testing.T) {
	c := sigmaScriptCompiler(t)
	script, mapping := sigmaScriptPath(t, c)
	// Runs the real script as __main__ through ExecCompiler on a MITRE-tagged rule, then checks, in the same process,
	// what the script set up: the import block first in sys.meta_path, the socket module disabled, the CPU, memory,
	// descriptor and core limits, and the server's empty environment (no HOME, so no cache directory is chosen
	// from it). The result line follows the query on stdout.
	const check = `import os, resource, runpy, socket, sys
sys.argv = sys.argv[1:]
try:
    runpy.run_path(sys.argv[0], run_name="__main__")
except SystemExit as e:
    if e.code not in (0, None):
        raise
problems = []
if type(sys.meta_path[0]).__name__ != "_ImportBlock":
    problems.append("import block not first")
try:
    socket.create_connection(("192.0.2.1", 9))
    problems.append("socket allowed")
except OSError as e:
    if str(e) != "network access is disabled":
        problems.append("socket: " + str(e))
for res, want in ((resource.RLIMIT_CPU, 10), (resource.RLIMIT_AS, 1 << 30), (resource.RLIMIT_NOFILE, 64), (resource.RLIMIT_CORE, 0)):
    if resource.getrlimit(res) != (want, want):
        problems.append("limit %d is %r" % (res, resource.getrlimit(res)))
extra = sorted(set(os.environ) - {"PATH", "LC_ALL", "PYTHONIOENCODING", "PYTHONDONTWRITEBYTECODE"})
if extra:
    problems.append("environment: " + ",".join(extra))
loaded = sorted(m for m in sys.modules if m == "diskcache" or m.startswith(("diskcache.", "sigma.data.mitre", "sigma.validators")))
if loaded:
    problems.append("loaded: " + ",".join(loaded))
print("ISOLATION " + ("; ".join(problems) if problems else "ok"))
`
	wrapped := ExecCompiler{Path: c.Path, Args: []string{"-I", "-c", check, script, "--mapping", mapping}}
	rule := "title: t\nlogsource:\n  product: windows\n  service: security\ntags:\n  - attack.credential_access\n  - attack.t1110\ndetection:\n  sel:\n    EventID: 4625\n  condition: sel\n"
	out, err := wrapped.Compile(context.Background(), rule)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "SecurityEvent\n| where ") || !strings.HasSuffix(out, "\nISOLATION ok") {
		t.Fatalf("compiled query and isolation check: %q", out)
	}
}
