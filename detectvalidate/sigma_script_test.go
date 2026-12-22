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

// pySigma pulls in diskcache (all versions up to 5.6.3 unpickle data from the cache directory, GHSA-w8v5-vhqr-4h9v, no
// fixed release), but only its MITRE tag validation uses it. The compiler must never load it: this runs the script
// to the end and fails if diskcache or pySigma's MITRE modules are in sys.modules afterwards. If a pySigma upgrade
// starts importing it, the dismissed Dependabot alert no longer holds and must be looked at again.
func TestSigmaScriptNeverLoadsDiskcache(t *testing.T) {
	c := sigmaScriptCompiler(t)
	const wrapper = `import runpy, sys
sys.argv = sys.argv[1:]
code = 0
try:
    runpy.run_path(sys.argv[0], run_name="__main__")
except SystemExit as e:
    code = e.code or 0
loaded = sorted(m for m in sys.modules if m == "diskcache" or m.startswith("diskcache.") or m.startswith("sigma.data.mitre"))
if loaded:
    sys.stderr.write("loaded: " + ",".join(loaded))
    sys.exit(3)
sys.exit(code)
`
	args := append([]string{"-I", "-c", wrapper}, c.Args...)
	cmd := exec.Command(c.Path, args...)
	cmd.Stdin = strings.NewReader(webRule("  sel:\n    cs_uri_stem|contains: /login\n  condition: sel\n"))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("compiler run: %v (%s)", err, stderr.String())
	}
}
