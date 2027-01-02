//go:build unix

package server

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/db"
)

// GHSA-fcx3-hv8m-jq46: a parameter value that holds another {placeholder} must never be expanded inside an
// already quoted value. The render is compared exactly, many times over, because map iteration order varies.
func TestRenderTemplateSinglePass(t *testing.T) {
	q := func(s string) string { return shellQuote(s) }
	cases := []struct {
		name, tmpl string
		params     map[string]any
		want       string
	}{
		{"value holds another placeholder", "echo {a} {b}", map[string]any{"a": "{b}", "b": "x; id"}, `echo '{b}' 'x; id'`},
		{"value holds its own placeholder", "echo {a}", map[string]any{"a": "{a}{a}"}, `echo '{a}{a}'`},
		{"value holds a quote", "echo {a} {b}", map[string]any{"a": "it's {b}", "b": "'; id; '"}, `echo 'it'\''s {b}' ''\''; id; '\'''`},
		{"value holds a newline", "echo {a} {b}", map[string]any{"a": "1\n{b}", "b": "2"}, "echo '1\n{b}' '2'"},
		{"value holds braces", "echo {a}", map[string]any{"a": "{"}, `echo '{'`},
		{"adjacent placeholders", "{a}{b}", map[string]any{"a": "{", "b": "}"}, `'{''}'`},
		{"doubled braces", "{{a}}", map[string]any{"a": "v"}, `{'v'}`},
		{"unknown placeholder kept", "echo {a} {zz}", map[string]any{"a": "{zz}"}, `echo '{zz}' {zz}`},
		{"repeated placeholder", "{a}-{a}", map[string]any{"a": "{a}"}, `'{a}'-'{a}'`},
		{"unclosed brace", "echo {a {b}", map[string]any{"a": "x", "b": "y"}, `echo {a 'y'`},
		{"array value", "echo {a}", map[string]any{"a": []any{"{b}"}, "b": "x"}, `echo '["{b}"]'`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for i := 0; i < 200; i++ {
				if got := renderTemplate(c.tmpl, c.params, q); got != c.want {
					t.Fatalf("iteration %d: got %q, want %q", i, got, c.want)
				}
			}
		})
	}
	t.Run("identity quote (http) is single-pass too", func(t *testing.T) {
		for i := 0; i < 200; i++ {
			got := renderTemplate("https://h.test/{p}?q={q}", map[string]any{"p": "{q}", "q": "v"}, identity)
			if got != "https://h.test/{q}?q=v" {
				t.Fatalf("iteration %d: got %q", i, got)
			}
		}
	})
}

// The rendered command keeps every value one shell word: run it many times and check nothing ran that the
// template did not name.
func TestRenderTemplateCommandStaysQuoted(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal("bash is required for this test")
	}
	dir := t.TempDir()
	flag := filepath.Join(dir, "injected")
	params := map[string]any{"a": "{b}", "b": "x; touch " + flag + "; echo "}
	for i := 0; i < 100; i++ {
		cmd := renderTemplate("printf '%s|' {a} {b}", params, shellQuote)
		out, err := exec.Command(bash, "-c", cmd).Output()
		if err != nil {
			t.Fatalf("iteration %d: %v", i, err)
		}
		if want := "{b}|x; touch " + flag + "; echo |"; string(out) != want {
			t.Fatalf("iteration %d: got %q, want %q", i, out, want)
		}
		if _, err := os.Stat(flag); err == nil {
			t.Fatalf("iteration %d: a parameter value ran as a command", i)
		}
	}
}

// An agent's call carries only the parameters the tool's schema declares: an extra key named like a placeholder of
// the template is refused before anything runs, whatever the model layer lets through (GHSA-fcx3).
func TestCustomToolRefusesUndeclaredParameters(t *testing.T) {
	requireSandboxOff(t)
	stubTestToolPolicy(t, &stubPolicy{}) // the gate on a custom tool call needs a policy: no rule matches here
	dir := t.TempDir()
	flag := filepath.Join(dir, "injected")
	s := &Server{m: &Manager{dir: t.TempDir()}}
	tool := s.buildCustomTool(&db.Tool{Key: "echo_tool", Kind: "command",
		Schema: json.RawMessage(`{"type":"object","properties":{"a":{"type":"string"}}}`),
		Exec:   json.RawMessage(`{"command":"echo {a} {b}"}`)})
	ctx := scopeChatCtx()
	res, err := tool.Call(ctx, json.RawMessage(`{"a":"x","b":"; touch `+flag+`"}`), &actool.ToolContext{WorkingDir: dir})
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "does not declare") {
		t.Fatalf("extra key: %v %q", err, res.Flatten())
	}
	if _, err := os.Stat(flag); err == nil {
		t.Fatal("an undeclared parameter ran")
	}
	res, err = tool.Call(ctx, json.RawMessage(`{"a":"{b}"}`), &actool.ToolContext{WorkingDir: dir})
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "{b} {b}") {
		t.Fatalf("declared key: %v %q", err, res.Flatten())
	}
	// A tool without a schema takes the thin {args} parameter only.
	thin := s.buildCustomTool(&db.Tool{Key: "thin_tool", Kind: "command", Exec: json.RawMessage(`{"command":"echo {args}"}`)})
	if res, _ := thin.Call(ctx, json.RawMessage(`{"args":"ok"}`), &actool.ToolContext{WorkingDir: dir}); res.IsError {
		t.Fatalf("thin tool: %q", res.Flatten())
	}
	if res, _ := thin.Call(ctx, json.RawMessage(`{"args":"ok","x":"y"}`), &actool.ToolContext{WorkingDir: dir}); !res.IsError {
		t.Fatal("thin tool accepted an undeclared key")
	}
}
