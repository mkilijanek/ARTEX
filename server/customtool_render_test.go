//go:build unix

package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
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
