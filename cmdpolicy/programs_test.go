package cmdpolicy

import (
	"slices"
	"testing"
)

func TestRulePrograms(t *testing.T) {
	cases := []struct {
		pattern string
		want    []string
	}{
		{`(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*)`, []string{"rm"}},
		{`\bmkfs\b`, []string{"mkfs"}},
		{`\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`, []string{"kill", "killall"}},
		{`\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`, []string{"shred", "wipe"}},
		{`(?i)\bcurl\b[^|]{0,300}-X\s*DELETE|\bwget\b[^|]{0,300}--method`, []string{"curl", "wget"}},
		{`\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`, []string{"shutdown", "reboot", "halt", "poweroff", "init"}},
		{`(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|>\s*/dev/sd)`, []string{"rm", "mkfs", "dd", "shutdown"}},
		// Content rules: no program.
		{`(?i)\b(?:requests|httpx|aiohttp)\.delete\s*\(`, nil},
		{`(?i)\.(?:dropDatabase|drop)\s*\(`, nil},
		{`(?i)/(?:clear|wipe|flush)(?:[/?#"'\s]|$)`, nil},
		{`:\(\)\s*\{[^}]*:\|:`, nil},
		{`(?i)\bDROP\s+(?:DATABASE|TABLE)\b`, nil},
		{`(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`, nil},
		{`(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`, nil},
	}
	for _, c := range cases {
		got := RulePrograms(c.pattern)
		slices.Sort(got)
		want := slices.Clone(c.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("RulePrograms(%q) = %q, want %q", c.pattern, got, want)
		}
	}
}

func TestFormProgram(t *testing.T) {
	for form, want := range map[string]string{
		"curl -X \uffff":         "curl",
		"/usr/bin/curl '\uffff'": "curl",
		"'rm' -rf":               "rm",
	} {
		if got := FormProgram(form); got != want {
			t.Errorf("FormProgram(%q) = %q, want %q", form, got, want)
		}
	}
	if !NamesProgram([]string{"mkfs"}, "mkfs.ext4") || NamesProgram([]string{"rm"}, "rmdir") {
		t.Error("NamesProgram variants")
	}
}
