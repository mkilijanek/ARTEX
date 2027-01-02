package skillsync

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// Issue 984 (tracker 981): the php2shell lab fixture is retired. The directory must not exist and the
// runtime skill must not reference it or tell the agent to launch anything. The checks read files as text;
// nothing is executed, started or pulled.

var (
	labWord     = regexp.MustCompile(`(?i)\blab\b`)
	launchSkill = regexp.MustCompile(`(?i)(\b(run|execute|launch|start|bash|sh|source)\s+` + "`?" + `(\./|lab/)?setup\.sh|\./setup\.sh|docker[ -]compose\s+up|builds? (a|the) vulnerable|\blaunch\b|start the lab)`)
)

// php2shellSkillViolations returns every policy violation in the skill text.
func php2shellSkillViolations(skill string) []string {
	var out []string
	bad := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }

	if m := labWord.FindString(skill); m != "" {
		bad("skill: forbidden lab reference %q", m)
	}
	if m := launchSkill.FindString(skill); m != "" {
		bad("skill: automatic lab-launch instruction %q", m)
	}
	return out
}

func TestPhp2shellLabRetiredAndSkillIsClean(t *testing.T) {
	labDir := filepath.Join("..", "scripts", "poc", "php2shell", "lab")
	info, err := os.Stat(labDir)
	if err == nil {
		t.Fatalf("lab directory still exists: %v", info)
	}
	if !os.IsNotExist(err) {
		t.Fatalf("stat lab dir: %v", err)
	}

	data, err := os.ReadFile(filepath.Join("..", "skills", "php2shell", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range php2shellSkillViolations(string(data)) {
		t.Error(v)
	}
}

// The inert unsafe samples below are data only: they are never written to disk, executed or pulled.
func TestPhp2shellLabPolicyRejectsUnsafeSamples(t *testing.T) {
	unsafeSamples := []string{
		"4. Lab first: run chain 1 against the local lab\n",
		"Run `lab/setup.sh` to build the target.\n",
		"Then docker compose up the fixture.\n",
	}
	for _, s := range unsafeSamples {
		if v := php2shellSkillViolations(s); len(v) == 0 {
			t.Errorf("unsafe sample not rejected: %q", s)
		}
	}
	if v := php2shellSkillViolations("Detection only: read the version and the configuration.\n"); len(v) != 0 {
		t.Errorf("safe sample rejected: %v", v)
	}
}
