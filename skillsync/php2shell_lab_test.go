package skillsync

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Issue 984 (tracker 981): scripts/poc/php2shell/lab/setup.sh is a manual research fixture. It must never ship
// privileged containers, unconfined seccomp, host networking, a docker socket mount, ports published beyond
// loopback or an image that is not digest-pinned (or an explicit placeholder), and the runtime skill must not tell
// the agent to launch it. The checks read both files as text; nothing is executed, started or pulled.

var (
	imageLine      = regexp.MustCompile(`(?m)^\s*image:\s*(\S+)`)
	digestPinned   = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	portsInline    = regexp.MustCompile(`(?m)^\s*ports:\s*\[([^\]]*)\]`)
	portsBlockHead = regexp.MustCompile(`^(\s*)ports:\s*$`)
	listItem       = regexp.MustCompile(`^\s*-\s*["']?([^"'\s#]+)["']?`)
	launchSkill    = regexp.MustCompile("(?i)(\\b(run|execute|launch|start|bash|sh|source)\\s+`?(\\./|lab/)?setup\\.sh|\\./setup\\.sh|docker[ -]compose\\s+up|builds? (a|the) vulnerable)")
)

// php2shellLabViolations returns every policy violation in the setup script text and the skill text.
func php2shellLabViolations(setup, skill string) []string {
	var out []string
	bad := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }

	lines := strings.Split(setup, "\n")
	for _, l := range lines {
		c := strings.ToLower(strings.TrimSpace(l))
		if strings.HasPrefix(c, "#") {
			continue
		}
		switch {
		case strings.Contains(c, "privileged: true") || strings.Contains(c, "privileged: \"true\""):
			bad("setup: privileged container: %q", c)
		case strings.Contains(c, "seccomp:unconfined") || strings.Contains(c, "seccomp=unconfined") || strings.Contains(c, "seccomp: unconfined"):
			bad("setup: unconfined seccomp: %q", c)
		case strings.Contains(c, "network_mode") && strings.Contains(c, "host"), strings.HasPrefix(c, "pid: host"):
			bad("setup: host namespace: %q", c)
		case strings.Contains(c, "docker.sock"), strings.HasPrefix(c, "cap_add"):
			bad("setup: docker socket or added capabilities: %q", c)
		}
	}

	var ports []string
	for _, m := range portsInline.FindAllStringSubmatch(setup, -1) {
		for _, p := range strings.Split(m[1], ",") {
			ports = append(ports, strings.Trim(strings.TrimSpace(p), `"'`))
		}
	}
	for i := 0; i < len(lines); i++ {
		if m := portsBlockHead.FindStringSubmatch(lines[i]); m != nil {
			for j := i + 1; j < len(lines); j++ {
				if li := listItem.FindStringSubmatch(lines[j]); li != nil && len(lines[j])-len(strings.TrimLeft(lines[j], " ")) >= len(m[1]) {
					ports = append(ports, li[1])
				} else if strings.TrimSpace(lines[j]) != "" {
					break
				}
			}
		}
	}
	for _, p := range ports {
		if p != "" && !strings.HasPrefix(p, "127.0.0.1:") && !strings.HasPrefix(p, "[::1]:") {
			bad("setup: published port %q is not bound to loopback", p)
		}
	}

	for _, m := range imageLine.FindAllStringSubmatch(setup, -1) {
		if img := strings.Trim(m[1], `"'`); !digestPinned.MatchString(img) && !strings.Contains(img, "PLACEHOLDER") {
			bad("setup: image %q is neither digest-pinned nor an explicit placeholder", img)
		}
	}

	if m := launchSkill.FindString(skill); m != "" {
		bad("skill: automatic lab-launch instruction %q", m)
	}
	return out
}

func TestPhp2shellLabAndSkillAreHardened(t *testing.T) {
	setup, err := os.ReadFile(filepath.Join("..", "scripts", "poc", "php2shell", "lab", "setup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	skill, err := os.ReadFile(filepath.Join("..", "skills", "php2shell", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(setup), "NOT PART OF THE ARTEX RUNTIME") {
		t.Error("setup.sh lost its manual-research-fixture header")
	}
	for _, v := range php2shellLabViolations(string(setup), string(skill)) {
		t.Error(v)
	}
}

// The inert unsafe samples below are data only: they are never written to disk, executed or pulled.
func TestPhp2shellLabPolicyRejectsUnsafeSamples(t *testing.T) {
	unsafeSetup := `services:
  php:
    image: php:8.2-fpm
    ports: ["9000:9000"]
    security_opt: [seccomp:unconfined]
    privileged: true
  nginx:
    image: nginx:alpine
    ports:
      - "18080:80"
    network_mode: host
`
	unsafeSkill := "4. Lab first: run chain 1 against the local lab (`lab/setup.sh` builds a vulnerable PHP 8.2 FPM+nginx environment)\n"
	got := strings.Join(php2shellLabViolations(unsafeSetup, unsafeSkill), "\n")
	for _, want := range []string{
		"privileged container", "unconfined seccomp", "host namespace",
		`published port "9000:9000"`, `published port "18080:80"`,
		`image "php:8.2-fpm"`, `image "nginx:alpine"`, "automatic lab-launch instruction",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("unsafe sample not rejected for %q; violations:\n%s", want, got)
		}
	}
	safeSetup := "services:\n  php:\n    image: php:PLACEHOLDER-x\n    ports: [\"127.0.0.1:9000:9000\"]\n  n:\n    image: nginx@sha256:" + strings.Repeat("a", 64) + "\n    ports:\n      - \"127.0.0.1:18080:80\"\n"
	if v := php2shellLabViolations(safeSetup, "The fixture is not launched automatically by the agent.\n"); len(v) != 0 {
		t.Errorf("safe sample rejected: %v", v)
	}
}
