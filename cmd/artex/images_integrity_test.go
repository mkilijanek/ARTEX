package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// joinedDockerfile returns the Dockerfile with backslash continuations joined into single lines
// and comment lines dropped.
func joinedDockerfile(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	var cur string
	for _, line := range strings.Split(string(b), "\n") {
		if cur == "" && strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if strings.HasSuffix(line, "\\") {
			cur += strings.TrimSuffix(line, "\\") + " "
			continue
		}
		out = append(out, cur+line)
		cur = ""
	}
	return out
}

// The static half of the integrity check for the release archives of the root Dockerfile (the full
// negative test, which builds the step with a wrong hash, is scripts/test-image-checksums.sh): every
// pinned hash is 64 hex digits, every fetch call passes both hashes, the helpers verify the archive
// before they unpack it, and an unknown architecture ends the step.
func TestRootDockerfileVerifiesArchivesBeforeUnpacking(t *testing.T) {
	lines := joinedDockerfile(t, "../../Dockerfile")
	hex64 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	args := map[string]bool{}
	argRe := regexp.MustCompile(`^ARG ([A-Z0-9_]+_SHA256_(?:AMD64|ARM64))=(.*)$`)
	for _, l := range lines {
		if m := argRe.FindStringSubmatch(l); m != nil {
			if !hex64.MatchString(m[2]) {
				t.Errorf("%s is not 64 hex digits: %q", m[1], m[2])
			}
			args[m[1]] = true
		}
	}
	for _, tool := range []string{"FFUF", "DALFOX"} {
		for _, arch := range []string{"AMD64", "ARM64"} {
			if !args[tool+"_SHA256_"+arch] {
				t.Errorf("no ARG %s_SHA256_%s", tool, arch)
			}
		}
	}

	var run string
	for _, l := range lines {
		if strings.HasPrefix(l, "RUN ") && strings.Contains(l, "tar_fetch()") {
			run = l
		}
	}
	if run == "" {
		t.Fatal("no RUN with the tar_fetch helper")
	}
	body := func(name string) string {
		i := strings.Index(run, name+"() {")
		if i < 0 {
			t.Fatalf("no %s helper", name)
		}
		j := strings.Index(run[i:], "; }")
		if j < 0 {
			t.Fatalf("%s helper has no end", name)
		}
		return run[i : i+j]
	}
	for helper, unpack := range map[string]string{"tar_fetch": "tar -x", "pd_fetch": "unzip"} {
		b := body(helper)
		sum, un := strings.Index(b, "sha256sum -c"), strings.Index(b, unpack)
		switch {
		case sum < 0:
			t.Errorf("%s never runs sha256sum -c", helper)
		case un < 0:
			t.Errorf("%s has no %q (the test no longer recognises the helper)", helper, unpack)
		case sum > un:
			t.Errorf("%s runs %q before sha256sum -c", helper, unpack)
		}
		if !strings.Contains(b, `echo "$sha  `) {
			t.Errorf("%s does not build the check line from $sha", helper)
		}
	}

	argRef := `"\$([A-Z0-9_]+_SHA256_(?:AMD64|ARM64))"`
	calls := map[string]*regexp.Regexp{
		"tar_fetch": regexp.MustCompile(`(?:^|;\s+)tar_fetch "[^"]*(?:"[^"]*")*[^;]*? ([a-z]+) ` + argRef + ` ` + argRef + `;`),
		"pd_fetch":  regexp.MustCompile(`(?:^|;\s+)pd_fetch [a-z/]+ "\$[A-Z_]+" ([a-z]+) ` + argRef + ` ` + argRef + `;`),
	}
	for name, re := range calls {
		all := regexp.MustCompile(`(?:^|;\s+)` + name + ` [^;]*;`).FindAllString(run, -1)
		n := 0
		for _, c := range all {
			if strings.Contains(c, "()") {
				continue
			}
			n++
			m := re.FindStringSubmatch(c)
			if m == nil {
				t.Errorf("%s call without two hash arguments: %s", name, c)
				continue
			}
			if !args[m[2]] || !args[m[3]] {
				t.Errorf("%s call uses an undeclared hash ARG: %s", name, c)
			}
		}
		if n == 0 {
			t.Errorf("no %s call found", name)
		}
	}

	if !regexp.MustCompile(`\*\) echo "unsupported TARGETARCH \$TARGETARCH" >&2; exit 1;;`).MatchString(run) {
		t.Error("an unknown TARGETARCH does not exit")
	}
}
