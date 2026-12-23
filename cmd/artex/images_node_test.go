package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// nodeDockerfileLines returns the instructions of a Dockerfile with backslash continuations joined
// into one line each; comment lines are dropped.
func nodeDockerfileLines(t *testing.T, path string) []string {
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

// The static half of the Node.js install check (the full negative test, which builds the step with a
// wrong hash, is scripts/test-node-install.sh): the pins are 64 hex digits, the archive is verified
// before it is unpacked, and an unknown architecture ends the step.
func TestNodeInstallIsVerifiedBeforeUnpacking(t *testing.T) {
	hex64 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, path := range []string{"../../Dockerfile", "../../docker/base/Dockerfile"} {
		lines := nodeDockerfileLines(t, path)
		args := map[string]string{}
		for _, l := range lines {
			if m := regexp.MustCompile(`^ARG (NODE_[A-Z0-9_]+)=(.*)$`).FindStringSubmatch(l); m != nil {
				args[m[1]] = m[2]
			}
		}
		if !regexp.MustCompile(`^v\d+\.\d+\.\d+$`).MatchString(args["NODE_VERSION"]) {
			t.Errorf("%s: NODE_VERSION is not a full version: %q", path, args["NODE_VERSION"])
		}
		for _, k := range []string{"NODE_SHA256_AMD64", "NODE_SHA256_ARM64"} {
			if !hex64.MatchString(args[k]) {
				t.Errorf("%s: %s is not 64 hex digits: %q", path, k, args[k])
			}
		}
		if args["NODE_SHA256_AMD64"] == args["NODE_SHA256_ARM64"] {
			t.Errorf("%s: both architectures pin the same hash", path)
		}

		var run string
		for _, l := range lines {
			if strings.HasPrefix(l, "RUN ") && strings.Contains(l, "nodejs.org/dist") {
				run = l
			}
		}
		if run == "" {
			t.Errorf("%s: no RUN downloads Node.js from nodejs.org", path)
			continue
		}
		sum, tarx := strings.Index(run, "sha256sum -c"), strings.Index(run, "tar ")
		switch {
		case sum < 0:
			t.Errorf("%s: the Node.js step never runs sha256sum -c", path)
		case tarx < 0:
			t.Errorf("%s: the Node.js step has no tar (the test no longer recognises it)", path)
		case sum > tarx:
			t.Errorf("%s: the Node.js step unpacks before sha256sum -c", path)
		}
		if !strings.Contains(run, `echo "$node_sha  /tmp/node.tgz" | sha256sum -c -`) {
			t.Errorf("%s: the check line is not built from $node_sha", path)
		}
		for _, want := range []string{
			`amd64) node_arch=x64; node_sha="$NODE_SHA256_AMD64";;`,
			`arm64) node_arch=arm64; node_sha="$NODE_SHA256_ARM64";;`,
			`*) echo "unsupported TARGETARCH $TARGETARCH" >&2; exit 1;;`,
		} {
			if !strings.Contains(run, want) {
				t.Errorf("%s: the Node.js step lacks %q", path, want)
			}
		}
	}
}

// No image definition may run a downloaded script: not through a pipe into a shell, not through
// bash -c "$(curl ...)", not through process substitution or eval. Continuation lines are joined first.
func TestNoImageRunsADownloadedScript(t *testing.T) {
	var paths []string
	for _, pattern := range []string{"../../Dockerfile*", "../../docker/*/Dockerfile*"} {
		m, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, m...)
	}
	if len(paths) < 4 {
		t.Fatalf("found only %v: the image definitions moved", paths)
	}
	shell := `(?:sudo\s+)?(?:\S*/)?(?:ba|da|z|k|a)?sh\b`
	bad := []*regexp.Regexp{
		regexp.MustCompile(`\b(?:curl|wget)\b[^|]*\|\s*` + shell),
		regexp.MustCompile(shell + `\s+(?:-\S+\s+)*["']?\$\(\s*(?:curl|wget)\b`),
		regexp.MustCompile(shell + `\s+(?:-\S+\s+)*<\(\s*(?:curl|wget)\b`),
		regexp.MustCompile(`\beval\s+["']?\$\(\s*(?:curl|wget)\b`),
		regexp.MustCompile(`(?:^|[\s;&|])\.\s+<\(\s*(?:curl|wget)\b`),
	}
	for _, path := range paths {
		for _, l := range nodeDockerfileLines(t, path) {
			for _, re := range bad {
				if re.MatchString(l) {
					t.Errorf("%s runs a downloaded script: %s", path, l)
				}
			}
		}
	}
}
