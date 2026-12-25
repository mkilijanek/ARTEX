package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// codeLines returns the non-comment lines of a Dockerfile or shell script.
func codeLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

// subfinder has no fixed release: no image installs it, and the tool matrix checks that it is absent.
func TestNoImageInstallsSubfinder(t *testing.T) {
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
	for _, path := range paths {
		for _, line := range codeLines(t, path) {
			if strings.Contains(strings.ToLower(line), "subfinder") {
				t.Errorf("%s still names subfinder: %s", path, line)
			}
		}
	}
	found := false
	for _, line := range codeLines(t, "../../docker/base/check-tools.sh") {
		if strings.Contains(line, "f_no_subfinder") && strings.Contains(line, "both ") {
			found = true
		}
		if strings.Contains(line, "subfinder -version") {
			t.Errorf("check-tools.sh still runs subfinder: %s", line)
		}
	}
	if !found {
		t.Error("check-tools.sh has no row that checks subfinder is absent")
	}
}

// The worker is a minimal profile of its own: none of the panel's recon tools belong in it
// (docs/SANDBOX.md, "Tool profiles"). Adding one is a decision, so it must change this test.
func TestWorkerImageHasNoPanelRecon(t *testing.T) {
	for _, line := range codeLines(t, "../../Dockerfile.worker") {
		l := strings.ToLower(line)
		for _, tool := range []string{"bbot", "nuclei", "httpx", "katana", "vulnx", "ffuf", "dalfox", "sqlmap", "playwright", "nodejs"} {
			if strings.Contains(l, tool) {
				t.Errorf("Dockerfile.worker names %s: %s", tool, line)
			}
		}
	}
}

// The tool profile table in SANDBOX.md must stay: it is what tells an operator which image has which tool.
func TestSandboxDocDescribesToolProfiles(t *testing.T) {
	b, err := os.ReadFile("../../docs/SANDBOX.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Tool profiles", "| subfinder | no | no |"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("docs/SANDBOX.md lacks %q", want)
		}
	}
}

// Every base image is pinned by digest (issue 591): a FROM names a digest, an earlier stage, or an ARG whose
// default names a digest.
func TestEveryBaseImageIsDigestPinned(t *testing.T) {
	var paths []string
	for _, pattern := range []string{"../../Dockerfile*", "../../docker/*/Dockerfile*"} {
		m, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, m...)
	}
	for _, path := range paths {
		stages := map[string]bool{}
		args := map[string]string{}
		for _, line := range codeLines(t, path) {
			f := strings.Fields(line)
			if len(f) >= 2 && f[0] == "ARG" {
				if k, v, ok := strings.Cut(f[1], "="); ok {
					args[k] = v
				}
			}
			if len(f) < 2 || f[0] != "FROM" {
				continue
			}
			ref := f[1]
			if strings.HasPrefix(ref, "--platform=") && len(f) >= 3 {
				ref = f[2]
			}
			if strings.HasPrefix(ref, "${") && strings.HasSuffix(ref, "}") {
				ref = args[ref[2:len(ref)-1]]
			}
			if !strings.Contains(ref, "@sha256:") && !stages[ref] {
				t.Errorf("%s: base image is not pinned by digest: %s", path, line)
			}
			if i := len(f) - 2; i >= 1 && strings.EqualFold(f[i], "AS") {
				stages[f[i+1]] = true
			}
		}
	}
}
