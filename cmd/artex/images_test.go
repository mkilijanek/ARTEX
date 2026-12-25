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
// default names a digest. The same holds for COPY --from= and RUN --mount=...,from= sources, and for the
// BuildKit frontend named by a "# syntax=" line.
func TestEveryBaseImageIsDigestPinned(t *testing.T) {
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
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range unpinnedImages(string(b)) {
			t.Errorf("%s: not pinned by digest: %s", path, p)
		}
	}
}

// unpinnedImages returns the lines of a Dockerfile that name an image without a digest.
func unpinnedImages(dockerfile string) []string {
	var bad []string
	stages := map[string]bool{}
	args := map[string]string{}
	pinned := func(ref string) bool {
		if strings.HasPrefix(ref, "${") && strings.HasSuffix(ref, "}") {
			ref = args[ref[2:len(ref)-1]]
		} else if strings.HasPrefix(ref, "$") {
			ref = args[ref[1:]]
		}
		if stages[strings.ToLower(ref)] {
			return true
		}
		if ref != "" && strings.Trim(ref, "0123456789") == "" {
			return true // COPY --from=<stage index>
		}
		return strings.Contains(ref, "@sha256:")
	}
	for _, line := range strings.Split(dockerfile, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			d := strings.TrimSpace(strings.TrimPrefix(trimmed, "#"))
			if k, v, ok := strings.Cut(d, "="); ok && strings.EqualFold(strings.TrimSpace(k), "syntax") && !strings.Contains(v, "@sha256:") {
				bad = append(bad, line)
			}
			continue
		}
		f := strings.Fields(trimmed)
		if len(f) == 0 {
			continue
		}
		if strings.EqualFold(f[0], "ARG") && len(f) >= 2 {
			if k, v, ok := strings.Cut(f[1], "="); ok {
				args[k] = v
			}
		}
		for _, tok := range f[1:] {
			low := strings.ToLower(tok)
			switch {
			case strings.HasPrefix(low, "--from="):
				if !pinned(tok[len("--from="):]) {
					bad = append(bad, line)
				}
			case strings.HasPrefix(low, "--mount="):
				for _, opt := range strings.Split(tok[len("--mount="):], ",") {
					if k, v, ok := strings.Cut(opt, "="); ok && strings.EqualFold(k, "from") && !pinned(v) {
						bad = append(bad, line)
					}
				}
			}
		}
		if !strings.EqualFold(f[0], "FROM") || len(f) < 2 {
			continue
		}
		ref := f[1]
		if strings.HasPrefix(strings.ToLower(ref), "--platform=") && len(f) >= 3 {
			ref = f[2]
		}
		if !pinned(ref) {
			bad = append(bad, line)
		}
		if i := len(f) - 2; i >= 1 && strings.EqualFold(f[i], "AS") {
			stages[strings.ToLower(f[i+1])] = true
		}
	}
	return bad
}

// The digest check itself catches each way of naming an unpinned image.
func TestUnpinnedImagesCatchesEachForm(t *testing.T) {
	const d = "@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c"
	good := "# syntax=docker/dockerfile:1" + d + "\nARG BASE=debian:bookworm-slim" + d +
		"\nFROM golang:1.24" + d + " AS build\nfrom ${BASE} as Final\nCOPY --from=build /a /a\nCOPY --from=0 /b /b\n" +
		"RUN --mount=type=bind,from=final,source=/x,target=/y true\nCOPY --from=busybox" + d + " /c /c\n"
	if bad := unpinnedImages(good); len(bad) != 0 {
		t.Fatalf("pinned Dockerfile reported: %q", bad)
	}
	for name, mutant := range map[string]string{
		"syntax line":        "# syntax=docker/dockerfile:1\nFROM debian" + d + "\n",
		"lower-case from":    "from debian:bookworm-slim\n",
		"platform":           "FROM --platform=$BUILDPLATFORM golang:1.24 AS build\n",
		"ARG without digest": "ARG BASE=debian:bookworm-slim\nFROM ${BASE}\n",
		"COPY --from image":  "FROM debian" + d + " AS a\nCOPY --from=busybox:1 /b /b\n",
		"mount from image":   "FROM debian" + d + " AS a\nRUN --mount=type=bind,from=alpine:3,target=/m true\n",
		"later stage":        "FROM debian" + d + "\nCOPY --from=later /x /x\nFROM debian" + d + " AS later\n",
	} {
		if bad := unpinnedImages(mutant); len(bad) != 1 {
			t.Errorf("%s: want 1 finding, got %q", name, bad)
		}
	}
}
