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

// The worker ships no SSH client (#748): openssh-client carried a client-side CRITICAL with no bookworm fix and
// nothing shipped uses SSH. The apt list must not name it, every install must skip recommends (git recommends
// ssh-client), and the build must keep both guards with their `exit 1`: the dpkg check and the PATH check for
// ssh, scp, sftp and ssh-keyscan. A package that depends on openssh-client (sshfs, for example) is caught only by
// those build guards at image build time, not by this static test.
func TestWorkerImageHasNoSSHClient(t *testing.T) {
	checkWorkerNoSSHClient(t, codeLines(t, "../../Dockerfile.worker"))
}

func checkWorkerNoSSHClient(t testing.TB, lines []string) {
	t.Helper()
	dpkgGuard, pathGuard := false, false
	for _, line := range lines {
		if strings.Contains(line, "dpkg -s openssh-client") {
			if strings.Contains(line, "exit 1") {
				dpkgGuard = true
			}
			continue
		}
		if strings.Contains(line, "command -v") {
			f := strings.Fields(strings.NewReplacer(";", " ").Replace(line))
			has := map[string]bool{}
			for _, w := range f {
				has[w] = true
			}
			if has["ssh"] && has["scp"] && has["sftp"] && has["ssh-keyscan"] && strings.Contains(line, "exit 1") {
				pathGuard = true
			}
		}
		if strings.Contains(line, "openssh") {
			t.Errorf("Dockerfile.worker names openssh: %s", line)
		}
		if strings.Contains(line, "apt-get install") && !strings.Contains(line, "--no-install-recommends") {
			t.Errorf("Dockerfile.worker installs recommends (git recommends ssh-client): %s", line)
		}
	}
	if !dpkgGuard {
		t.Error("Dockerfile.worker lost the dpkg check (with exit 1) that fails the build when openssh-client is installed")
	}
	if !pathGuard {
		t.Error("Dockerfile.worker lost the PATH check (with exit 1) for ssh, scp, sftp and ssh-keyscan")
	}
}

// Each weakening of the worker's SSH guards must make the check fail.
func TestWorkerNoSSHClientCheckCatchesMutations(t *testing.T) {
	base := codeLines(t, "../../Dockerfile.worker")
	mutations := map[string]func(string) string{
		"dpkg guard without exit 1": func(l string) string {
			if strings.Contains(l, "dpkg -s openssh-client") {
				return strings.Replace(l, "exit 1", "true", 1)
			}
			return l
		},
		"dpkg guard removed": func(l string) string {
			if strings.Contains(l, "dpkg -s openssh-client") {
				return ""
			}
			return l
		},
		"PATH guard removed": func(l string) string {
			if strings.Contains(l, "command -v") {
				return ""
			}
			return l
		},
		"PATH guard without exit 1": func(l string) string {
			if strings.Contains(l, "command -v") {
				return strings.Replace(l, "exit 1", "true", 1)
			}
			return l
		},
		"PATH guard drops sftp": func(l string) string {
			if strings.Contains(l, "command -v") {
				return strings.Replace(l, " sftp", "", 1)
			}
			return l
		},
		"openssh-client back in the apt list": func(l string) string {
			return strings.Replace(l, "nmap perl", "nmap openssh-client perl", 1)
		},
		"recommends installed": func(l string) string {
			return strings.Replace(l, " --no-install-recommends", "", 1)
		},
	}
	for name, mutate := range mutations {
		var lines []string
		changed := false
		for _, l := range base {
			m := mutate(l)
			changed = changed || m != l
			lines = append(lines, m)
		}
		if !changed {
			t.Errorf("%s: the mutation matched nothing; the Dockerfile moved", name)
			continue
		}
		rec := &recorder{}
		checkWorkerNoSSHClient(rec, lines)
		if !rec.failed {
			t.Errorf("%s: the check still passes", name)
		}
	}
}

// recorder is a testing.TB that only records whether the check reported an error.
type recorder struct {
	testing.TB
	failed bool
}

func (r *recorder) Helper()                        {}
func (r *recorder) Error(args ...any)              { r.failed = true }
func (r *recorder) Errorf(format string, a ...any) { r.failed = true }
