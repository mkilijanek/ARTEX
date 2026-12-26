package agent

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/Norma/tool"
)

// Issue 629: the noa directories enableNoa creates get 0755 whatever the umask is (tools read the archive), and a
// directory that already exists keeps the mode it has.
func TestNoaArchiveDirectoryModeIgnoresTheUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)

	newOpts := func() agentcore.Options {
		return agentcore.Options{Provider: &scriptedProvider{}, Tools: []tool.CoreTool{recordTool("A", new(int))}}
	}
	modeOf := func(p string) os.FileMode {
		t.Helper()
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if !fi.IsDir() {
			t.Fatalf("%s is not a directory", p)
		}
		return fi.Mode().Perm()
	}

	root := t.TempDir()
	opts := newOpts()
	enableNoa(&opts, func() bool { return true }, root, "s1", func(m string) { t.Errorf("warn: %s", m) })
	for _, d := range []string{filepath.Join(root, "noa"), filepath.Join(root, "noa", "s1")} {
		if got := modeOf(d); got != 0o755 {
			t.Errorf("%s: mode %o under umask 077, want 0755", d, got)
		}
	}

	// A second session under the existing noa directory: the new session directory gets 0755 too.
	opts = newOpts()
	enableNoa(&opts, func() bool { return true }, root, "s2", func(m string) { t.Errorf("warn: %s", m) })
	if got := modeOf(filepath.Join(root, "noa", "s2")); got != 0o755 {
		t.Errorf("second session directory: mode %o, want 0755", got)
	}

	// Existing directories keep the operator's modes.
	root2 := t.TempDir()
	for d, m := range map[string]os.FileMode{filepath.Join(root2, "noa"): 0o711, filepath.Join(root2, "noa", "s1"): 0o750} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, m); err != nil {
			t.Fatal(err)
		}
	}
	opts = newOpts()
	enableNoa(&opts, func() bool { return true }, root2, "s1", func(m string) { t.Errorf("warn: %s", m) })
	if got := modeOf(filepath.Join(root2, "noa")); got != 0o711 {
		t.Errorf("existing noa directory changed to %o", got)
	}
	if got := modeOf(filepath.Join(root2, "noa", "s1")); got != 0o750 {
		t.Errorf("existing session directory changed to %o", got)
	}
}
